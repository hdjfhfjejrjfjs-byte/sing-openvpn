use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use rand::RngCore as _;

use crate::auth::{pack_crv1_password, pack_scrv1_password, resolve_auth_token_credentials};
use crate::context::Context;
use crate::control::directives::normalize_control_payload;
use crate::error::{Error, ErrorKind, Result};
use crate::options::{
    Challenge, ChallengeKind, ChallengeResponse, ClientOptions, MODE_TLS, TunnelConfiguration,
};

/// Owner ID reserved for challenges published directly by `ClientAuthenticationState::await_challenge_response`.
pub const CLIENT_CHALLENGE_OWNER: ChallengeOwnerId = 0;

pub type ChallengeOwnerId = u64;
pub type ChallengeCompleteFn = Box<dyn FnOnce(ChallengeResponse) -> Result<()> + Send + 'static>;
pub type ChallengeCancelFn = Box<dyn FnOnce() + Send + 'static>;

/// Epoch-counted broadcast notifier backing [`ChallengeSignal`].
#[derive(Debug)]
pub struct ChallengeNotifier {
    state: Mutex<(u64, bool)>,
    cvar: Condvar,
}

impl Default for ChallengeNotifier {
    fn default() -> Self {
        Self::new()
    }
}

impl ChallengeNotifier {
    pub fn new() -> Self {
        Self {
            state: Mutex::new((0, false)),
            cvar: Condvar::new(),
        }
    }

    pub fn subscribe(self: &Arc<Self>) -> ChallengeSignal {
        let (epoch, _) = *self.state.lock().unwrap();
        ChallengeSignal {
            notifier: Arc::clone(self),
            observed_epoch: epoch,
        }
    }

    pub fn notify_updated(&self) {
        let mut guard = self.state.lock().unwrap();
        guard.0 = guard.0.wrapping_add(1);
        drop(guard);
        self.cvar.notify_all();
    }

    pub fn close(&self) {
        let mut guard = self.state.lock().unwrap();
        guard.0 = guard.0.wrapping_add(1);
        guard.1 = true;
        drop(guard);
        self.cvar.notify_all();
    }
}

/// Snapshot handle returned by [`ClientAuthenticationState::challenge_updated`] (equivalent to Go's
/// `Client.ChallengeUpdated() <-chan struct{}`).
///
/// Captures the notifier epoch at subscription time so callers never miss transitions that occur
/// between inspecting [`ClientAuthenticationState::pending_challenge`] and waiting.
#[derive(Clone, Debug)]
pub struct ChallengeSignal {
    notifier: Arc<ChallengeNotifier>,
    observed_epoch: u64,
}

impl ChallengeSignal {
    pub fn epoch(&self) -> u64 {
        self.observed_epoch
    }

    pub fn has_changed(&self) -> bool {
        let (current_epoch, closed) = *self.notifier.state.lock().unwrap();
        closed || current_epoch != self.observed_epoch
    }

    /// Blocks until the challenge state transitions or the authentication state closes.
    pub fn wait(&self) {
        let mut guard = self.notifier.state.lock().unwrap();
        while !guard.1 && guard.0 == self.observed_epoch {
            guard = self.notifier.cvar.wait(guard).unwrap();
        }
    }

    /// Blocks up to `timeout`, returning `true` if a challenge transition occurred.
    pub fn wait_timeout(&self, timeout: Duration) -> bool {
        self.wait_until(Instant::now() + timeout)
    }

    /// Blocks until `deadline`, returning `true` if a challenge transition occurred.
    pub fn wait_until(&self, deadline: Instant) -> bool {
        let mut guard = self.notifier.state.lock().unwrap();
        while !guard.1 && guard.0 == self.observed_epoch {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let (next_guard, _) = self
                .notifier
                .cvar
                .wait_timeout(guard, deadline - now)
                .unwrap();
            guard = next_guard;
        }
        true
    }

    /// Blocks until a challenge transition occurs or `ctx` is canceled / expires.
    pub fn wait_context(&self, ctx: &Context) -> Result<()> {
        if self.has_changed() {
            return Ok(());
        }
        ctx.check()?;
        let notifier_for_cancel = Arc::clone(&self.notifier);
        ctx.on_cancel(move || {
            let _guard = notifier_for_cancel.state.lock().unwrap();
            notifier_for_cancel.cvar.notify_all();
        });
        let mut guard = self.notifier.state.lock().unwrap();
        loop {
            if guard.1 || guard.0 != self.observed_epoch {
                return Ok(());
            }
            if let Some(err) = ctx.err() {
                return Err(err);
            }
            if let Some(dl) = ctx.deadline() {
                let now = Instant::now();
                if now >= dl {
                    return Err(Error::sentinel(ErrorKind::DeadlineExceeded));
                }
                let (next_guard, _) = self.notifier.cvar.wait_timeout(guard, dl - now).unwrap();
                guard = next_guard;
            } else {
                guard = self.notifier.cvar.wait(guard).unwrap();
            }
        }
    }
}

/// Staged session credentials matching upstream `auth_user_pass` (`auth.go:stagedCredentials`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StagedCredentials {
    pub defined: bool,
    pub interactive: bool,
    pub username: String,
    pub password: String,
}

/// Specification for publishing an asynchronous pending challenge (`challenge.go:pendingChallengeState`).
pub struct PendingChallengeSpec {
    pub challenge: Challenge,
    pub owner: ChallengeOwnerId,
    pub complete: Option<ChallengeCompleteFn>,
    pub cancel: Option<ChallengeCancelFn>,
}

struct PendingChallengeEntry {
    challenge: Challenge,
    owner: ChallengeOwnerId,
    complete: Option<ChallengeCompleteFn>,
    cancel: Option<ChallengeCancelFn>,
}

#[derive(Default)]
struct AuthSessionInner {
    pending_challenge: Option<PendingChallengeEntry>,
    staged: StagedCredentials,
    sent_interactive_credentials: bool,
    previous_authentication_error: String,
    closed: bool,
}

/// Generates a random 16-hex-character challenge identifier (`challenge.go:newChallengeID`).
pub fn new_challenge_id() -> String {
    let mut bytes = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Parses server-pushed `INFO_PRE` payloads sent during `AUTH_PENDING` (`challenge.go:parseServerPushedChallenge`):
/// - `OPEN_URL:<url>`
/// - `WEB_AUTH:<flags>:<url>`
/// - `CR_TEXT:<flags>:<text>` (`E` = echo, `R` = response required)
pub fn parse_server_pushed_challenge(payload: &str) -> Option<Challenge> {
    if let Some(url) = payload.strip_prefix("OPEN_URL:") {
        return Some(Challenge {
            id: String::new(),
            kind: ChallengeKind::OpenUrl,
            username: String::new(),
            message: String::new(),
            url: url.to_string(),
            secret_message: String::new(),
            echo: false,
            previous_error: String::new(),
            deadline: None,
        });
    }
    if let Some(rest) = payload.strip_prefix("WEB_AUTH:") {
        let (_, url) = rest.split_once(':')?;
        return Some(Challenge {
            id: String::new(),
            kind: ChallengeKind::OpenUrl,
            username: String::new(),
            message: String::new(),
            url: url.to_string(),
            secret_message: String::new(),
            echo: false,
            previous_error: String::new(),
            deadline: None,
        });
    }
    if let Some(rest) = payload.strip_prefix("CR_TEXT:") {
        let (flag_bag, text) = rest.split_once(':')?;
        let kind = if challenge_flags_contain(flag_bag, "R") {
            ChallengeKind::Secret
        } else {
            ChallengeKind::Message
        };
        return Some(Challenge {
            id: String::new(),
            kind,
            username: String::new(),
            message: text.to_string(),
            url: String::new(),
            secret_message: String::new(),
            echo: challenge_flags_contain(flag_bag, "E"),
            previous_error: String::new(),
            deadline: None,
        });
    }
    None
}

/// Extracts and parses a [`Challenge`] directly from a raw `INFO_PRE,<payload>` control record.
pub fn extract_challenge_from_info_pre(control_record: &[u8]) -> Option<Challenge> {
    let normalized = normalize_control_payload(control_record);
    let (prefix, info_payload) = normalized.split_once(',')?;
    if !prefix.trim().eq_ignore_ascii_case("INFO_PRE") {
        return None;
    }
    parse_server_pushed_challenge(info_payload)
}

pub fn challenge_flags_contain(flag_bag: &str, flag: &str) -> bool {
    flag_bag.split(',').any(|entry| entry.trim() == flag)
}

/// Thread-safe client authentication & interactive challenge state machine (`auth.go`, `challenge.go`, `client_supervisor.go`).
pub struct ClientAuthenticationState {
    inner: Mutex<AuthSessionInner>,
    notifier: Arc<ChallengeNotifier>,
    next_owner: AtomicU64,
}

impl Default for ClientAuthenticationState {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for ClientAuthenticationState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let guard = self.inner.lock().unwrap();
        f.debug_struct("ClientAuthenticationState")
            .field("has_pending_challenge", &guard.pending_challenge.is_some())
            .field("staged_defined", &guard.staged.defined)
            .field("closed", &guard.closed)
            .finish()
    }
}

impl ClientAuthenticationState {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(AuthSessionInner::default()),
            notifier: Arc::new(ChallengeNotifier::new()),
            next_owner: AtomicU64::new(1),
        }
    }

    /// Allocates a unique non-zero [`ChallengeOwnerId`] for a TLS client session.
    pub fn next_owner_id(&self) -> ChallengeOwnerId {
        self.next_owner.fetch_add(1, Ordering::Relaxed)
    }

    /// Returns a clone of the currently pending interactive [`Challenge`], if any.
    pub fn pending_challenge(&self) -> Option<Challenge> {
        let guard = self.inner.lock().unwrap();
        guard
            .pending_challenge
            .as_ref()
            .map(|entry| entry.challenge.clone())
    }

    /// Returns a [`ChallengeSignal`] subscribed to the current challenge state epoch.
    pub fn challenge_updated(&self) -> ChallengeSignal {
        self.notifier.subscribe()
    }

    /// Completes the pending challenge matching `challenge_id`.
    ///
    /// Non-answerable challenges (`OpenUrl`, `Message`) return `ErrorKind::ChallengeNotAnswerable`
    /// while leaving the pending challenge intact (`challenge.go:CompleteChallenge`).
    pub fn complete_challenge(
        &self,
        challenge_id: &str,
        response: ChallengeResponse,
    ) -> Result<()> {
        let complete_fn = {
            let mut guard = self.inner.lock().unwrap();
            let Some(pending) = guard.pending_challenge.as_ref() else {
                return Err(Error::sentinel(ErrorKind::NoPendingChallenge));
            };
            if pending.challenge.id != challenge_id {
                return Err(Error::sentinel(ErrorKind::NoPendingChallenge));
            }
            if pending.complete.is_none() {
                return Err(Error::sentinel(ErrorKind::ChallengeNotAnswerable));
            }
            let entry = guard.pending_challenge.take().unwrap();
            drop(guard);
            self.notifier.notify_updated();
            entry.complete.unwrap()
        };
        complete_fn(response)
    }

    /// Cancels the pending challenge matching `challenge_id`.
    pub fn cancel_challenge(&self, challenge_id: &str) -> Result<()> {
        let cancel_fn = {
            let mut guard = self.inner.lock().unwrap();
            let Some(pending) = guard.pending_challenge.as_ref() else {
                return Err(Error::sentinel(ErrorKind::NoPendingChallenge));
            };
            if pending.challenge.id != challenge_id {
                return Err(Error::sentinel(ErrorKind::NoPendingChallenge));
            }
            let entry = guard.pending_challenge.take().unwrap();
            drop(guard);
            self.notifier.notify_updated();
            entry.cancel
        };
        if let Some(cancel) = cancel_fn {
            cancel();
        }
        Ok(())
    }

    /// Publishes a pending challenge (`challenge.go:publishChallenge`).
    pub fn publish_challenge(&self, mut spec: PendingChallengeSpec) {
        let mut guard = self.inner.lock().unwrap();
        if guard.closed {
            return;
        }
        if spec.challenge.id.is_empty() {
            spec.challenge.id = new_challenge_id();
        }
        if spec.challenge.previous_error.is_empty()
            && !guard.previous_authentication_error.is_empty()
        {
            spec.challenge.previous_error =
                std::mem::take(&mut guard.previous_authentication_error);
        } else {
            guard.previous_authentication_error.clear();
        }
        guard.pending_challenge = Some(PendingChallengeEntry {
            challenge: spec.challenge,
            owner: spec.owner,
            complete: spec.complete,
            cancel: spec.cancel,
        });
        drop(guard);
        self.notifier.notify_updated();
    }

    /// Clears any pending challenge owned by `owner` (`challenge.go:clearChallengeOwnedBy`).
    pub fn clear_challenge_owned_by(&self, owner: ChallengeOwnerId) {
        let mut guard = self.inner.lock().unwrap();
        if guard
            .pending_challenge
            .as_ref()
            .is_some_and(|p| p.owner == owner)
        {
            guard.pending_challenge = None;
            drop(guard);
            self.notifier.notify_updated();
        }
    }

    /// Updates the pending-auth deadline of a challenge owned by `owner` (`challenge.go:updateChallengeDeadline`).
    pub fn update_challenge_deadline(&self, owner: ChallengeOwnerId, deadline: Option<Instant>) {
        let mut guard = self.inner.lock().unwrap();
        if let Some(pending) = guard.pending_challenge.as_mut()
            && pending.owner == owner
            && pending.challenge.deadline != deadline
        {
            pending.challenge.deadline = deadline;
            drop(guard);
            self.notifier.notify_updated();
        }
    }

    /// Publishes `challenge` and awaits a [`ChallengeResponse`] from [`Self::complete_challenge`],
    /// cancellation via [`Self::cancel_challenge`], or `ctx` cancellation/timeout.
    pub fn await_challenge_response(
        &self,
        ctx: &Context,
        mut challenge: Challenge,
    ) -> Result<ChallengeResponse> {
        #[derive(Default)]
        struct AwaitSlot {
            response: Option<ChallengeResponse>,
            acknowledged: bool,
            canceled: bool,
            waiter_exited: bool,
        }

        let shared = Arc::new((Mutex::new(AwaitSlot::default()), Condvar::new()));
        challenge.id = new_challenge_id();

        let shared_for_complete = Arc::clone(&shared);
        let ctx_for_complete = ctx.clone();
        let complete_fn: ChallengeCompleteFn = Box::new(move |response| {
            let (lock, cvar) = &*shared_for_complete;
            let mut guard = lock.lock().unwrap();
            if ctx_for_complete.is_done() || guard.waiter_exited || guard.canceled {
                return Err(Error::sentinel(ErrorKind::ChallengeCanceled));
            }
            guard.response = Some(response);
            cvar.notify_all();
            while !guard.acknowledged && !guard.waiter_exited && !ctx_for_complete.is_done() {
                if let Some(dl) = ctx_for_complete.deadline() {
                    let now = Instant::now();
                    if now >= dl {
                        break;
                    }
                    let (next_guard, _) = cvar.wait_timeout(guard, dl - now).unwrap();
                    guard = next_guard;
                } else {
                    guard = cvar.wait(guard).unwrap();
                }
            }
            if guard.acknowledged {
                Ok(())
            } else {
                Err(Error::sentinel(ErrorKind::ChallengeCanceled))
            }
        });

        let shared_for_cancel = Arc::clone(&shared);
        let cancel_fn: ChallengeCancelFn = Box::new(move || {
            let (lock, cvar) = &*shared_for_cancel;
            let mut guard = lock.lock().unwrap();
            guard.canceled = true;
            drop(guard);
            cvar.notify_all();
        });

        let shared_for_ctx = Arc::clone(&shared);
        ctx.on_cancel(move || {
            let (lock, cvar) = &*shared_for_ctx;
            let _guard = lock.lock().unwrap();
            cvar.notify_all();
        });

        self.publish_challenge(PendingChallengeSpec {
            challenge,
            owner: CLIENT_CHALLENGE_OWNER,
            complete: Some(complete_fn),
            cancel: Some(cancel_fn),
        });

        let (lock, cvar) = &*shared;
        let mut guard = lock.lock().unwrap();
        loop {
            if let Some(resp) = guard.response.take() {
                guard.acknowledged = true;
                guard.waiter_exited = true;
                drop(guard);
                cvar.notify_all();
                return Ok(resp);
            }
            if guard.canceled {
                guard.waiter_exited = true;
                drop(guard);
                cvar.notify_all();
                return Err(Error::sentinel(ErrorKind::ChallengeCanceled));
            }
            if let Some(err) = ctx.err() {
                guard.waiter_exited = true;
                drop(guard);
                cvar.notify_all();
                self.clear_challenge_owned_by(CLIENT_CHALLENGE_OWNER);
                return Err(err);
            }
            if let Some(dl) = ctx.deadline() {
                let now = Instant::now();
                if now >= dl {
                    guard.waiter_exited = true;
                    drop(guard);
                    cvar.notify_all();
                    self.clear_challenge_owned_by(CLIENT_CHALLENGE_OWNER);
                    return Err(Error::sentinel(ErrorKind::DeadlineExceeded));
                }
                let (next_guard, _) = cvar.wait_timeout(guard, dl - now).unwrap();
                guard = next_guard;
            } else {
                guard = cvar.wait(guard).unwrap();
            }
        }
    }

    pub fn stage_credentials(
        &self,
        username: impl Into<String>,
        password: impl Into<String>,
        interactive: bool,
    ) {
        let mut guard = self.inner.lock().unwrap();
        guard.staged = StagedCredentials {
            defined: true,
            interactive,
            username: username.into(),
            password: password.into(),
        };
    }

    pub fn load_staged_credentials(&self) -> StagedCredentials {
        self.inner.lock().unwrap().staged.clone()
    }

    /// Upstream `ssl_purge_auth` (`ssl.c`): drops staged credentials so the next connection attempt re-queries.
    pub fn purge_staged_credentials(&self) {
        self.inner.lock().unwrap().staged = StagedCredentials::default();
    }

    /// Returns the `(username, password)` pair for `key_method_2_write`, preferring an active
    /// pushed `auth-token` when `use_active_auth_token` is `true` (`auth.go:sessionCredentials`).
    pub fn session_credentials(
        &self,
        options: &ClientOptions,
        tunnel_config: Option<&TunnelConfiguration>,
        use_active_auth_token: bool,
    ) -> (String, String) {
        let staged = self.load_staged_credentials();
        if use_active_auth_token
            && let Some(cfg) = tunnel_config
            && let Some((token_user, token_pass)) =
                resolve_auth_token_credentials(options, cfg, &staged.username)
        {
            return self.note_sent_credentials(token_user, token_pass, false);
        }
        self.note_sent_credentials(staged.username, staged.password, staged.interactive)
    }

    pub fn note_sent_credentials(
        &self,
        username: String,
        password: String,
        used_interactive: bool,
    ) -> (String, String) {
        self.inner.lock().unwrap().sent_interactive_credentials = used_interactive;
        (username, password)
    }

    pub fn last_sent_credentials_interactive(&self) -> bool {
        self.inner.lock().unwrap().sent_interactive_credentials
    }

    pub fn note_challenge_response_submitted(&self) {
        self.inner.lock().unwrap().sent_interactive_credentials = true;
    }

    pub fn note_previous_auth_failure(&self, reason: impl Into<String>) {
        self.inner.lock().unwrap().previous_authentication_error = reason.into();
    }

    pub fn clear_previous_auth_failure(&self) {
        self.inner
            .lock()
            .unwrap()
            .previous_authentication_error
            .clear();
    }

    pub fn previous_auth_failure(&self) -> String {
        self.inner
            .lock()
            .unwrap()
            .previous_authentication_error
            .clone()
    }

    /// Upstream `auth_user_pass_setup` (`client_supervisor.go:acquireSessionCredentials`):
    /// stages static credentials or prompts once for `--static-challenge` (`SCRV1`).
    pub fn acquire_session_credentials(
        &self,
        ctx: &Context,
        options: &ClientOptions,
        tunnel_config: Option<&TunnelConfiguration>,
        use_active_auth_token: bool,
    ) -> Result<()> {
        if options.mode != MODE_TLS {
            return Ok(());
        }
        if self.load_staged_credentials().defined {
            return Ok(());
        }
        if use_active_auth_token
            && let Some(cfg) = tunnel_config
            && resolve_auth_token_credentials(options, cfg, "").is_some()
        {
            return Ok(());
        }
        let auth = &options.authentication;
        if auth.static_challenge.is_empty() {
            self.stage_credentials(&auth.username, &auth.password, false);
            return Ok(());
        }
        let mut username = auth.username.clone();
        let mut password = auth.password.clone();
        let response = if username.is_empty() && password.is_empty() {
            let resp = self.await_challenge_response(
                ctx,
                Challenge {
                    id: String::new(),
                    kind: ChallengeKind::Credentials,
                    username: auth.username.clone(),
                    message: String::new(),
                    url: String::new(),
                    secret_message: auth.static_challenge.clone(),
                    echo: auth.static_challenge_echo,
                    previous_error: String::new(),
                    deadline: None,
                },
            )?;
            username = resp.username.clone();
            password = resp.password.clone();
            resp
        } else {
            self.await_challenge_response(
                ctx,
                Challenge {
                    id: String::new(),
                    kind: ChallengeKind::Secret,
                    username: auth.username.clone(),
                    message: auth.static_challenge.clone(),
                    url: String::new(),
                    secret_message: String::new(),
                    echo: auth.static_challenge_echo,
                    previous_error: String::new(),
                    deadline: None,
                },
            )?
        };
        self.stage_credentials(
            username,
            pack_scrv1_password(&password, &response.secret),
            true,
        );
        Ok(())
    }

    /// Handles `CRV1` dynamic challenge errors and interactive credential retries (`client_supervisor.go:interceptAuthChallenge`).
    ///
    /// Returns `Ok(true)` when credentials were updated/purged and the caller should immediately retry connecting.
    pub fn intercept_auth_challenge(&self, ctx: &Context, session_err: &Error) -> Result<bool> {
        if let Some(challenge_err) = session_err.as_auth_challenge() {
            let rejected = self.load_staged_credentials();
            self.purge_staged_credentials();
            if self.last_sent_credentials_interactive() {
                self.note_previous_auth_failure(ErrorKind::AuthenticationFailed.default_message());
            }
            let response = self.await_challenge_response(
                ctx,
                Challenge {
                    id: String::new(),
                    kind: ChallengeKind::Secret,
                    username: challenge_err.challenge.username.clone(),
                    message: challenge_err.challenge.prompt.clone(),
                    url: String::new(),
                    secret_message: String::new(),
                    echo: challenge_err.challenge.echo,
                    previous_error: String::new(),
                    deadline: None,
                },
            )?;
            let username = if !challenge_err.challenge.username.is_empty() {
                challenge_err.challenge.username.clone()
            } else {
                rejected.username
            };
            self.stage_credentials(
                username,
                pack_crv1_password(&challenge_err.challenge.state_id, &response.secret),
                true,
            );
            return Ok(true);
        }
        if !session_err.is(ErrorKind::AuthenticationFailed) {
            return Ok(false);
        }
        if session_err.as_auth_failed_temporary().is_some()
            || session_err.as_auth_token_failed().is_some()
        {
            return Ok(false);
        }
        if !self.last_sent_credentials_interactive() {
            return Ok(false);
        }
        self.purge_staged_credentials();
        let reason = session_err
            .as_auth_failed_terminal()
            .filter(|t| !t.reason.is_empty())
            .map(|t| t.reason.clone())
            .unwrap_or_else(|| {
                ErrorKind::AuthenticationFailed
                    .default_message()
                    .to_string()
            });
        self.note_previous_auth_failure(reason);
        Ok(true)
    }

    /// Marks the authentication state closed, clearing any pending challenge and waking all waiters.
    pub fn close(&self) {
        let mut guard = self.inner.lock().unwrap();
        guard.pending_challenge = None;
        guard.closed = true;
        drop(guard);
        self.notifier.close();
    }
}

#[cfg(test)]
mod tests {
    use std::thread;

    use super::*;
    use crate::auth::new_auth_failed_error_from_payload;

    #[test]
    fn parses_info_pre_open_url_web_auth_and_cr_text() {
        let open_url =
            extract_challenge_from_info_pre(b"INFO_PRE,OPEN_URL:https://sso.example/login\0")
                .unwrap();
        assert_eq!(open_url.kind, ChallengeKind::OpenUrl);
        assert_eq!(open_url.url, "https://sso.example/login");

        let web_auth = extract_challenge_from_info_pre(
            b"INFO_PRE,WEB_AUTH:proxy,external:https://sso.example/web:8443/path\0",
        )
        .unwrap();
        assert_eq!(web_auth.kind, ChallengeKind::OpenUrl);
        assert_eq!(web_auth.url, "https://sso.example/web:8443/path");

        let cr_secret =
            extract_challenge_from_info_pre(b"INFO_PRE,CR_TEXT:R,E:Enter 6-digit code\0").unwrap();
        assert_eq!(cr_secret.kind, ChallengeKind::Secret);
        assert!(cr_secret.echo);
        assert_eq!(cr_secret.message, "Enter 6-digit code");

        let cr_msg =
            extract_challenge_from_info_pre(b"INFO_PRE,CR_TEXT::Waiting for push approval")
                .unwrap();
        assert_eq!(cr_msg.kind, ChallengeKind::Message);
        assert!(!cr_msg.echo);
        assert_eq!(cr_msg.message, "Waiting for push approval");
    }

    #[test]
    fn challenge_state_machine_completes_rejects_unanswerable_and_propagates_errors() {
        let state = Arc::new(ClientAuthenticationState::new());
        let ctx = Context::background();

        // Non-answerable OpenUrl challenge stays pending when CompleteChallenge is rejected
        state.publish_challenge(PendingChallengeSpec {
            challenge: parse_server_pushed_challenge("OPEN_URL:https://auth.example/42").unwrap(),
            owner: 7,
            complete: None,
            cancel: None,
        });
        let pending = state.pending_challenge().unwrap();
        let err = state
            .complete_challenge(&pending.id, ChallengeResponse::default())
            .unwrap_err();
        assert!(err.is(ErrorKind::ChallengeNotAnswerable));
        assert!(state.pending_challenge().is_some());
        state.clear_challenge_owned_by(7);
        assert!(state.pending_challenge().is_none());

        // Static SCRV1 interactive flow across threads
        let opts = ClientOptions {
            mode: MODE_TLS.to_string(),
            authentication: crate::options::ClientAuthenticationOptions {
                username: "alice".to_string(),
                password: "hunter2".to_string(),
                static_challenge: "Enter OTP".to_string(),
                static_challenge_echo: true,
                ..Default::default()
            },
            ..Default::default()
        };

        let state_worker = Arc::clone(&state);
        let ctx_worker = ctx.clone();
        let opts_worker = opts.clone();
        let join = thread::spawn(move || {
            state_worker
                .acquire_session_credentials(&ctx_worker, &opts_worker, None, false)
                .unwrap();
        });

        let challenge = loop {
            let sig = state.challenge_updated();
            if let Some(c) = state.pending_challenge() {
                break c;
            }
            sig.wait_timeout(Duration::from_secs(2));
        };
        assert_eq!(challenge.kind, ChallengeKind::Secret);
        assert_eq!(challenge.message, "Enter OTP");
        assert!(challenge.echo);
        state
            .complete_challenge(
                &challenge.id,
                ChallengeResponse {
                    secret: "31337".into(),
                    ..ChallengeResponse::default()
                },
            )
            .unwrap();
        join.join().unwrap();

        let (user, pass) = state.session_credentials(&opts, None, false);
        assert_eq!(user, "alice");
        assert_eq!(pass, "SCRV1:aHVudGVyMg==:MzEzMzc=");

        // Dynamic CRV1 intercept flow
        let crv1_err = new_auth_failed_error_from_payload(
            b"AUTH_FAILED,CRV1:R,E:st-99:YWxpY2U=:Token PIN",
            "none",
        );
        let state_worker2 = Arc::clone(&state);
        let ctx_worker2 = ctx.clone();
        let join2 = thread::spawn(move || {
            state_worker2
                .intercept_auth_challenge(&ctx_worker2, &crv1_err)
                .unwrap()
        });

        let dyn_challenge = loop {
            let sig = state.challenge_updated();
            if let Some(c) = state.pending_challenge() {
                break c;
            }
            sig.wait_timeout(Duration::from_secs(2));
        };
        assert_eq!(dyn_challenge.previous_error, "authentication failed");
        assert_eq!(dyn_challenge.message, "Token PIN");
        state
            .complete_challenge(
                &dyn_challenge.id,
                ChallengeResponse {
                    secret: "8675309".into(),
                    ..ChallengeResponse::default()
                },
            )
            .unwrap();
        assert!(join2.join().unwrap());
        let (user2, pass2) = state.session_credentials(&opts, None, false);
        assert_eq!(user2, "alice");
        assert_eq!(pass2, "CRV1::st-99::8675309");
    }
}

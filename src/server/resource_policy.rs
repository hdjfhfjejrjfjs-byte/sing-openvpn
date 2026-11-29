use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::options::ServerOptions;

const DEFAULT_SERVER_MAX_CLIENTS: usize = 1024;
const DEFAULT_SERVER_INITIAL_CONNECT_FREQUENCY: usize = 100;
const DEFAULT_SERVER_INITIAL_CONNECT_FREQUENCY_PERIOD: Duration = Duration::from_secs(10);

struct PolicyInner {
    max_clients: usize,
    connect_frequency: usize,
    connect_frequency_period: Duration,
    connect_window_start: Option<Instant>,
    connect_window_count: usize,

    initial_connect_frequency: usize,
    initial_connect_frequency_period: Duration,
    initial_window_start: Option<Instant>,
    initial_window_count: usize,

    instances: usize,
}

/// Server rate-limiting and client-instance admission policy (`server_resource_policy.go`).
pub struct ServerResourcePolicy {
    inner: Mutex<PolicyInner>,
}

pub struct ServerResourceReservation {
    policy: Arc<ServerResourcePolicy>,
}

impl ServerResourcePolicy {
    pub fn new(options: &ServerOptions) -> Arc<Self> {
        let max_clients = if options.resources.max_clients == 0 {
            DEFAULT_SERVER_MAX_CLIENTS
        } else {
            options.resources.max_clients
        };
        let (initial_freq, initial_period) =
            if options.resources.initial_connect_frequency_period.is_zero() {
                (
                    DEFAULT_SERVER_INITIAL_CONNECT_FREQUENCY,
                    DEFAULT_SERVER_INITIAL_CONNECT_FREQUENCY_PERIOD,
                )
            } else {
                (
                    options.resources.initial_connect_frequency,
                    options.resources.initial_connect_frequency_period,
                )
            };

        Arc::new(Self {
            inner: Mutex::new(PolicyInner {
                max_clients,
                connect_frequency: options.resources.connect_frequency,
                connect_frequency_period: options.resources.connect_frequency_period,
                connect_window_start: None,
                connect_window_count: 0,
                initial_connect_frequency: initial_freq,
                initial_connect_frequency_period: initial_period,
                initial_window_start: None,
                initial_window_count: 0,
                instances: 0,
            }),
        })
    }

    pub fn max_clients(&self) -> usize {
        self.inner.lock().unwrap().max_clients
    }

    pub fn allow_initial_packet(&self, now: Instant) -> bool {
        let mut inner = self.inner.lock().unwrap();
        let reset = match inner.initial_window_start {
            None => true,
            Some(start) => {
                now.saturating_duration_since(start) > inner.initial_connect_frequency_period
            }
        };
        if reset {
            inner.initial_window_start = Some(now);
            inner.initial_window_count = 0;
        }
        inner.initial_window_count += 1;
        inner.initial_window_count <= inner.initial_connect_frequency
    }

    pub fn refund_initial_packet(&self) {
        let mut inner = self.inner.lock().unwrap();
        if inner.initial_window_count > 0 {
            inner.initial_window_count -= 1;
        }
    }

    pub fn allow_new_connection(&self, now: Instant) -> bool {
        let mut inner = self.inner.lock().unwrap();
        if inner.connect_frequency_period.is_zero() {
            return true;
        }
        let reset = match inner.connect_window_start {
            None => true,
            Some(start) => now.saturating_duration_since(start) >= inner.connect_frequency_period,
        };
        if reset {
            inner.connect_window_start = Some(now);
            inner.connect_window_count = 0;
        }
        inner.connect_window_count += 1;
        inner.connect_window_count <= inner.connect_frequency
    }

    pub fn reserve_instance(self: &Arc<Self>) -> Option<ServerResourceReservation> {
        let mut inner = self.inner.lock().unwrap();
        if inner.instances >= inner.max_clients {
            return None;
        }
        inner.instances += 1;
        Some(ServerResourceReservation {
            policy: Arc::clone(self),
        })
    }
}

impl Drop for ServerResourceReservation {
    fn drop(&mut self) {
        let mut inner = self.policy.inner.lock().unwrap();
        inner.instances = inner.instances.saturating_sub(1);
    }
}

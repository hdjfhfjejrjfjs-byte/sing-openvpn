use crate::error::{Error, ErrorKind, Result};

pub const COMPRESSION_DIRECTIVE_COMPRESS: &str = "compress";
pub const COMPRESSION_DIRECTIVE_LZO: &str = "comp-lzo";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum AllowCompressionPolicy {
    #[default]
    StubOnly,
    Asymmetric,
    /// OpenVPN 2.7 maps explicit `"yes"` to asymmetric mode; kept here for explicitly
    /// requested legacy outbound LZO compatibility matching `allow_compression.go`.
    Yes,
}

pub fn parse_allow_compression_policy(value: &str) -> Result<AllowCompressionPolicy> {
    match value {
        "" | "no" => Ok(AllowCompressionPolicy::StubOnly),
        "asym" => Ok(AllowCompressionPolicy::Asymmetric),
        "yes" => Ok(AllowCompressionPolicy::Yes),
        _ => Err(Error::sentinel(ErrorKind::InvalidAllowCompression)),
    }
}

pub fn resolve_effective_allow_compression_policy(
    allow_compression: &str,
    settings: CompressionSettings,
) -> Result<AllowCompressionPolicy> {
    if allow_compression.is_empty() {
        if settings.non_stub_enabled() {
            return Ok(AllowCompressionPolicy::Asymmetric);
        }
        return Ok(AllowCompressionPolicy::StubOnly);
    }
    let policy = parse_allow_compression_policy(allow_compression)?;
    if policy == AllowCompressionPolicy::StubOnly && settings.non_stub_enabled() {
        return Err(Error::sentinel(ErrorKind::AllowCompressionConflict));
    }
    Ok(policy)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum CompressionAlgorithm {
    #[default]
    None,
    Stub,
    Lzo,
    Lz4,
    StubV2,
    Lz4V2,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct CompressionSettings {
    pub algorithm: CompressionAlgorithm,
    pub swap: bool,
    pub adaptive: bool,
    pub asymmetric: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompressionDirective {
    pub name: String,
    pub value: String,
}

impl CompressionDirective {
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
        }
    }
}

impl CompressionSettings {
    /// Upstream `add_option` (`options.c`) folds `--compress` and `--comp-lzo` into the single
    /// `comp.alg`/`comp.flags` pair so a later directive overrides an earlier one while leaving
    /// unmentioned flags untouched.
    pub fn apply(&mut self, directive: &CompressionDirective) -> Result<()> {
        self.apply_directive(&directive.name, &directive.value)
    }

    pub fn apply_directive(&mut self, name: &str, value: &str) -> Result<()> {
        match name {
            COMPRESSION_DIRECTIVE_COMPRESS => match value {
                "" | "stub" => {
                    self.algorithm = CompressionAlgorithm::Stub;
                    self.swap = true;
                }
                "stub-v2" => {
                    self.algorithm = CompressionAlgorithm::StubV2;
                }
                "lzo" => {
                    self.algorithm = CompressionAlgorithm::Lzo;
                    self.adaptive = false;
                    self.swap = false;
                }
                "lz4" => {
                    self.algorithm = CompressionAlgorithm::Lz4;
                    self.swap = true;
                }
                "lz4-v2" => {
                    self.algorithm = CompressionAlgorithm::Lz4V2;
                }
                "migrate" | "none" | "no" | "disabled" | "off" => {
                    *self = Self::default();
                }
                _ => {
                    return Err(Error::extend(
                        ErrorKind::CompressionNotSupported,
                        format!("{} {}", name, value),
                    ));
                }
            },
            COMPRESSION_DIRECTIVE_LZO => {
                // Upstream add_option (options.c) clears COMP_F_SWAP for every --comp-lzo variant.
                self.swap = false;
                match value {
                    "" | "adaptive" => {
                        self.algorithm = CompressionAlgorithm::Lzo;
                        self.adaptive = true;
                        self.asymmetric = false;
                    }
                    "yes" => {
                        self.algorithm = CompressionAlgorithm::Lzo;
                        self.adaptive = false;
                        self.asymmetric = false;
                    }
                    "asym" => {
                        self.algorithm = CompressionAlgorithm::Lzo;
                        self.adaptive = false;
                        self.asymmetric = true;
                    }
                    "no" => {
                        self.algorithm = CompressionAlgorithm::Stub;
                        self.adaptive = false;
                    }
                    "none" | "disabled" | "off" => {
                        *self = Self::default();
                    }
                    _ => {
                        return Err(Error::extend(
                            ErrorKind::CompressionNotSupported,
                            format!("{} {}", name, value),
                        ));
                    }
                }
            }
            _ => {
                return Err(Error::extend(ErrorKind::CompressionNotSupported, name));
            }
        }
        Ok(())
    }

    pub const fn framing_enabled(self) -> bool {
        !matches!(self.algorithm, CompressionAlgorithm::None)
    }

    pub const fn non_stub_enabled(self) -> bool {
        matches!(
            self.algorithm,
            CompressionAlgorithm::Lzo | CompressionAlgorithm::Lz4 | CompressionAlgorithm::Lz4V2
        )
    }

    pub const fn framing_overhead(self) -> usize {
        match self.algorithm {
            CompressionAlgorithm::Stub | CompressionAlgorithm::Lzo | CompressionAlgorithm::Lz4 => 1,
            _ => 0,
        }
    }

    pub const fn compresses_outbound(self, allow_compression: AllowCompressionPolicy) -> bool {
        matches!(self.algorithm, CompressionAlgorithm::Lzo)
            && !self.asymmetric
            && matches!(allow_compression, AllowCompressionPolicy::Yes)
    }
}

pub fn resolve_compression_settings(
    compression: &str,
    compression_lzo: &str,
) -> Result<CompressionSettings> {
    let mut settings = CompressionSettings::default();
    let compress_value = compression.trim();
    if !compress_value.is_empty() {
        settings.apply_directive(COMPRESSION_DIRECTIVE_COMPRESS, compress_value)?;
    }
    let lzo_value = compression_lzo.trim();
    if !lzo_value.is_empty() {
        settings.apply_directive(COMPRESSION_DIRECTIVE_LZO, lzo_value)?;
    }
    Ok(settings)
}

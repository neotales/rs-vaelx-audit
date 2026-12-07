//! Privacy policies, PII-safe username/email masking, and GDPR IP minimization helpers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Controls how `user_name` (email, handle, or display name) is persisted in audit records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UserNameMode {
    /// Show only leading 1–2 characters and mask remaining local characters with `*`
    /// (`wf******@acme.com`, `al*** sm***`, `b**`). Safe GDPR-friendly default.
    #[default]
    Masked,
    /// Strip `user_name` completely so only pseudonymous `user_id` remains.
    Omit,
    /// Retain the unmasked `user_name` string supplied by the caller.
    Full,
}

impl UserNameMode {
    /// Stable lowercase identifier for configuration serialization.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Masked => "masked",
            Self::Omit => "omit",
            Self::Full => "full",
        }
    }

    /// Parses a lowercase `user_name` retention mode string.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim() {
            "masked" => Some(Self::Masked),
            "omit" | "none" | "id-only" => Some(Self::Omit),
            "full" => Some(Self::Full),
            _ => None,
        }
    }
}

/// Controls how client IP addresses are persisted in audit records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuditIpMode {
    /// Store the full trusted client IP address (default for security forensics).
    #[default]
    Full,
    /// Store only the anonymized subnet (`/24` for IPv4, `/48` for IPv6).
    Truncated,
    /// Omit client IP addresses completely.
    None,
}

impl AuditIpMode {
    /// Stable lowercase identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Truncated => "truncated",
            Self::None => "none",
        }
    }

    /// Parses a lowercase IP retention mode string.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim() {
            "full" => Some(Self::Full),
            "truncated" => Some(Self::Truncated),
            "none" => Some(Self::None),
            _ => None,
        }
    }
}

/// Combined privacy policy applied by [`crate::AuditRecord`] helpers and audit pipelines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PrivacyPolicy {
    /// Retention mode for `user_name` (defaults to [`UserNameMode::Masked`]).
    pub user_name_mode: UserNameMode,
    /// Retention mode for `ip` (defaults to [`AuditIpMode::Full`]).
    pub ip_mode: AuditIpMode,
}

impl PrivacyPolicy {
    /// Constructs a privacy policy with explicit modes.
    #[must_use]
    pub const fn new(user_name_mode: UserNameMode, ip_mode: AuditIpMode) -> Self {
        Self {
            user_name_mode,
            ip_mode,
        }
    }
}

/// Masks an email address preserving 0–2 leading local-part characters and domain.
///
/// Examples:
/// - `wfischer@acme.com` -> `wf******@acme.com`
/// - `bob@acme.com` -> `b**@acme.com`
/// - `a@acme.com` -> `*@acme.com`
#[must_use]
pub fn redact_email(email: &str) -> String {
    let trimmed = email.trim();
    let Some((local, domain)) = trimmed.split_once('@') else {
        return "[redacted]".to_owned();
    };
    let masked_local = mask_token(local);
    let trimmed_domain = domain.trim();
    if trimmed_domain.is_empty() {
        masked_local
    } else {
        format!("{masked_local}@{trimmed_domain}")
    }
}

/// Masks a `user_name` (email address, username, or multi-word display name).
///
/// - Strings containing `@` are masked with [`redact_email`].
/// - Whitespace-separated words are masked individually while keeping 0–2 leading characters.
/// - Already-masked tokens containing `*` are preserved idempotently.
#[must_use]
pub fn redact_user_name(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.contains('@') {
        return redact_email(trimmed);
    }
    trimmed
        .split_whitespace()
        .map(mask_token)
        .collect::<Vec<_>>()
        .join(" ")
}

/// Formats an optional `user_name` according to [`UserNameMode`].
#[must_use]
pub fn format_user_name(raw: Option<&str>, mode: UserNameMode) -> Option<String> {
    let value = raw.map(str::trim).filter(|s| !s.is_empty())?;
    match mode {
        UserNameMode::Masked => Some(redact_user_name(value)),
        UserNameMode::Omit => None,
        UserNameMode::Full => Some(value.to_owned()),
    }
}

/// Anonymizes an IP address to `/24` (IPv4) or `/48` (IPv6). Unparseable values return `"[redacted]"`.
#[must_use]
pub fn truncate_ip(raw: &str) -> String {
    let Ok(ip) = raw.trim().parse::<IpAddr>() else {
        return "[redacted]".to_owned();
    };
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            format!("{}/24", Ipv4Addr::new(a, b, c, 0))
        }
        IpAddr::V6(v6) => {
            let [s0, s1, s2, _, _, _, _, _] = v6.segments();
            format!("{}/48", Ipv6Addr::new(s0, s1, s2, 0, 0, 0, 0, 0))
        }
    }
}

/// Formats an optional client IP according to [`AuditIpMode`].
#[must_use]
pub fn format_ip(raw: Option<&str>, mode: AuditIpMode) -> Option<String> {
    let value = raw.map(str::trim).filter(|s| !s.is_empty())?;
    match mode {
        AuditIpMode::Full => Some(value.to_owned()),
        AuditIpMode::Truncated => Some(truncate_ip(value)),
        AuditIpMode::None => None,
    }
}

fn mask_token(token: &str) -> String {
    if token.contains('*') {
        return token.to_owned();
    }
    let chars: Vec<char> = token.chars().collect();
    let visible = match chars.len() {
        0 | 1 => 0,
        2 | 3 => 1,
        _ => 2,
    };
    let mut out = String::with_capacity(token.len().max(1));
    for &ch in &chars[..visible] {
        out.push(ch);
    }
    let masked_count = (chars.len().saturating_sub(visible)).max(1);
    for _ in 0..masked_count {
        out.push('*');
    }
    out
}

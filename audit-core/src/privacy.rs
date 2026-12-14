//! Privacy policies, PII-safe username/email masking, and GDPR IP minimization helpers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const REDACTED_MARKER: &str = "[redacted]";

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
#[non_exhaustive]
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

    /// Overrides the `user_name` retention mode.
    #[must_use]
    pub const fn with_user_name_mode(mut self, mode: UserNameMode) -> Self {
        self.user_name_mode = mode;
        self
    }

    /// Overrides the client IP retention mode.
    #[must_use]
    pub const fn with_ip_mode(mut self, mode: AuditIpMode) -> Self {
        self.ip_mode = mode;
        self
    }
}

/// Masks an email address preserving 0–2 leading local-part characters and a single valid domain.
///
/// Ambiguous inputs (missing `@`, multiple `@`, empty local or domain part, whitespace inside
/// address parts, or non-domain characters after `@`) return `"[redacted]"` so sensitive tails are
/// never leaked.
///
/// Examples:
/// - `wfischer@acme.com` -> `wf******@acme.com`
/// - `bob@acme.com` -> `b**@acme.com`
/// - `a@acme.com` -> `*@acme.com`
/// - `alice@secret@acme.com` -> `[redacted]`
#[must_use]
pub fn redact_email(email: &str) -> String {
    let trimmed = email.trim();
    let Some((local, domain)) = trimmed.split_once('@') else {
        return REDACTED_MARKER.to_owned();
    };
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || local.chars().any(char::is_whitespace)
        || domain.chars().any(char::is_whitespace)
        || local.contains('\0')
        || domain.contains('\0')
        || !is_plausible_domain(domain)
    {
        return REDACTED_MARKER.to_owned();
    }
    let masked_local = mask_token(local);
    format!("{masked_local}@{domain}")
}

/// Masks a `user_name` (email address, username, or multi-word display name).
///
/// - Exact `"[redacted]"` values are preserved idempotently.
/// - Strings containing `@` are masked with [`redact_email`].
/// - Whitespace-separated words are masked individually by character count while keeping 0–2
///   leading characters; already-masked tokens (`chars[visible..]` strictly non-empty `'*'`) are
///   preserved idempotently.
#[must_use]
pub fn redact_user_name(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed == REDACTED_MARKER {
        return REDACTED_MARKER.to_owned();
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

/// Anonymizes an IP address to `/24` (IPv4) or `/48` (IPv6).
///
/// Canonical already-truncated networks (`a.b.c.0/24` and `s0:s1:s2::/48`) are preserved
/// idempotently. Arbitrary CIDRs (non-zero host bits or other prefix lengths) and unparseable
/// values return `"[redacted]"`.
#[must_use]
pub fn truncate_ip(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(addr) = trimmed.strip_suffix("/24")
        && let Ok(v4) = addr.parse::<Ipv4Addr>()
        && v4.octets()[3] == 0
    {
        return format!("{v4}/24");
    }
    if let Some(addr) = trimmed.strip_suffix("/48")
        && let Ok(v6) = addr.parse::<Ipv6Addr>()
        && v6.segments()[3..] == [0, 0, 0, 0, 0]
    {
        return format!("{v6}/48");
    }

    let Ok(ip) = trimmed.parse::<IpAddr>() else {
        return REDACTED_MARKER.to_owned();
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

fn is_plausible_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_alphanumeric() || c == '-')
        })
}

fn mask_token(token: &str) -> String {
    let chars: Vec<char> = token.chars().collect();
    let visible = match chars.len() {
        0 | 1 => 0,
        2 | 3 => 1,
        _ => 2,
    };
    if chars
        .get(visible..)
        .is_some_and(|tail| !tail.is_empty() && tail.iter().all(|&ch| ch == '*'))
    {
        return token.to_owned();
    }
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

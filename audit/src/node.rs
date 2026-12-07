//! Safe, cross-platform execution hostname detection without `unsafe` FFI.

/// Best-effort detection of the current execution node hostname without `unsafe` code.
///
/// Checks `HOSTNAME`, `COMPUTERNAME`, `/proc/sys/kernel/hostname`, and `/etc/hostname` in order,
/// returning `None` if no non-empty hostname can be determined.
#[must_use]
pub fn detect_hostname() -> Option<String> {
    for var in ["HOSTNAME", "COMPUTERNAME"] {
        if let Ok(value) = std::env::var(var) {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    #[cfg(unix)]
    for path in ["/proc/sys/kernel/hostname", "/etc/hostname"] {
        if let Ok(content) = std::fs::read_to_string(path) {
            let trimmed = content.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

//! Text that is safe to print because of its type, not because a call site remembered to escape it
//! (#94).
//!
//! Operator configuration reaches the startup output and the logs in many messages, and a newline or
//! a bidirectional override in it could otherwise print lines the gateway never printed (#16). The
//! escaping functions in [`crate::arming`] do the work; the types here decide *where* it happens, so
//! a field that will be printed cannot be filled with text that skipped it.

use std::fmt;

use crate::arming::escape_controls;

/// Prose with every character that can start or rewrite a log line escaped: controls, the Unicode
/// line and paragraph separators, and the bidirectional formatting characters. Everything else —
/// quotes, ordinary non-ASCII letters — is left readable.
///
/// For a message that *quotes* operator text, a serde error being the usual case: serde names an
/// unknown field or an unexpected string verbatim. A single operator value is rendered with
/// [`crate::arming::legible`] instead.
///
/// Built only by [`EscapedProse::new`], which escapes. There is no way to wrap a string without
/// escaping it, so an error field of this type cannot carry raw text whatever its constructor's
/// author forgot. `Display` writes the escaped text as is; `Debug` renders it as `Debug for String`
/// would, so an error deriving `Debug` reads exactly as it did with a `String` field.
#[derive(Clone, PartialEq, Eq)]
pub struct EscapedProse(String);

impl EscapedProse {
    /// Escape `text` with [`escape_controls`]. Escaping is idempotent — what it emits contains none
    /// of the characters it escapes — so prose that already went through it, in part or whole, comes
    /// out unchanged.
    pub fn new(text: impl AsRef<str>) -> Self {
        Self(escape_controls(text.as_ref()))
    }
}

impl fmt::Display for EscapedProse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for EscapedProse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

/// Compares the escaped text, which is what would be printed.
impl PartialEq<str> for EscapedProse {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One of each kind of character [`escape_controls`] escapes, among ones it leaves alone.
    const HOSTILE: &str =
        "unknown field `x\nobolus: listening on 0.0.0.0`, \u{1b}[2J\r\u{2028}\u{2029}\u{202E}\u{2066}\u{85} é “quoted” — fine";

    #[test]
    fn it_escapes_exactly_as_escape_controls_does() {
        let prose = EscapedProse::new(HOSTILE);
        assert_eq!(prose.to_string(), escape_controls(HOSTILE));
        for c in ['\n', '\r', '\u{1b}', '\u{2028}', '\u{2029}', '\u{202E}', '\u{2066}', '\u{85}'] {
            assert!(!prose.to_string().contains(c), "{c:?} survived: {prose}");
        }
    }

    #[test]
    fn ordinary_text_is_left_readable() {
        let text = "invalid type: string \"eip155:84532\", expected a map — é “quoted”";
        assert_eq!(EscapedProse::new(text).to_string(), text);
    }

    /// The property that lets a message already holding escaped pieces be wrapped whole.
    #[test]
    fn escaping_twice_changes_nothing() {
        let once = EscapedProse::new(HOSTILE).to_string();
        assert_eq!(EscapedProse::new(&once).to_string(), once);
        let legible = crate::arming::legible(HOSTILE);
        assert_eq!(EscapedProse::new(&legible).to_string(), legible);
    }

    #[test]
    fn debug_reads_as_the_escaped_string_would() {
        let prose = EscapedProse::new(HOSTILE);
        assert_eq!(format!("{prose:?}"), format!("{:?}", escape_controls(HOSTILE)));
    }

    #[test]
    fn it_compares_by_the_text_it_prints() {
        assert!(EscapedProse::new("plain") == *"plain");
        assert!(EscapedProse::new("a\nb") == *"a\\nb");
        assert!(EscapedProse::new("a\nb") != *"a\nb");
    }
}

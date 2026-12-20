//! Text that is safe to print because of its type, not because a call site remembered to escape it
//! (#94).
//!
//! Operator configuration reaches the startup output and the logs in many messages, and a newline or
//! a bidirectional override in it could otherwise print lines the gateway never printed (#16). The
//! escaping functions in [`crate::arming`] do the work; the types here decide *where* it happens, so
//! a field that will be printed cannot be filled with text that skipped it.

use std::fmt;

use serde::Deserialize;

use crate::arming::{escape_controls, legible};

/// One value an operator configured — a network id, an asset, a pay-to address — held so that
/// printing it escapes it.
///
/// `Display` renders it with [`legible`]: quoted, every character outside printable ASCII escaped.
/// `Debug` renders it as `Debug for str` would, which escapes every control, line separator and
/// bidirectional formatting character, so a message that already formats it with `{:?}` reads
/// exactly as it did with a `String` field. Either way a newline in it cannot start a line of its
/// own.
///
/// The raw text is reachable only through [`OperatorText::expose`], so a call site that needs it
/// bare — to compare it, or to put it on the wire — says so where a reader can see it.
///
/// Deserializes as a plain JSON string, so a configuration format can hold it directly. It does
/// not serialize: the wire type is [`crate::x402::PaymentRequirements`], reached through
/// [`crate::config::OperatorOffer::into_wire`], and nothing should put operator text on the wire
/// any other way.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(transparent)]
pub struct OperatorText(String);

impl OperatorText {
    /// Hold `text` as operator text. Nothing is escaped or rewritten: escaping happens when it is
    /// printed, and what goes on the wire has to be exactly what the operator wrote.
    pub fn new(text: impl Into<String>) -> Self {
        Self(text.into())
    }

    /// The text exactly as configured, unescaped. For comparing it and for building the wire value;
    /// printing it this way is the hole this type exists to close.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// [`expose`](Self::expose), by value.
    pub fn into_exposed(self) -> String {
        self.0
    }
}

impl fmt::Display for OperatorText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&legible(&self.0))
    }
}

impl fmt::Debug for OperatorText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.0.as_str(), f)
    }
}

/// Compares the configured text, byte for byte.
impl PartialEq<str> for OperatorText {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

/// Compares the configured text, byte for byte.
impl PartialEq<&str> for OperatorText {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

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
    fn operator_text_renders_as_legible_and_as_str_debug() {
        let text = OperatorText::new(HOSTILE);
        assert_eq!(text.to_string(), legible(HOSTILE));
        assert_eq!(format!("{text:?}"), format!("{HOSTILE:?}"));
    }

    /// Every character `can_rewrite_a_line` matches — the set [`escape_controls`] escapes — must
    /// come out escaped both ways, or a `{:?}` message holding operator text could print a line of
    /// its own. Driven by the predicate over every Unicode scalar value, not a list, so it follows
    /// the predicate and catches a toolchain whose `Debug for str` stops escaping one of them.
    /// The zero-width space and BOM are beyond the predicate; checked because they hide in text.
    #[test]
    fn operator_text_escapes_every_line_rewriting_character_either_way() {
        let hidden = ['\u{200B}', '\u{FEFF}'];
        let targets: Vec<char> = (0..=char::MAX as u32)
            .filter_map(char::from_u32)
            .filter(|&c| crate::arming::can_rewrite_a_line(c))
            .chain(hidden)
            .collect();
        // Exactly the predicate's set, so narrowing it cannot quietly shrink this sweep: the 65
        // controls (Unicode Cc, a closed set under Unicode's stability policy), U+2028 and U+2029,
        // and its 12 bidirectional formatting characters.
        assert_eq!(targets.len() - hidden.len(), 65 + 2 + 12, "the predicate's set changed");
        for c in targets {
            let text = OperatorText::new(format!("a{c}b"));
            let (shown, debugged) = (text.to_string(), format!("{text:?}"));
            assert!(!shown.contains(c), "Display let {c:?} through: {shown}");
            assert!(!debugged.contains(c), "Debug let {c:?} through: {debugged}");
        }
    }

    /// The point of `expose`: it is the configured value, which is what the wire must carry.
    #[test]
    fn operator_text_exposes_exactly_what_was_configured() {
        let configured = " eip155:84532\u{2028}\u{202E} ";
        let text = OperatorText::new(configured);
        assert_eq!(text.expose(), configured);
        assert_eq!(text.clone().into_exposed(), configured);
        assert!(text == *configured && text == configured);
        assert!(text != *configured.trim());
    }

    #[test]
    fn operator_text_deserializes_from_a_plain_json_string() {
        let text: OperatorText = serde_json::from_str(r#"" a\u2028b ""#).unwrap();
        assert_eq!(text.expose(), " a\u{2028}b ");
        let err = serde_json::from_str::<OperatorText>("7").unwrap_err().to_string();
        let plain = serde_json::from_str::<String>("7").unwrap_err().to_string();
        assert_eq!(err, plain, "refused exactly as a String field would be");
    }

    #[test]
    fn it_compares_by_the_text_it_prints() {
        assert!(EscapedProse::new("plain") == *"plain");
        assert!(EscapedProse::new("a\nb") == *"a\\nb");
        assert!(EscapedProse::new("a\nb") != *"a\nb");
    }
}

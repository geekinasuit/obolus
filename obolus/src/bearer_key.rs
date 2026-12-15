//! Turning the contents of a key file into a bearer token.
//!
//! An operator hands the gateway a credential by naming a file that holds it, never by putting the
//! credential itself in config or a URL. Whoever reads that file — the backend loader, for now — has
//! the same three things to rule out before the token can go on the wire as
//! `Authorization: Bearer <token>`, and this module is the one place they are decided.
//!
//! Nothing here reads a file or names one: a caller reads the bytes however suits it and reports a
//! [`KeyDefect`] against the file it read. A defect never carries the bytes, so no error built from
//! one can echo a credential.

use axum::http::HeaderValue;

/// What is wrong with a key file's contents. Deliberately carries nothing from the contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyDefect {
    /// Not UTF-8. A bearer token is ASCII text.
    NotText,
    /// Empty, or whitespace only: the file reached the process carrying no token. The usual causes
    /// are a variable that expanded to nothing when the file was written, or a truncated mount.
    Empty,
    /// Not a valid HTTP header value once prefixed with `Bearer ` (a control character, say), so the
    /// header could not be built.
    NotHeaderSafe,
}

/// The bearer token a key file holds, validated as a header value. The surrounding whitespace a key
/// file almost always carries (a trailing newline) is trimmed; a token is not expected to have
/// significant leading or trailing whitespace.
pub(crate) fn bearer_token(bytes: &[u8]) -> Result<String, KeyDefect> {
    let text = std::str::from_utf8(bytes).map_err(|_| KeyDefect::NotText)?;
    let token = text.trim();
    if token.is_empty() {
        return Err(KeyDefect::Empty);
    }
    // Validate exactly the value a sender builds, so an unsendable token is refused where the file
    // is read rather than on every request that tries to send it.
    if HeaderValue::from_str(&format!("Bearer {token}")).is_err() {
        return Err(KeyDefect::NotHeaderSafe);
    }
    Ok(token.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_is_trimmed_of_the_newline_a_key_file_carries() {
        assert_eq!(bearer_token(b"sk-test-abc-123\n"), Ok("sk-test-abc-123".to_string()));
        assert_eq!(bearer_token(b"  sk-test-abc-123\r\n"), Ok("sk-test-abc-123".to_string()));
    }

    #[test]
    fn non_utf8_is_not_text() {
        assert_eq!(bearer_token(b"sk-\xff"), Err(KeyDefect::NotText));
    }

    #[test]
    fn nothing_but_whitespace_is_empty() {
        assert_eq!(bearer_token(b""), Err(KeyDefect::Empty));
        assert_eq!(bearer_token(b"   \n\t"), Err(KeyDefect::Empty));
    }

    #[test]
    fn an_inner_control_character_is_not_header_safe() {
        // An embedded newline survives the trim, and a header cannot carry it.
        assert_eq!(bearer_token(b"sk-abc\ndef"), Err(KeyDefect::NotHeaderSafe));
        assert_eq!(bearer_token(b"sk-abc\x7fdef"), Err(KeyDefect::NotHeaderSafe));
    }
}

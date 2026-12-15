//! The credential a hosted facilitator may require: a bearer token the operator puts in a file.
//!
//! The file is named by `OBOLUS_FACILITATOR_KEY_FILE` and its token is sent as
//! `Authorization: Bearer <token>` on `/verify` and `/settle`; a facilitator that binds each token
//! to one path takes a file per call instead (see [`KeyFiles`]). It is read once at startup, where any
//! problem refuses the launch, and then again before every call, so a separate process can replace
//! it (a minter refreshing a short-lived token, say) without a restart. A re-read that fails —
//! the file missing, empty, or no longer a regular file — does not fail the call: the last token
//! that read cleanly is sent instead, and the failure is logged once until the file reads cleanly
//! again. Failing the call would be worse than a stale key, because `/settle` runs after the
//! upstream has produced the paid answer: failing it throws that work away, uncharged. A file
//! rewritten in place can also be read part-way through, and a
//! token cut short still looks like a token, so it would be sent; replacing the file by renaming a
//! complete one over it is what rules that out.
//!
//! The token is never printed. Errors name the file and what is wrong with it, never anything read
//! from it; the header value is marked sensitive; and no `Debug` here shows it.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use axum::http::HeaderValue;
use tokio::io::AsyncReadExt;

use crate::arming::legible;
use crate::bearer_key::{bearer_token, KeyDefect};

/// The largest key file read. A bearer token, even a signed JWT, is a few hundred bytes; the cap
/// keeps a path pointed at the wrong file from being read whole before every facilitator call.
pub const MAX_KEY_FILE_BYTES: u64 = 16 * 1024;

/// The variable naming a key file sent on both `/verify` and `/settle`.
pub const KEY_FILE_VAR: &str = "OBOLUS_FACILITATOR_KEY_FILE";
/// The variable naming a key file sent on `/verify` only, for a facilitator that binds each token
/// to one path.
pub const VERIFY_KEY_FILE_VAR: &str = "OBOLUS_FACILITATOR_VERIFY_KEY_FILE";
/// The variable naming a key file sent on `/settle` only.
pub const SETTLE_KEY_FILE_VAR: &str = "OBOLUS_FACILITATOR_SETTLE_KEY_FILE";

/// A key file and the variable that named it, so an error about the file can say where it came
/// from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedKeyFile {
    pub var: &'static str,
    pub path: String,
}

/// Which key file is sent on which facilitator call, as the three variables above decide it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyFiles {
    /// No key: neither call carries `Authorization`.
    None,
    /// One file, read as one key and sent on both calls.
    Shared(NamedKeyFile),
    /// A file for each call. One side may be the shared file, standing in for an override that
    /// was not given.
    PerEndpoint { verify: NamedKeyFile, settle: NamedKeyFile },
}

/// A combination of the key-file variables that is refused at startup.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyFilesError {
    /// The variable is set to nothing, which more likely means a missing value than "no key".
    #[error(
        "{0} is set but empty: unset it to send no key, or name the file holding the \
         facilitator's bearer token"
    )]
    Blank(&'static str),
    /// Both overrides are set, so the shared file would be sent on neither call.
    #[error(
        "{KEY_FILE_VAR} is set alongside both {VERIFY_KEY_FILE_VAR} and {SETTLE_KEY_FILE_VAR}, so \
         it would be sent on neither call: unset it, or one of the two"
    )]
    SharedUnused,
    /// One override is set with nothing to cover the other call, which would go out with no key.
    /// Refused rather than allowed: the facilitator would refuse that call on every paid request,
    /// and a refused `/settle` comes after the upstream has produced the answer, which is then
    /// thrown away uncharged.
    #[error(
        "{set} is set but neither {KEY_FILE_VAR} nor {other_var} is, so /{other} would be sent \
         with no key: set one of them"
    )]
    OneCallOnly { set: &'static str, other_var: &'static str, other: &'static str },
}

impl KeyFiles {
    /// Decide from the three variables' values (`None` when unset). An override replaces the
    /// shared file on its own call; both overrides and the shared file together, or one override
    /// with nothing for the other call, are refused.
    pub fn resolve(
        shared: Option<String>,
        verify: Option<String>,
        settle: Option<String>,
    ) -> Result<Self, KeyFilesError> {
        let named = |value: Option<String>, var: &'static str| match value {
            Some(path) if path.trim().is_empty() => Err(KeyFilesError::Blank(var)),
            other => Ok(other.map(|path| NamedKeyFile { var, path })),
        };
        let shared = named(shared, KEY_FILE_VAR)?;
        let verify = named(verify, VERIFY_KEY_FILE_VAR)?;
        let settle = named(settle, SETTLE_KEY_FILE_VAR)?;
        match (shared, verify, settle) {
            (None, None, None) => Ok(Self::None),
            (Some(shared), None, None) => Ok(Self::Shared(shared)),
            (Some(_), Some(_), Some(_)) => Err(KeyFilesError::SharedUnused),
            (None, Some(verify), Some(settle)) => Ok(Self::PerEndpoint { verify, settle }),
            (Some(shared), Some(verify), None) => Ok(Self::PerEndpoint { verify, settle: shared }),
            (Some(shared), None, Some(settle)) => Ok(Self::PerEndpoint { verify: shared, settle }),
            (None, Some(_), None) => Err(KeyFilesError::OneCallOnly {
                set: VERIFY_KEY_FILE_VAR,
                other_var: SETTLE_KEY_FILE_VAR,
                other: "settle",
            }),
            (None, None, Some(_)) => Err(KeyFilesError::OneCallOnly {
                set: SETTLE_KEY_FILE_VAR,
                other_var: VERIFY_KEY_FILE_VAR,
                other: "verify",
            }),
        }
    }
}

/// Why a facilitator key file could not supply a token. Every variant names the file and nothing
/// read from it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FacilitatorKeyError {
    /// The file could not be opened or read. Carries the operating system's reason.
    #[error("could not read facilitator key file {file}: {detail}")]
    Unreadable { file: String, detail: String },
    /// Larger than [`MAX_KEY_FILE_BYTES`].
    #[error(
        "facilitator key file {file} is larger than {MAX_KEY_FILE_BYTES} bytes; it must hold one \
         bearer token"
    )]
    TooLarge { file: String },
    /// Not UTF-8.
    #[error("facilitator key file {file} is not valid UTF-8; a bearer token is ASCII text")]
    NotText { file: String },
    /// Empty, or whitespace only.
    #[error(
        "facilitator key file {file} is empty; it must hold the bearer token sent to the \
         facilitator"
    )]
    Empty { file: String },
    /// Not usable in an HTTP header (a control character, say).
    #[error(
        "facilitator key file {file} holds a value that is not a valid HTTP header; a bearer token \
         is visible ASCII with no control characters"
    )]
    NotHeaderSafe { file: String },
    /// Starts with the `Bearer` scheme and whitespace. The file holds the token alone; the scheme is
    /// added when it is sent, and sending it twice would be refused by the facilitator as a bad
    /// token.
    #[error(
        "facilitator key file {file} starts with the Bearer scheme; it must hold the token alone, \
         since the scheme is added when the header is sent"
    )]
    HasScheme { file: String },
}

/// A facilitator credential read from a file, re-read before every use. See the module doc.
pub struct FacilitatorKey {
    path: PathBuf,
    /// The path as printed in errors and log lines.
    file: String,
    /// The header value last read cleanly from the file.
    current: Mutex<HeaderValue>,
    /// Set while re-reads are failing, so the failure is logged once rather than on every call.
    stale: AtomicBool,
}

// By hand, not derived: nothing that formats this may show the token.
impl std::fmt::Debug for FacilitatorKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // `file` is already quoted and escaped; `format_args!` keeps `Debug` from quoting it twice.
        f.debug_struct("FacilitatorKey")
            .field("file", &format_args!("{}", self.file))
            .finish_non_exhaustive()
    }
}

impl FacilitatorKey {
    /// Read the key file at `path`. Any problem with it is an error here, so a launch with an
    /// unusable key is refused rather than started with one that every call would fail on.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, FacilitatorKeyError> {
        let path = path.as_ref().to_path_buf();
        let file = legible(&path.to_string_lossy());
        let bytes = read_capped(&path).map_err(|e| unreadable(&file, &e))?;
        let current = header_value(&file, &bytes)?;
        Ok(Self { path, file, current: Mutex::new(current), stale: AtomicBool::new(false) })
    }

    /// The `Authorization` value to send now: the file's token if it reads cleanly, else the last
    /// one that did.
    pub(crate) async fn header(&self) -> HeaderValue {
        let fresh = match read_capped_async(&self.path).await {
            Ok(bytes) => header_value(&self.file, &bytes),
            Err(e) => Err(unreadable(&self.file, &e)),
        };
        // A poisoned lock still holds a whole `HeaderValue`: assignment and clone cannot leave it
        // half-written, so the value inside is safe to use.
        let mut current = self.current.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        match fresh {
            Ok(value) => {
                if self.stale.swap(false, Ordering::Relaxed) {
                    eprintln!(
                        "obolus: facilitator key file {} reads cleanly again; sending the token it \
                         holds",
                        self.file
                    );
                }
                *current = value.clone();
                value
            }
            Err(e) => {
                if !self.stale.swap(true, Ordering::Relaxed) {
                    eprintln!(
                        "obolus: {e}; still sending the last token read from it, until it reads \
                         cleanly again"
                    );
                }
                current.clone()
            }
        }
    }
}

/// Refuse anything but a regular file (a symlink to one is followed). Opening a named pipe blocks
/// until something writes to it, which would hang the launch, and a device can read without end.
fn regular_file(metadata: std::fs::Metadata) -> std::io::Result<()> {
    if metadata.is_file() {
        Ok(())
    } else {
        Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a regular file"))
    }
}

fn unreadable(file: &str, e: &std::io::Error) -> FacilitatorKeyError {
    FacilitatorKeyError::Unreadable { file: file.to_string(), detail: e.to_string() }
}

/// The header value for a key file's contents, marked sensitive.
fn header_value(file: &str, bytes: &[u8]) -> Result<HeaderValue, FacilitatorKeyError> {
    let file = file.to_string();
    if bytes.len() as u64 > MAX_KEY_FILE_BYTES {
        return Err(FacilitatorKeyError::TooLarge { file });
    }
    let token = bearer_token(bytes).map_err(|defect| match defect {
        KeyDefect::NotText => FacilitatorKeyError::NotText { file: file.clone() },
        KeyDefect::Empty => FacilitatorKeyError::Empty { file: file.clone() },
        KeyDefect::NotHeaderSafe => FacilitatorKeyError::NotHeaderSafe { file: file.clone() },
    })?;
    let scheme = token.get(..6).is_some_and(|prefix| prefix.eq_ignore_ascii_case("bearer"));
    if scheme && token[6..].starts_with(|c: char| c.is_ascii_whitespace()) {
        return Err(FacilitatorKeyError::HasScheme { file });
    }
    let mut value = HeaderValue::from_str(&format!("Bearer {token}"))
        .map_err(|_| FacilitatorKeyError::NotHeaderSafe { file })?;
    value.set_sensitive(true);
    Ok(value)
}

/// Read at most one byte past the cap, so an oversized file is detected without reading it whole.
fn read_capped(path: &Path) -> std::io::Result<Vec<u8>> {
    regular_file(std::fs::metadata(path)?)?;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?.take(MAX_KEY_FILE_BYTES + 1).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// [`read_capped`] without blocking the runtime.
async fn read_capped_async(path: &Path) -> std::io::Result<Vec<u8>> {
    regular_file(tokio::fs::metadata(path).await?)?;
    let mut bytes = Vec::new();
    tokio::fs::File::open(path).await?.take(MAX_KEY_FILE_BYTES + 1).read_to_end(&mut bytes).await?;
    Ok(bytes)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// An obviously synthetic token, distinctive enough that finding it in any output is a leak.
    pub(crate) const TOKEN: &str = "s3cret-facilitator-token-not-real";

    /// A fresh path for a test's key file. Under Bazel `TEST_TMPDIR` is the runner's per-test
    /// directory; under cargo it falls back to the shared temp dir, so each name is distinct.
    pub(crate) fn key_path(name: &str) -> PathBuf {
        let dir = std::env::var("TEST_TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| std::env::temp_dir());
        dir.join(format!("obolus-facilitator-key-{}-{name}", std::process::id()))
    }

    /// Write `contents` to a fresh key file named for the test and return its path.
    pub(crate) fn key_file(name: &str, contents: &[u8]) -> PathBuf {
        let path = key_path(name);
        std::fs::write(&path, contents).expect("write the key file");
        path
    }

    // --- which file goes on which call ---------------------------------------------------------

    fn file(var: &'static str, path: &str) -> NamedKeyFile {
        NamedKeyFile { var, path: path.to_string() }
    }

    fn resolve(
        shared: Option<&str>,
        verify: Option<&str>,
        settle: Option<&str>,
    ) -> Result<KeyFiles, KeyFilesError> {
        let owned = |v: Option<&str>| v.map(str::to_string);
        KeyFiles::resolve(owned(shared), owned(verify), owned(settle))
    }

    #[test]
    fn key_files_resolve_per_call_with_overrides_replacing_the_shared_file() {
        let (s, v, t) = (Some("shared"), Some("verify"), Some("settle"));
        assert_eq!(resolve(None, None, None), Ok(KeyFiles::None));
        assert_eq!(resolve(s, None, None), Ok(KeyFiles::Shared(file(KEY_FILE_VAR, "shared"))));
        assert_eq!(
            resolve(None, v, t),
            Ok(KeyFiles::PerEndpoint {
                verify: file(VERIFY_KEY_FILE_VAR, "verify"),
                settle: file(SETTLE_KEY_FILE_VAR, "settle"),
            })
        );
        assert_eq!(
            resolve(s, v, None),
            Ok(KeyFiles::PerEndpoint {
                verify: file(VERIFY_KEY_FILE_VAR, "verify"),
                settle: file(KEY_FILE_VAR, "shared"),
            })
        );
        assert_eq!(
            resolve(s, None, t),
            Ok(KeyFiles::PerEndpoint {
                verify: file(KEY_FILE_VAR, "shared"),
                settle: file(SETTLE_KEY_FILE_VAR, "settle"),
            })
        );
    }

    #[test]
    fn key_file_combinations_that_would_send_a_file_nowhere_or_a_call_keyless_are_refused() {
        let (s, v, t) = (Some("shared"), Some("verify"), Some("settle"));
        assert_eq!(resolve(s, v, t), Err(KeyFilesError::SharedUnused));
        let verify_only = resolve(None, v, None).unwrap_err();
        assert!(matches!(verify_only, KeyFilesError::OneCallOnly { other: "settle", .. }));
        assert!(verify_only.to_string().contains("/settle would be sent with no key"), "{verify_only}");
        let settle_only = resolve(None, None, t).unwrap_err();
        assert!(matches!(settle_only, KeyFilesError::OneCallOnly { other: "verify", .. }));
        for (var, err) in [
            (KEY_FILE_VAR, resolve(Some(" "), None, None)),
            (VERIFY_KEY_FILE_VAR, resolve(s, Some(""), None)),
            (SETTLE_KEY_FILE_VAR, resolve(s, None, Some("\t"))),
        ] {
            assert_eq!(err, Err(KeyFilesError::Blank(var)));
        }
    }

    fn refusal(name: &str, contents: &[u8]) -> FacilitatorKeyError {
        let path = key_file(name, contents);
        let err = FacilitatorKey::load(&path).unwrap_err();
        let message = err.to_string();
        assert!(message.contains(name), "the refusal names the file: {message}");
        assert!(!message.contains("s3cret"), "the refusal echoes the file: {message}");
        err
    }

    #[tokio::test]
    async fn a_key_file_is_sent_as_a_sensitive_bearer_header() {
        let key = FacilitatorKey::load(key_file("sent", format!("{TOKEN}\n").as_bytes())).unwrap();
        let value = key.header().await;
        assert_eq!(value, format!("Bearer {TOKEN}").as_str());
        assert!(value.is_sensitive());
    }

    #[test]
    fn each_unusable_key_file_is_refused_without_echoing_it() {
        assert!(matches!(refusal("empty", b" \n"), FacilitatorKeyError::Empty { .. }));
        assert!(matches!(refusal("not-text", b"s3cret\xff"), FacilitatorKeyError::NotText { .. }));
        assert!(matches!(
            refusal("control", b"s3cret\nsecond-line"),
            FacilitatorKeyError::NotHeaderSafe { .. }
        ));
        assert!(matches!(
            refusal("scheme", b"Bearer s3cret-token"),
            FacilitatorKeyError::HasScheme { .. }
        ));
        assert!(matches!(
            refusal("scheme-lower", b"bearer s3cret-token"),
            FacilitatorKeyError::HasScheme { .. }
        ));
        assert!(matches!(
            refusal("scheme-tab", b"Bearer\ts3cret-token"),
            FacilitatorKeyError::HasScheme { .. }
        ));
        let oversized = vec![b's'; MAX_KEY_FILE_BYTES as usize + 1];
        assert!(matches!(refusal("oversized", &oversized), FacilitatorKeyError::TooLarge { .. }));
    }

    #[test]
    fn a_missing_key_file_is_refused_by_name() {
        let path = key_path("missing");
        let _ = std::fs::remove_file(&path);
        let err = FacilitatorKey::load(&path).unwrap_err();
        assert!(matches!(err, FacilitatorKeyError::Unreadable { .. }), "{err:?}");
        assert!(err.to_string().contains("missing"), "{err}");
    }

    #[test]
    fn a_path_that_is_not_a_regular_file_is_refused_before_it_is_opened() {
        // A device opens and reads (here, as empty); a named pipe would block the open itself.
        // Both are refused on what they are, before anything is read.
        let err = FacilitatorKey::load("/dev/null").unwrap_err();
        assert!(matches!(err, FacilitatorKeyError::Unreadable { .. }), "{err:?}");
        assert!(err.to_string().contains("not a regular file"), "{err}");
    }

    #[tokio::test]
    async fn a_key_file_replaced_by_something_else_keeps_the_last_good_token() {
        let path = key_file("replaced-by-dir", b"good-token");
        let key = FacilitatorKey::load(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert_eq!(key.header().await, "Bearer good-token");
        assert!(key.stale.load(Ordering::Relaxed));
        std::fs::remove_dir(&path).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_key_file_replaced_by_a_named_pipe_is_not_opened_on_a_re_read() {
        // Opening a pipe with no writer blocks; the re-read must refuse it on what it is instead.
        let path = key_file("replaced-by-fifo", b"good-token");
        let key = FacilitatorKey::load(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let made = std::process::Command::new("mkfifo").arg(&path).status().unwrap();
        assert!(made.success());
        let sent = tokio::time::timeout(std::time::Duration::from_secs(2), key.header()).await;
        if sent.is_err() {
            // A reader is stuck opening the pipe; opening its other end releases it, so the
            // runtime can shut down and the test fails rather than hangs.
            drop(std::fs::OpenOptions::new().write(true).open(&path));
        }
        std::fs::remove_file(&path).unwrap();
        assert_eq!(sent.expect("the re-read blocked on the pipe"), "Bearer good-token");
        assert!(key.stale.load(Ordering::Relaxed));
    }

    #[test]
    fn a_token_that_merely_starts_with_the_letters_is_kept() {
        // Only the scheme followed by whitespace is refused; a token is free to begin "bearer".
        let key = FacilitatorKey::load(key_file("bearerish", b"bearerish-token")).unwrap();
        assert_eq!(*key.current.lock().unwrap(), "Bearer bearerish-token");
    }

    #[tokio::test]
    async fn a_replaced_key_file_is_read_on_the_next_use() {
        let path = key_file("replaced", b"first-token");
        let key = FacilitatorKey::load(&path).unwrap();
        assert_eq!(key.header().await, "Bearer first-token");
        std::fs::write(&path, b"second-token\n").unwrap();
        assert_eq!(key.header().await, "Bearer second-token");
    }

    #[tokio::test]
    async fn an_unusable_rewrite_keeps_the_last_good_token_until_the_file_recovers() {
        let path = key_file("recovers", b"good-token");
        let key = FacilitatorKey::load(&path).unwrap();

        // Caught mid-rewrite: emptied, then gone.
        std::fs::write(&path, b"").unwrap();
        assert_eq!(key.header().await, "Bearer good-token");
        assert!(key.stale.load(Ordering::Relaxed));
        std::fs::remove_file(&path).unwrap();
        assert_eq!(key.header().await, "Bearer good-token");

        std::fs::write(&path, b"fresh-token").unwrap();
        assert_eq!(key.header().await, "Bearer fresh-token");
        assert!(!key.stale.load(Ordering::Relaxed));
    }

    #[test]
    fn debug_shows_the_file_and_not_the_token() {
        let key = FacilitatorKey::load(key_file("debug", TOKEN.as_bytes())).unwrap();
        let shown = format!("{key:?}");
        assert!(shown.contains("debug"), "{shown}");
        assert!(!shown.contains(TOKEN), "{shown}");
    }
}

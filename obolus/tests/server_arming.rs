//! `main`'s own behaviour exercised through the real `obolus` binary — the arming guard
//! and the bearer-token path's configuration and wiring (#33).
//!
//! # Why this exists as an exec test
//!
//! `arming.rs`'s unit tests call [`check_arming`] directly, and every teeth-measurement taken on
//! them mutated `arming.rs`. That proves the *function* and says nothing about the *call site* —
//! and the call site is where this guard can actually be defeated. `src/main.rs` is excluded from
//! the `obolus` library glob and is compiled by no other test target, so nothing else covers it:
//! arming every advertised id unconditionally, or placing the guard below the banner block, both
//! compile and leave the library suite fully green. (Moving it below `Gateway::new` no longer
//! does: the constructor takes the guard's witness type, so that ordering is the compiler's to
//! hold. What is advertised *before* the constructor — the banner — is still this file's.)
//!
//! So these tests run the shipped binary and read its behaviour off stderr and its exit status.
//! That is the only vantage point from which "the guard runs, and runs *before* the gateway
//! advertises anything" is a checkable claim rather than an assertion in a comment.
//!
//! # Why it terminates
//!
//! A gateway that passes its startup checks serves forever, which would hang a test. So the
//! harness holds a loopback port open and hands that address to the child: every startup check
//! and every banner runs to completion, then `tokio::net::TcpListener::bind` fails EADDRINUSE and
//! the process exits. Termination is therefore a property of the *last* line of startup, which
//! means anything printed before it is observable — including, deliberately, the lines a refused
//! configuration must NOT print.
//!
//! # Why it is hermetic
//!
//! Nothing here dials anything. `DelegatedFacilitator::new` and `OllamaUpstream::new` only parse
//! and validate their URLs — the hyper client is lazy and connects on first request, which never
//! happens because the process dies at bind. The facilitator URL below points at a discard port
//! that is never contacted.

use std::net::TcpListener;
use std::process::Command;

/// The prefix every variable `main` reads shares. Every inherited variable carrying it is cleared
/// before each run — by sweep, not by a hand-maintained list.
///
/// Cleared rather than `env_clear()`d: wiping the whole environment would also drop the loader
/// variables a Bazel-built binary may need on macOS. What has to be deterministic is Obolus's own
/// configuration, and an ambient `OBOLUS_ALLOW_MAINNET` leaking in from a developer's shell is
/// exactly the contamination that would turn the refusal tests green for the wrong reason.
///
/// A sweep rather than a hand-list, because a hand-list drifts silently and in the *unsafe*
/// direction: a variable added to `main` but not to the list stays inherited.
const OBOLUS_PREFIX: &str = "OBOLUS_";

/// The variables `main` reads today. Documentation and a drift alarm, **not** the clearing
/// mechanism — [`OBOLUS_PREFIX`] does the clearing, so this list going stale is harmless to
/// determinism. Held honest by `every_documented_variable_is_covered_by_the_prefix_sweep`.
const OBOLUS_VARS: &[&str] = &[
    "OBOLUS_ADDR",
    "OBOLUS_FACILITATOR_URL",
    "OBOLUS_FACILITATOR_KEY_FILE",
    "OBOLUS_FACILITATOR_VERIFY_KEY_FILE",
    "OBOLUS_FACILITATOR_SETTLE_KEY_FILE",
    "OBOLUS_MAX_TIMEOUT_SECS",
    "OBOLUS_UPSTREAM_URL",
    "OBOLUS_UPSTREAM_HEAD_TIMEOUT_SECS",
    "OBOLUS_MAX_OUTPUT_TOKENS",
    "OBOLUS_BACKENDS_FILE",
    "OBOLUS_RESOURCE",
    "OBOLUS_DESCRIPTION",
    "OBOLUS_OMIT_DESCRIPTION",
    "OBOLUS_ACCEPTS",
    "OBOLUS_NETWORK",
    "OBOLUS_PRICE",
    "OBOLUS_PAY_TO",
    "OBOLUS_ASSET",
    "OBOLUS_EXTRA",
    "OBOLUS_PRICING",
    "OBOLUS_UPSTREAM_COST",
    "OBOLUS_MARGIN_BPS",
    "OBOLUS_MODEL_RATES",
    "OBOLUS_ALLOW_MAINNET",
    "OBOLUS_TOKEN_PUBKEY_FILE",
    "OBOLUS_TOKEN_KEYS",
    "OBOLUS_TOKEN_ISSUER",
    "OBOLUS_TOKEN_AUDIENCE",
    "OBOLUS_TELEMETRY",
];

/// Base mainnet — a real chain id, on no testnet allowlist. The point of the guard.
///
/// # `MAINNET` is a strict prefix of [`TESTNET`]
///
/// `"eip155:84532".contains("eip155:8453")` is `true` — the mainnet id is the testnet id minus its
/// last character. Any needle written bare against either of these is therefore satisfied by a
/// message naming the *other*, and `ACCEPTS_MAINNET_HIDDEN_AMONG_TESTNETS` puts both in one fixture.
///
/// Assert the **quoted** form — `format!("\"{MAINNET}\"")` — whenever the claim is "the message
/// names this id". Every offender in a refusal, and every network in the MAINNET ARMED banner, is
/// rendered through `arming::legible`, which quotes; the closing quote is what breaks the prefix
/// relation.
const MAINNET: &str = "eip155:8453";

/// Base Sepolia — the testnet Obolus actually expects to run on. See [`MAINNET`] on the prefix
/// relation between the two and what it means for any needle built from them.
const TESTNET: &str = "eip155:84532";

/// The line `main` prints immediately after the guard returns and before anything else — so its
/// presence is the observable boundary between "refused during startup" and "got past startup".
///
/// This is the discriminator these tests actually run on, because the child's *exit status* cannot
/// be one. The harness deliberately occupies the child's port so that `bind` — the last statement
/// of startup — always fails; that is what makes every banner observable, and it also means every
/// run in this file exits non-zero whether it refused or booted. An `assert!(!run.exited_ok)` here
/// would be true by construction and would keep passing if the guard were deleted outright.
///
/// # Why `starting on` and not `listening on`
///
/// This harness *depends* on `bind` failing, so `main`'s honest post-bind `listening on` line is
/// unobservable here by construction. Repointing at it would leave the
/// `must_have_got_past_startup` calls failing loudly — but
/// [`Run::must_have_refused_during_startup`] would become **always-true and silent**, because a
/// needle that is never printed is never found.
///
/// So the boundary this probes is "the guard let this through", not "a socket exists". Do not
/// repoint it at the post-bind line, and do not repoint it at `advertising` either: that needle is
/// already the independent claim in `a_refusal_never_advertises_anything_first`'s `must_not_say`,
/// and collapsing them would merge two distinct assertions into one.
const PAST_STARTUP: &str = "starting on";

/// Every line `main` prints is prefixed; every `anyhow` bail is prefixed by the runtime. One of the
/// two must appear or the child never got as far as running `main` at all.
const STARTUP_LINE: &str = "obolus: ";
const BAILED: &str = "Error:";

/// The facilitator URL the missing-variable refusal recommends. One needle shared by that test and
/// the one that boots with it, so the refusal cannot drift back to recommending a URL the binary
/// then refuses, which is how #35 was found.
const TESTNET_FACILITATOR: &str = "https://x402.org/facilitator";

/// The x402-short-name diagnosis clause's lead-in, asserted both present and absent below. One
/// constant on purpose: a `must_not_say` written against a stale literal is satisfied by wording
/// drift exactly as happily as by correct behaviour, so the two directions have to share a needle
/// or the negative rots silently while the positive keeps it honest.
const SHORT_NAME_CLAUSE: &str = "Not a CAIP-2 identifier";

/// Lead-in of the refusal for an arming value that names something the gateway cannot arm — an id
/// it does not advertise, or one already on the allowlist (#28). Arming names its target, so a
/// value that names the wrong thing is a configuration error, never a no-op: the old `=1` form's
/// "set but changed nothing" advisory is what this replaces.
const CANNOT_ARM: &str = "cannot arm";

/// Lead-in of the refusal for the retired boolean form `OBOLUS_ALLOW_MAINNET=1`. Retired rather
/// than kept as an "arm everything" escape hatch: a process-wide yes is what made the flag reusable
/// as a general way past the guard instead of a statement about one deployment (#28).
const RETIRED_FORM: &str = "no longer arms";

/// The refusal's closing steer away from `OBOLUS_ALLOW_MAINNET`. The LEAD-IN only, deliberately:
/// this guard's real protection is the operator not reaching for the flag, so what must be pinned is
/// that the steer is present at all — not the reason it happens to give today.
const ARMING_WONT_HELP: &str = "Arming helps none of the values named above";

/// The all-clear posture line's **distinctive claim** — never the phrase `testnet-by-construction`.
///
/// The obvious needle for "the all-clear did not print" is `testnet-by-construction`, and it is a
/// **needle collision**: the UNCONFIGURED NETWORK message contains the words *"NOT
/// testnet-by-construction"*, so on any fixture where both could appear the negative assertion fails
/// against the message that proves it right.
///
/// Same shape as the [`MAINNET`]/[`TESTNET`] prefix relation and [`ADVERTISEMENT_LINE`]: a needle
/// that is a substring of the text whose absence it checks. One shared constant so no test picks a
/// colliding one by hand again.
const ALL_CLEAR_CLAIM: &str = "every advertised network is on the pinned testnet allowlist";

/// The distinctive fragment of `main`'s advertisement line, `"obolus: advertising N payment
/// option(s):"` — the line `a_refusal_never_advertises_anything_first` checks the *absence* of.
///
/// Not the bare word `advertising`, which also appears in `diagnose`'s placeholder clause and in the
/// MAINNET ARMED banner — a negative assertion against it would be *satisfied by unrelated text*
/// rather than by the property under test. `payment option(s)` appears in this one line and nowhere
/// else; the ARMED banner counts `network(s) NOT`.
const ADVERTISEMENT_LINE: &str = "payment option(s)";

/// The token domain an EVM option must advertise — synthetic, like every value here. Passed as
/// `OBOLUS_EXTRA` by each single-chain run on an `eip155:` network, and carried by each EVM
/// `OBOLUS_ACCEPTS` entry below, so those runs reach the refusal they are about rather than the one
/// for a missing domain.
const EVM_EXTRA: &str = r#"{"name":"TEST-TOKEN-NOT-REAL","version":"1"}"#;

/// `OBOLUS_ACCEPTS` fixtures. Obviously-synthetic asset and pay-to values, never real or
/// partially-real addresses — these are payment-path fixtures and a plausible-looking address in
/// one is a hazard, not a convenience.
const ACCEPTS_ONE_TESTNET: &str = r#"[
    {"extra":{"name":"TEST-TOKEN-NOT-REAL","version":"1"},"network":"eip155:84532","asset":"0xTEST-ASSET-ADDRESS-NOT-REAL",
     "payTo":"0xTEST-PAY-TO-ADDRESS-NOT-REAL","amount":"1000"}
]"#;

/// Two entries sharing one network — the misconfiguration `Gateway::new` refuses: obolus advertises
/// at most one option per `(scheme, network)` until #76 decides whether more are wanted.
///
/// The two assets differ deliberately. Entries identical in every field would also be refused, but
/// by a check that could be comparing whole entries; the claim is that the pair is refused on
/// `(scheme, network)` alone, *despite* naming different assets.
const ACCEPTS_DUPLICATE_NETWORK: &str = r#"[
    {"extra":{"name":"TEST-TOKEN-NOT-REAL","version":"1"},"network":"eip155:84532","asset":"0xTEST-ASSET-ADDRESS-NOT-REAL",
     "payTo":"0xTEST-PAY-TO-ADDRESS-NOT-REAL","amount":"1000"},
    {"extra":{"name":"TEST-TOKEN-NOT-REAL","version":"1"},"network":"eip155:84532","asset":"0xSECOND-TEST-ASSET-ADDRESS-NOT-REAL",
     "payTo":"0xTEST-PAY-TO-ADDRESS-NOT-REAL","amount":"1000"}
]"#;

/// A perfectly good Base Sepolia entry *plus* one naming the built-in placeholder. The only way an
/// operator reaches `UNCONFIGURED NETWORK`'s third enumerated state.
const ACCEPTS_TESTNET_PLUS_PLACEHOLDER: &str = r#"[
    {"extra":{"name":"TEST-TOKEN-NOT-REAL","version":"1"},"network":"eip155:84532","asset":"0xTEST-ASSET-ADDRESS-NOT-REAL",
     "payTo":"0xTEST-PAY-TO-ADDRESS-NOT-REAL","amount":"1000"},
    {"network":"test-network-not-a-real-caip2","asset":"0xTEST-ASSET-ADDRESS-NOT-REAL",
     "payTo":"0xTEST-PAY-TO-ADDRESS-NOT-REAL","amount":"1000"}
]"#;

/// Base mainnet hidden between two genuine testnets — the configuration the ticket's Definition of
/// Done names, and one only `OBOLUS_ACCEPTS` can express.
const ACCEPTS_MAINNET_HIDDEN_AMONG_TESTNETS: &str = r#"[
    {"extra":{"name":"TEST-TOKEN-NOT-REAL","version":"1"},"network":"eip155:84532","asset":"0xTEST-ASSET-ADDRESS-NOT-REAL",
     "payTo":"0xTEST-PAY-TO-ADDRESS-NOT-REAL","amount":"1000"},
    {"extra":{"name":"TEST-TOKEN-NOT-REAL","version":"1"},"network":"eip155:8453","asset":"0xTEST-ASSET-ADDRESS-NOT-REAL",
     "payTo":"0xTEST-PAY-TO-ADDRESS-NOT-REAL","amount":"1000"},
    {"network":"solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1","asset":"0xTEST-ASSET-ADDRESS-NOT-REAL",
     "payTo":"0xTEST-PAY-TO-ADDRESS-NOT-REAL","amount":"1000"}
]"#;

/// A genuine Base mainnet entry — exactly what `OBOLUS_ALLOW_MAINNET` exists for — *plus*
/// `base-sepolia`, the x402 short name the README documents as copyable straight out of x402's own
/// v1 spec payloads. Two entries about which Obolus knows *different amounts*: it can say nothing
/// specific about the first beyond "not on the allowlist", and can say of the second that it is not
/// a CAIP-2 id and so could never have matched.
///
/// **Diagnosable is not un-payable.** `Gateway::accepted_for` is byte-exact against the *advertised*
/// option set, which is where `base-sepolia` lives — so it is advertised, matchable and settleable
/// (`gateway::tests::an_id_the_arming_guard_cannot_prove_is_still_payable`). This fixture is about
/// what Obolus can *diagnose*, never about what a client can pay.
///
/// The gap it closes is a *distribution* gap rather than a missing assertion: every armed test before
/// it used a bare `eip155:8453` or `eip155:84532`, both values on which the banner's "Obolus cannot
/// tell which" disclaimer happens to be true. The armed suite was in-distribution with the very
/// assumption it would have had to falsify.
const ACCEPTS_MAINNET_PLUS_DEAD_SHORT_NAME: &str = r#"[
    {"extra":{"name":"TEST-TOKEN-NOT-REAL","version":"1"},"network":"eip155:8453","asset":"0xTEST-ASSET-ADDRESS-NOT-REAL",
     "payTo":"0xTEST-PAY-TO-ADDRESS-NOT-REAL","amount":"1000"},
    {"network":"base-sepolia","asset":"0xTEST-ASSET-ADDRESS-NOT-REAL",
     "payTo":"0xTEST-PAY-TO-ADDRESS-NOT-REAL","amount":"1000"}
]"#;

/// Two x402 short names and nothing else — so every unproven value is diagnosable and the residue
/// `diagnose` cannot account for is **empty**. The third armed state; the other two are
/// all-unexplained (bare mainnets) and mixed (the fixture above).
///
/// Both are real x402 short names rather than invented ones, because the defect this guards is an
/// operator copying identifiers out of x402's own v1 payloads — an invented pair would test the
/// branch while misrepresenting how anyone reaches it.
const ACCEPTS_TWO_SHORT_NAMES: &str = r#"[
    {"network":"base-sepolia","asset":"0xTEST-ASSET-ADDRESS-NOT-REAL",
     "payTo":"0xTEST-PAY-TO-ADDRESS-NOT-REAL","amount":"1000"},
    {"network":"polygon-amoy","asset":"0xTEST-ASSET-ADDRESS-NOT-REAL",
     "payTo":"0xTEST-PAY-TO-ADDRESS-NOT-REAL","amount":"1000"}
]"#;

/// A genuine mainnet *and* Obolus's own placeholder in one array.
///
/// The interesting property is that these two land on **opposite sides** of the arming check:
/// `is_provably_testnet` admits the placeholder through a clause of its own, so only the mainnet
/// becomes "unproven". That is exactly why the placeholder report went missing on this branch — the
/// value that needs reporting is invisible to the predicate that chose the branch.
const ACCEPTS_MAINNET_PLUS_PLACEHOLDER: &str = r#"[
    {"extra":{"name":"TEST-TOKEN-NOT-REAL","version":"1"},"network":"eip155:8453","asset":"0xTEST-ASSET-ADDRESS-NOT-REAL",
     "payTo":"0xTEST-PAY-TO-ADDRESS-NOT-REAL","amount":"1000"},
    {"network":"test-network-not-a-real-caip2","asset":"0xTEST-ASSET-ADDRESS-NOT-REAL",
     "payTo":"0xTEST-PAY-TO-ADDRESS-NOT-REAL","amount":"1000"}
]"#;

/// The bearer-token path's startup line (#33). Asserted present by the positive case below and
/// absent by every token refusal, so — as with [`SHORT_NAME_CLAUSE`] — the two directions share one
/// needle and the negatives cannot rot into always-true while the positive keeps this honest.
///
/// The claim it carries is **wiring**, not wording. `main` derives this line from
/// `Access::token_path()`, so it can only print for an access surface that actually holds a
/// verifier — which is why its presence is evidence that the verifier reached the router. Nothing
/// else here can be: `src/main.rs` is compiled by no test target, the library tests build routers
/// directly, and dropping the verifier at the wiring site turns the whole feature off with every one
/// of those tests still green.
const TOKEN_ENABLED: &str = "bearer-token access ENABLED";

/// An Ed25519 SubjectPublicKeyInfo PEM built from 32 obviously-synthetic bytes (`01..20`).
///
/// A **public** key, so nothing here is a credential, and one nobody holds the private half of —
/// it was never generated from a keypair. That is sufficient for what these tests observe: the
/// startup path parses the SPKI and builds a verifier, and no token is ever presented to this
/// binary (the harness holds its port, so it never serves a request). Signature behaviour against
/// real keypairs is `access.rs`'s `signature_tests`, which generate throwaway keys at run time.
///
/// Written this way rather than generating a key here to keep `server_arming_test` std-only — see
/// BUILD.bazel. The 12-byte prefix is the fixed Ed25519 SPKI header of RFC 8410 §4.
const SYNTHETIC_PUBKEY_PEM: &str = "-----BEGIN PUBLIC KEY-----\n\
     MCowBQYDK2VwAyEAAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=\n\
     -----END PUBLIC KEY-----\n";

/// A **second** synthetic public key, for the tests that arm a set of more than one.
///
/// Same construction as [`SYNTHETIC_PUBKEY_PEM`] over the next 32 counting bytes (`0x21..=0x40`)
/// instead of the first. Distinctness is load-bearing rather than tidy: `with_keys` refuses to arm
/// the same material twice, so a two-entry set built from one key is not a two-key set at all, and
/// a banner test fed one would be asserting the exact lie the banner exists to rule out.
const SECOND_SYNTHETIC_PUBKEY_PEM: &str = "-----BEGIN PUBLIC KEY-----\n\
     MCowBQYDK2VwAyEAISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0A=\n\
     -----END PUBLIC KEY-----\n";

/// The banner's *unconditional* disclaimer lead-in, asserted **absent** by the armed-diagnosis test:
/// when Obolus can name a defect, this flat form is false. A constant rather than an inline literal
/// for the same reason as `SHORT_NAME_CLAUSE` — a negative needle typed inline rots into a silent
/// always-pass the moment the wording moves.
const FLAT_DISCLAIMER: &str = "Each is a mainnet, a typo, or a testnet added to x402 after this build";

struct Run {
    stderr: String,
}

impl Run {
    fn says(&self, needle: &str) -> bool {
        self.stderr.contains(needle)
    }

    /// Assert on the whole captured stderr, and print it when the assertion fails — a bare
    /// `assert!(run.says(..))` on a startup banner gives no clue which of the branches ran.
    fn must_say(&self, needle: &str) {
        assert!(self.says(needle), "expected stderr to contain {needle:?}; got:\n{}", self.stderr);
    }

    fn must_not_say(&self, needle: &str) {
        assert!(
            !self.says(needle),
            "expected stderr NOT to contain {needle:?}; got:\n{}",
            self.stderr
        );
    }

    /// The single diagnosis bullet whose text contains `clause`. Panics if there is not exactly one.
    ///
    /// A plain `stderr.contains(..)` cannot express *which* bullet a value appears in — and "which
    /// bullet" is the entire content of a per-kind diagnosis. Asserting that `SHORT_NAME_CLAUSE` is
    /// present and `"base-sepolia"` is present is equally satisfied by a regression that listed
    /// **every** offender under the short-name clause, which is the flattening the grouped design
    /// exists to prevent.
    ///
    /// Bullets are `\n  · ` separated by `arming::diagnose`; the last one runs to the end of the
    /// banner line, so splitting on the separator and taking the matching segment is exact.
    fn bullet_containing(&self, clause: &str) -> String {
        let matches: Vec<&str> =
            self.stderr.split("\n  · ").filter(|bullet| bullet.contains(clause)).collect();
        assert_eq!(
            matches.len(),
            1,
            "expected exactly one diagnosis bullet containing {clause:?}, found {}; got:\n{}",
            matches.len(),
            self.stderr
        );
        matches[0].to_string()
    }

    /// `clause`'s bullet names `named` and does **not** name `not_named`.
    ///
    /// The negative half is the discriminating one: without it, a diagnosis that swept both
    /// offenders into one clause passes. Assert both in one call so a future test cannot take the
    /// positive and quietly drop the negative.
    fn clause_names_only(&self, clause: &str, named: &str, not_named: &str) {
        let bullet = self.bullet_containing(clause);
        assert!(
            bullet.contains(named),
            "the {clause:?} bullet should name {named:?}; bullet was:\n{bullet}"
        );
        assert!(
            !bullet.contains(not_named),
            "the {clause:?} bullet must NOT name {not_named:?} — that value is not this kind of \
             defect, and sweeping it in is the flattening this grouping exists to prevent; bullet \
             was:\n{bullet}"
        );
    }

    /// The guard fired: the process never reached `bind`.
    fn must_have_refused_during_startup(&self) {
        self.must_not_say(PAST_STARTUP);
    }

    /// The guard let this configuration through: the process reached `bind` (and then failed on the
    /// port this harness is holding, which is how it terminated at all).
    fn must_have_got_past_startup(&self) {
        self.must_say(PAST_STARTUP);
    }

    /// A token-path guard fired: the binary bailed for the stated reason, before it printed any
    /// posture line, and announced no token path.
    ///
    /// The absence of every [`STARTUP_LINE`]-prefixed line is the ordering claim `main` makes for
    /// the token block (#42): a token refusal lands before the banner, like every other
    /// configuration refusal, so the refusal is the only thing the operator reads. Checked for the
    /// prefix rather than for chosen banner lines, so a posture line printed early is caught whichever
    /// line it is. `main` prints nothing with that prefix before the banner, so a run that refused in
    /// time has none. [`TOKEN_ENABLED`]'s absence is the separate claim that nothing said a token
    /// path exists.
    fn must_have_refused_the_token_path(&self, because: &str) {
        self.must_say(BAILED);
        self.must_say(because);
        self.must_have_refused_during_startup();
        self.must_have_printed_no_startup_line();
        self.must_not_say(TOKEN_ENABLED);
    }

    /// No line of stderr carries `main`'s [`STARTUP_LINE`] prefix: the process refused before it
    /// printed any part of the banner.
    fn must_have_printed_no_startup_line(&self) {
        assert!(
            !self.stderr.lines().any(|line| line.starts_with(STARTUP_LINE)),
            "expected no {STARTUP_LINE:?} line before the refusal; got:\n{}",
            self.stderr
        );
    }
}

/// Write a fixture file for the child to read and hand back its path.
///
/// Under Bazel `TEST_TMPDIR` is the per-test scratch directory that the runner owns and cleans up.
/// Cargo has no equivalent, so a cargo run falls back to `temp_dir()` — shared, and not cleaned up
/// for us, which is why every caller passes a distinct name.
fn temp_file(name: &str, contents: &str) -> String {
    let dir = std::env::var("TEST_TMPDIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir());
    let path = dir.join(name);
    std::fs::write(&path, contents).expect("write the fixture file");
    path.to_string_lossy().into_owned()
}

/// Run the real server binary to completion with `vars` applied over a fixed, valid baseline.
fn run(vars: &[(&str, &str)]) -> Run {
    run_without(&[], vars)
}

/// [`run`], then with `remove` taken back out of the environment — for the refusals only a
/// variable's *absence* can reach, which the baseline otherwise forecloses by supplying every
/// required one. Removal is applied last, so a name in both `vars` and `remove` ends up absent.
fn run_without(remove: &[&str], vars: &[(&str, &str)]) -> Run {
    let vars: Vec<(&str, &std::ffi::OsStr)> =
        vars.iter().map(|(key, value)| (*key, std::ffi::OsStr::new(value))).collect();
    run_os(remove, &vars)
}

/// [`run`] for values a `&str` cannot express — which is exactly one shape, a non-UTF-8 value,
/// and exactly one test needs it.
/// The `obolus` binary under test.
///
/// Both halves of the dual build, because both are supposed to pass. Bazel passes the path through
/// the rule's `env`; cargo sets `CARGO_BIN_EXE_<bin>` at compile time. `option_env!` rather than
/// `env!` because the latter is a compile error under Bazel, where cargo's variable does not exist.
/// The explicit variable wins where both are available, so pointing this suite at some other build
/// of the binary stays possible.
fn server_bin() -> String {
    std::env::var("OBOLUS_SERVER_BIN")
        .ok()
        .or_else(|| option_env!("CARGO_BIN_EXE_obolus").map(str::to_string))
        .expect(
            "no obolus server binary to run: OBOLUS_SERVER_BIN is unset (Bazel sets it from the \
             rule's env — see BUILD.bazel) and this was not built by cargo either",
        )
}

fn run_os(remove: &[&str], vars: &[(&str, &std::ffi::OsStr)]) -> Run {
    let bin = server_bin();

    // Occupy a loopback port and hand it to the child so that bind — the last statement of
    // startup — always fails. See the module docs.
    let occupied = TcpListener::bind("127.0.0.1:0").expect("occupy a loopback port");
    let addr = occupied.local_addr().expect("read back the occupied port");

    let mut cmd = Command::new(&bin);
    for (key, _) in std::env::vars() {
        if key.starts_with(OBOLUS_PREFIX) {
            cmd.env_remove(key);
        }
    }
    cmd.env("OBOLUS_ADDR", addr.to_string());
    // Required, never dialed: port 9 is discard, and startup only parses this URL.
    cmd.env("OBOLUS_FACILITATOR_URL", "http://127.0.0.1:9/facilitator");
    for (key, value) in vars {
        cmd.env(key, value);
    }
    for key in remove {
        cmd.env_remove(key);
    }

    let output = cmd.output().expect("run the server binary");
    // Explicit, so the listener's lifetime is obviously the child's lifetime and not an artefact
    // of where this function happens to end.
    drop(occupied);

    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    // Forecloses the vacuous pass for every test in this file at once. Most assertions here are
    // `must_not_say`, and a child that produced no output at all — wrong binary path, a crash
    // before the first `eprintln!`, stderr not captured — satisfies all of them. Every reachable
    // path through `main` prints at least one line, so empty stderr means the test observed
    // nothing, not that the property held.
    assert!(
        !stderr.trim().is_empty(),
        "the server binary produced no stderr; every assertion below would pass vacuously"
    );
    // Non-empty is necessary but weak — every path prints *something*, so on its own that check is
    // close to always-true. What it cannot distinguish is "the child ran `main` and refused" from
    // "the child never reached `main`": a bad runfiles path, a dyld failure, a panic in a static
    // initialiser. All three produce stderr, none of it recognisable, and all of it satisfies every
    // `must_not_say` in this file.
    assert!(
        stderr.contains(STARTUP_LINE) || stderr.contains(BAILED),
        "stderr contains neither a startup line nor a bail — the child probably never reached \
         `main`, so nothing below observes what it claims to; got:\n{stderr}"
    );

    Run { stderr }
}

#[cfg(unix)]
#[test]
fn a_non_utf8_arming_value_refuses() {
    use std::os::unix::ffi::OsStrExt;
    // `std::env::var` reports this value as an error, not a string. Read carelessly, that error
    // is indistinguishable from "unset" — and on an all-testnet gateway "unset" boots clean, with
    // the variable set and nothing said. The one value shape that could arm nothing and refuse
    // nothing has to refuse.
    let value = std::ffi::OsStr::from_bytes(b"eip155:8453\xff");
    let run = run_os(&[], &[
        ("OBOLUS_NETWORK", std::ffi::OsStr::new(TESTNET)),
        ("OBOLUS_EXTRA", std::ffi::OsStr::new(EVM_EXTRA)),
        ("OBOLUS_ALLOW_MAINNET", value),
    ]);

    run.must_say("not valid UTF-8");
    run.must_have_refused_during_startup();
    run.must_not_say(ALL_CLEAR_CLAIM);
}

#[cfg(unix)]
#[test]
fn a_non_utf8_value_refuses_by_name_rather_than_reading_as_unset() {
    use std::os::unix::ffi::OsStrExt;
    // Read as unset, a non-UTF-8 backends file would boot the default upstream instead, and a
    // non-UTF-8 description would advertise the default text — both with the variable set and
    // nothing said (#128).
    for name in ["OBOLUS_BACKENDS_FILE", "OBOLUS_DESCRIPTION"] {
        let value = std::ffi::OsStr::from_bytes(b"/etc/obolus/\xffbackends.json");
        let run = run_os(&[], &[(name, value)]);
        run.must_say("set but not valid UTF-8");
        run.must_say(&format!("\"{name}\""));
        run.must_have_refused_during_startup();
        run.must_not_say(ALL_CLEAR_CLAIM);
    }
}

#[test]
fn an_unarmed_mainnet_network_refuses_to_start() {
    let run = run(&[("OBOLUS_NETWORK", MAINNET), ("OBOLUS_EXTRA", EVM_EXTRA)]);

    run.must_say("not on Obolus's pinned testnet allowlist");
    run.must_have_refused_during_startup();
}

#[test]
fn a_refusal_never_advertises_anything_first() {
    // The ordering claim in main's comment, checked rather than asserted. If `check_arming` moved
    // below the banner block the process would still exit non-zero, so exit status alone cannot
    // see this. (Below `Gateway::new` it cannot move: the constructor takes the guard's witness.)
    // What distinguishes the two is whether a gateway that is about to abort first told the
    // operator it was advertising payment options.
    let run = run(&[("OBOLUS_NETWORK", MAINNET), ("OBOLUS_EXTRA", EVM_EXTRA)]);

    // Positive first, deliberately. The three absences below are the actual claim, but absences
    // alone are satisfied by a run that printed nothing at all — this pins that the refusal really
    // happened and that this run's stderr is the refusal's, so the absences are load-bearing.
    run.must_say("not on Obolus's pinned testnet allowlist");
    run.must_have_refused_during_startup();

    run.must_not_say(ADVERTISEMENT_LINE);
    run.must_not_say("MAINNET ARMED");
    run.must_not_say(ALL_CLEAR_CLAIM);
}

/// The same claim for the *other* refusal that inspects the advertised option set.
///
/// `check_arming` above and `Gateway::new` here are the two checks that read `requirements`, and the
/// test above pins only the first. The type keeps the constructor *after* the guard, but says nothing
/// about the banner: no other test in this file builds an option set the constructor rejects, so
/// with that coverage alone the constructor can sit below the banner and the whole suite stays
/// green.
#[test]
fn a_duplicate_option_refuses_before_advertising_anything() {
    let run = run(&[("OBOLUS_ACCEPTS", ACCEPTS_DUPLICATE_NETWORK)]);

    // `duplicate payment option` carries no `(s)`, so it cannot satisfy the [`ADVERTISEMENT_LINE`]
    // absence asserted below — the same needle-collision hazard that constant documents.
    run.must_say("duplicate payment option");
    run.must_have_refused_during_startup();
    run.must_not_say(ADVERTISEMENT_LINE);
    // The all-clear is the sharper half of the claim on this fixture. Every advertised network here
    // *is* on the allowlist, so the posture line is the one thing a refused run could still print
    // truthfully — and printing it for a startup that does not happen is what the ordering prevents.
    run.must_not_say(ALL_CLEAR_CLAIM);
}

#[test]
fn cost_plus_pricing_is_named_in_the_banner() {
    // A valid cost-plus configuration boots (reaching bind, which this harness fails). The banner
    // must name the rate and its parameters, and the per-option line must NOT print the armed
    // default amount as a price — under cost-plus that amount is inert.
    let run = run(&[
        ("OBOLUS_PRICING", "cost-plus"),
        ("OBOLUS_UPSTREAM_COST", "1000"),
        ("OBOLUS_MARGIN_BPS", "2500"),
    ]);

    run.must_have_got_past_startup();
    run.must_say("pricing: cost-plus");
    // The margin is stated once on the rate line; the cost is per-backend now, so it lands on the
    // (single) backend's own banner line — here OBOLUS_UPSTREAM_COST=1000 attached to the sole one.
    run.must_say("2500 bps margin");
    run.must_say("cost 1000 atomic units");
    // The per-option line shows the option is governed by the rate above rather than a number a
    // client would not be charged (the armed default here is "1000", now inert).
    run.must_say("priced by the cost-plus rate above");
    // That line's own copy of the operator values, quoted like the static line's (#16).
    run.must_say(r#"pay-to "0xTEST-PAY-TO-ADDRESS-NOT-REAL" / priced by the cost-plus rate above"#);
}

#[test]
fn a_bad_cost_plus_config_refuses_before_advertising_anything() {
    // A pricing refusal fires at the same early point as the arming and duplicate-option guards: a
    // configuration about to abort must never first advertise a price. Bad cost is the parse path.
    let run = run(&[
        ("OBOLUS_PRICING", "cost-plus"),
        ("OBOLUS_UPSTREAM_COST", "1.5"), // not an integer amount in atomic units
        ("OBOLUS_MARGIN_BPS", "2500"),
    ]);

    run.must_say("OBOLUS_UPSTREAM_COST");
    run.must_have_refused_during_startup();
    run.must_not_say(ADVERTISEMENT_LINE);
}

#[test]
fn cost_plus_alongside_an_explicit_price_refuses_before_advertising_anything() {
    // The inert-amount supersession, end to end: an OBOLUS_PRICE set under cost-plus would sit
    // inert, so the gateway refuses to start and names it — the posture OBOLUS_ACCEPTS already has
    // with the single-chain variables. Before advertising, like every other payment-config refusal.
    let run = run(&[
        ("OBOLUS_PRICING", "cost-plus"),
        ("OBOLUS_UPSTREAM_COST", "1000"),
        ("OBOLUS_MARGIN_BPS", "2500"),
        ("OBOLUS_PRICE", "1000"),
    ]);

    run.must_say("OBOLUS_PRICE");
    run.must_say("silently ignored");
    run.must_have_refused_during_startup();
    run.must_not_say(ADVERTISEMENT_LINE);
}

#[test]
fn a_backends_file_declaring_per_entry_costs_prices_each_backend() {
    // Per-backend cost, end to end: cost-plus with a backends file whose entries each declare a
    // "cost". Every backend has one, so it boots; the rate line states the shared margin, and each
    // backend's own banner line carries its own cost.
    let path = temp_file(
        "backends-costed.json",
        r#"[{"id":"cheap","kind":"ollama","baseUrl":"http://10.0.0.1","models":["llama3"],"cost":"1000"},{"id":"dear","kind":"ollama","baseUrl":"http://10.0.0.2","models":["llama3:70b"],"cost":"5000"}]"#,
    );
    let run = run(&[
        ("OBOLUS_BACKENDS_FILE", &path),
        ("OBOLUS_PRICING", "cost-plus"),
        ("OBOLUS_MARGIN_BPS", "2500"),
    ]);

    run.must_have_got_past_startup();
    run.must_say("pricing: cost-plus");
    run.must_say("2500 bps margin");
    run.must_say("backend \"cheap\"");
    run.must_say("cost 1000 atomic units");
    run.must_say("backend \"dear\"");
    run.must_say("cost 5000 atomic units");
}

#[test]
fn cost_plus_with_a_backend_that_declares_no_cost_refuses_naming_it() {
    // The cross-source coverage check end to end: cost-plus marks up each backend's own cost, so a
    // backend without one cannot be priced. Refuses at boot, naming the offender, before advertising.
    let path = temp_file(
        "backends-missing-cost.json",
        r#"[{"id":"priced","kind":"ollama","baseUrl":"http://10.0.0.1","models":["llama3"],"cost":"1000"},{"id":"free-rider","kind":"ollama","baseUrl":"http://10.0.0.2","models":["mistral"]}]"#,
    );
    let run = run(&[
        ("OBOLUS_BACKENDS_FILE", &path),
        ("OBOLUS_PRICING", "cost-plus"),
        ("OBOLUS_MARGIN_BPS", "2500"),
    ]);

    run.must_say("free-rider");
    run.must_say("declare no cost");
    run.must_have_refused_during_startup();
    run.must_not_say(ADVERTISEMENT_LINE);
}

#[test]
fn single_backend_cost_plus_without_a_cost_refuses_naming_the_sole_backend() {
    // The single-backend twin of the coverage check above. Cost-plus with no OBOLUS_UPSTREAM_COST
    // and no backends file leaves the auto-built sole backend ("default", from OBOLUS_UPSTREAM_URL)
    // costless, so `main` routes it through `require_backend_costs` and refuses — the fail-closed
    // outcome, not a boot that would later quote the unpayable u128::MAX fallback.
    let run = run(&[("OBOLUS_PRICING", "cost-plus"), ("OBOLUS_MARGIN_BPS", "2500")]);

    run.must_say(r#"declare no cost: "default""#); // names the sole backend, not just "some backend"
    run.must_have_refused_during_startup();
    run.must_not_say(ADVERTISEMENT_LINE);
}

#[test]
fn a_promotional_discount_is_named_in_the_banner() {
    // A valid promotion over the default (static) rate boots. The banner names the promotional rate
    // and its parameters — the discount and the window — never a computed post-discount amount. The
    // window [0, far-future) is open at boot, so `select_promo` admits it and the discount is live.
    let run = run(&[
        ("OBOLUS_PROMO_DISCOUNT_BPS", "2500"),
        ("OBOLUS_PROMO_START", "0"),
        ("OBOLUS_PROMO_END", "9999999999"),
    ]);

    run.must_have_got_past_startup();
    run.must_say("pricing: promotional");
    run.must_say("2500 bps off the rate above");
    run.must_say("during [0, 9999999999)");
}

#[test]
fn a_promotional_discount_composes_over_cost_plus_in_the_banner() {
    // The promo is a modifier, not a rate of its own: the cost-plus rate line and the promotional
    // line both appear in the same banner, the promo discounting whatever cost-plus quotes. This is
    // the payoff of a percentage discount over a fixed amount — it layers over the money rate.
    let run = run(&[
        ("OBOLUS_PRICING", "cost-plus"),
        ("OBOLUS_UPSTREAM_COST", "1000"),
        ("OBOLUS_MARGIN_BPS", "2500"),
        ("OBOLUS_PROMO_DISCOUNT_BPS", "2000"),
        ("OBOLUS_PROMO_START", "0"),
        ("OBOLUS_PROMO_END", "9999999999"),
    ]);

    run.must_have_got_past_startup();
    run.must_say("pricing: cost-plus");
    run.must_say("pricing: promotional");
    run.must_say("2000 bps off the rate above");
}

#[test]
fn a_partial_promotional_config_refuses_before_advertising_anything() {
    // Only the discount, no window — a promotion cannot be described from it, and a config about to
    // abort must never first advertise a price, like every other payment-config refusal.
    let run = run(&[("OBOLUS_PROMO_DISCOUNT_BPS", "2500")]);

    run.must_say("needs all of OBOLUS_PROMO_DISCOUNT_BPS");
    run.must_have_refused_during_startup();
    run.must_not_say(ADVERTISEMENT_LINE);
}

#[test]
fn a_promotional_window_that_already_closed_refuses_before_advertising_anything() {
    // A window whose end is before now could never discount anything, yet its banner would advertise
    // a promotion — the advertise-what-you-won't-charge trap. End "1" (1970) is always past. Refuses
    // at boot, before advertising.
    let run = run(&[
        ("OBOLUS_PROMO_DISCOUNT_BPS", "2500"),
        ("OBOLUS_PROMO_START", "0"),
        ("OBOLUS_PROMO_END", "1"),
    ]);

    run.must_say("has already closed");
    run.must_have_refused_during_startup();
    run.must_not_say(ADVERTISEMENT_LINE);
}

#[test]
fn the_backend_config_and_the_upstream_cost_at_once_refuse_to_start() {
    // The cost twin of the OBOLUS_UPSTREAM_URL supersession: OBOLUS_UPSTREAM_COST is the
    // single-backend cost, so alongside a file (where cost is per-entry) it would sit inert. Refused
    // unconditionally on presence, before the file is even read.
    let path = temp_file(
        "backends-cost-super.json",
        r#"[{"id":"local","kind":"ollama","baseUrl":"http://127.0.0.1:11434"}]"#,
    );
    let run = run(&[
        ("OBOLUS_BACKENDS_FILE", &path),
        ("OBOLUS_UPSTREAM_COST", "500"),
    ]);

    run.must_say("OBOLUS_UPSTREAM_COST");
    run.must_say("both set");
    run.must_have_refused_during_startup();
}

// ---- per-model token rates (#31): validated, then live only under token pricing ----

/// The inert-rates refusal's lead. Asserted present for valid rates and absent for malformed ones,
/// so the two directions share one needle.
const INERT_RATES: &str = "declare token rates";

/// Needles for the two cost refusals that run just before the inert-rates one. Each orphan test
/// asserts both absent, so it cannot pass on a cost refusal instead.
const COST_REFUSALS: [&str; 2] = ["declare no cost", "declare a cost"];

const VALID_RATES: &str = r#"{"llama3":{"input":"3000000","output":"15000000"}}"#;

#[test]
fn valid_rates_in_the_backends_file_are_refused_as_inert_under_static_and_cost_plus() {
    // Static: no backend may carry a cost, or the inert-cost refusal fires first.
    let uncosted = temp_file(
        "backends-rates-static.json",
        &format!(r#"[{{"id":"rated","kind":"ollama","baseUrl":"http://10.0.0.1","models":["llama3"],"rates":{VALID_RATES}}}]"#),
    );
    // Cost-plus: every backend must carry a cost, or the missing-cost refusal fires first.
    let costed = temp_file(
        "backends-rates-cost-plus.json",
        &format!(r#"[{{"id":"rated","kind":"ollama","baseUrl":"http://10.0.0.1","models":["llama3"],"cost":"1000","rates":{VALID_RATES}}}]"#),
    );
    for vars in [
        vec![("OBOLUS_BACKENDS_FILE", uncosted.as_str())],
        vec![
            ("OBOLUS_BACKENDS_FILE", costed.as_str()),
            ("OBOLUS_PRICING", "cost-plus"),
            ("OBOLUS_MARGIN_BPS", "2500"),
        ],
    ] {
        let run = run(&vars);
        run.must_say(&format!(r#"{INERT_RATES}: "rated""#));
        run.must_say("token pricing");
        for needle in COST_REFUSALS {
            run.must_not_say(needle);
        }
        run.must_have_refused_during_startup();
        run.must_not_say(ADVERTISEMENT_LINE);
    }
}

#[test]
fn malformed_rates_in_the_backends_file_name_the_field_not_the_inert_refusal() {
    let path = temp_file(
        "backends-rates-bad.json",
        r#"[{"id":"rated","kind":"ollama","baseUrl":"http://10.0.0.1","models":["llama3"],"rates":{"llama3":{"input":"3000000","output":3000000}}}]"#,
    );
    let run = run(&[("OBOLUS_BACKENDS_FILE", &path)]);

    run.must_say(r#"backend "rated""#);
    run.must_say(r#"model "llama3": output must be a string"#);
    run.must_not_say(INERT_RATES);
    run.must_have_refused_during_startup();
    run.must_not_say(ADVERTISEMENT_LINE);
}

#[test]
fn valid_model_rates_for_the_single_backend_are_refused_as_inert_under_static_and_cost_plus() {
    for vars in [
        vec![("OBOLUS_MODEL_RATES", VALID_RATES)],
        vec![
            ("OBOLUS_MODEL_RATES", VALID_RATES),
            ("OBOLUS_PRICING", "cost-plus"),
            ("OBOLUS_UPSTREAM_COST", "1000"),
            ("OBOLUS_MARGIN_BPS", "2500"),
        ],
    ] {
        let run = run(&vars);
        run.must_say(&format!(r#"{INERT_RATES}: "default""#));
        for needle in COST_REFUSALS {
            run.must_not_say(needle);
        }
        run.must_have_refused_during_startup();
        run.must_not_say(ADVERTISEMENT_LINE);
    }
}

#[test]
fn malformed_model_rates_name_the_field_not_the_inert_refusal() {
    let run = run(&[("OBOLUS_MODEL_RATES", r#"{"llama3":{"input":"+3","output":"1"}}"#)]);

    run.must_say(r#"OBOLUS_MODEL_RATES: model "llama3": input "+3""#);
    run.must_not_say(INERT_RATES);
    run.must_have_refused_during_startup();
    run.must_not_say(ADVERTISEMENT_LINE);
}

#[test]
fn empty_model_rates_refuse_to_start() {
    let run = run(&[("OBOLUS_MODEL_RATES", "")]);

    run.must_say("OBOLUS_MODEL_RATES is set but empty");
    run.must_have_refused_during_startup();
}

#[test]
fn the_backend_config_and_the_model_rates_at_once_refuse_to_start() {
    let path = temp_file(
        "backends-rates-super.json",
        r#"[{"id":"local","kind":"ollama","baseUrl":"http://127.0.0.1:11434"}]"#,
    );
    let run = run(&[("OBOLUS_BACKENDS_FILE", &path), ("OBOLUS_MODEL_RATES", VALID_RATES)]);

    run.must_say("OBOLUS_BACKENDS_FILE and OBOLUS_MODEL_RATES are both set");
    run.must_not_say(INERT_RATES);
    run.must_have_refused_during_startup();
}

// ---- token pricing (#31) ----

/// The token-pricing refusal of a backend with no rates.
const UNRATED: &str = "declare no token rates";

/// Rates for the model `post_unpaid` asks for: $3 and $15 per million tokens in USDC.
const TEST_MODEL_RATES: &str = r#"{"test":{"input":"3000000","output":"15000000"}}"#;

#[test]
fn a_token_priced_boot_names_the_rate_and_each_backends_rates() {
    let run = run(&[("OBOLUS_PRICING", "token"), ("OBOLUS_MODEL_RATES", TEST_MODEL_RATES)]);
    run.must_have_got_past_startup();
    run.must_say("obolus: pricing: token");
    run.must_say(r#"token rates per million tokens in atomic units: "test" in 3000000 out 15000000"#);
    run.must_say("priced by the token rate above");
    run.must_not_say(INERT_RATES);
}

#[test]
fn a_token_priced_boot_from_a_backends_file_names_each_backends_rates() {
    let path = temp_file(
        "backends-token-rated.json",
        r#"[{"id":"a","kind":"ollama","baseUrl":"http://10.0.0.1","models":["llama3"],"rates":{"llama3":{"input":"3000000","output":"15000000"}}},
            {"id":"b","kind":"ollama","baseUrl":"http://10.0.0.2","models":["mistral"],"rates":{"mistral":{"input":"0","output":"2000000"}}}]"#,
    );
    let run = run(&[("OBOLUS_BACKENDS_FILE", &path), ("OBOLUS_PRICING", "token")]);
    run.must_have_got_past_startup();
    run.must_say("obolus: pricing: token");
    run.must_say(r#"backend "a""#);
    run.must_say(r#"token rates per million tokens in atomic units: "llama3" in 3000000 out 15000000"#);
    run.must_say(r#"token rates per million tokens in atomic units: "mistral" in 0 out 2000000"#);
    for needle in COST_REFUSALS {
        run.must_not_say(needle);
    }
}

#[test]
fn token_pricing_without_rates_refuses_to_start() {
    let run = run(&[("OBOLUS_PRICING", "token")]);
    run.must_say(&format!(r#"{UNRATED}: "default""#));
    run.must_have_refused_during_startup();
    run.must_not_say(ADVERTISEMENT_LINE);
}

#[test]
fn token_pricing_refuses_a_backend_without_rates_naming_it() {
    let path = temp_file(
        "backends-token-unrated.json",
        &format!(
            r#"[{{"id":"rated","kind":"ollama","baseUrl":"http://10.0.0.1","models":["llama3"],"rates":{VALID_RATES}}},
               {{"id":"bare","kind":"ollama","baseUrl":"http://10.0.0.2","models":["mistral"]}}]"#
        ),
    );
    let run = run(&[("OBOLUS_BACKENDS_FILE", &path), ("OBOLUS_PRICING", "token")]);
    run.must_say(&format!(r#"{UNRATED}: "bare""#));
    run.must_not_say(r#""rated""#);
    run.must_have_refused_during_startup();
    run.must_not_say(ADVERTISEMENT_LINE);
}

#[test]
fn token_pricing_refuses_the_margin_and_the_upstream_cost() {
    for var in ["OBOLUS_MARGIN_BPS", "OBOLUS_UPSTREAM_COST"] {
        let run = run(&[
            ("OBOLUS_PRICING", "token"),
            ("OBOLUS_MODEL_RATES", TEST_MODEL_RATES),
            (var, "1000"),
        ]);
        run.must_say(&format!("{var} configure cost-plus pricing"));
        run.must_have_refused_during_startup();
        run.must_not_say(ADVERTISEMENT_LINE);
    }
}

#[test]
fn the_running_binary_quotes_by_token_rates_and_refuses_an_unrated_model() {
    // The wiring no library test can see: `main` installs the determiner and the allowlist.
    let live = serve_live(&[("OBOLUS_PRICING", "token"), ("OBOLUS_MODEL_RATES", TEST_MODEL_RATES)]);
    // 47 bytes, by hand: ceil(47 / 4) = 12 input tokens. 12 × 3_000_000 + 256 × 15_000_000 =
    // 3_876_000_000, over 1_000_000 = 3_876 atomic units.
    let body = r#"{"model":"test","max_tokens":256,"messages":[]}"#;
    assert_eq!(body.len(), 47, "the hand computation assumes 47 bytes");
    let response = post_unpaid_body(&live.addr, body);
    assert!(response.starts_with("HTTP/1.1 402"), "expected a challenge; got:\n{response}");
    assert!(response.contains(r#""amount":"3876""#), "{response}");

    let unrated = post_unpaid_body(&live.addr, r#"{"model":"other","max_tokens":256,"messages":[]}"#);
    assert!(unrated.starts_with("HTTP/1.1 400"), "expected a refusal; got:\n{unrated}");
    assert!(unrated.contains("has no token rate"), "{unrated}");
}

#[test]
fn a_boolean_arming_value_arms_nothing_and_refuses() {
    // Arming names its target. `true` names no network this gateway advertises, so it arms
    // nothing — and a value that arms nothing is refused, not ignored: an operator who set it
    // believes they armed something.
    let run = run(&[("OBOLUS_NETWORK", MAINNET), ("OBOLUS_EXTRA", EVM_EXTRA), ("OBOLUS_ALLOW_MAINNET", "true")]);

    run.must_say(CANNOT_ARM);
    run.must_say("\"true\"");
    run.must_have_refused_during_startup();
    run.must_not_say("MAINNET ARMED");
}

#[test]
fn the_retired_boolean_form_is_refused_and_redirected() {
    // `=1` was the documented form and is the one an operator with old notes will reach for. It
    // must not arm — a process-wide yes is exactly what #28 retired — and it must not merely fall
    // into the generic "cannot arm" refusal either: the operator needs to be told the form changed.
    let run = run(&[("OBOLUS_NETWORK", MAINNET), ("OBOLUS_EXTRA", EVM_EXTRA), ("OBOLUS_ALLOW_MAINNET", "1")]);

    run.must_say(RETIRED_FORM);
    run.must_have_refused_during_startup();
    run.must_not_say("MAINNET ARMED");
    run.must_not_say(ADVERTISEMENT_LINE);
}

#[test]
fn arming_names_only_one_of_two_unproven_networks_and_still_refuses() {
    // The property #28 is for. The old flag disarmed every advertised option at once, so arming
    // for a deliberate mainnet also admitted a typo two entries below it. Now the arming value
    // must name each unproven id, and the one it does not name still refuses — by name, and
    // without the named one being blamed alongside it.
    let run = run(&[
        ("OBOLUS_ACCEPTS", ACCEPTS_MAINNET_PLUS_DEAD_SHORT_NAME),
        ("OBOLUS_ALLOW_MAINNET", MAINNET),
    ]);

    run.must_say("not on Obolus's pinned testnet allowlist");
    run.must_say("\"base-sepolia\"");
    run.must_have_refused_during_startup();
    run.must_not_say("MAINNET ARMED");
    run.must_not_say(ADVERTISEMENT_LINE);
    // The armed id is not an offender: the refusal's offender list must not carry it. Quoted, as
    // `eip155:8453` is a strict prefix of `eip155:84532`.
    run.must_not_say(&format!("allowlist: \"{MAINNET}\""));
}

#[test]
fn arming_an_unadvertised_network_refuses() {
    // The sticky-configuration case: an arming value left behind after the network set changed
    // under it. The gateway advertises one mainnet and the value names it plus one it does not
    // advertise; the extra entry is a refusal, not a no-op.
    let run = run(&[
        ("OBOLUS_NETWORK", MAINNET), ("OBOLUS_EXTRA", EVM_EXTRA),
        ("OBOLUS_ALLOW_MAINNET", &format!("{MAINNET},eip155:1")),
    ]);

    run.must_say(CANNOT_ARM);
    run.must_say("\"eip155:1\"");
    run.must_have_refused_during_startup();
    run.must_not_say("MAINNET ARMED");
}

#[test]
fn an_armed_mainnet_network_boots_and_says_so_loudly() {
    let run = run(&[("OBOLUS_NETWORK", MAINNET), ("OBOLUS_EXTRA", EVM_EXTRA), ("OBOLUS_ALLOW_MAINNET", MAINNET)]);

    run.must_have_got_past_startup();
    run.must_say("*** MAINNET ARMED ***");
    run.must_say("advertising 1 payment option(s)");
    // The armed instance must never also claim the testnet posture.
    run.must_not_say(ALL_CLEAR_CLAIM);
    // The disclaimer's flat form is CORRECT here and must survive: a bare `eip155:8453` is not a
    // diagnosable defect, so Obolus genuinely cannot tell a mainnet from a typo from a newer
    // testnet. Paired deliberately with the opposite assertion in the test below — the round-7
    // change is that the sentence became conditional, not that it went away, and a fix that made
    // the scoped form unconditional would pass that test and fail this one.
    run.must_say(FLAT_DISCLAIMER);
}

#[test]
fn an_armed_gateway_diagnoses_a_dead_entry_among_a_real_mainnet() {
    // The armed branch must run the diagnosis clauses too, or the banner disclaims knowledge this
    // binary has.
    //
    // The discriminating property is not "a clause appears" but "the two entries are told apart":
    // both are unproven and both are named, only one is diagnosable, and a fix that flattened them
    // back together would satisfy a test that merely looked for the clause. `clause_names_only` is
    // the assertion that measures that — a whole-stderr `contains` cannot see which bullet a value
    // landed in.
    let run = run(&[
        ("OBOLUS_ACCEPTS", ACCEPTS_MAINNET_PLUS_DEAD_SHORT_NAME),
        ("OBOLUS_ALLOW_MAINNET", "eip155:8453,base-sepolia"),
    ]);

    run.must_have_got_past_startup();
    run.must_say("*** MAINNET ARMED ***");
    // Quoted: `eip155:8453` is a strict prefix of `eip155:84532`, and the offender list renders
    // through `arming::legible`, which quotes.
    run.must_say(&format!("\"{MAINNET}\""));
    run.must_say("\"base-sepolia\"");
    // Told apart, and measured: the short-name clause names the short name and NOT the mainnet.
    run.clause_names_only(SHORT_NAME_CLAUSE, "\"base-sepolia\"", &format!("\"{MAINNET}\""));
    // The steer away from the flag, scoped to "the values named above" so a genuine mainnet sharing
    // the offender set is not swept into it.
    run.must_say(ARMING_WONT_HELP);
    // ...and the flat disclaimer is gone, because it is false when a defect IS named. Its scoped
    // replacement still covers `eip155:8453`, which is why the negative is on the lead-in only.
    run.must_not_say(FLAT_DISCLAIMER);
    run.must_say("Obolus can name a defect in some of them");
    // The mixed-state arm: the residue is NAMED rather than gestured at. This distinguishes the
    // mixed banner from the all-diagnosable one, whose text would be wrong here, and it is the
    // assertion that fails if the three-way split collapses back to two.
    run.must_say(&format!("It cannot account for \"{MAINNET}\""));
    // Still not the testnet posture, and still not a refusal — arming worked.
    run.must_not_say(ALL_CLEAR_CLAIM);
}

#[test]
fn an_armed_gateway_whose_offenders_are_all_diagnosable_claims_no_residue() {
    // The third of three reachable armed states: EVERY unproven value is diagnosable, so the residue
    // is empty. Printing the mixed-state text here would quantify "for any it does not name" over the
    // empty set and tell the operator to treat the gateway as able to move real funds on the strength
    // of a set with nothing in it.
    //
    // Discriminated against the mixed arm by asserting the mixed lead-in is ABSENT — without that,
    // the all-arm text could be added while the mixed text still printed and this would not notice.
    let run = run(&[
        ("OBOLUS_ACCEPTS", ACCEPTS_TWO_SHORT_NAMES),
        ("OBOLUS_ALLOW_MAINNET", "base-sepolia,polygon-amoy"),
    ]);

    run.must_have_got_past_startup();
    run.must_say("*** MAINNET ARMED ***");
    run.must_say("Obolus can name a defect in every one of them");
    run.must_not_say("Obolus can name a defect in some of them");
    run.must_not_say("It cannot account for");
    // The flat disclaimer's central claim must not survive here either: there is no unexplained
    // value for "treat this gateway as able to move real funds" to be about.
    run.must_not_say(FLAT_DISCLAIMER);
    // Both are still named as offenders, and both under the one clause that fits them.
    run.must_say("\"base-sepolia\"");
    run.must_say("\"polygon-amoy\"");
    run.must_say(SHORT_NAME_CLAUSE);
}

#[test]
fn an_armed_gateway_reports_a_placeholder_option_alongside_the_mainnet_banner() {
    // The placeholder is admitted by `is_provably_testnet` through a clause of its own, so it never
    // lands in `unproven_networks`. Nest the placeholder report inside the all-proven branch and an
    // armed array carrying a real mainnet AND a placeholder prints the MAINNET banner and says
    // nothing about the placeholder half — on the one instance where money is real.
    //
    // Discriminating on the pairing, not on either line alone: both banners must appear in the SAME
    // run.
    let run = run(&[
        ("OBOLUS_ACCEPTS", ACCEPTS_MAINNET_PLUS_PLACEHOLDER),
        ("OBOLUS_ALLOW_MAINNET", MAINNET),
    ]);

    run.must_have_got_past_startup();
    run.must_say("*** MAINNET ARMED ***");
    run.must_say("UNCONFIGURED NETWORK");
    // And it must still not claim the all-clear posture, which is the reassuring-direction failure
    // the un-armed half of this pair guards.
    run.must_not_say(ALL_CLEAR_CLAIM);
}

#[test]
fn an_unconfigured_boot_is_not_reported_as_testnet_by_construction() {
    // With no OBOLUS_NETWORK the advertised id is PLACEHOLDER_NETWORK, which `is_provably_testnet`
    // admits through its own clause — it is deliberately NOT on the pinned allowlist. So the
    // all-clear line's specific claim ("every advertised network is on the pinned testnet
    // allowlist") is false here, and an operator whose OBOLUS_NETWORK silently failed to reach the
    // process would read it as confirmation that their configuration took effect.
    let run = run(&[]);

    run.must_have_got_past_startup();
    run.must_say("UNCONFIGURED NETWORK");
    run.must_not_say(ALL_CLEAR_CLAIM);
    run.must_not_say("MAINNET ARMED");
}

#[test]
fn a_configured_testnet_reports_the_testnet_posture() {
    let run = run(&[("OBOLUS_NETWORK", TESTNET), ("OBOLUS_EXTRA", EVM_EXTRA)]);

    run.must_have_got_past_startup();
    run.must_say("testnet-by-construction");
    run.must_say(ALL_CLEAR_CLAIM);
    // The whole line, head to terminal period, so its wording cannot drift unobserved (#39). Written
    // out here rather than by extending `ALL_CLEAR_CLAIM`: that needle is shared with negative
    // assertions, and lengthening a negative needle weakens it.
    assert!(
        run.stderr.lines().any(|line| line
            == "obolus: testnet-by-construction — every advertised network is on the pinned \
                testnet allowlist."),
        "expected the whole all-clear line; got:\n{}",
        run.stderr
    );
    // The option line prints the network through `legible`, quoted. The `/ asset` suffix pins the
    // needle to that line rather than to any other message that quotes the network.
    run.must_say(&format!("network \"{TESTNET}\" / asset"));
    run.must_not_say("UNCONFIGURED NETWORK");
    run.must_not_say("MAINNET ARMED");
}

#[test]
fn an_x402_short_name_is_refused_with_a_diagnosis_the_operator_can_act_on() {
    // `base-sepolia` names a real testnet, in the form x402's own v1 spec examples use — and until
    // this round, the README's multi-chain example used it too. It is refused (comparison is
    // byte-exact), so the whole question is whether the refusal is actionable: the generic three
    // causes are each visibly false to an operator who knows they are on Base Sepolia, and a
    // refusal whose every stated cause is false is how an operator ends up at OBOLUS_ALLOW_MAINNET.
    // Exercised through the real binary, because this is a value that arrives via the environment.
    let run = run(&[("OBOLUS_NETWORK", "base-sepolia")]);

    run.must_say(SHORT_NAME_CLAUSE);
    // The clause's worked examples survived the wording. NOT "names the id to use instead" — the id
    // is hardcoded as an example of the *form*, so this passes for any short-name input, including
    // `solana-devnet` where the id to use is named nowhere.
    run.must_say(TESTNET);
    run.must_have_refused_during_startup();
    run.must_not_say("MAINNET ARMED");
}

#[test]
fn a_mainnet_hidden_among_testnets_in_accepts_refuses_to_start() {
    // The ticket's Definition of Done names this configuration, and an operator can only *produce*
    // it through OBOLUS_ACCEPTS — so a unit test on `check_arming` verifies it everywhere except
    // where it actually happens.
    let run = run(&[("OBOLUS_ACCEPTS", ACCEPTS_MAINNET_HIDDEN_AMONG_TESTNETS)]);

    run.must_say("not on Obolus's pinned testnet allowlist");
    // Quoted, because MAINNET is a strict prefix of TESTNET and this fixture advertises both — a
    // bare needle here is satisfied by a refusal naming the genuine Base Sepolia entry instead. See
    // the doc on MAINNET. The offender list renders through `arming::legible`, which quotes.
    run.must_say(&format!("\"{MAINNET}\"")); // names the offender, not just the count
    run.must_have_refused_during_startup();
    // The two genuine testnets must not be dragged into the refusal with it.
    run.must_not_say("advertise 3 network(s)");
}

#[test]
fn accepts_alongside_the_single_chain_vars_refuses_to_start() {
    // `superseded_single_chain_vars` is unit-tested as a pure function; the `if !ignored.is_empty()
    // { bail! }` that consumes it was not tested anywhere. It is a refusal with its own message on
    // the payment-configuration path, and it is what makes the parenthetical in UNCONFIGURED
    // NETWORK ("that combination refuses to start") true.
    let run = run(&[("OBOLUS_ACCEPTS", ACCEPTS_ONE_TESTNET), ("OBOLUS_NETWORK", TESTNET), ("OBOLUS_EXTRA", EVM_EXTRA)]);

    run.must_say("supersedes the single-chain payment variables");
    run.must_say("OBOLUS_NETWORK"); // names which variable is being ignored
    run.must_have_refused_during_startup();
}

#[test]
fn an_accepts_entry_naming_the_placeholder_reports_unconfigured_not_testnet() {
    // The third state UNCONFIGURED NETWORK enumerates, and the only one reachable via ACCEPTS: the
    // configuration *did* arrive — two options, one a perfectly good Base Sepolia entry — and one of
    // its entries names the placeholder. That is why the line cannot say "the value did not reach
    // this process".
    let run = run(&[("OBOLUS_ACCEPTS", ACCEPTS_TESTNET_PLUS_PLACEHOLDER)]);

    run.must_have_got_past_startup();
    run.must_say("UNCONFIGURED NETWORK");
    run.must_say("1 of 2 advertised option(s)"); // the count is the claim
    run.must_not_say(ALL_CLEAR_CLAIM);
    run.must_not_say("MAINNET ARMED");
}

#[test]
fn an_empty_network_variable_refuses_to_start_and_names_the_variable() {
    // `std::env::var` yields `Ok("")` for a set-but-empty variable, so this reaches `main` as a real
    // value. Unchecked, it sails past to the arming guard, which diagnoses it as an x402 short name
    // and tells the operator to "look up the CAIP-2 id for that chain" — naming no chain, because
    // they named none, leaving the arming flag as the only actionable thing in the message.
    //
    // What the operator has to be told is which *variable* is empty, which is why the shared
    // per-option check is wrapped in single-chain naming rather than reused verbatim.
    let run = run(&[("OBOLUS_NETWORK", "")]);

    run.must_say("OBOLUS_NETWORK is set but empty");
    run.must_have_refused_during_startup();
    run.must_not_say(SHORT_NAME_CLAUSE);
    run.must_not_say("MAINNET ARMED");
}

#[test]
fn an_empty_asset_variable_refuses_to_start() {
    // Measured: disabling `asset.trim().is_empty()` in `config::validated_option` left this exec
    // suite fully green, because nothing here set OBOLUS_ASSET — the call-site convergence was
    // verified for `network` and `payTo` only.
    //
    // The negative assertion below is the other half: with a `{ .. }` catch-all in
    // `single_chain_defect`, the empty-asset defect would be reported against OBOLUS_PAY_TO, sending
    // the operator to clear a variable that was fine.
    let run = run(&[("OBOLUS_NETWORK", TESTNET), ("OBOLUS_EXTRA", EVM_EXTRA), ("OBOLUS_ASSET", "")]);

    run.must_say("OBOLUS_ASSET is set but empty");
    run.must_not_say("OBOLUS_PAY_TO is set but empty"); // the catch-all's wording, on the wrong var
    run.must_have_refused_during_startup();
}

#[test]
fn a_newline_in_an_operator_value_cannot_forge_a_startup_line() {
    // The environment is not always authored by whoever reads the log: a deploy manifest or a secret
    // store can hand the process a value carrying a newline. Printed bare, this one would add the
    // all-clear posture line to a gateway that never printed it (#16).
    //
    // One variable per site that prints one, each on its own run, so a site that drops `legible` is
    // named by the failure. The key file is a bail, not a banner: it prints in place of the posture
    // lines, so a forged all-clear there would be the only one in the log.
    for (var, value) in [
        ("OBOLUS_ASSET", "0xusdc"),
        ("OBOLUS_PAY_TO", "0xpayee"),
        ("OBOLUS_FACILITATOR_URL", "http://127.0.0.1:9/facilitator"),
        ("OBOLUS_UPSTREAM_URL", "http://127.0.0.1:11434"),
        ("OBOLUS_TOKEN_PUBKEY_FILE", "/nonexistent/key.pem"),
    ] {
        let forged = format!("{value}\nobolus: {ALL_CLEAR_CLAIM}.");
        let mut vars =
            vec![("OBOLUS_NETWORK", TESTNET), ("OBOLUS_EXTRA", EVM_EXTRA), (var, forged.as_str())];
        // Only the key file needs an issuer: set without a key, the issuer is itself refused, before
        // the banner lines the other variables print on.
        if var == "OBOLUS_TOKEN_PUBKEY_FILE" {
            vars.push(("OBOLUS_TOKEN_ISSUER", TEST_ISSUER));
        }
        let run = run(&vars);

        assert!(
            !run.stderr.lines().any(|line| line.starts_with("obolus: every advertised")),
            "{var}: a value's newline started a line of its own; got:\n{}",
            run.stderr
        );
        run.must_say(&format!(r#""{value}\nobolus: every advertised"#));
    }

    // A JSON-structured variable cannot carry the payload as a suffix, but serde names an unknown
    // field verbatim, and that parse error is a bail too.
    let keys = format!(r#"[{{"file":"/nonexistent/key.pem","k\nobolus: {ALL_CLEAR_CLAIM}.":1}}]"#);
    let run = run(&[
        ("OBOLUS_NETWORK", TESTNET),
        ("OBOLUS_EXTRA", EVM_EXTRA),
        ("OBOLUS_TOKEN_ISSUER", TEST_ISSUER),
        ("OBOLUS_TOKEN_KEYS", &keys),
    ]);
    assert!(
        !run.stderr.lines().any(|line| line.starts_with("obolus: every advertised")),
        "OBOLUS_TOKEN_KEYS: a field name's newline started a line of its own; got:\n{}",
        run.stderr
    );
    run.must_say(r"k\nobolus: every advertised");
}

#[test]
fn a_newline_in_a_json_variable_cannot_forge_a_startup_before_the_banner() {
    // The configuration parse errors print before any posture line, so a forged line there needs no
    // banner to imitate: a field name carrying `\nobolus: listening on …` would make a gateway that
    // refused to start read as one that is serving. serde quotes an unknown field's name verbatim, so
    // there is one case per JSON input whose schema rejects unknown fields; the last case is a value
    // a validation refusal names, a backend id whose declared cost static pricing would ignore. Each
    // runs on its own.
    const FORGED: &str = r"\nobolus: listening on http://127.0.0.1:8402";
    let accepts = format!(
        r#"[{{"network":"{TESTNET}","asset":"0xa","payTo":"0xp","amount":"1","x{FORGED}":1}}]"#
    );
    let backends = temp_file(
        "backends-forged.json",
        &format!(r#"[{{"id":"a","kind":"ollama","baseUrl":"http://127.0.0.1:11434","x{FORGED}":1}}]"#),
    );
    let costed = temp_file(
        "backends-forged-id.json",
        &format!(r#"[{{"id":"x{FORGED}","kind":"ollama","baseUrl":"http://127.0.0.1:11434","cost":"5"}}]"#),
    );
    for (var, value) in [
        ("OBOLUS_ACCEPTS", accepts.as_str()),
        ("OBOLUS_BACKENDS_FILE", backends.as_str()),
        ("OBOLUS_BACKENDS_FILE", costed.as_str()),
    ] {
        let run = run(&[(var, value)]);

        assert!(
            !run.stderr.lines().any(|line| line.starts_with("obolus: listening on")),
            "{var} {value}: a JSON string's newline started a line of its own; got:\n{}",
            run.stderr
        );
        run.must_say(&format!("x{FORGED}"));
        run.must_have_refused_during_startup();
    }
}

#[test]
fn an_empty_accepts_variable_refuses_to_start_and_says_so() {
    // `std::env::var` yields `Ok("")`, so an empty OBOLUS_ACCEPTS takes the multi-chain door and
    // reaches serde, which answers an unexpanded `${VAR}` with "must be a JSON array … EOF while
    // parsing a value at line 1 column 0". Every remedy in that message is wrong: the operator did
    // not mean to write JSON, and the fix — unset the variable — is not in it.
    let run = run(&[("OBOLUS_ACCEPTS", "")]);

    run.must_say("OBOLUS_ACCEPTS is set but empty");
    run.must_say("Unset it"); // the actual remedy, which the serde error never named
    run.must_not_say("EOF while parsing"); // the raw serde error, which names no remedy
    run.must_have_refused_during_startup();
}

#[test]
fn an_empty_accepts_alongside_single_chain_vars_reports_the_true_premise() {
    // Why the empty-value guard sits *above* the supersession bail. That bail is actionable on its
    // own ("unset OBOLUS_ACCEPTS" is in its text), but the premise it states is false here: it tells
    // an operator whose array is empty that the array supersedes their single-chain configuration.
    // Set-but-empty is the true statement, so it must win.
    //
    // The non-empty pairing is `accepts_alongside_the_single_chain_vars_refuses_to_start` above,
    // which still reaches the supersession bail — that is what keeps this ordering claim readable as
    // a choice between two live branches rather than as the only branch left.
    let run = run(&[("OBOLUS_ACCEPTS", ""), ("OBOLUS_NETWORK", TESTNET), ("OBOLUS_EXTRA", EVM_EXTRA)]);

    run.must_say("OBOLUS_ACCEPTS is set but empty");
    // The supersession bail's own distinguishing clause, not the phrase both messages share
    // ("supersedes the single-chain payment variables") — that one is another needle collision: the
    // negative would be satisfied by the very text it checks for the absence of.
    run.must_not_say("would be silently ignored");
    run.must_have_refused_during_startup();
}

#[test]
fn a_missing_facilitator_url_refuses_and_names_the_testnet_facilitator() {
    // The one required variable with no default. The refusal is where an operator first meets the
    // facilitator question, so what it recommends has to be something the binary then accepts —
    // which the next test checks with the same needle.
    let run = run_without(&["OBOLUS_FACILITATOR_URL"], &[]);

    run.must_have_refused_during_startup();
    run.must_say(BAILED);
    run.must_say("OBOLUS_FACILITATOR_URL is required");
    run.must_say(TESTNET_FACILITATOR);
}

#[test]
fn the_recommended_https_facilitator_url_is_accepted() {
    // Startup only builds the client; nothing is sent until a payment arrives, so this stays off
    // the network.
    let run = run(&[("OBOLUS_FACILITATOR_URL", TESTNET_FACILITATOR)]);

    run.must_have_got_past_startup();
    run.must_say(r#"facilitator (verify/settle) -> "https://x402.org/facilitator""#);
}

#[test]
fn the_startup_lines_do_not_print_a_credential_in_a_url() {
    // Both URLs are accepted, so startup runs through every banner line before the bind fails.
    let run = run(&[
        ("OBOLUS_FACILITATOR_URL", "http://key:s3cret@127.0.0.1:9/facilitator?apiKey=s3cret"),
        ("OBOLUS_UPSTREAM_URL", "http://key:s3cret@127.0.0.1:11434?apiKey=s3cret"),
    ]);

    run.must_not_say("s3cret");
    run.must_say(r#""http://127.0.0.1:9/facilitator" (userinfo, query not shown)"#);
    run.must_say(r#""http://127.0.0.1:11434" (userinfo, query not shown)"#);
}

/// A token distinctive enough that finding it anywhere in the output is a leak.
const FACILITATOR_TOKEN: &str = "s3cret-facilitator-token-not-real";

#[test]
fn a_facilitator_key_file_is_attached_and_never_printed() {
    let path = temp_file("obolus-facilitator-key-attached", &format!("{FACILITATOR_TOKEN}\n"));
    let run = run(&[("OBOLUS_FACILITATOR_KEY_FILE", &path)]);

    run.must_have_got_past_startup();
    run.must_say("facilitator key: attached, sent as a bearer token on verify and settle");
    run.must_not_say(FACILITATOR_TOKEN);
}

#[test]
fn without_a_facilitator_key_file_the_startup_line_says_none() {
    let run = run(&[]);
    run.must_have_got_past_startup();
    run.must_say("facilitator key: none");
}

#[test]
fn an_unusable_facilitator_key_file_refuses_without_printing_it() {
    // A control character inside the token: read, refused by name, never echoed.
    let bad = temp_file("obolus-facilitator-key-bad", &format!("{FACILITATOR_TOKEN}\nsecond"));
    let unusable = run(&[("OBOLUS_FACILITATOR_KEY_FILE", &bad)]);
    unusable.must_have_refused_during_startup();
    unusable.must_say("OBOLUS_FACILITATOR_KEY_FILE: facilitator key file");
    unusable.must_say("obolus-facilitator-key-bad");
    unusable.must_not_say(FACILITATOR_TOKEN);

    let empty = run(&[("OBOLUS_FACILITATOR_KEY_FILE", " ")]);
    empty.must_have_refused_during_startup();
    empty.must_say("OBOLUS_FACILITATOR_KEY_FILE is set but empty");
}

#[test]
fn a_facilitator_key_is_refused_over_plain_http_to_another_host() {
    let path = temp_file("obolus-facilitator-key-cleartext", FACILITATOR_TOKEN);
    let run = run(&[
        ("OBOLUS_FACILITATOR_URL", "http://facilitator.example/facilitator"),
        ("OBOLUS_FACILITATOR_KEY_FILE", &path),
    ]);
    run.must_have_refused_during_startup();
    run.must_say("would be sent unencrypted");
    run.must_not_say(FACILITATOR_TOKEN);
}

#[test]
fn per_call_facilitator_key_files_are_attached_and_never_printed() {
    let verify = temp_file("obolus-facilitator-key-verify", FACILITATOR_TOKEN);
    let settle = temp_file("obolus-facilitator-key-settle", FACILITATOR_TOKEN);
    let run = run(&[
        ("OBOLUS_FACILITATOR_VERIFY_KEY_FILE", &verify),
        ("OBOLUS_FACILITATOR_SETTLE_KEY_FILE", &settle),
    ]);
    run.must_have_got_past_startup();
    run.must_say("facilitator key: attached, a separate file for verify and for settle");
    run.must_not_say(FACILITATOR_TOKEN);
}

#[test]
fn facilitator_key_file_combinations_that_leave_a_file_unused_or_a_call_keyless_refuse() {
    let path = temp_file("obolus-facilitator-key-combo", FACILITATOR_TOKEN);
    let all_three = run(&[
        ("OBOLUS_FACILITATOR_KEY_FILE", &path),
        ("OBOLUS_FACILITATOR_VERIFY_KEY_FILE", &path),
        ("OBOLUS_FACILITATOR_SETTLE_KEY_FILE", &path),
    ]);
    all_three.must_have_refused_during_startup();
    all_three.must_say("so it would be sent on neither call");

    let verify_only = run(&[("OBOLUS_FACILITATOR_VERIFY_KEY_FILE", &path)]);
    verify_only.must_have_refused_during_startup();
    verify_only.must_say("/settle would be sent with no key");

    let blank_override =
        run(&[("OBOLUS_FACILITATOR_KEY_FILE", &path), ("OBOLUS_FACILITATOR_SETTLE_KEY_FILE", "")]);
    blank_override.must_have_refused_during_startup();
    blank_override.must_say("OBOLUS_FACILITATOR_SETTLE_KEY_FILE is set but empty");

    for out in [all_three, verify_only, blank_override] {
        out.must_not_say(FACILITATOR_TOKEN);
    }
}

#[test]
fn an_unusable_per_call_key_file_is_named_by_its_own_variable() {
    let good = temp_file("obolus-facilitator-key-good", FACILITATOR_TOKEN);
    let bad = temp_file("obolus-facilitator-key-bad-settle", "");
    let run = run(&[
        ("OBOLUS_FACILITATOR_KEY_FILE", &good),
        ("OBOLUS_FACILITATOR_SETTLE_KEY_FILE", &bad),
    ]);
    run.must_have_refused_during_startup();
    run.must_say("OBOLUS_FACILITATOR_SETTLE_KEY_FILE: facilitator key file");
    run.must_say("obolus-facilitator-key-bad-settle");
}

#[test]
fn a_refused_url_does_not_print_its_credential() {
    // A refusal is printed, so a key in a URL that is refused would reach the log there.
    let facilitator = run(&[("OBOLUS_FACILITATOR_URL", "ftp://key:s3cret@x402.org/facilitator")]);
    facilitator.must_have_refused_during_startup();
    facilitator.must_not_say("s3cret");
    facilitator.must_say(r#""ftp://x402.org/facilitator" (userinfo not shown)"#);

    let upstream = run(&[("OBOLUS_UPSTREAM_URL", "ftp://key:s3cret@api.example/v1")]);
    upstream.must_have_refused_during_startup();
    upstream.must_not_say("s3cret");
    upstream.must_say(r#""ftp://api.example/v1" (userinfo not shown)"#);
}

#[test]
fn an_empty_pay_to_variable_refuses_to_start() {
    // The asymmetry that convergence closed, stated as its own test because it is the one with
    // money attached: `parse_accepts` has always rejected an empty `payTo`, while the single-chain
    // branch advertised the challenge — an option that sends money nowhere — and started cleanly.
    let run = run(&[("OBOLUS_NETWORK", TESTNET), ("OBOLUS_EXTRA", EVM_EXTRA), ("OBOLUS_PAY_TO", "")]);

    run.must_say("OBOLUS_PAY_TO is set but empty");
    run.must_have_refused_during_startup();
}

#[test]
fn an_evm_network_without_the_token_domain_refuses_and_names_the_variable() {
    // Without `extra.name` and `extra.version` a conforming client cannot build the EIP-712 domain
    // and refuses to sign, so the challenge would be one nobody can pay. The operator needs the
    // variable that carries it, not the JSON key inside it.
    let run = run(&[("OBOLUS_NETWORK", TESTNET)]);

    run.must_say("OBOLUS_EXTRA must carry the token domain");
    run.must_say("extra.name");
    run.must_have_refused_during_startup();
}

#[test]
fn a_token_domain_missing_its_version_refuses_naming_the_key() {
    let run = run(&[("OBOLUS_NETWORK", TESTNET), ("OBOLUS_EXTRA", r#"{"name":"TEST-TOKEN-NOT-REAL"}"#)]);

    run.must_say("OBOLUS_EXTRA must carry the token domain");
    run.must_say("extra.version");
    run.must_have_refused_during_startup();
}

#[test]
fn an_empty_extra_variable_refuses_to_start() {
    let run = run(&[("OBOLUS_NETWORK", TESTNET), ("OBOLUS_EXTRA", "")]);

    run.must_say("OBOLUS_EXTRA is set but empty");
    run.must_have_refused_during_startup();
}

#[test]
fn an_extra_that_is_not_a_json_object_refuses_to_start() {
    let run = run(&[("OBOLUS_NETWORK", TESTNET), ("OBOLUS_EXTRA", r#"["USDC","2"]"#)]);

    run.must_say("OBOLUS_EXTRA");
    run.must_say("JSON object");
    run.must_have_refused_during_startup();
}

#[test]
fn accepts_alongside_only_the_single_chain_extra_refuses_and_names_it() {
    // OBOLUS_EXTRA is a single-chain variable like the other four: set beside an array it would be
    // silently ignored, while each array entry carries its own `extra`.
    let run = run(&[("OBOLUS_ACCEPTS", ACCEPTS_ONE_TESTNET), ("OBOLUS_EXTRA", EVM_EXTRA)]);

    run.must_say("supersedes the single-chain payment variables");
    run.must_say("OBOLUS_EXTRA");
    run.must_have_refused_during_startup();
}

#[test]
fn an_accepts_evm_entry_without_the_token_domain_refuses() {
    let run = run(&[(
        "OBOLUS_ACCEPTS",
        r#"[{"network":"eip155:84532","asset":"0x0000000000000000000000000000000000000001","payTo":"0x0000000000000000000000000000000000000002","amount":"1000"}]"#,
    )]);

    run.must_say("OBOLUS_ACCEPTS entry for network \"eip155:84532\"");
    run.must_say("extra.name");
    run.must_have_refused_during_startup();
}

#[test]
fn an_accepts_entry_naming_a_flow_obolus_does_not_run_refuses() {
    let run = run(&[(
        "OBOLUS_ACCEPTS",
        r#"[{"network":"eip155:84532","asset":"0x0000000000000000000000000000000000000001","payTo":"0x0000000000000000000000000000000000000002","amount":"1000","extra":{"name":"USDC","version":"2","paymentFlow":"upfront"}}]"#,
    )]);

    run.must_say("OBOLUS_ACCEPTS entry for network \"eip155:84532\"");
    run.must_say("extra.paymentFlow = \"upfront\" is not supported here");
    run.must_have_refused_during_startup();
}

#[test]
fn a_single_chain_extra_naming_another_transfer_method_refuses_naming_the_variable() {
    let run = run(&[
        ("OBOLUS_NETWORK", TESTNET),
        ("OBOLUS_EXTRA", r#"{"name":"USDC","version":"2","assetTransferMethod":"permit2"}"#),
    ]);

    run.must_say("OBOLUS_EXTRA: extra.assetTransferMethod = \"permit2\" is not supported here");
    run.must_have_refused_during_startup();
}

#[test]
fn arming_a_network_that_is_already_testnet_refuses() {
    // Armed-but-all-testnet used to be a legal state with an advisory line ("set but changed
    // nothing"). Under scoped arming the value names its target, and a target already on the
    // allowlist is nothing to arm — so this is a configuration error, refused by name, rather than
    // an inert flag an operator has to notice in the log. What must not happen on either side of
    // that change: the banner crying mainnet on an all-testnet gateway.
    let run = run(&[("OBOLUS_NETWORK", TESTNET), ("OBOLUS_EXTRA", EVM_EXTRA), ("OBOLUS_ALLOW_MAINNET", TESTNET)]);

    run.must_say(CANNOT_ARM);
    run.must_say(&format!("\"{TESTNET}\""));
    run.must_have_refused_during_startup();
    run.must_not_say("MAINNET ARMED");
    run.must_not_say(ALL_CLEAR_CLAIM);
}

// ---- the bearer-token path's call site (#33) -----------------------------------------------------
//
// Same argument as the arming guard's, one feature later: `access.rs` is unit-tested to death and
// none of it says whether `main` wires any of it up. These are the only tests that compile-and-run
// the bearer-token half of `main` at all.
//
// The path below is deliberately unreadable in the first four: all three configuration guards run
// before `std::fs::read`, so a path that cannot exist still reaches every one of them, and a test
// that needed a real key to check a guard about a missing issuer would be measuring two things.

/// Not a file, on purpose — see the section note above.
const ABSENT_KEY_PATH: &str = "/nonexistent/obolus-token-key.pem";
const TEST_ISSUER: &str = "https://issuer.invalid/obolus";

#[test]
fn a_token_key_without_an_issuer_refuses_to_start() {
    // Without `iss` every token the configured key ever minted — for any service sharing that IdP —
    // would buy inference here. The guard is in `main`, so nothing in the library suite sees it:
    // replacing the `?` with `unwrap_or_default()` leaves that suite green.
    let run = run(&[("OBOLUS_TOKEN_PUBKEY_FILE", ABSENT_KEY_PATH)]);

    run.must_have_refused_the_token_path("OBOLUS_TOKEN_ISSUER is not");
}

#[test]
fn an_empty_token_issuer_refuses_to_start() {
    // `Ok("")`, not `Err` — the unexpanded-`${VAR}` shape. An empty expected issuer no token can
    // carry would boot a token path that honours nobody, which from outside is indistinguishable
    // from a working anonymous gateway.
    let run = run(&[("OBOLUS_TOKEN_PUBKEY_FILE", ABSENT_KEY_PATH), ("OBOLUS_TOKEN_ISSUER", "")]);

    run.must_have_refused_the_token_path("OBOLUS_TOKEN_ISSUER is set but empty");
}

#[test]
fn whitespace_only_token_issuer_and_audience_refuse_like_empty_ones() {
    // All four token variables treat whitespace-only as empty. An issuer or audience of spaces is
    // one no token carries, so booting would enable a token path that honours nobody (#30).
    let issuer = run(&[("OBOLUS_TOKEN_PUBKEY_FILE", ABSENT_KEY_PATH), ("OBOLUS_TOKEN_ISSUER", "   ")]);
    issuer.must_have_refused_the_token_path("OBOLUS_TOKEN_ISSUER is set but empty");

    let audience = run(&[
        ("OBOLUS_TOKEN_PUBKEY_FILE", ABSENT_KEY_PATH),
        ("OBOLUS_TOKEN_ISSUER", TEST_ISSUER),
        ("OBOLUS_TOKEN_AUDIENCE", " \t "),
    ]);
    audience.must_have_refused_the_token_path("OBOLUS_TOKEN_AUDIENCE is set but empty");
}

#[test]
fn an_empty_token_audience_refuses_to_start() {
    // Set-but-empty is not "unset": unset means "refuse any token carrying `aud`", and an empty
    // string would instead be an audience no token can match. Two different postures, one of which
    // the operator did not choose.
    let run = run(&[
        ("OBOLUS_TOKEN_PUBKEY_FILE", ABSENT_KEY_PATH),
        ("OBOLUS_TOKEN_ISSUER", TEST_ISSUER),
        ("OBOLUS_TOKEN_AUDIENCE", ""),
    ]);

    run.must_have_refused_the_token_path("OBOLUS_TOKEN_AUDIENCE is set but empty");
}

#[test]
fn an_unreadable_token_key_refuses_to_start_and_names_the_path() {
    // The failure an operator actually hits: a secret mount that did not render. Naming the path is
    // the whole value — "No such file or directory" alone does not say which of the process's files
    // is missing.
    let run = run(&[
        ("OBOLUS_TOKEN_PUBKEY_FILE", ABSENT_KEY_PATH),
        ("OBOLUS_TOKEN_ISSUER", TEST_ISSUER),
    ]);

    run.must_have_refused_the_token_path(ABSENT_KEY_PATH);
}

#[test]
fn an_empty_token_key_path_refuses_to_start() {
    // The variable whose set-ness *picks the branch*, and the only one that had no empty check: an
    // empty value takes the `Ok` arm, so it asks for a token path while naming no key to build one
    // from. Without the empty check the orphan guard does not fire (the variable *is* set), and the
    // operator is instead pointed at whichever of issuer/key-path fails next, which is never the one
    // they actually got wrong.
    let run = run(&[("OBOLUS_TOKEN_PUBKEY_FILE", ""), ("OBOLUS_TOKEN_ISSUER", TEST_ISSUER)]);

    run.must_have_refused_the_token_path("OBOLUS_TOKEN_PUBKEY_FILE is set but empty");
}

#[test]
fn token_variables_without_a_key_refuse_to_start_rather_than_going_quiet() {
    // The one case with no symptom: the key variable never arrives, the `Err` arm takes `None`, and
    // an operator who configured a token path gets a gateway that 402s everyone — which looks
    // exactly like a correctly working anonymous one. Both variables, separately, because the guard
    // must not be satisfied by whichever one happens to be checked first.
    for orphan in ["OBOLUS_TOKEN_ISSUER", "OBOLUS_TOKEN_AUDIENCE"] {
        let run = run(&[(orphan, TEST_ISSUER)]);

        run.must_have_refused_the_token_path(orphan);
        // Both key variables, because either one would have given this operator a token path. An
        // orphan check that named only the single-key form would send someone using the array form
        // looking for a variable they deliberately did not set.
        run.must_say("without OBOLUS_TOKEN_KEYS or OBOLUS_TOKEN_PUBKEY_FILE");
    }
}

#[test]
fn a_key_set_boots_and_the_banner_names_every_key() {
    // The exec-level half of the banner check. `src/main.rs` is compiled by no test target, so this
    // is the only vantage point on whether the key set an operator configured is the key set that
    // reached the router — the unit tests can only see a verifier they built themselves.
    let alpha = temp_file("obolus-token-alpha.pem", SYNTHETIC_PUBKEY_PEM);
    let beta = temp_file("obolus-token-beta.pem", SECOND_SYNTHETIC_PUBKEY_PEM);
    let keys = format!(
        "[{{\"kid\":\"alpha\",\"file\":\"{alpha}\"}},{{\"kid\":\"beta\",\"file\":\"{beta}\"}}]"
    );
    let run = run(&[("OBOLUS_TOKEN_KEYS", &keys), ("OBOLUS_TOKEN_ISSUER", TEST_ISSUER)]);

    run.must_have_got_past_startup();
    run.must_say(TOKEN_ENABLED);
    run.must_say(&format!("\"{TEST_ISSUER}\""));
    // Sorted, and naming both: dropping either entry at the wiring site changes this line, which is
    // what makes a half-armed rotation visible from outside the process.
    run.must_say(r#"2 keys: "alpha", "beta""#);
}

#[test]
fn both_key_variables_at_once_refuse_to_start() {
    // The array form supersedes the single-key one, so accepting both would leave a verifying key
    // configured and inert — and an inert verifying key says nothing until a token signed with it
    // is refused, possibly long after the operator stopped watching.
    let key = temp_file("obolus-token-single.pem", SYNTHETIC_PUBKEY_PEM);
    let keys = format!("[{{\"kid\":\"alpha\",\"file\":\"{key}\"}}]");
    let run = run(&[
        ("OBOLUS_TOKEN_KEYS", &keys),
        ("OBOLUS_TOKEN_PUBKEY_FILE", &key),
        ("OBOLUS_TOKEN_ISSUER", TEST_ISSUER),
    ]);

    run.must_have_refused_the_token_path("are both set");
}

#[test]
fn an_empty_key_array_says_so_rather_than_blaming_supersession() {
    // The supersession message is actionable but its premise is false here: an array that arrived
    // empty configures nothing, so telling the operator it supersedes their single-key setting sends
    // them to delete the one variable that still works. Same ordering rule OBOLUS_ACCEPTS follows.
    let key = temp_file("obolus-token-empty-array.pem", SYNTHETIC_PUBKEY_PEM);

    // Whitespace-only too: an unexpanded ${VAR} in a compose file arrives looking like this, and
    // serde's "EOF while parsing a value" names no remedy the operator can act on.
    for raw in ["", "   "] {
        let run = run(&[
            ("OBOLUS_TOKEN_KEYS", raw),
            ("OBOLUS_TOKEN_PUBKEY_FILE", &key),
            ("OBOLUS_TOKEN_ISSUER", TEST_ISSUER),
        ]);

        run.must_have_refused_the_token_path("is set but empty");
        run.must_not_say("are both set");
    }
}

#[test]
fn a_malformed_key_array_refuses_rather_than_dropping_keys() {
    // Readable, so the empty-`kid` case reaches the check it is here for. Pointed at a missing file
    // it bails on the failed read instead, and would still pass with that check deleted.
    let readable = temp_file("obolus-token-malformed.pem", SYNTHETIC_PUBKEY_PEM);
    let empty_kid = format!(r#"[{{"file":"{readable}","kid":""}}]"#);

    // Each of these would otherwise arm fewer keys than the operator wrote — which is silent until
    // the missing key's tokens arrive. Each needle is that row's own refusal.
    for (raw, because) in [
        ("[]", "OBOLUS_TOKEN_KEYS is an empty array"),
        ("", "OBOLUS_TOKEN_KEYS is set but empty"),
        (r#"[{"kid":"alpha"}]"#, "OBOLUS_TOKEN_KEYS must be a JSON array"),
        (r#"[{"file":"/nope.pem","kid":"alpha"}]"#, "/nope.pem"),
        (empty_kid.as_str(), "a key has an empty kid"),
    ] {
        let run = run(&[("OBOLUS_TOKEN_KEYS", raw), ("OBOLUS_TOKEN_ISSUER", TEST_ISSUER)]);

        run.must_have_refused_the_token_path(because);
    }
}

#[test]
fn a_configured_token_path_boots_and_says_which_verifier_it_wired() {
    // The wiring test, and the reason `main` derives this line from `Access::token_path()` rather
    // than from the local variable that built it. Dropping the verifier at the wiring site — a
    // one-line mutation that turns the entire feature off with the library suite green — removes
    // this banner, because there is no token path left to describe. Read the assertions as: the
    // verifier was built, it reached the access surface, and the access surface is what was routed.
    let key = temp_file("obolus-token-key.pem", SYNTHETIC_PUBKEY_PEM);
    let run = run(&[
        ("OBOLUS_TOKEN_PUBKEY_FILE", &key),
        ("OBOLUS_TOKEN_ISSUER", TEST_ISSUER),
    ]);

    run.must_have_got_past_startup();
    run.must_say(TOKEN_ENABLED);
    // The configured issuer, quoted like every operator value, not a generic "enabled".
    run.must_say(&format!("\"{TEST_ISSUER}\""));
    // The default audience posture, stated rather than left to be inferred from silence.
    run.must_say("no audience configured");
    // And the 402 path is still live for everyone else — the whole reason this is a branch and not
    // a mode.
    run.must_say("still get the 402 challenge");
}

#[test]
fn a_configured_audience_is_named_in_the_banner() {
    // Discriminates the two audience postures at the banner, which is the operator's only view of
    // which one they are running: the paired assertion above says "no audience configured", so a
    // regression that printed one posture unconditionally fails one of the two.
    let key = temp_file("obolus-token-key-with-audience.pem", SYNTHETIC_PUBKEY_PEM);
    let run = run(&[
        ("OBOLUS_TOKEN_PUBKEY_FILE", &key),
        ("OBOLUS_TOKEN_ISSUER", TEST_ISSUER),
        ("OBOLUS_TOKEN_AUDIENCE", "obolus-test-audience"),
    ]);

    run.must_have_got_past_startup();
    run.must_say(TOKEN_ENABLED);
    run.must_say(r#"audience "obolus-test-audience""#);
    run.must_not_say("no audience configured");
}

#[test]
fn an_instance_with_no_token_configuration_announces_no_token_path() {
    // The default, and the fail-closed direction: absent `OBOLUS_TOKEN_PUBKEY_FILE` there is no
    // token path at all and every caller pays. Worth pinning because it is the negative half of the
    // shared `TOKEN_ENABLED` needle — without it, a banner that printed unconditionally would still
    // satisfy every positive assertion above.
    let run = run(&[("OBOLUS_NETWORK", TESTNET), ("OBOLUS_EXTRA", EVM_EXTRA)]);

    run.must_have_got_past_startup();
    run.must_not_say(TOKEN_ENABLED);
}

#[test]
fn a_token_refusal_never_advertises_anything_first() {
    // The token block's half of the ordering `a_refusal_never_advertises_anything_first` pins for the
    // arming guard (#42). On a real testnet, not the harness's placeholder baseline: the placeholder
    // never earns the all-clear, so its absence there would prove nothing about ordering.
    let fixture = [("OBOLUS_NETWORK", TESTNET), ("OBOLUS_EXTRA", EVM_EXTRA)];

    // The control: this fixture does print the all-clear once nothing refuses, so its absence below
    // is the ordering and not the fixture.
    let clean = run(&fixture);
    clean.must_have_got_past_startup();
    clean.must_say(ALL_CLEAR_CLAIM);

    let refused = run(&[fixture[0], fixture[1], ("OBOLUS_TOKEN_PUBKEY_FILE", ABSENT_KEY_PATH)]);
    refused.must_have_refused_the_token_path("OBOLUS_TOKEN_ISSUER is not");
    refused.must_not_say(ALL_CLEAR_CLAIM);
}

#[test]
fn a_network_refusal_is_reported_before_a_token_refusal() {
    // The other half of where the token block sits: below the arming guard, not above it. With both
    // the network and the token configuration wrong, the operator is told about the network — the
    // advertisement a client pays against — and hears about the token path once that is fixed.
    //
    // One row per refusal the block can make, since any one of them could be hoisted on its own.
    // Each needle is that refusal's own text.
    let key = temp_file("obolus-token-precedence.pem", SYNTHETIC_PUBKEY_PEM);
    let keys = format!("[{{\"kid\":\"alpha\",\"file\":\"{key}\"}}]");
    let empty_kid = format!(r#"[{{"file":"{key}","kid":""}}]"#);
    let issuer = ("OBOLUS_TOKEN_ISSUER", TEST_ISSUER);
    for (token_vars, token_refusal) in [
        (vec![("OBOLUS_TOKEN_KEYS", ""), issuer], "OBOLUS_TOKEN_KEYS is set but empty"),
        (
            vec![
                ("OBOLUS_TOKEN_KEYS", keys.as_str()),
                ("OBOLUS_TOKEN_PUBKEY_FILE", key.as_str()),
                issuer,
            ],
            "OBOLUS_TOKEN_KEYS and OBOLUS_TOKEN_PUBKEY_FILE are both set",
        ),
        (vec![("OBOLUS_TOKEN_KEYS", "[]"), issuer], "OBOLUS_TOKEN_KEYS is an empty array"),
        (
            vec![("OBOLUS_TOKEN_PUBKEY_FILE", ""), issuer],
            "OBOLUS_TOKEN_PUBKEY_FILE is set but empty",
        ),
        (vec![issuer], "without OBOLUS_TOKEN_KEYS"),
        (vec![("OBOLUS_TOKEN_PUBKEY_FILE", ABSENT_KEY_PATH)], "OBOLUS_TOKEN_ISSUER is not"),
        (
            vec![("OBOLUS_TOKEN_PUBKEY_FILE", key.as_str()), ("OBOLUS_TOKEN_ISSUER", "")],
            "OBOLUS_TOKEN_ISSUER is set but empty",
        ),
        (
            vec![("OBOLUS_TOKEN_PUBKEY_FILE", key.as_str()), issuer, ("OBOLUS_TOKEN_AUDIENCE", "")],
            "OBOLUS_TOKEN_AUDIENCE is set but empty",
        ),
        (vec![("OBOLUS_TOKEN_PUBKEY_FILE", ABSENT_KEY_PATH), issuer], ABSENT_KEY_PATH),
        (vec![("OBOLUS_TOKEN_KEYS", empty_kid.as_str()), issuer], "a key has an empty kid"),
    ] {
        let on = |network| {
            [vec![("OBOLUS_NETWORK", network), ("OBOLUS_EXTRA", EVM_EXTRA)], token_vars.clone()]
                .concat()
        };

        // The control: the token configuration alone does refuse, with this needle.
        run(&on(TESTNET)).must_have_refused_the_token_path(token_refusal);

        let run = run(&on(MAINNET));
        run.must_say("not on Obolus's pinned testnet allowlist");
        run.must_have_refused_during_startup();
        run.must_not_say(token_refusal);
    }
}

// ---- backend configuration, OBOLUS_BACKENDS_FILE (#55) ----
//
// `src/main.rs` is compiled by no test target, so these exec-level runs are the only vantage on
// whether a backend-config fault refuses at boot rather than surviving to the first paid request —
// the property the `obolus::backends` unit tests assert at the library level, checked here through
// the real binary.

#[test]
fn a_valid_single_backend_config_file_boots_and_names_the_backend() {
    let path = temp_file(
        "backends-ollama.json",
        r#"[{"id":"local","kind":"ollama","baseUrl":"http://127.0.0.1:11434"}]"#,
    );
    let run = run(&[("OBOLUS_BACKENDS_FILE", &path)]);

    run.must_have_got_past_startup();
    // The banner is read off the constructed registry, so it names the wired backend and its posture.
    run.must_say("backend \"local\"");
    run.must_say("keyless");
}

#[test]
fn a_malformed_backend_config_file_refuses_to_start() {
    let path = temp_file("backends-malformed.json", "{ not json");
    let run = run(&[("OBOLUS_BACKENDS_FILE", &path)]);

    run.must_say("backend config must be a JSON array");
    run.must_have_refused_during_startup();
}

#[test]
fn an_empty_backend_config_file_refuses_to_start() {
    // Whitespace-only too: an unexpanded ${VAR} written to the file arrives looking like this, and
    // serde's "EOF while parsing a value" names no remedy the operator can act on.
    let path = temp_file("backends-empty.json", "   \n");
    let run = run(&[("OBOLUS_BACKENDS_FILE", &path)]);

    run.must_say("is empty");
    run.must_have_refused_during_startup();
}

#[test]
fn a_set_but_empty_backend_config_path_refuses_to_start() {
    // The variable's own value carries no path — distinct from a file that exists and is empty.
    let run = run(&[("OBOLUS_BACKENDS_FILE", "")]);

    run.must_say("set but empty");
    run.must_have_refused_during_startup();
}

#[test]
fn the_backend_config_and_the_single_upstream_at_once_refuse_to_start() {
    // Supersession, as OBOLUS_ACCEPTS has with the single-chain vars: the file wins and the variable
    // sits inert, so serving a backend the operator did not think they configured must refuse.
    let path = temp_file(
        "backends-super.json",
        r#"[{"id":"local","kind":"ollama","baseUrl":"http://127.0.0.1:11434"}]"#,
    );
    let run = run(&[
        ("OBOLUS_BACKENDS_FILE", &path),
        ("OBOLUS_UPSTREAM_URL", "http://127.0.0.1:11434"),
    ]);

    run.must_say("both set");
    run.must_have_refused_during_startup();
}

#[test]
fn multiple_named_backends_boot_and_are_named() {
    // Routing across backends is implemented (S2), so more than one backend is no longer a refusal.
    // Each declares an explicit model, so the registry is unambiguous; the banner names both.
    let path = temp_file(
        "backends-multi.json",
        r#"[{"id":"fast","kind":"ollama","baseUrl":"http://10.0.0.1:11434","models":["llama3"]},{"id":"big","kind":"ollama","baseUrl":"http://10.0.0.2:11434","models":["llama3:70b"]}]"#,
    );
    let run = run(&[("OBOLUS_BACKENDS_FILE", &path)]);

    run.must_have_got_past_startup();
    run.must_say("backend \"fast\"");
    run.must_say("backend \"big\"");
    // Model names are operator values too, quoted like the rest (#16).
    run.must_say(r#"serves "llama3")"#);
    run.must_say(r#"serves "llama3:70b")"#);
}

#[test]
fn a_catch_all_backend_alongside_named_ones_refuses_to_start() {
    // A backend with no models is a catch-all; declared alongside named siblings it would silently
    // swallow their traffic, so it is refused at boot — the S2 form of the old one-backend rule.
    let path = temp_file(
        "backends-catchall.json",
        r#"[{"id":"named","kind":"ollama","baseUrl":"http://10.0.0.1","models":["llama3"]},{"id":"greedy","kind":"ollama","baseUrl":"http://10.0.0.2"}]"#,
    );
    let run = run(&[("OBOLUS_BACKENDS_FILE", &path)]);

    run.must_say("catch-all");
    run.must_have_refused_during_startup();
}

#[test]
fn backends_sharing_an_id_refuse_to_start() {
    let path = temp_file(
        "backends-dupid.json",
        r#"[{"id":"dup","kind":"ollama","baseUrl":"http://10.0.0.1","models":["llama3"]},{"id":"dup","kind":"ollama","baseUrl":"http://10.0.0.2","models":["mistral"]}]"#,
    );
    let run = run(&[("OBOLUS_BACKENDS_FILE", &path)]);

    run.must_say("id \"dup\"");
    run.must_have_refused_during_startup();
}

#[test]
fn an_anthropic_compat_backend_refuses_as_not_implemented() {
    let path = temp_file(
        "backends-anthropic.json",
        r#"[{"id":"claude","kind":"anthropic-compat","baseUrl":"http://proxy"}]"#,
    );
    let run = run(&[("OBOLUS_BACKENDS_FILE", &path)]);

    run.must_say("not implemented yet");
    run.must_have_refused_during_startup();
}

#[test]
fn an_openai_compat_backend_with_an_unreadable_key_file_refuses_to_start() {
    // The end-to-end form of DoD item 4: a key problem is a boot refusal, not a first-request 500.
    let path = temp_file(
        "backends-badkey.json",
        r#"[{"id":"api","kind":"openai-compat","baseUrl":"http://proxy","keyFile":"/nonexistent/obolus-key"}]"#,
    );
    let run = run(&[("OBOLUS_BACKENDS_FILE", &path)]);

    run.must_say("could not read keyFile");
    run.must_have_refused_during_startup();
}

#[test]
fn an_openai_compat_backend_with_a_readable_key_boots_and_never_prints_the_key() {
    // The keyed path boots, the banner reports it keyed — and, the discriminating assertion, the
    // resolved credential appears nowhere in the startup output. A regression that logged the token
    // (a stray Debug, a "wired key X" line) would still boot and still say "keyed", so the
    // must_not_say is what actually guards the secret.
    let secret = "sk-test-do-not-log-4242";
    let key = temp_file("obolus-openai-key", &format!("{secret}\n"));
    let config = format!(
        r#"[{{"id":"api","kind":"openai-compat","baseUrl":"http://127.0.0.1:9000","keyFile":"{key}"}}]"#
    );
    let path = temp_file("backends-keyed.json", &config);
    let run = run(&[("OBOLUS_BACKENDS_FILE", &path)]);

    run.must_have_got_past_startup();
    run.must_say("keyed");
    run.must_not_say(secret);
}

// ---- telemetry (#58) ----

#[test]
fn telemetry_defaults_to_one_json_line_per_request_on_stdout() {
    // Read off the sink the routed `Access` holds, so this line proves the sink reached the router —
    // the same standard as the bearer-token banner.
    let run = run(&[]);
    run.must_have_got_past_startup();
    run.must_say("obolus: telemetry: one JSON line per request on stdout");
}

#[test]
fn telemetry_can_be_switched_off() {
    let run = run(&[("OBOLUS_TELEMETRY", "off")]);
    run.must_have_got_past_startup();
    run.must_say("obolus: telemetry: off");
    run.must_not_say("one JSON line per request");
}

#[test]
fn an_unknown_telemetry_value_refuses_before_advertising_anything() {
    // A typo of `off` must not leave telemetry on, nor one of `stdout` switch it off.
    let run = run(&[("OBOLUS_TELEMETRY", "of")]);
    run.must_say("is not a telemetry sink");
    run.must_have_refused_during_startup();
    run.must_not_say(ADVERTISEMENT_LINE);
}

/// A running `obolus` that actually serves — unlike [`run`], whose child always dies at `bind`.
/// For the tests that need a request to flow. Killed on drop, so a failing assertion cannot leave
/// the process behind.
///
/// Hermetic by what it is asked to do: it binds loopback port 0, and the requests these tests send
/// carry no payment, so the gateway answers with a challenge without dialing the facilitator (a
/// discard-port URL) or the upstream.
struct Live {
    child: std::process::Child,
    addr: String,
    stdout: std::sync::mpsc::Receiver<String>,
    /// Held for the life of the process, though nothing reads it after startup: dropping it ends
    /// the forwarding thread, which closes the pipe, and the server's next stderr line would then
    /// fail with EPIPE — which `eprintln!` turns into a panic.
    stderr: std::sync::mpsc::Receiver<String>,
}

impl Drop for Live {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Live {
    /// The next line the process writes to stdout, if one arrives within `wait`.
    fn next_stdout_line(&self, wait: std::time::Duration) -> Option<String> {
        self.stdout.recv_timeout(wait).ok()
    }
}

/// Forward each line `reader` produces to a channel, on a thread, so no read can block a test.
fn lines_to_channel(reader: impl std::io::Read + Send + 'static) -> std::sync::mpsc::Receiver<String> {
    use std::io::BufRead as _;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(reader).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    rx
}

fn serve_live(vars: &[(&str, &str)]) -> Live {
    let mut cmd = Command::new(server_bin());
    for (key, _) in std::env::vars() {
        if key.starts_with(OBOLUS_PREFIX) {
            cmd.env_remove(key);
        }
    }
    cmd.env("OBOLUS_ADDR", "127.0.0.1:0");
    cmd.env("OBOLUS_FACILITATOR_URL", "http://127.0.0.1:9/facilitator");
    for (key, value) in vars {
        cmd.env(key, value);
    }
    cmd.stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().expect("start the server binary");
    let stdout = lines_to_channel(child.stdout.take().expect("piped stdout"));
    let stderr = lines_to_channel(child.stderr.take().expect("piped stderr"));
    let mut live = Live { child, addr: String::new(), stdout, stderr };

    // The bound address comes from the post-bind line, which names the port the listener actually
    // got. Every wait is bounded; the lines seen so far go into the failure message, so a child that
    // refused or crashed says why rather than timing out mutely.
    const LISTENING: &str = "obolus: listening on http://";
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    let mut seen = Vec::new();
    while live.addr.is_empty() {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        match live.stderr.recv_timeout(left) {
            Ok(line) => {
                if let Some(addr) = line.strip_prefix(LISTENING) {
                    live.addr = addr.to_string();
                }
                seen.push(line);
            }
            Err(_) => panic!("the server never reported listening; stderr so far:\n{}", seen.join("\n")),
        }
    }
    live
}

/// POST an unpaid completion request and return the raw HTTP response.
fn post_unpaid(addr: &str) -> String {
    post_unpaid_body(addr, r#"{"model":"test","max_tokens":256,"messages":[]}"#)
}

/// POST an unpaid completion request carrying `body`, and return the raw HTTP response.
fn post_unpaid_body(addr: &str, body: &str) -> String {
    use std::io::{Read as _, Write as _};
    let mut stream = std::net::TcpStream::connect(addr).expect("connect to the server");
    stream.set_read_timeout(Some(std::time::Duration::from_secs(10))).unwrap();
    write!(
        stream,
        "POST /v1/chat/completions HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).expect("read the response");
    response
}

#[test]
fn a_request_to_the_running_binary_is_recorded_as_one_json_line_on_stdout() {
    // The end-to-end claim the library tests cannot make: `main` installs the stdout sink, the
    // writer thread drains it, and a real request produces a real line. Matched by substring —
    // this target is std-only — on the discriminator and the fields this request determines.
    let live = serve_live(&[]);
    let response = post_unpaid(&live.addr);
    assert!(response.starts_with("HTTP/1.1 402"), "expected a challenge; got:\n{response}");

    let line = live
        .next_stdout_line(std::time::Duration::from_secs(10))
        .expect("no telemetry line on stdout");
    assert!(line.starts_with(r#"{"v":1,"kind":"request","#), "{line}");
    assert!(line.contains(r#""outcome":"payment_required""#), "{line}");
    assert!(line.contains(r#""access":"payment""#), "{line}");
    assert!(line.contains(r#""revenue":"0""#), "{line}");
    assert!(line.contains(r#""upstream_invoked":false"#), "{line}");
}

// ---- the payment window (#83) ----

#[test]
fn an_unset_payment_window_advertises_five_minutes() {
    // The reference servers' default. Read off a real challenge rather than the banner, because the
    // challenge is what a client signs against.
    let live = serve_live(&[]);
    let response = post_unpaid(&live.addr);
    assert!(response.starts_with("HTTP/1.1 402"), "expected a challenge; got:\n{response}");
    assert!(response.contains(r#""maxTimeoutSeconds":300"#), "{response}");
}

// ---- the challenge description (#115) ----

#[test]
fn the_challenge_carries_the_default_description_unless_told_to_omit_it() {
    // Read off real challenges, since the wire is what a client parses. The default is the
    // positive control: without it, the omitted case would pass on a binary that never sends one.
    let default = serve_live(&[]);
    let response = post_unpaid(&default.addr);
    assert!(response.starts_with("HTTP/1.1 402"), "expected a challenge; got:\n{response}");
    assert!(response.contains(r#""description":"One inference request""#), "{response}");

    let omitted = serve_live(&[("OBOLUS_OMIT_DESCRIPTION", "1")]);
    let response = post_unpaid(&omitted.addr);
    assert!(response.starts_with("HTTP/1.1 402"), "expected a challenge; got:\n{response}");
    assert!(response.contains(r#""resource":{"url":"#), "{response}");
    assert!(!response.contains(r#""description""#), "{response}");
}

// ---- the challenge, byte for byte (#94) ----

/// The body and the `PAYMENT-REQUIRED` header value of a raw 402 response.
fn challenge_bytes(response: &str) -> (&str, &str) {
    assert!(response.starts_with("HTTP/1.1 402"), "expected a challenge; got:\n{response}");
    let (head, body) = response.split_once("\r\n\r\n").expect("a head and a body");
    let header = head
        .lines()
        .find_map(|line| line.strip_prefix("payment-required: "))
        .unwrap_or_else(|| panic!("no PAYMENT-REQUIRED header in:\n{head}"));
    (body, header)
}

/// `value` with the edges every free-text field an operator sets gets in the pins below: a space
/// at each end, then a line separator and a bidi override before the trailing space. Nothing
/// trims or rejects these on the way to the wire today, JSON leaves all of them raw, and the log
/// escapers (`escape_controls`, `legible`) rewrite the last two, so a refactor that trimmed,
/// escaped or quoted any of these fields on the way to the wire would change the pinned bytes.
/// Because JSON escapes none of the edge characters, the wire form of an edged value is the edged
/// wire form of its core.
fn edged(value: &str) -> String {
    format!(" {value}\u{2028}\u{202E} ")
}

/// A JSON string literal holding `value`, which must need no JSON escaping beyond what it carries.
fn quoted(value: &str) -> String {
    format!("\"{value}\"")
}

#[test]
fn the_challenge_from_an_accepts_array_is_pinned_byte_for_byte() {
    // Pins the path from operator configuration to the bytes a client signs against, so the
    // refactor in #94 (an operator offer type converted to the wire type at one point) can show
    // it changed nothing. Every free-text field is `edged`; the description's core also holds
    // non-ASCII, a quote and a backslash, the URL a query (a URL printed for a log drops it), the
    // first `extra` keys out of order and a nested value, and the two entries come in a set order.
    let url = edged("https://gateway.example/v1/chat/completions?tier=a&x=1");
    let description = edged(r#"Café — "one" \ request"#);
    let (asset1, pay_to1, name1) = (
        edged("0xTEST-ASSET-ADDRESS-NOT-REAL"),
        edged("0xTEST-PAY-TO-ADDRESS-NOT-REAL"),
        edged("TEST-TOKEN-NOT-REAL"),
    );
    let (asset2, pay_to2, name2) = (
        edged("0xSECOND-TEST-ASSET-NOT-REAL"),
        edged("0xSECOND-TEST-PAY-TO-NOT-REAL"),
        edged("SECOND-TEST-TOKEN"),
    );
    let accepts = [
        r#"[{"network":"eip155:84532","asset":"#,
        &quoted(&asset1),
        r#","payTo":"#,
        &quoted(&pay_to1),
        r#","amount":"1000","extra":{"version":"1","name":"#,
        &quoted(&name1),
        r#","nested":{"z":1,"a":[true,null]}}},{"network":"eip155:421614","asset":"#,
        &quoted(&asset2),
        r#","payTo":"#,
        &quoted(&pay_to2),
        r#","amount":"25","extra":{"name":"#,
        &quoted(&name2),
        r#","version":"2"}}]"#,
    ]
    .concat();
    let live = serve_live(&[
        ("OBOLUS_ACCEPTS", accepts.as_str()),
        ("OBOLUS_DESCRIPTION", description.as_str()),
        ("OBOLUS_RESOURCE", url.as_str()),
        ("OBOLUS_MAX_TIMEOUT_SECS", "120"),
    ]);
    let response = post_unpaid(&live.addr);
    let (body, header) = challenge_bytes(&response);
    // Every edge arrives raw and untrimmed; only the description's quote and backslash are
    // JSON-escaped. `extra`'s keys come out sorted, not as written: serde_json's map is ordered.
    let expected = [
        r#"{"x402Version":2,"resource":{"url":"#,
        &quoted(&url),
        r#","description":"#,
        &quoted(&edged(r#"Café — \"one\" \\ request"#)),
        r#","mimeType":"application/json"},"accepts":[{"scheme":"exact","network":"eip155:84532","#,
        r#""amount":"1000","asset":"#,
        &quoted(&asset1),
        r#","payTo":"#,
        &quoted(&pay_to1),
        r#","maxTimeoutSeconds":120,"extra":{"name":"#,
        &quoted(&name1),
        r#","nested":{"a":[true,null],"z":1},"version":"1"}},"#,
        r#"{"scheme":"exact","network":"eip155:421614","amount":"25","asset":"#,
        &quoted(&asset2),
        r#","payTo":"#,
        &quoted(&pay_to2),
        r#","maxTimeoutSeconds":120,"extra":{"name":"#,
        &quoted(&name2),
        r#","version":"2"}}]}"#,
    ]
    .concat();
    assert_eq!(body, expected);
    // Standard base64 of exactly the body above (checked with `base64 -D` when pinned).
    assert_eq!(
        header,
        concat!(
            "eyJ4NDAyVmVyc2lvbiI6MiwicmVzb3VyY2UiOnsidXJsIjoiIGh0dHBzOi8vZ2F0ZXdheS5leGFtcGxlL3Yx",
            "L2NoYXQvY29tcGxldGlvbnM/dGllcj1hJng9MeKAqOKAriAiLCJkZXNjcmlwdGlvbiI6IiBDYWbDqSDigJQg",
            "XCJvbmVcIiBcXCByZXF1ZXN04oCo4oCuICIsIm1pbWVUeXBlIjoiYXBwbGljYXRpb24vanNvbiJ9LCJhY2Nl",
            "cHRzIjpbeyJzY2hlbWUiOiJleGFjdCIsIm5ldHdvcmsiOiJlaXAxNTU6ODQ1MzIiLCJhbW91bnQiOiIxMDAw",
            "IiwiYXNzZXQiOiIgMHhURVNULUFTU0VULUFERFJFU1MtTk9ULVJFQUzigKjigK4gIiwicGF5VG8iOiIgMHhU",
            "RVNULVBBWS1UTy1BRERSRVNTLU5PVC1SRUFM4oCo4oCuICIsIm1heFRpbWVvdXRTZWNvbmRzIjoxMjAsImV4",
            "dHJhIjp7Im5hbWUiOiIgVEVTVC1UT0tFTi1OT1QtUkVBTOKAqOKAriAiLCJuZXN0ZWQiOnsiYSI6W3RydWUs",
            "bnVsbF0sInoiOjF9LCJ2ZXJzaW9uIjoiMSJ9fSx7InNjaGVtZSI6ImV4YWN0IiwibmV0d29yayI6ImVpcDE1",
            "NTo0MjE2MTQiLCJhbW91bnQiOiIyNSIsImFzc2V0IjoiIDB4U0VDT05ELVRFU1QtQVNTRVQtTk9ULVJFQUzi",
            "gKjigK4gIiwicGF5VG8iOiIgMHhTRUNPTkQtVEVTVC1QQVktVE8tTk9ULVJFQUzigKjigK4gIiwibWF4VGlt",
            "ZW91dFNlY29uZHMiOjEyMCwiZXh0cmEiOnsibmFtZSI6IiBTRUNPTkQtVEVTVC1UT0tFTuKAqOKAriAiLCJ2",
            "ZXJzaW9uIjoiMiJ9fV19",
        )
    );
}

#[test]
fn the_challenge_from_the_single_chain_variables_is_pinned_byte_for_byte() {
    // The other door into the challenge, with the description omitted; every free-text field is
    // `edged`, as in the accepts-array pin. That includes the network: a network off the testnet
    // allowlist is admitted when armed by name, verbatim, so it is free text too. The chain id is
    // synthetic, so no real network is armed.
    let network = edged("eip155:999999999");
    let url = edged("https://gateway.example/v1/chat/completions");
    let asset = edged("0xTEST-ASSET-ADDRESS-NOT-REAL");
    let pay_to = edged("0xTEST-PAY-TO-ADDRESS-NOT-REAL");
    let name = edged("TEST-TOKEN-NOT-REAL");
    let extra = [r#"{"name":"#, &quoted(&name), r#","version":"1"}"#].concat();
    let live = serve_live(&[
        ("OBOLUS_NETWORK", network.as_str()),
        ("OBOLUS_ALLOW_MAINNET", network.as_str()),
        ("OBOLUS_ASSET", asset.as_str()),
        ("OBOLUS_PAY_TO", pay_to.as_str()),
        ("OBOLUS_PRICE", "7"),
        ("OBOLUS_EXTRA", extra.as_str()),
        ("OBOLUS_OMIT_DESCRIPTION", "1"),
        ("OBOLUS_RESOURCE", url.as_str()),
    ]);
    let response = post_unpaid(&live.addr);
    let (body, header) = challenge_bytes(&response);
    let expected = [
        r#"{"x402Version":2,"resource":{"url":"#,
        &quoted(&url),
        r#","mimeType":"application/json"},"accepts":[{"scheme":"exact","network":"#,
        &quoted(&network),
        r#","amount":"7","asset":"#,
        &quoted(&asset),
        r#","payTo":"#,
        &quoted(&pay_to),
        r#","maxTimeoutSeconds":300,"extra":{"name":"#,
        &quoted(&name),
        r#","version":"1"}}]}"#,
    ]
    .concat();
    assert_eq!(body, expected);
    // Standard base64 of exactly the body above (checked with `base64 -D` when pinned).
    assert_eq!(
        header,
        concat!(
            "eyJ4NDAyVmVyc2lvbiI6MiwicmVzb3VyY2UiOnsidXJsIjoiIGh0dHBzOi8vZ2F0ZXdheS5leGFtcGxlL3Yx",
            "L2NoYXQvY29tcGxldGlvbnPigKjigK4gIiwibWltZVR5cGUiOiJhcHBsaWNhdGlvbi9qc29uIn0sImFjY2Vw",
            "dHMiOlt7InNjaGVtZSI6ImV4YWN0IiwibmV0d29yayI6IiBlaXAxNTU6OTk5OTk5OTk54oCo4oCuICIsImFt",
            "b3VudCI6IjciLCJhc3NldCI6IiAweFRFU1QtQVNTRVQtQUREUkVTUy1OT1QtUkVBTOKAqOKAriAiLCJwYXlU",
            "byI6IiAweFRFU1QtUEFZLVRPLUFERFJFU1MtTk9ULVJFQUzigKjigK4gIiwibWF4VGltZW91dFNlY29uZHMi",
            "OjMwMCwiZXh0cmEiOnsibmFtZSI6IiBURVNULVRPS0VOLU5PVC1SRUFM4oCo4oCuICIsInZlcnNpb24iOiIx",
            "In19XX0=",
        )
    );
}

#[test]
fn an_empty_description_refuses_and_names_the_omit_flag() {
    let run = run(&[("OBOLUS_DESCRIPTION", "")]);
    run.must_say("OBOLUS_DESCRIPTION is set but empty");
    run.must_say("OBOLUS_OMIT_DESCRIPTION=1");
    run.must_have_refused_during_startup();
}

#[test]
fn the_omit_flag_alongside_a_description_or_with_another_value_refuses() {
    let both = run(&[("OBOLUS_OMIT_DESCRIPTION", "1"), ("OBOLUS_DESCRIPTION", "GPU minute")]);
    both.must_say("OBOLUS_DESCRIPTION and OBOLUS_OMIT_DESCRIPTION are both set");
    both.must_have_refused_during_startup();

    let junk = run(&[("OBOLUS_OMIT_DESCRIPTION", "true")]);
    junk.must_say("the only value it takes is 1");
    junk.must_have_refused_during_startup();
}

#[test]
fn a_payment_window_the_settle_reserve_would_swallow_refuses_to_start() {
    // 15 s is the reserve kept for settlement, so a 15 s window leaves no upstream any time at all.
    let run = run(&[("OBOLUS_MAX_TIMEOUT_SECS", "15")]);
    run.must_say(BAILED);
    run.must_say("OBOLUS_MAX_TIMEOUT_SECS must be greater than 15");
    run.must_have_refused_during_startup();
}

#[test]
fn a_payment_window_one_second_past_the_reserve_boots_and_names_the_upstream_budget() {
    let run = run(&[("OBOLUS_MAX_TIMEOUT_SECS", "16")]);
    run.must_have_got_past_startup();
    run.must_say("obolus: payment window 16 s");
    run.must_say("response head within 1 s");
}

#[test]
fn with_telemetry_off_the_running_binary_writes_nothing_to_stdout() {
    let live = serve_live(&[("OBOLUS_TELEMETRY", "off")]);
    let response = post_unpaid(&live.addr);
    assert!(response.starts_with("HTTP/1.1 402"), "expected a challenge; got:\n{response}");
    // A line, were one written, arrives within milliseconds of the response; a second is ample.
    let line = live.next_stdout_line(std::time::Duration::from_secs(1));
    assert_eq!(line, None, "telemetry is off, yet stdout carried a line");
}

// ---- the output cap (#31) ----

#[test]
fn an_unset_output_cap_is_4096_and_the_banner_says_so() {
    let run = run(&[]);
    run.must_have_got_past_startup();
    run.must_say("obolus: output cap 4096 tokens");
}

#[test]
fn a_configured_output_cap_is_the_one_the_banner_names() {
    let run = run(&[("OBOLUS_MAX_OUTPUT_TOKENS", "8")]);
    run.must_have_got_past_startup();
    run.must_say("obolus: output cap 8 tokens");
}

#[test]
fn an_output_cap_of_zero_junk_or_nothing_refuses_to_start() {
    for (value, because) in [
        ("0", "OBOLUS_MAX_OUTPUT_TOKENS must be greater than 0"),
        ("lots", "is not a positive whole number of tokens"),
        ("-5", "is not a positive whole number of tokens"),
        ("", "OBOLUS_MAX_OUTPUT_TOKENS is set but empty"),
        ("  ", "OBOLUS_MAX_OUTPUT_TOKENS is set but empty"),
    ] {
        let run = run(&[("OBOLUS_MAX_OUTPUT_TOKENS", value)]);
        run.must_say(BAILED);
        run.must_say(because);
        run.must_have_refused_during_startup();
    }
}

#[test]
fn the_running_binary_enforces_the_configured_output_cap() {
    // The wiring from the variable to the gateway, which no library test can see: `main` is
    // compiled by no test target.
    let live = serve_live(&[("OBOLUS_MAX_OUTPUT_TOKENS", "8")]);
    let over = post_unpaid_body(&live.addr, r#"{"model":"test","max_tokens":9,"messages":[]}"#);
    assert!(over.starts_with("HTTP/1.1 400"), "expected a refusal; got:\n{over}");
    assert!(over.contains("at most 8"), "{over}");
    let at = post_unpaid_body(&live.addr, r#"{"model":"test","max_tokens":8,"messages":[]}"#);
    assert!(at.starts_with("HTTP/1.1 402"), "expected a challenge; got:\n{at}");
}

#[test]
fn the_running_binary_refuses_a_request_without_max_tokens() {
    let live = serve_live(&[]);
    let response = post_unpaid_body(&live.addr, r#"{"model":"test","messages":[]}"#);
    assert!(response.starts_with("HTTP/1.1 400"), "expected a refusal; got:\n{response}");
    assert!(response.contains("max_tokens is required"), "{response}");
    let line = live
        .next_stdout_line(std::time::Duration::from_secs(10))
        .expect("no telemetry line on stdout");
    assert!(line.contains(r#""outcome":"output_cap_refused""#), "{line}");
}

#[test]
fn every_documented_variable_is_covered_by_the_prefix_sweep() {
    // The sweep is the mechanism and cannot drift; this only holds the documentation list honest,
    // so an entry that would NOT be cleared can never be listed as though it were. If `main` ever
    // grows a configuration variable outside the `OBOLUS_` namespace, this test cannot see it —
    // that is the residual, and the fix is to keep the namespace, not to reintroduce a hand-list.
    for var in OBOLUS_VARS {
        assert!(
            var.starts_with(OBOLUS_PREFIX),
            "{var:?} is documented as cleared but does not carry {OBOLUS_PREFIX:?}, so the sweep \
             in `run` never clears it"
        );
    }
}

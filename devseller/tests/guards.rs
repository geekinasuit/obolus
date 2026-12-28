//! `main`'s startup refusals, exercised through the real `obolus-devseller` binary.
//!
//! # Why this exists as an exec test
//!
//! Every guard in `main` is unreachable from a unit test: `src/main.rs` is the binary's crate root,
//! and the checks it performs are statements in `main` rather than functions anything else calls.
//! Deleting the placeholder refusal, handing `check_arming` every advertised id as armed, or moving
//! either below the advertisement banner all compile and leave the unit suite fully green.
//! (Building the gateway *without* the guard does not compile — `Gateway::new` takes the guard's
//! witness type — but the banner is printed before the constructor, and that ordering is this
//! file's to hold.)
//!
//! So these tests run the shipped binary and read its behaviour off stderr. That is the only
//! vantage point from which "the guard runs, and runs *before* anything is advertised" is a
//! checkable claim rather than an assertion in a comment.
//!
//! # Why it terminates
//!
//! Same device as `obolus`'s `server_arming` suite: the harness holds a loopback port open and
//! hands that address to the child, so every startup check and every banner runs to completion and
//! then `bind` fails. Termination is a property of the *last* line of startup, which is what makes
//! everything printed before it observable — including, deliberately, the lines a refused
//! configuration must NOT print.
//!
//! The non-loopback tests cannot use that trick, because the address under test is by definition
//! not the one the harness is holding. They use [`UNBINDABLE`] instead — see there.
//!
//! # Why it is hermetic
//!
//! Nothing dials anything. `OllamaUpstream::new` only parses its URL; the client is lazy and
//! connects on first request, which never happens because the process dies at bind. The upstream
//! URL below points at a discard port that is never contacted, and this binary has no facilitator
//! to reach — it verifies offline.

use std::net::TcpListener;
use std::process::Command;

/// The prefix every variable `main` reads shares. Every inherited variable carrying it is cleared
/// before each run — by sweep, not by a hand-maintained list, which would drift silently and in the
/// *unsafe* direction: a variable added to `main` but not to the list stays inherited.
const OBOLUS_PREFIX: &str = "OBOLUS_";

/// The variables `main` reads today. Documentation and a drift alarm, **not** the clearing
/// mechanism. Held honest by `every_documented_variable_is_covered_by_the_prefix_sweep`.
const OBOLUS_VARS: &[&str] = &[
    "OBOLUS_ADDR",
    "OBOLUS_UPSTREAM_URL",
    "OBOLUS_RESOURCE",
    "OBOLUS_DESCRIPTION",
    "OBOLUS_OMIT_DESCRIPTION",
    "OBOLUS_MAX_OUTPUT_TOKENS",
    "OBOLUS_ACCEPTS",
    "OBOLUS_NETWORK",
    "OBOLUS_PRICE",
    "OBOLUS_PAY_TO",
    "OBOLUS_ASSET",
    "OBOLUS_EXTRA",
    "OBOLUS_ALLOW_MAINNET",
    "OBOLUS_DEV_VERIFY",
    "OBOLUS_DEV_REJECT_REASON",
    "OBOLUS_DEV_SETTLE",
    "OBOLUS_DEV_SETTLE_REASON",
    "OBOLUS_DEV_SETTLE_DELAY_SECS",
    "OBOLUS_DEV_TOKEN_NAME",
    "OBOLUS_DEV_TOKEN_VERSION",
    "OBOLUS_DEV_ALLOW_OPEN_PROXY",
];

/// Base mainnet — a real chain id, on no testnet allowlist. What `check_arming` exists to catch,
/// and what this binary refuses with no override available.
const MAINNET: &str = "eip155:8453";

/// Base Sepolia — the testnet this binary expects to run on.
const TESTNET: &str = "eip155:84532";

/// Obolus's own placeholder id, invented so no chain could match it. `is_provably_testnet` admits
/// it through a clause of its own, so `check_arming` passes it and the *second* guard is the only
/// thing that refuses it.
const PLACEHOLDER_NETWORK: &str = "test-network-not-a-real-caip2";

/// A syntactically valid 20-byte asset address for the runs that must get *past* startup: under
/// `verify` mode every advertised option has to yield an EIP-712 domain, and the built-in
/// placeholder asset is not hex.
///
/// The all-zero address deliberately — the EVM burn address, which is no token contract anywhere,
/// so nothing here resembles a real deployment. What it needs to be is parseable, not plausible.
const SYNTHETIC_ASSET: &str = "0x0000000000000000000000000000000000000000";

/// A syntactically valid recipient, for the same reason and with the same disclaimer as
/// [`SYNTHETIC_ASSET`]. The built-in placeholder `payTo` is not hex, and startup refuses it in every
/// verification mode because it is what a client has to name in the authorization it signs.
///
/// Deliberately a different value from [`SYNTHETIC_ASSET`]: if the two matched, code that compared
/// the wrong one of the pair would still pass every assertion here.
const SYNTHETIC_PAY_TO: &str = "0x000000000000000000000000000000000000dead";

/// The `extra` every EVM option here advertises: the token's EIP-712 domain, which an EVM `exact`
/// option has to carry and which is what this binary verifies under.
///
/// Deliberately not USDC's real domain, for the same reason [`SYNTHETIC_ASSET`] is the burn address:
/// nothing here should resemble a real deployment, and nothing here can tell whether a domain is
/// right for a contract anyway — it verifies under whatever it advertised.
const SYNTHETIC_EXTRA: &str = r#"{"name":"TEST-TOKEN-NOT-REAL","version":"1"}"#;

/// A second syntactically valid asset, for the one fixture that needs two *distinct* assets on a
/// single network. Same disclaimer as [`SYNTHETIC_ASSET`]: parseable, not plausible.
///
/// Distinct from both of its neighbours on purpose. A duplicate-option fixture whose two entries
/// matched in every field would also be refused, but by a check that could be comparing whole
/// entries rather than `(scheme, network)` — and the whole point of that refusal is that it keys on
/// `(scheme, network)` alone, *despite* the pair naming different assets.
const SECOND_SYNTHETIC_ASSET: &str = "0x000000000000000000000000000000000000beef";

/// The built-in `payTo`, which `obolus` boots on and this binary refuses. Not an address at all, so
/// the refusal is about being unpayable rather than about being the wrong recipient.
const PLACEHOLDER_PAY_TO: &str = "0xTEST-PAY-TO-ADDRESS-NOT-REAL";

/// Solana Devnet, one of the nine non-EVM testnets on Obolus's pinned allowlist. Its recipients are
/// base58 rather than 20-byte hex, which is why the `payTo` check is scoped to EVM options.
const SOLANA_DEVNET: &str = "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1";

/// The built-in placeholder asset: not an address, so no EIP-712 domain can be built from it.
///
/// Load-bearing in two opposite directions. Under `verify` an option carrying it must refuse,
/// because the domain is what a signature would be checked against. On an **EVM** option under
/// `accept` it must *not* reach the recipient check — which is why
/// [`an_evm_option_is_still_checked_when_its_recipient_is_not_hex_shaped`] pairs it with a bad
/// recipient rather than using a decodable asset. Without that pairing, "the network is not EVM" and
/// "no domain can be built for this option" agree on every value in this file, so a recipient check
/// re-keyed to the asset holds the whole suite up while letting an unpayable EVM option advertise.
const UNVERIFIABLE_ASSET: &str = "0xTEST-ASSET-ADDRESS-NOT-REAL";

/// An address in RFC 5737's TEST-NET-1 documentation range, which is not assigned to any interface
/// on any host — so `bind` fails immediately with `EADDRNOTAVAIL`.
///
/// This is how the non-loopback tests terminate. The harness's occupied-port trick cannot serve
/// them: the whole point of those runs is an address other than the one the harness holds. Binding
/// `0.0.0.0` on the held port would *probably* also fail, but "probably" is the wrong property for
/// a test whose other outcome is a process that serves forever on every interface. An address that
/// cannot exist fails deterministically and exposes nothing on the way.
const UNBINDABLE: &str = "192.0.2.1:8404";

/// The line `main` prints immediately after the last guard and before anything else, so its
/// presence is the observable boundary between "refused during startup" and "got past startup".
///
/// The child's *exit status* cannot be that boundary: the harness deliberately makes `bind` fail,
/// so every run in this file exits non-zero whether it refused or booted. An `assert!(!exited_ok)`
/// would be true by construction and would keep passing with every guard deleted.
const PAST_STARTUP: &str = "starting on";

/// Every line `main` prints is prefixed; every `anyhow` bail is prefixed by the runtime. One of the
/// two must appear or the child never got as far as running `main` at all.
const STARTUP_LINE: &str = "obolus-devseller: ";
const BAILED: &str = "Error:";

/// The distinctive fragment of the advertisement line — what a refusal must not have printed first.
///
/// Not the bare word `advertising`, which also appears in the placeholder refusal's own text: a
/// negative assertion against that would be satisfied by unrelated wording rather than by the
/// property under test.
const ADVERTISEMENT_LINE: &str = "payment option(s)";

/// The non-loopback warning, asserted both present and absent below. One shared constant so the
/// negative cannot rot into an always-true pass while the positive keeps it honest.
const BEYOND_LOOPBACK: &str = "BOUND BEYOND LOOPBACK";

/// The open-proxy refusal's distinctive claim.
const OPEN_PROXY: &str = "this configuration is an open proxy";

struct Run {
    stderr: String,
}

impl Run {
    fn says(&self, needle: &str) -> bool {
        self.stderr.contains(needle)
    }

    /// Assert on the whole captured stderr, and print it when the assertion fails — a bare
    /// `assert!(run.says(..))` on a startup banner gives no clue which branch ran.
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

    /// A guard fired: the process never reached `bind`, and never advertised anything either.
    fn must_have_refused_during_startup(&self) {
        self.must_say(BAILED);
        self.must_not_say(PAST_STARTUP);
        self.must_not_say(ADVERTISEMENT_LINE);
    }

    /// The guards let this configuration through: the process reached `bind` (and then failed,
    /// which is how it terminated at all).
    fn must_have_got_past_startup(&self) {
        self.must_say(PAST_STARTUP);
    }

    /// The advertised option set was refused: the binary bailed for the stated reason, and
    /// advertised nothing on the way.
    ///
    /// Deliberately **not** [`Self::must_have_refused_during_startup`]. That one asserts the absence
    /// of [`PAST_STARTUP`], which `main` prints as soon as the guard block passes — and the payment
    /// options are constructed after that line, because the constructor consumes the upstream and
    /// the token domain that the announcements in between still have to report. Reusing that helper
    /// would assert something false by construction. What distinguishes this refusal is the bail
    /// plus the absence of [`ADVERTISEMENT_LINE`]: the process aborted, and never claimed to be
    /// advertising anything first.
    fn must_have_refused_the_option_set(&self, because: &str) {
        self.must_say(BAILED);
        self.must_say(because);
        self.must_not_say(ADVERTISEMENT_LINE);
    }
}

/// Run the real binary to completion with `vars` applied over the single-chain baseline.
///
/// The baseline is a configuration that gets past every guard, so any test that observes a refusal
/// is observing the effect of its own `vars` and not of an incidental gap in the setup.
fn run(vars: &[(&str, &str)]) -> Run {
    let vars: Vec<(&str, &std::ffi::OsStr)> =
        vars.iter().map(|(key, value)| (*key, std::ffi::OsStr::new(value))).collect();
    run_os(&vars)
}

/// [`run`] for values a `&str` cannot express — a non-UTF-8 value, which one test needs.
fn run_os(vars: &[(&str, &std::ffi::OsStr)]) -> Run {
    let mut all: Vec<(&str, &std::ffi::OsStr)> = vec![
        ("OBOLUS_NETWORK", std::ffi::OsStr::new(TESTNET)),
        ("OBOLUS_ASSET", std::ffi::OsStr::new(SYNTHETIC_ASSET)),
        ("OBOLUS_PAY_TO", std::ffi::OsStr::new(SYNTHETIC_PAY_TO)),
        ("OBOLUS_EXTRA", std::ffi::OsStr::new(SYNTHETIC_EXTRA)),
    ];
    all.extend_from_slice(vars);
    exec_os(&all)
}

/// Run with an `OBOLUS_ACCEPTS` array and **no** single-chain baseline.
///
/// A separate entry point rather than one more override, because the two configuration doors are
/// mutually exclusive by design: `main` refuses a run that sets both rather than silently ignoring
/// one. A test that layered `OBOLUS_ACCEPTS` over the baseline would measure that refusal and never
/// reach the guard it claims to be about.
fn run_accepts(accepts: &str) -> Run {
    exec(&[("OBOLUS_ACCEPTS", accepts)])
}

/// The binary under test, located under whichever half of the dual build is running.
///
/// Bazel passes the path through the rule's `env`; cargo sets `CARGO_BIN_EXE_<bin>` at compile
/// time. `option_env!` rather than `env!` because the latter is a compile error under Bazel, where
/// cargo's variable does not exist.
fn binary() -> String {
    std::env::var("OBOLUS_DEVSELLER_BIN")
        .ok()
        .or_else(|| option_env!("CARGO_BIN_EXE_obolus-devseller").map(str::to_string))
        .expect(
            "no obolus-devseller binary to run: OBOLUS_DEVSELLER_BIN is unset (Bazel sets it from \
             the rule's env — see BUILD.bazel) and this was not built by cargo either",
        )
}

/// Strip every inherited `OBOLUS_*` variable, so what the developer happens to have exported cannot
/// change what these tests observe. By sweep rather than by list — see [`OBOLUS_PREFIX`].
fn without_ambient_config(cmd: &mut Command) {
    for (key, _) in std::env::vars() {
        if key.starts_with(OBOLUS_PREFIX) {
            cmd.env_remove(key);
        }
    }
}

fn exec(vars: &[(&str, &str)]) -> Run {
    let vars: Vec<(&str, &std::ffi::OsStr)> =
        vars.iter().map(|(key, value)| (*key, std::ffi::OsStr::new(value))).collect();
    exec_os(&vars)
}

fn exec_os(vars: &[(&str, &std::ffi::OsStr)]) -> Run {
    // Occupy a loopback port and hand it to the child so that bind — the last statement of startup
    // — always fails. See the module docs.
    let occupied = TcpListener::bind("127.0.0.1:0").expect("occupy a loopback port");
    let addr = occupied.local_addr().expect("read back the occupied port");

    let mut cmd = Command::new(binary());
    without_ambient_config(&mut cmd);
    cmd.env("OBOLUS_ADDR", addr.to_string());
    for (key, value) in vars {
        cmd.env(key, value);
    }

    let output = cmd.output().expect("run the obolus-devseller binary");
    // Explicit, so the listener's lifetime is obviously the child's lifetime rather than an
    // artefact of where this function happens to end.
    drop(occupied);

    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    // Forecloses the vacuous pass for every test in this file at once. Most assertions here are
    // `must_not_say`, and a child that produced no output at all — wrong binary path, a crash
    // before the first `eprintln!`, stderr not captured — satisfies all of them.
    assert!(
        !stderr.trim().is_empty(),
        "the binary produced no stderr; every assertion below would pass vacuously"
    );
    // Non-empty is necessary but weak. What it cannot distinguish is "the child ran `main` and
    // refused" from "the child never reached `main`": a bad runfiles path, a dyld failure, a panic
    // in a static initialiser. All three produce stderr, none of it recognisable, and all of it
    // satisfies every `must_not_say` here.
    assert!(
        stderr.contains(STARTUP_LINE) || stderr.contains(BAILED),
        "stderr contains neither a startup line nor a bail — the child probably never reached \
         `main`, so nothing below observes what it claims to; got:\n{stderr}"
    );

    Run { stderr }
}

/// Run `--help` and return stdout.
///
/// A runner of its own, because every assertion [`exec`] makes is inverted here. That one occupies
/// a port to force a *startup* run to terminate and then requires stderr to be non-empty; `--help`
/// must terminate without binding anything, exit zero, and say nothing on stderr at all.
///
/// No configuration is supplied, deliberately: answering with no configuration is the property.
fn help() -> String {
    let mut cmd = Command::new(binary());
    without_ambient_config(&mut cmd);
    let output = cmd.arg("--help").output().expect("run obolus-devseller --help");

    assert!(output.status.success(), "--help must exit 0; got {:?}", output.status);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.is_empty(), "--help must print nothing to stderr; got:\n{stderr}");

    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// `--help` is answered before any configuration is read.
///
/// The ordering is the whole test. An unconfigured process falls through to the built-in
/// placeholder network and refuses to start, so a `--help` handled even a few statements later
/// answers a request for documentation with an unrelated startup refusal — which is exactly what
/// this binary did before it had one.
#[test]
fn help_is_answered_without_any_configuration() {
    let help = help();

    assert!(help.contains("USAGE"), "got:\n{help}");
    // The one thing this binary must never be mistaken for, stated in the place a stranger looks
    // first.
    assert!(help.contains("NOT A GATEWAY"), "got:\n{help}");
    assert!(!help.contains(PAST_STARTUP), "--help started a server; got:\n{help}");
    assert!(
        !help.contains(PLACEHOLDER_NETWORK),
        "--help was answered by the placeholder refusal rather than by usage; got:\n{help}"
    );
}

/// Every variable this binary reads is named in `--help`.
///
/// Drift runs one way here. A knob gets added to `main`, some test in this file goes red,
/// [`OBOLUS_VARS`] is updated to match — and the help text, which nothing was checking, quietly
/// stops describing the binary. Configuration is entirely by environment variable, so a variable
/// missing from `--help` is a variable nobody can find.
#[test]
fn the_help_text_names_every_variable_this_binary_reads() {
    let help = help();

    for var in OBOLUS_VARS {
        assert!(help.contains(var), "--help does not mention {var}; got:\n{help}");
    }
}

/// An unrecognised argument is refused rather than ignored, because every knob here is an
/// environment variable: `--port 9000` would otherwise take effect as silence, leaving the operator
/// believing they had configured something.
#[test]
fn an_unrecognised_argument_is_refused_by_name() {
    let mut cmd = Command::new(binary());
    without_ambient_config(&mut cmd);
    let output = cmd.args(["--port", "9000"]).output().expect("run obolus-devseller --port 9000");
    let stderr = String::from_utf8_lossy(&output.stderr);

    // Exit status is not the assertion. With the argument check deleted this run reaches the
    // placeholder network and exits non-zero anyway, so `!success` is true either way — the
    // observable difference is *which* refusal was printed.
    assert!(stderr.contains("unexpected argument"), "got:\n{stderr}");
    assert!(stderr.contains("--help"), "the refusal must point at --help; got:\n{stderr}");
    assert!(
        !stderr.contains(PLACEHOLDER_NETWORK),
        "the argument was ignored and startup ran on to the placeholder refusal; got:\n{stderr}"
    );
}

/// The positive control. Without it every refusal test below could pass on a binary that refuses
/// *everything*, which is the failure mode a suite of negatives cannot see.
#[test]
fn a_testnet_configuration_gets_past_startup() {
    let run = run(&[]);

    run.must_have_got_past_startup();
    run.must_say(ADVERTISEMENT_LINE);
    // Operator values on the option line are quoted and escaped, as the gateway prints them.
    run.must_say(&format!(
        r#"network "{TESTNET}" / asset "{SYNTHETIC_ASSET}" / pay-to "{SYNTHETIC_PAY_TO}""#
    ));
    // The one thing this binary must never be mistaken for.
    run.must_say("NOT A GATEWAY");
    run.must_not_say(BEYOND_LOOPBACK);
}

/// The output cap is the gateway's, read through the same door: 4096 unset, the configured value
/// when set, and a refusal for 0 or junk (#31).
#[test]
fn the_output_cap_is_read_as_obolus_reads_it() {
    let default = run(&[]);
    default.must_have_got_past_startup();
    default.must_say("obolus-devseller: output cap 4096 tokens");

    let configured = run(&[("OBOLUS_MAX_OUTPUT_TOKENS", "8")]);
    configured.must_have_got_past_startup();
    configured.must_say("obolus-devseller: output cap 8 tokens");

    for (value, because) in [
        ("0", "must be greater than 0"),
        ("lots", "is not a positive whole number of tokens"),
    ] {
        let refused = run(&[("OBOLUS_MAX_OUTPUT_TOKENS", value)]);
        refused.must_say(because);
        refused.must_have_refused_during_startup();
    }
}

/// The description is read as `obolus` reads it (#115): `OBOLUS_OMIT_DESCRIPTION=1` starts, any
/// other value is refused, and setting it alongside `OBOLUS_DESCRIPTION` is refused. What the
/// challenge then carries is pinned in the library, which builds it for both binaries.
#[test]
fn the_description_can_be_left_out_through_the_shared_door() {
    run(&[("OBOLUS_OMIT_DESCRIPTION", "1")]).must_have_got_past_startup();

    let junk = run(&[("OBOLUS_OMIT_DESCRIPTION", "true")]);
    junk.must_say("the only value it takes is 1");
    junk.must_have_refused_during_startup();

    let both = run(&[("OBOLUS_OMIT_DESCRIPTION", "1"), ("OBOLUS_DESCRIPTION", "GPU minute")]);
    both.must_say("OBOLUS_DESCRIPTION and OBOLUS_OMIT_DESCRIPTION are both set");
    both.must_have_refused_during_startup();

    let empty = run(&[("OBOLUS_DESCRIPTION", "")]);
    empty.must_say("OBOLUS_OMIT_DESCRIPTION=1");
    empty.must_have_refused_during_startup();
}

/// A newline in an operator value the banner prints cannot start a banner line of its own (#16).
///
/// Every run here fails `bind`, so a line reading `listening on` can only have come from a value.
#[test]
fn a_newline_in_an_operator_value_cannot_forge_a_banner_line() {
    const FORGED: &str = "obolus-devseller: listening on http://127.0.0.1:1";
    let forged = format!("x\n{FORGED}");
    let url = format!("http://127.0.0.1:9\n{FORGED}");
    let cases: [&[(&str, &str)]; 4] = [
        &[("OBOLUS_DEV_VERIFY", "reject"), ("OBOLUS_DEV_REJECT_REASON", &forged)],
        &[("OBOLUS_DEV_SETTLE", "rejected"), ("OBOLUS_DEV_SETTLE_REASON", &forged)],
        &[("OBOLUS_DEV_SETTLE", "unavailable"), ("OBOLUS_DEV_SETTLE_REASON", &forged)],
        &[("OBOLUS_UPSTREAM_URL", &url)],
    ];
    for vars in cases {
        let run = run(vars);
        run.must_have_got_past_startup();
        assert!(
            !run.stderr.lines().any(|line| line.starts_with(FORGED)),
            "{vars:?} printed a line of its own; got:\n{}",
            run.stderr
        );
    }
}

#[cfg(unix)]
#[test]
fn a_non_utf8_arming_value_is_still_refused() {
    use std::os::unix::ffi::OsStrExt;
    // "Set at all" has to include a value `std::env::var` cannot return: read through that
    // function, a non-UTF-8 value is an error, and an error read as "absent" would let the one
    // value shape this refusal cannot see boot clean on a testnet configuration. The startup check
    // for unreadable OBOLUS_* values (#128) is what refuses it now, before the arming refusal runs.
    let value = std::ffi::OsStr::from_bytes(b"1\xff");
    let run = run_os(&[("OBOLUS_ALLOW_MAINNET", value)]);

    run.must_say("set but not valid UTF-8");
    run.must_say("\"OBOLUS_ALLOW_MAINNET\"");
    run.must_have_refused_during_startup();
}

#[cfg(unix)]
#[test]
fn a_non_utf8_value_refuses_by_name_rather_than_reading_as_unset() {
    use std::os::unix::ffi::OsStrExt;
    // Read as unset, a non-UTF-8 settle mode would silently take `succeed` (#128).
    let value = std::ffi::OsStr::from_bytes(b"unavailable\xff");
    let run = run_os(&[("OBOLUS_DEV_SETTLE", value)]);

    run.must_say("set but not valid UTF-8");
    run.must_say("\"OBOLUS_DEV_SETTLE\"");
    run.must_have_refused_during_startup();
}

#[test]
fn an_unarmed_mainnet_network_refuses_to_start() {
    let run = run(&[("OBOLUS_NETWORK", MAINNET)]);

    run.must_say("not on Obolus's pinned testnet allowlist");
    // The shared refusal's remedy offers `obolus`'s arming value; this binary has to say that
    // instruction is a dead end here, or the operator's next start is a second refusal.
    run.must_say("that remedy does not exist here");
    run.must_have_refused_during_startup();
}

/// The second guard, and the reason there are two: `check_arming` **admits** the placeholder
/// through a clause of its own, so this configuration passes the check above and would boot on a
/// network no client can pay and no verifier can build a domain for.
///
/// Deleting the explicit placeholder refusal leaves `an_unarmed_mainnet_network_refuses_to_start`
/// green — which is exactly why this is a separate test rather than another case in it.
#[test]
fn the_placeholder_network_refuses_to_start() {
    let run = run(&[("OBOLUS_NETWORK", PLACEHOLDER_NETWORK)]);

    run.must_say("refusing to start on the built-in placeholder network");
    // The refusal has to say what to do instead, or the operator's next move is to look for an
    // override that does not exist.
    run.must_say("eip155:84532");
    run.must_have_refused_during_startup();
}

/// The placeholder under `accept`, which is where the guard above is the **only** thing standing.
///
/// Under `verify` the startup domain check refuses the placeholder too, for its own reason — no
/// `eip155:` chain id, so no EIP-712 domain — which means the two tests above still refuse with the
/// placeholder guard deleted, just with a different message. They pin the wording; this pins the
/// behaviour. Switch verification off and the domain check does not run, and nothing but the
/// explicit refusal keeps this binary from booting on a network no client can pay.
#[test]
fn the_placeholder_network_refuses_even_when_nothing_verifies() {
    let run = run(&[("OBOLUS_NETWORK", PLACEHOLDER_NETWORK), ("OBOLUS_DEV_VERIFY", "accept")]);

    run.must_say("refusing to start on the built-in placeholder network");
    run.must_have_refused_during_startup();
}

/// The placeholder reached through `OBOLUS_ACCEPTS` alongside a perfectly good testnet — the
/// configuration where a guard written as "refuse if the *only* network is the placeholder" would
/// let it through.
#[test]
fn a_placeholder_hidden_among_good_networks_still_refuses() {
    let accepts = format!(
        r#"[
            {{"network":"{TESTNET}","asset":"{SYNTHETIC_ASSET}",
             "payTo":"{SYNTHETIC_PAY_TO}","amount":"1000","extra":{SYNTHETIC_EXTRA}}},
            {{"network":"{PLACEHOLDER_NETWORK}","asset":"{SYNTHETIC_ASSET}",
             "payTo":"{SYNTHETIC_PAY_TO}","amount":"1000"}}
        ]"#
    );
    let run = run_accepts(&accepts);

    run.must_say("refusing to start on the built-in placeholder network");
    run.must_have_refused_during_startup();
}

/// Mainnet hidden between two testnets, which only `OBOLUS_ACCEPTS` can express.
#[test]
fn a_mainnet_hidden_among_testnets_refuses_to_start() {
    let accepts = format!(
        r#"[
            {{"network":"{TESTNET}","asset":"{SYNTHETIC_ASSET}",
             "payTo":"{SYNTHETIC_PAY_TO}","amount":"1000","extra":{SYNTHETIC_EXTRA}}},
            {{"network":"{MAINNET}","asset":"{SYNTHETIC_ASSET}",
             "payTo":"{SYNTHETIC_PAY_TO}","amount":"1000","extra":{SYNTHETIC_EXTRA}}}
        ]"#
    );
    let run = run_accepts(&accepts);

    run.must_say("not on Obolus's pinned testnet allowlist");
    run.must_have_refused_during_startup();
}

/// Two entries on one network, which `Gateway::new` refuses: obolus advertises at most one option
/// per `(scheme, network)` until #76 decides whether more are wanted.
///
/// This is the fixture that can see where the constructor sits. Every other refusal in this file is
/// reached from the guard block, which is above the banner either way — so all of them hold with
/// `Gateway::new` on either side of it. This is the one configuration that passes every guard and is
/// rejected by the constructor, which makes it the only test here that fails if the call moves back
/// below the advertisement.
#[test]
fn a_duplicate_option_refuses_before_advertising_anything() {
    let accepts = format!(
        r#"[
            {{"network":"{TESTNET}","asset":"{SYNTHETIC_ASSET}",
             "payTo":"{SYNTHETIC_PAY_TO}","amount":"1000","extra":{SYNTHETIC_EXTRA}}},
            {{"network":"{TESTNET}","asset":"{SECOND_SYNTHETIC_ASSET}",
             "payTo":"{SYNTHETIC_PAY_TO}","amount":"1000","extra":{SYNTHETIC_EXTRA}}}
        ]"#
    );
    let run = run_accepts(&accepts);

    // The refusal's own wording carries no `(s)`, unlike [`ADVERTISEMENT_LINE`] — so the positive
    // and the negative inside the assertion cannot be satisfied by the same line.
    run.must_have_refused_the_option_set("duplicate payment option");
}

/// The override `obolus` has and this binary deliberately does not.
///
/// A flag that silently does nothing would be worse than one that is absent: an operator who sets
/// it believes they have armed something. So setting it is itself the refusal.
#[test]
fn the_arming_override_is_refused_rather_than_honoured() {
    // Set alongside a mainnet, which is what an operator reaching for this flag would be doing —
    // so the test measures the refusal on the configuration where honouring it would matter.
    let run = run(&[("OBOLUS_ALLOW_MAINNET", "1"), ("OBOLUS_NETWORK", MAINNET)]);

    run.must_say("this binary has no arming override");
    run.must_have_refused_during_startup();
}

/// Even with an otherwise perfect testnet configuration — so the refusal is attributable to the
/// flag itself and not to the network it was set alongside.
#[test]
fn the_arming_override_is_refused_even_on_a_testnet() {
    let run = run(&[("OBOLUS_ALLOW_MAINNET", "1")]);

    run.must_say("this binary has no arming override");
    run.must_have_refused_during_startup();
}

/// Under `verify` an advertised option that cannot yield an EIP-712 domain is a seller that will
/// reject every correct payment. Caught at startup, because at request time it reads to a client
/// author as "my signing is broken".
#[test]
fn an_unverifiable_asset_refuses_under_verify_mode() {
    // The built-in placeholder asset: not 20 bytes of hex, so no `verifyingContract` exists.
    let run = run(&[("OBOLUS_ASSET", UNVERIFIABLE_ASSET)]);

    run.must_say("OBOLUS_DEV_VERIFY=verify checks signatures offline");
    run.must_have_refused_during_startup();
}

/// ...and the same configuration boots under `accept`, which inspects nothing.
///
/// The discriminating half: without it the test above is equally satisfied by a binary that refuses
/// that asset unconditionally, and the claim being made is specifically that the check is tied to
/// verification being switched on.
#[test]
fn the_same_unverifiable_asset_is_fine_when_nothing_verifies() {
    let run = run(&[
        ("OBOLUS_ASSET", UNVERIFIABLE_ASSET),
        ("OBOLUS_DEV_VERIFY", "accept"),
    ]);

    run.must_have_got_past_startup();
}

/// The third mode runs through the binary too.
///
/// `reject` is one of the three behaviours [`USAGE`] documents, and every startup gate keyed on the
/// mode is a two-way comparison — so a sample containing only `verify` and `accept` cannot tell any
/// of them from its near neighbour. This is the third value, so the sample is no longer a proper
/// subset of the enum: `reject` verifies nothing, hence no domain check, and serves nothing, hence
/// no open-proxy exposure to refuse.
#[test]
fn the_refusing_mode_starts_and_announces_no_token_domain() {
    let run = run(&[
        ("OBOLUS_ASSET", UNVERIFIABLE_ASSET),
        ("OBOLUS_DEV_VERIFY", "reject"),
        ("OBOLUS_DEV_REJECT_REASON", "test-reject-reason-not-real"),
    ]);

    run.must_have_got_past_startup();
    run.must_not_say("EIP-712 token domain");
}

/// The advertised recipient has to be an address in EVERY mode — unlike the asset above, which only
/// has to be one when this binary is going to verify signatures against it.
///
/// This is the configuration a developer reaches by setting a network and forgetting
/// `OBOLUS_PAY_TO`, since the default is the built-in placeholder.
/// `obolus::config::validated_option` rejects only an *empty* `payTo`, and the placeholder is not
/// empty — it is simply not an address. Without this guard the binary boots and then rejects every
/// payment at request time, which a client author reads as their own signing being broken.
#[test]
fn an_unpayable_recipient_refuses_to_start() {
    let run = exec(&[
        ("OBOLUS_NETWORK", TESTNET),
        ("OBOLUS_ASSET", SYNTHETIC_ASSET),
        ("OBOLUS_PAY_TO", PLACEHOLDER_PAY_TO),
        ("OBOLUS_EXTRA", SYNTHETIC_EXTRA),
    ]);

    run.must_say("cannot use advertised payTo");
    run.must_have_refused_during_startup();
}

/// ...and under `accept` as well, which is the half that would rot first: nothing inspects a payment
/// in that mode, so nothing inside this binary would ever notice the recipient was unusable. The
/// client still cannot build an authorization naming it, which is whose problem it actually is.
#[test]
fn an_unpayable_recipient_refuses_even_when_nothing_verifies() {
    let run = exec(&[
        ("OBOLUS_NETWORK", TESTNET),
        ("OBOLUS_ASSET", SYNTHETIC_ASSET),
        ("OBOLUS_PAY_TO", PLACEHOLDER_PAY_TO),
        ("OBOLUS_EXTRA", SYNTHETIC_EXTRA),
        ("OBOLUS_DEV_VERIFY", "accept"),
    ]);

    run.must_say("cannot use advertised payTo");
    run.must_have_refused_during_startup();
}

/// The refusal names the recipient, not the asset.
///
/// Reporting both through one "unusable address" error is the tempting shortcut, and it is wrong in
/// a way that costs an operator real time: the asset's message explains itself by saying the asset
/// IS the EIP-712 `verifyingContract` — true there, false here — and sends the reader to inspect a
/// domain that is fine while the fault sits in a different variable.
#[test]
fn the_unpayable_recipient_refusal_does_not_blame_the_asset() {
    let run = exec(&[
        ("OBOLUS_NETWORK", TESTNET),
        ("OBOLUS_ASSET", SYNTHETIC_ASSET),
        ("OBOLUS_PAY_TO", PLACEHOLDER_PAY_TO),
        ("OBOLUS_EXTRA", SYNTHETIC_EXTRA),
    ]);

    // The positive first. Every other assertion here is a `must_not_say`, and a run that never
    // refused at all satisfies all of them — this test would then pass on exactly the binary the
    // two above exist to catch.
    run.must_say("cannot use advertised payTo");
    run.must_not_say("verifyingContract");
    run.must_not_say("advertised asset");
}

/// Every variable refused with the set-but-empty refusal, each with the configuration under which
/// it is read. A mode-specific variable is read only in its mode, as `OBOLUS_DEV_SETTLE_DELAY_SECS`
/// is, so its empty value is refused only there (#22).
const REFUSED_WHEN_EMPTY: &[(&str, &[(&str, &str)])] = &[
    ("OBOLUS_ADDR", &[]),
    ("OBOLUS_RESOURCE", &[]),
    ("OBOLUS_DESCRIPTION", &[]),
    ("OBOLUS_OMIT_DESCRIPTION", &[]),
    ("OBOLUS_MAX_OUTPUT_TOKENS", &[]),
    ("OBOLUS_ACCEPTS", &[]),
    ("OBOLUS_NETWORK", &[]),
    ("OBOLUS_PRICE", &[]),
    ("OBOLUS_PAY_TO", &[]),
    ("OBOLUS_ASSET", &[]),
    ("OBOLUS_EXTRA", &[]),
    ("OBOLUS_DEV_VERIFY", &[]),
    ("OBOLUS_DEV_REJECT_REASON", &[("OBOLUS_DEV_VERIFY", "reject")]),
    ("OBOLUS_DEV_SETTLE", &[]),
    ("OBOLUS_DEV_SETTLE_REASON", &[("OBOLUS_DEV_SETTLE", "rejected")]),
];

/// The variables that do not get the set-but-empty refusal. Each still refuses an empty value, for a
/// reason of its own: the configuration under which it is read, and what the refusal says instead.
/// [`an_exempt_variable_still_refuses_an_empty_value_for_its_own_reason`] runs every row, so an
/// exemption cannot quietly become a default.
const EXEMPT_FROM_EMPTY_REFUSAL: &[(&str, &[(&str, &str)], &str)] = &[
    // Not an http:// or https:// origin.
    ("OBOLUS_UPSTREAM_URL", &[], "must be an http:// or https:// origin"),
    // Not a whole number, and read only under `timeout`.
    (
        "OBOLUS_DEV_SETTLE_DELAY_SECS",
        &[("OBOLUS_DEV_SETTLE", "timeout")],
        "must be a whole number of seconds",
    ),
    // Set at all.
    ("OBOLUS_ALLOW_MAINNET", &[], "this binary has no arming override"),
    // Retired, so set at all.
    ("OBOLUS_DEV_TOKEN_NAME", &[], "OBOLUS_DEV_TOKEN_NAME is no longer read"),
    ("OBOLUS_DEV_TOKEN_VERSION", &[], "OBOLUS_DEV_TOKEN_VERSION is no longer read"),
    // Only exactly `1` acknowledges, so empty fails safe: the open-proxy refusal still fires.
    (
        "OBOLUS_DEV_ALLOW_OPEN_PROXY",
        &[
            ("OBOLUS_ADDR", UNBINDABLE),
            ("OBOLUS_DEV_VERIFY", "accept"),
            ("OBOLUS_UPSTREAM_URL", "http://127.0.0.1:9"),
        ],
        OPEN_PROXY,
    ),
];

/// The two lists above partition [`OBOLUS_VARS`], so a new variable has to join one of them or
/// this goes red.
#[test]
fn every_variable_is_either_refused_when_empty_or_exempt_by_name() {
    let mut named: Vec<&str> = REFUSED_WHEN_EMPTY
        .iter()
        .map(|(var, _)| *var)
        .chain(EXEMPT_FROM_EMPTY_REFUSAL.iter().map(|(var, _, _)| *var))
        .collect();
    let total = named.len();
    named.sort_unstable();
    named.dedup();
    assert_eq!(named.len(), total, "a variable is listed twice, or in both lists");

    let mut documented = OBOLUS_VARS.to_vec();
    documented.sort_unstable();
    assert_eq!(
        named, documented,
        "REFUSED_WHEN_EMPTY and EXEMPT_FROM_EMPTY_REFUSAL together must name exactly OBOLUS_VARS"
    );
}

/// Set-but-empty is refused rather than silently taking the default, for every variable in
/// [`REFUSED_WHEN_EMPTY`] — whether `main` reads it through its own helper, through `obolus`'s
/// shared parsing, or through `config.rs`.
#[test]
fn a_set_but_empty_variable_is_refused_rather_than_defaulted() {
    for (var, context) in REFUSED_WHEN_EMPTY {
        let mut vars = context.to_vec();
        vars.push((var, ""));
        let empty = run(&vars);
        empty.must_say(var);
        empty.must_say("set but empty");
        empty.must_have_refused_during_startup();
    }

    // The discriminating half: unset still takes the default, including in each mode that reads a
    // variable of its own. Without it this passes on a binary that refuses the variable outright,
    // which is a different thing entirely.
    run(&[]).must_have_got_past_startup();
    for (_, context) in REFUSED_WHEN_EMPTY.iter().filter(|(_, context)| !context.is_empty()) {
        run(context).must_have_got_past_startup();
    }
}

/// The other half of the partition: an exempt variable is exempt from the set-but-empty wording,
/// not from refusing. Without this, the partition test above checks names only, and weakening an
/// exempt guard into a silent default would turn nothing red.
#[test]
fn an_exempt_variable_still_refuses_an_empty_value_for_its_own_reason() {
    for (var, context, refusal) in EXEMPT_FROM_EMPTY_REFUSAL {
        let mut vars = context.to_vec();
        vars.push((var, ""));
        let empty = run(&vars);
        empty.must_say(refusal);
        empty.must_have_refused_during_startup();
    }
}

/// The remedy names the door the operator actually used, and the refusal names which option failed.
///
/// The two configuration doors are mutually exclusive — setting `OBOLUS_PAY_TO` while
/// `OBOLUS_ACCEPTS` is set is itself a startup refusal — so advice to set that variable, given to
/// somebody who configured an array, is a closed loop: following it verbatim produces a second
/// refusal, and neither message names the thing that would actually fix it.
///
/// The array here has three entries with the middle one bad, because an array is where the position
/// is worth printing: with several similar-looking recipients the offending value alone does not say
/// which line to edit, and `PaymentRequirements` carries no other printed field to locate it by.
#[test]
fn the_unpayable_recipient_remedy_matches_the_configuration_door() {
    let good = format!(
        r#"{{"network":"{TESTNET}","asset":"{SYNTHETIC_ASSET}",
            "payTo":"{SYNTHETIC_PAY_TO}","amount":"1000","extra":{SYNTHETIC_EXTRA}}}"#
    );
    let bad = format!(
        r#"{{"network":"{TESTNET}","asset":"{SYNTHETIC_ASSET}",
            "payTo":"{PLACEHOLDER_PAY_TO}","amount":"1000","extra":{SYNTHETIC_EXTRA}}}"#
    );
    let via_array = run_accepts(&format!("[{good},{bad},{good}]"));

    via_array.must_say("cannot use advertised payTo");
    via_array.must_say("option 2 of 3");
    via_array.must_say(r#"payTo" key"#);
    via_array.must_not_say("Set OBOLUS_PAY_TO");
    // The contrast with `obolus` explains a *default* an unset variable falls back to. An array
    // entry has no default — the value is what the operator typed — so the explanation would be
    // describing a mechanism that did not produce it.
    via_array.must_not_say("boots on the built-in placeholder");
    via_array.must_have_refused_during_startup();

    // The discriminating half: the single-chain door does get pointed at the variable, and does get
    // the contrast that explains where the value came from. Without asserting both are *present*
    // here, the two `must_not_say`s above are satisfied by a message that says neither anywhere.
    let via_variables = run(&[("OBOLUS_PAY_TO", PLACEHOLDER_PAY_TO)]);
    via_variables.must_say("Set OBOLUS_PAY_TO");
    via_variables.must_say("boots on the built-in placeholder");
    via_variables.must_say("option 1 of 1");

    // A single-entry array, which is what somebody writes on the way to a multi-chain configuration.
    // Without it, "came through OBOLUS_ACCEPTS" and "advertises more than one option" are perfectly
    // confounded across this whole file, and a remedy keyed on the option count would read as
    // correct while sending single-entry-array users into the closed loop this test exists for.
    let via_one_entry_array = run_accepts(&format!("[{bad}]"));
    via_one_entry_array.must_say(r#"payTo" key"#);
    via_one_entry_array.must_not_say("Set OBOLUS_PAY_TO");
    via_one_entry_array.must_say("option 1 of 1");
}

/// Two bad recipients in one array are both named, in one refusal (#24).
///
/// An operator who mistyped two entries should fix both on one restart, and the count the refusal
/// prints should be a census rather than the position of the first offender found. The good entry
/// sits between the two bad ones so that "stops at the first" and "names every one" cannot both
/// satisfy the assertions.
#[test]
fn every_unpayable_recipient_is_named_in_one_refusal() {
    let good = format!(
        r#"{{"network":"{TESTNET}","asset":"{SYNTHETIC_ASSET}",
            "payTo":"{SYNTHETIC_PAY_TO}","amount":"1000","extra":{SYNTHETIC_EXTRA}}}"#
    );
    let bad = format!(
        r#"{{"network":"{TESTNET}","asset":"{SYNTHETIC_ASSET}",
            "payTo":"{PLACEHOLDER_PAY_TO}","amount":"1000","extra":{SYNTHETIC_EXTRA}}}"#
    );
    let run = run_accepts(&format!("[{bad},{good},{bad}]"));

    run.must_say("2 of 3 advertised option(s) cannot be paid");
    run.must_say(&format!("option 1 of 3 (network {TESTNET:?})"));
    run.must_say(&format!("option 3 of 3 (network {TESTNET:?})"));
    run.must_not_say("option 2 of 3");
    run.must_have_refused_during_startup();
}

/// The verify-mode domain guard names every option it cannot verify, for the same reason (#24).
#[test]
fn every_unverifiable_option_is_named_in_one_refusal() {
    let good = format!(
        r#"{{"network":"{TESTNET}","asset":"{SYNTHETIC_ASSET}",
            "payTo":"{SYNTHETIC_PAY_TO}","amount":"1000","extra":{SYNTHETIC_EXTRA}}}"#
    );
    let bad = format!(
        r#"{{"network":"{TESTNET}","asset":"{UNVERIFIABLE_ASSET}",
            "payTo":"{SYNTHETIC_PAY_TO}","amount":"1000","extra":{SYNTHETIC_EXTRA}}}"#
    );
    let run = run_accepts(&format!("[{bad},{good},{bad}]"));

    run.must_say("2 of 3 advertised option(s) cannot be verified");
    run.must_say(&format!("option 1 of 3 (network {TESTNET:?})"));
    run.must_say(&format!("option 3 of 3 (network {TESTNET:?})"));
    run.must_not_say("option 2 of 3");
    run.must_say("OBOLUS_DEV_VERIFY=verify checks signatures offline");
    run.must_have_refused_during_startup();
}

/// The built-in placeholder recipient is refused on a network whose recipients cannot be inspected.
///
/// The shape check cannot reach this: it declines to judge a base58 recipient, correctly, and this
/// value is not one. But it is a constant this binary declares, so recognising it needs no address
/// format at all — and a non-EVM network is precisely where `OBOLUS_PAY_TO` is easiest to leave
/// unset, since none of the other guards on the way there mention it.
#[test]
fn the_placeholder_recipient_refuses_on_a_network_whose_shape_cannot_be_checked() {
    let run = exec(&[
        ("OBOLUS_NETWORK", SOLANA_DEVNET),
        ("OBOLUS_ASSET", "SOLANA-TEST-ASSET-NOT-REAL"),
        ("OBOLUS_PAY_TO", PLACEHOLDER_PAY_TO),
        ("OBOLUS_DEV_VERIFY", "accept"),
    ]);

    run.must_say("built-in placeholder recipient");
    run.must_have_refused_during_startup();
}

/// An EVM option is checked on the strength of its *network*, not of its recipient's shape.
///
/// The pair with [`a_non_evm_testnet_is_not_refused_for_its_recipient_shape`] is the point: this is
/// the configuration where "exempt because the network is not EVM" and the exemptions it correlates
/// with give different answers. Every other value in this file makes them agree, so without this
/// case a check keyed on any of those correlates holds the whole suite up while letting an unpayable
/// EVM option advertise.
///
/// Two correlates, so two deliberate choices here rather than one. The recipient is not `0x`-shaped,
/// which separates the network from the recipient. The asset is [`UNVERIFIABLE_ASSET`], which
/// separates the network from whether an EIP-712 domain can be built — and that one is worth
/// spelling out, because `domain_for` is live thirty lines further down `main`, so re-keying to it
/// is an ordinary refactor rather than a contrived edit.
#[test]
fn an_evm_option_is_still_checked_when_its_recipient_is_not_hex_shaped() {
    let run = exec(&[
        ("OBOLUS_NETWORK", TESTNET),
        ("OBOLUS_ASSET", UNVERIFIABLE_ASSET),
        ("OBOLUS_PAY_TO", "TEST-PAY-TO-WITH-NO-HEX-PREFIX"),
        ("OBOLUS_EXTRA", SYNTHETIC_EXTRA),
        ("OBOLUS_DEV_VERIFY", "accept"),
    ]);

    run.must_say("cannot use advertised payTo");
    run.must_have_refused_during_startup();
}

/// A refused recipient or asset prints escaped, non-ASCII included, as every other operator value
/// does (#94).
///
/// A Cyrillic e (U+0435) in place of the Latin one is the case `{:?}` gets wrong: it escapes
/// controls but leaves printable non-ASCII literal, so the refusal would show a value that reads as
/// the operator's intended address. Each value is otherwise well-formed hex, so the confusable is
/// the only thing wrong with it.
#[test]
fn a_refused_recipient_or_asset_prints_non_ascii_escaped() {
    const CYRILLIC_E: char = '\u{435}';
    let pay_to = format!("0x000000000000000000000000000000000000d{CYRILLIC_E}ad");
    let asset = format!("0x00000000000000000000000000000000000000b{CYRILLIC_E}");
    let cases: [(&[(&str, &str)], &str); 2] = [
        (
            &[
                ("OBOLUS_NETWORK", TESTNET),
                ("OBOLUS_ASSET", SYNTHETIC_ASSET),
                ("OBOLUS_PAY_TO", &pay_to),
                ("OBOLUS_EXTRA", SYNTHETIC_EXTRA),
                ("OBOLUS_DEV_VERIFY", "accept"),
            ],
            "cannot use advertised payTo",
        ),
        (
            &[
                ("OBOLUS_NETWORK", TESTNET),
                ("OBOLUS_ASSET", &asset),
                ("OBOLUS_PAY_TO", SYNTHETIC_PAY_TO),
                ("OBOLUS_EXTRA", SYNTHETIC_EXTRA),
                ("OBOLUS_DEV_VERIFY", "verify"),
            ],
            "cannot verify against advertised asset",
        ),
    ];
    for (vars, refusal) in cases {
        let run = exec(vars);
        run.must_say(refusal);
        run.must_say(r"\u{435}");
        assert!(
            !run.stderr.contains(CYRILLIC_E),
            "{vars:?} printed the confusable literally; got:\n{}",
            run.stderr
        );
        run.must_have_refused_during_startup();
    }
}

/// A non-EVM testnet still boots, recipient shape and all.
///
/// Obolus's pinned allowlist admits nine of them and their recipients are not 20-byte hex, so a
/// `payTo` check that ran on every advertised option would refuse configurations this binary can
/// legitimately serve under `accept`. Neither value below is valid base58 — deliberately, since the
/// property under test is that nothing here inspects a non-EVM recipient at all.
#[test]
fn a_non_evm_testnet_is_not_refused_for_its_recipient_shape() {
    let run = exec(&[
        ("OBOLUS_NETWORK", SOLANA_DEVNET),
        ("OBOLUS_ASSET", "SOLANA-TEST-ASSET-NOT-REAL"),
        ("OBOLUS_PAY_TO", "SOLANA-TEST-PAY-TO-NOT-REAL"),
        ("OBOLUS_DEV_VERIFY", "accept"),
    ]);

    run.must_have_got_past_startup();
    run.must_not_say("cannot use advertised payTo");
}

/// An upstream URL the client cannot speak to is refused at startup, not at the first request.
///
/// `httpx://` rather than some arbitrary non-URL, because it discriminates the check from its
/// nearest correct-looking relatives: it contains `http` and starts with it, so a guard keyed on
/// containment or on the bare prefix accepts it and the refusal moves to request time, where a
/// client author reads a dead upstream as their own payment failing.
#[test]
fn an_upstream_url_that_is_neither_http_nor_https_refuses_to_start() {
    let run = run(&[("OBOLUS_UPSTREAM_URL", "httpx://127.0.0.1:9")]);

    run.must_say("must be an http:// or https:// origin");
    // The remedy matters as much as the refusal: an operator who only wanted to test payments does
    // not need an upstream at all, and nothing else says so.
    run.must_say("Unset it to serve a canned response");
    run.must_have_refused_during_startup();
}

#[test]
fn a_refused_upstream_url_does_not_print_its_credential() {
    let run = run(&[("OBOLUS_UPSTREAM_URL", "ftp://key:s3cret@api.example/v1?apiKey=s3cret")]);

    run.must_have_refused_during_startup();
    run.must_not_say("s3cret");
    run.must_say(r#""ftp://api.example/v1" (userinfo, query not shown)"#);
}

/// The hazard publishing this binary creates: accept-mode plus a real upstream is an
/// unauthenticated open proxy to somebody's inference endpoint, on whatever address reaches it.
#[test]
fn an_open_proxy_configuration_refuses_to_start() {
    let run = run(&[
        ("OBOLUS_ADDR", UNBINDABLE),
        ("OBOLUS_DEV_VERIFY", "accept"),
        ("OBOLUS_UPSTREAM_URL", "http://127.0.0.1:9"),
    ]);

    run.must_say(OPEN_PROXY);
    // The refusal must name the one forward it considers worth acknowledging, so the operator can
    // tell that case apart from a proxy or a funnel before reaching for the acknowledgement.
    run.must_say("adb reverse");
    run.must_have_refused_during_startup();
}

/// The same refusal on a loopback bind (#104).
///
/// Loopback is not an exemption, because this process cannot see what forwards to it: a reverse
/// proxy, `tailscale serve` or `tailscale funnel` in front of a loopback bind exposes it exactly as a
/// wider bind would. The bind under test is the harness's occupied loopback port.
#[test]
fn an_open_proxy_configuration_refuses_on_loopback_too() {
    let run = run(&[
        ("OBOLUS_DEV_VERIFY", "accept"),
        ("OBOLUS_UPSTREAM_URL", "http://127.0.0.1:9"),
    ]);

    run.must_say(OPEN_PROXY);
    // Why loopback did not save it, or the operator concludes the check is broken.
    run.must_say("cannot see");
    run.must_say("tailscale funnel");
    // The remedies have to be ones that work from where the operator already is. "Bind loopback" is
    // a closed loop here: they already did, and this is the refusal they got.
    run.must_not_say("Bind loopback");
    run.must_say("Unset OBOLUS_UPSTREAM_URL");
    run.must_say("OBOLUS_DEV_ALLOW_OPEN_PROXY=1");
    run.must_have_refused_during_startup();
}

/// ...and the acknowledgement admits it on loopback, without the beyond-loopback warning, which
/// stays keyed on the bind address: the refusal moved, the warning did not.
#[test]
fn the_open_proxy_refusal_can_be_acknowledged_on_loopback() {
    let run = run(&[
        ("OBOLUS_DEV_VERIFY", "accept"),
        ("OBOLUS_UPSTREAM_URL", "http://127.0.0.1:9"),
        ("OBOLUS_DEV_ALLOW_OPEN_PROXY", "1"),
    ]);

    run.must_have_got_past_startup();
    run.must_not_say(OPEN_PROXY);
    run.must_not_say(BEYOND_LOOPBACK);
}

/// The refusal must not offer `verify` as the way out.
///
/// It is the natural thing to suggest and it is false. `verify` checks a signature over a payer
/// address the caller chooses, against no balance and no record of spent nonces, and nothing here
/// ever settles — so a throwaway keypair satisfies it as easily as a funded one. An operator who
/// took that advice would believe they had closed the hole while leaving it open, which is worse
/// than the refusal they were trying to get past.
#[test]
fn the_open_proxy_refusal_does_not_offer_verification_as_the_fix() {
    let run = run(&[
        ("OBOLUS_ADDR", UNBINDABLE),
        ("OBOLUS_DEV_VERIFY", "accept"),
        ("OBOLUS_UPSTREAM_URL", "http://127.0.0.1:9"),
    ]);

    run.must_say(OPEN_PROXY);
    run.must_say("NOT a fix for this");
    run.must_say("throwaway keypair");
}

/// Each leg of the refused pair — `accept` mode and a real upstream — dropped one at a time, on both
/// kinds of bind. None of these is refused, so the guard is not some blanket refusal wearing the
/// open-proxy message. The bind is not a leg (#104): see
/// [`an_open_proxy_configuration_refuses_on_loopback_too`].
#[test]
fn dropping_either_leg_of_the_open_proxy_pair_is_not_refused() {
    // Not loopback, accept-mode — but the canned upstream, so there is no inference to steal.
    let canned = run(&[("OBOLUS_ADDR", UNBINDABLE), ("OBOLUS_DEV_VERIFY", "accept")]);
    canned.must_have_got_past_startup();
    canned.must_not_say(OPEN_PROXY);

    // Not loopback, real upstream, under `verify`. Outside the refused pair deliberately — a
    // client running on another device has to be able to reach a verifying seller at all — but NOT
    // therefore safe: `verify` checks a signature over a payer address the caller chooses, against
    // no balance and no record of spent nonces, and nothing here settles, so a throwaway keypair
    // satisfies it. The warning is the whole of what protects this case, so assert it fires.
    let verifying = run(&[
        ("OBOLUS_ADDR", UNBINDABLE),
        ("OBOLUS_UPSTREAM_URL", "http://127.0.0.1:9"),
    ]);
    verifying.must_have_got_past_startup();
    verifying.must_not_say(OPEN_PROXY);
    verifying.must_say(BEYOND_LOOPBACK);

    // The same `verify` case on loopback: still no acknowledgement needed, and no warning, since
    // the warning reads the bind. Not safe either, for the reason above — a proxy in front of it
    // is as unguarded as the wider bind, and without even the warning.
    let verifying_loopback = run(&[
        ("OBOLUS_DEV_VERIFY", "verify"),
        ("OBOLUS_UPSTREAM_URL", "http://127.0.0.1:9"),
    ]);
    verifying_loopback.must_have_got_past_startup();
    verifying_loopback.must_not_say(OPEN_PROXY);
    verifying_loopback.must_not_say(BEYOND_LOOPBACK);

    // The third mode, on the two legs that would otherwise compose. `reject` serves nobody, so this
    // is not an open proxy and must boot — and it is what tells the accept-leg apart from
    // `!= verify`, which the two other legs above cannot do because neither of them is `reject`.
    let refusing = run(&[
        ("OBOLUS_ADDR", UNBINDABLE),
        ("OBOLUS_DEV_VERIFY", "reject"),
        ("OBOLUS_UPSTREAM_URL", "http://127.0.0.1:9"),
    ]);
    refusing.must_have_got_past_startup();
    refusing.must_not_say(OPEN_PROXY);
    refusing.must_say(BEYOND_LOOPBACK);
}

/// The acknowledgement turns the refusal off — and the run that follows still says, loudly, what it
/// is. An operator who acknowledged the hazard once should not have to remember it afterwards.
#[test]
fn the_open_proxy_refusal_can_be_acknowledged() {
    let run = run(&[
        ("OBOLUS_ADDR", UNBINDABLE),
        ("OBOLUS_DEV_VERIFY", "accept"),
        ("OBOLUS_UPSTREAM_URL", "http://127.0.0.1:9"),
        ("OBOLUS_DEV_ALLOW_OPEN_PROXY", "1"),
    ]);

    run.must_have_got_past_startup();
    run.must_not_say(OPEN_PROXY);
    run.must_say(BEYOND_LOOPBACK);
}

/// Anything other than exactly `"1"` leaves the refusal armed — the safe direction for a typo. This
/// acknowledgement stays a boolean (there is exactly one thing here to acknowledge); `obolus`'s
/// arming value, by contrast, names the network ids it arms.
#[test]
fn a_misspelled_acknowledgement_does_not_arm_anything() {
    for value in ["true", "yes", "0", "", "1 "] {
        let run = run(&[
            ("OBOLUS_ADDR", UNBINDABLE),
            ("OBOLUS_DEV_VERIFY", "accept"),
            ("OBOLUS_UPSTREAM_URL", "http://127.0.0.1:9"),
            ("OBOLUS_DEV_ALLOW_OPEN_PROXY", value),
        ]);

        run.must_say(OPEN_PROXY);
        run.must_have_refused_during_startup();
    }
}

/// A misconfigured behaviour knob is refused at startup rather than defaulted, and the refusal
/// names the choices — the operator cannot see the valid set from anywhere else.
#[test]
fn an_unknown_behaviour_mode_refuses_and_names_the_choices() {
    let run = run(&[("OBOLUS_DEV_SETTLE", "explode")]);

    run.must_say("is not a settlement outcome");
    run.must_say("succeed");
    run.must_have_refused_during_startup();
}

/// The banner says which token domain it is verifying under, and that it is the advertised one.
///
/// That is also the limit of what this seller can check: a client that follows the challenge signs
/// under the same domain, so a domain that is wrong for the real token contract passes here and
/// fails only at a real settle. The banner is where an operator can see the value and compare it.
#[test]
fn the_startup_banner_names_the_advertised_eip712_token_domain() {
    let run = run(&[("OBOLUS_EXTRA", r#"{"name":"USD Coin","version":"7"}"#)]);

    run.must_have_got_past_startup();
    run.must_say("EIP-712 token domain");
    run.must_say(r#"name="USD Coin" version="7""#);
    run.must_say("from the advertised extra");
    // The network is operator text, and prints as every other operator value on the banner does:
    // quoted and escaped (#94). Unquoted, it was the one value here printed raw.
    run.must_say(&format!("EIP-712 token domain on \"{TESTNET}\" ->"));
}

/// The banner prints the token domain's name and version escaped, non-ASCII included (#94).
///
/// They come from the operator's `extra`, and a look-alike in either is a domain that fails only at
/// a real settle — the banner is the one place an operator can see it first. A different character
/// in each field, so a banner that escapes only one of them fails.
#[test]
fn the_startup_banner_prints_a_non_ascii_token_domain_escaped() {
    let extra = format!(r#"{{"name":"USD Coin{}","version":"7{}"}}"#, '\u{435}', '\u{3bf}');
    let run = run(&[("OBOLUS_EXTRA", extra.as_str())]);

    run.must_have_got_past_startup();
    run.must_say(r#"name="USD Coin\u{435}" version="7\u{3bf}""#);
    run.must_not_say("\u{435}");
    run.must_not_say("\u{3bf}");
}

/// An EVM network with no token domain to advertise refuses to start, in every verification mode.
///
/// Not only a verification concern: a conforming client cannot build the EIP-712 domain without
/// `extra.name` and `extra.version`, so it refuses to sign, and a seller that advertised such an
/// option would be one nobody can pay — which is why `accept`, verifying nothing, refuses it too.
#[test]
fn an_evm_network_without_a_token_domain_refuses_to_start() {
    for mode in ["verify", "accept"] {
        let run = exec(&[
            ("OBOLUS_NETWORK", TESTNET),
            ("OBOLUS_ASSET", SYNTHETIC_ASSET),
            ("OBOLUS_PAY_TO", SYNTHETIC_PAY_TO),
            ("OBOLUS_DEV_VERIFY", mode),
        ]);

        run.must_say("OBOLUS_EXTRA must carry the token domain");
        run.must_say("extra.name");
        run.must_have_refused_during_startup();
    }

    // The array door names the entry rather than a variable it does not use.
    let accepts = format!(
        r#"[{{"network":"{TESTNET}","asset":"{SYNTHETIC_ASSET}",
             "payTo":"{SYNTHETIC_PAY_TO}","amount":"1000","extra":{{"name":"USDC"}}}}]"#
    );
    let run = run_accepts(&accepts);

    run.must_say(r#"OBOLUS_ACCEPTS entry for network "eip155:84532""#);
    run.must_say("extra.version");
    run.must_not_say("OBOLUS_EXTRA must carry the token domain");
    run.must_have_refused_during_startup();
}

/// An `extra` naming a transfer method the gateway would refuse every payment for is refused at
/// startup, naming the variable it came from.
#[test]
fn an_extra_naming_another_transfer_method_refuses_to_start() {
    let run = exec(&[
        ("OBOLUS_NETWORK", TESTNET),
        ("OBOLUS_ASSET", SYNTHETIC_ASSET),
        ("OBOLUS_PAY_TO", SYNTHETIC_PAY_TO),
        ("OBOLUS_EXTRA", r#"{"name":"TEST-TOKEN-NOT-REAL","version":"1","assetTransferMethod":"permit2"}"#),
    ]);

    run.must_say(r#"OBOLUS_EXTRA: extra.assetTransferMethod = "permit2" is not supported here"#);
    run.must_have_refused_during_startup();
}

/// The retired token-domain variables are refused rather than ignored.
///
/// Silently ignoring them would be the worse failure: an operator who set one believes the seller
/// verifies under it, while it verifies under the advertised `extra` instead. Set-but-empty is
/// refused as well — "set at all" is the test, since any value is one the operator meant something by.
#[test]
fn the_retired_token_domain_variables_are_refused_and_point_at_extra() {
    for var in ["OBOLUS_DEV_TOKEN_NAME", "OBOLUS_DEV_TOKEN_VERSION"] {
        for value in ["USDC", ""] {
            let run = run(&[(var, value)]);

            run.must_say(&format!("{var} is no longer read"));
            run.must_say("OBOLUS_EXTRA");
            run.must_have_refused_during_startup();
        }
    }
}

/// Under `accept` nothing is verified, so there is no domain to report — and printing one would
/// describe a check that is not running.
#[test]
fn the_token_domain_is_not_announced_when_nothing_verifies() {
    let run = run(&[("OBOLUS_DEV_VERIFY", "accept")]);

    run.must_have_got_past_startup();
    run.must_not_say("EIP-712 token domain");
}

/// The drift alarm for [`OBOLUS_VARS`]. The list is documentation; [`OBOLUS_PREFIX`] does the
/// clearing. This fails if someone adds a variable to `main` under a different prefix, which would
/// leave it inherited from the developer's shell and make these tests non-deterministic.
#[test]
fn every_documented_variable_is_covered_by_the_prefix_sweep() {
    for var in OBOLUS_VARS {
        assert!(
            var.starts_with(OBOLUS_PREFIX),
            "{var} does not start with {OBOLUS_PREFIX:?}, so the sweep in `run` never clears it \
             and an ambient value would leak into every test in this file"
        );
    }
}

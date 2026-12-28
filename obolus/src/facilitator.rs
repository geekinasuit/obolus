//! The settlement seam — the one interface Phase A and Phase B share.
//!
//! Phase A has `FakeFacilitator` (`#[cfg(test)]`-only, for hermetic per-PR CI, and absent from
//! every shipped build) and, at A3, a delegating
//! implementation that forwards `verify` / `settle` to a third-party facilitator over HTTP
//! (exercised against a real facilitator only by the post-merge live check,
//! `.github/workflows/live-check.yml`). Phase B adds a self-settling implementation
//! that verifies the authorization and submits on-chain itself. The gateway above this trait
//! is identical across all three — that is the entire point of the seam.

use std::future::Future;
// Used only by the test-only fakes below and the test module; gated so the `obolus` binary,
// compiled without `cfg(test)`, carries neither the imports nor the fakes that need them.
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::{
    header::{AUTHORIZATION, CONTENT_TYPE},
    Request, StatusCode, Uri,
};
use http_body_util::Full;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde::{Deserialize, Serialize};

use crate::arming::RedactedUrl;
use crate::facilitator_key::{FacilitatorKey, FacilitatorKeyError, KeyFiles, NamedKeyFile};
use crate::tls::{self, HttpsConnector};
use crate::x402::{PaymentPayload, PaymentRequirements, SettlementReceipt, X402_VERSION};

/// Why a facilitator did not complete a payment.
///
/// The split is load-bearing, not cosmetic: [`Rejected`](FacilitatorError::Rejected) is the
/// client's problem and earns another 402, while
/// [`Unavailable`](FacilitatorError::Unavailable) is *our* problem and must not be dressed up
/// as "your payment was bad". Collapsing the two would teach clients to retry payments that
/// were never actually evaluated.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum FacilitatorError {
    /// Well-formed but not acceptable: bad signature, insufficient funds, expired
    /// authorization, wrong recipient.
    #[error("payment rejected: {0}")]
    Rejected(String),
    /// We could not reach or understand the facilitator, or it refused for a reason that blames
    /// our side or its own failure rather than the payment.
    #[error("facilitator unavailable: {0}")]
    Unavailable(String),
}

/// Verify a payment authorization, then collect on it.
pub trait Facilitator: Send + Sync + 'static {
    /// Is this payment good? Must not move funds.
    fn verify(
        &self,
        payment: &PaymentPayload,
        requirements: &PaymentRequirements,
    ) -> impl Future<Output = Result<(), FacilitatorError>> + Send;

    /// Collect the payment, returning the receipt we hand back in `PAYMENT-RESPONSE`.
    ///
    /// A receipt with `success: false` is a definite refusal, the same verdict as
    /// [`Rejected`](FacilitatorError::Rejected), and carries its reason as `error_reason`. It is the
    /// form to use when there is a transaction to name — one broadcast and reverted — because the
    /// receipt is what reaches the client.
    ///
    /// The gateway echoes a refusal's `error_reason` and `transaction` to an unauthenticated client
    /// as given, so an implementation that relays another party's strings must bound them first, as
    /// [`DelegatedFacilitator`] does. Its `network` is not echoed: the client's receipt names the
    /// option that was paid.
    fn settle(
        &self,
        payment: &PaymentPayload,
        requirements: &PaymentRequirements,
    ) -> impl Future<Output = Result<SettlementReceipt, FacilitatorError>> + Send;
}

/// What a [`FakeFacilitator`] should pretend happened.
#[cfg(test)]
#[derive(Debug, Clone, PartialEq)]
pub enum FakeOutcome {
    /// Verify and settle both succeed.
    Accept,
    /// Verify rejects with this reason.
    Reject(String),
    /// Verify fails as an infrastructure problem.
    Unavailable(String),
    /// Verify succeeds but settlement is then unreachable — the awkward middle case that
    /// decides whether we charge for work we already started.
    AcceptThenFailSettlement(String),
    /// Verify succeeds but settlement is *refused* — a payment that looked good and then was
    /// not. Distinct from [`AcceptThenFailSettlement`](FakeOutcome::AcceptThenFailSettlement)
    /// because the client's next move differs: refused is theirs to fix, unreachable is ours.
    AcceptThenRejectSettlement(String),
    /// Verify succeeds and settlement returns `Ok` — carrying `success: false`. The shape that
    /// catches a gateway which trusts the `Result` and never reads the receipt.
    AcceptThenUnsuccessfulReceipt,
    /// Verify succeeds and settlement comes back as a revert: `success: false`, this reason, and the
    /// fake's transaction — the facilitator broadcast it and it failed on chain. Its receipt
    /// names [`FAKE_FOREIGN_NETWORK`] rather than the network paid, so a gateway that copies the
    /// facilitator's network into the client's receipt shows up as the wrong network.
    AcceptThenRevertedSettlement(String),
}

/// A network no fixture advertises, reported by [`FakeOutcome::AcceptThenRevertedSettlement`].
#[cfg(test)]
pub const FAKE_FOREIGN_NETWORK: &str = "eip155:0";

/// An in-process facilitator for hermetic tests and local development.
///
/// # This is a fast-iteration device, never a gate
///
/// We author both the client signer and this verifier. "My fake accepted my payment" is
/// therefore worth nothing as evidence — a shared misunderstanding of the EIP-712 domain
/// separator or the `transferWithAuthorization` struct hash makes both sides agree with each
/// other while a real facilitator still rejects. It is an in-distribution pass.
///
/// The load-bearing checks live elsewhere, and deliberately outside our own authorship: the
/// published EIP-3009 / EIP-712 known-answer vector (offline, hermetic) and the post-merge
/// cron settle against a third-party facilitator. Nothing in this file may ever become the
/// thing that decides whether the signer is correct.
///
/// Note that it does not inspect `payment` at all — it *cannot*, because Phase A keeps the
/// payload opaque. It exists to drive the gateway's control flow, not to judge payments.
///
/// Gated to `cfg(test)`: the `obolus` binary compiles the library without `cfg(test)`, so this
/// accept-anything facilitator is physically absent from it (#17) — no configuration path
/// can select it, because it does not exist to select. The compiler is the enforcement.
#[cfg(test)]
pub struct FakeFacilitator {
    outcome: FakeOutcome,
    transaction: String,
    calls: FakeCalls,
}

/// An observation handle on a [`FakeFacilitator`], still readable after the facilitator has
/// been moved into a gateway.
///
/// This exists because "we did not charge" is not observable from the response: a gateway that
/// settled eagerly and *then* hit an upstream error would return the same status and the same
/// absent receipt header as one that correctly never charged. Asserting on the response alone
/// would pass either way, so the no-charge tests assert on this instead.
#[cfg(test)]
#[derive(Clone, Default)]
pub struct FakeCalls {
    verifies: Arc<AtomicUsize>,
    settles: Arc<AtomicUsize>,
    /// The requirement handed to each `verify` / `settle` call, in order. Counts alone cannot
    /// answer the money-critical multi-chain question — *which* advertised option did we settle
    /// against? — because a gateway that settled against the wrong option returns the same status
    /// and receipt as one that settled against the right one. The requirement is the only thing
    /// that distinguishes right-asset from wrong-asset settlement, and (like the no-charge case)
    /// it is invisible in the response, so it is recorded here.
    verified: Arc<std::sync::Mutex<Vec<PaymentRequirements>>>,
    settled: Arc<std::sync::Mutex<Vec<PaymentRequirements>>>,
}

#[cfg(test)]
impl FakeCalls {
    /// How many times `verify` was called.
    pub fn verifies(&self) -> usize {
        self.verifies.load(Ordering::SeqCst)
    }

    /// How many times `settle` was called — i.e. how many times we tried to take money.
    pub fn settles(&self) -> usize {
        self.settles.load(Ordering::SeqCst)
    }

    /// The requirements handed to `verify`, in call order.
    pub fn verified_requirements(&self) -> Vec<PaymentRequirements> {
        self.verified.lock().unwrap().clone()
    }

    /// The requirements handed to `settle`, in call order — i.e. *what* we tried to charge for.
    pub fn settled_requirements(&self) -> Vec<PaymentRequirements> {
        self.settled.lock().unwrap().clone()
    }
}

#[cfg(test)]
impl FakeFacilitator {
    pub fn new(outcome: FakeOutcome) -> Self {
        Self {
            outcome,
            transaction: "0xTEST-TX-HASH-NOT-A-REAL-TRANSACTION".to_string(),
            calls: FakeCalls::default(),
        }
    }

    /// A handle for asserting what this facilitator was asked to do.
    pub fn calls(&self) -> FakeCalls {
        self.calls.clone()
    }

    pub fn accepting() -> Self {
        Self::new(FakeOutcome::Accept)
    }

    pub fn rejecting(reason: impl Into<String>) -> Self {
        Self::new(FakeOutcome::Reject(reason.into()))
    }

    pub fn unavailable(reason: impl Into<String>) -> Self {
        Self::new(FakeOutcome::Unavailable(reason.into()))
    }

    pub fn failing_settlement(reason: impl Into<String>) -> Self {
        Self::new(FakeOutcome::AcceptThenFailSettlement(reason.into()))
    }

    pub fn rejecting_settlement(reason: impl Into<String>) -> Self {
        Self::new(FakeOutcome::AcceptThenRejectSettlement(reason.into()))
    }

    pub fn returning_unsuccessful_receipt() -> Self {
        Self::new(FakeOutcome::AcceptThenUnsuccessfulReceipt)
    }

    pub fn reverting_settlement(reason: impl Into<String>) -> Self {
        Self::new(FakeOutcome::AcceptThenRevertedSettlement(reason.into()))
    }

    /// The transaction hash this facilitator names on a settlement it reports.
    pub fn transaction(&self) -> &str {
        &self.transaction
    }
}

#[cfg(test)]
impl Facilitator for FakeFacilitator {
    async fn verify(
        &self,
        _payment: &PaymentPayload,
        requirements: &PaymentRequirements,
    ) -> Result<(), FacilitatorError> {
        self.calls.verifies.fetch_add(1, Ordering::SeqCst);
        self.calls.verified.lock().unwrap().push(requirements.clone());
        match &self.outcome {
            FakeOutcome::Accept
            | FakeOutcome::AcceptThenFailSettlement(_)
            | FakeOutcome::AcceptThenRejectSettlement(_)
            | FakeOutcome::AcceptThenUnsuccessfulReceipt
            | FakeOutcome::AcceptThenRevertedSettlement(_) => Ok(()),
            FakeOutcome::Reject(reason) => Err(FacilitatorError::Rejected(reason.clone())),
            FakeOutcome::Unavailable(reason) => Err(FacilitatorError::Unavailable(reason.clone())),
        }
    }

    async fn settle(
        &self,
        payment: &PaymentPayload,
        requirements: &PaymentRequirements,
    ) -> Result<SettlementReceipt, FacilitatorError> {
        self.calls.settles.fetch_add(1, Ordering::SeqCst);
        self.calls.settled.lock().unwrap().push(requirements.clone());
        match &self.outcome {
            FakeOutcome::Accept => Ok(SettlementReceipt {
                success: true,
                error_reason: None,
                transaction: self.transaction.clone(),
                network: payment.accepted().network.clone(),
                payer: None,
                amount: None,
            }),
            FakeOutcome::AcceptThenFailSettlement(reason) => {
                Err(FacilitatorError::Unavailable(reason.clone()))
            }
            FakeOutcome::AcceptThenRejectSettlement(reason) => {
                Err(FacilitatorError::Rejected(reason.clone()))
            }
            FakeOutcome::AcceptThenUnsuccessfulReceipt => Ok(SettlementReceipt {
                success: false,
                error_reason: None,
                transaction: String::new(),
                network: payment.accepted().network.clone(),
                payer: None,
                amount: None,
            }),
            FakeOutcome::AcceptThenRevertedSettlement(reason) => Ok(SettlementReceipt {
                success: false,
                error_reason: Some(reason.clone()),
                transaction: self.transaction.clone(),
                network: FAKE_FOREIGN_NETWORK.to_string(),
                payer: None,
                amount: None,
            }),
            FakeOutcome::Reject(reason) => Err(FacilitatorError::Rejected(reason.clone())),
            FakeOutcome::Unavailable(reason) => Err(FacilitatorError::Unavailable(reason.clone())),
        }
    }
}

/// Facilitator responses are small JSON documents; cap what we read so a misbehaving endpoint
/// cannot make us buffer without bound. Generous next to a real verify/settle response.
const MAX_FACILITATOR_RESPONSE_BYTES: usize = 64 * 1024;

/// How long we wait for one facilitator call before treating it as unavailable. Settlement can
/// legitimately block while the facilitator waits for an on-chain receipt, so this is generous.
const DEFAULT_FACILITATOR_TIMEOUT: Duration = Duration::from_secs(30);

/// The longest facilitator-supplied reason we echo verbatim into a client-facing 402. A real
/// closed-enum reason (`insufficient_funds`, …) is far shorter; anything longer is treated as
/// untrustworthy and replaced with the generic, so a hostile facilitator, or anyone on a plain
/// `http://` channel to one, cannot reflect bulk content into our response body.
const MAX_REJECT_REASON_LEN: usize = 128;

/// The longest facilitator-supplied transaction hash or payer address we echo into a receipt, and
/// the cut for a dropped value's log line. An EVM hash is 66 characters, a Solana signature at most
/// 88, and every allowlisted network's address shorter still; the headroom is for chains we have
/// not met.
const MAX_TX_HASH_LEN: usize = 128;

/// The punctuation a transaction id may carry besides ASCII alphanumerics: base64 and base64url
/// (`+/=`, `-_`) and Hedera's `account@seconds.nanos`. No space, quote, markup or control.
const TX_ID_PUNCTUATION: &[u8] = b".@-_+/=";

/// Why a [`DelegatedFacilitator`] could not be constructed: a base-URL problem caught at
/// construction, where the cause is legible, rather than surfaced later as a connect-time
/// "facilitator unavailable" once the URL has reached config.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum DelegatedFacilitatorError {
    /// The base URL is neither `https://` nor `http://` (a schemeless or other-scheme base). We
    /// build request URLs by string concatenation, so the scheme has to be explicit.
    ///
    /// Carries the URL redacted: a refusal is printed, and the URL may carry a hosted facilitator's
    /// key.
    #[error("facilitator base URL {0} is not an https:// or http:// endpoint")]
    NotAnHttpBase(RedactedUrl),

    /// A key was given for a plain `http://` facilitator that is not on this machine, which would
    /// send the key across the network unencrypted. Loopback is allowed: a local facilitator, or a
    /// proxy on this host that adds TLS.
    #[error(
        "facilitator base URL {0} is plain http:// to another host, so a facilitator key would be \
         sent unencrypted; use https://, or a facilitator on this machine"
    )]
    KeyOverCleartext(RedactedUrl),
}

/// A key file named by one of the facilitator key variables could not be attached. Each variant
/// names the variable, so the operator knows which setting to fix.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum KeyFileError {
    /// The file itself could not supply a token.
    #[error("{var}: {source}")]
    Unusable { var: &'static str, source: FacilitatorKeyError },
    /// The token would be sent where it must not go.
    #[error("{var}: {source}")]
    Refused { var: &'static str, source: DelegatedFacilitatorError },
}

/// The body both `/verify` and `/settle` take. `paymentPayload` is the client's payment as received
/// (see [`PaymentPayload`]), so the facilitator judges what the client sent; `paymentRequirements` is
/// the option it was matched to.
///
/// The top-level `x402Version` is the version obolus speaks, which is the only version a payment
/// that reached this point can name.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FacilitatorRequest<'a> {
    x402_version: u8,
    payment_payload: &'a PaymentPayload,
    payment_requirements: &'a PaymentRequirements,
}

/// The `/verify` response. Every field is optional on the wire: only `isValid` is load-bearing,
/// and a response missing even that is an ambiguity we report as unavailable, never a rejection.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VerifyResponse {
    #[serde(default)]
    is_valid: Option<bool>,
    #[serde(default)]
    invalid_reason: Option<String>,
}

/// The `/settle` response. `success` is the *sole* authority on whether funds moved: a reverted
/// on-chain settlement comes back with a real `transaction` hash *and* `success: false`, so we
/// must never infer settlement from a transaction being present. `transaction` / `network` are
/// plain strings, not enums — the live facilitator returns network identifiers a closed enum would
/// fail to parse.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SettleResponse {
    #[serde(default)]
    success: Option<bool>,
    #[serde(default)]
    error_reason: Option<String>,
    #[serde(default)]
    payer: Option<String>,
    #[serde(default)]
    transaction: Option<String>,
    #[serde(default)]
    network: Option<String>,
    #[serde(default)]
    amount: Option<String>,
}

/// The `/settle` `errorReason` for a settlement that was broadcast but not confirmed: x402 v2 §9
/// makes it non-terminal, since the transaction may still land.
const SETTLEMENT_PENDING: &str = "settlement_pending";

/// The refusal reasons that blame our side rather than the client's payment: something we sent
/// (requirements, version, envelope) or the facilitator's own failure. Facilitators disagree on the
/// HTTP status they put on the same refusal, so on a verdict-bearing 2xx or 4xx the verdict is read
/// from the reason, and these become [`Unavailable`](FacilitatorError::Unavailable), a 502, rather
/// than a 402 that would have the client re-sign a payment that was never the problem (#31). A 5xx
/// is `Unavailable` whatever its reason, so a facilitator that puts a client's refusal on a 500 is
/// still answered with a 502.
///
/// A transcription, first pinned 2026-10-02 at x402-foundation/x402 commit `751590a2` and re-read
/// 2026-12-06 against `main` at `ab40a491`, of every reason in these sources whose trigger is our
/// requirements, our request, or the facilitator's own state, never the client's payload:
///
/// * x402 v2 §9 (`specs/x402-specification-v2.md`). `invalid_scheme` and `invalid_network` are
///   here because the gateway pins the scheme and network a payment names to an option it
///   advertised before verify, so "not supported" can only be about ours. `invalid_payload` is not.
/// * The x402.org facilitator's handlers (`typescript/site/app/facilitator/{verify,settle}/route.ts`):
///   an unparseable request body, a missing `paymentPayload` or `paymentRequirements`, and an
///   exception. We always send both as JSON, so the first two can only be ours.
/// * The exact-EVM facilitators (`typescript/packages/mechanisms/evm/src/exact/facilitator/` with
///   `assetCache.ts`, and `go/mechanisms/evm/exact/facilitator/`): checks of the requirements'
///   scheme, network, amount, asset and EIP-712 domain against the chain, and the facilitator's
///   own failures. `…_failed_to_verify_signature` and `…_failed_to_execute_transfer` are left out
///   because a client's malformed authorization or a revert the facilitator does not recognise can
///   produce them. Go's `…_failed_to_check_nonce` and `…_failed_to_get_balance` are declared but
///   emitted nowhere, and `…_failed_to_check_deployment` and `…_failed_to_get_receipt` only by its
///   v1 facilitator, so they are left out too.
///
/// Every other reason those sources declare was weighed and left to the client; the test-only
/// `NOT_OUR_FAULT_REASONS` lists them. A scheduled lane (`x402-staleness.yml`) reads the sources
/// at x402 `main` and fails naming any reason in neither list, so a reason added upstream is a
/// 402 here only until that lane's next run flags it (#114).
///
/// Two reasons of the Go facilitator core (`go/errors.go`), `no_facilitator_for_network` and
/// `invalid_v2_requirements`, are ours by trigger but deliberately not listed: the Go reference
/// server sends them on a 500, which is already a 502 here, and they would differ only behind a
/// third-party server wrapping that library with another status mapping. Listing them would mean
/// adding `go/errors.go` to the sources, and weighing its dozen other reasons with it.
///
/// A reason not listed — including one no source names — stays the client's refusal. Matched
/// exactly, before the reason is bounded for echoing.
const OUR_FAULT_REASONS: &[&str] = &[
    // x402 v2 §9.
    "invalid_scheme",
    "invalid_network",
    "invalid_payment_requirements",
    "unsupported_scheme",
    "invalid_x402_version",
    "unexpected_verify_error",
    "unexpected_settle_error",
    // The x402.org facilitator's request handling.
    "invalid_json",
    "missing_parameters",
    "unexpected_error",
    // The exact-EVM facilitators.
    "invalid_exact_evm_scheme",
    "invalid_exact_evm_network_mismatch",
    "invalid_exact_evm_missing_eip712_domain",
    "invalid_exact_evm_token_name_mismatch",
    "invalid_exact_evm_token_version_mismatch",
    "invalid_exact_evm_eip3009_not_supported",
    "asset_not_deployed_contract",
    "invalid_exact_evm_failed_to_get_network_config",
    "invalid_exact_evm_failed_to_parse_signature",
    "invalid_exact_evm_required_amount",
];

/// Every other reason the [`OUR_FAULT_REASONS`] sources declare: weighed, and left as the client's
/// refusal. Together the two lists are what the transcription considered; the scheduled staleness
/// lane fails on a reason in neither (#114).
#[cfg(test)]
const NOT_OUR_FAULT_REASONS: &[&str] = &[
    // The client's payment: its authorization, signature, timing, amount, payee or funds.
    "insufficient_funds",
    "invalid_payload",
    "invalid_exact_evm_payload",
    "invalid_exact_evm_payload_signature",
    "invalid_exact_evm_signature",
    "invalid_exact_evm_signature_format",
    "invalid_exact_evm_non_canonical_signature",
    "invalid_exact_evm_failed_to_verify_signature",
    "invalid_exact_evm_payload_missing_signature",
    "invalid_exact_evm_payload_authorization_valid_after",
    "invalid_exact_evm_payload_authorization_valid_before",
    "invalid_exact_evm_payload_authorization_value_mismatch",
    "invalid_exact_evm_authorization_value",
    "invalid_exact_evm_payload_recipient_mismatch",
    "invalid_exact_evm_nonce_already_used",
    "invalid_exact_evm_insufficient_balance",
    "invalid_exact_evm_payload_undeployed_smart_wallet",
    "invalid_exact_evm_verification_failed",
    "eip6492_factory_not_allowed",
    "smart_wallet_deployment_failed",
    "unsupported_payload_type",
    // Settlement outcomes that a client's authorization, or the chain, can cause.
    "invalid_exact_evm_transaction_failed",
    "invalid_exact_evm_transfer_event_mismatch",
    "invalid_exact_evm_transaction_simulation_failed",
    "invalid_exact_evm_failed_to_execute_transfer",
    "invalid_transaction_state",
    // Declared in the Go facilitator but emitted nowhere, or only by its v1 facilitator.
    "invalid_exact_evm_failed_to_check_nonce",
    "invalid_exact_evm_failed_to_get_balance",
    "invalid_exact_evm_failed_to_check_deployment",
    "invalid_exact_evm_failed_to_get_receipt",
    // Transfer methods Obolus never advertises (Permit2, an ERC-20 approval, EIP-2612): only a
    // payment of a kind we did not offer can raise them.
    "invalid_permit2_spender",
    "invalid_permit2_recipient_mismatch",
    "invalid_permit2_signature",
    "permit2_deadline_expired",
    "permit2_not_yet_valid",
    "permit2_amount_mismatch",
    "permit2_token_mismatch",
    "permit2_allowance_required",
    "permit2_simulation_failed",
    "permit2_insufficient_balance",
    "permit2_proxy_not_deployed",
    "permit2_invalid_amount",
    "permit2_invalid_destination",
    "permit2_invalid_owner",
    "permit2_payment_too_early",
    "permit2_invalid_nonce",
    "permit2_2612_amount_mismatch",
    "invalid_erc20_approval_extension_format",
    "erc20_approval_from_mismatch",
    "erc20_approval_asset_mismatch",
    "erc20_approval_spender_not_permit2",
    "erc20_approval_tx_wrong_target",
    "erc20_approval_tx_wrong_selector",
    "erc20_approval_tx_wrong_spender",
    "erc20_approval_tx_invalid_calldata",
    "erc20_approval_tx_signer_mismatch",
    "erc20_approval_tx_invalid_signature",
    "erc20_approval_tx_parse_failed",
    "erc20_approval_tx_failed",
    "erc20_approval_broadcast_failed",
    "invalid_eip2612_extension_format",
    "eip2612_from_mismatch",
    "eip2612_asset_mismatch",
    "eip2612_spender_not_permit2",
    "eip2612_deadline_expired",
    // Non-terminal; handled on its own as `SETTLEMENT_PENDING`.
    "settlement_pending",
];

/// The [`OUR_FAULT_REASONS`] entry `reason` names, if any. Returns our constant rather than the
/// facilitator's string, so what reaches the log is a value we wrote.
fn our_fault(reason: Option<&str>) -> Option<&'static str> {
    let reason = reason?;
    OUR_FAULT_REASONS.iter().copied().find(|&known| known == reason)
}

/// A [`Facilitator`] that delegates `verify` and `settle` to a third-party x402 facilitator over
/// HTTP.
///
/// Phase A carries no cryptography: the inner authorization stays opaque (see [`crate::x402`]), and
/// this type only frames the `{x402Version, paymentPayload, paymentRequirements}` envelope, POSTs
/// it, and maps the facilitator's verdict onto the [`FacilitatorError`] split. Two rules do the
/// load-bearing work:
///
/// * **The response body is parsed before its HTTP status is trusted.** A conforming facilitator
///   returns a full `{"success":false,"errorReason":…}` document even on `HTTP 400`; a client that
///   bailed on the status first would discard the reason and could retry a settlement that had
///   already broadcast.
/// * **Only an explicit, parsed refusal is a refusal.** From `verify` it becomes
///   [`Rejected`](FacilitatorError::Rejected); from `settle` it becomes a `success: false` receipt,
///   so a reverted transaction can be named. A timeout, a dropped connection, an unreadable body,
///   or a body carrying no verdict is [`Unavailable`](FacilitatorError::Unavailable) — a payment we
///   never managed to evaluate must not reach the client as "your payment was bad".
/// * **A refusal is classified by its reason, not its status.** One whose reason blames our side
///   (`unsupported_scheme`, `unexpected_settle_error`, …) is [`Unavailable`](FacilitatorError::Unavailable) too, whatever 2xx
///   or 4xx it arrived on.
///
/// It speaks `https://`, verifying the facilitator's certificate against compiled-in roots (see
/// `tls.rs` for the posture), or plain `http://` when the base URL says so.
pub struct DelegatedFacilitator {
    verify_url: String,
    settle_url: String,
    client: Client<HttpsConnector, Full<Bytes>>,
    timeout: Duration,
    /// Sent as `Authorization` on `/verify` when the facilitator requires a credential.
    verify_key: Option<Arc<FacilitatorKey>>,
    /// Sent as `Authorization` on `/settle`; the same key as `verify_key` when one file serves
    /// both, so a failed re-read is tracked and logged once.
    settle_key: Option<Arc<FacilitatorKey>>,
}

// `Debug` by hand, not derived: the endpoint URLs are kept as the operator wrote them, so they are
// shown redacted here rather than printed whole by whoever formats this; the key's own `Debug`
// shows only its file.
impl std::fmt::Debug for DelegatedFacilitator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DelegatedFacilitator")
            .field("verify_url", &RedactedUrl::new(&self.verify_url))
            .field("settle_url", &RedactedUrl::new(&self.settle_url))
            .field("timeout", &self.timeout)
            .field("verify_key", &self.verify_key)
            .field("settle_key", &self.settle_key)
            .finish_non_exhaustive()
    }
}

impl DelegatedFacilitator {
    /// Build a client for the facilitator rooted at `base_url` — which carries a path
    /// (e.g. `http://host:8402/facilitator`), so `/verify` and `/settle` are appended to it, not to
    /// the origin. A trailing slash is trimmed so a hand-entered `…/facilitator/` does not become
    /// `…/facilitator//verify`.
    ///
    /// Refuses a base that is neither `https://` nor `http://` — see
    /// [`DelegatedFacilitatorError::NotAnHttpBase`].
    pub fn new(base_url: impl Into<String>) -> Result<Self, DelegatedFacilitatorError> {
        Self::with_connector(base_url, tls::connector())
    }

    /// [`new`](Self::new) over a given connector. Tests pass one that trusts a CA they minted.
    fn with_connector(
        base_url: impl Into<String>,
        connector: HttpsConnector,
    ) -> Result<Self, DelegatedFacilitatorError> {
        let base = base_url.into();
        let base = base.trim_end_matches('/');
        // Allowlist the schemes case-insensitively: `HTTPS://…` is as good as `https://…`, and a
        // schemeless base is refused here rather than producing a bad request URL later.
        let lowered = base.to_ascii_lowercase();
        if !lowered.starts_with("https://") && !lowered.starts_with("http://") {
            return Err(DelegatedFacilitatorError::NotAnHttpBase(RedactedUrl::new(base)));
        }
        Ok(Self {
            verify_url: format!("{base}/verify"),
            settle_url: format!("{base}/settle"),
            // A pooled connection that fails the instant we hand it a request would, by default, be
            // silently retried — re-sending POST /settle and risking a double settlement. Disable
            // the retry so the failure surfaces as `Unavailable` instead (see #31).
            client: Client::builder(TokioExecutor::new())
                .retry_canceled_requests(false)
                .build::<_, Full<Bytes>>(connector),
            timeout: DEFAULT_FACILITATOR_TIMEOUT,
            verify_key: None,
            settle_key: None,
        })
    }

    /// Send `key` as the credential on both `/verify` and `/settle`. Refuses a plain `http://`
    /// base whose host is not loopback — see [`DelegatedFacilitatorError::KeyOverCleartext`].
    pub fn with_key(mut self, key: FacilitatorKey) -> Result<Self, DelegatedFacilitatorError> {
        self.refuse_cleartext(&self.verify_url, "/verify")?;
        self.refuse_cleartext(&self.settle_url, "/settle")?;
        let key = Arc::new(key);
        self.verify_key = Some(key.clone());
        self.settle_key = Some(key);
        Ok(self)
    }

    /// Load and attach the key files [`KeyFiles::resolve`] chose, each on the call it was chosen
    /// for. A per-call key is attached only this way, so a client cannot be built with one call
    /// keyed and the other not.
    pub fn with_key_files(self, files: &KeyFiles) -> Result<Self, KeyFileError> {
        let load = |file: &NamedKeyFile| {
            FacilitatorKey::load(&file.path)
                .map_err(|source| KeyFileError::Unusable { var: file.var, source })
        };
        let refused = |var| move |source| KeyFileError::Refused { var, source };
        match files {
            KeyFiles::None => Ok(self),
            KeyFiles::Shared(file) => self.with_key(load(file)?).map_err(refused(file.var)),
            KeyFiles::PerEndpoint { verify, settle } => self
                .with_verify_key(load(verify)?)
                .map_err(refused(verify.var))?
                .with_settle_key(load(settle)?)
                .map_err(refused(settle.var)),
        }
    }

    /// Send `key` on `/verify` only. Refused as [`with_key`](Self::with_key) is.
    fn with_verify_key(mut self, key: FacilitatorKey) -> Result<Self, DelegatedFacilitatorError> {
        self.refuse_cleartext(&self.verify_url, "/verify")?;
        self.verify_key = Some(Arc::new(key));
        Ok(self)
    }

    /// Send `key` on `/settle` only. Refused as [`with_key`](Self::with_key) is.
    fn with_settle_key(mut self, key: FacilitatorKey) -> Result<Self, DelegatedFacilitatorError> {
        self.refuse_cleartext(&self.settle_url, "/settle")?;
        self.settle_key = Some(Arc::new(key));
        Ok(self)
    }

    /// Refuse to attach a key to `url` when it is plain `http://` to a host that is not this
    /// machine. `suffix` is the endpoint appended to the base, trimmed so the error names the base
    /// the operator configured.
    fn refuse_cleartext(&self, url: &str, suffix: &str) -> Result<(), DelegatedFacilitatorError> {
        let uri: Option<Uri> = url.parse().ok();
        let cleartext =
            uri.as_ref().and_then(Uri::scheme_str).is_some_and(|s| s.eq_ignore_ascii_case("http"));
        let loopback = uri.as_ref().and_then(Uri::host).is_some_and(is_loopback_host);
        if cleartext && !loopback {
            let base = url.trim_end_matches(suffix);
            return Err(DelegatedFacilitatorError::KeyOverCleartext(RedactedUrl::new(base)));
        }
        Ok(())
    }

    /// Override the per-call timeout. Tests use it to exercise the timeout path without waiting the
    /// default; the live rail may also tune it.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// POST the shared envelope to `url` and return the response status and body, reading the body
    /// regardless of status. Every failure to *complete* the round-trip — encode, connect, time
    /// out, read — is [`Unavailable`](FacilitatorError::Unavailable): we could not evaluate the
    /// payment, so it is our problem. Its detail is safe to keep here (the gateway logs it and
    /// shows the client a generic message) but must never leak into a
    /// [`Rejected`](FacilitatorError::Rejected) reason.
    async fn round_trip(
        &self,
        url: &str,
        endpoint: &str,
        key: Option<&FacilitatorKey>,
        payment: &PaymentPayload,
        requirements: &PaymentRequirements,
    ) -> Result<(StatusCode, Bytes), FacilitatorError> {
        let envelope = FacilitatorRequest {
            x402_version: X402_VERSION,
            payment_payload: payment,
            payment_requirements: requirements,
        };
        let body = serde_json::to_vec(&envelope).map_err(|e| {
            FacilitatorError::Unavailable(format!(
                "could not encode facilitator /{endpoint} request: {e}"
            ))
        })?;
        // One deadline over the WHOLE round-trip — the key file's re-read, the request AND the body
        // read. Wrapping only `client.request` would bound the wait for the response *head* but
        // leave the body read unbounded, so a facilitator that sends headers and then stalls the
        // body would wedge a settle forever (an indeterminate "may have charged" hang, and a trivial
        // DoS lever for a hostile facilitator or anyone on a plain-http channel to one). The 64KB
        // cap does not help — an untimed slow dribble stays under it.
        let round_trip = async {
            let mut builder = Request::post(url).header(CONTENT_TYPE, "application/json");
            if let Some(key) = key {
                // `http::Error`'s `Display` names no header value, so the error below cannot
                // echo it.
                builder = builder.header(AUTHORIZATION, key.header().await);
            }
            let request = builder.body(Full::new(Bytes::from(body))).map_err(|e| {
                FacilitatorError::Unavailable(format!(
                    "could not build facilitator /{endpoint} request: {e}"
                ))
            })?;
            let response = self.client.request(request).await.map_err(|e| {
                FacilitatorError::Unavailable(format!(
                    "could not reach facilitator /{endpoint}: {}",
                    tls::with_causes(&e)
                ))
            })?;
            let (parts, incoming) = response.into_parts();
            let status = parts.status;
            let bytes = axum::body::to_bytes(Body::new(incoming), MAX_FACILITATOR_RESPONSE_BYTES)
                .await
                .map_err(|e| {
                    FacilitatorError::Unavailable(format!(
                        "could not read facilitator /{endpoint} response (status {status}): {e}"
                    ))
                })?;
            Ok::<(StatusCode, Bytes), FacilitatorError>((status, bytes))
        };
        match tokio::time::timeout(self.timeout, round_trip).await {
            Err(_elapsed) => Err(FacilitatorError::Unavailable(format!(
                "facilitator /{endpoint} did not complete within {:?}",
                self.timeout
            ))),
            Ok(result) => result,
        }
    }
}

impl Facilitator for DelegatedFacilitator {
    async fn verify(
        &self,
        payment: &PaymentPayload,
        requirements: &PaymentRequirements,
    ) -> Result<(), FacilitatorError> {
        let key = self.verify_key.as_deref();
        let (status, bytes) =
            self.round_trip(&self.verify_url, "verify", key, payment, requirements).await?;
        // Only a 2xx or 4xx is an authoritative verdict: the facilitator evaluated the payment
        // (accepted it, or refused it — whose fault the refusal is comes from its reason). A 5xx — or a 1xx/3xx — means it
        // failed before reaching a verdict, so we do not read a verdict out of its body: trusting one
        // would let a 5xx `isValid:true` wave a payment through (free inference) and a 5xx
        // `isValid:false` blame the client for the facilitator's outage.
        if !status.is_success() && !status.is_client_error() {
            return Err(FacilitatorError::Unavailable(format!(
                "facilitator /verify returned non-verdict status {status}"
            )));
        }
        let parsed: VerifyResponse = serde_json::from_slice(&bytes).map_err(|e| {
            FacilitatorError::Unavailable(format!(
                "facilitator /verify returned an unparseable body (status {status}): {e}"
            ))
        })?;
        let blames_us = our_fault(parsed.invalid_reason.as_deref());
        match parsed.is_valid {
            Some(true) => Ok(()),
            // A parsed "no" whose reason blames our side, not the payment (#31): a 502.
            Some(false) if blames_us.is_some() => Err(FacilitatorError::Unavailable(format!(
                "facilitator /verify refused for a reason on our side: {} (status {status})",
                blames_us.unwrap_or_default()
            ))),
            // Any other parsed "no" on a verdict-bearing status: the client's authorization is bad. Surface
            // the facilitator's own reason (bounded by `reject_reason` — an unvalidated string, not a
            // guaranteed closed enum); never our status/URL/body detail.
            Some(false) => Err(FacilitatorError::Rejected(reject_reason(
                parsed.invalid_reason.as_deref(),
                "payment verification failed",
            ))),
            // Parsed, but no verdict. Not a rejection: a payment we could not evaluate must not come
            // back as 402, or the client re-signs an authorization that was fine all along.
            None => Err(FacilitatorError::Unavailable(format!(
                "facilitator /verify body carried no isValid field (status {status})"
            ))),
        }
    }

    async fn settle(
        &self,
        payment: &PaymentPayload,
        requirements: &PaymentRequirements,
    ) -> Result<SettlementReceipt, FacilitatorError> {
        let key = self.settle_key.as_deref();
        let (status, bytes) =
            self.round_trip(&self.settle_url, "settle", key, payment, requirements).await?;
        // As in verify: only a 2xx or 4xx carries an authoritative verdict. A 5xx (or 1xx/3xx) is a
        // facilitator failure, not a settlement outcome — a `success` field on that path is noise. A
        // 5xx `success:true` must NOT build a receipt (we would serve a paid answer for a settlement
        // that never happened); a 5xx `success:false` is our outage, not the client's 402. Only the
        // status is logged — the untrusted body is left for A3 structured logging to capture safely.
        if !status.is_success() && !status.is_client_error() {
            return Err(FacilitatorError::Unavailable(format!(
                "facilitator /settle returned non-verdict status {status}"
            )));
        }
        let parsed: SettleResponse = serde_json::from_slice(&bytes).map_err(|e| {
            FacilitatorError::Unavailable(format!(
                "facilitator /settle returned an unparseable body (status {status}): {e}"
            ))
        })?;
        let blames_us = our_fault(parsed.error_reason.as_deref());
        match parsed.success {
            // `success` is the sole authority — build the receipt ourselves rather than deserialize
            // the domain type. Every facilitator string in it reaches an unauthenticated client, so
            // each is bounded as the refusal's are (#95): the transaction by `broadcast_hash`
            // (empty when none was named, as the receipt format requires), the payer and amount by
            // their shape, and the network is the matched option's own rather than the
            // facilitator's account of it.
            Some(true) => Ok(SettlementReceipt {
                success: true,
                error_reason: None,
                transaction: broadcast_hash(parsed.transaction),
                network: requirements.network.clone(),
                payer: receipt_payer(parsed.payer),
                amount: receipt_amount(parsed.amount),
            }),
            // Broadcast but unconfirmed: the payer may yet be charged. By now the upstream has
            // already run, so a 402 here would invite a second payment for one answer; this is a
            // 502 instead, and the answer is withheld. The hash goes to the log (via the gateway),
            // which is all the reconciliation there is today — #75. It is the facilitator's own
            // string, so it is cut by `logged_hash` and quoted with `{:?}`, never interpreted.
            Some(false) if parsed.error_reason.as_deref() == Some(SETTLEMENT_PENDING) => {
                let named = match logged_hash(parsed.transaction) {
                    Some(hash) => format!("transaction {hash:?}"),
                    None => "a transaction it did not name".to_string(),
                };
                Err(FacilitatorError::Unavailable(format!(
                    "facilitator /settle reported {SETTLEMENT_PENDING}: {named} on network {:?} was \
                     broadcast but not confirmed, and may still settle",
                    non_empty(parsed.network).unwrap_or_else(|| payment.accepted().network.clone()),
                )))
            }
            // A refusal whose reason blames our side, not the payment (#31): a 502, so the receipt
            // that would have named a transaction never reaches the client. A transaction it names
            // goes to the log instead, cut and quoted like the pending case's; none is not logged.
            Some(false) if blames_us.is_some() => {
                let named = match logged_hash(parsed.transaction) {
                    Some(hash) => format!("; transaction {hash:?}"),
                    None => String::new(),
                };
                Err(FacilitatorError::Unavailable(format!(
                    "facilitator /settle refused for a reason on our side: {} (status {status}){named}",
                    blames_us.unwrap_or_default(),
                )))
            }
            // Any other definite non-settlement: a pre-broadcast refusal (`transaction: ""`) or an on-chain
            // revert (a real hash, but reverted). Neither moved funds on this call, so it is the
            // client's 402 to retry. It comes back as the failure receipt rather than `Rejected`,
            // so that a revert's hash reaches the client: the receipt format keeps `transaction`
            // empty only when nothing was broadcast. The facilitator's strings that go into it are
            // bounded — the reason by `reject_reason`, the hash by `broadcast_hash` — its payer is
            // left out, and the network is the matched offer's own, as on success (#95).
            //
            // KNOWN GAP — `errorReason == "duplicate_settlement"` means this authorization already
            // settled on a prior call, so money *did* move; neither 402 nor 502 is right for it. Its
            // real handling is the payment-keyed idempotency cache short-circuiting it to the
            // cached receipt, and the fail-open-vs-terminal policy is Christian's call (#148).
            // Until that lands it folds into this default; it is deliberately not special-cased.
            Some(false) => Ok(SettlementReceipt {
                success: false,
                error_reason: Some(reject_reason(
                    parsed.error_reason.as_deref(),
                    "settlement did not complete",
                )),
                transaction: broadcast_hash(parsed.transaction),
                network: requirements.network.clone(),
                payer: None,
                amount: None,
            }),
            // Parsed, but no verdict — we cannot tell whether funds moved, so it is our problem, not
            // a rejection the client should retry as a fresh payment.
            None => Err(FacilitatorError::Unavailable(format!(
                "facilitator /settle body carried no success field (status {status})"
            ))),
        }
    }
}

/// Whether a URL's host names this machine: `localhost`, or a loopback address in either family
/// (an IPv6 host arrives bracketed).
fn is_loopback_host(host: &str) -> bool {
    let bare = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    host.eq_ignore_ascii_case("localhost")
        || bare.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Normalize an optional wire string, treating `""` as absent — the facilitator uses the empty
/// string, not omission, for "no payer" and "no transaction broadcast".
fn non_empty(value: Option<String>) -> Option<String> {
    value.filter(|s| !s.is_empty())
}

/// The reason handed back on a rejection, echoed to the unauthenticated caller in the 402 body.
/// The facilitator's reason is unvalidated, so we surface it only when present and within
/// [`MAX_REJECT_REASON_LEN`], otherwise a fixed generic. Never includes our transport detail
/// (status/URL/body) — that lives only in [`Unavailable`](FacilitatorError::Unavailable).
fn reject_reason(reason: Option<&str>, fallback: &str) -> String {
    match reason {
        Some(reason) if !reason.is_empty() && reason.len() <= MAX_REJECT_REASON_LEN => {
            reason.to_string()
        }
        _ => fallback.to_string(),
    }
}

/// The transaction a settlement names, as echoed to the unauthenticated caller in the receipt. The
/// facilitator's string is unvalidated, so it passes only if it looks like a transaction id, within
/// [`MAX_TX_HASH_LEN`]: ASCII alphanumerics (`0x…` hex, base58, Algorand's base32) and
/// [`TX_ID_PUNCTUATION`] (base64 hashes, Hedera's `0.0.1235@1700000000.000000000`). Anything else
/// becomes the receipt's "none" and is logged instead by [`receipt_field`]. A hash that passes is not
/// logged here: recording refused settlements is #75.
fn broadcast_hash(transaction: Option<String>) -> String {
    receipt_field("transaction", transaction, |hash| shaped(hash, TX_ID_PUNCTUATION))
        .unwrap_or_default()
}

/// The punctuation a payer address may carry besides ASCII alphanumerics: a transaction id's, plus
/// `:` for TON's raw `workchain:hex` form (`0:…`, `-1:…`), which the x402 reference TVM facilitator
/// reports as the payer.
const PAYER_PUNCTUATION: &[u8] = b".@-_+/=:";

/// The payer a successful settlement names, as echoed to the unauthenticated caller in the
/// receipt: an address, so ASCII alphanumerics and [`PAYER_PUNCTUATION`] (Hedera's `0.0.1234`,
/// TON's `0:…`), within [`MAX_TX_HASH_LEN`]. Anything else is left out and logged (#95).
fn receipt_payer(payer: Option<String>) -> Option<String> {
    receipt_field("payer", payer, |p| shaped(p, PAYER_PUNCTUATION))
}

/// Within [`MAX_TX_HASH_LEN`] bytes, and only ASCII alphanumerics and `punctuation`.
fn shaped(value: &str, punctuation: &[u8]) -> bool {
    value.len() <= MAX_TX_HASH_LEN
        && value.bytes().all(|b| b.is_ascii_alphanumeric() || punctuation.contains(&b))
}

/// The longest amount a receipt echoes: a uint256 has at most 78 decimal digits.
const MAX_AMOUNT_DIGITS: usize = 78;

/// The amount a successful settlement names, as echoed to the unauthenticated caller in the
/// receipt: an atomic amount, so plain decimal digits within [`MAX_AMOUNT_DIGITS`]. Anything else is
/// left out and logged (#95).
fn receipt_amount(amount: Option<String>) -> Option<String> {
    receipt_field("amount", amount, |a| {
        a.len() <= MAX_AMOUNT_DIGITS && a.bytes().all(|b| b.is_ascii_digit())
    })
}

/// A facilitator string for a receipt field: absent when empty, kept when `plausible`, otherwise
/// left out of the receipt and logged — cut to [`MAX_TX_HASH_LEN`] characters and quoted with
/// `{:?}`, so a value the receipt drops is still on record without being interpreted.
fn receipt_field(name: &str, value: Option<String>, plausible: impl Fn(&str) -> bool) -> Option<String> {
    let value = non_empty(value)?;
    if plausible(&value) {
        return Some(value);
    }
    eprintln!(
        "obolus: facilitator /settle's {name} is not plausible; left out of the receipt: {:?}",
        value.chars().take(MAX_TX_HASH_LEN).collect::<String>()
    );
    None
}

/// The transaction a settlement that ends in a 502 names, for its log line only: no receipt
/// carries it, so the line is the one record of it and keeps whatever the facilitator sent, cut to
/// [`MAX_TX_HASH_LEN`] characters. `None` when nothing was named. The caller quotes it with `{:?}`.
fn logged_hash(transaction: Option<String>) -> Option<String> {
    non_empty(transaction).map(|hash| hash.chars().take(MAX_TX_HASH_LEN).collect())
}

#[cfg(test)]
mod delegated_tests {
    use super::*;

    use std::sync::Mutex;

    use axum::extract::State;
    use axum::http::HeaderMap;
    use axum::response::Response;
    use axum::routing::post;
    use axum::Router;
    use futures_util::StreamExt;
    use serde_json::{json, Value};
    use tokio::net::TcpListener;

    use crate::tls::test_support::TestCa;
    use crate::x402::{decode_payment, SCHEME_EXACT};

    // Obviously-synthetic fixtures — never real identifiers.
    const FIXTURE_NETWORK: &str = "test-network-not-a-real-caip2";
    const FIXTURE_PAY_TO: &str = "0xTEST-PAY-TO-ADDRESS-NOT-REAL";
    const FIXTURE_ASSET: &str = "0xTEST-ASSET-ADDRESS-NOT-REAL";

    fn requirements() -> PaymentRequirements {
        PaymentRequirements {
            scheme: SCHEME_EXACT.to_string(),
            network: FIXTURE_NETWORK.to_string(),
            amount: "1000".to_string(),
            asset: FIXTURE_ASSET.to_string(),
            pay_to: FIXTURE_PAY_TO.to_string(),
            max_timeout_seconds: 60,
            extra: None,
        }
    }

    /// A payment as a client sent it, including fields obolus does not model — a `resource`, an
    /// `extensions` entry and an `extra` key of the client's own — so that forwarding it "as
    /// received" is visible in what the facilitator is handed.
    fn sent() -> Value {
        json!({
            "x402Version": 2,
            "resource": { "url": "http://127.0.0.1:8402/v1/chat/completions" },
            "accepted": {
                "scheme": SCHEME_EXACT,
                "network": FIXTURE_NETWORK,
                "amount": "1000",
                "asset": FIXTURE_ASSET,
                "payTo": FIXTURE_PAY_TO,
                "maxTimeoutSeconds": 60,
                "extra": { "clientChose": "this" },
            },
            "payload": { "authorization": "opaque-to-phase-a" },
            "extensions": { "some-extension": { "info": { "k": "v" } } },
        })
    }

    fn payment() -> PaymentPayload {
        use base64::Engine as _;
        let encoded = base64::engine::general_purpose::STANDARD.encode(sent().to_string());
        decode_payment(&encoded).expect("the fixture is a well-formed payment")
    }

    // Byte-exact response fixtures, field names and example values copied verbatim from the x402 v2
    // spec §7.1/§7.2 (whitespace normalized). They are an out-of-distribution oracle for our wire
    // types: rename a field and these stop mapping. Threaded through the real HTTP path below as the
    // mock's canned bodies rather than parsed in isolation.
    // https://github.com/x402-foundation/x402/blob/main/specs/x402-specification-v2.md
    const SPEC_VERIFY_SUCCESS: &str =
        r#"{"isValid":true,"payer":"0x857b06519E91e3A54538791bDbb0E22373e36b66"}"#;
    const SPEC_VERIFY_ERROR: &str = r#"{"isValid":false,"invalidReason":"insufficient_funds","payer":"0x857b06519E91e3A54538791bDbb0E22373e36b66"}"#;
    const SPEC_SETTLE_SUCCESS: &str = r#"{"success":true,"payer":"0x857b06519E91e3A54538791bDbb0E22373e36b66","transaction":"0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef","network":"eip155:84532"}"#;
    const SPEC_SETTLE_ERROR: &str = r#"{"success":false,"errorReason":"insufficient_funds","payer":"0x857b06519E91e3A54538791bDbb0E22373e36b66","transaction":"","network":"eip155:84532"}"#;

    /// One canned facilitator response: a status, a body, and an optional delay so a test can make
    /// the endpoint hang past the client's timeout.
    struct Canned {
        status: StatusCode,
        body: String,
        delay: Option<Duration>,
    }

    impl Canned {
        fn ok(body: &str) -> Self {
            Self { status: StatusCode::OK, body: body.to_string(), delay: None }
        }
        fn status(status: StatusCode, body: &str) -> Self {
            Self { status, body: body.to_string(), delay: None }
        }
        fn hanging(delay: Duration) -> Self {
            Self { status: StatusCode::OK, body: String::new(), delay: Some(delay) }
        }
    }

    /// Each call's endpoint and the `Authorization` header it carried, if any.
    type Authorizations = Arc<Mutex<Vec<(&'static str, Option<String>)>>>;

    #[derive(Clone)]
    struct MockState {
        verify: Arc<Canned>,
        settle: Arc<Canned>,
        captured: Arc<Mutex<Vec<(&'static str, Value)>>>,
        authorizations: Authorizations,
    }

    impl MockState {
        fn record(&self, endpoint: &'static str, headers: &HeaderMap, body: &Bytes) {
            self.captured
                .lock()
                .unwrap()
                .push((endpoint, serde_json::from_slice(body).unwrap_or(Value::Null)));
            let authorization =
                headers.get(AUTHORIZATION).map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned());
            self.authorizations.lock().unwrap().push((endpoint, authorization));
        }
    }

    async fn verify_handler(
        State(state): State<MockState>,
        headers: HeaderMap,
        body: Bytes,
    ) -> (StatusCode, String) {
        state.record("verify", &headers, &body);
        reply(&state.verify).await
    }

    async fn settle_handler(
        State(state): State<MockState>,
        headers: HeaderMap,
        body: Bytes,
    ) -> (StatusCode, String) {
        state.record("settle", &headers, &body);
        reply(&state.settle).await
    }

    async fn reply(canned: &Canned) -> (StatusCode, String) {
        if let Some(delay) = canned.delay {
            tokio::time::sleep(delay).await;
        }
        (canned.status, canned.body.clone())
    }

    /// Serve a mock facilitator under a `/facilitator` path prefix — the real base carries a path,
    /// so this exercises `{base}/verify` rather than an origin-rooted `/verify`. Returns the base
    /// URL (including the path) and the capture log.
    async fn serve(
        verify: Canned,
        settle: Canned,
    ) -> (String, Arc<Mutex<Vec<(&'static str, Value)>>>) {
        let (app, captured) = mock_app(verify, settle);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{addr}/facilitator"), captured)
    }

    /// The mock facilitator's routes and its capture log, to be served over plain HTTP by
    /// [`serve`] or over TLS by [`serve_tls`].
    fn mock_app(verify: Canned, settle: Canned) -> (Router, Arc<Mutex<Vec<(&'static str, Value)>>>) {
        let (app, captured, _) = mock_app_seeing_authorization(verify, settle);
        (app, captured)
    }

    /// [`mock_app`], also handing back the log of `Authorization` headers.
    fn mock_app_seeing_authorization(
        verify: Canned,
        settle: Canned,
    ) -> (Router, Arc<Mutex<Vec<(&'static str, Value)>>>, Authorizations) {
        let captured = Arc::new(Mutex::new(Vec::new()));
        let authorizations = Authorizations::default();
        let state = MockState {
            verify: Arc::new(verify),
            settle: Arc::new(settle),
            captured: captured.clone(),
            authorizations: authorizations.clone(),
        };
        let app = Router::new()
            .route("/facilitator/verify", post(verify_handler))
            .route("/facilitator/settle", post(settle_handler))
            .with_state(state);
        (app, captured, authorizations)
    }

    /// Serve the mock over plain HTTP on loopback and return the base and the `Authorization` log.
    async fn serve_seeing_authorization(verify: Canned, settle: Canned) -> (String, Authorizations) {
        let (app, _, authorizations) = mock_app_seeing_authorization(verify, settle);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{addr}/facilitator"), authorizations)
    }

    // --- facilitator key ----------------------------------------------------------------------

    use crate::facilitator_key::tests::{key_file, TOKEN};

    fn keyed(base: String, name: &str) -> DelegatedFacilitator {
        let key = FacilitatorKey::load(key_file(name, TOKEN.as_bytes())).unwrap();
        DelegatedFacilitator::new(base).unwrap().with_key(key).unwrap()
    }

    #[tokio::test]
    async fn without_a_key_no_authorization_is_sent() {
        let (base, seen) =
            serve_seeing_authorization(Canned::ok(SPEC_VERIFY_SUCCESS), Canned::ok(SPEC_SETTLE_SUCCESS))
                .await;
        let facilitator = DelegatedFacilitator::new(base).unwrap();
        facilitator.verify(&payment(), &requirements()).await.unwrap();
        facilitator.settle(&payment(), &requirements()).await.unwrap();
        assert_eq!(*seen.lock().unwrap(), [("verify", None), ("settle", None)]);
    }

    #[tokio::test]
    async fn the_key_reaches_both_verify_and_settle() {
        let (base, seen) =
            serve_seeing_authorization(Canned::ok(SPEC_VERIFY_SUCCESS), Canned::ok(SPEC_SETTLE_SUCCESS))
                .await;
        let facilitator = keyed(base, "both-calls");
        facilitator.verify(&payment(), &requirements()).await.unwrap();
        facilitator.settle(&payment(), &requirements()).await.unwrap();
        let bearer = Some(format!("Bearer {TOKEN}"));
        assert_eq!(*seen.lock().unwrap(), [("verify", bearer.clone()), ("settle", bearer)]);
    }

    #[test]
    fn a_shared_key_is_one_key_on_both_calls() {
        // One instance, so a failed re-read is tracked and logged once rather than per call.
        let facilitator = keyed("https://facilitator.example/f".into(), "one-instance");
        let (verify, settle) = (facilitator.verify_key.unwrap(), facilitator.settle_key.unwrap());
        assert!(Arc::ptr_eq(&verify, &settle));
    }

    #[tokio::test]
    async fn each_per_call_key_reaches_only_its_own_call() {
        let (base, seen) =
            serve_seeing_authorization(Canned::ok(SPEC_VERIFY_SUCCESS), Canned::ok(SPEC_SETTLE_SUCCESS))
                .await;
        let verify_key = FacilitatorKey::load(key_file("verify-only", b"verify-token-not-real")).unwrap();
        let settle_key = FacilitatorKey::load(key_file("settle-only", b"settle-token-not-real")).unwrap();
        let facilitator = DelegatedFacilitator::new(base)
            .unwrap()
            .with_verify_key(verify_key)
            .unwrap()
            .with_settle_key(settle_key)
            .unwrap();
        facilitator.verify(&payment(), &requirements()).await.unwrap();
        facilitator.settle(&payment(), &requirements()).await.unwrap();
        assert_eq!(
            *seen.lock().unwrap(),
            [
                ("verify", Some("Bearer verify-token-not-real".to_string())),
                ("settle", Some("Bearer settle-token-not-real".to_string())),
            ]
        );
    }

    /// The key files the three variables would choose, for files holding these tokens (or `None`
    /// for a variable left unset). `tag` keeps one test's files apart from another's, since tests
    /// run in parallel.
    fn chosen(
        tag: &str,
        shared: Option<&[u8]>,
        verify: Option<&[u8]>,
        settle: Option<&[u8]>,
    ) -> KeyFiles {
        let path = |side: &str, token: Option<&[u8]>| {
            token.map(|t| key_file(&format!("{tag}-{side}"), t).to_string_lossy().into_owned())
        };
        KeyFiles::resolve(path("shared", shared), path("verify", verify), path("settle", settle))
            .unwrap()
    }

    /// What each call carried, for a client built from `files` against the mock.
    async fn sent_with(files: KeyFiles) -> Vec<(&'static str, Option<String>)> {
        let (base, seen) =
            serve_seeing_authorization(Canned::ok(SPEC_VERIFY_SUCCESS), Canned::ok(SPEC_SETTLE_SUCCESS))
                .await;
        let facilitator = DelegatedFacilitator::new(base).unwrap().with_key_files(&files).unwrap();
        facilitator.verify(&payment(), &requirements()).await.unwrap();
        facilitator.settle(&payment(), &requirements()).await.unwrap();
        let sent = seen.lock().unwrap().clone();
        sent
    }

    #[tokio::test]
    async fn the_chosen_key_files_each_reach_their_own_call() {
        let bearer = |t: &str| Some(format!("Bearer {t}"));
        let none = chosen("route-none", None, None, None);
        assert_eq!(sent_with(none).await, [("verify", None), ("settle", None)]);
        assert_eq!(
            sent_with(chosen("route-shared", Some(b"shared-tok"), None, None)).await,
            [("verify", bearer("shared-tok")), ("settle", bearer("shared-tok"))]
        );
        assert_eq!(
            sent_with(chosen("route-both", None, Some(b"verify-tok"), Some(b"settle-tok"))).await,
            [("verify", bearer("verify-tok")), ("settle", bearer("settle-tok"))]
        );
        assert_eq!(
            sent_with(chosen("route-verify", Some(b"shared-tok"), Some(b"verify-tok"), None)).await,
            [("verify", bearer("verify-tok")), ("settle", bearer("shared-tok"))]
        );
        assert_eq!(
            sent_with(chosen("route-settle", Some(b"shared-tok"), None, Some(b"settle-tok"))).await,
            [("verify", bearer("shared-tok")), ("settle", bearer("settle-tok"))]
        );
    }

    #[test]
    fn a_key_file_error_names_the_variable_that_chose_the_file() {
        use crate::facilitator_key::{KEY_FILE_VAR, VERIFY_KEY_FILE_VAR};
        // An unusable verify override is named as the override.
        let unusable = chosen("named-unusable", Some(b"shared-tok"), Some(b""), None);
        let err = DelegatedFacilitator::new("https://facilitator.example/f")
            .unwrap()
            .with_key_files(&unusable)
            .unwrap_err();
        assert!(matches!(err, KeyFileError::Unusable { var: VERIFY_KEY_FILE_VAR, .. }), "{err:?}");
        // The shared file standing in on /verify is refused as the shared variable.
        let cleartext = chosen("named-cleartext", Some(b"shared-tok"), None, Some(b"settle-tok"));
        let err = DelegatedFacilitator::new("http://facilitator.example/f")
            .unwrap()
            .with_key_files(&cleartext)
            .unwrap_err();
        assert!(matches!(err, KeyFileError::Refused { var: KEY_FILE_VAR, .. }), "{err:?}");
        assert!(err.to_string().starts_with(KEY_FILE_VAR), "{err}");
    }

    #[test]
    fn a_per_call_key_is_refused_over_plain_http_to_another_host() {
        let base = "http://facilitator.example/f";
        let key = || FacilitatorKey::load(key_file("cleartext-per-call", TOKEN.as_bytes())).unwrap();
        let verify = DelegatedFacilitator::new(base).unwrap().with_verify_key(key()).unwrap_err();
        let settle = DelegatedFacilitator::new(base).unwrap().with_settle_key(key()).unwrap_err();
        for err in [verify, settle] {
            assert!(matches!(err, DelegatedFacilitatorError::KeyOverCleartext(_)), "{err:?}");
            assert!(err.to_string().contains("facilitator.example/f"), "names the base: {err}");
        }
    }

    #[tokio::test]
    async fn the_key_reaches_an_https_facilitator_on_another_host_name() {
        let ca = TestCa::new();
        let (app, _, seen) =
            mock_app_seeing_authorization(Canned::ok(SPEC_VERIFY_SUCCESS), unused());
        let origin = tls::test_support::serve_tls(&ca, &["localhost"], "localhost", app).await;
        let key = FacilitatorKey::load(key_file("https", TOKEN.as_bytes())).unwrap();
        let facilitator =
            DelegatedFacilitator::with_connector(format!("{origin}/facilitator"), ca.connector())
                .unwrap()
                .with_key(key)
                .unwrap();
        facilitator.verify(&payment(), &requirements()).await.unwrap();
        assert_eq!(*seen.lock().unwrap(), [("verify", Some(format!("Bearer {TOKEN}")))]);
    }

    #[test]
    fn a_key_is_refused_over_plain_http_to_another_host() {
        for base in ["http://facilitator.example/f", "HTTP://10.0.0.5:8402/f", "http://[2001:db8::1]/f"] {
            let key = FacilitatorKey::load(key_file("cleartext", TOKEN.as_bytes())).unwrap();
            let err = DelegatedFacilitator::new(base).unwrap().with_key(key).unwrap_err();
            assert!(matches!(err, DelegatedFacilitatorError::KeyOverCleartext(_)), "{base}: {err:?}");
            assert!(!err.to_string().contains(TOKEN), "{err}");
        }
    }

    #[test]
    fn a_key_is_allowed_over_https_and_to_loopback() {
        for base in [
            "https://facilitator.example/f",
            "http://127.0.0.1:8402/f",
            "http://127.9.9.9/f",
            "http://localhost:8402/f",
            "http://LOCALHOST/f",
            "http://[::1]:8402/f",
        ] {
            let key = FacilitatorKey::load(key_file("allowed", TOKEN.as_bytes())).unwrap();
            assert!(DelegatedFacilitator::new(base).unwrap().with_key(key).is_ok(), "{base}");
        }
    }

    #[tokio::test]
    async fn the_key_is_in_no_debug_output_or_failure_detail() {
        // A facilitator that fails every way the client reports: a 5xx on verify, a timeout on
        // settle. Neither detail, nor the client's Debug, may carry the token.
        let (base, _) = serve_seeing_authorization(
            Canned::status(StatusCode::INTERNAL_SERVER_ERROR, "{}"),
            Canned::hanging(Duration::from_secs(5)),
        )
        .await;
        let facilitator = keyed(base, "no-leak").with_timeout(Duration::from_millis(200));
        let shown = format!("{facilitator:?}");
        assert!(shown.contains("no-leak"), "Debug names the key file: {shown}");
        assert!(!shown.contains(TOKEN), "{shown}");

        let verify = facilitator.verify(&payment(), &requirements()).await.unwrap_err();
        let settle = facilitator.settle(&payment(), &requirements()).await.unwrap_err();
        for err in [verify, settle] {
            let FacilitatorError::Unavailable(detail) = &err else { panic!("got {err:?}") };
            assert!(!detail.contains(TOKEN), "{detail}");
            assert!(!format!("{err:?}").contains(TOKEN), "{err:?}");
        }
    }

    #[test]
    fn per_call_keys_are_in_no_debug_output() {
        let verify_key = FacilitatorKey::load(key_file("debug-verify", b"verify-token-not-real")).unwrap();
        let settle_key = FacilitatorKey::load(key_file("debug-settle", b"settle-token-not-real")).unwrap();
        let facilitator = DelegatedFacilitator::new("https://facilitator.example/f")
            .unwrap()
            .with_verify_key(verify_key)
            .unwrap()
            .with_settle_key(settle_key)
            .unwrap();
        let shown = format!("{facilitator:?}");
        assert!(shown.contains("debug-verify") && shown.contains("debug-settle"), "{shown}");
        assert!(!shown.contains("token-not-real"), "{shown}");
    }

    // --- https ------------------------------------------------------------------------------------

    /// Serve the mock facilitator over TLS (see [`tls::test_support::serve_tls`]). Returns the
    /// `https://<host>:<port>/facilitator` base and the capture log; a request whose handshake
    /// fails never reaches the log.
    async fn serve_tls(
        ca: &TestCa,
        names: &[&str],
        host: &str,
        verify: Canned,
        settle: Canned,
    ) -> (String, Arc<Mutex<Vec<(&'static str, Value)>>>) {
        let (app, captured) = mock_app(verify, settle);
        let origin = tls::test_support::serve_tls(ca, names, host, app).await;
        (format!("{origin}/facilitator"), captured)
    }

    #[tokio::test]
    async fn an_https_facilitator_is_verified_and_settled_over_a_trusted_certificate() {
        let ca = TestCa::new();
        let (base, captured) = serve_tls(
            &ca,
            &["127.0.0.1"],
            "127.0.0.1",
            Canned::ok(SPEC_VERIFY_SUCCESS),
            Canned::ok(SPEC_SETTLE_SUCCESS),
        )
        .await;
        let facilitator = DelegatedFacilitator::with_connector(base, ca.connector()).unwrap();

        assert_eq!(facilitator.verify(&payment(), &requirements()).await, Ok(()));
        let receipt = facilitator.settle(&payment(), &requirements()).await.unwrap();
        assert!(receipt.success, "{receipt:?}");
        let endpoints: Vec<_> = captured.lock().unwrap().iter().map(|(e, _)| *e).collect();
        assert_eq!(endpoints, ["verify", "settle"]);
    }

    #[tokio::test]
    async fn the_shipped_client_refuses_a_certificate_its_roots_do_not_vouch_for() {
        // `new` is what main builds: the compiled-in roots, which know nothing of this test's CA. A
        // client that skipped verification would reach the mock and get `isValid: true`.
        let ca = TestCa::new();
        let (base, captured) =
            serve_tls(&ca, &["127.0.0.1"], "127.0.0.1", Canned::ok(SPEC_VERIFY_SUCCESS), unused())
                .await;

        let err = DelegatedFacilitator::new(base)
            .unwrap()
            .verify(&payment(), &requirements())
            .await
            .unwrap_err();

        let FacilitatorError::Unavailable(detail) = err else { panic!("got {err:?}") };
        assert!(detail.contains("UnknownIssuer"), "the cause should name the issuer: {detail}");
        assert!(captured.lock().unwrap().is_empty(), "no request may cross a refused handshake");
    }

    /// Verify against a server whose trusted certificate covers `names`, dialled as `host`, and
    /// return the failure detail plus whether any request reached the server.
    async fn refused_detail(names: &[&str], host: &str) -> (String, bool) {
        let ca = TestCa::new();
        let (base, captured) =
            serve_tls(&ca, names, host, Canned::ok(SPEC_VERIFY_SUCCESS), unused()).await;
        let err = DelegatedFacilitator::with_connector(base, ca.connector())
            .unwrap()
            .verify(&payment(), &requirements())
            .await
            .unwrap_err();
        let FacilitatorError::Unavailable(detail) = err else { panic!("got {err:?}") };
        let reached = !captured.lock().unwrap().is_empty();
        (detail, reached)
    }

    #[tokio::test]
    async fn a_certificate_for_another_host_is_refused() {
        // Trusted issuer, wrong name: the certificate covers facilitator.example, and the client
        // dialled 127.0.0.1. Checking only the chain would accept it.
        let (detail, reached) = refused_detail(&["facilitator.example"], "127.0.0.1").await;
        assert!(detail.contains("not valid for name"), "the cause should name the mismatch: {detail}");
        assert!(!reached, "no request may cross a refused handshake");
    }

    #[tokio::test]
    async fn a_certificate_for_another_dns_name_is_refused() {
        // The production shape: a DNS name dialled, DNS names presented. `localhost` resolves to
        // the loopback the mock listens on, so this needs no network.
        let (detail, reached) = refused_detail(&["facilitator.example"], "localhost").await;
        assert!(detail.contains("not valid for name"), "the cause should name the mismatch: {detail}");
        // The name checked is the one dialled, not the address it resolved to.
        assert!(detail.contains("localhost"), "the cause should name the dialled host: {detail}");
        assert!(!reached, "no request may cross a refused handshake");
    }

    #[tokio::test]
    async fn a_certificate_for_the_dialled_dns_name_is_accepted() {
        // The positive side of the test above: the same dial, a certificate that names it.
        let ca = TestCa::new();
        let (base, _captured) =
            serve_tls(&ca, &["localhost"], "localhost", Canned::ok(SPEC_VERIFY_SUCCESS), unused())
                .await;
        let facilitator = DelegatedFacilitator::with_connector(base, ca.connector()).unwrap();
        assert_eq!(facilitator.verify(&payment(), &requirements()).await, Ok(()));
    }

    #[tokio::test]
    async fn a_long_certificate_error_is_cut_in_the_log() {
        // A wrong-name error lists every name the certificate presents, and those are chosen by
        // whoever presents it. Forty long names must not all reach the log.
        let names: Vec<String> = (0..40).map(|i| format!("{}{i}.example", "n".repeat(50))).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let (detail, _) = refused_detail(&names, "127.0.0.1").await;
        assert!(detail.contains("[cut]"), "{detail}");
        assert!(detail.chars().count() < 1000, "{} chars: {detail}", detail.chars().count());
    }

    #[tokio::test]
    #[ignore = "reaches x402.org over the network; run by hand with --ignored"]
    async fn the_public_testnet_facilitator_answers_over_verified_tls() {
        // The synthetic fixture names no real network, so no money can move: the facilitator
        // refuses it. What this checks is that an HTTP response arrives at all, which needs a
        // handshake the compiled-in roots accept. A verdict either way means one arrived; so does an
        // `Unavailable` that names the response's status. Anything else — a TLS failure, a
        // timeout — fails.
        let result = DelegatedFacilitator::new("https://x402.org/facilitator")
            .unwrap()
            .verify(&payment(), &requirements())
            .await;
        eprintln!("x402.org answered: {result:?}");
        if let Err(FacilitatorError::Unavailable(detail)) = &result {
            assert!(detail.contains("status"), "no HTTP response arrived: {detail}");
        }
    }

    #[tokio::test]
    async fn a_refused_handshake_does_not_print_a_credential_in_the_url() {
        // The failure detail is logged. Nothing in it may come from the URL's userinfo or query.
        let ca = TestCa::new();
        let (base, _captured) =
            serve_tls(&ca, &["127.0.0.1"], "127.0.0.1", unused(), unused()).await;
        let base = base.replacen("https://", "https://key:s3cret@", 1) + "?apiKey=s3cret";

        let err = DelegatedFacilitator::new(base)
            .unwrap()
            .verify(&payment(), &requirements())
            .await
            .unwrap_err();

        let FacilitatorError::Unavailable(detail) = err else { panic!("got {err:?}") };
        // The handshake is what failed, so the TLS layer's causes are in the detail.
        assert!(detail.contains("UnknownIssuer"), "{detail}");
        assert!(!detail.contains("s3cret"), "{detail}");
    }

    /// The canned response for the endpoint a test does not exercise. Deliberately not a valid
    /// verify *or* settle verdict, and served as a 500, so a misroute (settle reaching the verify
    /// URL or vice versa) surfaces as an obvious "wrong endpoint" rather than a plausible-looking
    /// ambiguous-body failure.
    fn unused() -> Canned {
        Canned::status(
            StatusCode::INTERNAL_SERVER_ERROR,
            r#"{"unused":"endpoint not exercised by this test"}"#,
        )
    }

    // --- construction ------------------------------------------------------------------------

    #[test]
    fn new_accepts_the_public_testnet_facilitator() {
        // The URL an operator reaches for first. Before #35 it was refused for want of TLS.
        let f = DelegatedFacilitator::new("https://x402.org/facilitator").unwrap();
        assert_eq!(f.settle_url, "https://x402.org/facilitator/settle");
    }

    #[tokio::test]
    async fn new_tolerates_a_trailing_slash_on_the_base() {
        // If `new` stopped trimming, the URL would be `…/facilitator//verify`, which the mock's
        // route would not match — so this plain accept would fail instead of passing.
        let (base, _captured) = serve(Canned::ok(SPEC_VERIFY_SUCCESS), unused()).await;
        let facilitator = DelegatedFacilitator::new(format!("{base}/")).unwrap();
        assert_eq!(facilitator.verify(&payment(), &requirements()).await, Ok(()));
    }

    // --- verify ------------------------------------------------------------------------------

    #[tokio::test]
    async fn verify_accepts_and_sends_the_shared_envelope() {
        let (base, captured) = serve(Canned::ok(SPEC_VERIFY_SUCCESS), unused()).await;
        let facilitator = DelegatedFacilitator::new(base).unwrap();

        assert_eq!(facilitator.verify(&payment(), &requirements()).await, Ok(()));

        // The request the facilitator received is the {x402Version, paymentPayload,
        // paymentRequirements} envelope: the payment exactly as the client sent it, unmodelled
        // fields and all, beside the option it was matched to.
        let log = captured.lock().unwrap();
        assert_eq!(log.len(), 1);
        let (endpoint, body) = &log[0];
        assert_eq!(*endpoint, "verify");
        assert_eq!(body["x402Version"], json!(2));
        assert_eq!(body["paymentPayload"], sent(), "forwarded as received");
        assert_eq!(body["paymentRequirements"], serde_json::to_value(requirements()).unwrap());
        assert_eq!(body["paymentRequirements"]["amount"], json!("1000"));
    }

    #[tokio::test]
    async fn settle_forwards_the_payment_as_received_too() {
        let (base, captured) = serve(unused(), Canned::ok(SPEC_SETTLE_SUCCESS)).await;
        DelegatedFacilitator::new(base).unwrap().settle(&payment(), &requirements()).await.unwrap();
        let log = captured.lock().unwrap();
        assert_eq!(log[0].0, "settle");
        assert_eq!(log[0].1["paymentPayload"], sent());
    }

    #[tokio::test]
    async fn verify_rejects_on_is_valid_false_with_the_facilitators_reason() {
        let (base, _c) = serve(Canned::ok(SPEC_VERIFY_ERROR), unused()).await;
        let err = DelegatedFacilitator::new(base)
            .unwrap()
            .verify(&payment(), &requirements())
            .await
            .unwrap_err();
        assert_eq!(err, FacilitatorError::Rejected("insufficient_funds".to_string()));
    }

    #[tokio::test]
    async fn verify_parses_the_body_before_trusting_the_status() {
        // Discriminating pair with verify_without_a_verdict_is_unavailable_not_rejected (a 200 whose
        // body carries no verdict → Unavailable): here a 400 whose body DOES carry a verdict must map
        // to Rejected. A status-first client (Unavailable on any non-2xx, before reading the body)
        // would instead turn this into Unavailable and fail the assertion below. The two together pin
        // that the verdict comes from the parsed body, not the HTTP status.
        let (base, _c) =
            serve(Canned::status(StatusCode::BAD_REQUEST, SPEC_VERIFY_ERROR), unused()).await;
        let err = DelegatedFacilitator::new(base)
            .unwrap()
            .verify(&payment(), &requirements())
            .await
            .unwrap_err();
        assert_eq!(err, FacilitatorError::Rejected("insufficient_funds".to_string()));
    }

    #[tokio::test]
    async fn verify_without_a_verdict_is_unavailable_not_rejected() {
        let (base, _c) = serve(Canned::ok(r#"{"payer":"0x0"}"#), unused()).await;
        let err = DelegatedFacilitator::new(base)
            .unwrap()
            .verify(&payment(), &requirements())
            .await
            .unwrap_err();
        assert!(matches!(err, FacilitatorError::Unavailable(_)), "got {err:?}");
    }

    // --- settle ------------------------------------------------------------------------------

    #[tokio::test]
    async fn settle_succeeds_and_builds_the_receipt_from_the_wire() {
        let (base, captured) = serve(unused(), Canned::ok(SPEC_SETTLE_SUCCESS)).await;
        let receipt = DelegatedFacilitator::new(base)
            .unwrap()
            .settle(&payment(), &requirements())
            .await
            .unwrap();
        assert_eq!(
            receipt,
            SettlementReceipt {
                success: true,
                error_reason: None,
                transaction: "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
                    .to_string(),
                // The offer's network, not the body's "eip155:84532" (#95).
                network: FIXTURE_NETWORK.to_string(),
                payer: Some("0x857b06519E91e3A54538791bDbb0E22373e36b66".to_string()),
                amount: None,
            }
        );
        assert_eq!(captured.lock().unwrap().len(), 1, "settle was called exactly once");
    }

    #[tokio::test]
    async fn settle_normalizes_empty_payer_and_takes_the_network_from_the_offer() {
        let body = r#"{"success":true,"transaction":"0xabc","payer":"","network":"","amount":"1000"}"#;
        let (base, _c) = serve(unused(), Canned::ok(body)).await;
        let receipt = DelegatedFacilitator::new(base)
            .unwrap()
            .settle(&payment(), &requirements())
            .await
            .unwrap();
        assert_eq!(receipt.payer, None, "an empty payer is absent, not \"\"");
        assert_eq!(receipt.network, FIXTURE_NETWORK, "the network is the matched offer's");
        assert_eq!(receipt.transaction, "0xabc");
        assert_eq!(receipt.amount.as_deref(), Some("1000"), "a settled amount is carried through");
    }

    #[tokio::test]
    async fn a_success_receipt_carries_no_unbounded_facilitator_string() {
        // A hostile facilitator, or anyone on a plain-http channel to one, controls this body, and
        // the receipt built from it goes to a client that has not authenticated (#95). Each field
        // that fails its shape is left out; the network is never the body's.
        let bulk = "A".repeat(10_000);
        let body = json!({
            "success": true,
            "transaction": format!("0xabc\n{bulk}"),
            "network": format!("eip155:84532\u{202e}{bulk}"),
            "payer": format!("0x857b\u{1b}[2J"),
            "amount": "1,000",
        })
        .to_string();
        let receipt = settle_against(&body).await.unwrap();
        assert_eq!(
            receipt,
            SettlementReceipt {
                success: true,
                error_reason: None,
                transaction: String::new(),
                network: FIXTURE_NETWORK.to_string(),
                payer: None,
                amount: None,
            }
        );

        // Each bound on its own: a long-but-clean value is dropped too, not only one with controls.
        let long = json!({ "success": true, "payer": format!("0x{}", "a".repeat(200)), "amount": "1".repeat(79) })
            .to_string();
        let receipt = settle_against(&long).await.unwrap();
        assert_eq!((receipt.payer, receipt.amount), (None, None));

        // And the payer shapes the allowlisted networks' facilitators report still pass: EVM hex,
        // Solana base58, Hedera's dotted id, and TON's raw `workchain:hex` (both workchains).
        for payer in [
            "0x857b06519E91e3A54538791bDbb0E22373e36b66",
            "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM",
            "0.0.1234",
            "0:83dfd552e63729b472fcbcc8c45ebcc6691702558b68ec7527e1ba403a0f31a8",
            "-1:83dfd552e63729b472fcbcc8c45ebcc6691702558b68ec7527e1ba403a0f31a8",
        ] {
            let fine = json!({ "success": true, "payer": payer, "amount": "1".repeat(78) }).to_string();
            let receipt = settle_against(&fine).await.unwrap();
            assert_eq!(receipt.payer.as_deref(), Some(payer));
            assert_eq!(receipt.amount, Some("1".repeat(78)));
        }
    }

    #[tokio::test]
    async fn a_success_naming_no_transaction_carries_the_empty_string() {
        // The receipt format requires `transaction`; the empty string is its "none".
        let (base, _c) = serve(unused(), Canned::ok(r#"{"success":true}"#)).await;
        let receipt = DelegatedFacilitator::new(base)
            .unwrap()
            .settle(&payment(), &requirements())
            .await
            .unwrap();
        assert_eq!(receipt.transaction, "");
    }

    #[tokio::test]
    async fn a_pending_settlement_is_unavailable_never_a_rechallenge() {
        // Broadcast, not confirmed, may still land. The upstream has already run by the time settle
        // is called, so a Rejected here — a 402 — would ask the client to pay a second time for one
        // answer. It must be Unavailable, and the hash has to reach the log so it can be reconciled.
        let body = r#"{"success":false,"errorReason":"settlement_pending","transaction":"0xfeedbeef","network":"eip155:84532"}"#;
        let (base, _c) = serve(unused(), Canned::ok(body)).await;
        let err = DelegatedFacilitator::new(base)
            .unwrap()
            .settle(&payment(), &requirements())
            .await
            .unwrap_err();
        let FacilitatorError::Unavailable(detail) = err else { panic!("got {err:?}") };
        assert!(detail.contains("0xfeedbeef"), "the broadcast hash must be logged: {detail}");
        assert!(detail.contains("settlement_pending"), "{detail}");
    }

    /// The failure receipt a definite settle refusal comes back as. Its network is the matched
    /// offer's own, whatever network the facilitator's body names (#95).
    fn refusal(reason: &str, transaction: &str) -> SettlementReceipt {
        SettlementReceipt {
            success: false,
            error_reason: Some(reason.to_string()),
            transaction: transaction.to_string(),
            network: FIXTURE_NETWORK.to_string(),
            payer: None,
            amount: None,
        }
    }

    async fn settle_against(body: &str) -> Result<SettlementReceipt, FacilitatorError> {
        let (base, _c) = serve(unused(), Canned::ok(body)).await;
        DelegatedFacilitator::new(base).unwrap().settle(&payment(), &requirements()).await
    }

    #[tokio::test]
    async fn settle_refuses_on_success_false_with_the_facilitators_reason() {
        // The spec's own error example names a payer; the refusal leaves it out, since nothing was
        // collected from them and it is one more facilitator string a caller would read.
        assert_eq!(settle_against(SPEC_SETTLE_ERROR).await, Ok(refusal("insufficient_funds", "")));
    }

    #[tokio::test]
    async fn a_reverted_settlement_is_refused_and_names_its_transaction() {
        // The dangerous shape: success:false but a real, non-empty transaction hash (an on-chain
        // revert). `success` is the sole authority, so this must be a refusal — a client keying on
        // the transaction's presence would wrongly believe it settled. The hash still reaches the
        // receipt: the format's empty `transaction` means nothing was broadcast, which is false here.
        let hash = "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
        let body = format!(
            r#"{{"success":false,"errorReason":"invalid_transaction_state","transaction":"{hash}","network":"eip155:84532"}}"#
        );
        assert_eq!(settle_against(&body).await, Ok(refusal("invalid_transaction_state", hash)));
    }

    #[tokio::test]
    async fn a_refusals_transaction_is_echoed_only_if_it_looks_like_a_hash() {
        // The hash goes to an unauthenticated caller, so a facilitator's (or a MITM's) arbitrary
        // string must not ride along. The id shapes of the allowlisted chains pass; anything else, or
        // anything too long, is dropped.
        let base58 = "5VERv8NMvzbJMEkV8xnrLkEaWRtSz9CosKDYjCJjBRnbJLgp8uirBgmQpjKhoR4tjF3ZpRzrFmBV6UjKdiSZkQUW";
        let hedera = "0.0.1235@1700000000.000000000";
        let base64 = "k7Xq/9+Lr2Wm0zT4cV1bN8yH6uE3sA5dJ0fG2hI4jK8=";
        let base64url = "k7Xq_9-Lr2Wm0zT4cV1bN8yH6uE3sA5dJ0fG2hI4jK8";
        for (sent, kept) in [
            (base58.to_string(), base58.to_string()),
            (hedera.to_string(), hedera.to_string()),
            (base64.to_string(), base64.to_string()),
            (base64url.to_string(), base64url.to_string()),
            ("0xdead\"beef".to_string(), String::new()),
            ("0xdead beef".to_string(), String::new()),
            ("0xdead\nobolus: forged".to_string(), String::new()),
            ("<script>".to_string(), String::new()),
            ("a".repeat(MAX_TX_HASH_LEN), "a".repeat(MAX_TX_HASH_LEN)),
            ("a".repeat(MAX_TX_HASH_LEN + 1), String::new()),
        ] {
            let body = serde_json::json!({
                "success": false,
                "errorReason": "invalid_transaction_state",
                "transaction": sent,
                "network": "eip155:84532",
            })
            .to_string();
            let receipt = settle_against(&body).await.unwrap();
            assert_eq!(receipt.transaction, kept, "sent {sent:?}");
        }
    }

    #[tokio::test]
    async fn settle_parses_the_body_before_trusting_the_status() {
        // Discriminating twin of verify_parses_the_body_before_trusting_the_status: a 400 carrying a
        // structured settle verdict must be a refusal, not Unavailable. Paired with the no-verdict /
        // unparseable-body settle tests (Unavailable even at 200), this pins that we key on the parsed
        // `success`, not the HTTP status.
        let (base, _c) =
            serve(unused(), Canned::status(StatusCode::BAD_REQUEST, SPEC_SETTLE_ERROR)).await;
        let receipt = DelegatedFacilitator::new(base).unwrap().settle(&payment(), &requirements()).await;
        assert_eq!(receipt, Ok(refusal("insufficient_funds", "")));
    }

    #[tokio::test]
    async fn settle_duplicate_settlement_folds_into_the_refusal_for_now() {
        // Pins the CURRENT behavior and its comment: `duplicate_settlement` is not special-cased in
        // Phase A — its real handling (serve the cached receipt) is the idempotency cache, and
        // the fail-open-vs-terminal policy is Christian's call (#148).
        let body = r#"{"success":false,"errorReason":"duplicate_settlement","transaction":"","network":"eip155:84532"}"#;
        assert_eq!(settle_against(body).await, Ok(refusal("duplicate_settlement", "")));
    }

    #[tokio::test]
    async fn settle_without_a_verdict_is_unavailable() {
        // A body that parses but carries no `success` field: we cannot tell whether funds moved, so
        // it is our problem (502), never a 402 the client retries as a fresh payment.
        let (base, _c) = serve(unused(), Canned::ok(r#"{"network":"eip155:84532"}"#)).await;
        let err = DelegatedFacilitator::new(base)
            .unwrap()
            .settle(&payment(), &requirements())
            .await
            .unwrap_err();
        assert!(matches!(err, FacilitatorError::Unavailable(_)), "got {err:?}");
    }

    #[tokio::test]
    async fn settle_with_an_unparseable_body_is_unavailable() {
        let (base, _c) = serve(unused(), Canned::ok("this is not json")).await;
        let err = DelegatedFacilitator::new(base)
            .unwrap()
            .settle(&payment(), &requirements())
            .await
            .unwrap_err();
        assert!(matches!(err, FacilitatorError::Unavailable(_)), "got {err:?}");
    }

    #[tokio::test]
    async fn settle_that_times_out_is_unavailable() {
        // The mock holds the response past the client's timeout; a timed-out settle is ambiguous
        // (funds may have moved), so it is unavailable, never a rejection.
        let (base, _c) = serve(unused(), Canned::hanging(Duration::from_secs(10))).await;
        let facilitator =
            DelegatedFacilitator::new(base).unwrap().with_timeout(Duration::from_millis(50));
        let err = facilitator.settle(&payment(), &requirements()).await.unwrap_err();
        assert!(matches!(err, FacilitatorError::Unavailable(_)), "got {err:?}");
    }

    #[tokio::test]
    async fn an_unreachable_facilitator_is_unavailable() {
        // Bind then drop to hand back a port that now refuses connections.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead = listener.local_addr().unwrap();
        drop(listener);
        let facilitator = DelegatedFacilitator::new(format!("http://{dead}/facilitator")).unwrap();
        let err = facilitator.settle(&payment(), &requirements()).await.unwrap_err();
        assert!(matches!(err, FacilitatorError::Unavailable(_)), "got {err:?}");
    }

    // --- status-class authority (only 2xx/4xx are verdicts; 5xx is a facilitator failure) --------

    #[tokio::test]
    async fn a_5xx_success_body_is_not_a_settlement() {
        // The money-critical case: a facilitator internal error (500) whose body nonetheless claims
        // `success:true` with a transaction hash. A status-blind client builds a receipt and the
        // gateway serves a paid answer for a settlement that never authoritatively happened. A 5xx is
        // not a verdict, so this must be Unavailable, never a receipt.
        let body = r#"{"success":true,"transaction":"0xabc","network":"eip155:84532"}"#;
        let (base, _c) =
            serve(unused(), Canned::status(StatusCode::INTERNAL_SERVER_ERROR, body)).await;
        let err = DelegatedFacilitator::new(base)
            .unwrap()
            .settle(&payment(), &requirements())
            .await
            .unwrap_err();
        assert!(matches!(err, FacilitatorError::Unavailable(_)), "got {err:?}");
    }

    #[tokio::test]
    async fn a_5xx_error_body_is_unavailable_not_a_client_rejection() {
        // A 502 with `success:false`: the facilitator failed, it did not rule the payment bad. A
        // status-blind client reports a refusal — a 402 telling the client to mint a fresh
        // authorization for *our* outage. It must be Unavailable.
        let (base, _c) =
            serve(unused(), Canned::status(StatusCode::BAD_GATEWAY, SPEC_SETTLE_ERROR)).await;
        let err = DelegatedFacilitator::new(base)
            .unwrap()
            .settle(&payment(), &requirements())
            .await
            .unwrap_err();
        assert!(matches!(err, FacilitatorError::Unavailable(_)), "got {err:?}");
    }

    #[tokio::test]
    async fn a_5xx_verify_verdict_is_unavailable_not_trusted() {
        // The verify-side free-inference guard: a 500 claiming `isValid:true` must not authorize the
        // request. Not a verdict → Unavailable.
        let (base, _c) = serve(
            Canned::status(StatusCode::INTERNAL_SERVER_ERROR, r#"{"isValid":true}"#),
            unused(),
        )
        .await;
        let err = DelegatedFacilitator::new(base)
            .unwrap()
            .verify(&payment(), &requirements())
            .await
            .unwrap_err();
        assert!(matches!(err, FacilitatorError::Unavailable(_)), "got {err:?}");
    }

    #[tokio::test]
    async fn settle_that_stalls_after_the_head_is_unavailable() {
        // The deadline must cover the WHOLE round-trip, not just the response head. This mock flushes
        // the head plus a first chunk, then withholds the tail forever (a Notify that never fires).
        // `settle` buffers the body (to_bytes), so a timeout wrapping only `client.request` would
        // return the head promptly and then hang on the withheld tail with no deadline — an
        // indeterminate may-have-charged wedge. With the deadline over the whole round-trip it gives
        // up and reports Unavailable. The outer 5s guard turns a regression (an unbounded hang) into a
        // clean failure rather than hanging the suite.
        let never = Arc::new(tokio::sync::Notify::new());
        let never_for_server = never.clone();
        let app = Router::new().route(
            "/facilitator/settle",
            post(move || {
                let never = never_for_server.clone();
                async move {
                    let head = futures_util::stream::once(async {
                        Ok::<Bytes, std::convert::Infallible>(Bytes::from_static(b"{\"succ"))
                    });
                    let withheld = futures_util::stream::once(async move {
                        never.notified().await; // never fires
                        Ok::<Bytes, std::convert::Infallible>(Bytes::from_static(b"ess\":true}"))
                    });
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, "application/json")
                        .body(Body::from_stream(head.chain(withheld)))
                        .unwrap()
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let facilitator = DelegatedFacilitator::new(format!("http://{addr}/facilitator"))
            .unwrap()
            .with_timeout(Duration::from_millis(200));
        let err = tokio::time::timeout(
            Duration::from_secs(5),
            facilitator.settle(&payment(), &requirements()),
        )
        .await
        .expect("settle must give up at its own deadline, not hang on the withheld body")
        .unwrap_err();
        assert!(matches!(err, FacilitatorError::Unavailable(_)), "got {err:?}");
    }

    // --- construction guards ---------------------------------------------------------------------

    #[test]
    fn new_accepts_an_uppercase_scheme() {
        // The scheme allowlist is case-insensitive, as URL schemes are.
        DelegatedFacilitator::new("HTTPS://facilitator.example/facilitator").unwrap();
        DelegatedFacilitator::new("HTTP://facilitator.example/facilitator").unwrap();
    }

    #[test]
    fn new_rejects_another_scheme() {
        let err = DelegatedFacilitator::new("ftp://facilitator.example/facilitator").unwrap_err();
        assert!(matches!(err, DelegatedFacilitatorError::NotAnHttpBase(_)), "got {err:?}");
    }

    #[tokio::test]
    async fn new_rejects_a_schemeless_base() {
        // A schemeless base would silently produce a bad request URL; caught at construction.
        let err = DelegatedFacilitator::new("facilitator.example/facilitator").unwrap_err();
        assert!(matches!(err, DelegatedFacilitatorError::NotAnHttpBase(_)), "got {err:?}");
    }

    #[test]
    fn a_refused_base_does_not_print_its_credential() {
        // A refusal is printed, so it is where a key in a mistyped URL would reach the log.
        for base in [
            "ftp://key:s3cret@facilitator.example/facilitator?apiKey=s3cret",
            "key:s3cret@facilitator.example/facilitator?apiKey=s3cret",
        ] {
            let err = DelegatedFacilitator::new(base).unwrap_err();
            assert!(!err.to_string().contains("s3cret"), "{err}");
            assert!(!format!("{err:?}").contains("s3cret"), "{err:?}");
            assert!(err.to_string().contains("facilitator.example/facilitator"), "{err}");
        }
    }

    #[test]
    fn debug_does_not_print_a_credential_in_the_url() {
        let f = DelegatedFacilitator::new("http://u:s3cret@h:8402/facilitator?apiKey=s3cret").unwrap();
        assert!(!format!("{f:?}").contains("s3cret"), "{f:?}");
    }

    // --- verdict classification by reason (#31 item 5) ------------------------------------------

    /// Who a refusal's reason blames: the client's payment (a 402) or our side — our
    /// misconfiguration or the facilitator's own failure (a 502).
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Blame {
        Client,
        Ours,
    }

    /// Every reason x402 v2 §9 names (bar `settlement_pending`, pinned on its own above), the
    /// reference facilitators' reasons that were weighed for #31 item 5 whichever way they went,
    /// and reasons the gateway has never heard of, which default to the client's 402.
    ///
    /// This mirrors `OUR_FAULT_REASONS`, so it cannot catch a reason missing from both; that list's
    /// own comment records where it was transcribed from.
    const REASON_TABLE: &[(&str, Blame)] = &[
        // x402 v2 §9: the client's payment.
        ("insufficient_funds", Blame::Client),
        ("invalid_exact_evm_payload_authorization_valid_after", Blame::Client),
        ("invalid_exact_evm_payload_authorization_valid_before", Blame::Client),
        ("invalid_exact_evm_payload_authorization_value_mismatch", Blame::Client),
        ("invalid_exact_evm_payload_signature", Blame::Client),
        ("invalid_exact_evm_payload_recipient_mismatch", Blame::Client),
        ("invalid_transaction_state", Blame::Client),
        ("invalid_payload", Blame::Client),
        // x402 v2 §9: ours. The scheme and network a payment names are pinned to ours before
        // verify, so "not supported" can only mean what we advertised.
        ("invalid_scheme", Blame::Ours),
        ("invalid_network", Blame::Ours),
        ("invalid_payment_requirements", Blame::Ours),
        ("unsupported_scheme", Blame::Ours),
        ("invalid_x402_version", Blame::Ours),
        ("unexpected_verify_error", Blame::Ours),
        ("unexpected_settle_error", Blame::Ours),
        // Not in §9: the x402.org facilitator's request handling.
        ("invalid_json", Blame::Ours),
        ("missing_parameters", Blame::Ours),
        ("unexpected_error", Blame::Ours),
        // Not in §9: the reference exact-EVM facilitators, ours.
        ("invalid_exact_evm_scheme", Blame::Ours),
        ("invalid_exact_evm_network_mismatch", Blame::Ours),
        ("invalid_exact_evm_missing_eip712_domain", Blame::Ours),
        ("invalid_exact_evm_token_name_mismatch", Blame::Ours),
        ("invalid_exact_evm_token_version_mismatch", Blame::Ours),
        ("invalid_exact_evm_eip3009_not_supported", Blame::Ours),
        ("asset_not_deployed_contract", Blame::Ours),
        ("invalid_exact_evm_failed_to_get_network_config", Blame::Ours),
        ("invalid_exact_evm_failed_to_parse_signature", Blame::Ours),
        ("invalid_exact_evm_required_amount", Blame::Ours),
        // Not in §9: the reference exact-EVM facilitators, which a client's own authorization can
        // trigger, so left at the default.
        ("invalid_exact_evm_failed_to_verify_signature", Blame::Client),
        ("invalid_exact_evm_failed_to_execute_transfer", Blame::Client),
        // Unknown, including two no reference facilitator was found to emit: the default.
        ("unknown_error", Blame::Client),
        ("invalid_bazaar_extension", Blame::Client),
        ("duplicate_settlement", Blame::Client),
        ("some_reason_no_spec_names", Blame::Client),
    ];

    /// The verdict-bearing statuses facilitators put on the same refusal. The verdict must come out
    /// the same on each, because it is read from the reason, not the status.
    const VERDICT_STATUSES: [StatusCode; 3] =
        [StatusCode::OK, StatusCode::BAD_REQUEST, StatusCode::FORBIDDEN];

    #[tokio::test]
    async fn a_verify_refusal_is_classified_by_its_reason_not_its_status() {
        for &(reason, blame) in REASON_TABLE {
            for status in VERDICT_STATUSES {
                let body = json!({ "isValid": false, "invalidReason": reason }).to_string();
                let (base, _c) = serve(Canned::status(status, &body), unused()).await;
                let got = DelegatedFacilitator::new(base)
                    .unwrap()
                    .verify(&payment(), &requirements())
                    .await;
                match blame {
                    Blame::Client => assert_eq!(
                        got,
                        Err(FacilitatorError::Rejected(reason.to_string())),
                        "{reason} at {status}"
                    ),
                    Blame::Ours => assert!(
                        matches!(got, Err(FacilitatorError::Unavailable(_))),
                        "{reason} at {status}: got {got:?}"
                    ),
                }
            }
        }
    }

    #[tokio::test]
    async fn a_settle_refusal_is_classified_by_its_reason_not_its_status() {
        for &(reason, blame) in REASON_TABLE {
            for status in VERDICT_STATUSES {
                let body = json!({
                    "success": false,
                    "errorReason": reason,
                    "transaction": "",
                    "network": "eip155:84532",
                })
                .to_string();
                let (base, _c) = serve(unused(), Canned::status(status, &body)).await;
                let got = DelegatedFacilitator::new(base)
                    .unwrap()
                    .settle(&payment(), &requirements())
                    .await;
                match blame {
                    Blame::Client => {
                        assert_eq!(got, Ok(refusal(reason, "")), "{reason} at {status}")
                    }
                    Blame::Ours => assert!(
                        matches!(got, Err(FacilitatorError::Unavailable(_))),
                        "{reason} at {status}: got {got:?}"
                    ),
                }
            }
        }
    }

    #[tokio::test]
    async fn an_our_fault_settle_refusal_logs_its_transaction() {
        // The client no longer sees the refusal's receipt, so a hash the facilitator named has to
        // reach the log instead. It is the facilitator's string, quoted rather than interpreted.
        let body = r#"{"success":false,"errorReason":"unexpected_settle_error","transaction":"0xfeedbeef","network":"eip155:84532"}"#;
        let err = settle_against(body).await.unwrap_err();
        let FacilitatorError::Unavailable(detail) = err else { panic!("got {err:?}") };
        assert!(detail.contains("unexpected_settle_error"), "{detail}");
        assert!(detail.contains("0xfeedbeef"), "{detail}");
    }

    /// The `Unavailable` detail a settle answering `reason` with `transaction` produces.
    async fn settle_detail(reason: &str, transaction: &str) -> String {
        let body = json!({
            "success": false,
            "errorReason": reason,
            "transaction": transaction,
            "network": "eip155:84532",
        })
        .to_string();
        let err = settle_against(&body).await.unwrap_err();
        let FacilitatorError::Unavailable(detail) = err else { panic!("got {err:?}") };
        detail
    }

    #[tokio::test]
    async fn an_our_fault_settle_refusal_logs_its_transaction_cut_and_quoted() {
        // The log line is this transaction's only record, so whatever was named stays on it, cut to
        // the hash length and quoted; nothing named is left out rather than logged as `""`.
        let reason = "unexpected_settle_error";
        let none = settle_detail(reason, "").await;
        assert!(!none.contains("transaction"), "{none}");
        let long = settle_detail(reason, &"x".repeat(MAX_TX_HASH_LEN + 1)).await;
        assert!(long.contains(&format!("transaction {:?}", "x".repeat(MAX_TX_HASH_LEN))), "{long}");
        assert!(!long.contains(&"x".repeat(MAX_TX_HASH_LEN + 1)), "{long}");
        let odd = settle_detail(reason, "0xdead beef").await;
        assert!(odd.contains(r#"transaction "0xdead beef""#), "{odd}");
    }

    #[tokio::test]
    async fn a_pending_settlements_logged_transaction_is_cut_but_still_named() {
        // The line #75 reconciliation reads: it must identify the transaction, and never say a
        // transaction `""` was broadcast.
        let long = settle_detail("settlement_pending", &"x".repeat(MAX_TX_HASH_LEN + 1)).await;
        assert!(long.contains(&format!("transaction {:?}", "x".repeat(MAX_TX_HASH_LEN))), "{long}");
        assert!(!long.contains(&"x".repeat(MAX_TX_HASH_LEN + 1)), "{long}");
        let none = settle_detail("settlement_pending", "").await;
        assert!(none.contains("a transaction it did not name"), "{none}");
        assert!(!none.contains(r#""""#), "{none}");
    }

    // --- client-facing reason hygiene ------------------------------------------------------------

    #[tokio::test]
    async fn a_bulk_rejection_reason_is_replaced_with_the_generic() {
        // reject_reason echoes the facilitator's reason into the client-facing 402, but the wire type
        // is an unvalidated String on a no-TLS channel. An over-long reason (200 chars) is treated as
        // untrustworthy and replaced with the fixed generic, so a hostile/MITM'd facilitator cannot
        // reflect bulk content into our response body. A short reason is still surfaced (see
        // settle_refuses_on_success_false_with_the_facilitators_reason).
        let huge = "x".repeat(200);
        let body = format!(
            r#"{{"success":false,"errorReason":"{huge}","transaction":"","network":"eip155:84532"}}"#
        );
        assert_eq!(settle_against(&body).await, Ok(refusal("settlement did not complete", "")));
    }
}

/// Whether the refusal-reason transcription still covers its sources (#114).
///
/// The extractors read the x402 files [`OUR_FAULT_REASONS`] names and return every reason they
/// declare. The scheduled lane checks out those files at x402 `main` and runs
/// `the_refusal_reasons_cover_the_live_x402_sources` against them; the other tests here pin the
/// extractors on small fixtures, so the hermetic gate checks the parsing without a network.
#[cfg(test)]
mod reason_staleness {
    use super::{our_fault, NOT_OUR_FAULT_REASONS, OUR_FAULT_REASONS};
    use std::collections::BTreeSet;
    use std::path::Path;

    /// How the TypeScript sources declare a reason: an exported `Err…` constant. Other exported
    /// constants (a network name, a contract address) are reason-shaped but are not reasons.
    const TS_ERR_MARKER: &str = "export const Err";

    /// A reason as the sources write one: lower-case ASCII letters, digits and underscores.
    fn is_reason(s: &str) -> bool {
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    }

    /// The string literal that follows `rest` once whitespace (newlines included) is skipped, if
    /// `rest` starts with `=` or `:` (per `sep`) and the literal is reason-shaped.
    fn literal_after(rest: &str, sep: char) -> Option<String> {
        let rest = rest.trim_start().strip_prefix(sep)?.trim_start().strip_prefix('"')?;
        let value = &rest[..rest.find('"')?];
        is_reason(value).then(|| value.to_string())
    }

    /// Every reason assigned as `<marker><Identifier> = "reason"`, across line breaks: a TypeScript
    /// `export const ErrX =` with its value wrapped onto the next line, or a Go `ErrX = "…"` in a
    /// gofmt-aligned const block. An assignment that is not a literal (Go's `= evm.ErrX`) is skipped.
    fn assigned_reasons(src: &str, marker: &str) -> Vec<String> {
        let mut found = Vec::new();
        for (at, _) in src.match_indices(marker) {
            // `Err` must start an identifier, not sit inside one.
            let before = src[..at].chars().next_back();
            if before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_') {
                continue;
            }
            let rest = &src[at + marker.len()..];
            let ident_len = rest.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(rest.len());
            if let Some(reason) = literal_after(&rest[ident_len..], '=') {
                found.push(reason);
            }
        }
        found
    }

    /// Every reason written inline as `invalidReason: "…"` or `errorReason: "…"`.
    fn field_reasons(src: &str) -> Vec<String> {
        ["invalidReason", "errorReason"]
            .iter()
            .flat_map(|field| src.match_indices(field).map(move |(at, _)| at + field.len()))
            .filter_map(|after| literal_after(&src[after..], ':'))
            .collect()
    }

    /// Whether `line` is the numbered top-level heading `n` of the spec, in either form it has used:
    /// `**9. Error Handling**` or `## 9. Error Handling`.
    fn is_spec_heading(line: &str, n: &str) -> bool {
        let text = if let Some(t) = line.strip_prefix("**") {
            t
        } else if line.starts_with('#') {
            line.trim_start_matches('#').trim_start()
        } else {
            return false;
        };
        text.starts_with(&format!("{n}. "))
    }

    /// The codes x402 v2 §9 lists: the first `**\`code\`**` of each bullet between the section 9 and
    /// section 10 headings. Other backticked words in a bullet are prose, not codes.
    fn spec_section_9_codes(md: &str) -> Result<Vec<String>, String> {
        let mut lines = md.lines().skip_while(|line| !is_spec_heading(line, "9"));
        if lines.next().is_none() {
            return Err("no section 9 heading".to_string());
        }
        let codes: Vec<String> = lines
            .take_while(|line| !is_spec_heading(line, "10"))
            .filter_map(|line| {
                let rest = line.trim_start().strip_prefix("- **`")?;
                let code = &rest[..rest.find('`')?];
                is_reason(code).then(|| code.to_string())
            })
            .collect();
        if codes.is_empty() {
            return Err("section 9 lists no codes".to_string());
        }
        Ok(codes)
    }

    fn read(root: &Path, relative: &str) -> String {
        let path = root.join(relative);
        std::fs::read_to_string(&path).unwrap_or_else(|e| {
            panic!("PARSE FAULT: could not read {} ({e}); the checkout or the source layout moved", path.display())
        })
    }

    /// Every reason the sources under `root` (an x402 checkout) declare. Panics as a PARSE FAULT,
    /// never as a divergence, when a file is missing or a source that must name reasons names none.
    fn reasons_in_checkout(root: &Path) -> BTreeSet<String> {
        let mut reasons = BTreeSet::new();
        let mut take = |what: &str, found: Vec<String>, required: bool| {
            assert!(
                !(required && found.is_empty()),
                "PARSE FAULT: {what} yielded no reasons; its layout changed. This is not a divergence."
            );
            reasons.extend(found);
        };

        let spec = read(root, "specs/x402-specification-v2.md");
        let codes = spec_section_9_codes(&spec).unwrap_or_else(|e| panic!("PARSE FAULT: the x402 v2 spec: {e}"));
        take("the spec's section 9", codes, true);

        for route in ["verify", "settle"] {
            let src = read(root, &format!("typescript/site/app/facilitator/{route}/route.ts"));
            take(&format!("the {route} route"), field_reasons(&src), true);
        }

        let dir = root.join("typescript/packages/mechanisms/evm/src/exact/facilitator");
        let entries = std::fs::read_dir(&dir)
            .unwrap_or_else(|e| panic!("PARSE FAULT: could not list {} ({e})", dir.display()));
        let mut declared = Vec::new();
        for entry in entries {
            let path = entry.unwrap().path();
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default();
            // A co-located test file asserts on reasons rather than declaring them.
            if name.ends_with(".ts") && !name.ends_with(".test.ts") {
                let src = std::fs::read_to_string(&path).unwrap();
                declared.extend(assigned_reasons(&src, TS_ERR_MARKER));
                declared.extend(field_reasons(&src));
            }
        }
        take("the TypeScript exact-EVM facilitator", declared, true);

        let asset_cache = read(root, "typescript/packages/mechanisms/evm/src/assetCache.ts");
        let mut cached = assigned_reasons(&asset_cache, TS_ERR_MARKER);
        cached.extend(field_reasons(&asset_cache));
        take("assetCache.ts", cached, false);

        let go = read(root, "go/mechanisms/evm/exact/facilitator/errors.go");
        take("the Go exact-EVM facilitator's errors.go", assigned_reasons(&go, "Err"), true);

        reasons
    }

    #[test]
    #[ignore = "network: the scheduled staleness lane checks out x402 to $OBOLUS_X402_CHECKOUT"]
    fn the_refusal_reasons_cover_the_live_x402_sources() {
        let root = std::env::var("OBOLUS_X402_CHECKOUT")
            .expect("set OBOLUS_X402_CHECKOUT to an x402 checkout holding the sources");
        let found = reasons_in_checkout(Path::new(&root));
        let considered: BTreeSet<String> =
            OUR_FAULT_REASONS.iter().chain(NOT_OUR_FAULT_REASONS).map(|r| r.to_string()).collect();

        // A reason we answer with a 502 that the sources stopped declaring was most likely renamed,
        // and its new name is a 402 here; or the extractors stopped seeing its file's format. Either
        // way the transcription no longer holds, so it fails like a new reason does.
        let ours_gone: Vec<&str> =
            OUR_FAULT_REASONS.iter().copied().filter(|r| !found.contains(*r)).collect();
        assert!(
            ours_gone.is_empty(),
            "DIVERGENCE: these OUR_FAULT_REASONS entries are no longer declared by the x402 sources \
             (renamed upstream, or a format the extractors do not read): {ours_gone:?}"
        );
        let gone: Vec<&String> = considered.difference(&found).collect();
        if !gone.is_empty() {
            // Informational: a left-out reason the sources no longer declare is harmless to keep.
            eprintln!("INFO: {} considered reason(s) no source declares any more: {gone:?}", gone.len());
        }
        let new: Vec<&String> = found.difference(&considered).collect();
        assert!(
            new.is_empty(),
            "DIVERGENCE: the x402 sources declare reasons the transcription never weighed. Decide \
             whether each blames our side (add it to OUR_FAULT_REASONS) or the client's payment \
             (add it to NOT_OUR_FAULT_REASONS), in a reviewed change: {new:?}"
        );
    }

    #[test]
    fn the_two_lists_do_not_overlap_or_repeat() {
        let mut seen = BTreeSet::new();
        for reason in OUR_FAULT_REASONS.iter().chain(NOT_OUR_FAULT_REASONS) {
            assert!(is_reason(reason), "{reason:?} is not reason-shaped");
            assert!(seen.insert(*reason), "{reason:?} is listed twice");
        }
    }

    #[test]
    fn every_reason_left_out_is_answered_as_the_clients() {
        for reason in NOT_OUR_FAULT_REASONS {
            assert_eq!(our_fault(Some(reason)), None, "{reason}");
        }
    }

    #[test]
    fn a_wrapped_typescript_constant_is_read() {
        let src = "export const ErrA = \"reason_a\";\n\
                   export const ErrB =\n  \"reason_b\";\n\
                   export const notAReason = \"Some Prose\";\n\
                   export const network = \"base\";\n\
                   export const ErrC = Other.ErrD;\n";
        assert_eq!(assigned_reasons(src, TS_ERR_MARKER), ["reason_a", "reason_b"]);
    }

    #[test]
    fn an_aligned_go_const_block_is_read_and_an_alias_skipped() {
        let src = "const (\n\
                   \tErrInvalidScheme               = \"invalid_exact_evm_scheme\"\n\
                   \tErrSettlementPending = evm.ErrSettlementPending\n\
                   \tMyErrX = \"not_an_err_const\"\n\
                   )\n\
                   const ErrStandalone = \"standalone_reason\"\n";
        assert_eq!(assigned_reasons(src, "Err"), ["invalid_exact_evm_scheme", "standalone_reason"]);
    }

    #[test]
    fn inline_reason_fields_are_read() {
        let src = "return { isValid: false, invalidReason: \"invalid_json\" };\n\
                   errorReason: \"missing_parameters\",\n\
                   errorReason: error.message,\n\
                   invalidReason: Errors.ErrInvalidScheme,\n";
        assert_eq!(field_reasons(src), ["invalid_json", "missing_parameters"]);
    }

    #[test]
    fn the_spec_section_is_read_in_either_heading_form_and_only_its_first_code_counts() {
        for (nine, ten) in [("**9. Error Handling**", "**10. Security**"), ("## 9. Error Handling", "## 10. Security")] {
            let md = format!(
                "- **`not_in_section`**: before it\n{nine}\n\nProse about `invalidMessage`.\n\n\
                 - **`insufficient_funds`**: no funds\n\
                 - **`settlement_pending`**: see `SettleResponse` and `errorReason`\n\
                 {ten}\n- **`eip155:84532`**: a network, after it\n"
            );
            assert_eq!(spec_section_9_codes(&md).unwrap(), ["insufficient_funds", "settlement_pending"], "{nine}");
        }
    }

    /// A temp directory removed when dropped, a panicking test included.
    struct TempDir(std::path::PathBuf);

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Write a minimal x402 checkout under a fresh temp dir: each source the lane reads, holding a
    /// reason or two in that source's own format. `skip` leaves one file out.
    fn fake_checkout(name: &str, skip: Option<&str>) -> TempDir {
        let root = std::env::temp_dir().join(format!("obolus-x402-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let files = [
            ("specs/x402-specification-v2.md", "## 9. Error Handling\n- **`spec_reason`**: x\n## 10. Next\n"),
            ("typescript/site/app/facilitator/verify/route.ts", "invalidReason: \"verify_reason\",\n"),
            ("typescript/site/app/facilitator/settle/route.ts", "errorReason: \"settle_reason\",\n"),
            (
                "typescript/packages/mechanisms/evm/src/exact/facilitator/errors.ts",
                "export const ErrA =\n  \"ts_reason\";\nexport const network = \"base\";\n",
            ),
            (
                "typescript/packages/mechanisms/evm/src/exact/facilitator/scheme.test.ts",
                "expect(result).toEqual({ invalidReason: \"asserted_in_a_test\" });\n",
            ),
            ("typescript/packages/mechanisms/evm/src/assetCache.ts", "import { ErrA } from \"./x\";\n"),
            ("go/mechanisms/evm/exact/facilitator/errors.go", "const (\n\tErrB = \"go_reason\"\n)\n"),
        ];
        for (path, body) in files {
            if Some(path) == skip {
                continue;
            }
            let full = root.join(path);
            std::fs::create_dir_all(full.parent().unwrap()).unwrap();
            std::fs::write(full, body).unwrap();
        }
        TempDir(root)
    }

    #[test]
    fn a_checkout_is_read_end_to_end() {
        let root = fake_checkout("whole", None);
        let found = reasons_in_checkout(&root.0);
        let expected = ["go_reason", "settle_reason", "spec_reason", "ts_reason", "verify_reason"];
        assert_eq!(found.iter().map(String::as_str).collect::<Vec<_>>(), expected);
    }

    #[test]
    #[should_panic(expected = "PARSE FAULT")]
    fn a_missing_source_is_a_parse_fault() {
        let root = fake_checkout("missing", Some("go/mechanisms/evm/exact/facilitator/errors.go"));
        reasons_in_checkout(&root.0);
    }

    #[test]
    fn a_spec_without_the_section_is_a_parse_fault_not_an_empty_list() {
        assert!(spec_section_9_codes("# Something else\n").is_err());
        assert!(spec_section_9_codes("## 9. Error Handling\n\nNo bullets.\n## 10. Next\n").is_err());
    }
}

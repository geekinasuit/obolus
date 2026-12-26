//! Turning a multi-chain gateway configuration into the payment options a gateway advertises.
//!
//! A [`crate::gateway::Gateway`] can advertise several ways to pay at once — one per
//! `(scheme, network)`, e.g. Base and Solana. This module parses the operator-facing
//! `OBOLUS_ACCEPTS` form — a JSON array of per-chain entries — into [`OperatorOffer`]s, folding in
//! the gateway-wide fields and validating each amount. An offer becomes the wire
//! [`PaymentRequirements`] at one place, [`OperatorOffer::into_wire`].
//!
//! What it deliberately does **not** do is check `(scheme, network)` uniqueness. That rule belongs
//! to [`Gateway::new`](crate::gateway::Gateway::new), so it holds for every way of building a
//! gateway rather than only for the config paths that remember to de-duplicate.

use std::num::NonZeroU64;

use serde::de::IgnoredAny;
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::arming::legible;
use crate::backends::{parse_rates_json, Backends, ModelRates, RateDefect};
use crate::gateway::DEFAULT_MAX_OUTPUT_TOKENS;
use crate::operator_text::{EscapedProse, OperatorText};
use crate::x402::{
    parse_atomic_amount, validate_atomic_amount, PaymentRequirements, ResourceInfo,
    UnsupportedTransfer, SCHEME_EXACT,
};

/// One per-chain entry in `OBOLUS_ACCEPTS`: network / asset / pay-to / price, and optionally the
/// scheme's `extra`. The gateway-wide fields come from [`SharedOffer`].
///
/// `deny_unknown_fields` on purpose: a typo (`payto`, `amout`) must fail loudly at startup rather
/// than be silently dropped, leaving a challenge with a defaulted-away field that no client can pay
/// or that sends money nowhere.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AcceptEntry {
    network: OperatorText,
    asset: OperatorText,
    pay_to: OperatorText,
    amount: Option<String>,
    /// Passed through to the advertised option untouched. An object by type, because that is the
    /// only shape x402 gives it; for EVM `exact` it carries the token's EIP-712 `name` and `version`.
    #[serde(default)]
    extra: Option<Map<String, Value>>,
    /// The key x402 v1 used for `amount`. Accepted by the parser only so it can be refused by name:
    /// under `deny_unknown_fields` alone its error would list the fields expected without saying
    /// which one it became.
    #[serde(default)]
    max_amount_required: Option<IgnoredAny>,
}

/// The gateway-wide fields — the parts that do not vary by chain. The resource and its description
/// are stated once per challenge ([`SharedOffer::resource_info`]); the timeout is folded onto every
/// advertised option.
#[derive(Debug, Clone)]
pub struct SharedOffer {
    pub resource: String,
    /// `None` leaves `description` out of the challenge, which x402 v2 allows; see
    /// [`select_description`].
    pub description: Option<String>,
    pub max_timeout_seconds: u64,
}

impl SharedOffer {
    /// What every challenge says is being paid for. The response is JSON, whichever backend serves
    /// it.
    pub fn resource_info(&self) -> ResourceInfo {
        ResourceInfo {
            url: self.resource.clone(),
            description: self.description.clone(),
            mime_type: Some("application/json".to_string()),
        }
    }
}

/// Why an `OBOLUS_ACCEPTS` value could not be turned into payment options.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum ConfigError {
    /// Not a JSON array of the expected shape — bad JSON, wrong type, or an unknown/missing field.
    #[error(
        "OBOLUS_ACCEPTS must be a JSON array of \
         {{\"network\",\"asset\",\"payTo\",\"amount\"}} objects, each with an optional \"extra\" \
         object: {0}"
    )]
    Malformed(EscapedProse),

    /// An entry names its price `maxAmountRequired`, x402 v1's key. Refused rather than read, so
    /// that a configuration written for the old wire is corrected once, at startup, where the
    /// message can say what the key is now.
    #[error(
        "OBOLUS_ACCEPTS entry for network {network:?} prices itself with \"maxAmountRequired\", \
         which is x402 v1's name for it; obolus speaks x402 v2, where the key is \"amount\". \
         Rename the key — the value keeps its meaning (atomic units, as a decimal string)"
    )]
    V1AmountKey { network: OperatorText },

    /// An entry has no `amount` at all.
    #[error("OBOLUS_ACCEPTS entry for network {network:?} has no \"amount\"")]
    MissingAmount { network: OperatorText },

    /// A syntactically valid but empty array. A gateway that advertises nothing can never be paid.
    #[error(
        "OBOLUS_ACCEPTS is an empty array: a gateway must advertise at least one payment option \
         (unset it to use the single-chain OBOLUS_NETWORK / OBOLUS_ASSET / OBOLUS_PAY_TO / \
         OBOLUS_PRICE / OBOLUS_EXTRA variables instead)"
    )]
    Empty,

    /// An entry's `amount` is not a non-negative integer in atomic units. Names the offending
    /// network so an operator can find the bad entry.
    #[error("OBOLUS_ACCEPTS entry for network {network:?}: amount {detail}")]
    BadAmount { network: OperatorText, detail: String },

    /// An entry's `network` is empty. It is the match key, so the gateway starts cleanly and 402s
    /// every request forever — the same failure [`Empty`](ConfigError::Empty) guards against,
    /// arriving through a different door.
    #[error("OBOLUS_ACCEPTS entry has an empty network; network is the match key and must be set")]
    EmptyNetwork,

    /// An entry's `asset` or `pay_to` is present but empty — a *missing* one is already rejected, so
    /// this is the `""` case, advertising an option that sends money nowhere. Names the entry's
    /// network so an operator can find it.
    #[error("OBOLUS_ACCEPTS entry for network {network:?}: {field} must not be empty")]
    EmptyField { network: OperatorText, field: EntryField },

    /// An EVM `exact` entry does not carry the token's EIP-712 domain in its `extra`. See
    /// [`EntryDefect::MissingTokenDomain`].
    #[error("OBOLUS_ACCEPTS entry for network {network:?}: {defect}")]
    MissingTokenDomain { network: OperatorText, defect: EntryDefect },

    /// An entry's `extra` names a transfer method or payment flow this gateway does not run. See
    /// [`EntryDefect::UnsupportedTransfer`].
    #[error("OBOLUS_ACCEPTS entry for network {network:?}: {defect}")]
    UnsupportedTransfer { network: OperatorText, defect: EntryDefect },
}

impl ConfigError {
    /// Name an [`EntryDefect`] as an `OBOLUS_ACCEPTS` problem, tagging it with the entry's network
    /// so an operator can find it in a multi-entry array. The single-chain arm of `main` maps the
    /// same defects onto the variable names *it* reads; see [`validated_option`].
    fn in_accepts_entry(network: OperatorText, defect: EntryDefect) -> Self {
        match defect {
            EntryDefect::EmptyNetwork => ConfigError::EmptyNetwork,
            EntryDefect::EmptyField { field } => ConfigError::EmptyField { network, field },
            EntryDefect::BadAmount(detail) => ConfigError::BadAmount { network, detail },
            defect @ EntryDefect::MissingTokenDomain { .. } => {
                ConfigError::MissingTokenDomain { network, defect }
            }
            defect @ EntryDefect::UnsupportedTransfer { .. } => {
                ConfigError::UnsupportedTransfer { network, defect }
            }
        }
    }
}

/// Which of an option's fields is empty.
///
/// A closed set, so the compiler makes every consumer say something true about each member. A
/// `&'static str` is the same shape with exhaustiveness switched off: `main`'s `single_chain_defect`
/// discriminates on the value behind a `{ .. }` catch-all, so a third empty-able field added to
/// [`validated_option`] would compile clean and tell an operator to go and clear a variable that was
/// fine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryField {
    /// The token a client pays in.
    Asset,
    /// The address that receives payment.
    PayTo,
}

impl std::fmt::Display for EntryField {
    /// The `OBOLUS_ACCEPTS` JSON key, not the Rust field name — an operator has to find this in
    /// their own array.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            EntryField::Asset => "asset",
            EntryField::PayTo => "payTo",
        })
    }
}

/// Why one payment option is unusable, named without reference to *how* it was configured.
///
/// The same four fields reach [`PaymentRequirements`] by two doors — an `OBOLUS_ACCEPTS` entry and
/// `main`'s single-chain arm — and the defects are identical at both. What differs is only the name
/// an operator must go and fix: `OBOLUS_ACCEPTS entry for network "…"` on one path,
/// `OBOLUS_PAY_TO` on the other. So the *checking* lives once, here, and each caller supplies its own
/// naming; a check added at one call site instead leaves the other door open.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum EntryDefect {
    /// `network` is absent or whitespace-only. It is the gateway's match key, so an empty one can
    /// never match a real payment envelope: the gateway would start cleanly and 402 every request
    /// forever.
    #[error("network is the match key and must be set")]
    EmptyNetwork,

    /// `asset` or `pay_to` is present but empty — an option that says where money comes from and
    /// goes to, and names neither.
    #[error("{field} must not be empty")]
    EmptyField { field: EntryField },

    /// The amount is not a non-negative integer in atomic units — not a different price, but one no
    /// client can pay. Carries [`validate_atomic_amount`]'s own detail verbatim so both callers can
    /// keep the wording they had.
    #[error("{0}")]
    BadAmount(String),

    /// An `exact` option on an EVM network whose `extra` lacks the token's EIP-712 domain `name` or
    /// `version`, or holds one that is not a non-empty string. x402's EVM `exact` scheme transfers
    /// by EIP-3009 unless `extra` names another method, and EIP-3009 requires both: a client signs
    /// its authorization under that domain, and without it no client can sign at all — the gateway
    /// would start cleanly and nobody could ever pay it. Required here on every EVM option, whatever
    /// method `extra` names.
    #[error(
        "an exact option on an EVM network must carry the token's EIP-712 domain in its extra, as \
         non-empty strings \"name\" and \"version\" (for USDC on Base Sepolia: \
         {{\"name\":\"USDC\",\"version\":\"2\"}}); extra.{key} is missing or not a non-empty string"
    )]
    MissingTokenDomain { key: &'static str },

    /// `extra` names a transfer method or payment flow — core spec §6.1's reserved keys — that this
    /// gateway does not run. See [`PaymentRequirements::unsupported_transfer`] for the policy.
    #[error("extra.{key} = {value} is not supported here: {supported}")]
    UnsupportedTransfer { key: &'static str, value: EscapedProse, supported: String },
}

/// The CAIP-2 namespace of EVM chains. Every option this gateway builds is `exact`, and on these
/// networks `exact`'s default transfer method, EIP-3009, needs the token's EIP-712 domain in
/// `extra`.
const EVM_NAMESPACE: &str = "eip155:";

/// One payment option as the operator configured it, validated, before it becomes the wire type.
///
/// The fields an operator writes as free text are [`OperatorText`], so a message that names one
/// escapes it without its author having to remember to (#94). [`OperatorOffer::into_wire`] is the one
/// place this becomes a [`PaymentRequirements`], and it moves each field across untouched: what the
/// arming guard checks and what a client signs against are the bytes the operator wrote.
///
/// Built only by [`validated_option`], so holding one means its checks passed. (Unit tests have one
/// more constructor, for fixtures those checks would refuse; it is absent from every other build.)
///
/// It has no scheme: it goes on the wire as `exact`, the only scheme this gateway runs, and nothing
/// downstream refuses another one. A scheme field, or a public constructor that could set one,
/// needs that refusal restored in [`Gateway::new`](crate::gateway::Gateway::new) first.
#[derive(Debug, Clone, PartialEq)]
pub struct OperatorOffer {
    network: OperatorText,
    asset: OperatorText,
    pay_to: OperatorText,
    /// Validated by [`validate_atomic_amount`], and kept as written.
    amount: String,
    max_timeout_seconds: u64,
    extra: Option<Map<String, Value>>,
}

impl OperatorOffer {
    /// The option as a client is offered it. Every field moves across as configured; the scheme is
    /// `exact`, the only one this gateway runs.
    pub fn into_wire(self) -> PaymentRequirements {
        PaymentRequirements {
            scheme: SCHEME_EXACT.to_string(),
            network: self.network.into_exposed(),
            amount: self.amount,
            asset: self.asset.into_exposed(),
            pay_to: self.pay_to.into_exposed(),
            max_timeout_seconds: self.max_timeout_seconds,
            extra: self.extra.map(Value::Object),
        }
    }

    pub fn network(&self) -> &OperatorText {
        &self.network
    }

    pub fn asset(&self) -> &OperatorText {
        &self.asset
    }

    pub fn pay_to(&self) -> &OperatorText {
        &self.pay_to
    }

    /// The price in the asset's atomic units, as configured: digits only, so it prints as is.
    pub fn amount(&self) -> &str {
        &self.amount
    }

    pub fn max_timeout_seconds(&self) -> u64 {
        self.max_timeout_seconds
    }

    /// The transfer method or payment flow this option names that the gateway does not run, judged
    /// on the option exactly as it will go on the wire. See
    /// [`PaymentRequirements::unsupported_transfer`] for the policy.
    pub fn unsupported_transfer(&self) -> Option<UnsupportedTransfer> {
        self.clone().into_wire().unsupported_transfer()
    }

    /// A test fixture's wire option as an offer, field for field. Panics on what an offer cannot
    /// hold — a scheme other than `exact`, an `extra` that is not an object — rather than coercing
    /// it, so a fixture that depended on either fails loudly instead of testing something else.
    #[cfg(test)]
    pub(crate) fn from_wire(wire: PaymentRequirements) -> Self {
        assert_eq!(wire.scheme, SCHEME_EXACT, "an offer is always `exact`: {wire:?}");
        let extra = wire.extra.map(|extra| match extra {
            Value::Object(map) => map,
            other => panic!("an offer's extra is an object, not {other}"),
        });
        Self {
            network: OperatorText::new(wire.network),
            asset: OperatorText::new(wire.asset),
            pay_to: OperatorText::new(wire.pay_to),
            amount: wire.amount,
            max_timeout_seconds: wire.max_timeout_seconds,
            extra,
        }
    }
}

/// Build one advertised payment option, applying the validation **both** configuration forms owe.
///
/// This is the single per-option seam: every field an operator can set arrives here, from either
/// door, before it can become something a client pays against. So a per-option check belongs here,
/// not in [`parse_accepts`]: added there, it would cover the multi-chain path and leave the default
/// single-chain one unchecked.
///
/// The network is deliberately *not* rewritten — not trimmed, not case-folded. CAIP-2 defines no
/// normalisation, what the guard checks must be byte-identical to what is advertised, and silently
/// trimming here would make `" eip155:84532 "` boot while the near-miss diagnosis that exists to
/// explain it never fires. Emptiness is judged on the trimmed value because a whitespace-only id is
/// not a value. Two entries spelling one network differently are refused later, by
/// [`Gateway::new`](crate::gateway::Gateway::new), which sees the whole set (#14).
pub fn validated_option(
    network: OperatorText,
    asset: OperatorText,
    pay_to: OperatorText,
    amount: &str,
    extra: Option<Map<String, Value>>,
    shared: &SharedOffer,
) -> Result<OperatorOffer, EntryDefect> {
    if network.expose().trim().is_empty() {
        return Err(EntryDefect::EmptyNetwork);
    }
    if asset.expose().trim().is_empty() {
        return Err(EntryDefect::EmptyField { field: EntryField::Asset });
    }
    if pay_to.expose().trim().is_empty() {
        return Err(EntryDefect::EmptyField { field: EntryField::PayTo });
    }
    let amount = validate_atomic_amount(amount).map_err(EntryDefect::BadAmount)?;
    if network.expose().starts_with(EVM_NAMESPACE) {
        for key in ["name", "version"] {
            let usable = extra
                .as_ref()
                .and_then(|extra| extra.get(key))
                .and_then(Value::as_str)
                .is_some_and(|value| !value.trim().is_empty());
            if !usable {
                return Err(EntryDefect::MissingTokenDomain { key });
            }
        }
    }
    let offer = OperatorOffer {
        network,
        asset,
        pay_to,
        amount,
        max_timeout_seconds: shared.max_timeout_seconds,
        extra,
    };
    // The transfer policy is the wire type's, so it is judged on the option a client would be
    // offered.
    if let Some(UnsupportedTransfer { key, value, supported }) =
        offer.unsupported_transfer()
    {
        // `value` is the configured JSON, whose own escaping leaves U+2028 and the bidi characters
        // raw, and this defect is printed at startup.
        let value = EscapedProse::new(value);
        return Err(EntryDefect::UnsupportedTransfer { key, value, supported });
    }
    Ok(offer)
}

/// Parse an `OBOLUS_ACCEPTS` JSON array into the payment options a gateway advertises, folding in
/// the `shared` fields and validating each entry via [`validated_option`]. See the module docs on
/// why `(scheme, network)` uniqueness is *not* checked here.
pub fn parse_accepts(raw: &str, shared: &SharedOffer) -> Result<Vec<OperatorOffer>, ConfigError> {
    // serde quotes an unknown field's name verbatim; `EscapedProse` escapes its message before
    // anything can print it (#16).
    let entries: Vec<AcceptEntry> = serde_json::from_str(raw)
        .map_err(|e| ConfigError::Malformed(EscapedProse::new(e.to_string())))?;
    if entries.is_empty() {
        return Err(ConfigError::Empty);
    }
    entries
        .into_iter()
        .map(|entry| {
            // Kept for the error message only: `validated_option` consumes the field, and naming
            // the offending entry is what lets an operator find it in a multi-entry array.
            let named = entry.network.clone();
            if entry.max_amount_required.is_some() {
                return Err(ConfigError::V1AmountKey { network: named });
            }
            let Some(amount) = entry.amount else {
                return Err(ConfigError::MissingAmount { network: named });
            };
            validated_option(entry.network, entry.asset, entry.pay_to, &amount, entry.extra, shared)
                .map_err(|defect| ConfigError::in_accepts_entry(named, defect))
        })
        .collect()
}

/// The single-chain payment variables that `OBOLUS_ACCEPTS` supersedes. When `OBOLUS_ACCEPTS` is set
/// these are inert, so an operator who sets both has almost certainly configured a network they
/// believe is live but is not — exactly the surprise a payment gateway must not ship silently.
pub const SINGLE_CHAIN_VARS: [&str; 5] =
    ["OBOLUS_NETWORK", "OBOLUS_ASSET", "OBOLUS_PAY_TO", "OBOLUS_PRICE", EXTRA_VAR];

/// The single-chain option's `extra`: a JSON object, advertised as given — the same thing an
/// `OBOLUS_ACCEPTS` entry's `extra` key holds.
pub const EXTRA_VAR: &str = "OBOLUS_EXTRA";

/// Why an [`EXTRA_VAR`] value could not be used.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum ExtraError {
    /// Set, but to nothing — an unexpanded `${VAR}`, an `EnvironmentFile` line ending in `=`.
    #[error(
        "OBOLUS_EXTRA is set but empty. Unset it, or give it a JSON object such as \
         {{\"name\":\"USDC\",\"version\":\"2\"}}"
    )]
    Empty,
    /// Not a JSON object: bad JSON, or JSON of another type.
    #[error(
        "OBOLUS_EXTRA must be a JSON object, advertised as the option's extra (for USDC on Base \
         Sepolia: {{\"name\":\"USDC\",\"version\":\"2\"}}): {0}"
    )]
    NotAnObject(EscapedProse),
}

/// Parse [`EXTRA_VAR`], given its raw value if set. Unset is `None`; set is either an object or a
/// refusal — never silently dropped, since an `extra` that went missing is a challenge no EVM client
/// can sign.
pub fn parse_extra(raw: Option<&str>) -> Result<Option<Map<String, Value>>, ExtraError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if raw.trim().is_empty() {
        return Err(ExtraError::Empty);
    }
    serde_json::from_str::<Map<String, Value>>(raw)
        .map(Some)
        // No serde message for a free-form map quotes operator text raw today (a mistyped string is
        // rendered with `{:?}`); escaped anyway, so every configuration parse error is held to one rule.
        .map_err(|e| ExtraError::NotAnObject(EscapedProse::new(e.to_string())))
}

/// Which of the [`SINGLE_CHAIN_VARS`] are present, given a presence probe. Taking the probe as an
/// argument keeps this testable without mutating process-global environment state; `main` passes
/// `|k| std::env::var(k).is_ok()`. A non-empty result means both configuration forms were set, and
/// the caller should refuse to start rather than silently ignore the inert one.
pub fn superseded_single_chain_vars<F: Fn(&str) -> bool>(is_set: F) -> Vec<&'static str> {
    SINGLE_CHAIN_VARS.into_iter().filter(|&k| is_set(k)).collect()
}

/// Selects the pricing rate. Unset (or `static`) keeps today's behaviour — each option quoted at
/// its own armed amount; `cost-plus` selects [`crate::pricing::CostPlus`].
pub const PRICING_VAR: &str = "OBOLUS_PRICING";
/// Cost-plus's declared upstream cost, atomic units. Required when `OBOLUS_PRICING=cost-plus`.
pub const UPSTREAM_COST_VAR: &str = "OBOLUS_UPSTREAM_COST";
/// Cost-plus's margin, in basis points (10000 = 100%). Required when `OBOLUS_PRICING=cost-plus`.
pub const MARGIN_BPS_VAR: &str = "OBOLUS_MARGIN_BPS";

/// A promotional discount off the selected rate, in basis points (2500 = 25% off). Set together
/// with [`PROMO_START_VAR`] and [`PROMO_END_VAR`] — all three or none.
pub const PROMO_DISCOUNT_BPS_VAR: &str = "OBOLUS_PROMO_DISCOUNT_BPS";
/// When the promotional window opens, Unix seconds (inclusive). See [`PROMO_DISCOUNT_BPS_VAR`].
pub const PROMO_START_VAR: &str = "OBOLUS_PROMO_START";
/// When the promotional window closes, Unix seconds (exclusive). See [`PROMO_DISCOUNT_BPS_VAR`].
pub const PROMO_END_VAR: &str = "OBOLUS_PROMO_END";

/// The pricing rate an operator selected, ready for `main` to build a determiner from. A plain data
/// value, not a determiner: the determiner types live in [`crate::pricing`], and keeping the config
/// door's output free of them lets this parse and its refusals be unit-tested without wiring a
/// gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PricingChoice {
    /// The behaviour-preserving default: [`crate::pricing::StaticPrice`], each option at its own
    /// armed amount.
    Static,
    /// Cost-plus ([`crate::pricing::CostPlus`]): each backend's declared cost marked up by a
    /// gateway-wide `margin_bps` basis points. The cost lives on the backend, not here — so this
    /// carries only the margin, and `upstream_cost`: the single-backend path's `OBOLUS_UPSTREAM_COST`
    /// value, which `main` attaches to the sole backend (`None` when a backends file declares the
    /// cost per entry instead). Every backend having a cost is enforced by [`require_backend_costs`].
    CostPlus { margin_bps: u32, upstream_cost: Option<u128> },
    /// Token pricing ([`crate::pricing::TokenPrice`]): each request quoted from its model's declared
    /// per-million-token rates on the routed backend. Carries nothing: the rates live on the
    /// backends, and that every backend has some is enforced by [`require_backend_rates`].
    Token,
}

/// Why a pricing configuration could not be turned into a [`PricingChoice`]. Each is a boot refusal:
/// a gateway that priced wrongly — or advertised an amount it would not charge — is worse than one
/// that will not start.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PricingConfigError {
    /// `OBOLUS_PRICING` names something that is not a rate — a typo, or an unexpanded `${VAR}` that
    /// arrived empty. Refused rather than guessed, so a mistyped rate never silently falls back to a
    /// price the operator did not choose.
    #[error(
        "OBOLUS_PRICING {value:?} is not a known rate. Set it to \"static\" (the default — each \
         advertised option keeps its own configured amount), \"cost-plus\" or \"token\", or unset \
         it."
    )]
    UnknownRate { value: String },

    /// `cost-plus` is selected but its margin is absent. Cost-plus infers no margin, so a missing
    /// one is a refusal, not a default. (The cost is not required here — it may be declared per
    /// backend in `OBOLUS_BACKENDS_FILE` instead of via `OBOLUS_UPSTREAM_COST`; that every backend
    /// has one is checked by [`require_backend_costs`], not here.)
    #[error("OBOLUS_PRICING is \"cost-plus\" but {var} is not set: {detail}")]
    MissingParam { var: &'static str, detail: &'static str },

    /// The declared cost is not a non-negative integer in atomic units — the same shape
    /// [`validate_atomic_amount`] rejects for an advertised amount, applied to the cost cost-plus
    /// marks up.
    #[error(
        "OBOLUS_UPSTREAM_COST {value:?} is not a non-negative integer in atomic units \
         (no decimals, sign, separators, or exponent)."
    )]
    BadCost { value: String },

    /// The declared cost is zero. A zero cost is not a cost to mark up (any margin on zero is still
    /// zero), and a zero quote would reach the settle-a-zero-amount path this rate deliberately does
    /// not cover. Serving requests free is a distinct rate, not cost-plus.
    #[error(
        "OBOLUS_UPSTREAM_COST is 0: a zero upstream cost is not a cost to mark up (any margin on \
         zero is still zero). Set the upstream cost cost-plus should mark up; serving free is a \
         separate rate, not cost-plus."
    )]
    ZeroCost,

    /// The margin is not a whole number of basis points.
    #[error(
        "OBOLUS_MARGIN_BPS {value:?} is not a whole number of basis points \
         (10000 = 100%, 2500 = 25%, 250 = 2.5%)."
    )]
    BadMargin { value: String },

    /// `cost-plus` is selected alongside the multi-chain `OBOLUS_ACCEPTS`. A declared cost is in
    /// atomic units of one asset; networks whose assets have different decimals would read one cost
    /// as different amounts. Per-*backend* cost is supported; per-*network* (cross-asset) cost is
    /// later work — it needs a reference cost unit plus a per-network conversion — so this
    /// combination is deliberately refused.
    ///
    /// Refused whatever the array's length, as [`TokenMultiChain`] is: `OBOLUS_ACCEPTS` is the
    /// multi-chain configuration, and a single chain is configured with the single-chain variables.
    ///
    /// [`TokenMultiChain`]: PricingConfigError::TokenMultiChain
    #[error(
        "OBOLUS_PRICING is \"cost-plus\" and OBOLUS_ACCEPTS is set. OBOLUS_ACCEPTS is the \
         multi-chain configuration, and cost-plus pricing supports a single chain only: a cost is \
         in atomic units of one asset, so across networks whose assets have different decimals one \
         cost would mean different amounts. Configure the one chain with OBOLUS_NETWORK / \
         OBOLUS_ASSET / OBOLUS_PAY_TO / OBOLUS_EXTRA instead of OBOLUS_ACCEPTS, or unset \
         OBOLUS_PRICING to advertise each entry's own amount."
    )]
    CostPlusMultiChain,

    /// `cost-plus` is selected alongside an explicitly configured `OBOLUS_PRICE`. Under cost-plus
    /// the amount comes from the cost and margin, so `OBOLUS_PRICE` would sit inert — the
    /// silently-ignored-payment-config surprise the `OBOLUS_ACCEPTS` supersession also guards.
    #[error(
        "OBOLUS_PRICING is \"cost-plus\", which sets every amount from a declared cost and \
         OBOLUS_MARGIN_BPS, but OBOLUS_PRICE is also set and would be silently ignored. Remove \
         OBOLUS_PRICE, or unset OBOLUS_PRICING to charge that amount instead."
    )]
    InertPrice,

    /// `token` is selected alongside the multi-chain `OBOLUS_ACCEPTS`. The [`CostPlusMultiChain`]
    /// reasoning, for rates: a rate is in atomic units of one asset, so across networks whose
    /// assets have different decimals one rate would mean different prices.
    ///
    /// [`CostPlusMultiChain`]: PricingConfigError::CostPlusMultiChain
    ///
    /// Refused whatever the array's length: `OBOLUS_ACCEPTS` is the multi-chain configuration, and
    /// a single chain is configured with the single-chain variables instead.
    #[error(
        "OBOLUS_PRICING is \"token\" and OBOLUS_ACCEPTS is set. OBOLUS_ACCEPTS is the multi-chain \
         configuration, and token pricing supports a single chain only: a token rate is in atomic \
         units of one asset, so across networks whose assets have different decimals one rate \
         would mean different prices. Configure the one chain with OBOLUS_NETWORK / OBOLUS_ASSET / \
         OBOLUS_PAY_TO / OBOLUS_EXTRA instead of OBOLUS_ACCEPTS, or unset OBOLUS_PRICING to \
         advertise each entry's own amount."
    )]
    TokenMultiChain,

    /// `token` is selected alongside an explicitly configured `OBOLUS_PRICE`, which would sit inert:
    /// the amount comes from the rates. The [`InertPrice`] rule, for rates.
    ///
    /// [`InertPrice`]: PricingConfigError::InertPrice
    #[error(
        "OBOLUS_PRICING is \"token\", which sets every amount from the requested model's token \
         rates, but OBOLUS_PRICE is also set and would be silently ignored. Remove OBOLUS_PRICE, or \
         unset OBOLUS_PRICING to charge that amount instead."
    )]
    TokenInertPrice,

    /// Cost-plus's parameters are set, but `cost-plus` is not selected — so they would sit inert. The
    /// `OBOLUS_TOKEN_ISSUER`-without-a-key shape: configuration that cannot take effect refuses
    /// rather than being dropped. Under `token` too: rates are the client's price, so there is no
    /// cost to mark up and no margin to add.
    #[error(
        "{vars} configure cost-plus pricing, but OBOLUS_PRICING is not \"cost-plus\", so they would \
         be silently ignored. Set OBOLUS_PRICING=cost-plus to use them, or unset them."
    )]
    OrphanedParams { vars: String },

    /// `cost-plus` is selected but one or more backends declare no cost. The rate marks up each
    /// backend's own declared cost; a backend without one cannot be priced, and guessing a cost is
    /// the fail-open the boot refusals exist to prevent. Names the backends so the operator knows
    /// which to fix. A cross-source refusal (the registry plus the rate), so it lives in
    /// [`require_backend_costs`], not [`select_pricing`].
    #[error(
        "OBOLUS_PRICING is \"cost-plus\" but these backends declare no cost: {ids}. Cost-plus marks \
         up each backend's declared cost, so every backend needs one — set OBOLUS_UPSTREAM_COST for \
         the single-backend setup, or a per-entry \"cost\" in OBOLUS_BACKENDS_FILE."
    )]
    MissingBackendCost { ids: String },

    /// A backend declares a `cost`, but `cost-plus` is not selected — so the cost would sit inert,
    /// the same silently-ignored-config surprise `OrphanedParams` guards for `OBOLUS_UPSTREAM_COST`.
    /// Names the backends so the operator knows which entries to fix.
    #[error(
        "these backends declare a cost: {ids}, but OBOLUS_PRICING is not \"cost-plus\", so the cost \
         would be silently ignored. Set OBOLUS_PRICING=cost-plus to use it, or remove the cost."
    )]
    InertBackendCost { ids: String },

    /// A backend declares token rates, from the backends file or `OBOLUS_MODEL_RATES`, but `token`
    /// is not selected, so they would sit inert. Raised by [`require_backend_rates`].
    #[error(
        "these backends declare token rates: {ids}. The rates are valid, but they take effect \
         only under token pricing, and OBOLUS_PRICING is not \"token\", so they would be silently \
         ignored. Set OBOLUS_PRICING=token to price by them, or remove \"rates\" from \
         OBOLUS_BACKENDS_FILE or unset OBOLUS_MODEL_RATES."
    )]
    InertRates { ids: String },

    /// `token` is selected but one or more backends declare no rates. A backend without rates
    /// could serve no paid request, every one refused as unpriced, so it is refused at boot, as a
    /// costless backend is under cost-plus. Raised by [`require_backend_rates`].
    #[error(
        "OBOLUS_PRICING is \"token\" but these backends declare no token rates: {ids}. Token \
         pricing quotes each request from its model's rates, so a backend without any could serve \
         no paid request — set OBOLUS_MODEL_RATES for the single-backend setup, or a per-entry \
         \"rates\" in OBOLUS_BACKENDS_FILE."
    )]
    UnratedBackends { ids: String },
}

/// Turn the pricing environment into a [`PricingChoice`], or refuse.
///
/// `get` returns a variable's value if it is set (`main` passes `|k| std::env::var(k).ok()`).
/// Taking it as an argument keeps every refusal testable without mutating process-global
/// environment state, exactly as [`superseded_single_chain_vars`] does for the supersession check.
///
/// Presence, not just value, is load-bearing here. `OBOLUS_PRICE` has a default (`"1000"`), so the
/// inert-amount refusal keys on whether it was *explicitly set* — an operator who never set it must
/// not be refused on a default they do not know exists. And `OBOLUS_ACCEPTS` / `OBOLUS_PRICE` are
/// mutually exclusive by the time `main` calls this (the requirements block above refuses both at
/// once), so at most one inert-amount refusal can fire in the running binary; checking both keeps
/// this function correct in isolation.
pub fn select_pricing<F: Fn(&str) -> Option<String>>(
    get: F,
) -> Result<PricingChoice, PricingConfigError> {
    // The orphaned-parameter refusal, shared by every rate but cost-plus: cost-plus's parameters
    // set without cost-plus selected would sit inert.
    let unorphaned = |get: &F, choice: PricingChoice| -> Result<PricingChoice, PricingConfigError> {
        let orphaned: Vec<&str> = [UPSTREAM_COST_VAR, MARGIN_BPS_VAR]
            .into_iter()
            .filter(|&k| get(k).is_some())
            .collect();
        if orphaned.is_empty() {
            Ok(choice)
        } else {
            Err(PricingConfigError::OrphanedParams { vars: orphaned.join(", ") })
        }
    };

    match get(PRICING_VAR) {
        None => unorphaned(&get, PricingChoice::Static),
        Some(raw) => match raw.trim() {
            "static" => unorphaned(&get, PricingChoice::Static),
            "token" => {
                // The combination refusals first, in cost-plus's order and for its reasons: a
                // rate is in one asset's atomic units, and the amount comes from the rates.
                if get("OBOLUS_ACCEPTS").is_some() {
                    return Err(PricingConfigError::TokenMultiChain);
                }
                if get("OBOLUS_PRICE").is_some() {
                    return Err(PricingConfigError::TokenInertPrice);
                }
                // Rates are the client's price: no cost under them and no margin on top.
                unorphaned(&get, PricingChoice::Token)
            }
            "cost-plus" => {
                // Combination refusals before parameter parsing: a wrong pairing is a more
                // fundamental misconfiguration than a malformed parameter, and naming it first is
                // what an operator has to fix first.
                if get("OBOLUS_ACCEPTS").is_some() {
                    return Err(PricingConfigError::CostPlusMultiChain);
                }
                if get("OBOLUS_PRICE").is_some() {
                    return Err(PricingConfigError::InertPrice);
                }
                // The single-backend cost. Optional here: with a backends file the cost is declared
                // per entry instead (and OBOLUS_UPSTREAM_COST is refused alongside the file, in
                // `main`), so its absence is not a refusal — a backend that ends up with no cost is
                // caught by `require_backend_costs`, which names it. When present it is validated the
                // way the single-backend amount is, by `parse_atomic_amount`, the value kept because
                // the cost is computed with, not advertised verbatim. Zero is a valid atomic amount
                // yet refused; see `ZeroCost`.
                let upstream_cost = match get(UPSTREAM_COST_VAR) {
                    None => None,
                    Some(raw) => match parse_atomic_amount(&raw) {
                        Some(0) => return Err(PricingConfigError::ZeroCost),
                        Some(cost) => Some(cost),
                        None => return Err(PricingConfigError::BadCost { value: raw }),
                    },
                };
                let margin_bps = match get(MARGIN_BPS_VAR) {
                    None => {
                        return Err(PricingConfigError::MissingParam {
                            var: MARGIN_BPS_VAR,
                            detail: "the margin to add, in basis points (10000 = 100%)",
                        })
                    }
                    Some(raw) => match raw.parse::<u32>() {
                        Ok(bps) => bps,
                        Err(_) => return Err(PricingConfigError::BadMargin { value: raw }),
                    },
                };
                Ok(PricingChoice::CostPlus { margin_bps, upstream_cost })
            }
            _ => Err(PricingConfigError::UnknownRate { value: raw }),
        },
    }
}

/// The cross-source coverage check: does the selected rate agree with what the backends declare?
///
/// [`select_pricing`] sees only the environment; [`crate::backends::load_backends`] sees only the
/// backends file. Whether *every* backend has the cost cost-plus needs — or whether a backend
/// declares a cost no selected rate would read — is a fact about both at once, so it is checked
/// here, once `main` has both in hand and before it prints the banner or arms the gateway.
///
/// Two symmetric refusals, both instances of the same rule the boot path holds throughout:
/// configuration that cannot take effect refuses rather than being silently dropped.
/// - cost-plus with a costless backend → [`PricingConfigError::MissingBackendCost`]: the rate marks
///   up each backend's own cost, and guessing one for the backend that lacks it is the fail-open
///   these refusals exist to prevent.
/// - a backend cost with any non-cost-plus rate → [`PricingConfigError::InertBackendCost`]: the cost
///   would sit unread, the `OrphanedParams` surprise arriving through the backends file.
///
/// Each refusal names the offending backends by id so an operator can find the entries to fix.
pub fn require_backend_costs(
    backends: &Backends,
    pricing: PricingChoice,
) -> Result<(), PricingConfigError> {
    let named = |select: fn(&crate::backends::Backend) -> bool| named_backends(backends, select);
    match pricing {
        PricingChoice::CostPlus { .. } => {
            let missing = named(|b| b.cost.is_none());
            if missing.is_empty() {
                Ok(())
            } else {
                Err(PricingConfigError::MissingBackendCost { ids: missing })
            }
        }
        // Under token pricing the rates are the client's price, so a cost would sit unread too.
        PricingChoice::Static | PricingChoice::Token => {
            let inert = named(|b| b.cost.is_some());
            if inert.is_empty() {
                Ok(())
            } else {
                Err(PricingConfigError::InertBackendCost { ids: inert })
            }
        }
    }
}

/// The ids of the backends `select` picks, each quoted and escaped, comma-separated; empty when it
/// picks none. An id is operator text, and the refusals that carry these print before the posture
/// lines, so a newline in one could otherwise write a startup line of its own (#16).
fn named_backends(backends: &Backends, select: fn(&crate::backends::Backend) -> bool) -> String {
    backends
        .backends()
        .iter()
        .filter(|b| select(b))
        .map(|b| legible(&b.id))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The rates twin of [`require_backend_costs`]: does the selected rate agree with the token rates
/// the backends declare?
///
/// Rates are validated where they are declared — per entry in
/// [`crate::backends::load_backends`], or by [`select_model_rates`] for the single backend — so a
/// malformed one has already been refused, with its specific defect, before this runs. Two
/// refusals are left, the same pair cost-plus has for costs:
/// - token pricing with a backend that declares no rates → [`PricingConfigError::UnratedBackends`]:
///   that backend could serve no paid request. This covers "no rates at all" too.
/// - rates under any other rate → [`PricingConfigError::InertRates`]: nothing would read them.
///
/// A backend that rates some of its models but not others is not refused here: a request for an
/// unrated model is refused before payment instead, with a 400 naming it (see
/// [`crate::gateway`]).
pub fn require_backend_rates(
    backends: &Backends,
    pricing: PricingChoice,
) -> Result<(), PricingConfigError> {
    match pricing {
        PricingChoice::Token => {
            let unrated = named_backends(backends, |b| b.rates.is_empty());
            if unrated.is_empty() {
                Ok(())
            } else {
                Err(PricingConfigError::UnratedBackends { ids: unrated })
            }
        }
        PricingChoice::Static | PricingChoice::CostPlus { .. } => {
            let rated = named_backends(backends, |b| !b.rates.is_empty());
            if rated.is_empty() {
                Ok(())
            } else {
                Err(PricingConfigError::InertRates { ids: rated })
            }
        }
    }
}

/// The single backend's token rates, as a JSON object: the env twin of a per-entry `"rates"` in
/// `OBOLUS_BACKENDS_FILE`, attached to the sole backend the way `OBOLUS_UPSTREAM_COST` is.
pub const MODEL_RATES_VAR: &str = "OBOLUS_MODEL_RATES";

/// Why `OBOLUS_MODEL_RATES` could not be read. Each is a boot refusal.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ModelRatesConfigError {
    /// Set alongside a backends file, where each entry declares its own rates, so the variable
    /// would sit inert. The rates twin of the `OBOLUS_UPSTREAM_COST` refusal in `main`.
    #[error(
        "OBOLUS_BACKENDS_FILE and OBOLUS_MODEL_RATES are both set. OBOLUS_MODEL_RATES is the \
         single-backend rates; with a config file each backend declares its own per-entry \
         \"rates\", so the variable would sit inert. Set the rates per entry in the file, or unset \
         OBOLUS_MODEL_RATES."
    )]
    AlongsideBackendsFile,

    /// Set but empty: an unexpanded `${VAR}` or an `EnvironmentFile` line ending in `=`.
    #[error(
        "OBOLUS_MODEL_RATES is set but empty: it reached this process carrying nothing — an \
         unexpanded ${{VAR}} or an EnvironmentFile line ending in `=`. Unset it, or give it a JSON \
         object of {{\"<model>\": {{\"input\": \"<atomic>\", \"output\": \"<atomic>\"}}}} rates."
    )]
    Empty,

    /// Not valid Unicode. `std::env::var` reports this as an error, which read carelessly is
    /// indistinguishable from unset — that is, silently ignored.
    #[error("OBOLUS_MODEL_RATES is not valid UTF-8; it must be a JSON object")]
    NotUnicode,

    /// The value does not validate. The defect names the model and field.
    #[error("OBOLUS_MODEL_RATES: {0}")]
    Bad(RateDefect),
}

/// Read `OBOLUS_MODEL_RATES` for the single backend, or refuse. `None` when unset.
///
/// `get` is `std::env::var` in `main`, injected so each refusal is testable without mutating
/// process environment. A catch-all backend has no `models` list, so a rate for any model name is
/// accepted; the remaining rules are those of a per-entry `"rates"`
/// ([`crate::backends::parse_rates_json`]). Presence of `OBOLUS_BACKENDS_FILE` is read with
/// `is_ok`, the same test `main` uses to choose the file path.
pub fn select_model_rates<F: Fn(&str) -> Result<String, std::env::VarError>>(
    get: F,
) -> Result<Option<ModelRates>, ModelRatesConfigError> {
    let raw = match get(MODEL_RATES_VAR) {
        Err(std::env::VarError::NotPresent) => return Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => return Err(ModelRatesConfigError::NotUnicode),
        Ok(raw) => raw,
    };
    if get("OBOLUS_BACKENDS_FILE").is_ok() {
        return Err(ModelRatesConfigError::AlongsideBackendsFile);
    }
    if raw.trim().is_empty() {
        return Err(ModelRatesConfigError::Empty);
    }
    parse_rates_json(&raw, &[]).map(Some).map_err(ModelRatesConfigError::Bad)
}

/// A promotional discount an operator configured, ready for `main` to wrap the base determiner with.
/// A plain data value like [`PricingChoice`]: the [`crate::pricing::Promotional`] determiner is
/// built from it in `main`, so this parse and its refusals are unit-testable without a gateway.
///
/// A promotion is a *modifier* on whichever rate [`PricingChoice`] selected, not a rate of its own —
/// it discounts a percentage off that rate during a window — so it is parsed separately here and
/// carries no `PricingChoice`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PromoConfig {
    /// Basis points off the base rate during the window (2500 = 25% off). Always in `1..10000`: a
    /// zero discount and a 100%-or-more discount are both refused (see [`PromoConfigError`]).
    pub discount_bps: u32,
    /// When the window opens, Unix seconds, inclusive.
    pub start: u64,
    /// When the window closes, Unix seconds, exclusive. Always strictly after `start` and after the
    /// boot instant.
    pub end: u64,
}

/// Why a promotional configuration could not be turned into a [`PromoConfig`]. Each is a boot
/// refusal, the same posture the pricing door holds: a gateway that advertised a promotional window
/// it would not honour — or one that discounts nothing, or everything — is worse than one that will
/// not start.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PromoConfigError {
    /// Some of the three promo variables are set and some are not. A promotion needs all three (a
    /// discount and both window bounds); a partial set cannot describe one, and dropping the partial
    /// config silently is the surprise the pricing door's `OrphanedParams` also guards against.
    #[error(
        "a promotional discount needs all of OBOLUS_PROMO_DISCOUNT_BPS, OBOLUS_PROMO_START and \
         OBOLUS_PROMO_END; set: {present}; missing: {missing}. Set all three to run a promotion, or \
         unset the rest."
    )]
    Incomplete { present: String, missing: String },

    /// The discount is not a whole number of basis points.
    #[error(
        "OBOLUS_PROMO_DISCOUNT_BPS {value:?} is not a whole number of basis points \
         (2500 = 25% off, 250 = 2.5% off)."
    )]
    BadDiscount { value: String },

    /// The discount is zero. A promotion that discounts nothing quotes exactly the base rate, so it
    /// advertises a promotional window that changes no price — inert config, refused rather than
    /// dropped, the same rule as `OBOLUS_UPSTREAM_COST=0`.
    #[error(
        "OBOLUS_PROMO_DISCOUNT_BPS is 0: a promotion that discounts nothing is the base rate. Set \
         the basis points to discount (2500 = 25% off), or unset the promotional variables."
    )]
    ZeroDiscount,

    /// The discount is 100% or more. That makes the request free, and a free rate settles a
    /// zero-value authorization differently from a paid one; it is configured separately, not as a
    /// promotion, so this door only admits a discount that still leaves an amount to pay.
    #[error(
        "OBOLUS_PROMO_DISCOUNT_BPS is {value}: 10000 bps is 100% off, which makes the request free. \
         A free rate settles differently and is configured separately, not as a promotion. Set a \
         discount below 10000."
    )]
    DiscountTooLarge { value: u32 },

    /// A window bound is not a non-negative integer of Unix seconds.
    #[error("{var} {value:?} is not a Unix timestamp in whole seconds.")]
    BadTimestamp { var: &'static str, value: String },

    /// The window is empty or inverted: `start` is not strictly before `end`. A window that never
    /// opens cannot be a promotion.
    #[error(
        "OBOLUS_PROMO_START ({start}) is not before OBOLUS_PROMO_END ({end}): a promotional window \
         must open before it closes."
    )]
    EmptyWindow { start: u64, end: u64 },

    /// The window closed before boot. Its discount could never apply, yet the banner would advertise
    /// a promotion — the advertise-what-you-won't-charge trap the arming banner also refuses. A
    /// window still open, or one entirely in the future, is fine; only an already-closed one refuses.
    #[error(
        "OBOLUS_PROMO_END ({end}) is at or before now ({now}, Unix seconds): the promotional window \
         has already closed, so its discount could never apply. Set a window that has not ended, or \
         unset the promotional variables."
    )]
    AlreadyEnded { end: u64, now: u64 },
}

/// Turn the promotional environment into an optional [`PromoConfig`], or refuse.
///
/// `get` reads a variable's value as [`select_pricing`] does. `now_unix` is the boot instant in Unix
/// seconds, passed in rather than read here so every refusal — including the already-closed-window
/// one — is deterministically testable; `main` reads the wall clock once and passes it.
///
/// Returns `Ok(None)` when no promotional variable is set — the common case, no promotion. All three
/// set and valid returns `Ok(Some(_))`; anything between is a refusal.
pub fn select_promo<F: Fn(&str) -> Option<String>>(
    get: F,
    now_unix: u64,
) -> Result<Option<PromoConfig>, PromoConfigError> {
    let vars = [PROMO_DISCOUNT_BPS_VAR, PROMO_START_VAR, PROMO_END_VAR];
    let present: Vec<&str> = vars.into_iter().filter(|&k| get(k).is_some()).collect();
    if present.is_empty() {
        return Ok(None);
    }
    if present.len() < vars.len() {
        let missing: Vec<&str> = vars.into_iter().filter(|&k| get(k).is_none()).collect();
        return Err(PromoConfigError::Incomplete {
            present: present.join(", "),
            missing: missing.join(", "),
        });
    }

    // All three present. Parse without trimming, as the cost and margin parses do: a value with
    // stray whitespace is a malformed value, refused, not silently accepted.
    let discount_raw = get(PROMO_DISCOUNT_BPS_VAR).expect("present checked above");
    let discount_bps = match discount_raw.parse::<u32>() {
        Ok(bps) => bps,
        Err(_) => return Err(PromoConfigError::BadDiscount { value: discount_raw }),
    };
    if discount_bps == 0 {
        return Err(PromoConfigError::ZeroDiscount);
    }
    if discount_bps >= 10_000 {
        return Err(PromoConfigError::DiscountTooLarge { value: discount_bps });
    }

    let parse_ts = |var: &'static str| -> Result<u64, PromoConfigError> {
        let raw = get(var).expect("present checked above");
        raw.parse::<u64>().map_err(|_| PromoConfigError::BadTimestamp { var, value: raw })
    };
    let start = parse_ts(PROMO_START_VAR)?;
    let end = parse_ts(PROMO_END_VAR)?;
    if start >= end {
        return Err(PromoConfigError::EmptyWindow { start, end });
    }
    if end <= now_unix {
        return Err(PromoConfigError::AlreadyEnded { end, now: now_unix });
    }
    Ok(Some(PromoConfig { discount_bps, start, end }))
}

/// Where request telemetry goes: `stdout` (the default) or `off`. See `docs/telemetry.md`.
pub const TELEMETRY_VAR: &str = "OBOLUS_TELEMETRY";

/// The telemetry sink an operator selected. Plain data, like [`PricingChoice`], so the door's
/// refusals are testable without starting a writer thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TelemetryChoice {
    /// One JSON line per request on stdout ([`crate::telemetry::LineSink`]).
    Stdout,
    /// No telemetry ([`crate::telemetry::NoTelemetry`]).
    Off,
}

/// Why the telemetry selection was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TelemetryConfigError {
    #[error("OBOLUS_TELEMETRY={value:?} is not a telemetry sink; use \"stdout\" or \"off\"")]
    Unknown { value: String },
}

/// Select the telemetry sink. Unset is `stdout`: an operator running this for money should see
/// revenue against cost without having to ask for it. An unrecognised value is refused rather than
/// read as either default — a typo of `off` must not leave telemetry on, nor one of `stdout` turn it
/// off.
pub fn select_telemetry<F: Fn(&str) -> Option<String>>(
    get: F,
) -> Result<TelemetryChoice, TelemetryConfigError> {
    match get(TELEMETRY_VAR) {
        None => Ok(TelemetryChoice::Stdout),
        Some(raw) => match raw.trim() {
            "stdout" => Ok(TelemetryChoice::Stdout),
            "off" => Ok(TelemetryChoice::Off),
            _ => Err(TelemetryConfigError::Unknown { value: raw }),
        },
    }
}

/// The most output tokens a paid request may ask for: an upper bound on its `max_tokens` (#31).
/// Unset is [`DEFAULT_MAX_OUTPUT_TOKENS`].
pub const MAX_OUTPUT_TOKENS_VAR: &str = "OBOLUS_MAX_OUTPUT_TOKENS";

/// Why the output cap was refused. Each is a boot refusal: a cap that arrived as nothing, or as
/// something that is not a count of tokens, must not quietly become the default.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OutputCapConfigError {
    /// Set to an empty or whitespace-only value — an unexpanded `${VAR}`, or an `EnvironmentFile`
    /// line ending in `=`.
    #[error(
        "OBOLUS_MAX_OUTPUT_TOKENS is set but empty, so it reached this process carrying nothing. \
         Unset it to take the default ({default}), or set it to the most output tokens a paid \
         request may ask for in max_tokens.",
        default = DEFAULT_MAX_OUTPUT_TOKENS
    )]
    Empty,
    /// Zero. A cap of 0 tokens would refuse every paid request that asks for any output at all.
    #[error(
        "OBOLUS_MAX_OUTPUT_TOKENS must be greater than 0: it is the most output tokens a paid \
         request may ask for in max_tokens, and a cap of 0 sells no output."
    )]
    Zero,
    /// Not a whole number.
    #[error(
        "OBOLUS_MAX_OUTPUT_TOKENS {value:?} is not a positive whole number of tokens (no sign, \
         decimals, separators, or exponent)."
    )]
    NotANumber { value: String },
}

/// Read the output cap. Unset is [`DEFAULT_MAX_OUTPUT_TOKENS`]; set-but-empty, zero, and anything
/// that is not a whole number are refused rather than read as the default. `get` is injected as in
/// [`select_telemetry`].
pub fn select_max_output_tokens<F: Fn(&str) -> Option<String>>(
    get: F,
) -> Result<NonZeroU64, OutputCapConfigError> {
    let Some(raw) = get(MAX_OUTPUT_TOKENS_VAR) else {
        return Ok(DEFAULT_MAX_OUTPUT_TOKENS);
    };
    let value = raw.trim();
    if value.is_empty() {
        return Err(OutputCapConfigError::Empty);
    }
    // Digits only: `u64::from_str` would also take a leading `+`.
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(OutputCapConfigError::NotANumber { value: raw });
    }
    match value.parse::<u64>() {
        Ok(n) => NonZeroU64::new(n).ok_or(OutputCapConfigError::Zero),
        Err(_) => Err(OutputCapConfigError::NotANumber { value: raw }),
    }
}

/// The free text a challenge's `resource.description` carries.
pub const DESCRIPTION_VAR: &str = "OBOLUS_DESCRIPTION";

/// Set to `1` to leave `resource.description` out of every challenge (#115).
pub const OMIT_DESCRIPTION_VAR: &str = "OBOLUS_OMIT_DESCRIPTION";

/// Why the challenge description was refused. Each is a boot refusal.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DescriptionConfigError {
    /// `OBOLUS_DESCRIPTION` set to an empty or whitespace-only value. Most often a value that never
    /// arrived; sent as is it would be `"description": ""`, a state the spec does not name and a
    /// client may render as a blank label. So it is refused, and the way to send no description is
    /// named instead.
    #[error(
        "OBOLUS_DESCRIPTION is set but empty, so it reached this process carrying nothing. Unset it \
         to take the default ({default:?}), give it a value, or — to leave the description out of \
         the challenge — unset it and set OBOLUS_OMIT_DESCRIPTION=1."
    )]
    Empty { default: String },
    /// Both variables set: a description the operator wrote, and a request to send none.
    #[error(
        "OBOLUS_DESCRIPTION and OBOLUS_OMIT_DESCRIPTION are both set. One sets the challenge's \
         description and the other leaves it out, so one of them would sit inert. Keep whichever one \
         you meant."
    )]
    Conflict,
    /// `OBOLUS_OMIT_DESCRIPTION` set to anything but `1`. Refused rather than ignored, so a value
    /// such as `true` cannot silently leave the description in.
    #[error(
        "OBOLUS_OMIT_DESCRIPTION is {}; the only value it takes is 1. Set it to 1 to leave the \
         description out of the challenge, or unset it.",
        if .value.trim().is_empty() { "set but empty".to_string() } else { legible(.value) }
    )]
    NotOne { value: String },
}

/// Read the challenge description. `Some(text)` is sent as `resource.description`; `None` leaves it
/// out.
///
/// - `OBOLUS_OMIT_DESCRIPTION=1` (surrounding whitespace ignored) → `None`. Any other value is
///   refused.
/// - `OBOLUS_DESCRIPTION` set → its value, as written. Empty or whitespace-only is refused.
/// - Both set is refused, whatever their values.
/// - Neither set → `default`.
///
/// `get` is injected as in [`select_telemetry`].
pub fn select_description<F: Fn(&str) -> Option<String>>(
    get: F,
    default: &str,
) -> Result<Option<String>, DescriptionConfigError> {
    let omit = get(OMIT_DESCRIPTION_VAR);
    let description = get(DESCRIPTION_VAR);
    if omit.is_some() && description.is_some() {
        return Err(DescriptionConfigError::Conflict);
    }
    if let Some(value) = omit {
        return if value.trim() == "1" {
            Ok(None)
        } else {
            Err(DescriptionConfigError::NotOne { value })
        };
    }
    match description {
        None => Ok(Some(default.to_string())),
        Some(text) if text.trim().is_empty() => {
            Err(DescriptionConfigError::Empty { default: default.to_string() })
        }
        Some(text) => Ok(Some(text)),
    }
}

/// The prefix every variable either binary reads shares.
pub const ENV_PREFIX: &str = "OBOLUS_";

/// One or more `OBOLUS_*` variables are set to a value that is not valid UTF-8.
///
/// `std::env::var` reports such a value as an error, and most reads treat any error as "unset", so
/// without this check the variable would silently take its default: set, unreadable, and nothing
/// said (#128). Names every offender, rendered with [`legible`] since a name could itself carry
/// anything.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
#[error(
    "{} set but not valid UTF-8, so it cannot be read: {}. Every OBOLUS_* value is text, and one \
     that cannot be read is refused rather than taken as unset. Fix the value, or unset it.",
    if .names.len() == 1 { "this variable is" } else { "these variables are" },
    .names.iter().map(|n| legible(n)).collect::<Vec<_>>().join(", ")
)]
pub struct NonUtf8Vars {
    /// The offending names, sorted so the refusal reads the same on every run.
    pub names: Vec<String>,
}

/// Refuse any [`ENV_PREFIX`] variable whose value is not valid UTF-8, given the process
/// environment as `std::env::vars_os` yields it. Both binaries call this before anything else reads
/// the environment, so it covers every read at once, those written later included, rather than
/// relying on each one to tell "unset" from "unreadable".
pub fn refuse_non_utf8_vars(
    vars: impl IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
) -> Result<(), NonUtf8Vars> {
    let mut names: Vec<String> = vars
        .into_iter()
        .filter(|(name, value)| {
            name.to_string_lossy().starts_with(ENV_PREFIX) && value.to_str().is_none()
        })
        .map(|(name, _)| name.to_string_lossy().into_owned())
        .collect();
    if names.is_empty() {
        return Ok(());
    }
    names.sort();
    Err(NonUtf8Vars { names })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    fn os(bytes: &[u8]) -> std::ffi::OsString {
        use std::os::unix::ffi::OsStrExt;
        std::ffi::OsStr::from_bytes(bytes).to_os_string()
    }

    #[cfg(unix)]
    #[test]
    fn a_non_utf8_obolus_value_is_refused_by_name() {
        let vars = vec![
            (os(b"OBOLUS_DESCRIPTION"), os(b"caf\xe9")),
            (os(b"OBOLUS_BACKENDS_FILE"), os(b"/etc/\xffbackends.json")),
            (os(b"OBOLUS_NETWORK"), os(b"eip155:84532")),
            (os(b"HOME"), os(b"/home/\xff")),
        ];
        let err = refuse_non_utf8_vars(vars).unwrap_err();
        assert_eq!(err.names, vec!["OBOLUS_BACKENDS_FILE", "OBOLUS_DESCRIPTION"]);
        let message = err.to_string();
        assert!(message.starts_with("these variables are set but not valid UTF-8"), "{message}");
        assert!(message.contains(r#""OBOLUS_BACKENDS_FILE", "OBOLUS_DESCRIPTION""#), "{message}");
    }

    #[cfg(unix)]
    #[test]
    fn readable_values_and_other_prefixes_pass() {
        let vars = vec![
            (os(b"OBOLUS_NETWORK"), os(b"eip155:84532")),
            (os(b"OBOLUS_DESCRIPTION"), os("café".as_bytes())),
            (os(b"HOME"), os(b"/home/\xff")),
        ];
        assert_eq!(refuse_non_utf8_vars(vars), Ok(()));
    }

    #[cfg(unix)]
    #[test]
    fn one_offender_reads_in_the_singular() {
        let err = refuse_non_utf8_vars(vec![(os(b"OBOLUS_ADDR"), os(b"\xff"))]).unwrap_err();
        assert!(err.to_string().starts_with(r#"this variable is set but not valid UTF-8, so it cannot be read: "OBOLUS_ADDR"."#), "{err}");
    }

    fn cap_env(value: Option<&str>) -> impl Fn(&str) -> Option<String> + '_ {
        move |key| (key == MAX_OUTPUT_TOKENS_VAR).then(|| value.map(str::to_string)).flatten()
    }

    #[test]
    fn an_unset_output_cap_is_4096() {
        assert_eq!(select_max_output_tokens(cap_env(None)).map(NonZeroU64::get), Ok(4096));
    }

    #[test]
    fn an_output_cap_can_be_set() {
        assert_eq!(select_max_output_tokens(cap_env(Some("8"))).map(NonZeroU64::get), Ok(8));
        assert_eq!(select_max_output_tokens(cap_env(Some(" 100 "))).map(NonZeroU64::get), Ok(100));
    }

    #[test]
    fn an_output_cap_of_zero_junk_or_nothing_is_refused() {
        assert_eq!(select_max_output_tokens(cap_env(Some("0"))), Err(OutputCapConfigError::Zero));
        assert_eq!(select_max_output_tokens(cap_env(Some("000"))), Err(OutputCapConfigError::Zero));
        for empty in ["", "   "] {
            let err = select_max_output_tokens(cap_env(Some(empty))).unwrap_err();
            assert_eq!(err, OutputCapConfigError::Empty);
            assert!(err.to_string().contains("set but empty"), "{err}");
        }
        for junk in ["abc", "-1", "+5", "1.5", "1e3", "4_096", "18446744073709551616"] {
            let err = select_max_output_tokens(cap_env(Some(junk))).unwrap_err();
            assert_eq!(err, OutputCapConfigError::NotANumber { value: junk.to_string() }, "{junk}");
            assert!(err.to_string().contains(MAX_OUTPUT_TOKENS_VAR), "{err}");
        }
    }

    fn description_env<'a>(
        description: Option<&'a str>,
        omit: Option<&'a str>,
    ) -> impl Fn(&str) -> Option<String> + 'a {
        move |key| match key {
            DESCRIPTION_VAR => description.map(str::to_string),
            OMIT_DESCRIPTION_VAR => omit.map(str::to_string),
            _ => None,
        }
    }

    const DEFAULT_DESCRIPTION: &str = "One inference request";

    #[test]
    fn an_unset_description_is_the_default() {
        assert_eq!(
            select_description(description_env(None, None), DEFAULT_DESCRIPTION),
            Ok(Some(DEFAULT_DESCRIPTION.to_string()))
        );
    }

    #[test]
    fn a_description_is_sent_as_written() {
        assert_eq!(
            select_description(description_env(Some(" GPU minute "), None), DEFAULT_DESCRIPTION),
            Ok(Some(" GPU minute ".to_string()))
        );
    }

    #[test]
    fn the_omit_flag_leaves_the_description_out() {
        for one in ["1", " 1 ", "1\r"] {
            assert_eq!(
                select_description(description_env(None, Some(one)), DEFAULT_DESCRIPTION),
                Ok(None),
                "{one:?}"
            );
        }
    }

    #[test]
    fn an_empty_description_is_refused_and_names_the_omit_flag() {
        for empty in ["", "  "] {
            let err = select_description(description_env(Some(empty), None), DEFAULT_DESCRIPTION)
                .unwrap_err();
            assert_eq!(err, DescriptionConfigError::Empty { default: DEFAULT_DESCRIPTION.into() });
            let message = err.to_string();
            assert!(message.contains("OBOLUS_DESCRIPTION is set but empty"), "{message}");
            assert!(message.contains("OBOLUS_OMIT_DESCRIPTION=1"), "{message}");
        }
    }

    #[test]
    fn the_omit_flag_and_a_description_together_are_refused() {
        // On presence, whatever either holds: an empty description alongside the flag is still two
        // variables set, one of which would sit inert.
        for (description, omit) in [("GPU minute", "1"), ("", "1"), ("GPU minute", "0")] {
            assert_eq!(
                select_description(description_env(Some(description), Some(omit)), DEFAULT_DESCRIPTION),
                Err(DescriptionConfigError::Conflict),
                "{description:?} {omit:?}"
            );
        }
    }

    #[test]
    fn the_omit_flag_takes_only_one() {
        for other in ["0", "true", "yes", "11", ""] {
            let err = select_description(description_env(None, Some(other)), DEFAULT_DESCRIPTION)
                .unwrap_err();
            assert_eq!(err, DescriptionConfigError::NotOne { value: other.to_string() });
            assert!(err.to_string().contains("OBOLUS_OMIT_DESCRIPTION"), "{err}");
        }
        let empty = select_description(description_env(None, Some(" ")), DEFAULT_DESCRIPTION);
        assert!(empty.unwrap_err().to_string().contains("set but empty"));
    }

    #[test]
    fn an_omitted_description_is_absent_from_the_resource() {
        let shared = SharedOffer {
            resource: "http://127.0.0.1/x".to_string(),
            description: None,
            max_timeout_seconds: 60,
        };
        let wire = serde_json::to_string(&shared.resource_info()).unwrap();
        assert_eq!(wire, r#"{"url":"http://127.0.0.1/x","mimeType":"application/json"}"#);
    }

    fn telemetry_env(value: Option<&str>) -> impl Fn(&str) -> Option<String> + '_ {
        move |key| (key == TELEMETRY_VAR).then(|| value.map(str::to_string)).flatten()
    }

    #[test]
    fn unset_telemetry_is_stdout() {
        assert_eq!(select_telemetry(telemetry_env(None)), Ok(TelemetryChoice::Stdout));
    }

    #[test]
    fn telemetry_can_be_selected_or_switched_off() {
        assert_eq!(select_telemetry(telemetry_env(Some("stdout"))), Ok(TelemetryChoice::Stdout));
        assert_eq!(select_telemetry(telemetry_env(Some("off"))), Ok(TelemetryChoice::Off));
    }

    #[test]
    fn an_unknown_telemetry_value_is_refused_naming_it() {
        let err = select_telemetry(telemetry_env(Some("of"))).unwrap_err();
        assert_eq!(err, TelemetryConfigError::Unknown { value: "of".to_string() });
        assert!(err.to_string().contains("\"of\""), "{err}");
    }

    fn shared() -> SharedOffer {
        SharedOffer {
            resource: "http://127.0.0.1:8403/v1/chat/completions".to_string(),
            description: Some("One inference request".to_string()),
            max_timeout_seconds: 60,
        }
    }

    #[test]
    fn parses_a_multi_chain_array_folding_in_the_shared_fields() {
        let raw = r#"[
            {"network":"test-net-a","asset":"0xAAA","payTo":"0xPAYA","amount":"1000"},
            {"network":"test-net-b","asset":"0xBBB","payTo":"0xPAYB","amount":"2000"}
        ]"#;
        let options: Vec<PaymentRequirements> =
            parse_accepts(raw, &shared()).unwrap().into_iter().map(OperatorOffer::into_wire).collect();
        assert_eq!(options.len(), 2);

        assert_eq!(options[0].network, "test-net-a");
        assert_eq!(options[0].asset, "0xAAA");
        assert_eq!(options[0].pay_to, "0xPAYA");
        assert_eq!(options[0].amount, "1000");
        assert_eq!(options[1].network, "test-net-b");
        assert_eq!(options[1].amount, "2000");

        // The shared per-option field is folded onto every option, and nothing else is invented.
        for o in &options {
            assert_eq!(o.scheme, SCHEME_EXACT);
            assert_eq!(o.max_timeout_seconds, 60);
            assert_eq!(o.extra, None, "no extra unless the entry gives one");
        }
    }

    /// The one boundary: what the operator wrote is what goes on the wire, byte for byte, however
    /// it would print. The server-level pin of the same thing is in `tests/server_arming.rs`.
    #[test]
    fn an_offer_reaches_the_wire_exactly_as_configured() {
        let edged = |value: &str| format!(" {value}\u{2028}\u{202E} ");
        let (network, asset, pay_to, name) =
            (edged("test-net-a"), edged("0xAAA"), edged("0xPAYA"), edged("TOKEN"));
        let offer = validated_option(
            OperatorText::new(network.clone()),
            OperatorText::new(asset.clone()),
            OperatorText::new(pay_to.clone()),
            "1000",
            Some(serde_json::json!({ "name": name }).as_object().unwrap().clone()),
            &shared(),
        )
        .unwrap();
        assert_eq!(
            offer.into_wire(),
            PaymentRequirements {
                scheme: SCHEME_EXACT.to_string(),
                network,
                amount: "1000".to_string(),
                asset,
                pay_to,
                max_timeout_seconds: 60,
                extra: Some(serde_json::json!({ "name": name })),
            }
        );
    }

    #[test]
    fn the_resource_is_stated_once_from_the_shared_fields() {
        let resource = shared().resource_info();
        assert_eq!(resource.url, shared().resource);
        assert_eq!(resource.description.as_deref(), Some("One inference request"));
        assert_eq!(resource.mime_type.as_deref(), Some("application/json"));
    }

    #[test]
    fn an_entry_extra_is_advertised_as_given() {
        let raw = r#"[{"network":"test-net-a","asset":"0xAAA","payTo":"0xPAYA","amount":"1000",
                       "extra":{"name":"USDC","version":"2","nested":{"k":[1,2]}}}]"#;
        let option = parse_accepts(raw, &shared()).unwrap().remove(0).into_wire();
        assert_eq!(
            option.extra,
            Some(serde_json::json!({ "name": "USDC", "version": "2", "nested": { "k": [1, 2] } }))
        );
    }

    #[test]
    fn an_extra_that_is_not_an_object_is_rejected() {
        // `null` is not in the list: it reads as an absent `extra`, which is what it says.
        for extra in [r#""USDC""#, "[1]", "7", "true"] {
            let raw = format!(
                r#"[{{"network":"n","asset":"a","payTo":"p","amount":"1","extra":{extra}}}]"#
            );
            let err = parse_accepts(&raw, &shared()).unwrap_err();
            assert!(matches!(err, ConfigError::Malformed(_)), "extra {extra}: got {err:?}");
        }
    }

    #[test]
    fn the_v1_amount_key_is_refused_naming_its_replacement() {
        // A configuration written for x402 v1. Refused, not read: the message has to say what the
        // key is called now, which serde's unknown-field error would not.
        for raw in [
            r#"[{"network":"test-net-a","asset":"a","payTo":"p","maxAmountRequired":"1000"}]"#,
            r#"[{"network":"test-net-a","asset":"a","payTo":"p","amount":"1","maxAmountRequired":"1"}]"#,
        ] {
            let err = parse_accepts(raw, &shared()).unwrap_err();
            assert_eq!(err, ConfigError::V1AmountKey { network: OperatorText::new("test-net-a") }, "{raw}");
            let message = err.to_string();
            assert!(message.contains("\"amount\""), "must name the new key: {message}");
            assert!(message.contains("test-net-a"), "must name the entry: {message}");
        }
    }

    #[test]
    fn an_entry_without_an_amount_is_rejected_naming_it() {
        let raw = r#"[{"network":"test-net-a","asset":"a","payTo":"p"}]"#;
        let err = parse_accepts(raw, &shared()).unwrap_err();
        assert_eq!(err, ConfigError::MissingAmount { network: OperatorText::new("test-net-a") });
    }

    #[test]
    fn an_empty_array_is_rejected() {
        assert_eq!(parse_accepts("[]", &shared()), Err(ConfigError::Empty));
    }

    #[test]
    fn a_bad_amount_is_rejected_and_names_the_offending_network() {
        // Reusing validate_atomic_amount means a float / sign / separator is caught here, at config
        // time, and the error points at WHICH entry so an operator can find it in a long array.
        let raw =
            r#"[{"network":"test-net-a","asset":"0xAAA","payTo":"0xPAYA","amount":"1.5"}]"#;
        let err = parse_accepts(raw, &shared()).unwrap_err();
        assert!(matches!(err, ConfigError::BadAmount { .. }), "got {err:?}");
        assert!(err.to_string().contains("test-net-a"), "must name the entry, got: {err}");
    }

    #[test]
    fn an_unknown_field_is_rejected_not_silently_dropped() {
        // deny_unknown_fields: a typo'd key ("payto") must fail, not vanish — otherwise the entry
        // would build a challenge with an empty/defaulted pay-to and quietly send money nowhere.
        let raw = r#"[{"network":"n","asset":"a","payto":"0xTYPO","amount":"1"}]"#;
        let err = parse_accepts(raw, &shared()).unwrap_err();
        assert!(matches!(err, ConfigError::Malformed(_)), "got {err:?}");
    }

    #[test]
    fn an_accepts_parse_error_cannot_start_a_line() {
        // serde names an unknown field verbatim, and a JSON key can carry `\n` and U+2028 as
        // escapes; unescaped, the key would write a startup line of its own.
        let raw = r#"[{"network":"n","asset":"a","payTo":"p","amount":"1","x\nobolus: forged\u2028line":1}]"#;
        let message = parse_accepts(raw, &shared()).unwrap_err().to_string();
        assert!(!message.contains('\n'), "a raw newline reached the message:\n{message}");
        assert!(!message.contains('\u{2028}'), "a raw U+2028 reached the message: {message}");
        assert!(message.contains(r"x\nobolus: forged\u{2028}line"), "the field must be named, escaped: {message}");
    }

    #[test]
    fn a_missing_field_is_rejected() {
        let raw = r#"[{"network":"n","asset":"a","amount":"1"}]"#; // no payTo
        let err = parse_accepts(raw, &shared()).unwrap_err();
        assert!(matches!(err, ConfigError::Malformed(_)), "got {err:?}");
    }

    #[test]
    fn a_json_object_that_is_not_an_array_is_rejected() {
        let err = parse_accepts(r#"{"network":"n"}"#, &shared()).unwrap_err();
        assert!(matches!(err, ConfigError::Malformed(_)), "got {err:?}");
    }

    #[test]
    fn an_empty_network_is_rejected() {
        // network is the match key: an empty one yields a gateway that starts fine and 402s every
        // request forever. Whitespace-only is the same trap, so it is rejected too.
        for bad in [
            r#"[{"network":"","asset":"0xAAA","payTo":"0xPAYA","amount":"1000"}]"#,
            r#"[{"network":"   ","asset":"0xAAA","payTo":"0xPAYA","amount":"1000"}]"#,
        ] {
            let err = parse_accepts(bad, &shared()).unwrap_err();
            assert!(matches!(err, ConfigError::EmptyNetwork), "got {err:?} for {bad}");
        }
    }

    #[test]
    fn an_empty_asset_or_pay_to_is_rejected_naming_the_field_and_network() {
        // Both are required, so a *missing* one is already Malformed; this is the present-but-""
        // case — an option that would advertise sending money nowhere. Caught at startup, named.
        let empty_asset =
            r#"[{"network":"test-net-a","asset":"","payTo":"0xPAYA","amount":"1000"}]"#;
        let err = parse_accepts(empty_asset, &shared()).unwrap_err();
        assert!(
            matches!(&err, ConfigError::EmptyField { field: EntryField::Asset, network } if network == "test-net-a"),
            "got {err:?}",
        );
        // The rendered text as well as the variant: `EntryField`'s `Display` is what puts the JSON
        // key into this message, and a wrong impl would leave the variant assertion above green
        // while telling the operator to fix a field name that is not in their array.
        assert!(err.to_string().contains("asset must not be empty"), "got {err}");

        let empty_pay_to =
            r#"[{"network":"test-net-a","asset":"0xAAA","payTo":"  ","amount":"1000"}]"#;
        let err = parse_accepts(empty_pay_to, &shared()).unwrap_err();
        assert!(
            matches!(&err, ConfigError::EmptyField { field: EntryField::PayTo, .. }),
            "got {err:?}"
        );
        assert!(err.to_string().contains("payTo must not be empty"), "got {err}");
    }

    /// An EVM `exact` entry, built through `parse_accepts` with the given `extra` JSON (or none).
    fn evm_entry(extra: Option<&str>) -> Result<Vec<OperatorOffer>, ConfigError> {
        let extra = extra.map(|e| format!(r#","extra":{e}"#)).unwrap_or_default();
        let raw = format!(
            r#"[{{"network":"eip155:84532","asset":"0xAAA","payTo":"0xPAYA","amount":"1000"{extra}}}]"#
        );
        parse_accepts(&raw, &shared())
    }

    #[test]
    fn an_evm_option_carrying_the_token_domain_is_accepted() {
        let options = evm_entry(Some(r#"{"name":"USDC","version":"2"}"#)).unwrap();
        assert_eq!(options[0].clone().into_wire().extra, Some(serde_json::json!({ "name": "USDC", "version": "2" })));
    }

    #[test]
    fn an_evm_option_without_the_token_domain_is_rejected_naming_the_key() {
        for (extra, key) in [
            (None, "name"),
            (Some(r#"{}"#), "name"),
            (Some(r#"{"version":"2"}"#), "name"),
            (Some(r#"{"name":"USDC"}"#), "version"),
            (Some(r#"{"name":"","version":"2"}"#), "name"),
            (Some(r#"{"name":"USDC","version":"  "}"#), "version"),
            (Some(r#"{"name":7,"version":"2"}"#), "name"),
            (Some(r#"{"name":"USDC","version":2}"#), "version"),
        ] {
            let err = evm_entry(extra).unwrap_err();
            assert_eq!(
                err,
                ConfigError::MissingTokenDomain {
                    network: OperatorText::new("eip155:84532"),
                    defect: EntryDefect::MissingTokenDomain { key },
                },
                "extra {extra:?}"
            );
            let message = err.to_string();
            assert!(message.contains(&format!("extra.{key}")), "{message}");
            assert!(message.contains("eip155:84532"), "must name the entry: {message}");
        }
    }

    #[test]
    fn a_non_evm_option_needs_no_token_domain() {
        // Solana's `exact` has no EIP-712 domain, and the placeholder network is no chain at all.
        for network in ["solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1", "test-network-not-a-real-caip2"]
        {
            let raw = format!(
                r#"[{{"network":"{network}","asset":"a","payTo":"p","amount":"1"}}]"#
            );
            assert!(parse_accepts(&raw, &shared()).is_ok(), "{network}");
        }
    }

    const TOKEN_DOMAIN: &str = r#""name":"USDC","version":"2""#;

    #[test]
    fn an_option_may_name_the_authorization_flow_and_its_networks_default_method() {
        let options = evm_entry(Some(&format!(
            r#"{{{TOKEN_DOMAIN},"assetTransferMethod":"eip3009","paymentFlow":"authorization"}}"#
        )))
        .unwrap();
        assert_eq!(options[0].extra.as_ref().unwrap()["assetTransferMethod"], "eip3009");

        let solana = r#"[{"network":"solana:test-genesis-not-real","asset":"a","payTo":"p","amount":"1","extra":{"assetTransferMethod":"default"}}]"#;
        assert!(parse_accepts(solana, &shared()).is_ok());
    }

    #[test]
    fn an_option_naming_another_payment_flow_is_rejected() {
        for flow in [r#""upfront""#, r#""escrow""#, "null", "1"] {
            let err = evm_entry(Some(&format!(r#"{{{TOKEN_DOMAIN},"paymentFlow":{flow}}}"#)))
                .unwrap_err();
            let ConfigError::UnsupportedTransfer { network, defect } = &err else {
                panic!("paymentFlow {flow}: got {err:?}")
            };
            assert_eq!(network, "eip155:84532");
            assert!(
                matches!(defect, EntryDefect::UnsupportedTransfer { key: "paymentFlow", value, .. } if value == flow),
                "paymentFlow {flow}: got {defect:?}"
            );
            let message = err.to_string();
            assert!(message.contains("extra.paymentFlow") && message.contains("\"authorization\""), "{message}");
        }
    }

    #[test]
    fn an_option_naming_a_method_other_than_its_networks_default_is_rejected() {
        for method in [r#""permit2""#, r#""default""#, "7"] {
            let err = evm_entry(Some(&format!(r#"{{{TOKEN_DOMAIN},"assetTransferMethod":{method}}}"#)))
                .unwrap_err();
            assert!(
                matches!(&err, ConfigError::UnsupportedTransfer {
                    defect: EntryDefect::UnsupportedTransfer { key: "assetTransferMethod", .. }, ..
                }),
                "assetTransferMethod {method}: got {err:?}"
            );
            assert!(err.to_string().contains("\"eip3009\""), "names the default: {err}");
        }
    }

    #[test]
    fn a_method_on_a_network_without_a_known_default_is_rejected() {
        let raw = r#"[{"network":"test-network-not-a-real-caip2","asset":"a","payTo":"p","amount":"1","extra":{"assetTransferMethod":"eip3009"}}]"#;
        let err = parse_accepts(raw, &shared()).unwrap_err();
        assert!(matches!(err, ConfigError::UnsupportedTransfer { .. }), "got {err:?}");
        assert!(err.to_string().contains("knows no default transfer method"), "{err}");
    }

    #[test]
    fn the_single_chain_door_applies_the_same_transfer_rules() {
        // `validated_option` is the seam both configuration forms go through; OBOLUS_EXTRA reaches it
        // directly, without `parse_accepts`.
        let extra = |raw: &str| parse_extra(Some(raw)).unwrap();
        let option = |raw: &str| {
            validated_option(
                OperatorText::new("eip155:84532"),
                OperatorText::new("0xAAA"),
                OperatorText::new("0xPAYA"),
                "1000",
                extra(raw),
                &shared(),
            )
        };
        assert!(option(&format!(r#"{{{TOKEN_DOMAIN},"paymentFlow":"authorization"}}"#)).is_ok());
        assert!(matches!(
            option(&format!(r#"{{{TOKEN_DOMAIN},"paymentFlow":"upfront"}}"#)),
            Err(EntryDefect::UnsupportedTransfer { key: "paymentFlow", .. })
        ));
        assert!(matches!(
            option(&format!(r#"{{{TOKEN_DOMAIN},"assetTransferMethod":"permit2"}}"#)),
            Err(EntryDefect::UnsupportedTransfer { key: "assetTransferMethod", .. })
        ));
    }

    #[test]
    fn an_unsupported_transfer_value_cannot_start_a_line() {
        // JSON escapes a newline in the value already; U+2028 it leaves raw.
        let separator = char::from_u32(0x2028).unwrap();
        let extra = parse_extra(Some(&format!(
            r#"{{{TOKEN_DOMAIN},"paymentFlow":"x{separator}obolus: listening on http://127.0.0.1:1"}}"#
        )))
        .unwrap();
        let err = validated_option(
            OperatorText::new("eip155:84532"),
            OperatorText::new("0xAAA"),
            OperatorText::new("0xPAYA"),
            "1000",
            extra,
            &shared(),
        )
        .unwrap_err();
        assert!(matches!(err, EntryDefect::UnsupportedTransfer { .. }), "got {err:?}");
        assert!(!err.to_string().contains(separator), "{err}");
    }

    #[test]
    fn the_single_chain_extra_is_parsed_as_an_object() {
        assert_eq!(parse_extra(None), Ok(None));
        let parsed = parse_extra(Some(r#"{"name":"USDC","version":"2"}"#)).unwrap().unwrap();
        assert_eq!(Value::Object(parsed), serde_json::json!({ "name": "USDC", "version": "2" }));
    }

    #[test]
    fn a_single_chain_extra_that_is_empty_or_not_an_object_is_refused() {
        assert_eq!(parse_extra(Some("")), Err(ExtraError::Empty));
        assert_eq!(parse_extra(Some("  ")), Err(ExtraError::Empty));
        for raw in [r#""USDC""#, "[1]", "7", "null", "{not json"] {
            let err = parse_extra(Some(raw)).unwrap_err();
            assert!(matches!(err, ExtraError::NotAnObject(_)), "{raw}: got {err:?}");
            assert!(err.to_string().contains("OBOLUS_EXTRA"), "must name the variable: {err}");
        }
    }

    #[test]
    fn the_single_chain_extra_is_superseded_like_the_other_single_chain_vars() {
        assert_eq!(superseded_single_chain_vars(|k| k == EXTRA_VAR), vec!["OBOLUS_EXTRA"]);
    }

    #[test]
    fn superseded_vars_reports_exactly_the_ones_set() {
        // The pay-to and price are also set alongside OBOLUS_ACCEPTS; both must be named so the
        // operator sees which supposedly-live config is actually inert.
        let present =
            superseded_single_chain_vars(|k| k == "OBOLUS_PAY_TO" || k == "OBOLUS_PRICE");
        assert_eq!(present, vec!["OBOLUS_PAY_TO", "OBOLUS_PRICE"]);
    }

    #[test]
    fn no_superseded_vars_when_none_are_set() {
        assert!(superseded_single_chain_vars(|_| false).is_empty());
    }

    /// A `get` closure over a fixed set of `(var, value)` pairs — the presence/value probe
    /// `select_pricing` takes, without touching process-global environment state.
    fn env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |k: &str| pairs.iter().find(|(key, _)| *key == k).map(|(_, v)| v.to_string())
    }

    #[test]
    fn unset_pricing_is_static() {
        assert_eq!(select_pricing(env(&[])), Ok(PricingChoice::Static));
    }

    #[test]
    fn explicit_static_is_static() {
        assert_eq!(select_pricing(env(&[("OBOLUS_PRICING", "static")])), Ok(PricingChoice::Static));
    }

    #[test]
    fn cost_plus_reads_its_margin_and_the_single_backend_cost() {
        // The single-backend path: OBOLUS_UPSTREAM_COST is present and becomes the sole backend's
        // cost (`main` attaches it), carried out of here as `upstream_cost`.
        let choice = select_pricing(env(&[
            ("OBOLUS_PRICING", "cost-plus"),
            ("OBOLUS_UPSTREAM_COST", "1000"),
            ("OBOLUS_MARGIN_BPS", "2500"),
        ]));
        assert_eq!(
            choice,
            Ok(PricingChoice::CostPlus { margin_bps: 2500, upstream_cost: Some(1000) })
        );
    }

    #[test]
    fn cost_plus_without_an_upstream_cost_defers_the_cost_to_the_backends() {
        // The backends-file path: no OBOLUS_UPSTREAM_COST, because each backend declares its own
        // cost. Not a refusal here — `require_backend_costs` is what insists every backend has one.
        let choice = select_pricing(env(&[
            ("OBOLUS_PRICING", "cost-plus"),
            ("OBOLUS_MARGIN_BPS", "2500"),
        ]));
        assert_eq!(
            choice,
            Ok(PricingChoice::CostPlus { margin_bps: 2500, upstream_cost: None })
        );
    }

    #[test]
    fn cost_plus_allows_a_zero_margin() {
        // Break-even is legitimate — a zero margin is a stated choice, not a missing value.
        let choice = select_pricing(env(&[
            ("OBOLUS_PRICING", "cost-plus"),
            ("OBOLUS_UPSTREAM_COST", "1000"),
            ("OBOLUS_MARGIN_BPS", "0"),
        ]));
        assert_eq!(
            choice,
            Ok(PricingChoice::CostPlus { margin_bps: 0, upstream_cost: Some(1000) })
        );
    }

    #[test]
    fn an_unknown_rate_is_rejected_naming_the_value() {
        // A typo (or an unexpanded ${VAR} arriving empty) must refuse, never fall back to a price
        // the operator did not choose.
        for bad in ["cost_plus", "flat", ""] {
            let err = select_pricing(env(&[("OBOLUS_PRICING", bad)])).unwrap_err();
            assert!(
                matches!(&err, PricingConfigError::UnknownRate { value } if value == bad),
                "got {err:?} for {bad:?}",
            );
        }
    }

    #[test]
    fn cost_plus_without_a_margin_is_rejected() {
        let err = select_pricing(env(&[
            ("OBOLUS_PRICING", "cost-plus"),
            ("OBOLUS_UPSTREAM_COST", "1000"),
        ]))
        .unwrap_err();
        assert!(
            matches!(err, PricingConfigError::MissingParam { var: MARGIN_BPS_VAR, .. }),
            "got {err:?}",
        );
    }

    #[test]
    fn a_bad_cost_is_rejected() {
        // The same shape validate_atomic_amount rejects for an advertised amount: floats, signs,
        // separators, and non-numbers are none of them a cost.
        for bad in ["1.5", "-5", "+5", "1_000", "1e3", "lots"] {
            let err = select_pricing(env(&[
                ("OBOLUS_PRICING", "cost-plus"),
                ("OBOLUS_UPSTREAM_COST", bad),
                ("OBOLUS_MARGIN_BPS", "2500"),
            ]))
            .unwrap_err();
            assert!(
                matches!(&err, PricingConfigError::BadCost { value } if value == bad),
                "got {err:?} for {bad:?}",
            );
        }
    }

    #[test]
    fn a_zero_cost_is_rejected() {
        // Admissible as an atomic amount, but refused here: nothing to mark up, and the zero-quote
        // settle path is out of this rate's scope.
        let err = select_pricing(env(&[
            ("OBOLUS_PRICING", "cost-plus"),
            ("OBOLUS_UPSTREAM_COST", "0"),
            ("OBOLUS_MARGIN_BPS", "2500"),
        ]))
        .unwrap_err();
        assert_eq!(err, PricingConfigError::ZeroCost);
    }

    #[test]
    fn a_bad_margin_is_rejected() {
        for bad in ["2.5", "-1", "25%", "lots"] {
            let err = select_pricing(env(&[
                ("OBOLUS_PRICING", "cost-plus"),
                ("OBOLUS_UPSTREAM_COST", "1000"),
                ("OBOLUS_MARGIN_BPS", bad),
            ]))
            .unwrap_err();
            assert!(
                matches!(&err, PricingConfigError::BadMargin { value } if value == bad),
                "got {err:?} for {bad:?}",
            );
        }
    }

    #[test]
    fn cost_plus_alongside_obolus_accepts_is_rejected() {
        // Multi-chain cost-plus is deliberately unsupported: one atomic cost is ambiguous across
        // networks with different assets. The combination refuses before any amount is advertised.
        let err = select_pricing(env(&[
            ("OBOLUS_PRICING", "cost-plus"),
            ("OBOLUS_ACCEPTS", "[]"),
            ("OBOLUS_UPSTREAM_COST", "1000"),
            ("OBOLUS_MARGIN_BPS", "2500"),
        ]))
        .unwrap_err();
        assert_eq!(err, PricingConfigError::CostPlusMultiChain);
    }

    #[test]
    fn cost_plus_alongside_a_one_entry_obolus_accepts_is_refused_with_a_message_true_of_it() {
        // Refused on presence, so the message must not tell an operator with one entry that they
        // advertise several networks.
        let one_entry = r#"[{"network":"eip155:84532","asset":"0xA","payTo":"0xP","amount":"1000"}]"#;
        let err = select_pricing(env(&[
            ("OBOLUS_PRICING", "cost-plus"),
            ("OBOLUS_ACCEPTS", one_entry),
            ("OBOLUS_UPSTREAM_COST", "1000"),
            ("OBOLUS_MARGIN_BPS", "2500"),
        ]))
        .unwrap_err();
        assert_eq!(err, PricingConfigError::CostPlusMultiChain);
        let message = err.to_string();
        assert!(message.contains("OBOLUS_ACCEPTS is the multi-chain configuration"), "{message}");
        assert!(message.contains("OBOLUS_NETWORK / OBOLUS_ASSET / OBOLUS_PAY_TO"), "{message}");
        assert!(!message.contains("several networks"), "{message}");
    }

    #[test]
    fn cost_plus_alongside_an_explicit_price_is_rejected() {
        // OBOLUS_PRICE would sit inert under cost-plus — the silently-ignored-payment-config
        // surprise the OBOLUS_ACCEPTS supersession also guards. Keyed on explicit presence, so an
        // operator who never set OBOLUS_PRICE (and gets its "1000" default) is not refused.
        let err = select_pricing(env(&[
            ("OBOLUS_PRICING", "cost-plus"),
            ("OBOLUS_PRICE", "1000"),
            ("OBOLUS_UPSTREAM_COST", "1000"),
            ("OBOLUS_MARGIN_BPS", "2500"),
        ]))
        .unwrap_err();
        assert_eq!(err, PricingConfigError::InertPrice);
    }

    #[test]
    fn cost_plus_params_without_selecting_cost_plus_are_rejected() {
        // Inert config that looks configured — refused on both the unset and explicit-`static`
        // paths, naming exactly the parameters that would be ignored.
        for pricing in [None, Some("static")] {
            let mut pairs = vec![("OBOLUS_UPSTREAM_COST", "1000"), ("OBOLUS_MARGIN_BPS", "2500")];
            if let Some(p) = pricing {
                pairs.push(("OBOLUS_PRICING", p));
            }
            let err = select_pricing(env(&pairs)).unwrap_err();
            assert!(
                matches!(&err, PricingConfigError::OrphanedParams { vars }
                    if vars.contains("OBOLUS_UPSTREAM_COST") && vars.contains("OBOLUS_MARGIN_BPS")),
                "got {err:?} for OBOLUS_PRICING={pricing:?}",
            );
        }
    }

    // --- require_backend_costs: the cross-source coverage check ---

    use crate::backends::Backend;
    use crate::upstream::{FakeUpstream, Upstream};
    use std::sync::Arc;

    /// A test backend with the given id, model alias, and optional declared cost. The upstream is a
    /// fake; this check never touches it.
    fn backend_costing(id: &str, cost: Option<u128>) -> Backend {
        let upstream: Arc<dyn Upstream> = Arc::new(FakeUpstream::streaming());
        let b = Backend::for_test(id, vec![id], None, upstream);
        match cost {
            Some(c) => b.with_cost(c),
            None => b,
        }
    }

    #[test]
    fn cost_plus_accepts_backends_that_all_declare_a_cost() {
        let backends =
            Backends::from_parts(vec![backend_costing("a", Some(1000)), backend_costing("b", Some(2000))]);
        let pricing = PricingChoice::CostPlus { margin_bps: 2500, upstream_cost: None };
        assert_eq!(require_backend_costs(&backends, pricing), Ok(()));
    }

    #[test]
    fn cost_plus_rejects_a_costless_backend_naming_it() {
        // The rate marks up each backend's own cost; one without a cost cannot be priced, and
        // guessing one is the fail-open these boot refusals prevent. The refusal names the entry.
        let backends =
            Backends::from_parts(vec![backend_costing("has-cost", Some(1000)), backend_costing("no-cost", None)]);
        let pricing = PricingChoice::CostPlus { margin_bps: 2500, upstream_cost: None };
        let err = require_backend_costs(&backends, pricing).unwrap_err();
        assert!(
            matches!(&err, PricingConfigError::MissingBackendCost { ids } if ids == r#""no-cost""#),
            "got {err:?}",
        );
    }

    #[test]
    fn static_accepts_backends_that_declare_no_cost() {
        let backends =
            Backends::from_parts(vec![backend_costing("a", None), backend_costing("b", None)]);
        assert_eq!(require_backend_costs(&backends, PricingChoice::Static), Ok(()));
    }

    #[test]
    fn static_rejects_a_backend_cost_naming_it() {
        // A cost with a non-cost-plus rate would sit unread — the OrphanedParams surprise arriving
        // through the backends file rather than the environment. Named so the operator finds it.
        let backends =
            Backends::from_parts(vec![backend_costing("plain", None), backend_costing("priced", Some(1000))]);
        let err = require_backend_costs(&backends, PricingChoice::Static).unwrap_err();
        assert!(
            matches!(&err, PricingConfigError::InertBackendCost { ids } if ids == r#""priced""#),
            "got {err:?}",
        );
    }

    #[test]
    fn a_backend_id_in_a_cost_refusal_cannot_start_a_line() {
        // These refusals print before the posture lines, so an id carrying a newline would
        // otherwise write a startup line of its own.
        let forged = "a\nobolus: listening on http://127.0.0.1:8403";
        for pricing in [
            PricingChoice::Static,
            PricingChoice::CostPlus { margin_bps: 2500, upstream_cost: None },
        ] {
            let cost = matches!(pricing, PricingChoice::Static).then_some(1000);
            let backends = Backends::from_parts(vec![backend_costing(forged, cost)]);
            let message = require_backend_costs(&backends, pricing).unwrap_err().to_string();
            assert!(!message.contains('\n'), "a raw newline reached the message:\n{message}");
            assert!(message.contains(r#""a\nobolus: listening on"#), "quoted, escaped: {message}");
        }
    }

    // --- token rates: the OBOLUS_MODEL_RATES door and require_backend_rates (#31) ---

    use crate::backends::{RateDefect, TokenRate};
    use std::env::VarError;

    fn var_env<'a>(
        pairs: &'a [(&'a str, &'a str)],
    ) -> impl Fn(&str) -> Result<String, VarError> + 'a {
        move |k| {
            pairs.iter().find(|(key, _)| *key == k).map(|(_, v)| v.to_string()).ok_or(VarError::NotPresent)
        }
    }

    const GOOD_RATES: &str = r#"{"llama3":{"input":"3000000","output":"15000000"}}"#;

    #[test]
    fn unset_model_rates_are_none() {
        assert_eq!(select_model_rates(var_env(&[])), Ok(None));
    }

    #[test]
    fn model_rates_parse_for_the_single_backend() {
        let rates = select_model_rates(var_env(&[(MODEL_RATES_VAR, GOOD_RATES)])).unwrap().unwrap();
        assert_eq!(rates["llama3"], TokenRate { input: 3_000_000, output: 15_000_000 });
    }

    #[test]
    fn malformed_model_rates_are_refused_with_the_defect() {
        let err = select_model_rates(var_env(&[(MODEL_RATES_VAR, r#"{"m":{"input":"+5","output":"1"}}"#)]))
            .unwrap_err();
        assert!(
            matches!(&err, ModelRatesConfigError::Bad(RateDefect::BadValue { field: "input", .. })),
            "got {err:?}"
        );
        let message = err.to_string();
        assert!(message.starts_with("OBOLUS_MODEL_RATES: "), "names the variable: {message}");
        assert!(message.contains(r#"model "m""#), "names the model: {message}");
    }

    #[test]
    fn model_rates_that_are_not_json_are_refused() {
        let err = select_model_rates(var_env(&[(MODEL_RATES_VAR, "llama3=3")])).unwrap_err();
        assert!(matches!(&err, ModelRatesConfigError::Bad(RateDefect::NotJson(_))), "got {err:?}");
    }

    #[test]
    fn set_but_empty_model_rates_are_refused() {
        for empty in ["", "  "] {
            assert_eq!(
                select_model_rates(var_env(&[(MODEL_RATES_VAR, empty)])),
                Err(ModelRatesConfigError::Empty),
                "{empty:?}"
            );
        }
    }

    #[test]
    fn model_rates_that_are_not_unicode_are_refused_not_ignored() {
        let get = |k: &str| match k {
            MODEL_RATES_VAR => Err(VarError::NotUnicode(std::ffi::OsString::from("x"))),
            _ => Err(VarError::NotPresent),
        };
        assert_eq!(select_model_rates(get), Err(ModelRatesConfigError::NotUnicode));
    }

    #[test]
    fn model_rates_alongside_a_backends_file_are_refused() {
        // The file declares rates per entry, so the single-backend variable would sit inert.
        // Refused on presence, before its own value is looked at.
        for value in [GOOD_RATES, "not json", ""] {
            assert_eq!(
                select_model_rates(var_env(&[(MODEL_RATES_VAR, value), ("OBOLUS_BACKENDS_FILE", "/b.json")])),
                Err(ModelRatesConfigError::AlongsideBackendsFile),
                "{value:?}"
            );
        }
        let message = ModelRatesConfigError::AlongsideBackendsFile.to_string();
        assert!(message.contains("both set"), "{message}");
    }

    fn backend_rated(id: &str) -> Backend {
        let upstream: Arc<dyn Upstream> = Arc::new(FakeUpstream::streaming());
        let rates = [(id.to_string(), TokenRate { input: 1, output: 2 })].into_iter().collect();
        Backend::for_test(id, vec![id], None, upstream).with_rates(rates)
    }

    #[test]
    fn rates_under_static_or_cost_plus_are_refused_as_inert_naming_the_backend() {
        // Only token pricing reads token rates, so under any other rate a declared one sits unread.
        let backends = Backends::from_parts(vec![backend_costing("plain", None), backend_rated("rated")]);
        for pricing in [
            PricingChoice::Static,
            PricingChoice::CostPlus { margin_bps: 2500, upstream_cost: None },
        ] {
            let err = require_backend_rates(&backends, pricing).unwrap_err();
            assert_eq!(err, PricingConfigError::InertRates { ids: r#""rated""#.to_string() }, "{pricing:?}");
            let message = err.to_string();
            assert!(message.contains("OBOLUS_PRICING=token"), "{message}");
        }
    }

    #[test]
    fn no_rates_is_not_an_inert_rates_refusal() {
        let backends = Backends::from_parts(vec![backend_costing("a", None), backend_costing("b", Some(1))]);
        for pricing in [
            PricingChoice::Static,
            PricingChoice::CostPlus { margin_bps: 2500, upstream_cost: None },
        ] {
            assert_eq!(require_backend_rates(&backends, pricing), Ok(()));
        }
    }

    #[test]
    fn a_backend_id_in_a_rates_refusal_cannot_start_a_line() {
        let forged = "a\nobolus: listening on";
        for (backend, pricing) in [
            (backend_rated(forged), PricingChoice::Static),
            (backend_costing(forged, None), PricingChoice::Token),
        ] {
            let backends = Backends::from_parts(vec![backend]);
            let message = require_backend_rates(&backends, pricing).unwrap_err().to_string();
            assert!(!message.contains('\n'), "a raw newline reached the message:\n{message}");
            assert!(message.contains(r#""a\nobolus: listening on""#), "quoted, escaped: {message}");
        }
    }

    #[test]
    fn token_pricing_is_selected_by_name() {
        assert_eq!(select_pricing(env(&[("OBOLUS_PRICING", "token")])), Ok(PricingChoice::Token));
    }

    #[test]
    fn token_pricing_accepts_backends_that_all_declare_rates() {
        let backends = Backends::from_parts(vec![backend_rated("a"), backend_rated("b")]);
        assert_eq!(require_backend_rates(&backends, PricingChoice::Token), Ok(()));
    }

    #[test]
    fn token_pricing_without_any_rates_is_refused() {
        // Nothing could be served paid: every model would be refused as unpriced.
        let backends = Backends::from_parts(vec![backend_costing("a", None)]);
        let err = require_backend_rates(&backends, PricingChoice::Token).unwrap_err();
        assert_eq!(err, PricingConfigError::UnratedBackends { ids: r#""a""#.to_string() });
        let message = err.to_string();
        assert!(message.contains("OBOLUS_MODEL_RATES"), "{message}");
    }

    #[test]
    fn token_pricing_refuses_a_backend_without_rates_naming_it() {
        // A backend with no rates would serve nothing paid. Refused at boot, as a costless backend
        // is under cost-plus, rather than discovered one 400 at a time.
        let backends = Backends::from_parts(vec![backend_rated("rated"), backend_costing("bare", None)]);
        let err = require_backend_rates(&backends, PricingChoice::Token).unwrap_err();
        assert_eq!(err, PricingConfigError::UnratedBackends { ids: r#""bare""#.to_string() });
    }

    #[test]
    fn token_pricing_refuses_the_margin_and_the_upstream_cost() {
        // Rates are the client's price: no margin goes on top and no cost is marked up, so either
        // variable would sit inert.
        for var in [UPSTREAM_COST_VAR, MARGIN_BPS_VAR] {
            let err = select_pricing(env(&[("OBOLUS_PRICING", "token"), (var, "1000")])).unwrap_err();
            assert!(
                matches!(&err, PricingConfigError::OrphanedParams { vars } if vars == var),
                "got {err:?} for {var}",
            );
        }
    }

    #[test]
    fn token_pricing_refuses_a_backend_cost() {
        let backends = Backends::from_parts(vec![backend_rated("rated").with_cost(1000)]);
        let err = require_backend_costs(&backends, PricingChoice::Token).unwrap_err();
        assert_eq!(err, PricingConfigError::InertBackendCost { ids: r#""rated""#.to_string() });
    }

    #[test]
    fn token_pricing_alongside_obolus_accepts_or_an_explicit_price_is_refused() {
        // A rate is in atomic units of one asset, so it is ambiguous across the several assets
        // OBOLUS_ACCEPTS advertises; and OBOLUS_PRICE would sit inert under rates.
        let multi = select_pricing(env(&[("OBOLUS_PRICING", "token"), ("OBOLUS_ACCEPTS", "[]")]));
        assert_eq!(multi, Err(PricingConfigError::TokenMultiChain));
        // Refused on presence, so the message must hold for a one-entry array too.
        let message = PricingConfigError::TokenMultiChain.to_string();
        assert!(message.contains("OBOLUS_ACCEPTS is the multi-chain configuration"), "{message}");
        assert!(!message.contains("several networks"), "{message}");
        let priced = select_pricing(env(&[("OBOLUS_PRICING", "token"), ("OBOLUS_PRICE", "1000")]));
        assert_eq!(priced, Err(PricingConfigError::TokenInertPrice));
    }

    #[test]
    fn an_unknown_rate_refusal_names_every_rate() {
        let message = PricingConfigError::UnknownRate { value: "x".to_string() }.to_string();
        for rate in ["\"static\"", "\"cost-plus\"", "\"token\""] {
            assert!(message.contains(rate), "{message}");
        }
    }

    // The boot instant these promo tests place windows relative to. Fixed, so every refusal —
    // including the already-closed-window one — is deterministic.
    const NOW: u64 = 1_000;

    #[test]
    fn no_promo_vars_is_no_promotion() {
        assert_eq!(select_promo(env(&[]), NOW), Ok(None));
    }

    #[test]
    fn all_three_promo_vars_parse_to_a_config() {
        // A window entirely in the future (a scheduled promo): valid, boots.
        let got = select_promo(
            env(&[
                ("OBOLUS_PROMO_DISCOUNT_BPS", "2500"),
                ("OBOLUS_PROMO_START", "2000"),
                ("OBOLUS_PROMO_END", "3000"),
            ]),
            NOW,
        );
        assert_eq!(got, Ok(Some(PromoConfig { discount_bps: 2500, start: 2000, end: 3000 })));
    }

    #[test]
    fn a_currently_open_window_is_accepted() {
        // now (1000) sits inside [500, 1500): a promo live at boot.
        let got = select_promo(
            env(&[
                ("OBOLUS_PROMO_DISCOUNT_BPS", "2500"),
                ("OBOLUS_PROMO_START", "500"),
                ("OBOLUS_PROMO_END", "1500"),
            ]),
            NOW,
        );
        assert_eq!(got, Ok(Some(PromoConfig { discount_bps: 2500, start: 500, end: 1500 })));
    }

    #[test]
    fn a_partial_promo_config_is_refused_naming_what_is_missing() {
        // Only the discount, no window — cannot describe a promotion, must not be silently dropped.
        let err =
            select_promo(env(&[("OBOLUS_PROMO_DISCOUNT_BPS", "2500")]), NOW).unwrap_err();
        assert!(
            matches!(&err, PromoConfigError::Incomplete { present, missing }
                if present == "OBOLUS_PROMO_DISCOUNT_BPS"
                    && missing == "OBOLUS_PROMO_START, OBOLUS_PROMO_END"),
            "got {err:?}",
        );
    }

    #[test]
    fn a_bad_discount_is_refused() {
        for bad in ["2.5", "-1", "25%", "", "lots"] {
            let err = select_promo(
                env(&[
                    ("OBOLUS_PROMO_DISCOUNT_BPS", bad),
                    ("OBOLUS_PROMO_START", "2000"),
                    ("OBOLUS_PROMO_END", "3000"),
                ]),
                NOW,
            )
            .unwrap_err();
            assert!(
                matches!(&err, PromoConfigError::BadDiscount { value } if value == bad),
                "got {err:?} for {bad:?}",
            );
        }
    }

    #[test]
    fn a_zero_discount_is_refused() {
        // A promo that discounts nothing is the base rate — inert config, refused like a zero cost.
        let err = select_promo(
            env(&[
                ("OBOLUS_PROMO_DISCOUNT_BPS", "0"),
                ("OBOLUS_PROMO_START", "2000"),
                ("OBOLUS_PROMO_END", "3000"),
            ]),
            NOW,
        )
        .unwrap_err();
        assert_eq!(err, PromoConfigError::ZeroDiscount);
    }

    #[test]
    fn a_hundred_percent_or_more_discount_is_refused() {
        // 10000 bps = 100% off = free, a separate rate; anything larger too.
        for bad in ["10000", "10001", "50000"] {
            let n: u32 = bad.parse().unwrap();
            let err = select_promo(
                env(&[
                    ("OBOLUS_PROMO_DISCOUNT_BPS", bad),
                    ("OBOLUS_PROMO_START", "2000"),
                    ("OBOLUS_PROMO_END", "3000"),
                ]),
                NOW,
            )
            .unwrap_err();
            assert!(
                matches!(err, PromoConfigError::DiscountTooLarge { value } if value == n),
                "got {err:?} for {bad}",
            );
        }
    }

    #[test]
    fn a_bad_window_bound_is_refused_naming_the_variable() {
        let start_err = select_promo(
            env(&[
                ("OBOLUS_PROMO_DISCOUNT_BPS", "2500"),
                ("OBOLUS_PROMO_START", "not-a-time"),
                ("OBOLUS_PROMO_END", "3000"),
            ]),
            NOW,
        )
        .unwrap_err();
        assert!(
            matches!(&start_err, PromoConfigError::BadTimestamp { var, value }
                if *var == PROMO_START_VAR && value == "not-a-time"),
            "got {start_err:?}",
        );
        let end_err = select_promo(
            env(&[
                ("OBOLUS_PROMO_DISCOUNT_BPS", "2500"),
                ("OBOLUS_PROMO_START", "2000"),
                ("OBOLUS_PROMO_END", "nope"),
            ]),
            NOW,
        )
        .unwrap_err();
        assert!(
            matches!(&end_err, PromoConfigError::BadTimestamp { var, value }
                if *var == PROMO_END_VAR && value == "nope"),
            "got {end_err:?}",
        );
    }

    #[test]
    fn an_empty_or_inverted_window_is_refused() {
        // start == end (empty) and start > end (inverted) both fail: a window that never opens.
        for (start, end) in [("3000", "3000"), ("3000", "2000")] {
            let err = select_promo(
                env(&[
                    ("OBOLUS_PROMO_DISCOUNT_BPS", "2500"),
                    ("OBOLUS_PROMO_START", start),
                    ("OBOLUS_PROMO_END", end),
                ]),
                NOW,
            )
            .unwrap_err();
            assert!(
                matches!(err, PromoConfigError::EmptyWindow { .. }),
                "got {err:?} for [{start}, {end})",
            );
        }
    }

    #[test]
    fn a_window_that_closed_before_boot_is_refused() {
        // end at or before now (1000): the discount could never apply, yet the banner would
        // advertise it. Both the exact boundary (end == now) and a past end refuse.
        for end in ["1000", "500"] {
            let err = select_promo(
                env(&[
                    ("OBOLUS_PROMO_DISCOUNT_BPS", "2500"),
                    ("OBOLUS_PROMO_START", "100"),
                    ("OBOLUS_PROMO_END", end),
                ]),
                NOW,
            )
            .unwrap_err();
            assert!(
                matches!(err, PromoConfigError::AlreadyEnded { .. }),
                "got {err:?} for end {end}",
            );
        }
    }
}

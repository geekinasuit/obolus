# Obolus — Pricing

This document describes how Obolus decides what a request costs: the design of the pricing
subsystem, the rate structures it supports, how an operator configures them, and the one
question that governs the whole design — *in what units is a price even expressed?*

It assumes the gateway model from [`architecture.md`](architecture.md) (routing, the arming
guard, the seams). It marks clearly what is built today and what is planned.

## The frame: cost and quote are two different denominations

Every pricing decision spans two quantities that are easy to conflate and must not be:

- **Cost** — what serving a request costs *the operator*. A local model has an infrastructure
  cost; a resold API (Grok, Gemini) has a wholesale price the operator pays upstream. Cost is a
  fact about the *supply side*, and it naturally varies by backend, and ultimately by model.
- **Quote** — what the *client* pays, for one advertised payment option, on one chain, in one
  asset. A quote is denominated in **that asset's atomic units** — the smallest indivisible unit
  of the token, e.g. 1 USDC on a 6-decimal chain is 1,000,000 atomic units.

The gateway's job at the seam is to produce a *quote*, in the *requirement's* asset's atomic
units. So a rate that reasons about cost has to cross from one denomination to the other, and
**that crossing needs a denomination assumption**:

> How many atomic units of *this chain's asset* is one unit of *my cost*?

When the gateway advertises exactly one chain, that assumption is trivial: there is one asset, so
"cost in atomic units" and "quote in atomic units" are the same units, and the crossing is the
identity. This is why the cost-plus rate (below) is **single-chain only** — not an arbitrary
limit, but the precise condition under which "cost in atomic units" is well-defined.

When the gateway advertises several chains carrying different assets and decimals, the crossing is
a real conversion — a reference cost unit plus a per-chain rate — and that is deferred work with
its own design (see [Deferred](#deferred-work) below). Keeping the two denominations distinct is
what makes that future work legible as a *bridge* to build, rather than a feature that is somehow
missing.

```mermaid
flowchart LR
  cost["<b>Cost</b><br/>what serving costs the operator<br/>(per backend, per model)"]
  bridge{"denomination<br/>crossing"}
  quote["<b>Quote</b><br/>what the client pays<br/>(per network/asset, atomic units)"]
  cost --> bridge --> quote
  bridge -. "single-chain: identity (one asset)" .-> single["shipped"]
  bridge -. "multi-chain: reference unit + per-chain rate" .-> multi["deferred"]
```

## The seam

Pricing is a seam: a `PriceDeterminer` chosen at boot decides the amount for one advertised
payment requirement.

```rust
struct PriceContext<'a> {
    request: &'a RequestShape, // what the body asked for: its model, if any, max_tokens, and its length
    backend: &'a Backend,     // the backend it routed to (id, kind, models, precedence, …)
    requirement: &'a PaymentRequirements, // the one advertised option being priced
}

trait PriceDeterminer: Send + Sync {
    fn quote(&self, ctx: PriceContext<'_>) -> u128;
}
```

Three properties are load-bearing:

- **A determiner prices the amount and nothing else.** It sees the requirement it is pricing but
  does not choose it — scheme, network, asset, and pay-to are copied through untouched by the
  caller. So a determiner cannot add, drop, or alter an advertised network; the arming guard
  remains the sole authority over which networks are offered. The seam widens *pricing*, not the
  attack surface.
- **Every price it can return is payable.** `quote` returns a `u128`, not a string. A `u128` is by
  definition a non-negative integer in atomic units — exactly what a configured amount is
  validated to be. A determiner therefore cannot compute a quote no conforming client could pay,
  and there is no revalidation step to forget.
- **`quote` must be total, and cheap.** It runs on the request path — including when a 402 is
  issued to an *unpaid* request, to state the challenge amount — so it is reachable by unpaid
  traffic. A panic there is a 500 charged to no one; an expensive or blocking `quote` is a
  denial-of-service surface a custom determiner could open. Determiners return a price on every
  input, quickly and without blocking; the fallible cases fail *closed* (see below), never by
  unwrapping into the hot path.

The determiner is called **once per advertised requirement**, on **every paying-path request that
passes routing and the output cap**, paid or not — the token bypass returns before pricing is ever
consulted, and a request refused earlier (unroutable, an ambiguous key, the output cap below, or,
under token pricing, a model with no rate) is never priced, but an unpaid request that gets a 402 is priced, because the challenge has to state
the amount, and a paid one is priced because its settlement charges that quote. It already receives the routed
`backend` and the request's `model`, so per-backend and per-model policies have the context they
need without any further plumbing.

A request is priced only once it has passed the output cap (`OBOLUS_MAX_OUTPUT_TOKENS`). Every
request a determiner sees was read in full and carries a `max_tokens` from 1 to the cap, and on an
`openai-compat` backend carries no `max_completion_tokens`, no `best_of`, and no `n` other than 1
(Ollama has none of those fields). So, per backend kind, it asks for one completion of at most the
cap, which bounds the worst-case output a quote must cover. Token pricing (below) prices output at
exactly that bound ([#31](https://github.com/geekinasuit/obolus/issues/31)).

## Rate structures

### Shipped

**`StaticPrice` — the identity default.** Quotes each requirement at its own configured amount.
This is the behavior a gateway has with no pricing configured: the price is whatever the armed
requirement carried. Its one fallible case — an amount that is not plain decimal digits fitting a
`u128` — quotes
`u128::MAX`, which no client can pay. That is deliberate: a bug must fail closed (refuse to serve)
rather than open (serve for free).

**`FlatPrice` — one rate for everything.** Every advertised requirement is quoted the same amount,
regardless of model, backend, or network. The flat-rate seller's policy: a single price to use
the gateway, whichever chain the client pays on. It exists as a library rate — the `OBOLUS_PRICING`
config door (below) does not yet offer a `flat` selector, so an operator reaches it only in code,
not by configuration.

**`CostPlus` — cost-in, margin-out.** The "run it for money" rate. Each backend declares what a
request to it costs the operator upstream, and every request is quoted at the *routed backend's*
cost plus a gateway-wide margin:

```
quote = cost + floor(cost * margin_bps / 10000)
```

The margin is in **basis points** — `10000` bps = 100%, `2500` = 25%, `250` = 2.5%. Basis points,
not a percentage or a float, so the margin is an exact integer with sub-percent precision and no
float ever enters the money path. The *markup* is in whole atomic units and floored, so a markup
that works out to less than one atomic unit rounds down to zero — the quote is only ever rounded
toward the payer, and by less than one atomic unit. A `0` bps margin quotes the cost exactly, a
legitimate break-even rate. The arithmetic saturates: an absurd cost×margin that would overflow
`u128` yields a quote near the maximum — unpayable — the same fail-closed direction as
`StaticPrice`'s unparseable guard.

The cost is read per request from the routed backend, so two requests routed to backends with
different costs are quoted differently through the one rate; the margin is shared across all of
them. As shipped, cost-plus is **per-backend and single-chain**: each backend's own cost, one
gateway-wide margin, on the single advertised chain. Per the [frame](#the-frame-cost-and-quote-are-two-different-denominations),
one atomic cost is well-defined only against one asset — so the *cost* varies by backend but the
*denomination* does not. How costs are declared, and the boot refusals that keep every backend
covered, are in [The granularity decision](#the-granularity-decision) below.

**`TokenPrice` — per-model token rates.** Each request is quoted from the rates its model has on
the routed backend (see [Token rates](#token-rates) for how they are declared):

```
input_tokens = ceil(body_bytes / 4)
quote        = ceil((input_tokens * input_rate + max_tokens * output_rate) / 1000000)
```

Rates are in atomic units per million tokens. `body_bytes` is the length of the whole request body
as received, not just the prompt text: it is what the gateway forwards, and the gateway does not
otherwise interpret the message format. `max_tokens` is the request's own, which the output cap
has already required to be from 1 to the cap. Both divisions round up, so a fraction of a token or
of an atomic unit is charged as a whole one rather than given away.

Worked example, in USDC (6 decimals): $3 per million input tokens (`"3000000"`), $15 per million
output tokens (`"15000000"`), a 2 KB body (2048 bytes) and `max_tokens` 1000.

```
input_tokens = ceil(2048 / 4)                          = 512
input        = 512 * 3000000                           = 1536000000
output       = 1000 * 15000000                         = 15000000000
quote        = ceil((1536000000 + 15000000000) / 1000000) = 16536 atomic units = $0.016536
```

The rates are the client's price. Nothing is marked up, so a cost or a margin under this rate is a
boot refusal (below). The output is priced at the most the request asked for, because the quote
comes before anything is generated: a request that stops early has paid for tokens it did not
receive. A finer output price, and a remedy for that overpayment, are tracked in
[#120](https://github.com/geekinasuit/obolus/issues/120). The quote's two inputs, the input
estimate and `max_tokens`, are recorded on each paid request's telemetry event (see
[telemetry](telemetry.md)).

**A model with no rate is refused, not priced some other way.** Under token pricing, a paid request
for a model its backend has no rate for, or one that names no usable model (none, a repeated
`model`, or one that is not a string, which a catch-all backend would otherwise take), is answered `400` after the output cap and before it is quoted, verified or
charged. There is no fallback to the flat amount. The bearer-token path is not priced, so it is
unaffected.

**A paid retry must resend the same bytes.** The quote depends only on the body, the routed
backend's rates and the boot configuration, so a retry carrying the identical body is quoted the
amount its challenge was, and its payment matches. A client that re-serializes the body between
the challenge and the retry (different whitespace or key order) may change its length, is quoted
anew, and gets a re-challenge quoting the new amount. Under token pricing that re-challenge's
`error` says why: the request costs the new amount because token pricing quotes from the exact
request body bytes, and the body should be resent unchanged. (Under the other rates the same
re-challenge says the resource *now costs* the new amount, since there the price itself changed.)

The arithmetic is checked: an overflow anywhere quotes `u128::MAX`, which no client can pay, the
same fail-closed direction as `CostPlus`. So do the cases the gateway's checks make unreachable — a
model with no rate, a `max_tokens` that is not a limit — and a computed zero, which the boot rules
rule out (a rate with both sides `0` is refused, and `max_tokens` is at least 1) but which would
otherwise reach the unsupported zero-amount settle
([#67](https://github.com/geekinasuit/obolus/issues/67)).

Like cost-plus, token pricing is **single-chain**: a rate is in atomic units of one asset.

**`Promotional` — a time-bounded discount over a base rate.** A promotion is a percentage off,
active during a `[start, end)` window (Unix seconds, `start` inclusive, `end` exclusive): inside
the window the quote is the base rate's quote marked *down* by a discount in basis points; outside
it the base rate applies unchanged. It is a **modifier**, not a rate of its own — `OBOLUS_PRICING`
still selects the base (`static`, `cost-plus` or `token`), and the promotional variables wrap
whatever that produces.

The discount is a *percentage*, deliberately, not a fixed atomic amount: a percentage is
asset-agnostic, so one promotion is correct across payment options whose assets carry different
decimals (where a single atomic number would mean two different real prices), and it composes over
any base — including the cost-plus money rate. The discounted quote is
`floor(base * (10000 - discount_bps) / 10000)`, rounded toward the payer by under one atomic unit,
the same direction as the cost-plus markup floor.

A promotion **never quotes zero of its own accord**, held by two guards together. The config door
refuses `discount_bps >= 10000` (below): 100% off is *free*, which settles a zero-value
authorization differently and is a distinct rate (see [#67](https://github.com/geekinasuit/obolus/issues/67)).
But the floor alone still reaches zero on a *payable* base under a deep sub-100% discount —
`floor(1000 * (10000 - 9995) / 10000) = 0` at 99.95% off, a discount the door admits — so a
floored-to-zero quote on a payable base is lifted to one atomic unit (the fail-toward-charging
direction, matching the fail-closed sentinels elsewhere in the rate). A base that was *already* zero
(a free static amount) stays zero: that is the base rate's decision, not the promotion's.

The window is compared against the wall clock per request. A scheduled promotion (its window
entirely in the future) boots and simply discounts nothing until the window opens; a window that
has *already* closed is refused at boot rather than advertised as a discount no client could get.

### Planned

**Free.** A genuinely free rate. Free is not just "quote zero" — a zero quote reaches a
settle-a-zero-amount path that the paid flow does not exercise today, so it needs that path
confirmed end-to-end first. It is a distinct rate, not a degenerate cost-plus (which is why
cost-plus refuses a zero cost) and not a 100%-off promotion (which the promotional door refuses for
the same reason). Its design — a zero-amount *advertised* option versus a no-challenge bypass that
mirrors the bearer-token path — is tracked in
[#67](https://github.com/geekinasuit/obolus/issues/67).

## Configuration

The pricing rate is selected by environment variables, parsed at boot by `select_pricing`.

| Variable | Meaning |
|---|---|
| `OBOLUS_PRICING` | The rate: unset or `static` (the default — each option keeps its own configured amount), `cost-plus`, or `token`. |
| `OBOLUS_UPSTREAM_COST` | Cost-plus, single-backend only: the sole backend's cost, in atomic units. With a backends file the cost is declared per entry instead (a `"cost"` on each backend), and this variable is refused alongside the file. |
| `OBOLUS_MARGIN_BPS` | Cost-plus only: the gateway-wide margin, in basis points (`10000` = 100%). Required under `cost-plus`. |
| `OBOLUS_MODEL_RATES` | Token pricing, single-backend only: the sole backend's per-model rates (see [Token rates](#token-rates)). With a backends file the rates are declared per entry instead, and this variable is refused alongside the file. |
| `OBOLUS_PROMO_DISCOUNT_BPS` | Promotional discount off the selected rate, in basis points (`2500` = 25% off). Set with the two window variables — all three, or none. Must be in `1..10000`: a zero discount and a discount of 100% or more are both refused. |
| `OBOLUS_PROMO_START` | When the promotional window opens, Unix seconds (inclusive). |
| `OBOLUS_PROMO_END` | When the promotional window closes, Unix seconds (exclusive). Must be after `OBOLUS_PROMO_START`, and not already in the past at boot. |

The cost is declared where the backend is: `OBOLUS_UPSTREAM_COST` for the single-backend
(env-configured) gateway, or a per-entry `"cost"` in `OBOLUS_BACKENDS_FILE` for a multi-backend
one. See [The granularity decision](#the-granularity-decision) for the shape and its refusals.

The promotional variables are a **modifier** layered over whichever rate `OBOLUS_PRICING` selects,
parsed separately by `select_promo`; they do not change the rate choice, and unset they leave the
selected rate untouched.

### Token rates

Per-model token rates are declared where cost is: a `"rates"` object on a backends-file entry, or
`OBOLUS_MODEL_RATES` (the same object) for the single backend.

```json
"rates": {"llama3": {"input": "3000000", "output": "15000000"}}
```

Each value is a decimal string in the advertised asset's **atomic units per million tokens**,
written like `cost`. For USDC (6 decimals), `"3000000"` is $3 per million tokens. `input` prices
prompt tokens and `output` generated ones; both are required, and no other key is accepted.

Rates are validated at boot by one function for both doors. A value must be ASCII digits only, so
a sign, decimal, exponent or a JSON number is refused, as is anything a `u128` cannot hold. A
missing or unknown key, a repeated model or key, an empty object or model name, and a rate whose
`input` and `output` are both `0` are refused too. The both-zero case is refused because every
quote would be 0, and a zero-amount settle is unsupported
([#67](https://github.com/geekinasuit/obolus/issues/67)); one zero side is allowed. On an entry
with a `models` list, a rate for a model not on it is refused as a likely typo. A catch-all entry,
and the single backend, accept any model name. Names match exactly, as routing does, so a case
variant is a distinct model.

**Only token pricing reads them** ([#31](https://github.com/geekinasuit/obolus/issues/31)). After
validation, so that a malformed rate is still reported with its specific defect,
`require_backend_rates` checks them against the selected rate: under `token` every backend must
declare at least one rate, and under any other rate a declared rate is refused as inert. A backend
that rates some of its models and not others is accepted; a paid request for one of the unrated
models is the per-request `400` described under `TokenPrice` above.

### Boot refusals

A gateway that priced wrongly — or advertised an amount it would not charge — is worse than one
that will not start. Every misconfiguration below is a boot refusal, fired **before** the banner,
so a refused configuration never first advertises anything (the same discipline the arming guard
follows). The rate parameters, not a computed quote, are what the banner prints when the gateway
does start: per-backend cost makes quotes vary, so a single boot-time number would drift — the
margin is stated once on the rate line and each backend's cost on its own line.

- **Unknown rate.** `OBOLUS_PRICING` names something that is not `static`, `cost-plus` or `token`
  (a typo, or an unexpanded `${VAR}` that arrived empty) — refused rather than guessed, so a
  mistyped rate never silently falls back to a price the operator did not choose.
- **Missing / malformed / zero cost or margin.** Cost-plus infers no money value, so a missing
  margin is a refusal, not a default; a missing *cost* is refused too, but as a coverage check
  over the backends (below), since the cost lives on the backend. A zero cost is refused
  specifically: there is nothing to mark up (any margin on zero is still zero), and a zero quote
  would reach the deferred zero-settle path. Serving free is a separate rate, not cost-plus.
- **Cost-plus with a backend that declares no cost.** The rate marks up each backend's own cost,
  so every backend needs one; guessing a cost is the fail-open these refusals exist to prevent.
  Refused, naming the backends that lack a cost. (This is the cross-source coverage check described
  under [the granularity decision](#the-granularity-decision) — it needs both the rate and the
  registry, so it does not live in `select_pricing`.)
- **A backends file alongside `OBOLUS_UPSTREAM_COST`.** With a file, cost is declared per entry, so
  the single-backend variable would sit inert. Refused unconditionally on presence — mirroring the
  existing refusal of a backends file alongside `OBOLUS_UPSTREAM_URL`.
- **Cost-plus alongside multi-chain `OBOLUS_ACCEPTS`.** One declared cost is ambiguous across
  several networks carrying different assets and decimals — the denomination crossing this rate
  does not yet make. Cost varies by *backend*, but a single backend's cost is still one atomic
  amount in one asset; several assets is the deferred cross-asset work. Refused until per-chain
  cost lands. The refusal keys on `OBOLUS_ACCEPTS`'s presence, not its length, so a one-entry array
  is refused too and pointed at the single-chain variables, as token pricing's refusal is.
- **Cost-plus alongside an explicit `OBOLUS_PRICE`.** Under cost-plus the amount comes from cost
  and margin, so a configured price would sit inert — the silently-ignored-config surprise. Keyed
  on whether the price was *explicitly set*, so an operator who never set it (and gets its
  default) is not refused on a default they do not know exists.
- **Orphaned cost-plus parameters.** `OBOLUS_UPSTREAM_COST` / `OBOLUS_MARGIN_BPS` set without
  `cost-plus` selected would sit inert — refused rather than dropped. Its per-backend twin: a
  backend that declares a `"cost"` under a non-cost-plus rate is refused too, naming the entry.
  Both hold under `token` as under `static`: token rates are the client's price, with no cost to
  mark up and no margin on top.
- **Token pricing alongside multi-chain `OBOLUS_ACCEPTS`, or an explicit `OBOLUS_PRICE`.** Refused
  for cost-plus's reasons: a rate is in atomic units of one asset, and under rates a configured
  price would sit inert.
- **Token rates.** Malformed rates are refused naming the backend, model and field. Under `token`,
  a backend that declares no rates is refused, naming it, since it could serve no paid request;
  under any other rate, valid rates are refused as inert, naming the backends (see
  [Token rates](#token-rates)). `OBOLUS_MODEL_RATES` alongside a backends file, or set but empty,
  is refused too.
- **Incomplete or invalid promotional window.** The three promotional variables are all-or-none; a
  partial set is refused, naming what is missing, rather than silently dropped (the `select_promo`
  twin of orphaned cost-plus parameters). And each of a zero discount (a promotion that discounts
  nothing is the base rate), a discount of 100% or more (that is *free*, a separate rate), an empty
  or inverted window (`start >= end`), and a window already closed at boot (`end <= now` — its
  banner would advertise a discount no client could get) is refused before the banner.

## The granularity decision

The vision names an open question: *at what level does an operator specify prices — global,
per-backend, per-model, per-client?* The [frame](#the-frame-cost-and-quote-are-two-different-denominations)
resolves it by separating the axes.

**Decided:**

- **Per-backend cost** is the level built (and now shipped). It is the concrete operator need —
  resold APIs and local models have genuinely different costs — and it fit the seam and registry
  unchanged (`PriceContext` already carries the routed backend).
- **Margin stays gateway-wide.** Margin is a business policy, not a per-backend fact. Per-backend
  margin is a trivial later addition if a need appears; it is not built now.

**Deliberately deferred, with the reason:**

- **Per-model cost.** The seam already carries `model`, so this is a config-shape question, not a
  structural one. Deferred because a backend commonly maps to one upstream pricing tier, and
  per-model cost multiplies configuration for a need that has not yet appeared. Deferring it costs
  nothing structurally. Per-model *token rates* are a separate thing, for token pricing; see
  [Token rates](#token-rates).
- **Per-client pricing.** Needs a notion of client identity that the stateless gateway does not
  have. Out of scope for the current milestone.
- **Cross-asset (multi-chain) cost-plus.** The denomination crossing. See below.

### How per-backend cost is declared

Cost is a fact about a backend, so it is declared with the backend. This follows the config model
already in place, where a multi-backend gateway is defined by a JSON file and a single-backend
gateway by environment variables:

- **Single-backend (no backends file).** `OBOLUS_UPSTREAM_COST` is the sole backend's cost — the
  gateway-wide value *is* per-backend when there is one backend. `main` attaches it to that
  backend at boot.
- **Multi-backend (`OBOLUS_BACKENDS_FILE`).** Each backend entry declares its own `"cost"`, in
  atomic units, as a string (an atomic amount can exceed the range a JSON number represents
  exactly, and every other atomic amount in the config is already a string). `OBOLUS_MARGIN_BPS`
  stays gateway-wide.

Two boot refusals guard this, each modeled on a rule already shipped:

- **A backends file set alongside `OBOLUS_UPSTREAM_COST`** is refused, unconditionally: if a file
  is present, cost comes from the file. This mirrors the refusal of a backends file alongside
  `OBOLUS_UPSTREAM_URL` — the file supersedes the single-backend variables.
- **Under cost-plus, every backend in the registry must declare a cost.** A backend without one
  cannot be marked up, and guessing a cost is exactly the fail-open the boot refusals exist to
  prevent. The refusal names the backends that are missing a cost, so an operator knows what to
  fix. A malformed or zero per-entry cost is refused where the backend entry is validated (the
  same place a bad `baseUrl` is caught), naming the offending backend — so the cost-coverage check
  is the clean question "is a cost present on every backend," not "present and parseable." Its
  mirror image also holds: a backend that declares a cost under a non-cost-plus rate is refused,
  since the cost would sit unread.

### Where the checks live in the boot sequence

Per-backend cost is declared in the backends file but the rate is selected from the environment,
so cost *completeness* is a cross-source check: it needs both the parsed registry and the selected
rate. It cannot live inside `select_pricing`, which sees the environment only. It is a distinct
validation stage (`require_backend_costs`), run after both parses and before the banner. The two
stages per-backend cost adds to the boot are the per-entry cost parsing (in the registry build)
and this cross-source coverage check.

```mermaid
flowchart TB
  be["build backends registry<br/>(per-entry cost parsed + validated here —<br/>malformed / zero cost refused, names the id)"] --> reqs["parse payment requirements"]
  reqs --> sel["select_pricing (env)<br/>rate + gateway-wide margin"]
  sel --> cov{"require_backend_costs:<br/>cost-plus → every backend has a cost?<br/>other rate → no backend has a cost?"}
  cov -->|"no → name the offending ids"| refuse(["refuse to start"])
  cov -->|"yes"| rates{"require_backend_rates:<br/>token → every backend has rates?<br/>other rate → no backend has rates?"}
  rates -->|"no → name the offending ids"| refuse
  rates -->|"yes"| arm["check_arming → witness"]
  arm --> gw["build gateway + install determiner"]
  gw --> banner["banner (rate parameters, not a quote)"]
```

## Deferred work

**Cross-asset (multi-chain) cost-plus — the denomination bridge.** To price cost-plus across
several chains, a declared cost has to be denominated in a **reference unit** (say, a fiat cost or
a chosen reference asset), and each advertised chain needs a **conversion rate** from that
reference unit to the chain's atomic units. That conversion is the real design work: it needs a
rate source, and it introduces staleness (a rate is only as good as its last update) and
cross-decimal rounding — both of which must fail closed (a stale or missing rate refuses to quote
rather than guessing). Until that bridge exists, cost-plus stays single-chain and the multi-chain
combination is refused at boot. The single-chain restriction is not a wart to remove; it is the
absence of a bridge that has not been designed.

**Per-model and per-client cost**, as above — supported by the seam, deferred by config scope.

**Refund / failure semantics.** Paid, then the backend errors or times out: refund, retry, or
credit? The gateway has no refund path today and refuses to charge for work it cannot route, but a
mid-stream failure after settlement is an open question an x402 business ultimately has to answer.
It is a settlement-path concern, adjacent to pricing but not decided by it.

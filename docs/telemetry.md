# Obolus — Telemetry

This document describes what Obolus records about each request, so that an operator can reckon
revenue against cost per backend, model, and chain. It covers the seam, the one event per request,
the rules that decide an event's cost and revenue, and the line format an operator's tooling reads.

It assumes the request path from [`architecture.md`](architecture.md) and the cost/quote
vocabulary from [`pricing.md`](pricing.md). It marks what is built today and what is planned.

## Status

- **Built:** the `Telemetry` seam, the per-request event, the accounting rules, the JSON line
  format, a test sink that asserts the event stream in hermetic tests, and the default sink the
  `obolus` binary installs — one JSON line per request on stdout, written off the request path, and
  dropping (and counting) lines rather than ever blocking a request.
- **Out of scope:** OpenTelemetry, Kafka, and database transports. The seam is shaped for them; see
  [Adding a transport](#adding-a-transport).

## Turning it on

The binary writes the stream to **stdout** by default. Nothing else goes to stdout — the startup
banner and every diagnostic go to stderr — so stdout can be piped straight into a collector.

| `OBOLUS_TELEMETRY` | Effect |
|---|---|
| unset, or `stdout` | One JSON line per request on stdout. |
| `off` | Nothing is recorded. |

Any other value is refused at startup, before the gateway advertises anything, so a typo cannot
silently leave telemetry on or off. The startup banner names the sink in use on a line beginning
`obolus: telemetry:`.

Every request that reaches the completion handler writes a line, including an unpaid one answered
with a 402 challenge. So anyone who can reach the gateway can make it write lines, as fast as it
will answer them. The queue bounds the memory that costs, but the disk behind stdout is the
operator's to rotate or cap. `off` is the switch for a deployment that does not want the stream.

## The seam

```rust
trait Telemetry: Send + Sync {
    fn record(&self, event: RequestEvent);
}
```

A sink is installed with `Gateway::with_telemetry`, the same way a price rate is installed with
`with_price_determiner`. Three properties are load-bearing:

- **One event per request, recorded once.** The completion route keeps a recorder for the request
  and records its event when the recorder is dropped. On a finished request that happens after the
  response is decided, and every exit — including an unroutable request — has to name an outcome
  for the code to compile. When a client disconnects mid-request, the server drops the handler
  wherever it is waiting, and the recorder goes with it, so that request is recorded too, as
  `abandoned`.
- **Recording never fails a request.** `record` returns nothing, and the gateway calls it through a
  wrapper that contains a panicking sink. On a finished request it runs after the response is
  decided — including, on a paid request, the receipt for a charge that has already landed.
- **A sink must not block.** `record` runs on the request path. A sink that does I/O must hand the
  event to a bounded queue and drop, rather than wait, when that queue is full.

## Why one event, not one per stage

The issue asks for request, price-quoted, verify, settle, cost, and revenue. Those are all fields
of **one** terminal record rather than six separate events. A per-stage stream needs a correlation
id to be put back together, and reassembly is where accounting goes wrong: a lost "settled" line
after a kept "verified" line is a request that looks free. A single record can be summed without
being joined to anything.

## Where each request ends

Every request that reaches the completion handler ends in exactly one of these outcomes. A request
the HTTP layer refuses before the handler runs — a wrong method, a body over the size limit, a body
that cannot be read — is not recorded; none of those reach pricing, payment, or a backend.

```mermaid
flowchart TB
  req(["request"]) -.->|"client disconnects<br/>before a response"| abandoned["abandoned"]
  req --> keys{"top-level key that<br/>folds to model or<br/>max_tokens but isn't it?"}
  keys -->|"yes"| ambiguous["ambiguous_key"]
  keys --> route{"route model<br/>to a backend"}
  route -->|"no backend"| unroutable["unroutable"]
  route --> token{"honoured<br/>bearer token?"}
  token -->|"yes"| tfwd{"forward"}
  tfwd -->|"error"| t_unavail["upstream_unavailable"]
  tfwd -->|"non-2xx"| t_refused["upstream_refused"]
  tfwd -->|"2xx"| served["served"]
  token -->|"no"| cap{"body read in full,<br/>output bounded within<br/>the output cap?"}
  cap -->|"no"| capped["output_cap_refused"]
  cap --> rated{"token pricing:<br/>model has a rate<br/>on its backend?"}
  rated -->|"no"| unpriced["unpriced_model"]
  rated --> hdr{"PAYMENT-SIGNATURE<br/>present?"}
  hdr -->|"no"| required["payment_required"]
  hdr -->|"undecodable"| malformed["payment_malformed"]
  hdr --> match{"matches an offered<br/>option, method and flow,<br/>no server-owned extension field?"}
  match -->|"no"| unmatched["option_unmatched"]
  match --> verify{"verify"}
  verify -->|"rejected"| v_rej["verify_rejected"]
  verify -->|"unavailable"| v_unavail["verify_unavailable"]
  verify -->|"window, less the<br/>settle reserve, used up"| w_elapsed["payment_window_elapsed"]
  verify --> fwd{"forward"}
  fwd -->|"no head before the<br/>payment window, less<br/>the settle reserve"| w_elapsed
  fwd -->|"error"| u_unavail["upstream_unavailable"]
  fwd -->|"non-2xx"| u_refused["upstream_refused"]
  fwd --> settle{"settle"}
  settle -->|"rejected, or receipt<br/>says unsuccessful"| s_rej["settle_rejected"]
  settle -->|"unavailable"| s_unavail["settle_unavailable"]
  settle -->|"success"| settled["settled"]
```

`ambiguous_key` is a body with a top-level key such as `MODEL` or `Max_Tokens`: one that a
case-insensitive JSON reader, like the Go decoder behind Ollama, would take for `model` or
`max_tokens`, while an exact reader ignores it. It is refused with a `400` before routing, like
`unroutable`, so it has no access path or backend and is never charged. It is a separate outcome
because the request may well have named a model a backend serves: what it says is that the body
used a key readers disagree on, not that it asked for a model nobody serves
([#122](https://github.com/geekinasuit/obolus/issues/122)). The refused key is not recorded.

`output_cap_refused` is a paid request that does not bound its output within the gateway's cap
(`OBOLUS_MAX_OUTPUT_TOKENS`): its body could not be read in full, it has no `max_tokens`, one that
is not a positive integer, or one above the cap, or, on an `openai-compat` backend, it carries
`max_completion_tokens`, `best_of`, or an `n` other than 1, which the backend might honour to
generate more ([#31](https://github.com/geekinasuit/obolus/issues/31)). It is refused with a `400` on the
paying path, after routing and before pricing, so it has `access: "payment"` and a backend but no
offers, and is never charged. A bearer-token request is not capped and never ends here.

`unpriced_model` occurs only under token pricing (`OBOLUS_PRICING=token`): a paid request that
passed the output cap but names a model its backend has no token rate for, or names no model at
all ([#31](https://github.com/geekinasuit/obolus/issues/31)). It is refused with a `400` after the
cap and before pricing, so like `output_cap_refused` it has `access: "payment"` and a backend but
no offers, and is never charged. A bearer-token request is not priced and never ends here.

## Cost and revenue

These two fields are derived from the outcome and whether the upstream was called. The gateway
never sets them directly, so the rules live in one place.

| Field | Rule |
|---|---|
| `cost` | The routed backend's **declared** per-request cost if the upstream was called, `"0"` if it was not, and `null` if it was called but the backend declares no cost. |
| `revenue` | The paid option's amount on `settled`; `null` on `settle_unavailable`, and on `abandoned` once settlement had begun; `"0"` on every other outcome. |

The details that matter:

- **A cost is charged whenever the upstream was called**, however the request then ended. The case
  this exists to expose is a request whose upstream served and whose settlement then failed: the
  backend did the work and nothing was charged. That is `settle_rejected` with a non-zero `cost` and
  `revenue: "0"`. An `upstream_unavailable` or `upstream_refused` also carries the declared cost:
  whether a backend bills a failed or refused call depends on the backend and is not knowable from
  the gateway, and overstating a loss is the safer error than hiding one.
- **`payment_window_elapsed` is a slow answer, not a dead one.** Too little of the payment's window
  was left to settle, so the gateway gave up and charged nothing. `upstream_invoked` says which side
  was slow. When it is `true`, the upstream's response head had not arrived; the event carries the
  declared cost, since the model may have kept working, and a run of these means the window
  (`OBOLUS_MAX_TIMEOUT_SECS`) is short for the model behind it. When it is `false`, verify alone
  used up the window; the event carries `"0"`, and a run of these points at a slow facilitator.
- **An unknown cost is `null`, never `"0"`.** Under the static and token rates no backend declares a
  cost, so every served request records `cost: null`. A zero would read as free. Revenue-versus-cost
  is computable only under the cost-plus rate, where every backend is required to declare a cost.
- **Revenue is the price charged,** the quoted amount of the option the payment matched. The
  settlement receipt carries no amount of its own. The gateway checks that the option the client
  names carries the quoted amount, but never opens the signed authorization, so it never checks the
  amount actually signed: the facilitator does. So how revenue compares with what moved depends on
  the chain family's `exact` rule, and on the facilitator enforcing it:
  - **EVM:** the authorized amount must equal the quote. The
    [core spec](https://github.com/x402-foundation/x402/blob/main/specs/x402-specification-v2.md)'s
    error `invalid_exact_evm_payload_authorization_value_mismatch` (§9) is for an amount that "does
    not exactly match". Revenue is what moved.
  - **Solana:** the transfer must be *at least* the amount
    ([`scheme_exact_svm.md`](https://github.com/x402-foundation/x402/blob/main/specs/schemes/exact/scheme_exact_svm.md)).
    A payer may overpay, which the spec tolerates for smart wallets that round fees, but never
    underpay. So revenue is at most what moved: the excess moves but is not recorded.
  - **Any other network**, whether from the testnet allowlist (`TESTNET_NETWORKS` in
    `obolus/src/arming.rs`) or armed by name: this document records no amount rule. Revenue is the
    quote, and how it compares with what moved is unverified.
- **`settle_unavailable` records no revenue**, and neither does an `abandoned` request whose
  settlement had begun. The settle call may or may not have landed; whether funds moved on chain is
  not something the gateway can know. Reconcile these against the chain using the paid option's
  network and asset.
- **`settled` means the charge landed when the upstream's response head arrived**, not that the
  whole body reached the client. A stream that dies after settlement is still `settled`. This is
  the known gap described in [`architecture.md`](architecture.md#a-paid-request).
- **Token-path requests carry cost and no revenue.** They are served without payment, so they are
  pure cost to the operator — worth seeing, not hiding.

## The line format

A sink that writes text writes each event as one line of JSON. This is the contract an operator's
tooling reads. The stream carries two kinds of line, told apart by `kind`: one `request` line per
request, and an occasional `dropped` line reporting lines the sink had to discard.

### Request lines

The example below is a copy of the line the test `the_json_line_matches_the_documented_schema` (in
`obolus/src/telemetry.rs`) pins the code to, so that test is the authority if the two ever
disagree.

```json
{"v":1,"kind":"request","ts_ms":1700000000000,"outcome":"settled","access":"payment","backend":"local","model":"llama3","offers":[{"scheme":"exact","network":"test-network","asset":"0xTEST-ASSET","amount":"1000"}],"paid":{"scheme":"exact","network":"test-network","asset":"0xTEST-ASSET","amount":"1000"},"upstream_invoked":true,"upstream_status":200,"cost":"800","revenue":"1000","transaction":"0xTEST-TX","quote_input_tokens":null,"quote_max_tokens":null}
```

Under token pricing the last two keys carry the quote's inputs instead, as
`a_token_priced_line_carries_the_quote_inputs` pins:

```json
…,"quote_input_tokens":512,"quote_max_tokens":1000}
```

| Key | Type | Meaning |
|---|---|---|
| `v` | integer | Line format version, currently `1`. Bumped when a field changes meaning or is removed. Adding a field, or a new value of an enumerated field such as `outcome`, does not bump it, so ignore keys you do not know and handle values you do not know. |
| `kind` | string | `"request"`. |
| `ts_ms` | integer | Unix milliseconds when the event was recorded, stamped once by the gateway rather than by each sink. |
| `outcome` | string | One of the outcomes above. New outcomes can be added without a version bump. |
| `access` | string \| null | `"payment"` or `"token"`; `null` only for `unroutable` and `ambiguous_key`, which are decided first. |
| `backend` | string \| null | The routed backend's id; `null` for `unroutable` and `ambiguous_key`. |
| `model` | string \| null | The model the request named, cut to at most 256 bytes; `null` if it named none. |
| `offers` | array | Every option quoted to this request, at its determined price. Empty off the payment path, and on `output_cap_refused` and `unpriced_model`, which are refused before anything is quoted. |
| `paid` | object \| null | The offered option the payment matched, once one did. |
| `upstream_invoked` | bool | Whether the upstream was called. |
| `upstream_status` | integer \| null | The upstream's response status, when it produced one. |
| `cost` | string \| null | See [Cost and revenue](#cost-and-revenue). |
| `revenue` | string \| null | See [Cost and revenue](#cost-and-revenue). |
| `transaction` | string \| null | The settlement transaction, on `settled` when the facilitator reported one. |
| `quote_input_tokens` | integer \| null | Under token pricing, the input-token estimate the quote was computed from: the request body's length in bytes divided by 4, rounded up (see [pricing](pricing.md)). `null` under any other rate, off the payment path, and on an outcome refused before pricing. Added within version `1`. |
| `quote_max_tokens` | integer \| null | Under token pricing, the request's `max_tokens`, at which the quote prices output. `null` exactly when `quote_input_tokens` is. Added within version `1`. Together the two say what a token quote assumed, the ground a finer output price and an overpayment remedy would be measured against ([#120](https://github.com/geekinasuit/obolus/issues/120)). |

Every key is always present on a request line, `null` where it does not apply, so a consumer reads
a fixed set of keys. Every amount is a decimal string of atomic units, the same shape as x402's
`amount`, because an amount can exceed what a JSON number holds exactly.

A string can carry text the client chose, such as `model`. Characters that would change how a line
looks in a terminal or log viewer are written as JSON escapes rather than raw: control
characters (C0, DEL, C1), the line and paragraph separators U+2028 and U+2029, and the
bidirectional formatting characters, such as U+202E. A JSON reader decodes them back to the same
characters, so nothing is lost. Other non-ASCII text is written as it is. The test
`no_string_field_carries_a_raw_character_that_rewrites_a_line` pins this.

### Dropped lines

```json
{"v":1,"kind":"dropped","ts_ms":1700000000000,"dropped":7}
```

The sink queues events and writes them from a thread of its own, so that a slow or stuck stdout
never holds up a request. When the queue is full, a new event is discarded rather than waited for,
and counted. The count is written as a `dropped` line before the next request line, or within about
a second if no request follows. `dropped` is the number of request events lost since the previous
`dropped` line, and `ts_ms` is when the count was written. The test
`a_dropped_line_matches_the_documented_schema` pins this line.

A `dropped` line says how many events were lost, not which ones. Some of the request lines written
just after it may have been queued before those events were lost. So totals summed over a stretch of
the stream that contains `dropped` lines are lower bounds.

A consumer that sums revenue or cost must filter on `kind` rather than assume every line is a
request.

The queue holds 1024 events. The only part of an event a caller controls is the model name, cut to
256 bytes; the rest comes from configuration or the facilitator. So a full queue holds on the order
of a megabyte, however hard it is driven. Events still queued when the process exits are lost, and
a process that is killed does not write a `dropped` line for them.

### What is never recorded

The bearer token, the payment payload, the request and response bodies, the payer's address, and
any free-text error. Facilitator reasons and transport errors can name internal hosts, so they go
to stderr; an event says only *which* outcome occurred.

The stream is pseudonymous, not anonymous: a settled event carries the settlement `transaction`,
and on a public chain that transaction names the payer to anyone who looks it up. Treat the stream
with the care that implies.

## Reading it: revenue against cost per channel

"Channel" is not fixed by the product yet, so every event carries each dimension it could mean:
the backend, the model, and the paid option's network and asset. Group by whichever you need and
sum `revenue` and `cost`.

`cost` and `revenue` are only comparable when they are in the same units, and today that holds
exactly when the cost-plus rate is in use. Cost-plus is single-chain, so a backend's declared cost
and the one advertised asset are the same atomic units (see [`pricing.md`](pricing.md)). Summing
revenue across two different assets, or comparing a multi-chain revenue against a cost, needs the
denomination bridge that pricing has not built yet.

## Adding a transport

A transport is a `Telemetry` implementation that serializes the event (or maps its fields onto its
own schema) and ships it. `LineSink` in `obolus/src/telemetry.rs` is the pattern to follow:

- `record` offers the event to a bounded channel with a non-blocking send, and returns;
- a dedicated thread drains the channel, serializes each event there rather than on the request
  path, and writes it;
- a full channel drops the event and counts the drop, and the count goes into the stream itself, so
  loss is never silent;
- a failed write is reported once on stderr, and the thread keeps draining, so the queue never backs
  up into `record`.

`LineSink::spawn` takes any `std::io::Write`, so a transport that is a byte stream — a file, a
socket, a pipe to a collector — needs no new sink at all. A transport with its own schema implements
`Telemetry` and also overrides `description`, which is the text the startup banner prints for it.

Events still in the queue when the process exits are lost. A transport that must not lose events
belongs out of process, which is the direction [`vision.md`](vision.md) sets for telemetry.

//! The service behind the toll booth.
//!
//! Obolus is a gateway, so the thing it guards is a seam too. Phase A has `FakeUpstream`, which
//! is `#[cfg(test)]`-only and absent from every shipped build; the real HTTP implementation that
//! talks to Ollama lands at A3 alongside the delegating facilitator, because both need the same
//! HTTP client and both are the parts that touch the outside world.
//!
//! The response is split into a *head* (status + content type) and a streaming body on
//! purpose — see [`crate::gateway`] for why that split decides when we charge.

use std::future::Future;
use std::pin::Pin;
// Used only by the test-only fake below; gated so the `obolus` binary carries neither.
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(test)]
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::{
    header::{AUTHORIZATION, CONTENT_TYPE},
    Request, StatusCode,
};
use http_body_util::Full;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;

use crate::tls::{self, HttpsConnector};

/// Whether `url` names an origin the upstream client can reach: `http://` or `https://`, the scheme
/// matched case-insensitively. Every place that accepts an upstream origin at startup asks this, so
/// the accepted schemes are decided once.
pub fn is_reachable_origin(url: &str) -> bool {
    let lowered = url.to_ascii_lowercase();
    lowered.starts_with("http://") || lowered.starts_with("https://")
}

/// Why the upstream service could not be reached or refused to start a response.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
#[error("upstream unavailable: {0}")]
pub struct UpstreamError(pub String);

/// An upstream response whose head has arrived but whose body may still be streaming.
pub struct UpstreamResponse {
    pub status: StatusCode,
    pub content_type: Option<String>,
    pub body: Body,
}

/// Forward a request to the guarded service.
///
/// Object-safe on purpose. `forward` hands back a boxed future rather than `impl Future` so a
/// gateway can hold `Arc<dyn Upstream>` and dispatch to a backend chosen at runtime — the seam a
/// third party plugs a new backend into without patching Obolus. The cost is one allocation per
/// request, on a path that is already about to do network I/O; the return of that is a heterogeneous
/// open set of backends where a compile-time type parameter allowed exactly one.
pub trait Upstream: Send + Sync + 'static {
    /// Send `body` upstream and return as soon as the response *head* is known, without
    /// waiting for the body. The gateway relies on that timing.
    ///
    /// The future borrows `self` (the `'_`), so an implementation may read its own fields across
    /// the await without cloning them out first.
    fn forward(
        &self,
        body: Bytes,
    ) -> Pin<Box<dyn Future<Output = Result<UpstreamResponse, UpstreamError>> + Send + '_>>;
}

/// An in-process upstream for hermetic tests and local development.
///
/// Its body is a real multi-chunk stream rather than one buffered blob, so tests exercise the
/// gateway's streaming path instead of quietly proving that a one-chunk response works.
///
/// Gated to `cfg(test)`: the `obolus` binary compiles the library without `cfg(test)`, so this
/// fake cannot be wired into a shipped gateway (#17) — the compiler enforces it.
#[cfg(test)]
pub struct FakeUpstream {
    status: StatusCode,
    content_type: Option<String>,
    chunks: Vec<&'static str>,
    error: Option<String>,
    /// Set to fail the body *after* the head has been returned.
    midstream_error: Option<String>,
    /// Set to never return a head at all: `forward` counts the call and then pends forever.
    hangs: bool,
    /// How many times `forward` was called.
    ///
    /// The access tests need "we did not serve" as a positive assertion. A 402 alone cannot
    /// supply it — a request that reached the upstream and then failed for some unrelated reason
    /// looks the same from outside as one the guard correctly refused.
    forwards: UpstreamCalls,
}

/// A shared count of `forward` calls, readable while the fake is owned by a gateway.
#[cfg(test)]
#[derive(Clone, Default)]
pub struct UpstreamCalls(Arc<AtomicUsize>);

#[cfg(test)]
impl UpstreamCalls {
    pub fn count(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

/// The content type a well-behaved streaming model sends. Used only by the test-only
/// [`FakeUpstream`], so it is gated to `cfg(test)` and never compiled into the `obolus` binary.
#[cfg(test)]
const EVENT_STREAM: &str = "text/event-stream";

#[cfg(test)]
impl FakeUpstream {
    /// Streams a small multi-chunk body, as a token-streaming model would.
    pub fn streaming() -> Self {
        Self {
            status: StatusCode::OK,
            content_type: Some(EVENT_STREAM.to_string()),
            chunks: vec![
                "data: {\"choices\":[{\"delta\":{\"content\":\"Hel\"}}]}\n\n",
                "data: {\"choices\":[{\"delta\":{\"content\":\"lo\"}}]}\n\n",
                "data: [DONE]\n\n",
            ],
            error: None,
            midstream_error: None,
            hangs: false,
            forwards: UpstreamCalls::default(),
        }
    }

    /// A handle on how many times this fake was actually reached.
    pub fn calls(&self) -> UpstreamCalls {
        self.forwards.clone()
    }

    /// A normal streaming response, but carrying a content type the caller supplies — used to
    /// prove the gateway survives an upstream header value that is not header-safe.
    pub fn streaming_with_content_type(content_type: impl Into<String>) -> Self {
        Self { content_type: Some(content_type.into()), ..Self::streaming() }
    }

    /// The upstream answered, but with an error status (a bad model name, say).
    pub fn refusing(status: StatusCode) -> Self {
        Self {
            status,
            content_type: Some("application/json".to_string()),
            chunks: vec!["{\"error\":\"upstream refused\"}"],
            error: None,
            midstream_error: None,
            hangs: false,
            forwards: UpstreamCalls::default(),
        }
    }

    /// The upstream could not be reached at all.
    pub fn unreachable(reason: impl Into<String>) -> Self {
        Self {
            status: StatusCode::OK,
            content_type: None,
            chunks: vec![],
            error: Some(reason.into()),
            midstream_error: None,
            hangs: false,
            forwards: UpstreamCalls::default(),
        }
    }

    /// The upstream was reached and never answered: no head, no error, ever. The shape of a
    /// non-streaming generation that outlasts everything waiting on it.
    pub fn hanging() -> Self {
        Self { hangs: true, ..Self::streaming() }
    }

    /// A `200 OK` head, then a body that dies partway through.
    ///
    /// This is the shape the gateway *cannot* protect against, and it exists so that fact is
    /// visible and tested rather than implied by its absence. A token-streaming upstream sends
    /// its head before it has generated anything, so committing at head-time proves the request
    /// was accepted — not that it will be answered. See [`crate::gateway`] for the bound on
    /// what "costs the client nothing" actually covers.
    pub fn failing_midstream() -> Self {
        Self {
            status: StatusCode::OK,
            content_type: Some(EVENT_STREAM.to_string()),
            chunks: vec!["data: {\"choices\":[{\"delta\":{\"content\":\"Hel\"}}]}\n\n"],
            error: None,
            midstream_error: Some("upstream closed the connection".to_string()),
            hangs: false,
            forwards: UpstreamCalls::default(),
        }
    }

    /// What [`streaming`](Self::streaming) will emit, concatenated — for test assertions.
    pub fn streamed_text() -> String {
        Self::streaming().chunks.concat()
    }
}

#[cfg(test)]
impl Upstream for FakeUpstream {
    fn forward(
        &self,
        _body: Bytes,
    ) -> Pin<Box<dyn Future<Output = Result<UpstreamResponse, UpstreamError>> + Send + '_>> {
        Box::pin(async move {
            // Counted before the error arm: reaching an upstream that then refuses is still reaching
            // it, and the access tests care about arrival, not outcome.
            self.forwards.0.fetch_add(1, Ordering::SeqCst);
            if self.hangs {
                std::future::pending::<()>().await;
            }
            if let Some(reason) = &self.error {
                return Err(UpstreamError(reason.clone()));
            }
            let mut chunks: Vec<Result<Bytes, std::io::Error>> =
                self.chunks.iter().map(|c| Ok(Bytes::from_static(c.as_bytes()))).collect();
            if let Some(reason) = &self.midstream_error {
                chunks.push(Err(std::io::Error::other(reason.clone())));
            }
            Ok(UpstreamResponse {
                status: self.status,
                content_type: self.content_type.clone(),
                body: Body::from_stream(futures_util::stream::iter(chunks)),
            })
        })
    }
}

/// How long to wait for the response *head* before treating the upstream as unreachable.
///
/// Generous by design. `forward` resolves when the head arrives, and Ollama's timing splits on
/// `stream`: a streaming request sends its head at the first token (this bounds time-to-first-
/// token), but a **non-streaming** request (`stream:false`) withholds the head until generation
/// is complete — so for that shape this bounds *total generation time*, not connection setup.
/// (Measured on a local model: `stream:false` head at t=complete; `stream:true` head at first
/// token.) It is a hang-guard against an upstream that never answers, not a latency policy: the
/// failure lands after `verify` and before `settle`, so too tight a bound turns a slow-but-fine
/// completion into a 502 the client was never charged for. Set it well above the slowest
/// legitimate completion; the binary exposes `OBOLUS_UPSTREAM_HEAD_TIMEOUT_SECS` to tune it.
const DEFAULT_HEAD_TIMEOUT: Duration = Duration::from_secs(600);

/// The real upstream: a streaming reverse proxy to an OpenAI-compatible `/v1/chat/completions`
/// endpoint. Ollama's `/v1` speaks that shape, and so does any OpenAI-compatible origin — a local
/// server, or a hosted API reached through the bearer set by
/// [`with_bearer_token`](OllamaUpstream::with_bearer_token).
///
/// [`forward`](OllamaUpstream::forward) returns the moment the response *head* arrives; the body
/// then streams lazily as `hyper`'s `Incoming`, so the model's output is never buffered before
/// the gateway has decided whether to charge. That timing is the whole point of the head/body
/// split — see [`crate::gateway`].
///
/// It speaks `http://` to a local origin such as Ollama (`http://127.0.0.1:11434`) and `https://`
/// to a hosted one, on the same connector as the facilitator client (`crate::tls`): compiled-in
/// roots, verification always on.
///
/// The type deliberately has no `Debug` derive: the bearer is a live credential, and a derived
/// `Debug` is the usual way one leaks into a log line or a panic message.
pub struct OllamaUpstream {
    /// Origin only — scheme + host + port, no trailing slash, no path
    /// (e.g. `http://127.0.0.1:11434`). The endpoint path is appended per request.
    base_url: String,
    client: Client<HttpsConnector, Full<Bytes>>,
    /// Deadline for the response head to arrive; see [`DEFAULT_HEAD_TIMEOUT`].
    head_timeout: Duration,
    /// The `Authorization: Bearer …` value sent upstream, if any. `None` for a keyless origin
    /// (Ollama, a local OpenAI-compatible server). Never logged, never in an error message, never
    /// `Debug`-formatted — see the type doc.
    bearer: Option<String>,
}

impl OllamaUpstream {
    /// Build a proxy to the origin at `base_url` (e.g. `http://127.0.0.1:11434`, or an `https://`
    /// hosted API), trusting the compiled-in roots for an `https://` one.
    ///
    /// The client pools connections, so construct one and share it; a fresh client per request
    /// would defeat keep-alive.
    pub fn new(base_url: impl Into<String>) -> Self {
        Self::with_connector(base_url, tls::connector())
    }

    /// [`new`](Self::new) over a given connector. Tests pass one that trusts a CA they minted.
    fn with_connector(base_url: impl Into<String>, connector: HttpsConnector) -> Self {
        // Trim trailing slashes so a base of `http://host:11434/` (common in hand-entered config)
        // does not produce `//v1/chat/completions` — Ollama would 404 that. The endpoint path is
        // always joined with a single leading slash.
        let base_url = base_url.into().trim_end_matches('/').to_string();
        let client = Client::builder(TokioExecutor::new()).build::<_, Full<Bytes>>(connector);
        Self { base_url, client, head_timeout: DEFAULT_HEAD_TIMEOUT, bearer: None }
    }

    /// Override the response-head deadline. The default is generous on purpose: a streaming
    /// completion's head arrives at its first token, but a non-streaming one's arrives only when
    /// generation ends, so the deadline guards against a hang rather than setting a latency target.
    /// Tests use it to force the timeout without waiting the default.
    pub fn with_head_timeout(mut self, head_timeout: Duration) -> Self {
        self.head_timeout = head_timeout;
        self
    }

    /// Send `Authorization: Bearer <token>` on every request — for a hosted OpenAI-compatible API
    /// that authenticates. `token` is the credential itself, already read from wherever it was
    /// referenced; this type only carries and sends it, and never renders it.
    ///
    /// The caller must ensure `token` is a valid HTTP header value (visible ASCII, no controls):
    /// the header is built per request in [`forward`](Self::forward), and an unbuildable value
    /// surfaces there as an `UpstreamError` on every request rather than at construction. The
    /// config loader that reads a key file validates this at startup so that failure is a boot
    /// refusal, not a per-request 500 — see [`crate::backends`].
    pub fn with_bearer_token(mut self, token: impl Into<String>) -> Self {
        self.bearer = Some(token.into());
        self
    }
}

impl Upstream for OllamaUpstream {
    fn forward(
        &self,
        body: Bytes,
    ) -> Pin<Box<dyn Future<Output = Result<UpstreamResponse, UpstreamError>> + Send + '_>> {
        Box::pin(async move {
            let uri = format!("{}/v1/chat/completions", self.base_url);
            let mut builder = Request::post(uri).header(CONTENT_TYPE, "application/json");
            if let Some(bearer) = &self.bearer {
                // The credential lives as one value and is formatted into the header here rather
                // than stored pre-rendered. `http::Error`'s `Display` names no header value, so the
                // `{e}` below cannot echo the bearer; the loader also validates it at boot, so an
                // unbuildable value is refused before any request reaches this line.
                builder = builder.header(AUTHORIZATION, format!("Bearer {bearer}"));
            }
            let request = builder
                .body(Full::new(body))
                .map_err(|e| UpstreamError(format!("could not build upstream request: {e}")))?;

            // Bound the wait for the response *head*. Without this a hung upstream — one that
            // accepted the connection but never answers — blocks forever between `verify` and
            // `settle`, pinning the request in the single state where the client has been charged
            // nothing yet is owed a response. The body is deliberately NOT under this deadline: once
            // the head is in hand the stream's length is the model's business, not a timeout's. See
            // [`DEFAULT_HEAD_TIMEOUT`] for why, for a non-streaming upstream request, this is
            // effectively a whole-generation bound rather than a connection-setup one.
            let response = tokio::time::timeout(self.head_timeout, self.client.request(request))
                .await
                .map_err(|_| {
                    UpstreamError(format!(
                        "upstream sent no response head within {:?}",
                        self.head_timeout
                    ))
                })?
                // With its causes: over TLS the reason an operator can act on (an unknown issuer, a
                // certificate for another name) is in them, not in the client's own message.
                .map_err(|e| UpstreamError(format!("could not reach upstream: {}", tls::with_causes(&e))))?;

            // Split the head off and hand the still-streaming body straight back. Do NOT await or
            // collect the body here: the gateway commits payment at head-time, so buffering the body
            // first would silently turn "charge when the model accepts the request" into "charge only
            // after the full answer streams" — exactly the property the delayed-chunk test guards.
            let (parts, incoming) = response.into_parts();
            let content_type = parts
                .headers
                .get(CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .map(|value| value.to_string());
            Ok(UpstreamResponse { status: parts.status, content_type, body: Body::new(incoming) })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use axum::response::Response;
    use axum::routing::post;
    use axum::Router;
    use futures_util::StreamExt;
    use tokio::net::TcpListener;
    use tokio::sync::Notify;

    /// Bind an ephemeral loopback port, serve `app` on it, and return its origin URL.
    ///
    /// The listener is bound — and so already accepting into the kernel backlog — before the
    /// serve task is spawned, so a client can connect immediately without racing readiness.
    async fn serve(app: Router) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn it_forwards_the_request_body_to_the_completions_endpoint() {
        let seen = Arc::new(Mutex::new(Vec::<u8>::new()));
        let seen_for_server = seen.clone();
        let app = Router::new().route(
            "/v1/chat/completions",
            post(move |body: Bytes| {
                let seen = seen_for_server.clone();
                async move {
                    *seen.lock().unwrap() = body.to_vec();
                    "ok"
                }
            }),
        );
        let base = serve(app).await;

        let sent = Bytes::from_static(b"{\"model\":\"llama\"}");
        let response = OllamaUpstream::new(base).forward(sent.clone()).await.unwrap();
        assert_eq!(response.status, StatusCode::OK);
        // Drain the body so the request has certainly completed before we inspect what arrived.
        let _ = axum::body::to_bytes(response.body, usize::MAX).await.unwrap();

        assert_eq!(seen.lock().unwrap().as_slice(), sent.as_ref());
    }

    /// Capture the `Authorization` header value the upstream sent (or its absence). Shared so a
    /// test can serve on it and then read what arrived.
    async fn serve_capturing_authorization(seen: Arc<Mutex<Option<String>>>) -> String {
        let app = Router::new().route(
            "/v1/chat/completions",
            post(move |headers: axum::http::HeaderMap| {
                let seen = seen.clone();
                async move {
                    *seen.lock().unwrap() = headers
                        .get(AUTHORIZATION)
                        .map(|v| v.to_str().unwrap_or("<non-ascii>").to_string());
                    "ok"
                }
            }),
        );
        serve(app).await
    }

    #[tokio::test]
    async fn it_sends_the_configured_bearer_token() {
        // The openai-compat path: a keyed origin must receive `Authorization: Bearer <token>`, or
        // a hosted API 401s every request. This proves the header is built and sent verbatim.
        let seen = Arc::new(Mutex::new(None));
        let base = serve_capturing_authorization(seen.clone()).await;

        let response = OllamaUpstream::new(base)
            .with_bearer_token("sk-test-secret-123")
            .forward(Bytes::new())
            .await
            .unwrap();
        assert_eq!(response.status, StatusCode::OK);
        let _ = axum::body::to_bytes(response.body, usize::MAX).await.unwrap();

        assert_eq!(seen.lock().unwrap().as_deref(), Some("Bearer sk-test-secret-123"));
    }

    #[tokio::test]
    async fn it_sends_no_authorization_header_by_default() {
        // The Ollama path: a keyless origin must get NO `Authorization` header. A default that
        // sent an empty or stray bearer could trip an origin that rejects a malformed one.
        let seen = Arc::new(Mutex::new(Some("sentinel".to_string())));
        let base = serve_capturing_authorization(seen.clone()).await;

        let response = OllamaUpstream::new(base).forward(Bytes::new()).await.unwrap();
        let _ = axum::body::to_bytes(response.body, usize::MAX).await.unwrap();

        assert_eq!(seen.lock().unwrap().as_deref(), None, "no bearer configured => no header");
    }

    /// Proof of the credential-safety claim on the request-build error, not just a re-derivation of
    /// it. `with_bearer_token` is a `pub` seam whose doc concedes an unvalidated token can reach the
    /// `format!("could not build upstream request: {e}")` line — the config loader validates at boot,
    /// but the library API admits other callers. A header-unsafe token (embedded `DEL`) fails at
    /// `Request::post(..).body()` before any socket opens, and the error must not carry the token.
    /// This pins that `http::Error`'s `Display` names no header value at the crate version we build.
    #[tokio::test]
    async fn a_header_unsafe_bearer_is_not_echoed_in_the_error() {
        // `unwrap_err` would require `UpstreamResponse: Debug` (it holds a `Body`, which is not), so
        // match instead — and a success here is itself the failure to report.
        let err = match OllamaUpstream::new("http://127.0.0.1:1")
            .with_bearer_token("sk-secret\u{7f}bad")
            .forward(Bytes::new())
            .await
        {
            Err(e) => e,
            Ok(_) => panic!("a header-unsafe bearer must fail to build the request, not succeed"),
        };
        assert!(err.0.contains("could not build upstream request"), "expected the build error: {err}");
        assert!(!err.0.contains("sk-secret"), "the bearer must never appear in the error: {err}");
    }

    #[tokio::test]
    async fn it_tolerates_a_trailing_slash_on_the_base_url() {
        // Without normalization a trailing-slash base becomes `//v1/chat/completions`, which the
        // route below would not match — so this fails (404, not OK) if `new` stops trimming.
        let app = Router::new().route("/v1/chat/completions", post(|| async { "ok" }));
        let base = serve(app).await;

        let response =
            OllamaUpstream::new(format!("{base}/")).forward(Bytes::new()).await.unwrap();
        assert_eq!(response.status, StatusCode::OK);
    }

    #[tokio::test]
    async fn it_maps_the_upstream_status_and_content_type() {
        let app = Router::new().route(
            "/v1/chat/completions",
            post(|| async {
                Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "text/event-stream")
                    .body(Body::from("data: hi\n\n"))
                    .unwrap()
            }),
        );
        let base = serve(app).await;

        let response = OllamaUpstream::new(base).forward(Bytes::new()).await.unwrap();
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.content_type.as_deref(), Some("text/event-stream"));
    }

    #[tokio::test]
    async fn a_non_success_status_is_conveyed_rather_than_turned_into_an_error() {
        // forward() only errors when it cannot reach the upstream at all; an HTTP error status the
        // upstream *did* return is a head like any other, and the gateway decides what it means.
        let app = Router::new().route(
            "/v1/chat/completions",
            post(|| async { (StatusCode::SERVICE_UNAVAILABLE, "model is loading") }),
        );
        let base = serve(app).await;

        let response = OllamaUpstream::new(base).forward(Bytes::new()).await.unwrap();
        assert_eq!(response.status, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn an_unreachable_upstream_is_an_error() {
        // Bind then immediately drop, handing back a port that is now closed: connecting to it is
        // refused, which is the transport failure forward() must surface as an error.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead = listener.local_addr().unwrap();
        drop(listener);

        let result = OllamaUpstream::new(format!("http://{dead}")).forward(Bytes::new()).await;
        assert!(result.is_err(), "a refused connection must surface as an UpstreamError");
    }

    /// The property the whole head/body split exists to protect: `forward` returns once the
    /// response *head* is in hand, without waiting on — or buffering — the body.
    ///
    /// The fake upstream sends its head, then holds the final body chunk hostage until the test
    /// releases it. A correct `forward` never touches the body, so it returns promptly and the
    /// assertions below are reached. A `forward` that collected the body first would block on the
    /// withheld chunk until the timeout fires — turning this into a failure, which is the point:
    /// the test discriminates streaming from buffering rather than passing for both.
    #[tokio::test]
    async fn the_head_returns_before_the_body_finishes_streaming() {
        let release = Arc::new(Notify::new());
        let release_for_server = release.clone();
        let app = Router::new().route(
            "/v1/chat/completions",
            post(move || {
                let release = release_for_server.clone();
                async move {
                    let head_chunk = futures_util::stream::once(async {
                        Ok::<Bytes, std::convert::Infallible>(Bytes::from_static(b"data: first\n\n"))
                    });
                    let gated_tail = futures_util::stream::once(async move {
                        release.notified().await;
                        Ok::<Bytes, std::convert::Infallible>(Bytes::from_static(
                            b"data: [DONE]\n\n",
                        ))
                    });
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, "text/event-stream")
                        .body(Body::from_stream(head_chunk.chain(gated_tail)))
                        .unwrap()
                }
            }),
        );
        let base = serve(app).await;

        let response = tokio::time::timeout(
            Duration::from_secs(5),
            OllamaUpstream::new(base).forward(Bytes::new()),
        )
        .await
        .expect("forward() must return at head-time, not after buffering the whole body")
        .expect("forward() should succeed");
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.content_type.as_deref(), Some("text/event-stream"));

        // Only now free the withheld chunk, and confirm the body still streams through intact.
        release.notify_one();
        let streamed = axum::body::to_bytes(response.body, usize::MAX).await.unwrap();
        assert_eq!(&streamed[..], b"data: first\n\ndata: [DONE]\n\n");
    }

    /// The head-timeout fires when the upstream accepts the request but never sends a response
    /// head. Without the deadline this would hang until the outer 5s guard trips — so the test
    /// discriminates "bounded by `head_timeout`" from "unbounded", rather than passing for both.
    #[tokio::test]
    async fn a_withheld_head_times_out_rather_than_hanging() {
        let never = Arc::new(Notify::new());
        let never_for_server = never.clone();
        let app = Router::new().route(
            "/v1/chat/completions",
            post(move || {
                // The handler parks on a notify the test never sends, so the response head is
                // never produced — the withheld-head shape a real hung upstream presents.
                let never = never_for_server.clone();
                async move {
                    never.notified().await;
                    "unreachable"
                }
            }),
        );
        let base = serve(app).await;

        let result = tokio::time::timeout(
            Duration::from_secs(5),
            OllamaUpstream::new(base)
                .with_head_timeout(Duration::from_millis(150))
                .forward(Bytes::new()),
        )
        .await
        .expect("head_timeout must bound the wait — forward() should not hang past it");
        if let Ok(response) = result {
            panic!(
                "a head that never arrives must surface as an UpstreamError, but forward() \
                 returned a response with status {}",
                response.status
            );
        }

        // Release the parked handler so the serve task does not leak past the test.
        never.notify_one();
    }

    /// The property S0 exists to deliver: the seam holds more than one *kind* of backend at once.
    ///
    /// With `forward` returning `impl Future` the trait was not object-safe, so a collection could
    /// hold a single compile-time upstream type and no more — the reason `devseller` once reached
    /// for an enum. Here two *different* concrete implementations sit in one `Vec<Arc<dyn Upstream>>`
    /// and each is reached by dynamic dispatch. This does not compile at all unless the trait is
    /// object-safe, and it would return the wrong body if dispatch landed on the wrong entry — so a
    /// regression to a non-object-safe seam fails to build, and a dispatch bug fails the assertions.
    #[tokio::test]
    async fn the_seam_dispatches_across_two_heterogeneous_backends() {
        // A second upstream that is structurally nothing like the streaming fake: one fixed body,
        // no chunks, no call counter. Two of the *same* type would prove dispatch but not that the
        // seam erases the concrete type; a different type behind the same `dyn Upstream` proves both.
        struct OneShotUpstream(&'static str);
        impl Upstream for OneShotUpstream {
            fn forward(
                &self,
                _body: Bytes,
            ) -> Pin<Box<dyn Future<Output = Result<UpstreamResponse, UpstreamError>> + Send + '_>>
            {
                let marker = self.0;
                Box::pin(async move {
                    Ok(UpstreamResponse {
                        status: StatusCode::OK,
                        content_type: Some("application/json".to_string()),
                        body: Body::from(marker),
                    })
                })
            }
        }

        let fake = FakeUpstream::streaming();
        let fake_calls = fake.calls();
        let backends: Vec<Arc<dyn Upstream>> =
            vec![Arc::new(fake), Arc::new(OneShotUpstream("one-shot-marker"))];

        // Dispatch to the first — the multi-chunk streaming fake — and its own call counter moves.
        let first = backends[0].forward(Bytes::new()).await.unwrap();
        let first_body = axum::body::to_bytes(first.body, usize::MAX).await.unwrap();
        assert_eq!(&first_body[..], FakeUpstream::streamed_text().as_bytes());
        assert_eq!(fake_calls.count(), 1, "the first backend was the one reached");

        // Dispatch to the second — a different concrete type — and the fake stays untouched.
        let second = backends[1].forward(Bytes::new()).await.unwrap();
        let second_body = axum::body::to_bytes(second.body, usize::MAX).await.unwrap();
        assert_eq!(&second_body[..], b"one-shot-marker");
        assert_eq!(fake_calls.count(), 1, "reaching the second backend did not touch the first");
    }

    // --- https ------------------------------------------------------------------------------------

    use crate::tls::test_support::{serve_tls, TestCa};

    /// A completions endpoint that answers `ok` and counts the requests that reached it; a request
    /// whose handshake fails never does.
    fn counting_app() -> (Router, Arc<Mutex<usize>>) {
        let reached = Arc::new(Mutex::new(0usize));
        let reached_for_server = reached.clone();
        let app = Router::new().route(
            "/v1/chat/completions",
            post(move || {
                let reached = reached_for_server.clone();
                async move {
                    *reached.lock().unwrap() += 1;
                    "ok"
                }
            }),
        );
        (app, reached)
    }

    #[tokio::test]
    async fn an_https_upstream_is_reached_over_a_trusted_certificate() {
        let ca = TestCa::new();
        let (app, reached) = counting_app();
        let base = serve_tls(&ca, &["127.0.0.1"], "127.0.0.1", app).await;

        let response =
            OllamaUpstream::with_connector(base, ca.connector()).forward(Bytes::new()).await.unwrap();
        assert_eq!(response.status, StatusCode::OK);
        let body = axum::body::to_bytes(response.body, usize::MAX).await.unwrap();
        assert_eq!(&body[..], b"ok");
        assert_eq!(*reached.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn an_upper_case_https_scheme_still_speaks_tls() {
        // The startup check accepts `HTTPS://`. The connector must then treat it as TLS too: a
        // client that sent plain HTTP to this server would fail the handshake and never reach it.
        let ca = TestCa::new();
        let (app, reached) = counting_app();
        let base = serve_tls(&ca, &["127.0.0.1"], "127.0.0.1", app).await.replacen("https", "HTTPS", 1);

        let response =
            OllamaUpstream::with_connector(base, ca.connector()).forward(Bytes::new()).await.unwrap();
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(*reached.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn the_shipped_client_refuses_a_certificate_its_roots_do_not_vouch_for() {
        // `new` is what the binary builds: the compiled-in roots, which know nothing of this
        // test's CA. A client that skipped verification would reach the endpoint.
        let ca = TestCa::new();
        let (app, reached) = counting_app();
        let base = serve_tls(&ca, &["127.0.0.1"], "127.0.0.1", app).await;

        let Err(UpstreamError(detail)) = OllamaUpstream::new(base).forward(Bytes::new()).await else {
            panic!("an untrusted certificate must be refused");
        };
        assert!(detail.contains("UnknownIssuer"), "the cause should name the issuer: {detail}");
        assert_eq!(*reached.lock().unwrap(), 0, "no request may cross a refused handshake");
    }

    #[tokio::test]
    async fn a_certificate_for_another_name_is_refused() {
        // Trusted issuer, wrong name: checking only the chain would accept it.
        let ca = TestCa::new();
        let (app, reached) = counting_app();
        let base = serve_tls(&ca, &["model.example"], "127.0.0.1", app).await;

        let Err(UpstreamError(detail)) =
            OllamaUpstream::with_connector(base, ca.connector()).forward(Bytes::new()).await
        else {
            panic!("a certificate for another name must be refused");
        };
        assert!(detail.contains("not valid for name"), "the cause should name the mismatch: {detail}");
        assert_eq!(*reached.lock().unwrap(), 0, "no request may cross a refused handshake");
    }

    #[tokio::test]
    async fn a_refused_handshake_does_not_print_a_credential_in_the_url() {
        let ca = TestCa::new();
        let (app, _) = counting_app();
        let base = serve_tls(&ca, &["127.0.0.1"], "127.0.0.1", app).await;
        let base = base.replacen("https://", "https://key:s3cret@", 1);

        let Err(UpstreamError(detail)) = OllamaUpstream::new(base).forward(Bytes::new()).await else {
            panic!("an untrusted certificate must be refused");
        };
        assert!(!detail.contains("s3cret"), "{detail}");
    }

    #[tokio::test]
    async fn a_handshake_that_never_completes_is_bounded_by_the_head_timeout() {
        // TLS adds a wait plain HTTP does not have: a peer that accepts the connection and never
        // answers the ClientHello. The head deadline wraps the whole request, handshake included.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let held = Arc::new(Mutex::new(Vec::new()));
        let held_for_server = held.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                held_for_server.lock().unwrap().push(stream);
            }
        });

        let result = tokio::time::timeout(
            Duration::from_secs(5),
            OllamaUpstream::new(format!("https://{addr}"))
                .with_head_timeout(Duration::from_millis(150))
                .forward(Bytes::new()),
        )
        .await
        .expect("head_timeout must bound a stalled handshake");
        let Err(UpstreamError(detail)) = result else { panic!("a stalled handshake must fail") };
        assert!(detail.contains("no response head"), "{detail}");
    }

    /// Fires its sender when dropped, so a test can tell that the server stopped streaming a body.
    struct DropSignal(Option<tokio::sync::oneshot::Sender<()>>);

    impl Drop for DropSignal {
        fn drop(&mut self) {
            if let Some(sender) = self.0.take() {
                let _ = sender.send(());
            }
        }
    }

    #[tokio::test]
    async fn an_abandoned_https_response_closes_its_connection() {
        // A response the gateway drops partway (a failed settle, a cancelled client) must close the
        // upstream connection, so the backend stops generating. Over plain HTTP the gateway tests
        // check this; here it has to hold through rustls too. The server streams one chunk and then
        // waits forever, holding a signal that fires only when hyper drops the body, which it does
        // when the connection closes.
        let (stopped, stopped_rx) = tokio::sync::oneshot::channel();
        let stopped = Arc::new(Mutex::new(Some(stopped)));
        let app = Router::new().route(
            "/v1/chat/completions",
            post(move || {
                let signal = DropSignal(stopped.lock().unwrap().take());
                async move {
                    let first = futures_util::stream::once(async {
                        Ok::<Bytes, std::convert::Infallible>(Bytes::from_static(b"data: first\n\n"))
                    });
                    let never = futures_util::stream::once(async move {
                        let _signal = signal;
                        std::future::pending::<()>().await;
                        Ok::<Bytes, std::convert::Infallible>(Bytes::new())
                    });
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, "text/event-stream")
                        .body(Body::from_stream(first.chain(never)))
                        .unwrap()
                }
            }),
        );
        let ca = TestCa::new();
        let base = serve_tls(&ca, &["127.0.0.1"], "127.0.0.1", app).await;
        // Held across the wait: dropping the client would tear down its pool and close every
        // connection, and the test could not tell that from the close it is checking.
        let upstream = OllamaUpstream::with_connector(base, ca.connector());

        let response = upstream.forward(Bytes::new()).await.unwrap();
        assert_eq!(response.status, StatusCode::OK);
        drop(response);

        tokio::time::timeout(Duration::from_secs(5), stopped_rx)
            .await
            .expect("the upstream connection must close once its response is dropped")
            .unwrap();
        drop(upstream);
    }
}

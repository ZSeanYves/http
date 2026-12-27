# ZSeanYves/http

[中文](README_zh.md) · [API](https://mooncakes.io/docs/ZSeanYves/http) · [Examples](https://github.com/ZSeanYves/http/tree/main/examples)

Incremental HTTP/1.0, HTTP/1.1, HTTP/2 and HTTP/3 in MoonBit. Use the codecs with your own event loop or run a streaming client and server. Native provides sockets and an OpenSSL adapter. The module depends only on MoonBit core at build time.

```sh
moon add ZSeanYves/http
```

The CI toolchain is MoonBit `1.0.0-rc3+59b6157b9`. The async and socket APIs used here are experimental in this toolchain.

## Run a Native client and server

Put this in the executable's `moon.pkg`.

```moonbit
import {
  "ZSeanYves/http",
  "ZSeanYves/http/native",
  "ZSeanYves/http/stream",
  "moonbitlang/core/async",
  "moonbitlang/core/async/socket",
}

supported_targets = "+native"

pkgtype(kind: "executable")

options(
  "allow-experimental-packages": [
    "moonbitlang/core/async",
    "moonbitlang/core/async/socket",
  ],
)
```

Save the following as `main.mbt` and run `moon run . --target native`. This binds a temporary loopback port and requires no certificates.

```moonbit
///|
fn main {
  @async.with_task_group(group => {
    let server = @native.Server::listen(@socket.Addr::parse("127.0.0.1:0"))
    defer server.stop()
    group.spawn_bg(() => {
      server.run(req => {
        let bytes = req.body.collect(max_bytes=65536)
        @stream.Reply(200, data=bytes)
      })
    })
    let client = @native.Client(group)
    defer client.close()
    let url = @http.Url::parse("http://\{server.address()}/echo")
    let reply = client.request("POST", url, body=@stream.Body::bytes(b"hello"))
    defer reply.body.cancel()
    assert_eq(reply.head.status, 200)
    assert_eq(reply.body.collect(max_bytes=65536), b"hello")
    println("OK")
  })
}
```

Reuse the client inside its task group. For small responses, `client.fetch("GET", url.to_string(), max_bytes=65536)` returns a collected response with `head`, `data`, `trailers` and the final `url`. For a single GET, `@native.get` manages the entire client lifetime. Check the HTTP status on every response. Non-2xx responses are normal results.

For streaming, use `request` and call `reply.body.read()` until it returns `None`. Each read returns an immutable byte view. Read trailers after EOF. Keep `defer reply.body.cancel()` so exiting early releases the connection slot. A body has one reader. To produce a body, pass an async function to `@stream.Body` that yields nonempty `Chunk` values followed by `End(headers)`. Provide a known length only when there are no trailers. `server.stop()` stops admission, then `run` waits for in-flight work within the grace period.

For a nonempty upload, add [`Expect: 100-continue`](https://www.rfc-editor.org/rfc/rfc9110.html#section-10.1.1) to wait up to one second before reading the producer on HTTP/1.1, HTTP/2 or HTTP/3. A final response during this wait cancels the upload. A 103 response does not release it.

## Parse HTTP/1 without a socket

In a separate package, import the codec in `moon.pkg` for tests.

```moonbit
import {
  "ZSeanYves/http/h1",
} for "test"
```

Put this test in `request_test.mbt` and run `moon test --target all`.

```moonbit
///|
test "read a request and preserve the next bytes" {
  let decoder = @h1.Decoder::request()
  decoder.feed(b"GET /health HTTP/1.1\r\nHo")
  assert_true(decoder.next() is None)
  decoder.feed(b"st: example.org\r\n\r\nGET ")
  guard decoder.next() is Some(Request(head, NoBody)) else {
    fail("missing request head")
  }
  assert_eq(head.target, "/health")
  assert_true(decoder.next() is Some(End))
  assert_true(decoder.remainder() == b"GET ")
}
```

Drain events until `None` before feeding more bytes. Call `finish_input()` at EOF and drain again. Use a fresh decoder for the next message, including after a 1xx head. Discard the connection on a parsing error. Conflicting framing, obsolete line folding and ambiguous message boundaries are rejected. The wire codec exposes switch boundaries for protocol handoffs. The high-level API does not expose tunnels, WebSockets, server push or HTTP/1.1 Upgrade to h2c.

## Choosing the transport

| Transport | Client | Listener |
| --- | --- | --- |
| TCP | HTTP/1.1 by default. Set `cleartext=Http10` or `cleartext=Http2` for prior knowledge | Detects HTTP/1 and h2c. `http2_only=true` requires the HTTP/2 preface |
| TLS over TCP | `https` loads a client context lazily. Auto negotiates h2 or HTTP/1.1 | Pass `tls=@openssl.Context::server(cert_file="chain.pem", key_file="key.pem")` |
| QUIC over UDP | Pass `tls=@openssl.Context::client(protocol=Http3)` and an `https` URL | Set `protocol=Http3` on the server context. Use another listener for TCP |

Import `ZSeanYves/http/openssl` for explicit TLS configuration. The adapter loads OpenSSL 3 shared libraries at runtime. QUIC requires a QUIC-enabled 3.5+ release in the 3.x series. OpenSSL owns TLS, packet protection, congestion control and recovery. See [OpenSSL QUIC](https://docs.openssl.org/3.6/man7/openssl-quic/). HTTP/3 is selected explicitly. There is no Alt-Svc discovery or automatic TCP fallback.

On Linux the default library is `libssl.so.3`. On macOS use Homebrew `openssl@3`. Windows x64 defaults to `C:\Program Files\OpenSSL-Win64`. To override, set `OPENSSL_ROOT_DIR` to a trusted absolute installation prefix with `lib` or `lib64` on Unix, or `bin` containing the x64 SSL and crypto DLLs on Windows.

Clients verify the chain and DNS or IP subject alternative name per [RFC 9525](https://www.rfc-editor.org/rfc/rfc9525.html). TCP requires TLS 1.2 or later. OpenSSL default trust paths may differ from the OS trust store. A PEM `ca_file` replaces those paths. Use a certificate chain and unencrypted PEM private key with restricted permissions. A server `client_ca` requires a client certificate. For untrusted destinations, supply `policy=(url, address) => ...` on the client to reject disallowed origins or resolved addresses before dialing. This hook applies to new connections. Keep pools scoped to one trust policy.

Revocation checking is opt-in. Pass a PEM `crl_file` to check the [entire peer chain](https://docs.openssl.org/3.6/man3/X509_VERIFY_PARAM_set_flags/) on a client or mutual TLS server. On clients, `require_ocsp=true` requires [stapled status](https://docs.openssl.org/3.6/man3/SSL_CTX_set_tlsext_status_cb/) for the leaf over TLS or QUIC. OpenSSL verifies the signature and signer. The adapter checks the certificate identifier (SHA-256 or the default SHA-1 identifier), GOOD status and [validity window](https://docs.openssl.org/3.6/man3/OCSP_resp_find_status/) with five minutes of clock tolerance. Without a next update, responses expire after 24 hours. Servers can pass one DER response as `ocsp_staple` (up to 1 MiB). Refresh files and responses outside the library and replace the context and its pool before they expire.

## Package boundaries and migration

Version 0.10 changes package paths and public APIs. The module name is unchanged.

| From 0.9 | Import under `ZSeanYves/http` | Responsibility |
| --- | --- | --- |
| `core/types` | root | `Url::parse`, request and response heads, ordered byte-valued `Headers`, `Limits` and [HTTP semantics](https://www.rfc-editor.org/rfc/rfc9110.html) |
| `protocol/http1` | `/h1` | [HTTP/1](https://www.rfc-editor.org/rfc/rfc9112.html) request and response codecs, chunking, trailers, message boundaries |
| HTTP/2 and HTTP/3 protocol packages | `/h2`, `/h3` | [HTTP/2](https://www.rfc-editor.org/rfc/rfc9113.html) connection and frame processing, [HTTP/3](https://www.rfc-editor.org/rfc/rfc9114.html) control and request streams |
| Field compression | `/pack` | Huffman, [HPACK](https://www.rfc-editor.org/rfc/rfc7541.html) and [QPACK](https://www.rfc-editor.org/rfc/rfc9204.html) with dynamic tables and QPACK feedback |
| `core/body`, application and callback adapters | `/stream` | `Body`, `Reply`, handlers and connection drivers. Implement `Duplex` for bytes or `Quic` for an authenticated QUIC connection |
| Native clients, listeners and transport | `/native`, `/openssl` | Use `Client(group)` with `defer client.close()` and `Server::listen`. Pass PEM file paths to contexts |
| Request policies | `/policy`, `/content`, `/auth` | Buffered transactions, streaming gzip and zlib-wrapped deflate, Basic, Bearer and [Digest](https://www.rfc-editor.org/rfc/rfc7616.html) SHA-256 and SHA-256-sess |

Native, Wasm, Wasm-GC and JS share the synchronous codecs. Async drivers are exercised on Native, Wasm and JS. Wasm-GC has compile-only coverage for async APIs. Host adapters supply I/O and TLS or full QUIC outside Native. Browser fetch, raw QUIC packet codecs and experimental cryptography are outside the module.

The method is a case-sensitive string. `url.request("GET")` sets Host and the wire target. Use ASCII hosts, encode international names as A-labels and percent-encode non-ASCII paths. `Headers.get` returns the first raw value. `all` preserves repeated values such as Set-Cookie. Build validated fields with `Headers::of` or `Field`. Parse failures raise typed errors, including `HttpError` and protocol-specific connection and stream errors.

## Budgets and flow control

| Setting | Default |
| --- | --- |
| `@http.Limits` | 8 KiB line, 64 KiB field section, 100 fields, 1 GiB streamed content, 100 concurrent streams |
| `collect` and `fetch` | 8 MiB collected output |
| Native client | 32 connections total, isolated by origin. 10 s connect and idle timeouts. 60 s through response headers and for each body read |
| Native listener | 512 connections, 10 s handshake, 120 s request, 5 s shutdown grace |
| HTTP/3 | 4096 requests per connection. Tune `http3_requests` independently of concurrent streams |

The transport and HTTP state machines are separate, as in [Hyper's connection driver](https://hyper.rs/guides/1/client/basic/) and [h3's QUIC interfaces](https://docs.rs/h3/latest/h3/quic/index.html). This lets a host supply scheduling and delivery without copying a second parser into the adapter.

Native listeners back off on temporary accept errors as in [Go's HTTP server](https://go.dev/src/net/http/server.go#L3574). A UDP socket can report an error from an earlier datagram on a later operation, including on [Windows](https://learn.microsoft.com/en-us/windows/win32/api/winsock2/nf-winsock2-recvfrom). Peer-specific network errors do not shut down a shared QUIC listener.

After transferring a TCP socket to `@native.tcp`, close it through the returned `Duplex`. As in [Go's Windows network poller](https://go.dev/src/internal/poll/fd_windows.go#L573), interruption precedes descriptor release. [CancelIoEx](https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-cancelioex) can return before pending operations finish, so sockets remain registered until their last operation exits.

For a low-level HTTP/2 driver, send `preface()` once, process frames in order, write `Step.reply` and call `release(id, bytes)` when the application consumes DATA. The streaming driver does this automatically. As in [h2 flow control](https://docs.rs/h2/latest/h2/struct.FlowControl.html), buffering data does not release credit. Initial receive windows are 65,535 bytes per stream and 1 MiB per connection. Like [h2's reset limits](https://docs.rs/h2/latest/h2/server/struct.Builder.html#method.max_pending_accept_reset_streams), the server bounds cancelled work awaiting cleanup (20 tasks) separately from resets caused by invalid frames (1024 per connection). Small buffered messages can share a write with their headers. Producers are never polled early to enable batching.

HTTP/3 uses static and literal QPACK in the connection driver. Capacity zero avoids blocked field sections at a cost in header compression. The standalone codec supports dynamic entries. Connection rotation bounds the lifetime of [OpenSSL's per-stream state](https://github.com/openssl/openssl/blob/openssl-3.6.3/ssl/quic/quic_stream_map.c#L292-L312). GOAWAY stops new work while existing responses drain. A QUIC ACK alone cannot establish that the application has consumed those responses.

The HTTP/3 driver permits request streams before [peer SETTINGS](https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.1). It bounds control stream setup, the wait for SETTINGS and the GOAWAY write separately with `control_timeout_ms` (15 s). Native uses the configured connect or handshake timeout for these operations.

## Optional policies

`request` performs a single streaming exchange. `fetch` uses replayable bytes and defaults to one exchange with no retries, redirects, cookies, cache or decoding. Enable only the needed policies, for example `options=@policy.Options(redirects=3, decode=true)`.

- Redirects are same-origin unless `cross_origin` approves a hop. HTTPS downgrades are refused. An approved 307 or 308 can forward the body. Sensitive fields are stripped on origin changes.
- Retries are limited to idempotent methods and selected transient statuses. Retrying transport errors also requires `retry_error`. Retry-After is bounded. Use an outer task deadline for the entire operation.
- Keep a `CookieJar` and private `Cache` per user. Provide the request's site context. Domain cookies require a public suffix check, following the [Go cookie jar guidance](https://pkg.go.dev/net/http/cookiejar). The [HTTP cache](https://www.rfc-editor.org/rfc/rfc9111.html) stores one GET variant per URL with explicit freshness, Vary matching, validators and bounded stale-if-error. It is unsuitable for sharing between users.
- Add credentials deliberately over authenticated TLS. For Digest, supply a fresh random cnonce and manage the nonce count. Legacy MD5 is unsupported.

## Verification

Run from a source checkout with OpenSSL 3.5+ available as both a library and the `openssl` command.

```sh
moon fmt --check
moon check --target all --deny-warn
moon test --target all --deny-warn
moon test --target native --release --deny-warn
moon run interop/check.mbtx --deny-warn
moon bench --target native
```

The interop runner creates short-lived local certificates. Append `-- /path/to/h2spec` to its command to run [h2spec 2.6.0](https://github.com/summerwind/h2spec/releases/tag/v2.6.0) in strict mode over cleartext and TLS. [CI](https://github.com/ZSeanYves/http/blob/main/.github/workflows/ci.yml) also checks the C ABI and pinned HPACK and QPACK interop datasets. Tests and benchmarks measure specific behaviors. Set application deadlines and validate resource limits with your own workload before deployment.

[Apache-2.0](LICENSE)

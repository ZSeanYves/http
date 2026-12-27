# ZSeanYves/http

[English](README.md) · [API](https://mooncakes.io/docs/ZSeanYves/http) · [可运行示例](https://github.com/ZSeanYves/http/tree/main/examples)

用 MoonBit 实现的 HTTP/1.0、HTTP/1.1、HTTP/2 和 HTTP/3 协议库。可以单独使用增量编解码器，也可以直接运行流式客户端和服务端。编译时只依赖 MoonBit core。Native 提供套接字和 OpenSSL 适配器。

```sh
moon add ZSeanYves/http
```

CI 使用 MoonBit `1.0.0-rc3+59b6157b9`。这个版本里的异步和套接字 API 仍处于实验阶段。

## 在 Native 上运行客户端和服务端

在可执行包的 `moon.pkg` 中写入以下配置。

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

把下面的示例保存为 `main.mbt`，执行 `moon run . --target native`。程序会在本机临时端口上启动服务，发送 POST 请求，检查返回的数据，然后关闭连接和监听器。这个示例不需要证书。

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

同一任务组内可以复用客户端。小响应可以用 `client.fetch("GET", url.to_string(), max_bytes=65536)` 一次读完，结果包含 `head`、`data`、`trailers` 和最终的 `url`。单次 GET 可以用 `@native.get` 自动管理客户端的生命周期。非 2xx 状态也会正常返回响应，请检查状态码。

处理大响应时，使用 `request` 并循环调用 `reply.body.read()`，每次得到一个不可变字节视图。返回 `None` 后可读取尾部字段。一个正文只允许一个读者。保留 `defer reply.body.cancel()`，这样即使提前返回，也能释放连接池名额。

要流式发送，给 `@stream.Body` 传入一个异步函数。每次调用返回非空的 `Chunk`，最后返回 `End(headers)`。需要发送尾部字段时请省略长度。服务端调用 `server.stop()` 后停止接收新工作，`run` 在宽限期内等待已有请求结束。

上传非空正文时，HTTP/1.1、HTTP/2 和 HTTP/3 客户端可以设置 [`Expect: 100-continue`](https://www.rfc-editor.org/rfc/rfc9110.html#section-10.1.1)。客户端最多等待一秒才开始读取上传源。等待期间收到最终响应会取消上传，收到 103 则继续等待。

## 跨平台解析 HTTP/1

在另一个包的 `moon.pkg` 里为测试导入编解码器。

```moonbit
import {
  "ZSeanYves/http/h1",
} for "test"
```

将下面的测试写入 `request_test.mbt`，执行 `moon test --target all`。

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

收到 `None` 后再送入下一段字节。在输入结束时调用 `finish_input()`，再读完剩余事件。到达 `End` 后，将 `remainder()` 交给新解码器。1xx 和最终响应各用一个解码器。遇到解析错误应丢弃连接。解码器拒绝冲突的消息长度、过时的折行和有歧义的消息边界。底层编解码器可识别协议切换边界。高层接口暂不提供隧道、WebSocket、服务端推送或通过 HTTP/1.1 Upgrade 切换 h2c。

## 选择传输方式

| 传输 | 客户端 | 服务端 |
| --- | --- | --- |
| 明文 TCP | 默认 HTTP/1.1。可用 `cleartext=Http10` 或 `cleartext=Http2` 指定协议 | 自动识别 HTTP/1 和直接发送前言的 h2c。`http2_only=true` 要求 HTTP/2 前言 |
| TLS over TCP | 使用 `https` 时按需加载上下文。Auto 通过 ALPN 协商 h2 或 HTTP/1.1 | 传入 `tls=@openssl.Context::server(cert_file="chain.pem", key_file="key.pem")` |
| QUIC over UDP | 传入 `tls=@openssl.Context::client(protocol=Http3)` 并使用 `https` URL | 服务端上下文指定 `protocol=Http3`。需要同时支持 TCP 时另开监听器 |

显式配置 TLS 时导入 `ZSeanYves/http/openssl`。适配器在运行时加载 OpenSSL 3 动态库。QUIC 要求启用了相应功能的 OpenSSL 3.5 或更高的 3.x 版本。TLS、QUIC 包保护、拥塞控制和丢包恢复由 [OpenSSL](https://docs.openssl.org/3.6/man7/openssl-quic/) 负责。HTTP/3 需显式选择，不自动发现 Alt-Svc 或回退到 TCP。

Linux 默认加载 `libssl.so.3`。macOS 使用 Homebrew 的 `openssl@3`。Windows x64 默认从 `C:\Program Files\OpenSSL-Win64` 加载。也可以设置 `OPENSSL_ROOT_DIR`，指向可信安装目录的绝对路径。Unix 下应包含 `lib` 或 `lib64`，Windows 下 `bin` 应包含 x64 版 SSL 和 crypto DLL。

客户端验证证书链和 DNS 或 IP 的 subjectAltName，遵循 [RFC 9525](https://www.rfc-editor.org/rfc/rfc9525.html)。TCP 最低要求 TLS 1.2。OpenSSL 默认信任路径可能与操作系统不同。指定 PEM 文件 `ca_file` 会替代默认信任路径。服务端使用 PEM 证书链和权限受限的未加密 PEM 私钥，传入 `client_ca` 时要求客户端出示证书。

证书吊销检查需显式启用。客户端或双向 TLS 服务端传入 PEM 格式的 `crl_file`，可检查[整个对端证书链](https://docs.openssl.org/3.6/man3/X509_VERIFY_PARAM_set_flags/)。客户端设置 `require_ocsp=true` 时，TLS 和 QUIC 都要求对端提供叶证书的 [OCSP 响应](https://docs.openssl.org/3.6/man3/SSL_CTX_set_tlsext_status_cb/)。OpenSSL 验证签名及签发权限，适配器核对证书标识（SHA-256 或默认 SHA-1 标识）、GOOD 状态及[有效期](https://docs.openssl.org/3.6/man3/OCSP_resp_find_status/)，容许五分钟时钟偏差。未指定下次更新时间时，响应最多有效 24 小时。服务端用 `ocsp_staple` 提供单个 DER 响应，最大 1 MiB。应用需自行更新文件和响应，并在到期前替换上下文和连接池。

接收外部提供的目标地址时，给客户端配置 `policy=(url, address) => ...`，在建立连接前检查来源和 DNS 解析后的实际地址。该策略在新连接上生效。不同信任策略应使用独立的连接池。

## 包边界与迁移

0.10 保留模块名，重新设计了包路径和公开 API。

| 原有职责 | `ZSeanYves/http` 下的新路径 | 使用方式 |
| --- | --- | --- |
| `core/types` | 根包 | `Url::parse`、请求和响应头、有序多值 `Headers`、`Limits` 和 [HTTP 语义](https://www.rfc-editor.org/rfc/rfc9110.html) |
| `protocol/http1` | `/h1` | [HTTP/1](https://www.rfc-editor.org/rfc/rfc9112.html) 编解码、分块、尾部字段和消息边界 |
| HTTP/2 与 HTTP/3 协议层 | `/h2`、`/h3` | [HTTP/2](https://www.rfc-editor.org/rfc/rfc9113.html) 帧与连接状态、[HTTP/3](https://www.rfc-editor.org/rfc/rfc9114.html) 控制流与请求流 |
| 字段压缩 | `/pack` | Huffman、[HPACK](https://www.rfc-editor.org/rfc/rfc7541.html)、[QPACK](https://www.rfc-editor.org/rfc/rfc9204.html)，含动态表与 QPACK 反馈 |
| `core/body`、应用层与宿主回调 | `/stream` | `Body`、`Reply`、请求处理器与连接驱动。字节流实现 `Duplex`，已认证的 QUIC 连接实现 `Quic` |
| Native 客户端、服务端和传输 | `/native`、`/openssl` | `Client(group)` 配合 `defer client.close()`，服务端用 `Server::listen`。上下文接收 PEM 文件路径 |
| 请求策略 | `/policy`、`/content`、`/auth` | 有大小上限的请求策略、流式 gzip 和 zlib 封装的 deflate、Basic、Bearer 和 [Digest](https://www.rfc-editor.org/rfc/rfc7616.html) SHA-256 及 SHA-256-sess |

Native、Wasm、Wasm-GC、JS 共用同步编解码器。异步驱动在 Native、Wasm、JS 上运行测试，Wasm-GC 的异步接口只做编译检查。其他宿主提供 I/O、TLS 或完整的 QUIC 连接。库中不再包含实验性密码算法和裸 QUIC 数据包实现，也没有内置浏览器 fetch 适配器。

方法使用区分大小写的字符串。`url.request("GET")` 自动设置 Host 和请求目标。主机名使用 ASCII，国际化域名先转成 A-label，路径中的非 ASCII 字符先做百分号编码。`Headers.get` 返回第一个原始字节值，`all` 保留 Set-Cookie 等重复字段。通过 `Headers::of` 或 `Field` 构造经过验证的字段。解析错误以 `HttpError` 或协议对应的流级、连接级错误抛出。

## 资源上限与流量控制

| 参数 | 默认值 |
| --- | --- |
| `@http.Limits` | 单行 8 KiB，字段区 64 KiB，100 个字段，流式正文 1 GiB，100 条并发流 |
| `collect`、`fetch` | 聚合上限 8 MiB |
| Native 客户端 | 总共 32 个连接，按来源隔离。连接与空闲超时各 10 秒。排队至收到响应头限 60 秒，每次正文读取另限 60 秒 |
| Native 服务端 | 512 个连接，握手 10 秒，请求 120 秒，关闭宽限期 5 秒 |
| HTTP/3 | 每连接累计 4096 个请求。用 `http3_requests` 调整，与并发数分开计算 |

参考 [Hyper 的连接驱动](https://hyper.rs/guides/1/client/basic/) 和 [h3 的 QUIC 接口](https://docs.rs/h3/latest/h3/quic/index.html)，HTTP 状态机与传输层分开。宿主只需实现调度和数据传输，各平台可以共享解析与校验逻辑。

自行驱动 HTTP/2 时，先发送一次 `preface()`，按顺序处理帧，写出 `Step.reply`，应用取走 DATA 后调用 `release(id, bytes)` 并发送返回的字节。流式驱动会自动完成这些步骤。与 [h2 的流量控制](https://docs.rs/h2/latest/h2/struct.FlowControl.html) 一样，数据进入缓冲区时仍占用窗口。初始接收窗口为每流 65,535 字节，每连接 1 MiB。参考 [h2 的重置限制](https://docs.rs/h2/latest/h2/server/struct.Builder.html#method.max_pending_accept_reset_streams)，服务端分别限制等待清理的已取消任务（20 个）和无效帧触发的重置（每连接 1024 次）。已在内存里的小正文可以和头部合并写出。流式生产者仍按需读取。

Native 监听器参考 [Go HTTP 服务端](https://go.dev/src/net/http/server.go#L3574) 的做法，接受连接遇到临时错误时退避重试。UDP 套接字可能在后续操作中报告之前数据报的错误，详见 [Windows 文档](https://learn.microsoft.com/en-us/windows/win32/api/winsock2/nf-winsock2-recvfrom)。单个对端的网络错误不会导致共享的 QUIC 监听器关闭。

将 TCP 套接字交给 `@native.tcp` 后，请通过返回的 `Duplex` 关闭连接。参考 [Go 在 Windows 上的处理方式](https://go.dev/src/internal/poll/fd_windows.go#L573)，适配器先中断读写，再释放描述符。[CancelIoEx](https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-cancelioex) 返回时，取消过程可能还没完成，因此适配器会等到最后一个读写操作退出才从事件循环移除套接字。

HTTP/3 连接驱动采用静态表和字面量，动态表容量为零。这样可以避免字段区等待另一条流的更新，代价是部分请求头压缩率降低。独立 QPACK 编解码器支持动态表。连接达到累计请求上限时会轮换，限制 [OpenSSL 流状态](https://github.com/openssl/openssl/blob/openssl-3.6.3/ssl/quic/quic_stream_map.c#L292-L312) 的存续时间。GOAWAY 后停止接收新请求，等待已有响应读完。QUIC 层的确认只表示传输层已收到数据。

HTTP/3 允许在收到[对端 SETTINGS](https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.1) 前处理请求。控制流建立、等待 SETTINGS 和写入 GOAWAY 三个操作各自受 `control_timeout_ms` 限制，默认 15 秒。Native 使用配置的连接或握手超时。

## 按需开启策略

`request` 发起一次流式请求。`fetch` 接收可重放的字节，默认只请求一次，不自动重试、跳转、保存 Cookie、缓存或解压。需要时可传入 `options=@policy.Options(redirects=3, decode=true)`。

- 重定向默认限于同源。跨源要由 `cross_origin` 逐次放行，禁止 HTTPS 降级。跨源会移除敏感字段，放行 307 或 308 时仍可能转发正文。
- 仅对幂等方法和指定的临时响应状态重试。传输错误还需要 `retry_error` 明确判断。Retry-After 受等待上限约束。整个操作的总时限由外层任务控制。
- 为每位用户分别维护 `CookieJar` 和私有 `Cache`，并设置站点上下文。默认只接收主机范围的 Cookie。域 Cookie 需要提供公共后缀判断，参见 [Go CookieJar](https://pkg.go.dev/net/http/cookiejar)。[缓存](https://www.rfc-editor.org/rfc/rfc9111.html) 每个 URL 最多保留一个 GET 变体，支持显式新鲜度、Vary、条件验证和有界的 stale-if-error。
- 在已认证的 TLS 连接上显式添加凭据。Digest 需由调用方生成随机 cnonce 并维护 nonce 计数。不支持旧式 MD5。

## 验证

在源码目录执行以下命令。互操作测试需要 OpenSSL 3.5 以上的 3.x 动态库及 `openssl` 命令。

```sh
moon fmt --check
moon check --target all --deny-warn
moon test --target all --deny-warn
moon test --target native --release --deny-warn
moon run interop/check.mbtx --deny-warn
moon bench --target native
```

互操作测试会生成短期本地证书。要在明文和 TLS 下运行 [h2spec 2.6.0](https://github.com/summerwind/h2spec/releases/tag/v2.6.0) 严格模式，在互操作命令末尾添加 `-- /path/to/h2spec`。[CI](https://github.com/ZSeanYves/http/blob/main/.github/workflows/ci.yml) 还会检查 C ABI，并验证固定版本的 HPACK、QPACK 外部数据集。上线前请根据实际负载校准时限与资源上限。

[Apache-2.0](LICENSE)

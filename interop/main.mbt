///|
fn pipe(
  input : @async.Queue[Bytes],
  output : @async.Queue[Bytes],
) -> @stream.Duplex {
  {
    read: () => Some(input.get()),
    write: b => output.put(b.to_owned()),
    close: () => {
      input.close()
      output.close()
    },
  }
}

///|
async fn check_tls(
  server : @openssl.Context,
  client : @openssl.Context,
  host : String,
) -> Unit {
  let a = @async.Queue(kind=Blocking(8))
  let b = @async.Queue(kind=Blocking(8))
  @async.with_task_group(g => {
    g.spawn_bg(() => {
      let peer = server.handshake(pipe(a, b))
      defer (peer.io.close)()
      guard (peer.io.read)() is Some(msg) else { fail("missing input") }
      assert_eq(msg, b"hello")
      (peer.io.write)(b"response")
      peer.shutdown()
    })
    let peer = client.handshake(pipe(b, a), host~)
    defer (peer.io.close)()
    assert_true(peer.version == Http2)
    (peer.io.write)(b"!hello"[1:])
    assert_eq((peer.io.read)(), Some(b"response"))
    assert_true((peer.io.read)() is None)
  })
}

///|
fn main {
  guard @env.args() is [_, dir, .. rest] && rest.length() <= 1 else {
    fail("usage: interop <test-pki-directory> [h2spec]")
  }
  let cert_file = dir + "/cert.pem"
  let key_file = dir + "/key.pem"
  let cn_only = dir + "/cn-only.pem"
  @async.with_timeout(60000, () => {
    let server = @openssl.Context::server(cert_file~, key_file~)
    let client = @openssl.Context::client(ca_file=cert_file)
    check_tls(server, client, "localhost")
    check_tls(server, client, "127.0.0.1")
    @test.assert_raise_async(() => check_tls(server, client, "mismatch.test"))
    @test.assert_raise_async(() => {
      check_tls(
        @openssl.Context::server(cert_file=cn_only, key_file~),
        @openssl.Context::client(ca_file=cn_only),
        "localhost",
      )
    })
    @test.assert_raise_async(() => {
      check_tls(server, @openssl.Context::client(), "localhost")
    })
    @test.assert_raise_async(() => {
      check_tls(
        @openssl.Context::server(cert_file~, key_file~, protocol=Http11),
        @openssl.Context::client(ca_file=cert_file, protocol=Http2),
        "localhost",
      )
    })
    let mutual = @openssl.Context::server(
      cert_file~,
      key_file~,
      client_ca=cert_file,
    )
    @test.assert_raise_async(() => check_tls(mutual, client, "localhost"))
    check_tls(
      mutual,
      @openssl.Context::client(ca_file=cert_file, cert_file~, key_file~),
      "localhost",
    )
    println("TLS hostname, trust, mTLS, ALPN and close_notify passed")
    try {
      check_revocation(dir)
      check_quic(cert_file, key_file)
      check_h3(cert_file, key_file)
      check_pool(cert_file, key_file)
      check_rotation(cert_file, key_file)
      check_drain(cert_file, key_file)
      check_peer_isolation(cert_file, key_file)
      check_recovery(cert_file, key_file)
    } catch {
      @openssl.TlsError(msg) => fail(msg)
      @http.State(s)
      | @http.Invalid(s)
      | @http.Incomplete(s)
      | @http.Limit(s) => fail(s)
      e => raise e
    }
  })
  if rest is [executable] {
    @async.with_timeout(180000, () => {
      conformance(executable, None)
      conformance(
        executable,
        Some(@openssl.Context::server(cert_file~, key_file~)),
      )
    })
  }
}

///|
async fn conformance(executable : String, tls : @openssl.Context?) -> Unit {
  @async.with_task_group(group => {
    let server = @native.Server::listen(
      @socket.Addr::parse("127.0.0.1:0"),
      tls?,
      http2_only=tls is None,
    )
    defer server.stop()
    // h2spec's negative-window case needs a response larger than the
    // small initial window it advertises, or it silently skips that case.
    let data = Bytes::make(1024, b'x')
    group.spawn_bg(() => {
      server.run(req => {
        ignore(req.body.collect())
        @stream.Reply(200, data~)
      })
    })
    let args = ["--strict", "-p", server.address().port.to_string()]
    if tls is Some(_) {
      args.push("-t")
      args.push("-k")
    }
    let result = @process.run(executable, args, stdout=Collect)
    let log = result.stdout_text()
    guard result.exit_code == 0 &&
      log.contains("147 tests, 147 passed, 0 skipped, 0 failed") else {
      println(log)
      fail("incomplete h2spec run")
    }
    let mode = if tls is Some(_) { "TLS" } else { "prior knowledge" }
    println("h2spec strict (\{mode}) passed all 147 cases")
  })
}

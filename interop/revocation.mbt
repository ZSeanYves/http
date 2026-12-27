///|
async fn check_revocation(dir : String) -> Unit {
  let ca_file = dir + "/ca.pem"
  let cert_file = dir + "/leaf.pem"
  let key_file = dir + "/key.pem"
  let crl_file = dir + "/good.crl"
  let revoked = dir + "/revoked.crl"
  let good = @fs.read_binary(dir + "/good.der")
  let client = @openssl.Context::client(ca_file~, crl_file~, require_ocsp=true)
  let server = @openssl.Context::server(cert_file~, key_file~, ocsp_staple=good)
  check_tls(server, client, "localhost")
  check_tls(
    @openssl.Context::server(
      cert_file~,
      key_file~,
      ocsp_staple=@fs.read_binary(dir + "/default.der"),
    ),
    client,
    "localhost",
  )
  for name in ["revoked", "other", "invalid"] {
    let bytes = @fs.read_binary(dir + "/" + name + ".der")
    let peer = @openssl.Context::server(
      cert_file~,
      key_file~,
      ocsp_staple=bytes,
    )
    @test.assert_raise_async(() => check_tls(peer, client, "localhost"))
  }
  let no_staple = @openssl.Context::server(cert_file~, key_file~)
  @test.assert_raise_async(() => check_tls(no_staple, client, "localhost"))
  for ocsp_staple in [b"", b"\x00", good + b"\x00"] {
    @test.assert_raise(() => {
      ignore(@openssl.Context::server(cert_file~, key_file~, ocsp_staple~))
    })
  }
  let rejected = @openssl.Context::client(ca_file~, crl_file=revoked)
  @test.assert_raise_async(() => check_tls(server, rejected, "localhost"))
  let mutual = @openssl.Context::client(ca_file~, cert_file~, key_file~)
  check_tls(
    @openssl.Context::server(
      cert_file~,
      key_file~,
      client_ca=ca_file,
      crl_file~,
    ),
    mutual,
    "localhost",
  )
  let deny = @openssl.Context::server(
    cert_file~,
    key_file~,
    client_ca=ca_file,
    crl_file=revoked,
  )
  @test.assert_raise_async(() => check_tls(deny, mutual, "localhost"))
  @test.assert_raise(() => ignore(@openssl.Context::client(crl_file=ca_file)))
  @test.assert_raise(() => {
    ignore(@openssl.Context::server(cert_file~, key_file~, crl_file~))
  })
  println(
    "TLS and mutual TLS CRLs, OCSP signatures, leaf identity and status passed",
  )
  let quic = @openssl.Context::client(
    protocol=Http3,
    ca_file~,
    crl_file~,
    require_ocsp=true,
  )
  for
    ocsp_staple in [
      Some(good),
      None,
      Some(@fs.read_binary(dir + "/revoked.der")),
    ] {
    @async.with_task_group(g => {
      let srv = @native.Server::listen(
        @socket.Addr::parse("127.0.0.1:0"),
        tls=@openssl.Context::server(
          protocol=Http3,
          cert_file~,
          key_file~,
          ocsp_staple?,
        ),
        grace_ms=300,
      )
      defer srv.stop()
      let mut requests = 0
      g.spawn_bg(() => {
        srv.run(_ => {
          requests += 1
          @stream.Reply(200, data=b"verified")
        })
      })
      let pool = @native.Client(g, tls=quic, connect_timeout_ms=3000)
      defer pool.close()
      let url = "https://\{srv.address()}/"
      if ocsp_staple == Some(good) {
        let r = pool.fetch("GET", url)
        assert_eq(r.head.version, Http3)
        assert_eq(r.data, b"verified")
        assert_eq(requests, 1)
      } else {
        @test.assert_raise_async(() => ignore(pool.fetch("GET", url)))
        assert_eq(requests, 0)
      }
    })
  }
  println("QUIC stapled OCSP enforcement before HTTP/3 passed")
}

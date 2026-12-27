///|
async fn check_pool(cert_file : String, key_file : String) -> Unit {
  for
    (protocol, version) in [
      (@openssl.Http11, @http.Http11),
      (Http2, Http2),
      (Auto, Http2),
      (Http3, Http3),
    ] {
    @async.with_task_group(g => {
      let server = @native.Server::listen(
        @socket.Addr::parse("127.0.0.1:0"),
        tls=@openssl.Context::server(cert_file~, key_file~, protocol~),
        grace_ms=500,
      )
      defer server.stop()
      g.spawn_bg(() => {
        server.run(req => {
          let data = req.body.collect()
          @stream.Reply(200, data~)
        })
      })
      let pool = @native.Client(
        g,
        tls=@openssl.Context::client(ca_file=cert_file, protocol~),
        max_connections=1,
      )
      defer pool.close()
      for n in [1, 4097, 131077] {
        let bytes = Bytes::makei(n, i => i.to_byte())
        let headers = @http.Headers()
        if n == 4097 {
          headers.add("expect", "100-continue")
        }
        let r = pool.fetch(
          "POST",
          "https://\{server.address()}/",
          headers~,
          data=bytes,
        )
        assert_eq(r.head.version, version)
        assert_true(r.data == bytes)
        assert_eq(pool.connections(), 1)
      }
    })
  }
  println(
    "Native HTTPS pool and listeners passed for HTTP/1.1, HTTP/2, ALPN and HTTP/3",
  )
}

///|
async fn check_rotation(cert_file : String, key_file : String) -> Unit {
  @async.with_task_group(g => {
    let limits = @http.Limits(http3_requests=4)
    let server = @native.Server::listen(
      @socket.Addr::parse("127.0.0.1:0"),
      limits~,
      max_connections=1,
      tls=@openssl.Context::server(cert_file~, key_file~, protocol=Http3),
    )
    defer server.stop()
    g.spawn_bg(() => {
      server.run(req => @stream.Reply(200, data=req.body.collect()))
    })
    let mut dials = 0
    let pool = @native.Client(
      g,
      limits~,
      max_connections=1,
      tls=@openssl.Context::client(ca_file=cert_file, protocol=Http3),
      policy=(_, _) => dials += 1,
    )
    defer pool.close()
    let url = @http.Url::parse("https://\{server.address()}/echo")
    for i in 0..<8 {
      let tasks = []
      for j in 0..<4 {
        let data = Bytes::make(8193, (i * 4 + j).to_byte())
        tasks.push(
          g.spawn(() => {
            let response = pool.request(
              "POST",
              url,
              body=@stream.Body::bytes(data),
            )
            // Delay consumption after transport acknowledgement.
            @async.sleep(if i == 0 { 1200 } else { 20 })
            assert_true(response.body.collect() == data)
          }),
        )
      }
      for task in tasks {
        task.wait()
      }
      assert_eq(dials, i + 1)
      assert_eq(pool.connections(), 0)
    }
  })
  println("HTTP/3 connection rotation with unread responses passed")
}

///|
async fn check_drain(cert_file : String, key_file : String) -> Unit {
  @async.with_timeout(6000, () => {
    @async.with_task_group(g => {
      let server = @native.Server::listen(
        @socket.Addr::parse("127.0.0.1:0"),
        tls=@openssl.Context::server(cert_file~, key_file~, protocol=Http3),
        grace_ms=10000,
      )
      defer server.stop()
      let data = Bytes::makei(1200003, i => (i * 31).to_byte())
      let serving = g.spawn(() => {
        server.run(_ => {
          server.stop()
          @async.sleep(20)
          @stream.Reply(200, data~)
        })
      })
      let tls = @openssl.Context::client(ca_file=cert_file, protocol=Http3)
      let quic = tls.connect_quic(g, server.address(), host="localhost")
      let client = @stream.http3(g, quic)
      defer client.close()
      let response = client.send(
        @http.Url::parse("https://localhost/stop").request("GET"),
      )
      assert_true(response.body.collect() == data)
      // The server's GOAWAY must drain the client without an explicit close.
      serving.wait()
    })
  })
  println("HTTP/3 graceful stop with an active 1.2 MB response passed")
}

///|
/// Keep one authenticated connection alive while a second peer disappears
/// after its first datagram. The shared UDP socket may receive an ICMP error.
async fn check_peer_isolation(cert_file : String, key_file : String) -> Unit {
  @async.with_timeout(10000, () => {
    @async.with_task_group(g => {
      let origin = @native.Server::listen(
        @socket.Addr::parse("[::1]:0"),
        tls=@openssl.Context::server(cert_file~, key_file~, protocol=Http3),
        grace_ms=300,
      )
      defer origin.stop()
      g.spawn_bg(() => origin.run(_ => @stream.Reply(200, data=b"alive")))
      let tls = @openssl.Context::client(ca_file=cert_file, protocol=Http3)
      let mut connections = 0
      let client = @native.Client(g, tls~, policy=(_, _) => connections += 1)
      defer client.close()
      let url = "https://\{origin.address()}/"
      assert_eq(client.fetch("GET", url).data, b"alive")
      @async.with_task_group(transient => {
        let relay = @socket.UdpServer(@socket.Addr::parse("[::1]:0"))
        defer relay.close()
        transient.spawn_bg(
          () => {
            let peer = tls.connect_quic(
              transient,
              relay.local_addr(),
              host="::1",
            )
            (peer.close)(0x100)
          },
          no_wait=true,
          allow_failure=true,
        )
        let (first, _) = relay.recv(max_len=65535)
        relay.send(first, origin.address())
      })
      @async.sleep(25)
      assert_eq(client.fetch("GET", url).data, b"alive")
      assert_eq(connections, 1)
    })
  })
  println("HTTP/3 IPv6 listener survived an abandoned handshake")
}

///|
/// A local datagram relay creates deterministic loss, duplication and reordering.
/// It sees no application data and never participates in the handshake.
async fn check_recovery(cert_file : String, key_file : String) -> Unit {
  @async.with_task_group(g => {
    let server = @native.Server::listen(
      @socket.Addr::parse("127.0.0.1:0"),
      tls=@openssl.Context::server(cert_file~, key_file~, protocol=Http3),
      grace_ms=300,
    )
    defer server.stop()
    g.spawn_bg(() => {
      server.run(req => @stream.Reply(200, data=req.body.collect()))
    })
    let origin = server.address()
    let relay = @socket.UdpServer(@socket.Addr::parse("127.0.0.1:0"))
    g.add_defer(() => relay.close())
    let mut dropped = 0
    let mut reordered = 0
    let mut duplicated = 0
    async fn forward() {
      let mut client = None
      let mut pending : (Bytes, @socket.Addr)? = None
      let mut i = 0
      for ;; {
        let (packet, addr) = relay.recv(max_len=65535)
        let dest = if addr == origin {
          guard client is Some(peer) else { continue }
          peer
        } else {
          client = Some(addr)
          origin
        }
        i += 1
        if i == 1 || i % 43 == 0 {
          dropped += 1
          continue
        }
        if i % 23 == 0 && pending is None {
          pending = Some((packet, dest))
          continue
        }
        relay.send(packet, dest)
        if i % 31 == 0 {
          duplicated += 1
          relay.send(packet, dest)
        }
        if pending is Some((earlier, target)) {
          reordered += 1
          pending = None
          relay.send(earlier, target)
        }
      }
    }
    let pool = @native.Client(
      g,
      tls=@openssl.Context::client(ca_file=cert_file, protocol=Http3),
      max_connections=1,
    )
    defer pool.close()
    // Stop forwarding while both destinations still exist. Otherwise a
    // late ACK to a closed port can fail the relay's next receive on Windows.
    @async.with_task_group(route => {
      route.spawn_bg(forward, no_wait=true)
      let url = "https://\{relay.local_addr()}/echo"
      let data = Bytes::makei(196791, i => (i * i / 43).to_byte())
      let r = pool.fetch("POST", url, data~)
      assert_true(r.data == data)
      assert_true(dropped > 1 && reordered > 0 && duplicated > 0)
      assert_eq(pool.fetch("POST", url, data=b"again").data, b"again")
    })
    println(
      "HTTP/3 recovery passed with \{dropped} dropped, \{reordered} reordered and \{duplicated} duplicated datagrams",
    )
  })
}

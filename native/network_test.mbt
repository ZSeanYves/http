///|
async fn listen() -> @native.Server {
  @native.Server::listen(@socket.Addr::parse("127.0.0.1:0"))
}

///|
async test "TCP close wakes both directions without peer activity or task cancellation" {
  @async.with_timeout(5000, () => {
    @async.with_task_group(g => {
      let listener = @socket.TcpServer(@socket.Addr::parse("127.0.0.1:0"))
      defer listener.close()
      let outbound = g.spawn(() => @socket.Tcp::connect(listener.local_addr()))
      let silent = listener.accept()
      defer silent.close()
      let io = @native.tcp(outbound.wait())
      defer (io.close)()
      let started = @async.Queue(kind=Blocking(2))
      let reader = g.spawn(() => {
        started.put(())
        let result = (io.read)() catch { _ => None }
        assert_true(result is None)
      })
      let writer = g.spawn(() => {
        let block = Bytes::make(65536, b'x')
        started.put(())
        for ;; {
          (io.write)(block) catch {
            _ => return
          }
        }
      })
      started.get()
      started.get()
      @async.sleep(20)
      (io.close)()
      (io.close)()
      reader.wait()
      writer.wait()
      @test.assert_raise_async(() => (io.read)())
      @test.assert_raise_async(() => (io.write)(b"late"))
    })
  })
}

///|
async test "connection limits cover outstanding bodies, cancellation and origin eviction" {
  @async.with_timeout(10000, () => {
    @async.with_task_group(g => {
      let first = listen()
      let second = listen()
      defer {
        first.stop()
        second.stop()
      }
      g.spawn_bg(() => first.run(_ => @stream.Reply(200, data=b"1")))
      g.spawn_bg(() => second.run(_ => @stream.Reply(200, data=b"2")))
      let attempts = []
      let pool = @native.Client(g, max_connections=1, policy=(url, addr) => {
        guard addr.port == url.port else { fail("resolved port") }
        attempts.push(addr.port)
      })
      defer pool.close()
      let url = @http.Url::parse("http://\{first.address()}/")
      let other = "http://\{second.address()}/"
      let reply = pool.request("GET", url)
      assert_true(
        @async.with_timeout_opt(30, () => pool.fetch("GET", other)) is None,
      )
      assert_eq(attempts.length(), 1)
      assert_eq(reply.body.collect(), b"1")
      assert_eq(pool.fetch("GET", url.to_string()).data, b"1")
      assert_eq(attempts.length(), 1)
      assert_eq(pool.fetch("GET", other).data, b"2")
      assert_eq(pool.connections(), 1)
      let abandoned = pool.request("GET", url)
      abandoned.body.cancel()
      assert_eq(pool.connections(), 0)
      assert_eq(pool.fetch("GET", url.to_string()).data, b"1")
      assert_eq(attempts, [url.port, second.address().port, url.port, url.port])
      pool.close()
      @test.assert_raise_async(() => pool.request("GET", url))
    })
  })
}

///|
async test "idle expiry, policy refusal and body limits free capacity" {
  @async.with_timeout(10000, () => {
    @async.with_task_group(g => {
      let server = listen()
      defer server.stop()
      let mut requests = 0
      g.spawn_bg(() => {
        server.run(_ => {
          requests += 1
          @stream.Reply(200, data=b"abc")
        })
      })
      let url = "http://\{server.address()}/"
      let mut deny = true
      let client = @native.Client(g, max_connections=1, idle_timeout_ms=30, policy=(
        _,
        _,
      ) => if deny { raise @http.Invalid("address denied") })
      defer client.close()
      @test.assert_raise_async(() => client.fetch("GET", url))
      assert_eq(requests, 0)
      deny = false
      @test.assert_raise_async(() => client.fetch("GET", url, max_bytes=2))
      assert_eq(client.fetch("GET", url, max_bytes=3).data, b"abc")
      while client.connections() > 0 {
        @async.sleep(5)
      }
      assert_eq(requests, 2)
    })
  })
}

///|
async test "prior knowledge multiplexing uses one dial and respects a slow consumer" {
  @async.with_timeout(10000, () => {
    @async.with_task_group(g => {
      let server = listen()
      defer server.stop()
      let data = Bytes::make(262144, b'v')
      g.spawn_bg(() => {
        server.run(req => {
          if req.head.target == "/wait" {
            @stream.Reply(200, data~)
          } else {
            @stream.Reply(200, data=req.body.collect())
          }
        })
      })
      let base = "http://\{server.address()}"
      let mut dials = 0
      let client = @native.Client(g, cleartext=Http2, max_connections=1, policy=(
        _,
        _,
      ) => dials += 1)
      defer client.close()
      let pending = client.request("GET", @http.Url::parse(base + "/wait"))
      async fn post() -> Unit {
        let reply = client.fetch("POST", base + "/post", data~)
        assert_eq(reply.head.version, Http2)
        assert_true(reply.data == data)
      }
      ignore(@async.all([post, post, post, post]))
      assert_eq(dials, 1)
      pending.body.cancel()
      post()
      assert_eq(dials, 1)
    })
  })
}

///|
async test "graceful stop finishes active HTTP/1 and HTTP/2 responses" {
  @async.with_timeout(10000, () => {
    @async.with_task_group(g => {
      for version in [@http.Http11, Http2] {
        let server = listen()
        defer server.stop()
        let client = @native.Client(g, cleartext=version)
        defer client.close()
        let task = g.spawn(() => {
          server.run(_ => {
            server.stop()
            @async.sleep(10)
            @stream.Reply(200, data=b"finished")
          })
        })
        let reply = client.fetch("GET", "http://\{server.address()}/")
        assert_eq(reply.head.version, version)
        assert_eq(reply.data, b"finished")
        @async.with_timeout(1500, () => task.wait())
        server.stop()
      }
    })
  })
}

///|
async test "malformed HTTP/1 does not reach handler or desynchronize the listener" {
  @async.with_timeout(5000, () => {
    @async.with_task_group(g => {
      let server = listen()
      defer server.stop()
      let mut requests = 0
      g.spawn_bg(() => {
        server.run(_ => {
          requests += 1
          @stream.Reply(204)
        })
      })
      let socket = @socket.Tcp::connect(server.address())
      defer socket.close()
      socket.write(
        b"POST / HTTP/1.1\r\nHost: test\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET / HTTP/1.1\r\nHost: test\r\n\r\n",
      )
      assert_true(socket.read_all().has_prefix(b"HTTP/1.1 400 "))
      assert_eq(requests, 0)
      assert_eq(@native.get("http://\{server.address()}/").head.status, 204)
      assert_eq(requests, 1)
    })
  })
}

///|
async test "handler failures are reported once and do not terminate a listener" {
  @async.with_timeout(5000, () => {
    @async.with_task_group(g => {
      let mut errors = 0
      let server = @native.Server::listen(@socket.Addr::parse("127.0.0.1:0"), on_error=_ => {
        errors += 1
      })
      defer server.stop()
      g.spawn_bg(() => {
        server.run(req => {
          if req.head.target == "/bad" {
            fail("application error")
          }
          @stream.Reply(205)
        })
      })
      let url = "http://\{server.address()}"
      for version in [@http.Http11, Http2] {
        let client = @native.Client(g, cleartext=version)
        defer client.close()
        assert_eq(client.fetch("GET", url + "/bad").head.status, 500)
        let reset = client.fetch("GET", url)
        assert_eq(reset.head.status, 205)
        assert_eq(reset.data, b"")
        assert_eq(reset.head.headers.content_length(), Some(0L))
      }
      assert_eq(errors, 2)
    })
  })
}

///|
async test "closing a pool interrupts a pending HTTP/1 read and all waiters" {
  @async.with_timeout(3000, () => {
    @async.with_task_group(g => {
      let listener = @socket.TcpServer(@socket.Addr::parse("127.0.0.1:0"))
      defer listener.close()
      let pool = @native.Client(g, max_connections=1)
      defer pool.close()
      let url = "http://\{listener.local_addr()}/"
      let active = g.spawn(() => {
        @test.assert_raise_async(() => pool.fetch("GET", url))
      })
      let sock = listener.accept()
      defer sock.close()
      ignore(sock.read())
      let waiting = g.spawn(() => {
        @test.assert_raise_async(() => pool.fetch("GET", url))
      })
      @async.pause()
      pool.close()
      active.wait()
      waiting.wait()
      assert_eq(pool.connections(), 0)
    })
  })
}

///|
async test "a deadline covers response headers and each later body read" {
  @async.with_timeout(5000, () => {
    @async.with_task_group(g => {
      let listener = @socket.TcpServer(@socket.Addr::parse("127.0.0.1:0"))
      defer listener.close()
      let pool = @native.Client(g, max_connections=1, timeout_ms=250)
      defer pool.close()
      let url = @http.Url::parse("http://\{listener.local_addr()}/")
      let active = g.spawn(() => {
        @test.assert_raise_async(() => pool.request("GET", url))
      })
      let sock = listener.accept()
      defer sock.close()
      ignore(sock.read())
      active.wait()
      assert_eq(pool.connections(), 0)
      let pending = g.spawn(() => pool.request("GET", url))
      let second = listener.accept()
      defer second.close()
      ignore(second.read())
      second.write(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n")
      let reply = pending.wait()
      @test.assert_raise_async(() => reply.body.read())
      assert_eq(pool.connections(), 0)
    })
  })
}

///|
async test "stop interrupts idle HTTP/1 and HTTP/2 connections" {
  @async.with_timeout(6000, () => {
    @async.with_task_group(g => {
      for version in [@http.Http11, Http2] {
        let server = listen()
        defer server.stop()
        let client = @native.Client(g, cleartext=version)
        defer client.close()
        let task = g.spawn(() => server.run(_ => @stream.Reply(204)))
        let reply = client.fetch("GET", "http://\{server.address()}/")
        assert_eq(reply.head.status, 204)
        server.stop()
        @async.with_timeout(1500, () => task.wait())
      }
    })
  })
}

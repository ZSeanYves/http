///|
#cfg(not(target="wasm-gc"))
async test "HTTP/3 GOAWAY rejects pending high IDs and preserves the earlier request" {
  @async.with_timeout(3000, () => {
    @async.with_task_group(g => {
      let accept = @async.Queue(kind=Blocking(1))
      let control = @async.Queue(kind=Blocking(1))
      let sent = @async.Queue(kind=Blocking(2))
      let input = [
        @async.Queue(kind=Blocking(2)),
        @async.Queue(kind=Blocking(2)),
      ]
      let resets = []
      let mut count = 0
      fn channel(id : Int64, q : @async.Queue[Bytes]) -> @stream.QuicStream {
        {
          id,
          io: {
            read: () => {
              if q.get() is bytes && !bytes.is_empty() {
                Some(bytes)
              } else {
                None
              }
            },
            write: v => if id % 4 == 0 { sent.put(v.to_owned()) },
            close: () => q.close(),
          },
          finish: () => (),
          reset: code => resets.push((id, code)),
        }
      }
      let peer = @h3.Connection(Server)
      accept.put(channel(3, control))
      let transport : @stream.Quic = {
        open_stream: uni => {
          if uni {
            return channel(2, @async.Queue(kind=Blocking(1)))
          }
          guard input.get(count) is Some(q) else { fail("unexpected request") }
          let id = count.to_int64() * 4
          count += 1
          channel(id, q)
        },
        accept_stream: () => accept.get(),
        drain: None,
        close: _ => {
          accept.close()
          control.close()
        },
      }
      let client = @stream.http3(g, transport, limits=@http.Limits(streams=2))
      defer client.close()
      let req = @http.Url::parse("https://test/").request("GET")
      let first = g.spawn(() => client.send(req))
      let s = peer.request(0)
      s.feed(sent.get())
      assert_true(s.next() is Some(Headers(RequestHead(_))))
      let second = g.spawn(() => {
        ignore(client.send(req)) catch {
          @h3.StreamError(code, _) => {
            assert_eq(code, @h3.REQUEST_REJECTED)
            return
          }
          e => raise e
        }
        fail("accepted rejected request")
      })
      ignore(sent.get())
      let queued = g.spawn(() => {
        @test.assert_raise_async(() => client.send(req))
      })
      control.put(peer.control() + peer.goaway(4))
      second.wait()
      queued.wait()
      assert_true(client.status() == Draining)
      assert_eq(resets, [(4L, @h3.REQUEST_CANCELLED)])
      input[0].put(s.headers(ResponseHead(@http.Response(200))) + s.data(b"ok"))
      input[0].put(b"")
      assert_eq(first.wait().body.collect(), b"ok")
      assert_eq(count, 2)
    })
  })
}

///|
#cfg(not(target="wasm-gc"))
async test "HTTP/3 bounds local control stream creation and missing peer settings" {
  @async.with_timeout(3000, () => {
    for blocked in [true, false] {
      let incoming : @async.Queue[@stream.QuicStream] = @async.Queue(
        kind=Blocking(1),
      )
      let closed = []
      let transport : @stream.Quic = {
        open_stream: _ => {
          if blocked {
            @async.sleep(10000)
          }
          {
            id: 3,
            io: { read: () => None, write: _ => (), close: () => (), },
            finish: () => (),
            reset: _ => (),
          }
        },
        accept_stream: () => incoming.get(),
        drain: None,
        close: code => {
          closed.push(code)
          incoming.close()
        },
      }
      async fn run() {
        @stream.serve_http3(
          transport,
          _ => fail("unexpected request"),
          control_timeout_ms=50,
        )
      }
      if blocked {
        @test.assert_raise_async(run)
        assert_eq(closed, [@h3.INTERNAL_ERROR])
      } else {
        run()
        assert_eq(closed, [@h3.MISSING_SETTINGS])
      }
    }
  })
}

///|
#cfg(not(target="wasm-gc"))
async test "HTTP/3 can answer Expect before peer settings and does not process rejected content" {
  @async.with_timeout(3000, () => {
    @async.with_task_group(g => {
      let incoming : @async.Queue[@stream.QuicStream] = @async.Queue(
        kind=Blocking(4),
      )
      let control = @async.Queue(kind=Blocking(2))
      let settings = @async.Queue(kind=Blocking(2))
      let transport : @stream.Quic = {
        open_stream: _ => {
          id: 3,
          io: pair_io(control, settings),
          finish: () => (),
          reset: _ => (),
        },
        accept_stream: () => incoming.get(),
        drain: None,
        close: _ => incoming.close(),
      }
      let mut handled = 0
      g.spawn_bg(() => {
        @stream.serve_http3(transport, req => {
          handled += 1
          @stream.Reply(200, data=req.body.collect())
        })
      })
      let peer = @h3.Connection(Client)
      peer.unidirectional(3).receive(settings.get())
      assert_true(peer.has_settings())
      for (id, expect) in [(0L, "100-continue"), (4L, "unsupported")] {
        let input = @async.Queue(kind=Blocking(4))
        let output = @async.Queue(kind=Blocking(4))
        incoming.put({
          id,
          io: pair_io(input, output),
          finish: () => (),
          reset: _ => (),
        })
        let s = peer.request(id)
        let headers = @http.Headers::of([
          ("expect", expect),
          ("content-length", "2"),
        ])
        let req = @http.Url::parse("https://local/upload").request(
          "POST",
          headers~,
        )
        input.put(s.headers(RequestHead(req)))
        s.feed(output.get())
        guard s.next() is Some(Headers(ResponseHead(head))) else {
          fail("missing first status")
        }
        if id == 0 {
          assert_eq(head.status, 100)
          input.put(s.data(b"ok"))
          s.finish_send()
          input.put(b"")
          s.feed(output.get())
          guard s.next() is Some(Headers(ResponseHead(final_head))) else {
            fail("missing final status")
          }
          assert_eq(final_head.status, 200)
          s.feed(output.get())
          guard s.next() is Some(Data(chunk)) else { fail("missing response") }
          assert_true(chunk == b"ok")
        } else {
          assert_eq(head.status, 417)
        }
        s.finish_receive()
      }
      assert_eq(handled, 1)
      incoming.close()
    })
  })
}

///|
#cfg(not(target="wasm-gc"))
async test "HTTP/3 early hints never release an upload rejected by the final status" {
  @async.with_timeout(3000, () => {
    @async.with_task_group(group => {
      let incoming : @async.Queue[@stream.QuicStream] = @async.Queue(
        kind=Blocking(1),
      )
      let input = @async.Queue(kind=Blocking(4))
      let output = @async.Queue(kind=Blocking(4))
      let transport : @stream.Quic = {
        open_stream: uni => {
          id: if uni {
            2
          } else {
            0
          },
          io: pair_io(input, output),
          finish: () => (),
          reset: _ => (),
        },
        accept_stream: () => incoming.get(),
        drain: None,
        close: _ => incoming.close(),
      }
      let client = @stream.http3(group, transport)
      defer client.close()
      let peer = @h3.Connection(Server)
      peer.unidirectional(2).receive(output.get())
      let request = @http.Url::parse("https://local/").request("POST")
      request.headers.add("expect", "100-continue")
      let mut reads = 0
      let mut cancelled = 0
      let body = @stream.Body(
        () => {
          reads += 1
          End(@http.Headers())
        },
        cancel=() => cancelled += 1,
      )
      let task = group.spawn(() => client.send(request, body~))
      let stream = peer.request(0)
      stream.feed(output.get())
      assert_true(stream.next() is Some(Headers(RequestHead(_))))
      input.put(stream.headers(ResponseHead(@http.Response(103))))
      @async.sleep(10)
      input.put(stream.headers(ResponseHead(@http.Response(413))))
      stream.finish_send()
      input.put(b"")
      let reply = task.wait()
      assert_eq(reply.head.status, 413)
      assert_eq(reply.body.collect(), b"")
      @async.sleep(5)
      assert_eq((reads, cancelled), (0, 1))
    })
  })
}

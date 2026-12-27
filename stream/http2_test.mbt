///|
#cfg(not(target="wasm-gc"))
async test "HTTP/2 independent streams, large transfers, trailers and cancellation" {
  @async.with_timeout(10000, () => {
    @async.with_task_group(g => {
      let a = @async.Queue(kind=Blocking(32))
      let b = @async.Queue(kind=Blocking(32))
      let server = pair_io(a, b)
      let payload = Bytes::make(1200000, b'a')
      g.spawn_bg(() => {
        @stream.serve_http2(server, req => {
          if req.head.target == "/trailers" {
            let mut part = 0
            let body = @stream.Body(() => {
              part += 1
              if part <= 3 {
                Chunk(b"abc")
              } else {
                End(@http.Headers::of([("digest", "test")]))
              }
            })
            return { head: @http.Response(200), body, }
          }
          if req.head.target == "/slow" {
            return @stream.Reply(200, data=payload)
          }
          let body = req.body.collect()
          @stream.Reply(200, data=body)
        })
      })
      let client = @stream.http2(g, pair_io(b, a))
      defer client.close()
      let url = @http.Url::parse("https://example.com/")
      let slow = client.send(url.resolve("/slow").request("GET"))
      async fn post() -> Bytes {
        let reply = client.send(
          url.request("POST"),
          body=@stream.Body::bytes(payload),
        )
        reply.body.collect()
      }
      let replies = @async.all([post, post, post])
      for result in replies {
        assert_eq(result.length(), payload.length())
        assert_true(result == payload)
      }
      slow.body.cancel()
      let trailers = client.send(url.resolve("/trailers").request("GET"))
      assert_eq(trailers.body.collect(), b"abcabcabc")
      assert_eq(trailers.body.trailers().text("Digest"), Some("test"))
      assert_true(client.status() == Available)
    })
  })
}

///|
#cfg(not(target="wasm-gc"))
async test "HTTP/2 early final response survives NO_ERROR and stops the producer" {
  @async.with_timeout(3000, () => {
    @async.with_task_group(g => {
      let a = @async.Queue(kind=Blocking(16))
      let b = @async.Queue(kind=Blocking(16))
      g.spawn_bg(() => {
        @stream.serve_http2(pair_io(a, b), _ => {
          @stream.Reply(413, data=b"too large")
        })
      })
      let client = @stream.http2(g, pair_io(b, a))
      defer client.close()
      let url = @http.Url::parse("https://test/")
      let mut cancelled = false
      let body = @stream.Body(
        () => {
          @async.sleep(10000)
          Chunk(b"late")
        },
        cancel=() => cancelled = true,
      )
      let response = client.send(url.request("POST"), body~)
      assert_eq(response.head.status, 413)
      @async.sleep(5)
      assert_eq(response.body.collect(), b"too large")
      @async.sleep(5)
      assert_true(cancelled)
      assert_eq(client.send(url.request("GET")).body.collect(), b"too large")
    })
  })
}

///|
#cfg(not(target="wasm-gc"))
async test "cancelling during a partial DATA write does not truncate the next stream" {
  @async.with_timeout(3000, () => {
    @async.with_task_group(g => {
      let a = @async.Queue(kind=Blocking(32))
      let b = @async.Queue(kind=Blocking(32))
      let io = pair_io(a, b)
      let blocked = @async.Queue(kind=Blocking(1))
      let proceed = @async.Queue(kind=Blocking(1))
      let server = @stream.Duplex::{
        ..io,
        write: v => {
          if v.length() > 9 && v[3] == 0 && v[8] == 1 {
            (io.write)(v[:9])
            blocked.put(())
            ignore(proceed.get())
            (io.write)(v[9:])
          } else {
            (io.write)(v)
          }
        },
      }
      g.spawn_bg(() => {
        @stream.serve_http2(server, _ => {
          let mut sent = false
          let body = @stream.Body(() => {
            if sent {
              End(@http.Headers())
            } else {
              sent = true
              Chunk(b"intact")
            }
          })
          { head: @http.Response(200), body, }
        })
      })
      let client = @stream.http2(g, pair_io(b, a))
      defer client.close()
      let request = @http.Url::parse("https://test/").request("GET")
      let first = client.send(request)
      ignore(blocked.get())
      first.body.cancel()
      let second = g.spawn(() => client.send(request))
      @async.sleep(10)
      proceed.put(())
      assert_eq(second.wait().body.collect(), b"intact")
    })
  })
}

///|
#cfg(not(target="wasm-gc"))
async test "client serializes reservations across initial SETTINGS and pending writes" {
  @async.with_timeout(3000, () => {
    @async.with_task_group(g => {
      let a = @async.Queue(kind=Blocking(32))
      let b = @async.Queue(kind=Blocking(32))
      let io = pair_io(b, a)
      let slow = @stream.Duplex::{
        ..io,
        write: v => {
          if v.length() >= 9 && v[3] == 1 {
            @async.sleep(5)
          }
          (io.write)(v)
        },
      }
      let limits = @http.Limits(streams=1)
      g.spawn_bg(() => {
        @stream.serve_http2(
          pair_io(a, b),
          _ => @stream.Reply(200, data=b"x"),
          limits~,
        )
      })
      let client = @stream.http2(g, slow)
      defer client.close()
      let req = @http.Url::parse("https://test/").request("GET")
      async fn get() {
        assert_eq(client.send(req).body.collect(), b"x")
      }
      ignore(@async.all([get, get, get, get]))
    })
  })
}

///|
#cfg(not(target="wasm-gc"))
async test "a fragmented HTTP/2 header block has one deadline" {
  let preface = @h2.Connection(Client).preface()
  let headers = @h2.Frame::{ kind: 1, flags: 1, id: 1, payload: b"\x82", }.encode()
  let more = @h2.Frame::{ kind: 9, flags: 0, id: 1, payload: b"", }.encode()
  let mut closed = false
  let mut reads = 0
  let io = @stream.Duplex::{
    read: () => {
      @async.sleep(10)
      reads += 1
      Some(more)
    },
    write: _ => (),
    close: () => closed = true,
  }
  @async.with_timeout(2000, () => {
    @stream.serve_http2(
      io,
      _ => fail("no complete fields"),
      initial=preface + headers,
      frame_timeout_ms=80,
    )
  })
  assert_true(closed)
  assert_true(reads < 128)
}

///|
#cfg(not(target="wasm-gc"))
async test "HTTP/2 idle timeout starts after the active response" {
  @async.with_timeout(3000, () => {
    @async.with_task_group(g => {
      let a = @async.Queue(kind=Blocking(8))
      let b = @async.Queue(kind=Blocking(8))
      let serving = g.spawn(() => {
        @stream.serve_http2(
          pair_io(a, b),
          _ => {
            @async.sleep(160)
            @stream.Reply(200, data=b"slow")
          },
          idle_timeout_ms=60,
        )
      })
      let client = @stream.http2(g, pair_io(b, a))
      defer client.close()
      let reply = client.send(@http.Url::parse("https://test/").request("GET"))
      assert_eq(reply.body.collect(), b"slow")
      serving.wait()
    })
  })
}

///|
#cfg(not(target="wasm-gc"))
async test "HTTP/2 control writes cannot pin a connection indefinitely" {
  let mut writes = 0
  let mut closed = false
  let io = @stream.Duplex::{
    read: () => None,
    write: _ => {
      writes += 1
      if writes > 1 {
        @async.sleep(10000)
      }
    },
    close: () => closed = true,
  }
  @async.with_timeout(1500, () => {
    @stream.serve_http2(
      io,
      _ => fail("no request"),
      initial=@h2.Connection(Client).preface(),
      frame_timeout_ms=50,
    )
  })
  assert_true(closed)
  assert_eq(writes, 2)
}

///|
#cfg(not(target="wasm-gc"))
async test "HTTP/2 bounds cancelled handlers awaiting cleanup" {
  let peer = @h2.Connection(Client)
  let req = @http.Url::parse("https://test/").request("GET")
  let wire = @buffer.from_bytes(peer.preface())
  for _ in 0..<128 {
    let (id, head) = peer.open(req)
    wire.write_bytesview(head)
    wire.write_bytesview(peer.reset(id))
  }
  let mut goaway = false
  let io = @stream.Duplex::{
    read: () => None,
    write: b => {
      if b.length() >= 17 && b[3] == 7 && b[16] == 11 {
        goaway = true
      }
    },
    close: () => (),
  }
  @stream.serve_http2(io, _ => @stream.Reply(200), initial=wire.to_bytes())
  assert_true(goaway)
}

///|
#cfg(not(target="wasm-gc"))
async test "HTTP/2 a short buffered upload resumes at the flow-control boundary" {
  @async.with_timeout(3000, () => {
    @async.with_task_group(group => {
      let rx = @async.Queue(kind=Blocking(8))
      let tx = @async.Queue(kind=Blocking(8))
      let client = @stream.http2(group, pair_io(rx, tx))
      defer client.close()
      ignore(tx.get())
      // Advertise two bytes of stream credit and wait for SETTINGS ACK.
      rx.put(
        @h2.Frame::{
          kind: 4,
          flags: 0,
          id: 0,
          payload: b"\x00\x04\x00\x00\x00\x02",
        }.encode(),
      )
      assert_eq(tx.get()[3], 4)
      let req = @http.Url::parse("https://test/upload").request("POST")
      let task = group.spawn(() => {
        client.send(req, body=@stream.Body::bytes(b"prefixabcdef"[6:]))
      })
      let decoder = @h2.FrameDecoder()
      let mut bytes = b""
      let mut ended = false
      while !ended {
        decoder.feed(tx.get())
        while decoder.next() is Some(f) {
          if f.kind != 0 {
            continue
          }
          assert_eq(f.id, 1)
          bytes = bytes + f.payload.to_owned()
          ended = (f.flags & 1) != 0
          if !ended {
            assert_eq(bytes, b"ab")
            rx.put(
              @h2.Frame::{
                kind: 8,
                flags: 0,
                id: 1,
                payload: b"\x00\x00\x00\x04",
              }.encode(),
            )
          }
        }
      }
      assert_eq(bytes, b"abcdef")
      rx.put(
        @h2.Frame::{ kind: 1, flags: 5, id: 1, payload: b"\x89", }.encode(),
      )
      assert_eq(task.wait().head.status, 204)
    })
  })
}

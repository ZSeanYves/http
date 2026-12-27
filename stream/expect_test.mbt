///|
#cfg(not(target="wasm-gc"))
async test "HTTP/1.0 ignores continue and HTTP/1.1 rejects unknown expectations" {
  for
    (request, expected) in [
      (
        b"POST / HTTP/1.0\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\nok",
        200,
      ),
      (
        b"POST / HTTP/1.1\r\nHost: local\r\nExpect: 100-continue, other\r\nContent-Length: 2\r\n\r\n",
        417,
      ),
    ] {
    let incoming = @async.Queue(kind=Blocking(1))
    let outgoing = @async.Queue(kind=Blocking(4))
    incoming.put(b"")
    let mut called = false
    @stream.serve_http1(
      pair_io(incoming, outgoing),
      req => {
        called = true
        @stream.Reply(200, data=req.body.collect())
      },
      initial=request,
    )
    let d = @h1.Decoder::response("POST")
    d.feed(outgoing.get())
    guard d.next() is Some(Response(head, _)) else { fail("missing response") }
    assert_eq(head.status, expected)
    assert_eq(called, expected == 200)
  }
}

///|
#cfg(not(target="wasm-gc"))
async test "HTTP/2 holds the producer until the peer sends 100, and rejects an empty upload locally" {
  @async.with_timeout(3000, () => {
    @async.with_task_group(g => {
      let a = @async.Queue(kind=Blocking(12))
      let b = @async.Queue(kind=Blocking(12))
      let io = pair_io(a, b)
      let mut called = false
      let mut approved = false
      let mut sent_early = false
      let server = @stream.Duplex::{
        ..io,
        write: bytes => {
          if bytes.length() >= 9 && bytes[3] == 1 && !approved {
            @async.sleep(10)
            sent_early = called
            approved = true
          }
          (io.write)(bytes)
        },
      }
      g.spawn_bg(() => {
        @stream.serve_http2(server, req => {
          @stream.Reply(200, data=req.body.collect())
        })
      })
      let client = @stream.http2(g, pair_io(b, a))
      defer client.close()
      let req = @http.Url::parse("https://test/").request("POST")
      req.headers.add("Expect", "100-CONTINUE")
      @test.assert_raise_async(() => client.send(req))
      let body = @stream.Body(() => {
        if called {
          End(@http.Headers())
        } else {
          called = true
          Chunk(b"approved")
        }
      })
      let response = client.send(req, body~)
      assert_eq(response.body.collect(), b"approved")
      assert_true(approved && !sent_early)
    })
  })
}

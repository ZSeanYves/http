///|
#cfg(not(target="wasm-gc"))
fn pair_io(
  input : @async.Queue[Bytes],
  output : @async.Queue[Bytes],
) -> @stream.Duplex {
  {
    read: () => {
      if input.get() is bytes && !bytes.is_empty() {
        Some(bytes)
      } else {
        None
      }
    },
    write: bytes => output.put(bytes.to_owned()),
    close: () => ignore(output.try_put(b"") catch { _ => false }),
  }
}

///|
#cfg(not(target="wasm-gc"))
async test "HTTP/1 reuse, upload, early hints, response trailers and cancellation" {
  @async.with_timeout(3000, () => {
    @async.with_task_group(g => {
      let a = @async.Queue(kind=Blocking(16))
      let b = @async.Queue(kind=Blocking(16))
      let srv = pair_io(a, b)
      let client = @stream.http1(pair_io(b, a))
      defer client.close()
      let mut requests = 0
      g.spawn_bg(() => {
        @stream.serve_http1(srv, req => {
          let body = req.body.collect()
          requests += 1
          if req.head.meth == "HEAD" {
            return @stream.Reply(200, data=b"hello")
          }
          (srv.write)(b"HTTP/1.1 103 Early Hints\r\n\r\n")
          let mut first = true
          let response = @stream.Body(() => {
            if first {
              first = false
              Chunk(body)
            } else {
              End(@http.Headers::of([("X-Tag", "done")]))
            }
          })
          { head: @http.Response(200), body: response, }
        })
      })
      let url = @http.Url::parse("http://test/")
      let head = client.send(url.request("HEAD"))
      assert_eq(head.body.collect(), b"")
      assert_eq(head.head.headers.content_length(), Some(5L))
      for i in 0..<3 {
        let req = url.request("POST")
        req.headers.add("expect", "100-continue")
        let reply = client.send(req, body=@stream.Body::bytes(b"hello"))
        assert_true(client.status() == Busy)
        if i == 2 {
          reply.body.cancel()
          break
        }
        assert_eq(reply.body.collect(), b"hello")
        assert_eq(reply.body.trailers().text("x-tag"), Some("done"))
        assert_true(client.status() == Available)
      }
      assert_true(client.status() == Closed)
      assert_eq(requests, 4)
    })
  })
}

///|
#cfg(not(target="wasm-gc"))
async test "HTTP/1 never reuses unsolicited response bytes" {
  let client = @stream.http1({
    read: () => {
      Some(
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nxHTTP/1.1 204 No Content\r\n\r\n",
      )
    },
    write: _ => (),
    close: () => (),
  })
  let reply = client.send(@http.Url::parse("https://test/").request("GET"))
  assert_eq(reply.body.collect(), b"x")
  assert_true(client.status() == Closed)
}

///|
#cfg(not(target="wasm-gc"))
async test "HTTP/1 early rejection never starts a waiting upload" {
  let mut writes = 0
  let mut reads = 0
  let mut cancelled = 0
  let client = @stream.http1({
    read: () => {
      Some(b"HTTP/1.1 417 Expectation Failed\r\nContent-Length: 3\r\n\r\nbad")
    },
    write: _ => writes += 1,
    close: () => (),
  })
  defer client.close()
  let req = @http.Url::parse("https://test/").request("POST")
  req.headers.add("Expect", "100-continue")
  let body = @stream.Body(
    () => {
      reads += 1
      Chunk(b"unexpected")
    },
    cancel=() => cancelled += 1,
  )
  let reply = client.send(req, body~)
  assert_eq(reply.head.status, 417)
  assert_eq(reply.body.collect(), b"bad")
  assert_eq((writes, reads, cancelled), (1, 0, 1))
  assert_true(client.status() == Closed)
}

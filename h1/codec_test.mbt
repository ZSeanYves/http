///|
fn consume(d : @h1.Decoder, bytes : BytesView) -> Unit raise {
  d.feed(bytes)
  d.finish_input()
  while d.next() is Some(_) {

  }
}

///|
test "every split and one-byte reads, extension quoting, trailers and pipeline" {
  let wire = b"POST /p HTTP/1.1\r\nHost:\ta\r\nTransfer-Encoding: chunked\r\n\r\n3; k = \"\\\";\"\r\nabc\r\n1\r\nd\r\n0\r\nTag: yes\t\r\n\r\n"
  for width in 1..<=wire.length() {
    let d = @h1.Decoder::request()
    let mut body = b""
    let mut order = ""
    for i = 0; i < wire.length(); i = i + width {
      d.feed(wire[i:i + width])
      while d.next() is Some(ev) {
        match ev {
          Request(h, Chunked) => {
            assert_eq(h.target, "/p")
            assert_eq(h.headers.text("Host"), Some("a"))
            order += "h"
          }
          Data(v) => body = body + v.to_owned()
          Trailers(h) => {
            assert_eq(h.text("tag"), Some("yes"))
            order += "t"
          }
          End => order += "e"
          _ => fail("unexpected event")
        }
      }
    }
    assert_eq(order, "hte")
    assert_eq(body, b"abcd")
  }
  let next = b"GET / HTTP/1.0\r\n\r\n"
  let d = @h1.Decoder::request()
  consume(d, wire + next)
  assert_eq(d.remainder().to_owned(), next)
  for i in 0..<wire.length() {
    @test.assert_raise(() => consume(@h1.Decoder::request(), wire[:i]))
  }
}

///|
test "framing errors poison the decoder" {
  for
    s in [
      b"GET / HTTP/1.1\r\n\r\n", b"GET / HTTP/1.1\nHost:a\n\n", b"GET / HTTP/1.1\r\nHost:a\r\nHost:a\r\n\r\n",
      b"GET / HTTP/1.1\r\nHost :a\r\n\r\n", b"GET / HTTP/1.1\r\nHost:a\r\n folded\r\n\r\n",
      b"POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", b"POST / HTTP/1.1\r\nHost:a\r\nTransfer-Encoding: chunked\r\nContent-Length:0\r\n\r\n0\r\n\r\n",
      b"POST / HTTP/1.1\r\nHost:a\r\nContent-Length:2\r\n\r\nx",
    ] {
    let d = @h1.Decoder::request()
    @test.assert_raise(() => consume(d, s))
    @test.assert_raise(() => d.next())
    @test.assert_raise(() => d.remainder())
  }
  let prefix = b"POST / HTTP/1.1\r\nHost:a\r\nTransfer-Encoding: chunked\r\n\r\n"
  for
    s in [
      b"z\r\n", b"1\r\nXY\r\n0\r\n\r\n", b"0\r\nHost:a\r\n\r\n", b"0;a=\"\r\n\r\n",
      b"8000000000000000\r\n",
    ] {
    @test.assert_raise(() => consume(@h1.Decoder::request(), prefix + s))
  }
}

///|
test "length, field, line and aggregate budgets" {
  let wire = b"POST / HTTP/1.1\r\nHost:a\r\nContent-Length: 3\r\n\r\nabc"
  for
    limits in [
      @http.Limits(line_bytes=16),
      @http.Limits(body_bytes=2),
      @http.Limits(fields=1),
      @http.Limits(header_bytes=28),
    ] {
    @test.assert_raise(() => consume(@h1.Decoder::request(limits~), wire))
  }
  consume(
    @h1.Decoder::request(limits=@http.Limits(body_bytes=3, fields=2)),
    wire,
  )
  let d = @h1.Decoder::request(limits=@http.Limits(line_bytes=16))
  d.feed(b"GET /")
  assert_true(d.next() is None)
  d.feed(b"12345678900")
  @test.assert_raise(() => d.next())
}

///|
test "HEAD, upgrade and close-delimited responses" {
  for
    (meth, wire) in [
      ("HEAD", b"HTTP/1.1 200 OK\r\nContent-Length: 4000\r\n\r\n"),
      ("CONNECT", b"HTTP/1.1 200 OK\r\n\r\n"),
      ("GET", b"HTTP/1.1 101 \r\nConnection: Upgrade\r\nUpgrade: chat\r\n\r\n"),
      ("GET", b"HTTP/1.1 304 \r\nContent-Length: 4000\r\n\r\n"),
    ] {
    let d = @h1.Decoder::response(meth)
    consume(d, wire + b"opaque")
    assert_eq(d.remainder().to_owned(), b"opaque")
  }
  let d = @h1.Decoder::response("GET")
  d.feed(b"HTTP/1.0 200 OK\r\n\r\nabc")
  assert_true(d.next() is Some(Response(_, UntilClose)))
  assert_true(d.next() is Some(Data(_)))
  assert_true(d.next() is None)
  d.finish_input()
  assert_true(d.next() is Some(End))
  let h = @http.Headers::of([("Connection", "Keep-Alive")])
  assert_true(@h1.persistent(Http10, h, Fixed(0)))
  h.add("Connection", "close")
  assert_false(@h1.persistent(Http11, h, NoBody))
}

///|
test "outbound validation and body accounting" {
  let req = @http.Url::parse("http://example.org/path").request("PUT")
  let e = @h1.Encoder::request(req, length=3)
  @test.assert_raise(() => e.data(b"xxxx"))
  @test.assert_raise(() => e.finish())
  consume(
    @h1.Decoder::request(),
    e.head + e.data(b"xxx").to_owned() + e.finish(),
  )
  @test.assert_raise(() => e.finish())
  let reply = @h1.Encoder::response(@http.Response(200), "GET")
  let wire = reply.head +
    reply.data(b"hello").to_owned() +
    reply.finish(trailers=@http.Headers::of([("tag", "ok")]))
  consume(@h1.Decoder::response("GET"), wire)
  let h = @http.Headers::of([("Content-Length", "5")])
  @test.assert_raise(() => {
    @h1.Encoder::response(@http.Response(200, headers=h), "GET", length=4)
  })
  @test.assert_raise(() => {
    @h1.Encoder::response(@http.Response(204, headers=h), "GET")
  })
  @test.assert_raise(() => {
    @h1.Encoder::response(@http.Response(200), "GET", reason="OK\n")
  })
}

///|
test "205 has explicit zero framing and forbids content" {
  let reply = @h1.Encoder::response(@http.Response(205), "POST")
  assert_true(reply.framing == Fixed(0))
  @test.assert_raise(() => reply.data(b"x"))
  @test.assert_raise(() => {
    @h1.Encoder::response(@http.Response(205), "GET", length=1)
  })
  let prefix = b"HTTP/1.1 205 Reset Content\r\n"
  let chunks = prefix + b"Transfer-Encoding: chunked\r\n\r\n"
  for wire in [reply.head, chunks + b"0\r\n\r\n"] {
    let d = @h1.Decoder::response("POST")
    consume(d, wire + b"next")
    assert_eq(d.remainder().to_owned(), b"next")
  }
  for
    wire in [
      chunks + b"1\r\nx\r\n0\r\n\r\n",
      prefix + b"Content-Length: 1\r\n\r\nx",
      prefix + b"\r\nx",
    ] {
    @test.assert_raise(() => consume(@h1.Decoder::response("GET"), wire))
  }
}

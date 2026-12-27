///|
fn deliver(c : @h2.Connection, data : BytesView) -> Array[@h2.Step] raise {
  let d = @h2.FrameDecoder()
  d.feed(data)
  let events = []
  while d.next() is Some(f) {
    events.push(c.receive(f))
  }
  d.finish()
  events
}

///|
fn pair(streams~ : Int32 = 100) -> (@h2.Connection, @h2.Connection) raise {
  let c = @h2.Connection(Client)
  let s = @h2.Connection(Server, limits=@http.Limits(streams~))
  let ack1 = deliver(s, c.preface()[24:])[0].reply
  let ack2 = deliver(c, s.preface())[0].reply
  ignore(deliver(s, ack2))
  ignore(deliver(c, ack1))
  (c, s)
}

///|
test "one byte at a time, exact view offsets, oversize before payload, truncation" {
  let raw = @h2.Frame::{ kind: 0, flags: 1, id: 3, payload: b"xxxHello"[3:], }.encode()
  for width in 1..<=raw.length() {
    let d = @h2.FrameDecoder()
    let mut count = 0
    for i = 0; i < raw.length(); i = i + width {
      d.feed(raw[i:i + width])
      while d.next() is Some(f) {
        count += 1
        assert_eq(f.id, 3)
        assert_eq(f.payload.to_owned(), b"Hello")
      }
    }
    d.finish()
    assert_eq(count, 1)
  }
  let d = @h2.FrameDecoder()
  d.feed(b"\x00\x40\x01\x00\x00\x00\x00\x00\x01")
  @test.assert_raise(() => d.next())
  let d = @h2.FrameDecoder()
  d.feed(raw[:12])
  assert_true(d.next() is None)
  @test.assert_raise(() => d.finish())
}

///|
test "one blocked stream does not stall its sibling, credit follows reads" {
  let (c, s) = pair()
  let req = @http.Url::parse("https://example.com/").request("POST")
  let (id, bytes) = c.open(req, end_stream=false)
  assert_true(
    deliver(s, bytes)[0].event
    is Some(Headers(1, RequestHead(_), end_stream=false)),
  )
  let chunk = Bytes::make(65536, b'x')
  let mut sent = 0
  for ;; {
    let (n, frame) = c.data(id, chunk)
    if n == 0 {
      break
    }
    sent += n
    assert_true(deliver(s, frame)[0].reply.is_empty())
  }
  assert_eq(sent, 65535)
  let (other, raw) = c.open(req)
  ignore(deliver(s, raw))
  let reply = s.headers(
    other,
    ResponseHead(@http.Response(204)),
    end_stream=true,
  )
  assert_true(
    deliver(c, reply)[0].event
    is Some(Headers(3, ResponseHead(_), end_stream=true)),
  )
  @test.assert_raise(() => s.release(id, 65536))
  ignore(deliver(c, s.release(id, sent)))
  let (_, tail) = c.data(id, b"y", end_stream=true)
  ignore(deliver(s, tail))
  ignore(
    deliver(
      c,
      s.headers(id, ResponseHead(@http.Response(200)), end_stream=true),
    ),
  )
  assert_eq(s.active(), 1)
  ignore(s.release(id, 1))
  assert_eq(s.active(), 0)
  assert_eq(c.active(), 0)
}

///|
test "an exhausted connection flushes previously consumed credit" {
  let (client, server) = pair()
  let req = @http.Url::parse("https://example.com/").request("POST")
  let chunk = Bytes::make(16384, 0)
  // Fill sixteen stream windows. Only one byte has been consumed, so
  // no connection WINDOW_UPDATE has been sent.
  for i in 0..<16 {
    let (id, h) = client.open(req, end_stream=false)
    ignore(deliver(server, h))
    for _ in 0..<4 {
      let (_, data) = client.data(id, chunk)
      ignore(deliver(server, data))
    }
    if i == 0 {
      ignore(deliver(client, server.release(id, 1)))
    }
  }
  let (id, h) = client.open(req, end_stream=false)
  ignore(deliver(server, h))
  let (n, wire) = client.data(id, chunk)
  assert_eq(n, 16)
  let update = deliver(server, wire)[0].reply
  assert_eq(client.data(id, b"x").0, 0)
  ignore(deliver(client, update))
  assert_eq(client.data(id, b"xx").0, 1)
}

///|
test "stream errors preserve HPACK synchronization" {
  let (c, s) = pair()
  let req = @http.Url::parse("https://test/").request("GET")
  let (_, first) = c.open(req)
  ignore(deliver(s, first))
  let enc = @pack.HpackEncoder()
  let bad = enc.encode([
    @pack.Field(b"x-example", b"shared"),
    @pack.Field(b":method", b"GET"),
  ])
  let reset = s.receive({ kind: 1, flags: 5, id: 3, payload: bad, })
  assert_true(reset.event is Some(Reset(3, 1)))
  let good = enc.encode([
    @pack.Field(b":method", b"GET"),
    @pack.Field(b":scheme", b"https"),
    @pack.Field(b":path", b"/"),
    @pack.Field(b":authority", b"test"),
    @pack.Field(b"x-example", b"shared"),
  ])
  guard s.receive({ kind: 1, flags: 5, id: 5, payload: good, }).event
    is Some(Headers(_, RequestHead(r), ..)) else {
    fail("context")
  }
  assert_eq(r.headers.get("x-example"), Some(b"shared"))
}

///|
test "split headers, cancellation, GOAWAY and concurrency cap" {
  let (c, s) = pair(streams=1)
  let req = @http.Url::parse("https://test/").request("GET")
  req.headers.append(@http.Field("x-large", Bytes::make(33000, 0xff)))
  let (id, bytes) = c.open(req)
  assert_false(c.can_open())
  let events = deliver(s, bytes)
  assert_eq(events.length(), 3)
  assert_true(events[2].event is Some(Headers(_, _, end_stream=true)))
  ignore(deliver(s, c.reset(id)))
  assert_true(c.can_open())
  ignore(deliver(c, s.goaway()))
  assert_false(c.can_open())
  @test.assert_raise(() => c.open(req))
}

///|
test "padding consumes flow credit, malformed frame scope and sticky failure" {
  let (c, s) = pair()
  let (id, first) = c.open(
    @http.Url::parse("https://test/").request("POST"),
    end_stream=false,
  )
  ignore(deliver(s, first))
  for _ in 0..<2 {
    let payload = b"\xff" + Bytes::make(16383, 1)
    let r = s.receive({ id, kind: 0, flags: 8, payload, })
    guard r.event is Some(Data(_, v, ..)) else { fail("no data") }
    assert_eq(v.length(), 16128)
    ignore(s.release(id, v.length()))
  }
  let r = s.receive({ id, kind: 8, flags: 0, payload: b"\x00\x00\x00\x00", })
  assert_true(r.event is Some(Reset(1, 1)))
  @test.assert_raise(() => {
    s.receive({ id: 0, kind: 8, flags: 0, payload: b"\x00\x00\x00\x00", })
  })
  @test.assert_raise(() => {
    s.receive({ id: 0, kind: 6, flags: 0, payload: b"12345678", })
  })
}

///|
test "SETTINGS and CONTINUATION sequencing" {
  let s = @h2.Connection(Server)
  @test.assert_raise(() => {
    s.receive({ id: 0, kind: 6, flags: 0, payload: b"12345678", })
  })
  let (_, s) = pair()
  ignore(s.receive({ id: 1, kind: 1, flags: 1, payload: b"\x82", }))
  @test.assert_raise(() => {
    s.receive({ id: 0, kind: 6, flags: 0, payload: b"12345678", })
  })
  let (c, _) = pair()
  @test.assert_raise(() => {
    c.receive({
      id: 0,
      kind: 4,
      flags: 0,
      payload: b"\x00\x04\x80\x00\x00\x00",
    })
  })
}

///|
test "closed and skipped IDs cannot be opened again" {
  let req = @http.Url::parse("https://test/").request("GET")
  let (c, s) = pair()
  let (id, raw) = c.open(req)
  ignore(deliver(s, raw))
  ignore(s.headers(id, ResponseHead(@http.Response(204)), end_stream=true))
  @test.assert_raise(() => deliver(s, raw))
  let (c, s) = pair()
  let (_, raw) = c.open(req)
  let d = @h2.FrameDecoder()
  d.feed(raw)
  guard d.next() is Some(f) else { fail("request") }
  ignore(s.receive({ ..f, id: 3, }))
  @test.assert_raise(() => s.receive(f))
}

///|
test "a connection limits repeated stream errors" {
  let (_, server) = pair()
  let invalid : @h2.Frame = { kind: 2, flags: 0, id: 1, payload: b"", }
  for _ in 0..<1024 {
    assert_true(server.receive(invalid).event is Some(Reset(1, 6)))
  }
  try {
    ignore(server.receive(invalid))
    fail("exceeded reset budget")
  } catch {
    @h2.ConnectionError(code, _) => assert_eq(code, @h2.ENHANCE_YOUR_CALM)
    e => raise e
  }
}

///|
test "local reset discards late DATA and trailers but still updates HPACK" {
  let (c, s) = pair()
  let req = @http.Url::parse("https://test/").request("POST")
  let (id, first) = c.open(req, end_stream=false)
  ignore(deliver(s, first))
  ignore(s.reset(id))
  let (_, data) = c.data(id, b"x")
  assert_true(deliver(s, data)[0].event is None)
  let trailers = @http.Headers::of([("x-next", "entry")])
  let late = c.headers(id, Trailers(trailers), end_stream=true)
  assert_true(deliver(s, late)[0].event is None)
  req.headers.add("x-next", "entry")
  let (_, second) = c.open(req)
  guard deliver(s, second)[0].event is Some(Headers(3, RequestHead(r), ..)) else {
    fail("next request")
  }
  assert_eq(r.headers.text("x-next"), Some("entry"))
  let goaway = s.goaway()
  let (_, third) = c.open(req)
  assert_true(deliver(s, third)[0].event is Some(Reset(5, 7)))
  assert_eq(s.goaway(), goaway)
}

///|
test "variable integer widths and extension skipping without buffering" {
  for
    n in [0L, 63, 64, 16383, 16384, 1073741823, 1073741824, 0x3fffffffffffffff] {
    let encoded = @h3.varint(n)
    assert_eq(@h3.read_varint(encoded), Some((n, encoded.length())))
    for i in 0..<encoded.length() {
      assert_true(@h3.read_varint(encoded[:i]) is None)
    }
  }
  @test.assert_raise(() => @h3.varint(-1))
  @test.assert_raise(() => @h3.varint(0x4000000000000000))
  let d = @h3.FrameDecoder()
  d.feed(b"\x21" + @h3.varint(0x3fffffffffffffff) + b"x")
  assert_true(d.next() is Some({ kind: 33, .. }))
  assert_true(d.next() is None)
  @test.assert_raise(() => d.finish())
}

///|
test "critical stream registration, SETTINGS first and non-increasing GOAWAY" {
  let s = @h3.Connection(Server)
  let c = @h3.Connection(Client)
  let reader = c.unidirectional(3)
  let wire = s.control() +
    @h3.frame(0x21, b"ignore") +
    s.goaway(12) +
    s.goaway(4)
  for b in wire {
    reader.receive(Bytes::make(1, b))
  }
  assert_true(c.has_settings())
  assert_eq(c.peer_goaway(), Some(4L))
  @test.assert_raise(() => c.request(0))
  @test.assert_raise(() => reader.receive(b"\x07\x01\x08"))
  @test.assert_raise(() => reader.finish())
  @test.assert_raise(() => c.unidirectional(7).receive(b"\x00"))
  @test.assert_raise(() => s.request(4))
  ignore(s.request(0))
  let encoder = c.unidirectional(11)
  encoder.receive(b"\x02\x20")
  @test.assert_raise(() => encoder.receive(b"\x21"))
  for
    payload in [
      b"\x00\x07\x01\x00", b"\x00\x04\x02\x02\x01", b"\x00\x04\x04\x01\x01\x01\x01",
      b"\x00\x04\x00\x04\x00",
    ] {
    @test.assert_raise(() => {
      @h3.Connection(Client).unidirectional(3).receive(payload)
    })
  }
}

///|
test "MAX_PUSH_ID is monotone even when no pushes are issued" {
  let input = @h3.Connection(Server).unidirectional(2)
  input.receive(@h3.Connection(Client).control())
  for limit in [0L, 3, 3, 80] {
    input.receive(@h3.frame(13, @h3.varint(limit)))
  }
  try {
    input.receive(@h3.frame(13, @h3.varint(79)))
    fail("decreasing limit")
  } catch {
    @h3.ConnectionError(code, _) => assert_eq(code, @h3.ID_ERROR)
    e => raise e
  }
}

///|
test "fragmented request and response with trailers and multiple informational sections" {
  let c = @h3.Connection(Client)
  let s = @h3.Connection(Server)
  let client = c.request(0)
  let server = s.request(0)
  let req = @http.Url::parse("https://example.com/search?q=42").request("GET")
  let request = client.headers(RequestHead(req))
  client.finish_send()
  server.feed(request)
  assert_true(
    server.next() is Some(Headers(RequestHead({ target: "/search?q=42", .. }))),
  )
  assert_true(server.next() is None)
  server.finish_receive()
  let hint = server.headers(ResponseHead(@http.Response(103)))
  let headers = @http.Headers::of([("content-length", "80000")])
  let final_head = server.headers(ResponseHead(@http.Response(200, headers~)))
  let wire = hint +
    hint +
    final_head +
    @h3.frame(0x100, b"ignored") +
    server.data(Bytes::make(80000, b'z')) +
    server.headers(Trailers(@http.Headers::of([("tag", "ok")])))
  server.finish_send()
  let mut count = 0
  let mut order = ""
  for i = 0; i < wire.length(); i = i + 19 {
    client.feed(wire[i:i + 19])
    while client.next() is Some(ev) {
      match ev {
        Headers(ResponseHead(r)) => order += r.status.to_string()
        Headers(Trailers(t)) => {
          assert_eq(t.get("tag"), Some(b"ok"))
          order += "t"
        }
        Data(v) => count += v.length()
        _ => fail("unexpected request")
      }
    }
  }
  client.finish_receive()
  assert_eq(count, 80000)
  assert_eq(order, "103103200t")
}

///|
test "stream truncation, DATA before headers and forbidden HTTP/2 types" {
  for bytes in [b"\x00\x00", b"\x09\x00", b"\x04\x00", b"\x01\x03\x00\x00\xff"] {
    let s = @h3.Connection(Server).request(0)
    s.feed(bytes)
    @test.assert_raise(() => s.next())
  }
  let d = @h3.FrameDecoder()
  d.feed(b"\x01\x02\x00")
  assert_true(d.next() is None)
  @test.assert_raise(() => d.finish())
}

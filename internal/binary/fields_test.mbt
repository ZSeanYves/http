///|
test "pseudo-fields, connection fields, TE and OWS" {
  let m = @pack.Field(b":method", b"GET")
  let a = @pack.Field(b":authority", b"example.com")
  let s = @pack.Field(b":scheme", b"https")
  let p = @pack.Field(b":path", b"/")
  let f = @pack.Field(b"x", b"1")
  for
    fields in [
      [m, s, p],
      [m, a, s, p, p],
      [m, s, f, a, p],
      [m, s, a, p, @pack.Field(b":status", b"200")],
      [m, s, a, p, @pack.Field(b"host", b"other")],
      [m, s, a, p, @pack.Field(b"te", b"chunked")],
      [m, s, a, p, @pack.Field(b"X", b"1")],
      [m, s, a, p, @pack.Field(b"connection", b"close")],
      [m, s, a, p, @pack.Field(b"x", b" ")],
      [@pack.Field(b":status", b"101")],
    ] {
    @test.assert_raise(() => @binary.decode(fields, Http2))
    @test.assert_raise(() => @binary.decode(fields, Http3))
  }
  let head = @binary.decode(
    [m, a, s, p, @pack.Field(b"te", b"trailers")],
    Http2,
  )
  assert_true(
    @binary.decode(@binary.encode(head, 1024), Http3) is RequestHead(_),
  )
  @test.assert_raise(() => @binary.encode(head, 32))
}

///|
test "binary cookie fragments are joined while Set-Cookie stays separate" {
  let route = [
    @pack.Field(b":method", b"GET"),
    @pack.Field(b":scheme", b"https"),
    @pack.Field(b":authority", b"site.test"),
    @pack.Field(b":path", b"/"),
  ]
  for version in [@http.Http2, Http3] {
    let request = @binary.decode(
      [
        ..route,
        @pack.Field(b"cookie", b"a=1"),
        @pack.Field(b"x", b"y"),
        @pack.Field(b"cookie", b"b=2; c=3"),
      ],
      version,
    )
    guard request is RequestHead(req) else { fail("missing request") }
    assert_true(req.headers.all("cookie") == [b"a=1; b=2; c=3"])
    let head = @binary.decode(
      [
        @pack.Field(b":status", b"200"),
        @pack.Field(b"set-cookie", b"a=1"),
        @pack.Field(b"set-cookie", b"b=2"),
      ],
      version,
    )
    guard head is ResponseHead(res) else { fail("missing response") }
    assert_true(res.headers.all("set-cookie") == [b"a=1", b"b=2"])
  }
}

///|
test "informational heads are not final, HEAD length is metadata" {
  let start = @binary.Message(10)
  let hint = start.head(ResponseHead(@http.Response(103)), Some("HEAD"))
  @test.assert_raise(() => hint.finish())
  let h = @http.Headers::of([("content-length", "20")])
  let res = @http.Response(200, headers=h)
  let head = hint.head(ResponseHead(res), Some("HEAD"))
  @test.assert_raise(() => head.data(1))
  assert_true(head.finish().phase is Finished)
  @test.assert_raise(() => start.head(ResponseHead(res), Some("GET")))
}

///|
test "205 accepts only empty content in binary HTTP" {
  let start = @binary.Message(100)
  let h = @http.Headers::of([("content-length", "1")])
  let res = @http.Response(205, headers=h)
  @test.assert_raise(() => start.head(ResponseHead(res), Some("GET")))
  h.set("content-length", "0")
  let reset = start.head(ResponseHead(res), Some("GET"))
  @test.assert_raise(() => reset.data(1))
  assert_true(reset.finish().phase is Finished)
}

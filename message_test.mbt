///|
test "field bytes, duplicates and sensitive defaults" {
  let h = @http.Headers::of([("Set-Cookie", "a=1"), ("Set-Cookie", "b=2")])
  assert_true(h.fields()[0].sensitive)
  assert_true(h.all("set-cookie") == [b"a=1", b"b=2"])
  let f = @http.Field("Binary", b"\x80\xff")
  h.append(f)
  let snapshot = h.copy()
  h.set("binary", "text")
  assert_true(snapshot.get("BINARY") == Some(b"\x80\xff"))
  @test.assert_raise(() => h.add("bad name", "x"))
  @test.assert_raise(() => h.set("Binary", "x\r\n"))
  assert_true(h.text("binary") == Some("text"))
  @test.assert_raise(() => @http.Field("naïve", b""))
  @test.assert_raise(() => @http.Field("x", b"\tvalue"))
  @test.assert_raise(() => @http.Field("content-length", b"1 "))
}

///|
test "decimal lengths are checked before multiplication" {
  let h = @http.Headers()
  for
    s in [
      "", "+1", "0x2", "2, 2", "9223372036854775808", "99999999999999999999999",
    ] {
    h.set("Content-Length", s)
    @test.assert_raise(() => h.content_length())
  }
  h.set("content-length", "9223372036854775807")
  assert_true(h.content_length() == Some(9223372036854775807L))
  h.add("Content-Length", "9223372036854775807")
  @test.assert_raise(() => h.content_length())
}

///|
test "origins normalize default ports and preserve encoded path" {
  let u = @http.Url::parse("HTTPS://Example.Org:443/a/b%2fc?x#frag")
  assert_eq(u.authority, "example.org")
  assert_eq(u.target, "/a/b%2fc?x")
  assert_eq(u.resolve("../x?").to_string(), "https://example.org/x?")
  assert_false(u.same_origin(u.resolve("//example.org:80")))
  let literal = @http.Url::parse("http://[::1]:8123/")
  assert_eq(literal.host, "::1")
  literal.request("GET").validate()
  for
    s in [
      "https://u:p@example.org", "file:///x", "https://", "http://a:65536/", "http://a/#\r",
      "http://a%00b/",
    ] {
    @test.assert_raise(() => @http.Url::parse(s))
  }
}

///|
test "request targets cannot replace the chosen origin" {
  let h = @http.Headers::of([("Host", "example.org:443")])
  for
    (meth, target) in [
      ("CONNECT", "example.org:443"),
      ("OPTIONS", "*"),
      ("GET", "//a/b"),
      ("GET", "https://example.org/"),
    ] {
    @http.Request(meth, target, headers=h).validate()
  }
  for
    (meth, target) in [
      ("CONNECT", "example.org"),
      ("GET", "*"),
      ("GET", "/fragment#f"),
      ("G ET", "/"),
      ("GET", "http://other/"),
      ("GET", "/x%4"),
    ] {
    @test.assert_raise(() => @http.Request(meth, target, headers=h).validate())
  }
}

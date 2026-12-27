///|
fn cookies(values : Array[String]) -> @http.Headers raise {
  let h = @http.Headers()
  for v in values {
    h.add("Set-Cookie", v)
  }
  h
}

///|
test "host-only by default, explicit public suffix policy and path ordering" {
  let url = @http.Url::parse("https://api.example.org/a/login?next=/")
  let now_s = 12345L
  let server = cookies([
    "a=first; Secure; Path=/", "a=second; HttpOnly", "b=third; Path=/a", "d=ok; Domain=.example.org; Path=/",
    "no=other; Domain=other.org", "no=com; Domain=org",
  ])
  let jar = @policy.CookieJar()
  jar.store(url, server, now_s~)
  let f = jar.header(url, now_s~).unwrap()
  assert_true(f.sensitive)
  assert_eq(f.value, b"a=second; b=third; a=first")
  assert_eq(jar.header(url.resolve("/aaa"), now_s~).unwrap().value, b"a=first")
  assert_true(jar.header(url.resolve("//www.example.org/"), now_s~) is None)
  @test.assert_raise(() => jar.header(url, now_s~, max_bytes=5))
  let jar = @policy.CookieJar(is_public_suffix=d => d == "co.uk")
  jar.store(url, server, now_s~)
  assert_eq(
    jar.header(url.resolve("//other.example.org"), now_s~).unwrap().value,
    b"d=ok",
  )
  let uk = url.resolve("//x.co.uk/")
  jar.store(uk, cookies(["leak=1; Domain=co.uk"]), now_s~)
  assert_true(jar.header(uk, now_s~) is None)
}

///|
test "secure overlay, prefixes and site restrictions" {
  let url = @http.Url::parse("https://a.test/path")
  let http = @http.Url::parse("http://a.test/path")
  let jar = @policy.CookieJar()
  let now_s = 1000L
  jar.store(
    url,
    cookies([
      "sid=1; Secure; SameSite=Strict", "a=x; SameSite=Lax", "__Host-b=v; Path=/; Secure; SameSite=None",
      "__Host-no=x; Secure", "__Secure-wrong=y", "__Http-x=y; Secure", "bad=space value",
      "p=z; Partitioned", "bad=1; SameSite=None", "a,=0",
    ]),
    now_s~,
  )
  jar.store(
    http,
    cookies(["sid=evil", "b=x; Secure", "sid=0; Max-Age=0"]),
    now_s~,
  )
  assert_eq(jar.header(url, now_s~).unwrap().value, b"sid=1; a=x; __Host-b=v")
  assert_eq(jar.header(http, now_s~).unwrap().value, b"a=x")
  assert_eq(
    jar.header(url, now_s~, site=SafeNavigation).unwrap().value,
    b"a=x; __Host-b=v",
  )
  assert_eq(
    jar.header(url, now_s~, site=CrossSite).unwrap().value,
    b"__Host-b=v",
  )
}

///|
test "cookie expiry, deletion, bounded storage and replacements" {
  let url = @http.Url::parse("https://test/")
  let jar = @policy.CookieJar(capacity=2)
  jar.store(
    url,
    cookies([
      "old=1", "a=x", "b=1", "a=2; Max-Age=2; Expires=Sun, 06 Nov 1994 08:49:37 GMT",
    ]),
    now_s=900000000,
  )
  assert_eq(jar.header(url, now_s=900000001).unwrap().value, b"a=2; b=1")
  assert_eq(jar.header(url, now_s=900000002).unwrap().value, b"b=1")
  jar.store(
    url,
    cookies(["b=q; Max-Age=-2", "c=q; Expires=Sun, 06-Nov-1994 08:49:37 GMT"]),
    now_s=900000003,
  )
  assert_true(jar.header(url, now_s=900000003) is None)
}

///|
fn prepare(
  cache : @policy.Cache,
  url : @http.Url,
  headers~ : @http.Headers = @http.Headers(),
  now_s~ : Int64 = 1000L,
) -> @policy.Fill raise {
  guard cache.lookup(url, headers~, now_s~) is Forward(fill) else {
    fail("expected forward")
  }
  fill
}

///|
fn cacheable(
  fields : Array[(String, String)],
  status~ : Int32 = 200,
) -> @http.Response raise {
  @http.Response(status, headers=@http.Headers::of(fields))
}

///|
test "private cache tracks corrected age, Vary, validation and snapshots" {
  let c = @policy.Cache()
  let url = @http.Url::parse("https://test/")
  let headers = @http.Headers::of([("accept-language", "fr")])
  let f = prepare(c, url, headers~)
  let h = cacheable([
    ("cache-control", "max-age=10"),
    ("age", "3"),
    ("date", @http.format_date(999)),
    ("vary", "Accept-Language"),
    ("etag", "\"v1\""),
    ("connection", "x-hop"),
    ("x-hop", "ignore"),
  ])
  ignore(f.complete(h, b"abc", now_s=1002))
  h.headers.set("etag", "\"changed\"")
  @test.assert_raise(() => f.complete(h, b"", now_s=1002))
  guard c.lookup(url, headers~, now_s=1006) is Hit(r) else { fail("warm hit") }
  assert_eq(r.head.headers.text("age"), Some("9"))
  assert_eq(r.head.headers.get("x-hop"), None)
  r.head.headers.remove("etag")
  let other = prepare(
    c,
    url,
    headers=@http.Headers::of([("Accept-Language", "en")]),
    now_s=1006,
  )
  assert_eq(other.headers.get("if-none-match"), None)
  let f = prepare(c, url, headers~, now_s=1007)
  assert_eq(f.headers.text("if-none-match"), Some("\"v1\""))
  assert_eq(headers.get("if-none-match"), None)
  let updated = f.complete(
    cacheable([("cache-control", "max-age=\"60\"")], status=304),
    b"",
    now_s=1008,
  )
  assert_eq(updated.head.status, 200)
  assert_eq(updated.data, b"abc")
  guard c.lookup(url, headers~, now_s=1066) is Hit(r) else { fail("refreshed") }
  assert_eq(r.head.headers.text("age"), Some("59"))
  let condition = prepare(c, url, headers~, now_s=1067)
  @test.assert_raise(() => {
    condition.complete(
      cacheable([("etag", "\"other\"")], status=304),
      b"",
      now_s=1067,
    )
  })
}

///|
test "bypass private inputs, invalid responses and uncacheable representations" {
  let c = @policy.Cache()
  let url = @http.Url::parse("https://test/")
  let good = cacheable([("Cache-Control", "private, max-age=10")])
  for
    item in [
      ("Cookie", "key=x"),
      ("Authorization", "Basic eA=="),
      ("Range", "bytes=0-1"),
      ("If-None-Match", "\"v\""),
      ("Cache-Control", "no-store"),
    ] {
    let f = prepare(c, url, headers=@http.Headers::of([item]))
    ignore(f.complete(good, b"abc", now_s=1000))
  }
  for
    item in [
      ("Cache-Control", "no-store"),
      ("Set-Cookie", "session=1"),
      ("Vary", "*"),
      ("age", "-3"),
      ("content-length", "4"),
      ("content-range", "bytes 0-2/42"),
    ] {
    let f = prepare(c, url)
    ignore(
      f.complete(
        cacheable([("Cache-Control", "max-age=10"), item]),
        b"abc",
        now_s=1000,
      ),
    )
  }
  assert_eq(c.length(), 0)
  assert_eq(c.size_bytes(), 0)
  let only = @http.Headers::of([("Cache-Control", "only-if-cached")])
  guard c.lookup(url, headers=only, now_s=1000) is Hit(r) else {
    fail("no network")
  }
  assert_eq(r.head.status, 504)
}

///|
test "stale fallback, request validation and invalidation during a fill" {
  let c = @policy.Cache()
  let url = @http.Url::parse("https://test/")
  let response = cacheable([("cache-control", "max-age=2, stale-if-error=10")])
  ignore(prepare(c, url).complete(response, b"v1", now_s=1000))
  let forced = prepare(
    c,
    url,
    headers=@http.Headers::of([("cache-control", "no-cache")]),
  )
  assert_true(forced.if_error(now_s=1003) is None)
  let f = prepare(c, url, now_s=1003)
  assert_true(f.if_error(now_s=1013) is None)
  assert_eq(f.complete(@http.Response(503), b"", now_s=1012).data, b"v1")
  let pending = prepare(c, url, now_s=1013)
  c.invalidate(url)
  ignore(pending.complete(response, b"v2", now_s=1015))
  assert_eq(c.length(), 0)
  ignore(
    prepare(c, url).complete(
      cacheable([("cache-control", "must-revalidate, stale-if-error=30")]),
      b"v3",
      now_s=1000,
    ),
  )
  assert_true(prepare(c, url, now_s=1002).if_error(now_s=1002) is None)
}

///|
test "LRU and byte budget include metadata" {
  let c = @policy.Cache(max_entries=2, max_bytes=512)
  let a = @http.Url::parse("https://test/a")
  let b = a.resolve("b")
  let d = a.resolve("d")
  let response = cacheable([("expires", @http.format_date(1010))])
  for url in [a, b] {
    ignore(prepare(c, url).complete(response, b"x", now_s=1000))
  }
  assert_true(c.lookup(a, now_s=1001) is Hit(_))
  ignore(prepare(c, d).complete(response, b"z", now_s=1002))
  assert_eq(c.length(), 2)
  assert_true(c.lookup(b, now_s=1003) is Forward(_))
  assert_true(c.lookup(a, now_s=1003) is Hit(_))
  assert_true(c.size_bytes() > 2 && c.size_bytes() <= 512)
  ignore(prepare(c, b).complete(response, Bytes::make(512, 1), now_s=1003))
  assert_true(c.lookup(b, now_s=1003) is Forward(_))
  c.clear()
  assert_eq(c.size_bytes(), 0)
}

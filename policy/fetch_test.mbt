///|
#cfg(not(target="wasm-gc"))
fn redirect_to(status : Int32, location : String) -> @stream.Reply raise {
  @stream.Reply(status, headers=@http.Headers::of([("location", location)]))
}

///|
#cfg(not(target="wasm-gc"))
async test "redirect consent, sensitive headers, method rewriting and downgrade" {
  let url = @http.Url::parse("https://example.org/start")
  let headers = @http.Headers::of([
    ("authorization", "Basic x"),
    ("cookie", "id=x"),
    ("x-key", "secret"),
    ("content-type", "application/json"),
    ("accept", "text/plain"),
  ])
  headers.add("accept-language", "secret", sensitive=true)
  let options = @policy.Options(redirects=3, cross_origin=(_, next) => {
    next.host == "dst.test"
  })
  let mut calls = 0
  let send : @policy.Send = (verb, u, h, data) => {
    calls += 1
    if u.host == "example.org" {
      assert_eq(verb, "POST")
      assert_eq(data.to_owned(), b"data")
      return redirect_to(303, "//dst.test/good")
    }
    assert_eq(u.target, "/good")
    assert_eq(verb, "GET")
    assert_true(data.is_empty())
    assert_eq(h.length(), 1)
    assert_eq(h.get("accept"), Some(b"text/plain"))
    @stream.Reply(200)
  }
  let result = @policy.fetch(
    send,
    "POST",
    url,
    headers~,
    data=b"data",
    options~,
  )
  assert_eq(result.url.host, "dst.test")
  assert_eq(calls, 2)
  assert_eq(headers.length(), 6)
  let denied = @policy.fetch(
    (_, _, _, _) => redirect_to(301, "//other.test/"),
    "GET",
    url,
    options~,
  )
  assert_eq(denied.head.status, 301)
  @test.assert_raise_async(() => {
    @policy.fetch(
      (_, _, _, _) => redirect_to(302, "http://example.org/"),
      "GET",
      url,
      options~,
    )
  })
  @test.assert_raise_async(() => {
    @policy.fetch(
      (_, _, _, _) => redirect_to(302, "#loop"),
      "GET",
      url,
      options~,
    )
  })
}

///|
#cfg(not(target="wasm-gc"))
async test "same-origin 307 retains payload, reparses cookies and cancels abandoned body" {
  let url = @http.Url::parse("https://test/start")
  let options = @policy.Options(redirects=1, cookies=@policy.CookieJar())
  let mut cancelled = false
  let send : @policy.Send = (verb, u, h, data) => {
    if u == url {
      let headers = @http.Headers::of([
        ("location", "/next"),
        ("set-cookie", "a=1; Secure; Path=/next"),
      ])
      {
        head: @http.Response(307, headers~),
        body: @stream.Body(() => Chunk(b"x"), cancel=() => cancelled = true),
      }
    } else {
      assert_true(cancelled)
      assert_eq(verb, "POST")
      assert_eq(h.get("Cookie"), Some(b"a=1"))
      @stream.Reply(201, data~)
    }
  }
  let result = @policy.fetch(send, "POST", url, data=b"again", options~)
  assert_eq(result.data, b"again")
}

///|
#cfg(not(target="wasm-gc"))
async test "only idempotent exchanges retry, respect Retry-After and transport classifier" {
  let url = @http.Url::parse("https://test/")
  let options = @policy.Options(retries=2, max_delay_ms=0, retry_error=e => {
    e is @http.Incomplete(_)
  })
  let mut count = 0
  let send : @policy.Send = (_, _, _, _) => {
    count += 1
    match count {
      1 => raise @http.Incomplete("disconnected")
      2 => @stream.Reply(503, headers=@http.Headers::of([("Retry-After", "0")]))
      _ => @stream.Reply(200)
    }
  }
  assert_eq(@policy.fetch(send, "GET", url, options~).head.status, 200)
  assert_eq(count, 3)
  count = 0
  @test.assert_raise_async(() => @policy.fetch(send, "POST", url, options~))
  assert_eq(count, 1)
  assert_eq(@policy.fetch(send, "POST", url, options~).head.status, 503)
  assert_eq(count, 2)
  let unavailable = @policy.fetch(
    (_, _, _, _) => {
      count += 1
      @stream.Reply(503, headers=@http.Headers::of([("Retry-After", "3600")]))
    },
    "GET",
    url,
    options~,
  )
  assert_eq(unavailable.head.status, 503)
  assert_eq(count, 3)
}

///|
#cfg(not(target="wasm-gc"))
async test "conditional GET, decoded hits, checked collection and mutation invalidation" {
  let url = @http.Url::parse("https://test/data")
  let cache = @policy.Cache()
  let options = @policy.Options(cache~, decode=true)
  let mut count = 0
  let send : @policy.Send = (verb, _, h, _) => {
    count += 1
    if verb == "PUT" {
      return @stream.Reply(204)
    }
    if h.get("if-none-match") == Some(b"\"x\"") {
      return @stream.Reply(
        304,
        headers=@http.Headers::of([("cache-control", "max-age=60")]),
      )
    }
    assert_eq(h.get("accept-encoding"), Some(b"gzip, deflate"))
    let headers = @http.Headers::of([
      ("cache-control", "max-age=0"),
      ("etag", "\"x\""),
      ("content-encoding", "gzip"),
    ])
    let body = @content.encode(@stream.Body::bytes(Bytes::make(1024, 0)), Gzip)
    { head: @http.Response(200, headers~), body, }
  }
  for _ in 0..<3 {
    let result = @policy.fetch(send, "GET", url, options~)
    assert_eq(result.data.length(), 1024)
    assert_eq(result.head.headers.get("content-encoding"), None)
  }
  assert_eq(count, 2)
  assert_eq(cache.length(), 1)
  ignore(@policy.fetch(send, "PUT", url, options~))
  assert_eq(cache.length(), 0)
  @test.assert_raise_async(() => {
    @policy.fetch(send, "GET", url, options~, max_bytes=128)
  })
  assert_eq(cache.length(), 0)
}

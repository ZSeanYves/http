///|
test "Basic and Bearer field construction" {
  let f = @auth.basic("Aladdin", "open sesame")
  assert_eq(f.name, "authorization")
  assert_true(f.sensitive)
  assert_eq(f.value, b"Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==")
  @test.assert_raise(() => @auth.basic("name:", ""))
  @test.assert_raise(() => @auth.basic("user", "\r"))
  assert_eq(@auth.bearer("abc-_+.~/==").value, b"Bearer abc-_+.~/==")
  for token in ["", "=", "x y", "secret\r\n", "a=b"] {
    @test.assert_raise(() => @auth.bearer(token))
  }
}

///|
test "RFC 7616 section 3.9.1 SHA-256 and independent response proof" {
  let req = @http.Url::parse("https://www.example.org/dir/index.html").request(
    "GET",
  )
  let challenge = @auth.Digest::parse(
    "Digest realm=\"http-auth@example.org\", qop=\"auth, auth-int\", algorithm=SHA-256, " +
    "nonce=\"7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v\", opaque=\"tag,content\"",
  )
  let cnonce = "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ"
  let authorization = challenge.authorize(
    req,
    username="Mufasa",
    password="Circle of Life",
    cnonce~,
  )
  assert_true(authorization.field.sensitive)
  let fields = @http.Headers()
  fields.append(authorization.field)
  let value = fields.text("authorization").unwrap()
  assert_true(
    value.contains(
      "response=\"753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1\"",
    ),
  )
  assert_true(value.contains("opaque=\"tag,content\""))
  let info = "qop=auth, cnonce=\"\{cnonce}\", nc=00000001, nextnonce=\"verified\", rspauth="
  let proof = "86d3b25618d41854ca5039a5d7e53ff6355d5134a9b1fb088a78ac3c462195a0"
  assert_eq(authorization.verify(info + proof), Some("verified"))
  @test.assert_raise(() => {
    authorization.verify(info + proof.replace(old="86", new="87"))
  })
  @test.assert_raise(() => authorization.verify(info + proof + ",nc=00000001"))
}

///|
test "digest session and auth-int bind the entity, reject ambiguous parameters" {
  let challenge = "Digest realm=\"r\\\"\", algorithm=SHA-256-sess, nonce=n, qop=auth-int, userhash=true"
  let digest = @auth.Digest::parse(challenge)
  let req = @http.Url::parse("https://example.com/").request("POST")
  @test.assert_raise(() => {
    digest.authorize(req, username="name", password="key", cnonce="random")
  })
  let a = digest.authorize(
    req,
    username="name",
    password="key",
    cnonce="random",
    entity=b"one",
  )
  let b = digest.authorize(
    req,
    username="name",
    password="key",
    cnonce="random",
    entity=b"two",
  )
  assert_false(a.field == b.field)
  assert_true(a.field.value[:].find(b"\"name\"") is None)
  for
    s in [
      challenge + ", NONCE=b",
      challenge + ", tag=\"",
      challenge.replace(old="SHA-256-sess", new="MD5"),
      "Basic realm=\"x\"",
    ] {
    @test.assert_raise(() => @auth.Digest::parse(s))
  }
}

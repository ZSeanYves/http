///|
pub struct Digest {
  realm : String
  nonce : String
  stale : Bool
  priv algorithm : String
  priv echo : String?
  priv auth : Bool
  priv auth_int : Bool
  priv userhash : Bool
}

///|
fn parameters(s : StringView) -> Map[String, String] raise @http.HttpError {
  if s.length() > 16384 {
    raise @http.Limit("digest parameters")
  }
  let out = Map([])
  for (key, arg) in @params.parse(s) {
    guard arg is Some(v) && !out.contains(key) else {
      raise @http.Invalid("digest parameter")
    }
    check_text(v)
    out[key] = v
  }
  out
}

///|
/// Parse one RFC 7616 challenge. Require SHA-256 or SHA-256-sess and a
/// quality of protection. No implicit fallback to legacy algorithms.
pub fn Digest::parse(challenge : StringView) -> Digest raise @http.HttpError {
  guard challenge.split_once(" ") is Some((scheme, raw)) &&
    scheme.equal_ignore_ascii_case("Digest") else {
    raise @http.Invalid("expected Digest")
  }
  let fields = parameters(raw)
  guard fields.get("realm") is Some(realm) &&
    fields.get("nonce") is Some(nonce) &&
    !nonce.is_empty() else {
    raise @http.Invalid("digest realm or nonce")
  }
  let algorithm = match fields.get("algorithm").map(s => s.to_lower()) {
    Some("sha-256") => "SHA-256"
    Some("sha-256-sess") => "SHA-256-sess"
    _ => raise @http.Unsupported("digest algorithm")
  }
  if fields.get("charset") is Some(s) && !s[:].equal_ignore_ascii_case("UTF-8") {
    raise @http.Unsupported("digest charset")
  }
  let mut auth = false
  let mut auth_int = false
  for qop in fields.get("qop").unwrap_or("").split(",") {
    match qop.trim(chars=" \t").to_lower() {
      "auth" => auth = true
      "auth-int" => auth_int = true
      _ => ()
    }
  }
  if !auth && !auth_int {
    raise @http.Unsupported("digest qop")
  }
  let enabled = (k : String) => {
    fields.get(k).map(s => s.to_lower()) == Some("true")
  }
  {
    realm,
    nonce,
    algorithm,
    echo: fields.get("opaque"),
    auth,
    auth_int,
    userhash: enabled("userhash"),
    stale: enabled("stale"),
  }
}

///|
fn quote(s : String) -> String {
  "\"" +
  s.replace_all(old="\\", new="\\\\").replace_all(old="\"", new="\\\"") +
  "\""
}

///|
fn hash(s : String) -> String {
  @hex.encode(@sha256.sum256(@utf8.encode(s)))
}

///|
fn a2(meth : String, target : String, data : BytesView?) -> String {
  let suffix = match data {
    Some(body) => ":" + @hex.encode(@sha256.sum256(body))
    None => ""
  }
  hash(meth + ":" + target + suffix)
}

///|
/// Keep the proof private until Authentication-Info arrives.
pub struct Authorization {
  field : @http.Field
  priv target : String
  priv prefix : String
  priv cnonce : String
  priv nc : String
  priv qop : String
}

///|
/// Supply a fresh, unpredictable client nonce and increment nonce_count
/// for each use of this server nonce. Providing the entity selects auth-int.
pub fn Digest::authorize(
  self : Digest,
  req : @http.Request,
  username~ : String,
  password~ : String,
  cnonce~ : String,
  nonce_count~ : UInt32 = 1U,
  entity? : BytesView,
) -> Authorization raise @http.HttpError {
  req.validate()
  for value in [username, password, cnonce] {
    check_text(value)
  }
  if username.contains(":") || cnonce.is_empty() || nonce_count == 0 {
    raise @http.Invalid("digest credentials")
  }
  let qop = if entity is Some(_) {
    if !self.auth_int {
      raise @http.Unsupported("auth-int unavailable")
    }
    "auth-int"
  } else {
    if !self.auth {
      raise @http.Unsupported("digest requires entity")
    }
    "auth"
  }
  let nc = nonce_count.to_string(radix=16).pad_start(8, '0')
  let a1 = hash(username + ":" + self.realm + ":" + password)
  let secret = if self.algorithm == "SHA-256-sess" {
    hash(a1 + ":" + self.nonce + ":" + cnonce)
  } else {
    a1
  }
  let prefix = "\{secret}:\{self.nonce}:\{nc}:\{cnonce}:\{qop}:"
  let response = hash(prefix + a2(req.meth, req.target, entity))
  let name = if self.userhash {
    hash(username + ":" + self.realm)
  } else {
    username
  }
  let fields = [
    "username=" + quote(name),
    "realm=" + quote(self.realm),
    "uri=" + quote(req.target),
    "algorithm=" + self.algorithm,
    "nonce=" + quote(self.nonce),
    "nc=" + nc,
    "cnonce=" + quote(cnonce),
    "qop=" + qop,
    "response=" + quote(response),
  ]
  if self.userhash {
    fields.push("userhash=true")
  }
  if self.echo is Some(v) {
    fields.push("opaque=" + quote(v))
  }
  let field = @http.Field(
    "authorization",
    @utf8.encode("Digest " + fields.join(", ")),
  )
  { field, prefix, cnonce, nc, qop, target: req.target, }
}

///|
/// Verify the response proof before accepting a replacement nonce. For
/// auth-int supply the exact response entity bytes before content decoding.
pub fn Authorization::verify(
  self : Authorization,
  info : StringView,
  entity? : BytesView,
) -> String? raise @http.HttpError {
  let fields = parameters(info)
  guard fields.get("cnonce") == Some(self.cnonce) &&
    fields.get("nc") == Some(self.nc) &&
    fields.get("qop") == Some(self.qop) &&
    fields.get("rspauth") is Some(proof) &&
    (self.qop == "auth-int") == (entity is Some(_)) else {
    raise @http.Invalid("digest response parameters")
  }
  let expected = hash(self.prefix + a2("", self.target, entity))
  guard @subtle.constant_time_compare(
      @utf8.encode(expected),
      @utf8.encode(proof),
    ) ==
    1 else {
    raise @http.Invalid("digest response proof")
  }
  fields.get("nextnonce")
}

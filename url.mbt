///|
/// A validated HTTP(S) origin and request target. Use ASCII IDNA labels
/// and percent-encode non-ASCII path and query data.
#derive(Eq, Hash, Debug)
pub struct Url {
  scheme : String
  host : String
  port : UInt16
  authority : String
  target : String
}

///|
fn parse_reference(s : StringView) -> @url.Url raise HttpError {
  @url.parse(s) catch {
    _ => raise Invalid("URI syntax")
  }
}

///|
fn check_host(host : String) -> Unit raise HttpError {
  if host.is_empty() {
    raise Invalid("missing host")
  }
  if host[0] == '[' {
    // The URL parser checked the IPv6 syntax. Scope IDs are local, never wire hosts.
    guard host.contains(":") && !host.contains("%") else {
      raise Invalid("IP literal")
    }
    return
  }
  guard host.length() <= 254 && host[0] != '.' && !host.contains("..") else {
    raise Invalid("host")
  }
  for c in host {
    match c {
      'a'..<='z' | 'A'..<='Z' | '0'..<='9' | '-' | '.' | '_' => ()
      _ => raise Invalid("host character")
    }
  }
}

///|
fn from_reference(u : @url.Url) -> Url raise HttpError {
  guard u.userinfo is None && u.host is Some(host) && u.scheme is Some(scheme) else {
    raise Invalid("expected absolute HTTP URL without userinfo")
  }
  let standard : UInt16 = match scheme {
    "http" => 80
    "https" => 443
    _ => raise Unsupported("URL scheme")
  }
  check_host(host)
  let host = host.to_lower()
  let port = u.port.unwrap_or(standard)
  guard port != 0 else { raise Invalid("port zero") }
  let authority = if port == standard { host } else { "\{host}:\{port}" }
  let path = if u.path.is_empty() { "/" } else { u.path }
  let target = match u.query {
    Some(q) => "\{path}?\{q}"
    None => path
  }
  let host = if host[0] == '[' {
    host[1:host.length() - 1].to_owned()
  } else {
    host
  }
  { scheme, host, port, authority, target, }
}

///|
/// Fragments are never sent on the wire.
pub fn Url::parse(s : StringView) -> Url raise HttpError {
  from_reference(parse_reference(s))
}

///|
pub fn Url::resolve(self : Url, location : StringView) -> Url raise HttpError {
  from_reference(
    parse_reference(self.to_string()).resolve_reference(
      parse_reference(location),
    ),
  )
}

///|
pub extend Url with Show::{to_string}

///|
pub impl Show for Url with fn output(self, log) {
  log.write_string("\{self.scheme}://\{self.authority}\{self.target}")
}

///|
pub fn Url::same_origin(self : Url, other : Url) -> Bool {
  self.scheme == other.scheme && self.authority == other.authority
}

///|
pub fn Url::request(
  self : Url,
  meth : String,
  headers~ : Headers = Headers(),
  version~ : Version = Http11,
) -> Request raise HttpError {
  let headers = headers.copy()
  headers.set("host", self.authority)
  Request(meth, self.target, headers~, scheme=self.scheme, version~)
}

///|
fn check_authority(
  s : String,
  require_port~ : Bool = false,
) -> Unit raise HttpError {
  if !s.contains(":") && !require_port {
    if s.has_prefix("[") {
      raise Invalid("IP literal")
    }
    return check_host(s)
  }
  let u = parse_reference("//" + s)
  guard u.userinfo is None &&
    u.host is Some(host) &&
    u.path.is_empty() &&
    u.query is None &&
    u.fragment is None &&
    !s.has_suffix(":") &&
    (!require_port || u.port is Some(_)) &&
    u.port != Some(0) else {
    raise Invalid("authority")
  }
  check_host(host)
}

///|
fn check_origin_form(s : String) -> Unit raise HttpError {
  guard s.has_prefix("/") && !s.contains("#") else {
    raise Invalid("request target")
  }
  // Double-leading slashes here are path data, not a network-path reference.
  ignore(parse_reference(if s.has_prefix("//") { "." + s } else { s }))
}

///|
/// Check the four request-target forms and the Host field at the wire boundary.
pub fn Request::validate(self : Request) -> Unit raise HttpError {
  guard is_token(self.meth) else { raise Invalid("method") }
  let mut authority : String? = None
  for f in self.headers.fields() {
    if f.name != "host" {
      continue
    }
    if authority is Some(_) {
      raise Invalid("duplicate Host")
    }
    let host = @ascii.decode(f.value) catch {
      _ => raise Invalid("non-ASCII Host")
    }
    check_authority(host)
    authority = Some(host)
  }
  if authority is None && self.version != Http10 {
    raise Invalid("missing Host")
  }
  if self.meth == "CONNECT" {
    check_authority(self.target, require_port=true)
    if authority is Some(host) && !host[:].equal_ignore_ascii_case(self.target) {
      raise Invalid("CONNECT authority mismatch")
    }
  } else if self.target == "*" {
    guard self.meth == "OPTIONS" else { raise Invalid("asterisk target") }
  } else if self.target.has_prefix("/") {
    check_origin_form(self.target)
  } else {
    guard (self.version == Http10 || self.version == Http11) &&
      !self.target.contains("#") else {
      raise Invalid("absolute target")
    }
    let u = Url::parse(self.target)
    if authority is Some(host) &&
      !u.same_origin(Url::parse(u.scheme + "://" + host)) {
      raise Invalid("absolute authority mismatch")
    }
  }
}

///|
/// The caller determines site context. The jar is an HTTP API, including
/// HttpOnly cookies. Never expose it directly to document scripts.
#derive(Eq, Debug)
pub(all) enum Site {
  SameSite
  SafeNavigation
  CrossSite
}

///|
priv enum Restriction {
  Strict
  Lax
  Unrestricted
}

///|
priv struct Cookie {
  name : String
  pair : String
  domain : String
  host_only : Bool
  path : String
  secure : Bool
  site : Restriction
  until : Int64?
}

///|
/// Bounded in-memory storage. Domain cookies require a public suffix check
/// supplied by the application. Without one, only host-only cookies are used.
struct CookieJar {
  cookies : Array[Cookie]
  is_public_suffix : ((String) -> Bool)?
  capacity : Int32
}

///|
pub fn CookieJar::CookieJar(
  is_public_suffix? : (String) -> Bool,
  capacity~ : Int32 = 256,
) -> CookieJar raise @http.HttpError {
  if capacity <= 0 {
    raise @http.Invalid("cookie capacity")
  }
  { cookies: [], is_public_suffix, capacity, }
}

///|
pub fn CookieJar::clear(self : CookieJar) -> Unit {
  self.cookies.clear()
}

///|
fn cookie_value(value : StringView) -> Bool {
  let data = if value.has_prefix("\"") {
    if value.length() < 2 || !value.has_suffix("\"") {
      return false
    }
    value[1:value.length() - 1]
  } else {
    value
  }
  data
  .iter()
  .all(c => {
    match c {
      '!' | '#'..<='+' | '-'..<=':' | '<'..<='[' | ']'..<='~' => true
      _ => false
    }
  })
}

///|
fn url_path(url : @http.Url) -> StringView {
  if url.target.split_once("?") is Some((path, _)) {
    path
  } else {
    url.target[:]
  }
}

///|
fn default_path(url : @http.Url) -> String {
  let path = url_path(url)
  if path.rev_find("/") is Some(i) && i > 0 {
    path[:i].to_owned()
  } else {
    "/"
  }
}

///|
fn path_match(path : StringView, prefix : String) -> Bool {
  path.has_prefix(prefix) &&
  (
    path.length() == prefix.length() ||
    prefix.has_suffix("/") ||
    path[prefix.length()] == '/'
  )
}

///|
fn domain_match(host : String, domain : String) -> Bool {
  host == domain || host.has_suffix("." + domain)
}

///|
fn CookieJar::parse(
  self : CookieJar,
  url : @http.Url,
  raw : Bytes,
  now_s : Int64,
) -> Cookie? {
  if raw.length() > 4096 {
    return None
  }
  let text = @ascii.decode(raw) catch { _ => return None }
  let parts = text.split(";")
  guard parts.next() is Some(first) && first.split_once("=") is Some((key, v)) else {
    return None
  }
  let name = key.trim(chars=" \t").to_owned()
  let value = v.trim(chars=" \t")
  if !@http.is_token(name) || !cookie_value(value) {
    return None
  }
  let mut secure = false
  let mut http_only = false
  let mut host_only = true
  let mut domain = url.host
  let mut path = None
  let mut expiry = None
  let mut max_age = None
  let mut site : Restriction = Lax
  for part in parts {
    let (attribute, arg) = part.split_once("=").unwrap_or((part, ""))
    let arg = arg.trim(chars=" \t")
    match attribute.trim(chars=" \t").to_lower() {
      "secure" => secure = true
      "httponly" => http_only = true
      "partitioned" => return None
      "samesite" =>
        site = match arg.to_lower() {
          "strict" => Strict
          "none" => Unrestricted
          _ => Lax
        }
      "domain" => {
        guard self.is_public_suffix is Some(check) else { return None }
        let d = arg.strip_prefix(".").unwrap_or(arg).to_lower().to_owned()
        if d.is_empty() ||
          d.has_suffix(".") ||
          d.has_prefix(".") ||
          !d.contains(".") ||
          url.host.contains(":") ||
          url.host.iter().all(c => c == '.' || (c >= '0' && c <= '9')) ||
          !domain_match(url.host, d) ||
          check(d) {
          return None
        }
        domain = d
        host_only = false
      }
      "path" =>
        path = if arg.has_prefix("/") { Some(arg.to_owned()) } else { None }
      "max-age" =>
        if arg.strip_prefix("-") is Some(digits) && seconds(digits) is Some(_) {
          max_age = Some(0L)
        } else if seconds(arg) is Some(n) {
          max_age = Some(n)
        }
      "expires" =>
        // Some servers still use the Netscape form 09-Jun-2021.
        if @http.parse_date(arg, now_s~) is Some(x) {
          expiry = Some(x)
        } else if @http.parse_date(arg.replace_all(old="-", new=" "), now_s~)
          is Some(x) {
          expiry = Some(x)
        }
      _ => ()
    }
  }
  let lower = name.to_lower()
  if (secure && url.scheme != "https") ||
    (!secure && site is Unrestricted) ||
    (lower.has_prefix("__secure-") && !secure) ||
    (
      lower.has_prefix("__host-") &&
      (!secure || !host_only || path != Some("/"))
    ) ||
    (
      (lower.has_prefix("__http-") || lower.has_prefix("__host-http-")) &&
      (!secure || !http_only)
    ) {
    return None
  }
  let max_time = now_s.min(253402300799L)
  let cap = 34560000L
  let until = match max_age {
    Some(n) => Some(max_time + n.min(cap))
    None => expiry.map(n => n.min(max_time + cap))
  }
  Some({
    name,
    pair: name + "=" + value.to_owned(),
    domain,
    host_only,
    path: path.unwrap_or(default_path(url)),
    secure,
    site,
    until,
  })
}

///|
fn CookieJar::prune(self : CookieJar, now_s : Int64) -> Unit {
  self.cookies.retain(c => !(c.until is Some(t) && t <= now_s))
}

///|
/// Apply each Set-Cookie independently, ignoring malformed or out-of-scope
/// entries. Cross-site subresources cannot set Strict or Lax cookies.
pub fn CookieJar::store(
  self : CookieJar,
  url : @http.Url,
  headers : @http.Headers,
  now_s~ : Int64,
  site~ : Site = SameSite,
) -> Unit {
  self.prune(now_s)
  for raw in headers.all("set-cookie") {
    guard self.parse(url, raw, now_s) is Some(c) else { continue }
    if site == CrossSite && !(c.site is Unrestricted) {
      continue
    }
    let mut replace = None
    let mut overlay = false
    for i, old in self.cookies {
      if old.name != c.name {
        continue
      }
      if old.secure &&
        url.scheme != "https" &&
        (
          domain_match(c.domain, old.domain) ||
          domain_match(old.domain, c.domain)
        ) &&
        path_match(c.path, old.path) {
        overlay = true
        break
      }
      if old.domain == c.domain &&
        old.host_only == c.host_only &&
        old.path == c.path {
        replace = Some(i)
      }
    }
    if overlay {
      continue
    }
    if c.until is Some(t) && t <= now_s {
      if replace is Some(i) {
        ignore(self.cookies.remove(i))
      }
    } else if replace is Some(i) {
      self.cookies[i] = c
    } else {
      if self.cookies.length() == self.capacity {
        ignore(self.cookies.remove(0))
      }
      self.cookies.push(c)
    }
  }
}

///|
/// Return one sensitive Cookie field. Same-name cookies with longer paths
/// precede shorter paths. Equal path lengths keep creation order.
pub fn CookieJar::header(
  self : CookieJar,
  url : @http.Url,
  now_s~ : Int64,
  site~ : Site = SameSite,
  max_bytes~ : Int32 = 8192,
) -> @http.Field? raise @http.HttpError {
  self.prune(now_s)
  let path = url_path(url)
  let selected : Array[(Int32, Cookie)] = []
  let mut size = 0
  for i, c in self.cookies {
    if (c.secure && url.scheme != "https") ||
      !path_match(path, c.path) ||
      (
        url.host != c.domain &&
        (c.host_only || !domain_match(url.host, c.domain))
      ) {
      continue
    }
    match c.site {
      Strict if site != SameSite => continue
      Lax if site == CrossSite => continue
      _ => ()
    }
    let extra = c.pair.length() + (if selected.is_empty() { 0 } else { 2 })
    if max_bytes < 0 || extra > max_bytes - size {
      raise @http.Limit("cookie header")
    }
    size += extra
    selected.push((i, c))
  }
  if selected.is_empty() {
    return None
  }
  selected.sort_by((a, b) => {
    let delta = b.1.path.length() - a.1.path.length()
    if delta == 0 {
      a.0 - b.0
    } else {
      delta
    }
  })
  Some(
    @http.Field(
      "cookie",
      @ascii.encode(selected.map(item => item.1.pair).join("; ")),
    ),
  )
}

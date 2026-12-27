///|
/// Optional behavior for replayable requests. A streaming request is never
/// retried or redirected implicitly.
pub struct Options {
  redirects : Int32
  cross_origin : ((@http.Url, @http.Url) -> Bool)?
  retries : Int32
  retry_error : ((Error) -> Bool)?
  max_delay_ms : Int32
  cookies : CookieJar?
  site : Site
  cache : Cache?
  decode : Bool
}

///|
/// Limits apply to the whole redirect chain. A cross-origin callback grants
/// permission to send the new request, including a body retained by 307/308.
/// HTTPS downgrades are always refused.
pub fn Options::Options(
  redirects~ : Int32 = 0,
  cross_origin? : (@http.Url, @http.Url) -> Bool,
  retries~ : Int32 = 0,
  retry_error? : (Error) -> Bool,
  max_delay_ms~ : Int32 = 30000,
  cookies? : CookieJar,
  site~ : Site = SameSite,
  cache? : Cache,
  decode~ : Bool = false,
) -> Options raise @http.HttpError {
  if redirects < 0 ||
    redirects > 32 ||
    retries < 0 ||
    retries > 8 ||
    max_delay_ms < 0 {
    raise @http.Invalid("request policy limits")
  }
  {
    redirects,
    cross_origin,
    retries,
    retry_error,
    max_delay_ms,
    cookies,
    site,
    cache,
    decode,
  }
}

///|
pub let direct : Options = try! Options()

///|
fn safe(meth : String) -> Bool {
  meth is ("GET" | "HEAD" | "OPTIONS" | "TRACE")
}

///|
fn retryable(meth : String) -> Bool {
  safe(meth) || meth == "PUT" || meth == "DELETE"
}

///|
fn retry_delay(
  options : Options,
  attempt : Int32,
  headers : @http.Headers,
  now_s : Int64,
) -> Int32? {
  let values = headers.all("retry-after")
  if values.length() > 1 {
    return None
  }
  if values.length() == 1 {
    let raw = @ascii.decode_lossy(values[0])
    let wait = if seconds(raw) is Some(n) {
      n
    } else if @http.parse_date(raw, now_s~) is Some(date) {
      delta(date, now_s)
    } else {
      return None
    }
    if wait > (options.max_delay_ms / 1000).to_int64() {
      return None
    }
    return Some((wait * 1000).to_int())
  }
  let bound = (100 << attempt).min(options.max_delay_ms)
  Some(if bound == 0 { 0 } else { @random.int32(limit=bound + 1) })
}

///|
fn redirected_headers(
  h : @http.Headers,
  same : Bool,
  drop_body : Bool,
) -> @http.Headers {
  let out = @http.Headers()
  for f in h.fields() {
    if f.name.has_prefix("if-") ||
      f.name
      is ("host" | "connection" | "proxy-authorization" | "referer" | "range") {
      continue
    }
    if !same {
      if f.sensitive {
        continue
      }
      match f.name {
        "accept"
        | "accept-encoding"
        | "accept-language"
        | "user-agent"
        | "content-type"
        | "content-encoding"
        | "content-language" => ()
        _ => continue
      }
    }
    if drop_body &&
      (
        f.name.has_prefix("content-") ||
        f.name is ("expect" | "trailer" | "digest" | "idempotency-key")
      ) {
      continue
    }
    // Digest authenticates one specific method and request target.
    if f.name == "authorization" &&
      @ascii.decode_lossy(f.value).to_lower().has_prefix("digest ") {
      continue
    }
    out.append(f)
  }
  out
}

///|
fn redirect(
  options : Options,
  url : @http.Url,
  head : @http.Response,
) -> @http.Url? raise @http.HttpError {
  if options.redirects == 0 || !(head.status is (301 | 302 | 303 | 307 | 308)) {
    return None
  }
  let fields = head.headers.all("location")
  if fields.is_empty() {
    return None
  }
  if fields.length() != 1 {
    raise @http.Invalid("ambiguous Location")
  }
  let location = @ascii.decode(fields[0]) catch {
    _ => raise @http.Invalid("non-ASCII Location")
  }
  let target = url.resolve(location)
  if url.scheme == "https" && target.scheme == "http" {
    raise @http.Invalid("insecure redirect")
  }
  if !url.same_origin(target) {
    guard options.cross_origin is Some(allow) && allow(url, target) else {
      return None
    }
  }
  Some(target)
}

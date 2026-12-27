///|
/// A single exchange without automatic redirects or retries.
pub type Send = async (String, @http.Url, @http.Headers, BytesView) -> @stream.Reply

///|
fn Cache::observe(
  self : Cache,
  meth : String,
  url : @http.Url,
  head : @http.Response,
) -> Unit {
  if safe(meth) || head.status < 200 || head.status >= 400 {
    return
  }
  self.invalidate(url)
  for key in ["location", "content-location"] {
    for value in head.headers.all(key) {
      let target = url.resolve(@ascii.decode_lossy(value)) catch {
        _ => continue
      }
      if url.same_origin(target) {
        self.invalidate(target)
      }
    }
  }
}

///|
async fn collect(
  reply : @stream.Reply,
  meth : String,
  url : @http.Url,
  decode : Bool,
  max_bytes : Int32,
) -> Response {
  let reply = if decode {
    @content.decode_reply(reply, meth, max_output_bytes=max_bytes.to_int64())
  } else {
    reply
  }
  let data = reply.body.collect(max_bytes~)
  { url, head: reply.head, data, trailers: reply.body.trailers(), }
}

///|
async fn materialize(
  response : Response,
  meth : String,
  options : Options,
  max_bytes : Int32,
) -> Response {
  if response.data.length() > max_bytes {
    raise @http.Limit("collected body")
  }
  if !options.decode || response.head.headers.get("content-encoding") is None {
    return response
  }
  let reply = @stream.Reply::{
    head: response.head,
    body: @stream.Body::bytes(response.data),
  }
  errdefer (if options.cache is Some(cache) { cache.invalidate(response.url) })
  let decoded = collect(reply, meth, response.url, true, max_bytes)
  { ..decoded, trailers: response.trailers, }
}

///|
/// A bounded, buffered transaction. Supply a fresh body from the given bytes
/// on each call of send. A transport failure is retried only if explicitly
/// classified as transient. The default performs exactly one exchange.
pub async fn fetch(
  send : Send,
  meth : String,
  url : @http.Url,
  headers~ : @http.Headers = @http.Headers(),
  data~ : BytesView = b"",
  options~ : Options = direct,
  max_bytes~ : Int32 = 8388608,
) -> Response {
  if max_bytes < 0 {
    raise @http.Invalid("collection limit")
  }
  let mut target = url
  let mut verb = meth
  let mut entity = data
  let mut base = headers.copy()
  let mut site = options.site
  let mut redirects = 0
  let mut retries = 0
  for ;; {
    let now_s = @async.now() / 1000
    let mut outgoing = base.copy()
    if options.decode &&
      outgoing.get("accept-encoding") is None &&
      outgoing.get("range") is None {
      outgoing.add("accept-encoding", "gzip, deflate")
    }
    if options.cookies is Some(jar) &&
      outgoing.get("cookie") is None &&
      jar.header(target, now_s~, site~) is Some(field) {
      outgoing.append(field)
    }
    let mut fill : Fill? = None
    if options.cache is Some(cache) && verb == "GET" && entity.is_empty() {
      match cache.lookup(target, headers=outgoing, now_s~) {
        Hit(response) => return materialize(response, verb, options, max_bytes)
        Forward(f) => {
          fill = Some(f)
          outgoing = f.headers
        }
      }
    }
    let can_retry = retries < options.retries && retryable(verb)
    let reply = send(verb, target, outgoing, entity) catch {
      e if !@async.is_being_cancelled() &&
        options.retry_error is Some(transient) &&
        transient(e) => {
        if can_retry &&
          retry_delay(options, retries, @http.Headers(), now_s) is Some(wait) {
          retries += 1
          @async.sleep(wait)
          continue
        }
        if fill is Some(f) &&
          f.if_error(now_s=@async.now() / 1000) is Some(stale) {
          return materialize(stale, verb, options, max_bytes)
        }
        raise e
      }
      e => raise e
    }
    defer reply.body.cancel()
    let now_s = @async.now() / 1000
    let status = reply.head.status
    let fields = reply.head.headers
    if options.cookies is Some(jar) {
      jar.store(target, fields, now_s~, site~)
    }
    if options.cache is Some(cache) {
      cache.observe(verb, target, reply.head)
    }
    if redirect(options, target, reply.head) is Some(next) {
      if redirects == options.redirects {
        raise @http.Limit("redirects")
      }
      redirects += 1
      let same = target.same_origin(next)
      if !same {
        site = CrossSite
      }
      let drop = status == 303 ||
        ((status == 301 || status == 302) && verb == "POST")
      if drop {
        if verb != "HEAD" {
          verb = "GET"
        }
        entity = b""
      }
      base = redirected_headers(base, same, drop)
      target = next
      continue
    }
    if can_retry &&
      status is (408 | 429 | 502 | 503 | 504) &&
      retry_delay(options, retries, fields, now_s) is Some(wait) {
      retries += 1
      reply.body.cancel()
      @async.sleep(wait)
      continue
    }
    guard fill is Some(f) else {
      return collect(reply, verb, target, options.decode, max_bytes)
    }
    let raw = reply.body.collect(max_bytes~)
    let response = f.complete(
      reply.head,
      raw,
      trailers=reply.body.trailers(),
      now_s~,
    )
    return materialize(response, verb, options, max_bytes)
  }
}

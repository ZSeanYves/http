///|
/// A private, bounded GET cache. Keep one variant per URL. A Vary mismatch
/// requires a new response, even if the old variant remains fresh.
struct Cache {
  entries : Map[@http.Url, Entry]
  max_entries : Int32
  max_bytes : Int32
  mut size : Int32
  mut epoch : Int64
}

///|
priv struct Entry {
  response : Response
  vary : Array[(String, Array[Bytes])]
  size : Int32
  received : Int64
  initial_age : Int64
  lifetime : Int64
  validate : Bool
  stale_if_error : Int64?
}

///|
pub fn Cache::Cache(
  max_entries~ : Int32 = 128,
  max_bytes~ : Int32 = 16777216,
) -> Cache raise @http.HttpError {
  if max_entries <= 0 || max_bytes <= 0 {
    raise @http.Invalid("cache capacity")
  }
  { entries: Map([]), max_entries, max_bytes, size: 0, epoch: 0, }
}

///|
pub fn Cache::length(self : Cache) -> Int32 {
  self.entries.length()
}

///|
pub fn Cache::size_bytes(self : Cache) -> Int32 {
  self.size
}

///|
pub fn Cache::clear(self : Cache) -> Unit {
  self.entries.clear()
  self.size = 0
  self.epoch += 1
}

///|
fn Cache::remove(self : Cache, url : @http.Url) -> Unit {
  if self.entries.remove_and_get(url) is Some(old) {
    self.size -= old.size
  }
}

///|
/// An invalidation also prevents outstanding fills from repopulating a
/// representation fetched before the mutation.
pub fn Cache::invalidate(self : Cache, url : @http.Url) -> Unit {
  self.epoch += 1
  self.remove(url)
}

///|
fn Entry::age(self : Entry, now_s : Int64) -> Int64 {
  self.initial_age + delta(now_s, self.received)
}

///|
fn Entry::snapshot(
  self : Entry,
  now_s : Int64,
) -> Response raise @http.HttpError {
  let r = self.response.copy()
  r.head.headers.set("age", self.age(now_s).to_string())
  r
}

///|
fn Entry::matches(self : Entry, h : @http.Headers) -> Bool {
  self.vary.iter().all(v => h.all(v.0) == v.1)
}

///|
fn make_entry(
  response : Response,
  request : @http.Headers,
  sent : Int64,
  received : Int64,
) -> Entry? {
  let h = response.head.headers
  if response.head.status != 200 || h.get("content-range") is Some(_) {
    return None
  }
  let control = directives(h)
  if control.no_store {
    return None
  }
  let length = h.content_length() catch { _ => return None }
  if length is Some(n) && n != response.data.length().to_int64() {
    return None
  }
  let mut size = response.data.length().to_int64() +
    response.url.to_string().length().to_int64()
  for section in [h, response.trailers] {
    for f in section.fields() {
      if f.sensitive {
        return None
      }
      size += f.name.length().to_int64() + f.value.length().to_int64() + 32
    }
  }
  let vary = []
  for raw in h.all("vary") {
    for part in @ascii.decode_lossy(raw).split(",") {
      let name = part.trim(chars=" \t").to_lower().to_owned()
      if name == "*" || !@http.is_token(name) || vary.length() >= 32 {
        return None
      }
      let values = request.all(name)
      for value in values {
        size += value.length().to_int64() + 32
      }
      vary.push((name, values))
    }
  }
  if size > 0x7fffffff {
    return None
  }
  let date = if h.text("date") is Some(raw) {
    guard h.all("date").length() == 1 &&
      @http.parse_date(raw, now_s=received) is Some(n) else {
      return None
    }
    n
  } else {
    received
  }
  let age = if h.text("age") is Some(raw) {
    guard h.all("age").length() == 1 && seconds(raw) is Some(n) else {
      return None
    }
    n
  } else {
    0L
  }
  let expires = h
    .text("expires")
    .bind(s => @http.parse_date(s, now_s=received))
    .unwrap_or(date)
  let lifetime = control.max_age.unwrap_or(delta(expires, date))
  let initial_age = delta(received, date).max(age + delta(received, sent))
  let stale_if_error = if control.must_validate || control.validate {
    None
  } else {
    control.stale_if_error
  }
  let head = { ..response.head, headers: end_to_end(h), }
  Some({
    response: { ..response, head, trailers: response.trailers.copy(), },
    vary,
    size: size.to_int(),
    received,
    initial_age,
    lifetime,
    validate: control.validate,
    stale_if_error,
  })
}

///|
fn Cache::insert(self : Cache, e : Entry) -> Unit {
  if e.size > self.max_bytes {
    return
  }
  while self.entries.length() >= self.max_entries ||
        self.size > self.max_bytes - e.size {
    guard self.entries.keys().next() is Some(first) else { return }
    self.remove(first)
  }
  self.entries[e.response.url] = e
  self.size += e.size
}

///|
pub(all) enum Lookup {
  Hit(Response)
  Forward(Fill)
}

///|
/// Send these headers unmodified to the specified URL. Cache insertion
/// happens only after the complete, length-checked body has arrived.
pub struct Fill {
  headers : @http.Headers
  priv request : @http.Headers
  priv cache : Cache
  priv url : @http.Url
  priv epoch : Int64
  priv sent : Int64
  priv prior : Entry?
  priv conditional : Bool
  priv fallback : Bool
  priv store : Bool
  priv mut finished : Bool
}

///|
/// Plan one GET. A hit is a snapshot and may be freely modified.
pub fn Cache::lookup(
  self : Cache,
  url : @http.Url,
  headers~ : @http.Headers = @http.Headers(),
  now_s~ : Int64,
) -> Lookup raise @http.HttpError {
  let d = directives(headers)
  let store = !d.no_store && cacheable_request(headers)
  let sent = headers.copy()
  let force = d.validate ||
    headers.has_token("pragma", "no-cache") ||
    d.max_age == Some(0)
  let mut prior = None
  let mut conditional = false
  if store && self.entries.get(url) is Some(entry) && entry.matches(headers) {
    self.entries.remove(url)
    self.entries[url] = entry
    let age = entry.age(now_s)
    if !force &&
      !entry.validate &&
      age + d.min_fresh < entry.lifetime &&
      age <= d.max_age.unwrap_or(age) {
      return Hit(entry.snapshot(now_s))
    }
    let fields = entry.response.head.headers
    if fields.get("etag") is Some(tag) {
      sent.append(@http.Field("if-none-match", tag))
      conditional = true
    } else if fields.get("last-modified") is Some(date) {
      sent.append(@http.Field("if-modified-since", date))
      conditional = true
    }
    prior = Some(entry)
  }
  if d.only_cached {
    return Hit({
      url,
      head: @http.Response(504),
      data: b"",
      trailers: @http.Headers(),
    })
  }
  Forward({
    headers: sent,
    request: headers.copy(),
    cache: self,
    url,
    epoch: self.epoch,
    sent: now_s,
    prior,
    conditional,
    fallback: !force,
    store,
    finished: false,
  })
}

///|
pub fn Fill::if_error(
  self : Fill,
  now_s~ : Int64,
) -> Response? raise @http.HttpError {
  if !self.finished &&
    self.fallback &&
    self.cache.epoch == self.epoch &&
    self.prior is Some(entry) &&
    entry.stale_if_error is Some(window) &&
    entry.age(now_s) <= entry.lifetime + window {
    return Some(entry.snapshot(now_s))
  }
  None
}

///|
fn Fill::merge(
  self : Fill,
  head : @http.Response,
) -> Response raise @http.HttpError {
  guard self.conditional && self.prior is Some(old) else {
    raise @http.Invalid("unsolicited 304")
  }
  let h = old.response.head.headers.copy()
  let update = end_to_end(head.headers)
  if update.get("etag") is Some(tag) &&
    h.get("etag") is Some(previous) &&
    previous != tag {
    raise @http.Invalid("304 validator mismatch")
  }
  // A new validation starts a new age calculation.
  h.remove("date")
  h.remove("age")
  for f in update.fields() {
    if f.name != "content-length" && f.name != "content-encoding" {
      h.remove(f.name)
    }
  }
  for f in update.fields() {
    if f.name != "content-length" && f.name != "content-encoding" {
      h.append(f)
    }
  }
  {
    ..old.response,
    head: { ..old.response.head, headers: h, },
    trailers: old.response.trailers.copy(),
  }
}

///|
/// Complete the conditional or ordinary GET. A 304 response refreshes the
/// selected representation. Failed transfers must never call complete.
pub fn Fill::complete(
  self : Fill,
  head : @http.Response,
  data : Bytes,
  trailers~ : @http.Headers = @http.Headers(),
  now_s~ : Int64,
) -> Response raise @http.HttpError {
  if self.finished {
    raise @http.State("cache fill complete")
  }
  if head.status is (500 | 502 | 503 | 504) &&
    self.if_error(now_s~) is Some(fallback) {
    self.finished = true
    return fallback
  }
  self.finished = true
  let fresh : Response = { url: self.url, head, data, trailers, }
  if !self.store {
    return fresh
  }
  let response = if head.status == 304 { self.merge(head) } else { fresh }
  if self.epoch == self.cache.epoch && head.status < 500 {
    self.cache.remove(self.url)
    if make_entry(response, self.request, self.sent, now_s) is Some(e) {
      self.cache.insert(e)
    }
  }
  response
}

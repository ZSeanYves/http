///|
priv struct Slot {
  origin : String
  conn : @stream.Client
  mut users : Int32
  mut last_used : Int64
}

///|
/// A bounded pool scoped to one task group. Origins never share connections.
/// The caller selects cleartext h2 prior knowledge explicitly with Http2.
struct Client {
  group : @async.TaskGroup
  mut tls : @openssl.Context?
  cleartext : @http.Version
  policy : AddressPolicy?
  limits : @http.Limits
  max_connections : Int32
  connect_ms : Int32
  idle_ms : Int32
  timeout_ms : Int32
  slots : Array[Slot]
  dialing : Map[String, Unit]
  available : @async.Cond
  stopped : @async.Cond
  mut reaper : @async.Task[Unit]?
  mut closed : Bool
}

///|
pub fn Client::Client(
  group : @async.TaskGroup,
  tls? : @openssl.Context,
  cleartext~ : @http.Version = Http11,
  policy? : AddressPolicy,
  limits~ : @http.Limits = @http.defaults,
  max_connections~ : Int32 = 32,
  connect_timeout_ms~ : Int32 = 10000,
  idle_timeout_ms~ : Int32 = 10000,
  timeout_ms~ : Int32 = 60000,
) -> Client raise @http.HttpError {
  if (tls is Some(ctx) && ctx.server) ||
    cleartext == Http3 ||
    max_connections <= 0 ||
    connect_timeout_ms <= 0 ||
    idle_timeout_ms <= 0 ||
    timeout_ms <= 0 {
    raise @http.Invalid("client configuration")
  }
  {
    group,
    tls,
    cleartext,
    policy,
    limits,
    max_connections,
    connect_ms: connect_timeout_ms,
    idle_ms: idle_timeout_ms,
    timeout_ms,
    slots: [],
    dialing: Map([]),
    available: @async.Cond(),
    stopped: @async.Cond(),
    reaper: None,
    closed: false,
  }
}

///|
pub fn Client::close(self : Client) -> Unit {
  if self.closed {
    return
  }
  self.closed = true
  self.stopped.broadcast()
  if self.reaper is Some(task) {
    task.cancel()
    self.reaper = None
  }
  for slot in self.slots {
    slot.conn.close()
  }
  self.slots.clear()
  self.available.broadcast()
}

///|
pub fn Client::connections(self : Client) -> Int32 {
  self.slots.length()
}

///|
fn Client::prune(self : Client, now : Int64) -> Unit {
  self.slots.retain(slot => {
    let status = slot.conn.status()
    if status == Closed ||
      (
        slot.users == 0 &&
        (status == Draining || now - slot.last_used >= self.idle_ms.to_int64())
      ) {
      slot.conn.close()
      false
    } else {
      true
    }
  })
}

///|
async fn Client::expire_idle(self : Client) -> Unit {
  defer {
    self.reaper = None
  }
  while !self.closed {
    let now = @async.now()
    self.prune(now)
    let mut delay : Int64? = None
    for slot in self.slots {
      if slot.users == 0 {
        let remaining = slot.last_used + self.idle_ms.to_int64() - now
        delay = Some(remaining.min(delay.unwrap_or(self.idle_ms.to_int64())))
      }
    }
    guard delay is Some(ms) else { return }
    @async.sleep(ms.to_int())
  }
}

///|
fn Client::release(self : Client, slot : Slot) -> Unit {
  slot.users -= 1
  slot.last_used = @async.now()
  if !self.closed && slot.users == 0 {
    if slot.conn.status() is (Closed | Draining) {
      self.prune(slot.last_used)
    } else if self.reaper is None {
      self.reaper = Some(
        self.group.spawn(() => self.expire_idle(), no_wait=true),
      )
    }
  }
  self.available.broadcast()
}

///|
fn Client::reserve(self : Client, origin : String) -> Slot? {
  let mut idle : Int32? = None
  for i, slot in self.slots {
    if slot.origin == origin && slot.conn.status() == Available {
      let budget = match slot.conn.version {
        Http10 | Http11 => 1
        _ => self.limits.streams
      }
      if slot.users < budget {
        slot.users += 1
        return Some(slot)
      }
    }
    if slot.users == 0 &&
      (idle is None || slot.last_used < self.slots[idle.unwrap()].last_used) {
      idle = Some(i)
    }
  }
  if self.slots.length() + self.dialing.length() >= self.max_connections &&
    !self.dialing.contains(origin) &&
    idle is Some(i) {
    self.slots.remove(i).conn.close()
  }
  None
}

///|
async fn Client::acquire(self : Client, url : @http.Url) -> Slot {
  let origin = url.scheme + "://" + url.authority
  for ;; {
    if self.closed {
      raise @http.State("client closed")
    }
    self.prune(@async.now())
    if self.reserve(origin) is Some(slot) {
      return slot
    }
    if !self.dialing.contains(origin) &&
      self.slots.length() + self.dialing.length() < self.max_connections {
      self.dialing[origin] = ()
      defer {
        self.dialing.remove(origin)
        self.available.broadcast()
      }
      let conn = @async.with_timeout(self.connect_ms, () => self.connect(url))
      if self.closed {
        conn.close()
        raise @http.State("client closed")
      }
      let slot : Slot = { origin, conn, users: 1, last_used: @async.now(), }
      self.slots.push(slot)
      return slot
    }
    self.available.wait()
  }
}

///|
/// A socket close can detach a pending read without waking the reader.
/// Give every active operation a cancellation path independent of the socket.
async fn[T] Client::bounded(self : Client, work : async () -> T) -> T {
  if self.closed {
    raise @http.State("client closed")
  }
  @async.any([
    work,
    async fn() {
      if !self.closed {
        @async.with_timeout(self.timeout_ms, () => self.stopped.wait())
      }
      raise @http.State("client closed")
    },
  ])
}

///|
async fn Client::send(
  self : Client,
  url : @http.Url,
  req : @http.Request,
  body : @stream.Body,
) -> @stream.Reply {
  let slot = self.acquire(url)
  errdefer self.release(slot)
  let reply = slot.conn.send(req, body~)
  if reply.body.finished() {
    self.release(slot)
    return reply
  }
  let mut held = true
  fn release() {
    if held {
      held = false
      self.release(slot)
    }
  }
  let wrapped = @stream.Body(
    () => {
      let data = self.bounded(() => reply.body.read())
      match data {
        Some(chunk) => Chunk(chunk)
        None => {
          release()
          End(reply.body.trailers())
        }
      }
    },
    cancel=() => {
      reply.body.cancel()
      release()
    },
  )
  { ..reply, body: wrapped, }
}

///|
/// The timeout covers queueing and dialing through response headers. Each
/// subsequent body read has a separate inactivity timeout.
pub async fn Client::request(
  self : Client,
  meth : String,
  url : @http.Url,
  headers~ : @http.Headers = @http.Headers(),
  body~ : @stream.Body = @stream.Body::empty(),
) -> @stream.Reply {
  errdefer body.cancel()
  let req = url.request(meth, headers~)
  self.bounded(() => self.send(url, req, body))
}

///|
/// A fully collected response. For large or long-lived transfers use request.
pub using @policy {type Response}

///|
pub async fn Client::fetch(
  self : Client,
  meth : String,
  url : StringView,
  headers~ : @http.Headers = @http.Headers(),
  data~ : BytesView = b"",
  max_bytes~ : Int32 = 8388608,
  options~ : @policy.Options = @policy.direct,
) -> Response {
  if self.closed {
    raise @http.State("client closed")
  }
  @policy.fetch(
    (verb, target, h, bytes) => {
      self.request(verb, target, headers=h, body=@stream.Body::bytes(bytes))
    },
    meth,
    @http.Url::parse(url),
    headers~,
    data~,
    max_bytes~,
    options~,
  )
}

///|
pub async fn get(url : StringView, max_bytes~ : Int32 = 8388608) -> Response {
  let mut response : Response? = None
  @async.with_task_group(group => {
    let client = Client(group)
    defer client.close()
    response = Some(client.fetch("GET", url, max_bytes~))
  })
  guard response is Some(result) else {
    raise @http.Incomplete("request cancelled")
  }
  result
}

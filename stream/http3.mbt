///|
priv struct H3 {
  transport : Quic
  conn : @h3.Connection
  control : QuicStream
  control_timeout_ms : Int32
  configured : @async.Cond
  limits : @http.Limits
  group : @async.TaskGroup
  idle : @async.Cond
  // A server GOAWAY applies to client request IDs at or above its cutoff.
  clients : Map[Int64, Exchange]
  client : Bool
  mut next_request : Int64
  mut active : Int32
  mut remaining : Int32
  mut uni : Int32
  mut closed : Bool
}

///|
priv struct Exchange {
  owner : H3
  transport : QuicStream
  stream : @h3.Stream
  mut upload : @async.Task[Unit]?
  mut error : Error?
  mut disposed : Bool
}

///|
fn H3::close(self : H3, code~ : Int32 = @h3.NO_ERROR) -> Unit {
  if self.closed {
    return
  }
  self.closed = true
  self.configured.broadcast()
  self.idle.broadcast()
  for ex in self.clients.values().collect() {
    ex.dispose()
  }
  (self.transport.close)(code)
  (self.control.io.close)()
}

///|
fn Exchange::dispose(self : Exchange, reset? : Int32) -> Unit {
  if self.disposed {
    return
  }
  self.disposed = true
  if self.owner.client {
    self.owner.clients.remove(self.transport.id)
  }
  self.owner.active -= 1
  self.owner.idle.signal()
  if self.upload is Some(task) {
    task.cancel()
    self.upload = None
  }
  if reset is Some(code) {
    (self.transport.reset)(code)
  }
  (self.transport.io.close)()
  self.owner.finish_if_idle()
}

///|
fn Exchange::cancel(self : Exchange) -> Unit {
  self.dispose(reset=@h3.REQUEST_CANCELLED)
}

///|
fn Exchange::fail_exchange(self : Exchange, e : Error) -> Unit {
  if self.disposed {
    return
  }
  self.error = Some(e)
  match e {
    @h3.ConnectionError(code, _) => {
      self.owner.close(code~)
      self.dispose()
    }
    @h3.StreamError(code, _) => self.dispose(reset=code)
    _ => self.cancel()
  }
}

///|
async fn Exchange::read(self : Exchange) -> @h3.Event? {
  for ;; {
    if self.error is Some(e) {
      raise e
    }
    if self.stream.next() is Some(event) {
      return Some(event)
    }
    let input = (self.transport.io.read)() catch {
      e => raise self.error.unwrap_or(e)
    }
    guard input is Some(bytes) else {
      self.stream.finish_receive()
      return None
    }
    self.stream.feed(bytes)
  }
}

///|
async fn Exchange::next(self : Exchange) -> @h3.Event? {
  self.read() catch {
    e => {
      self.fail_exchange(e)
      raise self.error.unwrap_or(e)
    }
  }
}

///|
fn Exchange::body(self : Exchange) -> Body {
  let mut trailers = @http.Headers()
  Body(
    () => {
      while self.next() is Some(ev) {
        match ev {
          Data(v) => return Chunk(v)
          Headers(Trailers(h)) => trailers = h
          _ => raise @http.Invalid("unexpected headers")
        }
      }
      if self.owner.client {
        self.dispose()
      }
      End(trailers)
    },
    cancel=() => self.cancel(),
  )
}

///|
async fn Exchange::send_data(
  self : Exchange,
  body : Body,
  gate~ : ContinueWait? = None,
) -> Unit {
  defer body.cancel()
  if gate is Some(wait) && !wait.proceed() {
    return
  }
  while body.read() is Some(data) {
    for i = 0; i < data.length(); i = i + 16384 {
      (self.transport.io.write)(self.stream.data(data[i:i + 16384]))
    }
  }
  let trailers = body.trailers()
  if trailers.length() != 0 {
    (self.transport.io.write)(self.stream.headers(Trailers(trailers)))
  }
  self.stream.finish_send()
  (self.transport.finish)()
}

///|
async fn Exchange::respond(self : Exchange, handler : Handler) -> Unit {
  guard self.next() is Some(Headers(RequestHead(req))) else {
    raise @h3.StreamError(@h3.MESSAGE_ERROR, "request")
  }
  let body = self.body()
  let reply = handle(handler, { head: req, body, }, () => {
    (self.transport.io.write)(
      self.stream.headers(ResponseHead(@http.Response(100, version=Http3))),
    )
  })
  defer reply.body.cancel()
  let (head, content) = response_head(req, reply)
  (self.transport.io.write)(self.stream.headers(ResponseHead(head)))
  if content {
    self.send_data(reply.body)
  } else {
    self.stream.finish_send()
    (self.transport.finish)()
  }
}

///|
fn exchange(owner : H3, transport : QuicStream) -> Exchange raise @h3.H3Error {
  let stream = owner.conn.request(transport.id)
  { owner, transport, stream, upload: None, error: None, disposed: false, }
}

///|
fn H3::status(self : H3) -> Status {
  if self.closed {
    Closed
  } else if self.remaining == 0 || self.conn.peer_goaway() is Some(_) {
    Draining
  } else if self.active >= self.limits.streams {
    Busy
  } else {
    Available
  }
}

///|
fn H3::finish_if_idle(self : H3) -> Unit {
  if self.client && self.active == 0 && self.status() == Draining {
    self.close()
  }
}

///|
async fn H3::request(
  self : H3,
  req : @http.Request,
  body : Body,
  gate : ContinueWait?,
) -> Reply {
  while self.status() == Busy {
    self.idle.wait()
  }
  if self.status() != Available {
    raise @http.State("connection draining")
  }
  let ex = {
    // Reserve before suspending. Even a cancelled open can allocate a stream.
    self.remaining -= 1
    if self.remaining == 0 {
      self.idle.broadcast()
    }
    self.active += 1
    errdefer {
      self.active -= 1
      self.idle.signal()
      self.finish_if_idle()
    }
    let channel = (self.transport.open_stream)(false)
    errdefer (channel.io.close)()
    if self.closed {
      raise @http.State("connection closed")
    }
    exchange(self, channel)
  }
  errdefer ex.cancel()
  self.clients[ex.transport.id] = ex
  (ex.transport.io.write)(ex.stream.headers(RequestHead(req)))
  if body.length == Some(0) {
    ex.send_data(body)
  } else {
    ex.upload = Some(
      self.group.spawn(
        () => ex.send_data(body, gate~) catch { e => ex.fail_exchange(e) },
        allow_failure=true,
        no_wait=true,
      ),
    )
  }
  for _ in 0..<17 {
    guard ex.next() is Some(Headers(ResponseHead(head))) else {
      raise @http.Invalid("missing HTTP/3 response")
    }
    if gate is Some(wait) {
      wait.receive(head.status)
    }
    if head.status >= 200 {
      return { head, body: ex.body(), }
    }
  }
  raise @http.Limit("informational responses")
}

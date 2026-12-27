///|
priv struct Http1 {
  io : Duplex
  limits : @http.Limits
  mut status : Status
  mut buffered : BytesView
}

///|
fn Http1::close(self : Http1) -> Unit {
  if self.status != Closed {
    self.status = Closed
    (self.io.close)()
  }
}

///|
async fn Http1::read_event(self : Http1, d : @h1.Decoder) -> @h1.Event {
  for ;; {
    if d.next() is Some(ev) {
      return ev
    }
    if !self.buffered.is_empty() {
      d.feed(self.buffered)
      self.buffered = b""
    } else {
      match (self.io.read)() {
        Some(b) if !b.is_empty() => d.feed(b)
        _ => d.finish_input()
      }
    }
  }
}

///|
fn Http1::incoming(
  self : Http1,
  d : @h1.Decoder,
  client~ : Bool,
  reusable~ : Bool,
) -> Body {
  let mut trailers = @http.Headers()
  Body(
    () => {
      for ;; {
        match self.read_event(d) {
          Data(v) => return Chunk(v)
          Trailers(h) => trailers = h
          End => {
            self.buffered = d.remainder()
            if client {
              if self.status == Draining ||
                !self.buffered.is_empty() ||
                !reusable {
                self.close()
              } else if self.status != Closed {
                self.status = Available
              }
            }
            return End(trailers)
          }
          _ => raise @http.Invalid("unexpected head")
        }
      }
    },
    cancel=() => if client { self.close() },
  )
}

///|
async fn write_body(
  io : Duplex,
  enc : @h1.Encoder,
  body : Body,
  gate~ : ContinueWait? = None,
) -> Unit {
  defer body.cancel()
  if gate is Some(wait) && !wait.proceed() {
    return
  }
  while body.read() is Some(chunk) {
    (io.write)(enc.data(chunk))
  }
  let last = enc.finish(trailers=body.trailers())
  if !last.is_empty() {
    (io.write)(last)
  }
}

///|
async fn write_fixed(io : Duplex, enc : @h1.Encoder, data : BytesView) -> Unit {
  let bytes = enc.data(data)
  ignore(enc.finish())
  (io.write)(
    if bytes.is_empty() {
      enc.head
    } else {
      enc.head + bytes.to_owned()
    },
  )
}

///|
async fn Http1::response(
  self : Http1,
  req : @http.Request,
  reusable : Bool,
  gate~ : ContinueWait? = None,
) -> Reply {
  for _ in 0..<17 {
    let d = @h1.Decoder::response(req.meth, limits=self.limits)
    guard self.read_event(d) is Response(head, mode) else {
      raise @http.Invalid("expected response")
    }
    if mode == Switch {
      raise @http.Unsupported("unexpected protocol switch")
    }
    if gate is Some(wait) {
      wait.receive(head.status)
    }
    if head.status < 200 {
      ignore(d.next())
      self.buffered = d.remainder()
      continue
    }
    let reuse = reusable && @h1.persistent(head.version, head.headers, mode)
    let body = self.incoming(d, client=true, reusable=reuse)
    if mode == NoBody || mode == Fixed(0) {
      ignore(body.read())
    }
    return { head, body, }
  }
  raise @http.Limit("informational responses")
}

///|
async fn Http1::send(
  self : Http1,
  req : @http.Request,
  body : Body,
  gate : ContinueWait?,
) -> Reply {
  let enc = @h1.Encoder::request(req, streaming=body.length is None)
  let reuse = @h1.persistent(req.version, req.headers, enc.framing)
  self.status = Busy
  errdefer self.close()
  if gate is None && body.take_small() is Some(bytes) {
    write_fixed(self.io, enc, bytes)
    return self.response(req, reuse)
  }
  (self.io.write)(enc.head)
  if body.length == Some(0) {
    write_body(self.io, enc, body)
    return self.response(req, reuse)
  }
  // A final rejection may arrive before a slow upload finishes. Read both
  // directions concurrently and retire the connection on an early response.
  let mut result : Reply? = None
  let mut sent = false
  @async.with_task_group(group => {
    group.spawn_bg(
      () => {
        write_body(self.io, enc, body, gate~)
        sent = body.finished()
      },
      no_wait=true,
    )
    result = Some(self.response(req, reuse, gate~))
    if !sent {
      body.cancel()
      if self.status == Available {
        self.close()
      } else if self.status != Closed {
        self.status = Draining
      }
    }
  })
  guard result is Some(reply) else { raise @http.Incomplete("response") }
  reply
}

///|
/// Create a sequential persistent client over a host byte stream.
pub fn http1(
  io : Duplex,
  version~ : @http.Version = Http11,
  limits~ : @http.Limits = @http.defaults,
) -> Client raise @http.HttpError {
  guard version == Http10 || version == Http11 else {
    raise @http.Invalid("HTTP/1 version")
  }
  let conn : Http1 = { io, limits, status: Available, buffered: b"", }
  {
    version,
    send_request: (req, body, gate) => conn.send(req, body, gate),
    inspect_status: () => conn.status,
    shutdown: () => conn.close(),
  }
}

///|
/// Per-stream DATA is coalesced between reads. The connection's receive
/// window bounds total queued bytes, even with one-byte DATA frames.
priv struct Inbox {
  id : Int32
  ready : @async.Cond
  gate : ContinueWait?
  mut head : @http.Response?
  mut hints : Int32
  mut first : BytesView?
  mut more : @buffer.Buffer?
  mut trailers : @http.Headers?
  mut ended : Bool
  mut detached : Bool
  mut error : Error?
  mut task : @async.Task[Unit]?
}

///|
fn inbox(id : Int32, gate~ : ContinueWait? = None) -> Inbox {
  {
    id,
    gate,
    ready: @async.Cond(),
    head: None,
    hints: 0,
    first: None,
    more: None,
    trailers: None,
    ended: false,
    detached: false,
    error: None,
    task: None,
  }
}

///|
priv struct H2 {
  io : Duplex
  conn : @h2.Connection
  group : @async.TaskGroup
  streams : Map[Int32, Inbox]
  writer : @async.Mutex
  max_streams : Int32
  admission : @async.Cond
  credit : @async.Cond
  handler : Handler?
  request_timeout : Int32
  frame_timeout : Int32
  mut handlers : Int32
  mut last_activity : Int64
  mut reader : @async.Task[Unit]?
  mut transmitting : @async.Task[Unit]?
  mut closed : Bool
}

///|
fn multiplex(
  group : @async.TaskGroup,
  io : Duplex,
  limits : @http.Limits,
  handler : Handler?,
  timeout : Int32,
  frame_timeout : Int32,
) -> H2 {
  let role : @http.Role = if handler is Some(_) { Server } else { Client }
  {
    io,
    conn: @h2.Connection(role, limits~),
    group,
    streams: Map([]),
    writer: @async.Mutex(),
    credit: @async.Cond(),
    max_streams: limits.streams,
    admission: @async.Cond(),
    handler,
    request_timeout: timeout,
    frame_timeout,
    handlers: 0,
    last_activity: @async.now(),
    reader: None,
    transmitting: None,
    closed: false,
  }
}

///|
fn Inbox::detach(self : Inbox) -> Unit {
  self.detached = true
  if self.task is Some(task) {
    task.cancel()
    self.task = None
  }
  self.ready.broadcast()
}

///|
fn Inbox::fail_stream(self : Inbox, err : Error) -> Unit {
  self.error = Some(err)
  self.first = None
  self.more = None
  self.detach()
}

///|
fn H2::shutdown(self : H2, err : Error) -> Unit {
  if self.closed {
    return
  }
  self.closed = true
  if self.reader is Some(task) {
    task.cancel()
    self.reader = None
  }
  if self.transmitting is Some(task) {
    task.cancel()
    self.transmitting = None
  }
  (self.io.close)()
  for _, box in self.streams {
    if self.handler is None && box.ended {
      box.detach()
    } else {
      box.fail_stream(err)
    }
  }
  self.streams.clear()
  self.credit.broadcast()
  self.admission.broadcast()
}

///|
fn H2::close(self : H2) -> Unit {
  self.shutdown(@http.State("connection closed"))
}

///|
fn H2::check(self : H2, box : Inbox) -> Unit raise {
  if box.error is Some(e) {
    raise e
  }
  if self.closed || box.detached {
    raise @http.State("connection closed")
  }
}

///|
/// A cancelled partial frame cannot safely be followed by another frame.
async fn H2::locked_write(self : H2, bytes : Bytes) -> Unit {
  if bytes.is_empty() {
    return
  }
  errdefer self.close()
  // Server response writes already run under the handler deadline. Control
  // frames and the client uploader have no enclosing request timeout.
  if self.handler is Some(_) && self.transmitting is Some(_) {
    (self.io.write)(bytes)
  } else {
    @async.with_timeout(self.frame_timeout, () => (self.io.write)(bytes))
  }
}

///|
/// Transfer cancellation ownership to the connection for exactly one frame
/// (or an indivisible header block). A stream reset cannot abandon a partial
/// frame. A connection shutdown can still interrupt blocked I/O.
async fn H2::stream_write(self : H2, box : Inbox, bytes : Bytes) -> Unit {
  if bytes.is_empty() {
    return
  }
  self.transmitting = box.task
  box.task = None
  defer {
    if !box.detached {
      box.task = self.transmitting
    }
    self.transmitting = None
  }
  self.locked_write(bytes)
  self.check(box)
}

///|
async fn H2::write(self : H2, bytes : Bytes) -> Unit {
  if bytes.is_empty() {
    return
  }
  self.writer.acquire()
  defer self.writer.release()
  if !self.closed {
    self.locked_write(bytes)
  }
}

///|
fn H2::drop_stream(
  self : H2,
  box : Inbox,
  err : Error,
  code~ : Int32 = @h2.CANCEL,
) -> Unit {
  if self.closed || !self.streams.contains(box.id) {
    return
  }
  self.streams.remove(box.id)
  box.fail_stream(err)
  self.credit.broadcast()
  self.admission.signal()
  let reply = self.conn.reset(box.id, code~)
  if !reply.is_empty() {
    self.group.spawn_bg(
      () => self.write(reply),
      allow_failure=true,
      no_wait=true,
    )
  }
}

///|
fn H2::cancel(self : H2, box : Inbox) -> Unit {
  self.drop_stream(box, @http.State("stream cancelled"))
}

///|
async fn H2::pull(self : H2, box : Inbox) -> Part {
  for ;; {
    if box.error is Some(e) {
      raise e
    }
    if box.first is Some(data) {
      box.first = None
      if box.more is Some(b) {
        box.first = Some(b.to_bytes()[:])
        box.more = None
      }
      if !box.detached {
        self.write(self.conn.release(box.id, data.length()))
      }
      return Chunk(data)
    }
    if box.ended {
      if self.handler is None && !self.closed {
        // The peer can finish replying while the producer is still waiting
        // for more input. Release it even when the peer sends no reset.
        self.streams.remove(box.id)
        box.detach()
        self.admission.signal()
        self.write(self.conn.reset(box.id))
      }
      return End(box.trailers.unwrap_or(@http.Headers()))
    }
    box.ready.wait()
  }
}

///|
fn H2::body(self : H2, box : Inbox) -> Body {
  Body(() => self.pull(box), cancel=() => self.cancel(box))
}

///|
/// Append immediately available DATA to an encoded header block, leaving
/// the remainder for the upload task if either flow-control window fills.
fn H2::attach_data(
  self : H2,
  id : Int32,
  headers : Bytes,
  data : BytesView,
) -> (Bytes, BytesView) raise @http.HttpError {
  if data.is_empty() {
    return (headers, data)
  }
  // The encoder's HPACK state is committed. Never drop a header block.
  errdefer self.close()
  let (n, frame) = self.conn.data(id, data, end_stream=true)
  (headers + frame, data[n:])
}

///|
async fn H2::send_head(
  self : H2,
  box : Inbox,
  head : @http.Head,
  end_stream : Bool,
  buffered~ : BytesView = b"",
) -> Unit {
  let rest = {
    self.writer.acquire()
    defer self.writer.release()
    self.check(box)
    let headers = self.conn.headers(box.id, head, end_stream~)
    let (bytes, rest) = self.attach_data(box.id, headers, buffered)
    self.stream_write(box, bytes)
    rest
  }
  if !rest.is_empty() {
    self.send_chunk(box, rest, true)
  }
}

///|
async fn H2::send_chunk(
  self : H2,
  box : Inbox,
  data : BytesView,
  end_stream : Bool,
) -> Unit {
  let mut rest = data
  for ;; {
    self.check(box)
    let sent = {
      self.writer.acquire()
      defer self.writer.release()
      self.check(box)
      let (n, bytes) = self.conn.data(box.id, rest, end_stream~)
      self.stream_write(box, bytes)
      n
    }
    if sent == rest.length() {
      return
    }
    if sent == 0 {
      self.credit.wait()
    } else {
      rest = rest[sent:]
    }
  }
}

///|
async fn H2::send_body(self : H2, box : Inbox, body : Body) -> Unit {
  defer body.cancel()
  if box.gate is Some(wait) && !wait.proceed() {
    return
  }
  let mut remaining = body.length
  while body.read() is Some(chunk) {
    remaining = remaining.map(n => n - chunk.length().to_int64())
    self.send_chunk(box, chunk, remaining == Some(0))
  }
  if remaining != Some(0) {
    let trailers = body.trailers()
    if trailers.length() > 0 {
      self.send_head(box, Trailers(trailers), true)
    } else {
      self.send_chunk(box, b"", true)
    }
  }
}

///|
async fn H2::respond(
  self : H2,
  box : Inbox,
  req : @http.Request,
  handler : Handler,
) -> Unit {
  let body = self.body(box)
  let reply = handle(handler, { head: req, body, }, () => {
    if !box.ended && box.first is None {
      self.send_head(
        box,
        ResponseHead(@http.Response(100, version=Http2)),
        false,
      )
    }
  })
  defer reply.body.cancel()
  let (head, send_body) = response_head(req, reply)
  let empty = !send_body || reply.body.length == Some(0)
  if !empty && reply.body.take_small() is Some(buffered) {
    self.send_head(box, ResponseHead(head), false, buffered~)
  } else {
    self.send_head(box, ResponseHead(head), empty)
    if !empty {
      self.send_body(box, reply.body)
    }
  }
  if box.ended && box.first is None {
    self.streams.remove(box.id)
  } else {
    self.drop_stream(box, @http.State("unread request"), code=0)
  }
  if self.conn.draining() && self.streams.is_empty() {
    self.close()
  }
}

///|
async fn H2::reserve(
  self : H2,
  req : @http.Request,
  empty : Bool,
  buffered : BytesView,
  gate : ContinueWait?,
) -> (Inbox, BytesView) {
  errdefer self.admission.signal()
  for ;; {
    self.writer.acquire()
    if self.closed || self.conn.draining() {
      self.writer.release()
      raise @http.State("closed connection")
    }
    // A peer may advertise a lower maximum during the first write. Only
    // speculate on one stream until its initial SETTINGS arrive.
    if self.conn.can_open() &&
      self.streams.length() < self.max_streams &&
      (self.conn.has_settings() || self.conn.active() == 0) {
      defer self.writer.release()
      let (id, head) = self.conn.open(req, end_stream=empty)
      let box = inbox(id, gate~)
      self.streams[id] = box
      let (bytes, rest) = self.attach_data(id, head, buffered)
      self.locked_write(bytes)
      return (box, rest)
    }
    self.writer.release()
    self.admission.wait()
  }
}

///|
async fn H2::request(
  self : H2,
  req : @http.Request,
  body : Body,
  gate : ContinueWait?,
) -> Reply {
  let empty = body.length == Some(0)
  if empty {
    ignore(body.read())
  }
  let buffered = if gate is None { body.take_small() } else { None }
  let (box, rest) = self.reserve(req, empty, buffered.unwrap_or(b""), gate)
  errdefer self.cancel(box)
  if !empty && (buffered is None || !rest.is_empty()) {
    let upload = if buffered is None { body } else { Body::bytes(rest) }
    box.task = Some(
      self.group.spawn(
        () => {
          self.send_body(box, upload) catch {
            e => if !box.detached { self.drop_stream(box, e) }
          }
        },
        allow_failure=true,
        no_wait=true,
      ),
    )
  }
  for ;; {
    if box.error is Some(e) {
      raise e
    }
    if box.head is Some(head) {
      let body = self.body(box)
      if box.ended && box.first is None {
        ignore(body.read())
      }
      return { head, body, }
    }
    box.ready.wait()
  }
}

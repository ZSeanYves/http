///|
fn Connection::head_block(
  self : Connection,
  id : Int32,
  head : @http.Head,
  end_stream : Bool,
) -> Bytes raise @http.HttpError {
  let fields = @binary.encode(head, self.peer_fields)
  let block = self.encoder.encode(fields)
  let out = @buffer.Buffer(capacity=block.length() + 9)
  let mut pos = 0
  for ;; {
    let n = self.peer_frame.min(block.length() - pos)
    let mut flags : Byte = if pos == 0 && end_stream { 1 } else { 0 }
    if pos + n == block.length() {
      flags = flags | 4
    }
    write_header(out, if pos == 0 { 1 } else { 9 }, flags, id, n)
    out.write_bytesview(block[pos:pos + n])
    pos += n
    if pos == block.length() {
      break
    }
  }
  out.to_bytes()
}

///|
/// Reserve and encode one request. Write blocks in the order returned.
pub fn Connection::open(
  self : Connection,
  req : @http.Request,
  end_stream~ : Bool = true,
) -> (Int32, Bytes) raise @http.HttpError {
  guard self.can_open() else { raise @http.State("cannot open HTTP/2 stream") }
  let id = if self.last_id == 0 { 1 } else { self.last_id + 2 }
  let s = self.stream(req.meth)
  let head = @http.RequestHead({ ..req, version: Http2, })
  s.outgoing = s.outgoing.head(head, None)
  if end_stream {
    s.outgoing = s.outgoing.finish()
  }
  let bytes = self.head_block(id, head, end_stream)
  self.streams[id] = s
  self.last_id = id
  (id, bytes)
}

///|
fn Connection::writable(
  self : Connection,
  id : Int32,
) -> Stream raise @http.HttpError {
  guard !self.failed &&
    self.streams.get(id) is Some(s) &&
    s.outgoing.phase != Finished else {
    raise @http.State("stream not writable")
  }
  s
}

///|
pub fn Connection::headers(
  self : Connection,
  id : Int32,
  head : @http.Head,
  end_stream~ : Bool = false,
) -> Bytes raise @http.HttpError {
  let s = self.writable(id)
  if head is Trailers(_) && !end_stream {
    raise @http.Invalid("trailers must end stream")
  }
  let next = s.outgoing.head(
    head,
    if self.role == Server {
      Some(s.meth)
    } else {
      None
    },
  )
  let next = if end_stream { next.finish() } else { next }
  let bytes = self.head_block(id, head, end_stream)
  s.outgoing = next
  self.retire(id, s)
  bytes
}

///|
/// Return consumed bytes and one DATA frame. Empty output means flow control
/// blocked a nonempty input. Retry after Window or Settings.
pub fn Connection::data(
  self : Connection,
  id : Int32,
  bytes : BytesView,
  end_stream~ : Bool = false,
) -> (Int32, Bytes) raise @http.HttpError {
  let s = self.writable(id)
  let n = bytes
    .length()
    .min(self.peer_frame)
    .min(self.send_window)
    .min(s.send_window)
    .max(0)
  if n == 0 && !bytes.is_empty() {
    return (0, b"")
  }
  let done = end_stream && n == bytes.length()
  let next = s.outgoing.data(n)
  s.outgoing = if done { next.finish() } else { next }
  s.send_window -= n
  self.send_window -= n
  self.retire(id, s)
  (n, wire(0, if done { 1 } else { 0 }, id, bytes[:n]))
}

///|
fn window_update(out : @buffer.Buffer, id : Int32, n : Int32) -> Unit {
  write_header(out, 8, 0, id, 4)
  out.write_int_be(n)
}

///|
fn Connection::credit(
  self : Connection,
  n : Int32,
  out : @buffer.Buffer,
) -> Unit {
  self.consumed += n
  if self.consumed >= CONNECTION_WINDOW / 2 ||
    (self.recv_window == 0 && self.consumed > 0) {
    window_update(out, 0, self.consumed)
    self.recv_window += self.consumed
    self.consumed = 0
  }
}

///|
fn Connection::consumed_data(
  self : Connection,
  id : Int32,
  s : Stream,
  n : Int32,
) -> Bytes {
  let out = @buffer.Buffer(capacity=26)
  s.unread -= n
  self.credit(n, out)
  let delta = INITIAL_WINDOW - s.recv_window - s.unread
  if s.remote.phase != Finished &&
    (delta >= INITIAL_WINDOW / 2 || (delta > 0 && s.recv_window == 0)) {
    window_update(out, id, delta)
    s.recv_window += delta
  }
  self.retire(id, s)
  out.to_bytes()
}

///|
/// Return credit after consumption. The returned batched WINDOW_UPDATE frames
/// must be written even if the stream has already ended.
pub fn Connection::release(
  self : Connection,
  id : Int32,
  bytes : Int32,
) -> Bytes raise @http.HttpError {
  guard self.streams.get(id) is Some(s) && bytes >= 0 && bytes <= s.unread else {
    raise @http.State("invalid receive credit")
  }
  self.consumed_data(id, s, bytes)
}

///|
fn Connection::discard(self : Connection, id : Int32) -> Bytes {
  guard self.streams.get(id) is Some(s) else { return b"" }
  self.streams.remove(id)
  let out = @buffer.Buffer(capacity=13)
  self.credit(s.unread, out)
  out.to_bytes()
}

///|
pub fn Connection::reset(
  self : Connection,
  id : Int32,
  code~ : Int32 = CANCEL,
) -> Bytes {
  if !self.streams.contains(id) {
    return b""
  }
  self.reset_through = self.reset_through.max(id)
  word_frame(3, id, code) + self.discard(id)
}

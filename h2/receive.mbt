///|
fn Connection::complete(
  self : Connection,
  id : Int32,
  block : BytesView,
  end_stream : Bool,
  admission : Admission,
) -> Step raise H2Error {
  // Even a refused stream can carry table mutations used by subsequent streams.
  let fields = self.decoder.decode(block) catch {
    @http.Limit(_) =>
      raise ConnectionError(ENHANCE_YOUR_CALM, "field section limit")
    _ => raise ConnectionError(COMPRESSION_ERROR, "HPACK")
  }
  match admission {
    Ignore => return step()
    Existing if !self.streams.contains(id) => return step()
    Reject(code) => raise StreamError(id, code, "rejected headers")
    _ => ()
  }
  let head = @binary.decode(fields, Http2) catch {
    _ => raise StreamError(id, PROTOCOL_ERROR, "invalid field section")
  }
  let s = match self.streams.get(id) {
    Some(s) => s
    None => {
      guard self.role == Server && head is RequestHead(req) else {
        raise StreamError(id, STREAM_CLOSED, "stream closed")
      }
      let s = self.stream(req.meth)
      self.streams[id] = s
      s
    }
  }
  if head is Trailers(_) && !end_stream {
    raise StreamError(id, PROTOCOL_ERROR, "open trailers")
  }
  let response_to = if self.role == Client { Some(s.meth) } else { None }
  s.remote = s.remote.head(head, response_to) catch {
    _ => raise StreamError(id, PROTOCOL_ERROR, "unexpected headers")
  }
  if end_stream {
    s.remote = s.remote.finish() catch {
      _ => raise StreamError(id, PROTOCOL_ERROR, "incomplete message")
    }
    self.retire(id, s)
  }
  step(event=Headers(id, head, end_stream~))
}

///|
fn Connection::on_headers(self : Connection, f : Frame) -> Step raise H2Error {
  let fragment = f.content()
  let id = f.id
  guard id > 0 && id % 2 == 1 else {
    raise ConnectionError(PROTOCOL_ERROR, "stream parity")
  }
  let mut admission = Existing
  if id > self.last_id {
    if self.role != Server {
      raise ConnectionError(PROTOCOL_ERROR, "unopened stream")
    }
    self.last_id = id
    admission = if self.draining() ||
      self.streams.length() >= self.limits.streams {
      Reject(REFUSED_STREAM)
    } else {
      New
    }
  } else if self.streams.get(id) is Some(s) {
    if s.remote.phase == Finished {
      admission = Reject(STREAM_CLOSED)
    }
  } else if id <= self.reset_through {
    // Late frames can race a local reset. Conservatively discard through
    // this watermark so long-lived connections need no reset tombstone list.
    admission = Ignore
  } else if id == self.last_id {
    raise ConnectionError(STREAM_CLOSED, "HEADERS on closed stream")
  } else {
    raise ConnectionError(PROTOCOL_ERROR, "reused or skipped stream ID")
  }
  if f.has(32) &&
    (u32(f.payload, if f.has(8) { 1 } else { 0 }) & 0x7fffffff) == id {
    admission = Reject(PROTOCOL_ERROR)
  }
  if fragment.length() > self.limits.header_bytes {
    raise ConnectionError(ENHANCE_YOUR_CALM, "header block")
  }
  if f.has(4) {
    return self.complete(id, fragment, f.has(1), admission)
  }
  self.pending = Some({
    id,
    end_stream: f.has(1),
    fragments: @buffer.from_bytes(fragment),
    count: 1,
    admission,
  })
  step()
}

///|
fn Connection::continuation(
  self : Connection,
  b : Block,
  f : Frame,
) -> Step raise H2Error {
  guard f.kind == 9 && f.id == b.id else {
    raise ConnectionError(PROTOCOL_ERROR, "interleaved CONTINUATION")
  }
  b.count += 1
  if b.count > 128 ||
    f.payload.length() > self.limits.header_bytes - b.fragments.length() {
    raise ConnectionError(ENHANCE_YOUR_CALM, "CONTINUATION limit")
  }
  b.fragments.write_bytesview(f.payload)
  if !f.has(4) {
    return step()
  }
  self.pending = None
  self.complete(b.id, b.fragments.to_bytes(), b.end_stream, b.admission)
}

///|
/// Bound the work a connection can spend on malformed streams. Application
/// cancellation and ordinary admission refusals do not charge this budget.
fn Connection::error_reset(
  self : Connection,
  id : Int32,
  code : Int32,
) -> Bytes raise H2Error {
  if code != REFUSED_STREAM {
    self.error_resets += 1
    if self.error_resets > 1024 {
      raise ConnectionError(ENHANCE_YOUR_CALM, "stream error limit")
    }
  }
  word_frame(3, id, code)
}

///|
fn Connection::on_data(self : Connection, f : Frame) -> Step raise H2Error {
  let id = f.id
  let bytes = f.content()
  let size = f.payload.length()
  self.recv_window -= size
  if self.recv_window < 0 {
    raise ConnectionError(FLOW_CONTROL_ERROR, "connection window exceeded")
  }
  guard self.streams.get(id) is Some(s) else {
    let out = @buffer.Buffer()
    self.credit(size, out)
    if id > self.reset_through {
      out.write_bytesview(self.error_reset(id, STREAM_CLOSED))
    }
    return step(reply=out.to_bytes())
  }
  s.recv_window -= size
  s.unread += size
  if s.recv_window < 0 {
    raise StreamError(id, FLOW_CONTROL_ERROR, "stream window exceeded")
  }
  if s.remote.phase == Finished {
    raise StreamError(id, STREAM_CLOSED, "late DATA")
  }
  s.remote = s.remote.data(bytes.length()) catch {
    _ => raise StreamError(id, PROTOCOL_ERROR, "invalid DATA")
  }
  let end_stream = f.has(1)
  if end_stream {
    s.remote = s.remote.finish() catch {
      _ => raise StreamError(id, PROTOCOL_ERROR, "short DATA")
    }
  }
  let padding = size - bytes.length()
  // Previously consumed credit might still be below the batch threshold.
  // Flush it when later DATA exhausts either window, even if that DATA is
  // held by a slow consumer.
  let reply = if padding > 0 || self.recv_window == 0 || s.recv_window == 0 {
    self.consumed_data(id, s, padding)
  } else {
    self.retire(id, s)
    b""
  }
  if !end_stream && bytes.is_empty() {
    return step(reply~)
  }
  step(event=Data(id, bytes, end_stream~), reply~)
}

///|
fn Connection::on_window(self : Connection, f : Frame) -> Step raise H2Error {
  let id = f.id
  let n = u32(f.payload, 0) & 0x7fffffff
  if id == 0 {
    if n == 0 {
      raise ConnectionError(PROTOCOL_ERROR, "zero connection credit")
    }
    if n > 0x7fffffff - self.send_window {
      raise ConnectionError(FLOW_CONTROL_ERROR, "connection overflow")
    }
    self.send_window += n
  } else if self.streams.get(id) is Some(s) {
    if n == 0 {
      raise StreamError(id, PROTOCOL_ERROR, "zero stream credit")
    }
    if s.send_window > 0x7fffffff - n {
      raise StreamError(id, FLOW_CONTROL_ERROR, "stream overflow")
    }
    s.send_window += n
  } else {
    return step()
  }
  step(event=Window(id))
}

///|
fn Connection::dispatch(self : Connection, f : Frame) -> Step raise H2Error {
  let size = f.payload.length()
  let id = f.id
  if size > DEFAULT_FRAME_SIZE {
    raise ConnectionError(FRAME_SIZE_ERROR, "oversized frame")
  }
  if id < 0 {
    raise ConnectionError(PROTOCOL_ERROR, "negative stream ID")
  }
  if self.pending is Some(b) {
    return self.continuation(b, f)
  }
  if !self.peer_settings && (f.kind != 4 || f.has(1)) {
    raise ConnectionError(PROTOCOL_ERROR, "expected initial SETTINGS")
  }
  match f.kind {
    0 | 1 | 2 | 3 if id == 0 =>
      raise ConnectionError(PROTOCOL_ERROR, "expected stream ID")
    4 | 6 | 7 if id != 0 =>
      raise ConnectionError(PROTOCOL_ERROR, "expected connection frame")
    3 | 8 if size != 4 =>
      raise ConnectionError(FRAME_SIZE_ERROR, "word frame length")
    0 | 3 | 8 if id > self.last_id || (id != 0 && id % 2 == 0) =>
      raise ConnectionError(PROTOCOL_ERROR, "frame on idle stream")
    _ => ()
  }
  match f.kind {
    0 => self.on_data(f)
    1 => self.on_headers(f)
    2 => {
      if size != 5 {
        raise StreamError(id, FRAME_SIZE_ERROR, "PRIORITY size")
      }
      if (u32(f.payload, 0) & 0x7fffffff) == id {
        raise StreamError(id, PROTOCOL_ERROR, "self dependency")
      }
      step()
    }
    3 => {
      let code = u32(f.payload, 0)
      if !self.streams.contains(id) {
        return step()
      }
      step(event=Reset(id, code), reply=self.discard(id))
    }
    4 =>
      if f.has(1) {
        if size != 0 {
          raise ConnectionError(FRAME_SIZE_ERROR, "SETTINGS ack length")
        }
        if !self.awaiting_ack {
          raise ConnectionError(PROTOCOL_ERROR, "unexpected SETTINGS ack")
        }
        self.awaiting_ack = false
        step()
      } else {
        self.settings(f.payload)
        self.peer_settings = true
        step(event=Settings, reply=wire(4, 1, 0, b""))
      }
    5 => raise ConnectionError(PROTOCOL_ERROR, "push disabled")
    6 => {
      if size != 8 {
        raise ConnectionError(FRAME_SIZE_ERROR, "PING size")
      }
      if f.has(1) {
        step(event=PingAck(f.payload.to_owned()))
      } else {
        step(reply=wire(6, 1, 0, f.payload))
      }
    }
    7 => {
      if size < 8 {
        raise ConnectionError(FRAME_SIZE_ERROR, "GOAWAY size")
      }
      let last = u32(f.payload, 0) & 0x7fffffff
      if self.peer_last is Some(old) && last > old {
        raise ConnectionError(PROTOCOL_ERROR, "increasing GOAWAY")
      }
      self.peer_last = Some(last)
      step(event=Goaway(last, u32(f.payload, 4)))
    }
    8 => self.on_window(f)
    9 => raise ConnectionError(PROTOCOL_ERROR, "unexpected CONTINUATION")
    _ => step()
  }
}

///|
/// Apply one frame. Stream errors return Reset and the corresponding reply.
/// For a connection error, send goaway with the reported code and close.
pub fn Connection::receive(self : Connection, f : Frame) -> Step raise H2Error {
  if self.failed {
    raise ConnectionError(PROTOCOL_ERROR, "failed connection")
  }
  errdefer {
    self.failed = true
  }
  self.dispatch(f) catch {
    StreamError(id, code, _) => {
      if id <= self.last_id && id % 2 == 1 {
        self.reset_through = self.reset_through.max(id)
      }
      step(
        event=Reset(id, code),
        reply=self.error_reset(id, code) + self.discard(id),
      )
    }
    e => raise e
  }
}

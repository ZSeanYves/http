///|
pub(all) enum Event {
  Headers(@http.Head)
  Data(BytesView)
}

///|
/// HTTP state for one transport-owned bidirectional stream. QUIC guarantees
/// ID uniqueness, flow control and stream concurrency.
struct Stream {
  conn : Connection
  id : Int64
  frames : FrameDecoder
  mut meth : String?
  mut outgoing : @binary.Message
  mut incoming : @binary.Message
  mut failed : Bool
}

///|
pub fn Connection::request(
  self : Connection,
  id : Int64,
) -> Stream raise H3Error {
  if id < 0 || id > 0x3fffffffffffffffL || id % 4 != 0 {
    raise ConnectionError(STREAM_CREATION_ERROR, "invalid request stream")
  }
  if (self.role == Client && self.peer_goaway is Some(_)) ||
    (self.role == Server && self.sent_goaway is Some(first) && id >= first) {
    raise StreamError(REQUEST_REJECTED, "connection draining")
  }
  {
    conn: self,
    id,
    frames: FrameDecoder(limits=self.limits),
    meth: None,
    outgoing: @binary.Message(self.limits.body_bytes),
    incoming: @binary.Message(self.limits.body_bytes),
    failed: false,
  }
}

///|
pub fn Stream::headers(
  self : Stream,
  head : @http.Head,
) -> Bytes raise @http.HttpError {
  if self.failed || (self.conn.role == Server && self.meth is None) {
    raise @http.State("request unavailable")
  }
  let response_to = if self.conn.role == Server { self.meth } else { None }
  let next = self.outgoing.head(head, response_to)
  let fields = @binary.encode(head, self.conn.peer_max)
  let payload = self.conn.encoder.encode(self.id, fields)
  if head is RequestHead(req) {
    self.meth = Some(req.meth)
  }
  self.outgoing = next
  emit(1, payload)
}

///|
pub fn Stream::data(
  self : Stream,
  bytes : BytesView,
) -> Bytes raise @http.HttpError {
  if self.failed {
    raise @http.State("stream failed")
  }
  self.outgoing = self.outgoing.data(bytes.length())
  emit(0, bytes)
}

///|
/// Validate before sending FIN. FIN itself belongs to the QUIC transport.
pub fn Stream::finish_send(self : Stream) -> Unit raise @http.HttpError {
  if self.failed {
    raise @http.State("stream failed")
  }
  self.outgoing = self.outgoing.finish()
}

///|
pub fn Stream::feed(self : Stream, bytes : BytesView) -> Unit raise H3Error {
  if self.failed || self.incoming.phase == Finished {
    raise StreamError(MESSAGE_ERROR, "closed stream")
  }
  self.frames.feed(bytes)
}

///|
fn Stream::decode_head(
  self : Stream,
  block : BytesView,
) -> @http.Head raise H3Error {
  let decoded = self.conn.decoder.decode(block) catch {
    @http.Limit(_) => raise ConnectionError(EXCESSIVE_LOAD, "field section")
    _ => raise ConnectionError(QPACK_DECOMPRESSION_FAILED, "QPACK")
  }
  guard decoded is Ready(fields, acknowledge=false) else {
    raise ConnectionError(QPACK_DECOMPRESSION_FAILED, "dynamic reference")
  }
  let head = @binary.decode(fields, Http3) catch {
    _ => raise StreamError(MESSAGE_ERROR, "invalid fields")
  }
  let response_to = if self.conn.role == Client {
    if self.meth is None {
      raise StreamError(MESSAGE_ERROR, "unsolicited response")
    }
    self.meth
  } else {
    None
  }
  self.incoming = self.incoming.head(head, response_to) catch {
    _ => raise StreamError(MESSAGE_ERROR, "invalid field section")
  }
  if head is RequestHead(req) {
    self.meth = Some(req.meth)
  }
  head
}

///|
pub fn Stream::next(self : Stream) -> Event? raise H3Error {
  if self.failed {
    raise StreamError(MESSAGE_ERROR, "stream failed")
  }
  errdefer {
    self.failed = true
  }
  while self.frames.next() is Some(f) {
    match f.kind {
      0 => {
        guard self.incoming.phase is Content(_) else {
          raise ConnectionError(FRAME_UNEXPECTED, "DATA out of order")
        }
        self.incoming = self.incoming.data(f.payload.length()) catch {
          _ => raise StreamError(MESSAGE_ERROR, "invalid DATA length")
        }
        if !f.payload.is_empty() {
          return Some(Data(f.payload))
        }
      }
      1 => {
        if self.incoming.phase == Sealed {
          raise ConnectionError(FRAME_UNEXPECTED, "HEADERS after trailers")
        }
        return Some(Headers(self.decode_head(f.payload)))
      }
      3 | 4 | 7 | 13 =>
        raise ConnectionError(
          FRAME_UNEXPECTED,
          "control frame on request stream",
        )
      5 =>
        raise ConnectionError(
          if self.conn.role == Client {
            ID_ERROR
          } else {
            FRAME_UNEXPECTED
          },
          "push disabled",
        )
      _ => ()
    }
  }
  None
}

///|
pub fn Stream::finish_receive(self : Stream) -> Unit raise H3Error {
  if self.failed {
    raise StreamError(MESSAGE_ERROR, "stream failed")
  }
  errdefer {
    self.failed = true
  }
  self.frames.finish()
  if self.incoming.phase == Awaiting {
    raise StreamError(REQUEST_INCOMPLETE, "no final headers")
  }
  self.incoming = self.incoming.finish() catch {
    _ => raise StreamError(MESSAGE_ERROR, "incomplete message")
  }
}

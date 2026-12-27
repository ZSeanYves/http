///|
/// Per-QUIC-connection state. This profile negotiates zero dynamic capacity,
/// so field sections never wait on a different stream.
struct Connection {
  role : @http.Role
  limits : @http.Limits
  encoder : @pack.QpackEncoder
  decoder : @pack.QpackDecoder
  mut critical : Int32
  mut settings : Bool
  mut peer_max : Int64
  mut max_push_id : Int64?
  mut peer_goaway : Int64?
  mut sent_goaway : Int64?
}

///|
pub fn Connection::Connection(
  role : @http.Role,
  limits~ : @http.Limits = @http.defaults,
) -> Connection {
  {
    role,
    limits,
    encoder: try! @pack.QpackEncoder(),
    decoder: try! @pack.QpackDecoder(limits~),
    critical: 0,
    settings: false,
    peer_max: 0x3fffffffffffffffL,
    max_push_id: None,
    peer_goaway: None,
    sent_goaway: None,
  }
}

///|
/// Send on a new local unidirectional stream. Keep it open until shutdown.
pub fn Connection::control(self : Connection) -> Bytes {
  let b = @buffer.Buffer()
  put(b, 6)
  put(b, self.limits.header_bytes.to_int64())
  b"\x00" + emit(4, b.to_bytes())
}

///|
pub fn Connection::peer_goaway(self : Connection) -> Int64? {
  self.peer_goaway
}

///|
pub fn Connection::has_settings(self : Connection) -> Bool {
  self.settings
}

///|
/// The server supplies the first rejected request ID. Client push is disabled.
pub fn Connection::goaway(
  self : Connection,
  first : Int64,
) -> Bytes raise @http.HttpError {
  if (self.role == Server && first % 4 != 0) ||
    (self.role == Client && first != 0) ||
    (self.sent_goaway is Some(old) && first > old) {
    raise @http.Invalid("GOAWAY ID")
  }
  let id = varint(first)
  self.sent_goaway = Some(first)
  emit(7, id)
}

///|
fn Connection::settings_frame(
  self : Connection,
  bytes : BytesView,
) -> Unit raise H3Error {
  if self.settings {
    raise ConnectionError(FRAME_UNEXPECTED, "duplicate SETTINGS")
  }
  let seen : Map[Int64, Unit] = Map([])
  let mut rest = bytes
  while !rest.is_empty() {
    guard read_varint(rest) is Some((key, w)) &&
      read_varint(rest[w:]) is Some((value, n)) else {
      raise ConnectionError(FRAME_ERROR, "SETTINGS pair")
    }
    rest = rest[w + n:]
    if seen.contains(key) || (key >= 2 && key <= 5) {
      raise ConnectionError(SETTINGS_ERROR, "reserved or duplicate setting")
    }
    seen[key] = ()
    if key == 6 {
      self.peer_max = value
    }
    if (key == 8 || key == 0x33) && value > 1 {
      raise ConnectionError(SETTINGS_ERROR, "boolean setting")
    }
  }
  self.settings = true
}

///|
fn single_id(payload : BytesView) -> Int64 raise H3Error {
  guard read_varint(payload) is Some((id, n)) && n == payload.length() else {
    raise ConnectionError(FRAME_ERROR, "frame ID")
  }
  id
}

///|
fn Connection::on_control(self : Connection, f : Frame) -> Unit raise H3Error {
  if !self.settings && f.kind != 4 {
    raise ConnectionError(MISSING_SETTINGS, "missing SETTINGS")
  }
  match f.kind {
    0 | 1 | 5 =>
      raise ConnectionError(FRAME_UNEXPECTED, "request frame on control stream")
    4 => self.settings_frame(f.payload)
    7 => {
      let n = single_id(f.payload)
      if (self.role == Client && n % 4 != 0) ||
        (self.peer_goaway is Some(old) && n > old) {
        raise ConnectionError(ID_ERROR, "GOAWAY ID")
      }
      self.peer_goaway = Some(n)
    }
    3 => raise ConnectionError(ID_ERROR, "push not promised")
    13 => {
      if self.role == Client {
        raise ConnectionError(FRAME_UNEXPECTED, "server MAX_PUSH_ID")
      }
      let n = single_id(f.payload)
      if self.max_push_id is Some(old) && n < old {
        raise ConnectionError(ID_ERROR, "decreasing MAX_PUSH_ID")
      }
      self.max_push_id = Some(n)
    }
    _ => ()
  }
}

///|
priv enum UniKind {
  Prefix
  Control(FrameDecoder)
  Encoder
  Decoder
  Ignore
}

///|
/// Reader for a single peer-initiated unidirectional QUIC stream.
struct UniStream {
  conn : Connection
  mut kind : UniKind
  mut pending : Bytes
}

///|
pub fn Connection::unidirectional(
  self : Connection,
  id : Int64,
) -> UniStream raise H3Error {
  let suffix : Int64 = if self.role == Client { 3 } else { 2 }
  if id < 0 || id > 0x3fffffffffffffffL || id % 4 != suffix {
    raise ConnectionError(STREAM_CREATION_ERROR, "invalid unidirectional ID")
  }
  { conn: self, kind: Prefix, pending: b"", }
}

///|
fn UniStream::register(self : UniStream, kind : Int64) -> Unit raise H3Error {
  if kind <= 3 {
    let bit = 1 << kind.to_int()
    if (self.conn.critical & bit) != 0 {
      raise ConnectionError(STREAM_CREATION_ERROR, "duplicate critical stream")
    }
    self.conn.critical = self.conn.critical | bit
  }
  self.kind = match kind {
    0 => Control(FrameDecoder(limits=self.conn.limits))
    1 =>
      raise ConnectionError(
        if self.conn.role == Client {
          ID_ERROR
        } else {
          STREAM_CREATION_ERROR
        },
        "unexpected push",
      )
    2 => Encoder
    3 => Decoder
    _ => Ignore
  }
}

///|
pub fn UniStream::receive(
  self : UniStream,
  bytes : BytesView,
) -> Unit raise H3Error {
  let mut rest : BytesView = if self.pending.is_empty() {
    bytes
  } else {
    (self.pending + bytes.to_owned())[:]
  }
  self.pending = b""
  if self.kind is Prefix {
    guard read_varint(rest) is Some((kind, n)) else {
      self.pending = rest.to_owned()
      return
    }
    self.register(kind)
    rest = rest[n:]
  }
  match self.kind {
    Prefix | Ignore => ()
    Control(d) => {
      d.feed(rest)
      while d.next() is Some(frame) {
        self.conn.on_control(frame)
      }
    }
    Encoder | Decoder =>
      while !rest.is_empty() {
        let n = try {
          if self.kind is Encoder {
            self.conn.decoder.instruction(rest)
          } else {
            self.conn.encoder.instruction(rest)
          }
        } catch {
          @http.Incomplete(_) if rest.length() <= 10 => {
            self.pending = rest.to_owned()
            return
          }
          _ =>
            raise ConnectionError(
              if self.kind is Encoder {
                QPACK_ENCODER_STREAM_ERROR
              } else {
                QPACK_DECODER_STREAM_ERROR
              },
              "QPACK instruction",
            )
        }
        rest = rest[n:]
      }
  }
}

///|
/// Applies to both FIN and RESET_STREAM.
pub fn UniStream::finish(self : UniStream) -> Unit raise H3Error {
  match self.kind {
    Prefix | Ignore => ()
    _ => raise ConnectionError(CLOSED_CRITICAL_STREAM, "critical stream closed")
  }
}

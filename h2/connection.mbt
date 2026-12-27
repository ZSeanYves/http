///|
/// The caller writes reply before processing the next frame. A stream reset
/// leaves the connection usable. A raised ConnectionError is terminal.
pub(all) struct Step {
  reply : Bytes
  event : Event?
}

///|
pub(all) enum Event {
  Headers(Int32, @http.Head, end_stream~ : Bool)
  Data(Int32, BytesView, end_stream~ : Bool)
  Reset(Int32, Int32)
  Goaway(Int32, Int32)
  PingAck(Bytes)
  Settings
  Window(Int32)
}

///|
fn step(event? : Event, reply~ : Bytes = b"") -> Step {
  { reply, event, }
}

///|
const INITIAL_WINDOW : Int32 = 65535

///|
const CONNECTION_WINDOW : Int32 = 1048576

///|
priv struct Stream {
  meth : String
  mut outgoing : @binary.Message
  mut remote : @binary.Message
  mut send_window : Int32
  mut recv_window : Int32
  mut unread : Int32
}

///|
priv enum Admission {
  New
  Existing
  Ignore
  Reject(Int32)
}

///|
priv struct Block {
  id : Int32
  end_stream : Bool
  fragments : @buffer.Buffer
  mut count : Int32
  admission : Admission
}

///|
struct Connection {
  role : @http.Role
  limits : @http.Limits
  streams : Map[Int32, Stream]
  encoder : @pack.HpackEncoder
  decoder : @pack.HpackDecoder
  mut pending : Block?
  mut peer_settings : Bool
  mut awaiting_ack : Bool
  mut peer_window : Int32
  mut peer_streams : Int32
  mut peer_frame : Int32
  mut peer_fields : Int64
  mut send_window : Int32
  mut recv_window : Int32
  mut consumed : Int32
  mut last_id : Int32
  mut reset_through : Int32
  mut error_resets : Int32
  mut peer_last : Int32?
  mut local_last : Int32?
  mut failed : Bool
}

///|
pub fn Connection::Connection(
  role : @http.Role,
  limits~ : @http.Limits = @http.defaults,
) -> Connection {
  {
    role,
    limits,
    streams: Map([]),
    encoder: @pack.HpackEncoder(),
    decoder: @pack.HpackDecoder(limits~),
    pending: None,
    peer_settings: false,
    awaiting_ack: true,
    peer_window: INITIAL_WINDOW,
    peer_streams: 0x7fffffff,
    peer_frame: DEFAULT_FRAME_SIZE,
    peer_fields: 0xffffffffL,
    send_window: INITIAL_WINDOW,
    recv_window: CONNECTION_WINDOW,
    consumed: 0,
    last_id: 0,
    reset_through: 0,
    error_resets: 0,
    peer_last: None,
    local_last: None,
    failed: false,
  }
}

///|
fn Connection::stream(self : Connection, meth : String) -> Stream {
  {
    meth,
    outgoing: @binary.Message(self.limits.body_bytes),
    remote: @binary.Message(self.limits.body_bytes),
    send_window: self.peer_window,
    recv_window: INITIAL_WINDOW,
    unread: 0,
  }
}

///|
fn Connection::retire(self : Connection, id : Int32, s : Stream) -> Unit {
  if s.outgoing.phase == Finished && s.remote.phase == Finished && s.unread == 0 {
    self.streams.remove(id)
  }
}

///|
pub fn Connection::can_open(self : Connection) -> Bool {
  self.role == Client &&
  !self.draining() &&
  self.last_id < 0x7fffffff &&
  self.streams.length() < self.limits.streams.min(self.peer_streams)
}

///|
pub fn Connection::active(self : Connection) -> Int32 {
  self.streams.length()
}

///|
pub fn Connection::has_settings(self : Connection) -> Bool {
  self.peer_settings
}

///|
/// True between HEADERS and its final CONTINUATION.
pub fn Connection::in_headers(self : Connection) -> Bool {
  self.pending is Some(_)
}

///|
pub fn Connection::draining(self : Connection) -> Bool {
  self.local_last is Some(_) ||
  self.peer_last is Some(_) ||
  self.failed ||
  (self.role == Client && self.last_id == 0x7fffffff)
}

///|
fn setting(b : @buffer.Buffer, id : Int32, value : Int32) -> Unit {
  b.write_uint16_be(id.to_uint16())
  b.write_int_be(value)
}

///|
/// Send once at connection start. Servers consume the client's 24-byte
/// client_preface before passing binary frames to receive.
pub fn Connection::preface(self : Connection) -> Bytes {
  let settings = @buffer.Buffer()
  if self.role == Client {
    setting(settings, 2, 0)
  }
  setting(settings, 3, self.limits.streams)
  setting(settings, 6, self.limits.header_bytes)
  let out = @buffer.Buffer()
  if self.role == Client {
    out.write_bytesview(client_preface)
  }
  write_header(out, 4, 0, 0, settings.length())
  out.write_bytesview(settings.to_bytes())
  window_update(out, 0, CONNECTION_WINDOW - INITIAL_WINDOW)
  out.to_bytes()
}

///|
fn Connection::settings(
  self : Connection,
  payload : BytesView,
) -> Unit raise H2Error {
  guard payload.length() % 6 == 0 else {
    raise ConnectionError(FRAME_SIZE_ERROR, "SETTINGS length")
  }
  for i = 0; i < payload.length(); i = i + 6 {
    let id = (payload[i].to_int() << 8) | payload[i + 1].to_int()
    let v = u32(payload, i + 2)
      .reinterpret_as_uint()
      .to_uint64()
      .reinterpret_as_int64()
    match id {
      1 =>
        self.encoder.set_limit(v.min(4096).to_int()) catch {
          _ => raise ConnectionError(PROTOCOL_ERROR, "header table size")
        }
      2 =>
        if self.role == Client || v > 1 {
          raise ConnectionError(PROTOCOL_ERROR, "ENABLE_PUSH")
        }
      3 => self.peer_streams = v.min(0x7fffffff).to_int()
      4 => {
        if v > 0x7fffffff {
          raise ConnectionError(FLOW_CONTROL_ERROR, "initial window")
        }
        let delta = v.to_int() - self.peer_window
        for _, s in self.streams {
          if s.send_window.to_int64() + delta.to_int64() > 0x7fffffff {
            raise ConnectionError(FLOW_CONTROL_ERROR, "stream window overflow")
          }
          s.send_window += delta
        }
        self.peer_window = v.to_int()
      }
      5 => {
        if v < 16384 || v > 16777215 {
          raise ConnectionError(PROTOCOL_ERROR, "max frame size")
        }
        self.peer_frame = v.to_int()
      }
      6 => self.peer_fields = v
      8 =>
        if v > 1 {
          raise ConnectionError(PROTOCOL_ERROR, "ENABLE_CONNECT_PROTOCOL")
        }
      _ => ()
    }
  }
}

///|
fn word_frame(kind : Byte, id : Int32, value : Int32) -> Bytes {
  let b = @buffer.Buffer(capacity=13)
  write_header(b, kind, 0, id, 4)
  b.write_int_be(value)
  b.to_bytes()
}

///|
pub fn Connection::goaway(self : Connection, code~ : Int32 = 0) -> Bytes {
  // Refused requests can still advance the highest seen stream ID. GOAWAY
  // must never increase the last stream that could have been processed.
  let last = self.local_last.unwrap_or(
    if self.role == Server {
      self.last_id
    } else {
      0
    },
  )
  self.local_last = Some(last)
  let b = @buffer.Buffer(capacity=17)
  write_header(b, 7, 0, 0, 8)
  b.write_int_be(last)
  b.write_int_be(code)
  b.to_bytes()
}

///|
pub let client_preface : Bytes = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

///|
pub const DEFAULT_FRAME_SIZE : Int32 = 16384

///|
pub const PROTOCOL_ERROR : Int32 = 1

///|
pub const INTERNAL_ERROR : Int32 = 2

///|
pub const FLOW_CONTROL_ERROR : Int32 = 3

///|
pub const STREAM_CLOSED : Int32 = 5

///|
pub const FRAME_SIZE_ERROR : Int32 = 6

///|
pub const REFUSED_STREAM : Int32 = 7

///|
pub const CANCEL : Int32 = 8

///|
pub const COMPRESSION_ERROR : Int32 = 9

///|
pub const ENHANCE_YOUR_CALM : Int32 = 11

///|
#derive(Debug)
pub(all) suberror H2Error {
  ConnectionError(Int32, String)
  StreamError(Int32, Int32, String)
}

///|
pub(all) struct Frame {
  kind : Byte
  flags : Byte
  id : Int32
  payload : BytesView
}

///|
fn u32(input : BytesView, i : Int32) -> Int32 {
  (input[i].to_int() << 24) |
  (input[i + 1].to_int() << 16) |
  (input[i + 2].to_int() << 8) |
  input[i + 3].to_int()
}

///|
fn write_header(
  out : @buffer.Buffer,
  kind : Byte,
  flags : Byte,
  id : Int32,
  length : Int32,
) -> Unit {
  out.write_int_be((length << 8) | kind.to_int())
  out.write_byte(flags)
  out.write_int_be(id)
}

///|
fn wire(kind : Byte, flags : Byte, id : Int32, payload : BytesView) -> Bytes {
  let b = @buffer.Buffer(capacity=9 + payload.length())
  write_header(b, kind, flags, id, payload.length())
  b.write_bytesview(payload)
  b.to_bytes()
}

///|
/// Serialize a raw frame. Connection-level rules are enforced by Connection.
pub fn Frame::encode(self : Frame) -> Bytes raise @http.HttpError {
  if self.id < 0 || self.payload.length() > 0xffffff {
    raise @http.Invalid("frame bounds")
  }
  wire(self.kind, self.flags, self.id, self.payload)
}

///|
priv struct Header {
  kind : Byte
  flags : Byte
  id : Int32
  size : Int32
}

///|
struct FrameDecoder {
  max_size : Int32
  buf : @binary.Input
  mut header : Header?
  mut failed : Bool
}

///|
pub fn FrameDecoder::FrameDecoder(
  max_size~ : Int32 = DEFAULT_FRAME_SIZE,
) -> FrameDecoder {
  {
    max_size: max_size.min(0xffffff).max(0),
    buf: @binary.Input(),
    header: None,
    failed: false,
  }
}

///|
pub fn FrameDecoder::feed(
  self : FrameDecoder,
  bytes : BytesView,
) -> Unit raise @http.HttpError {
  if !self.buf.input.is_empty() || self.failed {
    raise @http.State("decoder not ready")
  }
  self.buf.supply(bytes)
}

///|
pub fn FrameDecoder::next(self : FrameDecoder) -> Frame? raise H2Error {
  if self.failed {
    raise ConnectionError(PROTOCOL_ERROR, "frame decoder failed")
  }
  let h = match self.header {
    Some(h) => h
    None => {
      guard self.buf.take(9) is Some(p) else { return None }
      let size = (u32(p, 0) >> 8) & 0xffffff
      if size > self.max_size {
        self.failed = true
        raise ConnectionError(FRAME_SIZE_ERROR, "frame exceeds maximum")
      }
      Header::{ kind: p[3], flags: p[4], id: u32(p, 5) & 0x7fffffff, size, }
    }
  }
  guard self.buf.take(h.size) is Some(payload) else {
    self.header = Some(h)
    return None
  }
  self.header = None
  Some({ kind: h.kind, flags: h.flags, id: h.id, payload, })
}

///|
/// True while a frame spans reads. Drain next before checking.
pub fn FrameDecoder::partial(self : FrameDecoder) -> Bool {
  self.header is Some(_) || self.buf.fragmented()
}

///|
pub fn FrameDecoder::finish(self : FrameDecoder) -> Unit raise @http.HttpError {
  if self.failed || !self.buf.input.is_empty() || self.partial() {
    raise @http.Incomplete("HTTP/2 frame")
  }
}

///|
fn Frame::has(self : Frame, mask : Byte) -> Bool {
  (self.flags & mask) != 0
}

///|
fn Frame::content(self : Frame) -> BytesView raise H2Error {
  let mut start = 0
  let mut end = self.payload.length()
  if self.has(8) {
    guard end > 0 else {
      raise ConnectionError(PROTOCOL_ERROR, "missing pad length")
    }
    start += 1
    end -= self.payload[0].to_int()
    if end < start {
      raise ConnectionError(PROTOCOL_ERROR, "padding")
    }
  }
  if self.kind == 1 && self.has(32) {
    if end - start < 5 {
      raise ConnectionError(FRAME_SIZE_ERROR, "priority")
    }
    start += 5
  }
  self.payload[start:end]
}

///|
pub const NO_ERROR : Int32 = 0x100

///|
pub const GENERAL_PROTOCOL_ERROR : Int32 = 0x101

///|
pub const INTERNAL_ERROR : Int32 = 0x102

///|
pub const STREAM_CREATION_ERROR : Int32 = 0x103

///|
pub const CLOSED_CRITICAL_STREAM : Int32 = 0x104

///|
pub const FRAME_UNEXPECTED : Int32 = 0x105

///|
pub const FRAME_ERROR : Int32 = 0x106

///|
pub const EXCESSIVE_LOAD : Int32 = 0x107

///|
pub const ID_ERROR : Int32 = 0x108

///|
pub const SETTINGS_ERROR : Int32 = 0x109

///|
pub const MISSING_SETTINGS : Int32 = 0x10a

///|
pub const REQUEST_REJECTED : Int32 = 0x10b

///|
pub const REQUEST_CANCELLED : Int32 = 0x10c

///|
pub const REQUEST_INCOMPLETE : Int32 = 0x10d

///|
pub const MESSAGE_ERROR : Int32 = 0x10e

///|
pub const QPACK_DECOMPRESSION_FAILED : Int32 = 0x200

///|
pub const QPACK_ENCODER_STREAM_ERROR : Int32 = 0x201

///|
pub const QPACK_DECODER_STREAM_ERROR : Int32 = 0x202

///|
#derive(Debug)
pub(all) suberror H3Error {
  ConnectionError(Int32, String)
  StreamError(Int32, String)
}

///|
fn put(b : @buffer.Buffer, n : Int64) -> Unit {
  if n < 64 {
    b.write_byte(n.to_byte())
  } else if n < 16384 {
    b.write_uint16_be((n.to_int() | 0x4000).to_uint16())
  } else if n < 1073741824 {
    b.write_int_be(n.to_int() | 0x80000000)
  } else {
    b.write_uint64_be(n.reinterpret_as_uint64() | 0xc000000000000000UL)
  }
}

///|
/// Write a minimal QUIC variable-length integer.
pub fn varint(n : Int64) -> Bytes raise @http.HttpError {
  if n < 0 || n > 0x3fffffffffffffffL {
    raise @http.Invalid("QUIC integer")
  }
  let b = @buffer.Buffer(capacity=8)
  put(b, n)
  b.to_bytes()
}

///|
/// A non-minimal encoding is legal in HTTP/3. None means more bytes needed.
pub fn read_varint(bytes : BytesView) -> (Int64, Int32)? {
  if bytes.is_empty() {
    return None
  }
  let size = 1 << (bytes[0].to_int() >> 6)
  if bytes.length() < size {
    return None
  }
  let mut value = bytes[0].to_int64() & 63
  for i in 1..<size {
    value = (value << 8) | bytes[i].to_int64()
  }
  Some((value, size))
}

///|
pub fn frame(kind : Int64, payload : BytesView) -> Bytes raise @http.HttpError {
  if kind < 0 || kind > 0x3fffffffffffffffL {
    raise @http.Invalid("frame type")
  }
  emit(kind, payload)
}

///|
fn emit(kind : Int64, payload : BytesView) -> Bytes {
  let out = @buffer.Buffer(capacity=payload.length() + 16)
  put(out, kind)
  put(out, payload.length().to_int64())
  out.write_bytesview(payload)
  out.to_bytes()
}

///|
/// DATA can be delivered in pieces. Unsupported extension payloads are skipped
/// without allocating their advertised length. A single empty event marks them.
pub(all) struct Frame {
  kind : Int64
  payload : BytesView
}

///|
priv enum Phase {
  Type
  Length(Int64)
  Payload(Int64, Int64)
  Skip(Int64)
}

///|
struct FrameDecoder {
  max_section : Int32
  mut phase : Phase
  buf : @binary.Input
  mut failed : Bool
}

///|
pub fn FrameDecoder::FrameDecoder(
  limits~ : @http.Limits = @http.defaults,
) -> FrameDecoder {
  {
    max_section: limits.header_bytes,
    phase: Type,
    buf: @binary.Input(),
    failed: false,
  }
}

///|
pub fn FrameDecoder::feed(
  self : FrameDecoder,
  bytes : BytesView,
) -> Unit raise H3Error {
  if self.failed || !self.buf.input.is_empty() {
    raise StreamError(INTERNAL_ERROR, "decoder not drained")
  }
  self.buf.supply(bytes)
}

///|
fn FrameDecoder::number(self : FrameDecoder) -> Int64? {
  if self.buf.input.is_empty() {
    return None
  }
  let first = self.buf.first()
  let n = 1 << (first.to_int() >> 6)
  guard self.buf.take(n) is Some(p) && read_varint(p) is Some((x, _)) else {
    return None
  }
  Some(x)
}

///|
pub fn FrameDecoder::next(self : FrameDecoder) -> Frame? raise H3Error {
  if self.failed {
    raise ConnectionError(FRAME_ERROR, "decoder failed")
  }
  errdefer {
    self.failed = true
  }
  for ;; {
    match self.phase {
      Type => {
        guard self.number() is Some(kind) else { return None }
        self.phase = Length(kind)
      }
      Length(kind) => {
        guard self.number() is Some(n) else { return None }
        match kind {
          2 | 6 | 8 | 9 =>
            raise ConnectionError(FRAME_UNEXPECTED, "HTTP/2 frame type")
          1 | 3 | 4 | 5 | 7 | 13 => {
            if n > self.max_section.to_int64() {
              raise ConnectionError(EXCESSIVE_LOAD, "frame payload")
            }
            self.phase = Payload(kind, n)
          }
          0 => self.phase = Payload(kind, n)
          _ => {
            self.phase = Skip(n)
            return Some({ kind, payload: b"", })
          }
        }
      }
      Skip(n) => {
        let size = n.min(self.buf.input.length().to_int64())
        self.buf.supply(self.buf.input[size.to_int():])
        if n > size {
          self.phase = Skip(n - size)
          return None
        }
        self.phase = Type
      }
      Payload(0, n) => {
        if n > 0 && self.buf.input.is_empty() {
          return None
        }
        let size = n.min(self.buf.input.length().to_int64())
        let payload = self.buf.input[:size.to_int()]
        self.buf.supply(self.buf.input[size.to_int():])
        self.phase = if size == n { Type } else { Payload(0, n - size) }
        return Some({ kind: 0, payload, })
      }
      Payload(kind, n) => {
        guard self.buf.take(n.to_int()) is Some(payload) else { return None }
        self.phase = Type
        return Some({ kind, payload, })
      }
    }
  }
}

///|
pub fn FrameDecoder::finish(self : FrameDecoder) -> Unit raise H3Error {
  guard self.phase is Type &&
    self.buf.input.is_empty() &&
    !self.buf.fragmented() &&
    !self.failed else {
    raise ConnectionError(FRAME_ERROR, "truncated frame")
  }
}

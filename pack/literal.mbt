///|
priv struct Cursor {
  data : BytesView
  mut pos : Int32
}

///|
fn cursor(data : BytesView) -> Cursor {
  { data, pos: 0, }
}

///|
fn Cursor::peek(self : Cursor) -> Int32 raise @http.HttpError {
  guard self.pos < self.data.length() else {
    raise @http.Incomplete("field block")
  }
  self.data[self.pos].to_int()
}

///|
fn Cursor::integer(
  self : Cursor,
  prefix : Int32,
) -> Int64 raise @http.HttpError {
  let mask = (1 << prefix) - 1
  let first = self.peek() & mask
  self.pos += 1
  if first < mask {
    return first.to_int64()
  }
  let mut value = first.to_int64()
  for shift = 0; shift <= 56; shift = shift + 7 {
    let b = self.peek()
    self.pos += 1
    value += (b & 127).to_int64() << shift
    if value < 0 || value > 0x3fffffffffffffffL {
      raise @http.Invalid("integer overflow")
    }
    if b < 128 {
      return value
    }
  }
  raise @http.Invalid("overlong integer")
}

///|
fn Cursor::literal(
  self : Cursor,
  prefix : Int32,
  limit : Int32,
) -> Bytes raise @http.HttpError {
  let compressed = (self.peek() & (1 << prefix)) != 0
  let size = self.integer(prefix)
  if size > limit.to_int64() * (if compressed { 4 } else { 1 }) {
    raise @http.Limit("literal")
  }
  guard size <= (self.data.length() - self.pos).to_int64() else {
    raise @http.Incomplete("literal")
  }
  let start = self.pos
  self.pos += size.to_int()
  let slice = self.data[start:self.pos]
  if compressed {
    huffman_decode(slice, max_bytes=limit)
  } else {
    slice.to_owned()
  }
}

///|
fn integer(
  out : @buffer.Buffer,
  prefix : Int32,
  flags : Int32,
  input : Int64,
) -> Unit {
  let mask = (1 << prefix) - 1
  if input < mask.to_int64() {
    out.write_byte((flags | input.to_int()).to_byte())
    return
  }
  out.write_byte((flags | mask).to_byte())
  let mut n = input - mask.to_int64()
  while n >= 128 {
    out.write_byte((n.to_int() | 128).to_byte())
    n = n >> 7
  }
  out.write_byte(n.to_byte())
}

///|
fn literal(
  out : @buffer.Buffer,
  prefix : Int32,
  flags : Int32,
  value : Bytes,
  huffman : Bool,
) -> Unit {
  if huffman && value.length() > 2 {
    let compressed = huffman_encode(value)
    if compressed.length() < value.length() {
      integer(
        out,
        prefix,
        flags | (1 << prefix),
        compressed.length().to_int64(),
      )
      out.write_bytesview(compressed)
      return
    }
  }
  integer(out, prefix, flags, value.length().to_int64())
  out.write_bytesview(value)
}

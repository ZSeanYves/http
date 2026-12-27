///|
/// A nonblocking encoder. Dynamic references are used only after the decoder
/// confirms insertion. Outstanding sections pin their oldest referenced entry.
struct QpackEncoder {
  table : Dynamic
  max_capacity : Int32
  huffman : Bool
  mut known : Int64
  pending : Map[Int64, @deque.Deque[Int64]]
}

///|
pub fn QpackEncoder::QpackEncoder(
  capacity~ : Int32 = 0,
  huffman~ : Bool = true,
) -> QpackEncoder raise @http.HttpError {
  if capacity < 0 {
    raise @http.Invalid("QPACK capacity")
  }
  {
    table: dynamic(0),
    max_capacity: capacity,
    huffman,
    known: 0,
    pending: Map([]),
  }
}

///|
fn QpackEncoder::check_space(
  self : QpackEncoder,
  keep : Int32,
) -> Unit raise @http.HttpError {
  if keep < 0 {
    raise @http.Limit("QPACK entry")
  }
  if self.table.used <= keep {
    return
  }
  let mut first = self.known
  for _, sections in self.pending {
    for oldest in sections {
      first = first.min(oldest)
    }
  }
  let mut space = keep
  for i in 0..<self.table.entries.length() {
    if self.table.inserted - 1 - i.to_int64() < first {
      break
    }
    space -= self.table.entries[i].size()
    if space < 0 {
      raise @http.State("QPACK entry still in use")
    }
  }
}

///|
pub fn QpackEncoder::resize(
  self : QpackEncoder,
  capacity : Int32,
) -> Bytes raise @http.HttpError {
  guard capacity >= 0 && capacity <= self.max_capacity else {
    raise @http.Invalid("QPACK capacity")
  }
  self.check_space(capacity)
  self.table.resize(capacity)
  let b = @buffer.Buffer()
  integer(b, 5, 32, capacity.to_int64())
  b.to_bytes()
}

///|
let q_names : Map[Bytes, Array[Int32]] = static_names(qpack_static)

///|
/// Send the resulting bytes on the encoder stream before expecting feedback.
pub fn QpackEncoder::insert(
  self : QpackEncoder,
  f : Field,
) -> Bytes raise @http.HttpError {
  if f.private_value() {
    raise @http.Invalid("sensitive field insertion")
  }
  self.check_space(self.table.capacity - f.size())
  let b = @buffer.Buffer()
  if q_names.get(f.name) is Some(indices) {
    integer(b, 6, 192, indices[0].to_int64())
  } else {
    literal(b, 5, 64, f.name, self.huffman)
  }
  literal(b, 7, 0, f.value, self.huffman)
  self.table.insert(f)
  b.to_bytes()
}

///|
/// Consume one decoder instruction. An incomplete instruction has no effect.
pub fn QpackEncoder::instruction(
  self : QpackEncoder,
  input : BytesView,
) -> Int32 raise @http.HttpError {
  let c = cursor(input)
  let tag = c.peek()
  let n = c.integer(if tag >= 128 { 7 } else { 6 })
  if tag >= 128 {
    guard self.pending.get(n) is Some(q) else {
      raise @http.Invalid("unmatched section acknowledgment")
    }
    ignore(q.pop_front())
    if q.length() == 0 {
      self.pending.remove(n)
    }
  } else if tag >= 64 {
    self.pending.remove(n)
  } else {
    if n == 0 || n > self.table.inserted - self.known {
      raise @http.Invalid("insert count increment")
    }
    self.known += n
  }
  c.pos
}

///|
fn QpackEncoder::find(self : QpackEncoder, f : Field) -> Int64? {
  for i in 0..<self.table.entries.length() {
    let absolute = self.table.inserted - i.to_int64() - 1
    if absolute < self.known && self.table.entries[i] == f {
      return Some(absolute)
    }
  }
  None
}

///|
pub fn QpackEncoder::encode(
  self : QpackEncoder,
  stream : Int64,
  fields : ArrayView[Field],
) -> Bytes raise @http.HttpError {
  guard stream >= 0 && stream <= 0x3fffffffffffffffL else {
    raise @http.Invalid("stream ID")
  }
  let body = @buffer.Buffer()
  let mut oldest = self.known
  let mut required = 0L
  for f in fields {
    let secret = f.private_value()
    let indices = q_names.get(f.name)
    if !secret {
      if indices is Some(list) &&
        static_match(qpack_static, list, f.value) is Some(i) {
        integer(body, 6, 192, i.to_int64())
        continue
      }
      if self.find(f) is Some(i) {
        oldest = oldest.min(i)
        required = required.max(i + 1)
        integer(body, 6, 128, self.known - i - 1)
        continue
      }
    }
    if indices is Some(list) {
      integer(body, 4, if secret { 112 } else { 80 }, list[0].to_int64())
    } else {
      literal(body, 3, if secret { 48 } else { 32 }, f.name, self.huffman)
    }
    literal(body, 7, 0, f.value, self.huffman && !secret)
  }
  if required == 0 {
    return b"\x00\x00" + body.to_bytes()
  }
  let q = match self.pending.get(stream) {
    Some(q) => q
    None => {
      let q = @deque.Deque([])
      self.pending[stream] = q
      q
    }
  }
  q.push_back(oldest)
  let prefix = @buffer.Buffer()
  integer(
    prefix,
    8,
    0,
    required % (2 * (self.max_capacity.to_int64() / 32)) + 1,
  )
  integer(prefix, 7, 0, self.known - required)
  prefix.to_bytes() + body.to_bytes()
}

///|
/// One per connection direction. A compression error is terminal.
struct HpackDecoder {
  table : Dynamic
  limits : @http.Limits
  mut ceiling : Int32
  mut required : Int32?
  mut failed : Bool
}

///|
pub fn HpackDecoder::HpackDecoder(
  limits~ : @http.Limits = @http.defaults,
) -> HpackDecoder {
  {
    table: dynamic(4096),
    limits,
    ceiling: 4096,
    required: None,
    failed: false,
  }
}

///|
/// Call when the peer acknowledges our SETTINGS_HEADER_TABLE_SIZE.
pub fn HpackDecoder::set_limit(
  self : HpackDecoder,
  size : Int32,
) -> Unit raise @http.HttpError {
  if size < 0 {
    raise @http.Invalid("table size")
  }
  if size < self.table.capacity {
    self.required = Some(self.required.unwrap_or(size).min(size))
  }
  self.ceiling = size
}

///|
fn HpackDecoder::lookup(
  self : HpackDecoder,
  i : Int64,
) -> Field raise @http.HttpError {
  if i == 0 {
    raise @http.Invalid("zero HPACK index")
  }
  if i <= 61 {
    hpack_static[i.to_int() - 1]
  } else {
    self.table.relative(i - 62)
  }
}

///|
pub fn HpackDecoder::decode(
  self : HpackDecoder,
  block : BytesView,
) -> Array[Field] raise @http.HttpError {
  if self.failed {
    raise @http.State("HPACK decoder failed")
  }
  errdefer {
    self.failed = true
  }
  if block.length() > self.limits.header_bytes {
    raise @http.Limit("compressed field section")
  }
  let c = cursor(block)
  let out = section(self.limits)
  let mut updates = 0
  while c.pos < block.length() {
    let tag = c.peek()
    if (tag & 0xe0) == 0x20 {
      let size = c.integer(5)
      if !out.fields.is_empty() ||
        size > self.ceiling.to_int64() ||
        size > self.required.unwrap_or(self.ceiling).to_int64() ||
        updates >= 2 ||
        (updates == 1 && size < self.table.capacity.to_int64()) {
        raise @http.Invalid("HPACK size update")
      }
      self.table.resize(size.to_int())
      self.required = None
      updates += 1
      continue
    }
    if self.required is Some(_) {
      raise @http.Invalid("missing HPACK size update")
    }
    if tag >= 128 {
      out.add(self.lookup(c.integer(7)))
    } else {
      let index = tag >= 64
      let i = c.integer(if index { 6 } else { 4 })
      let name = if i == 0 {
        c.literal(7, out.left)
      } else {
        self.lookup(i).name
      }
      let value = c.literal(7, out.left - name.length())
      let f : Field = { name, value, sensitive: !index && tag >= 16, }
      out.add(f)
      if index {
        self.table.insert(f)
      }
    }
  }
  if self.required is Some(_) {
    raise @http.Invalid("missing HPACK size update")
  }
  out.fields
}

///|
/// Encodes consecutive field sections in wire order. Never share across peers.
struct HpackEncoder {
  table : Dynamic
  mut minimum : Int32?
  huffman : Bool
}

///|
pub fn HpackEncoder::HpackEncoder(huffman~ : Bool = true) -> HpackEncoder {
  { table: dynamic(4096), minimum: None, huffman, }
}

///|
/// Use at most 4 KiB locally even if the peer advertises more.
pub fn HpackEncoder::set_limit(
  self : HpackEncoder,
  size : Int32,
) -> Unit raise @http.HttpError {
  if size < 0 {
    raise @http.Invalid("table size")
  }
  let n = size.min(4096)
  if n != self.table.capacity {
    self.minimum = Some(self.minimum.unwrap_or(n).min(n))
    self.table.resize(n)
  }
}

///|
let h_names : Map[Bytes, Array[Int32]] = static_names(hpack_static)

///|
fn HpackEncoder::write(
  self : HpackEncoder,
  out : @buffer.Buffer,
  field : Field,
) -> Unit {
  let secret = field.private_value()
  let mut name = 0
  if h_names.get(field.name) is Some(indices) {
    name = indices[0] + 1
    if !secret && static_match(hpack_static, indices, field.value) is Some(i) {
      integer(out, 7, 128, (i + 1).to_int64())
      return
    }
  }
  if !secret {
    for i in 0..<self.table.entries.length() {
      let candidate = self.table.entries[i]
      if candidate.name == field.name {
        if candidate.value == field.value {
          integer(out, 7, 128, (i + 62).to_int64())
          return
        }
        if name == 0 {
          name = i + 62
        }
      }
    }
  }
  let index = !secret && field.size() <= self.table.capacity
  if index {
    integer(out, 6, 64, name.to_int64())
    self.table.insert(field)
  } else {
    integer(out, 4, if secret { 16 } else { 0 }, name.to_int64())
  }
  if name == 0 {
    literal(out, 7, 0, field.name, self.huffman)
  }
  literal(out, 7, 0, field.value, self.huffman && !secret)
}

///|
pub fn HpackEncoder::encode(
  self : HpackEncoder,
  fields : ArrayView[Field],
) -> Bytes {
  let out = @buffer.Buffer()
  if self.minimum is Some(n) {
    integer(out, 5, 32, n.to_int64())
    if n != self.table.capacity {
      integer(out, 5, 32, self.table.capacity.to_int64())
    }
    self.minimum = None
  }
  for f in fields {
    self.write(out, f)
  }
  out.to_bytes()
}

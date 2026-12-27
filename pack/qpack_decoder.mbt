///|
/// A blocked section stays with its request stream and retains transport credit.
pub(all) enum Decoded {
  Blocked(Int64)
  Ready(Array[Field], acknowledge~ : Bool)
}

///|
struct QpackDecoder {
  table : Dynamic
  capacity : Int32
  limits : @http.Limits
}

///|
pub fn QpackDecoder::QpackDecoder(
  capacity~ : Int32 = 0,
  limits~ : @http.Limits = @http.defaults,
) -> QpackDecoder raise @http.HttpError {
  guard capacity >= 0 else { raise @http.Invalid("QPACK capacity") }
  { table: dynamic(0), capacity, limits, }
}

///|
pub fn QpackDecoder::insert_count(self : QpackDecoder) -> Int64 {
  self.table.inserted
}

///|
fn q_static(i : Int64) -> Field raise @http.HttpError {
  guard i >= 0 && i < qpack_static.length().to_int64() else {
    raise @http.Invalid("QPACK static index")
  }
  qpack_static[i.to_int()]
}

///|
/// Apply exactly one encoder instruction, returning the number of bytes read.
/// Incomplete input leaves the dynamic table untouched.
pub fn QpackDecoder::instruction(
  self : QpackDecoder,
  input : BytesView,
) -> Int32 raise @http.HttpError {
  let c = cursor(input)
  let tag = c.peek()
  if tag >= 32 && tag < 64 {
    let size = c.integer(5)
    guard size <= self.capacity.to_int64() else {
      raise @http.Invalid("QPACK table capacity")
    }
    self.table.resize(size.to_int())
    return c.pos
  }
  let limit = self.table.capacity.min(self.limits.header_bytes)
  let f = if tag >= 128 {
    let i = c.integer(6)
    let entry = if (tag & 64) != 0 {
      q_static(i)
    } else {
      self.table.relative(i)
    }
    raw(entry.name, c.literal(7, limit))
  } else if tag >= 64 {
    let name = c.literal(5, limit)
    raw(name, c.literal(7, limit - name.length()))
  } else {
    self.table.relative(c.integer(5))
  }
  if f.size() > self.table.capacity {
    raise @http.Invalid("oversized QPACK insert")
  }
  self.table.insert(f)
  c.pos
}

///|
/// RFC 9204 section 4.5.1.1 uses a wrapping counter, not a table index.
fn QpackDecoder::required(
  self : QpackDecoder,
  encoded : Int64,
) -> Int64 raise @http.HttpError {
  if encoded == 0 {
    return 0
  }
  let entries = self.capacity.to_int64() / 32
  let period = 2L * entries
  if encoded > period {
    raise @http.Invalid("QPACK insert count")
  }
  let max = self.table.inserted + entries
  let candidate = max - max % period + encoded - 1
  let required = if candidate > max { candidate - period } else { candidate }
  if required <= 0 {
    raise @http.Invalid("wrapped insert count")
  }
  required
}

///|
priv struct References {
  table : Dynamic
  base : Int64
  required : Int64
  mut highest : Int64
}

///|
fn References::get(
  self : References,
  i : Int64,
  post~ : Bool = false,
) -> Field raise @http.HttpError {
  let absolute = if post { self.base + i } else { self.base - i - 1 }
  if absolute < 0 || absolute >= self.required {
    raise @http.Invalid("QPACK reference")
  }
  self.highest = self.highest.max(absolute + 1)
  self.table.relative(self.table.inserted - absolute - 1)
}

///|
pub fn QpackDecoder::decode(
  self : QpackDecoder,
  block : BytesView,
) -> Decoded raise @http.HttpError {
  if block.length() > self.limits.header_bytes {
    raise @http.Limit("compressed field section")
  }
  let c = cursor(block)
  let required = self.required(c.integer(8))
  let negative = c.peek() >= 128
  let delta = c.integer(7)
  let base = if negative { required - delta - 1 } else { required + delta }
  if base < 0 {
    raise @http.Invalid("negative QPACK base")
  }
  if required > self.table.inserted {
    return Blocked(required)
  }
  let refs : References = { table: self.table, base, required, highest: 0, }
  let out = section(self.limits)
  while c.pos < block.length() {
    let tag = c.peek()
    if tag >= 128 {
      let i = c.integer(6)
      out.add(if (tag & 64) != 0 { q_static(i) } else { refs.get(i) })
    } else if tag >= 64 {
      let i = c.integer(4)
      let f = if (tag & 16) != 0 { q_static(i) } else { refs.get(i) }
      out.add(Field(f.name, c.literal(7, out.left), sensitive=(tag & 32) != 0))
    } else if tag >= 32 {
      let name = c.literal(3, out.left)
      out.add(
        Field(
          name,
          c.literal(7, out.left - name.length()),
          sensitive=(tag & 16) != 0,
        ),
      )
    } else if tag >= 16 {
      out.add(refs.get(c.integer(4), post=true))
    } else {
      let f = refs.get(c.integer(3), post=true)
      out.add(Field(f.name, c.literal(7, out.left), sensitive=(tag & 8) != 0))
    }
  }
  guard refs.highest == required else {
    raise @http.Invalid("incorrect required insert count")
  }
  Ready(out.fields, acknowledge=required != 0)
}

///|
pub(all) enum Feedback {
  Acknowledge(Int64)
  Cancel(Int64)
  Increment(Int64)
}

///|
pub fn Feedback::encode(self : Feedback) -> Bytes raise @http.HttpError {
  let b = @buffer.Buffer()
  let (n, prefix, flags) = match self {
    Acknowledge(id) => (id, 7, 128)
    Cancel(id) => (id, 6, 64)
    Increment(n) => {
      if n == 0 {
        raise @http.Invalid("zero insert count increment")
      }
      (n, 6, 0)
    }
  }
  if n < 0 || n > 0x3fffffffffffffffL {
    raise @http.Invalid("QPACK feedback")
  }
  integer(b, prefix, flags, n)
  b.to_bytes()
}

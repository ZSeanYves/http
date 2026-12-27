///|
/// Compression operates on octets. Validate HTTP semantics only after
/// decoding the complete section so a stream error cannot desynchronize HPACK.
#derive(Eq)
pub(all) struct Field {
  name : Bytes
  value : Bytes
  sensitive : Bool
}

///|
fn raw(name : Bytes, value : Bytes) -> Field {
  { name, value, sensitive: false, }
}

///|
pub fn Field::Field(
  name : Bytes,
  value : Bytes,
  sensitive~ : Bool = false,
) -> Field {
  { name, value, sensitive, }
}

///|
fn Field::private_value(self : Field) -> Bool {
  self.sensitive ||
  self.name == b"authorization" ||
  self.name == b"cookie" ||
  self.name == b"set-cookie" ||
  self.name == b"proxy-authorization"
}

///|
fn Field::size(self : Field) -> Int32 {
  self.name.length() + self.value.length() + 32
}

///|
priv struct Dynamic {
  entries : @deque.Deque[Field]
  mut capacity : Int32
  mut used : Int32
  mut inserted : Int64
}

///|
fn dynamic(capacity : Int32) -> Dynamic {
  { entries: @deque.Deque([]), capacity, used: 0, inserted: 0, }
}

///|
fn Dynamic::evict(self : Dynamic, keep : Int32) -> Unit {
  while self.used > keep && self.entries.pop_back() is Some(old) {
    self.used -= old.size()
  }
}

///|
fn Dynamic::resize(self : Dynamic, capacity : Int32) -> Unit {
  self.evict(capacity)
  self.capacity = capacity
}

///|
fn Dynamic::insert(self : Dynamic, f : Field) -> Unit {
  let size = f.size()
  self.evict(self.capacity - size)
  if size <= self.capacity {
    self.entries.push_front(f)
    self.used += size
    self.inserted += 1
  }
}

///|
fn Dynamic::relative(self : Dynamic, i : Int64) -> Field raise @http.HttpError {
  guard i >= 0 && i < self.entries.length().to_int64() else {
    raise @http.Invalid("dynamic table index")
  }
  self.entries[i.to_int()]
}

///|
priv struct Section {
  fields : Array[Field]
  limits : @http.Limits
  mut left : Int32
}

///|
fn section(limits : @http.Limits) -> Section {
  { fields: [], limits, left: limits.header_bytes, }
}

///|
fn Section::add(self : Section, f : Field) -> Unit raise @http.HttpError {
  self.left -= f.size()
  if self.left < 0 || self.fields.length() >= self.limits.fields {
    raise @http.Limit("decompressed field section")
  }
  self.fields.push(f)
}

///|
/// QPACK assigns several disjoint ranges to the same field name.
fn static_names(entries : FixedArray[Field]) -> Map[Bytes, Array[Int32]] {
  let out : Map[Bytes, Array[Int32]] = Map([])
  for i, f in entries {
    if out.get(f.name) is Some(indices) {
      indices.push(i)
    } else {
      out[f.name] = [i]
    }
  }
  out
}

///|
fn static_match(
  entries : FixedArray[Field],
  indices : Array[Int32],
  value : Bytes,
) -> Int32? {
  for i in indices {
    if entries[i].value == value {
      return Some(i)
    }
  }
  None
}

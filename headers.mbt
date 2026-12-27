///|
/// A normalized field with an opaque value. Raw bytes survive a codec round trip.
#derive(Eq)
pub struct Field {
  name : String
  value : Bytes
  sensitive : Bool
}

///|
pub fn is_token_byte(b : Byte) -> Bool {
  match b {
    b'0'..<=b'9'
    | b'a'..<=b'z'
    | b'A'..<=b'Z'
    | b'!'
    | b'#'
    | b'$'
    | b'%'
    | b'&'
    | b'\''
    | b'*'
    | b'+'
    | b'-'
    | b'.'
    | b'^'
    | b'_'
    | 96
    | b'|'
    | b'~' => true
    _ => false
  }
}

///|
pub fn is_token(s : String) -> Bool {
  if s.is_empty() {
    return false
  }
  for i in 0..<s.length() {
    let c = s[i].to_int()
    if c > 127 || !is_token_byte(c.to_byte()) {
      return false
    }
  }
  true
}

///|
pub fn is_field_value(value : BytesView) -> Bool {
  for b in value {
    if (b < 32 && b != 9) || b == 127 {
      return false
    }
  }
  true
}

///|
pub fn Field::Field(
  name : String,
  value : Bytes,
  sensitive~ : Bool = false,
) -> Field raise HttpError {
  guard is_token(name) else { raise Invalid("field name") }
  guard is_field_value(value) else { raise Invalid("field value") }
  if !value.is_empty() {
    let last = value[value.length() - 1]
    if value[0] == 9 || value[0] == 32 || last == 9 || last == 32 {
      raise Invalid("surrounding whitespace")
    }
  }
  let name = name.to_lower()
  let sensitive = sensitive ||
    (match name {
      "authorization" | "proxy-authorization" | "cookie" | "set-cookie" => true
      _ => false
    })
  { name, value, sensitive, }
}

///|
/// An ordered multimap. Lookups are ASCII case-insensitive. Repeated fields
/// remain separate, including Set-Cookie.
struct Headers {
  entries : Array[Field]
}

///|
pub fn Headers::Headers() -> Headers {
  { entries: [], }
}

///|
/// Construct text fields using UTF-8.
///
/// ```mbt check
/// test {
///   let h = @http.Headers::of([("X-Tag", "one"), ("x-tag", "two")])
///   assert_true(h.all("X-TAG") == [b"one", b"two"])
/// }
/// ```
pub fn Headers::of(
  pairs : ArrayView[(String, String)],
) -> Headers raise HttpError {
  let h = Headers()
  for (name, value) in pairs {
    h.add(name, value)
  }
  h
}

///|
pub fn Headers::add(
  self : Headers,
  name : String,
  value : String,
  sensitive~ : Bool = false,
) -> Unit raise HttpError {
  self.append(Field(name, @utf8.encode(value), sensitive~))
}

///|
pub fn Headers::append(self : Headers, field : Field) -> Unit {
  self.entries.push(field)
}

///|
pub fn Headers::set(
  self : Headers,
  name : String,
  value : String,
  sensitive~ : Bool = false,
) -> Unit raise HttpError {
  let field = Field(name, @utf8.encode(value), sensitive~)
  self.remove(name)
  self.append(field)
}

///|
pub fn Headers::remove(self : Headers, name : String) -> Unit {
  let key = name.to_lower()
  self.entries.retain(f => f.name != key)
}

///|
pub fn Headers::copy(self : Headers) -> Headers {
  { entries: self.entries.copy(), }
}

///|
pub fn Headers::fields(self : Headers) -> ArrayView[Field] {
  self.entries[:]
}

///|
pub fn Headers::length(self : Headers) -> Int32 {
  self.entries.length()
}

///|
pub fn Headers::get(self : Headers, name : String) -> Bytes? {
  let key = name.to_lower()
  for f in self.entries {
    if f.name == key {
      return Some(f.value)
    }
  }
  None
}

///|
/// Lossy UTF-8 convenience for display. Use get for byte-exact comparisons.
pub fn Headers::text(self : Headers, name : String) -> String? {
  self.get(name).map(b => @utf8.decode_lossy(b, ignore_bom=true))
}

///|
pub fn Headers::all(self : Headers, name : String) -> Array[Bytes] {
  let key = name.to_lower()
  self.entries.filter_map(f => if f.name == key { Some(f.value) } else { None })
}

///|
pub fn Headers::has_token(
  self : Headers,
  name : String,
  token : String,
) -> Bool {
  let key = name.to_lower()
  for f in self.entries {
    if f.name == key {
      for item in @ascii.decode_lossy(f.value).split(",") {
        if item.trim(chars=" \t").equal_ignore_ascii_case(token) {
          return true
        }
      }
    }
  }
  false
}

///|
/// Reject even identical duplicate lengths. This avoids differing interpretations
/// by the next hop and keeps the wire representation canonical.
pub fn Headers::content_length(self : Headers) -> Int64? raise HttpError {
  let mut result = None
  for field in self.entries {
    if field.name != "content-length" {
      continue
    }
    if result is Some(_) || field.value.is_empty() {
      raise Invalid("content-length")
    }
    let mut n = 0L
    for b in field.value {
      let digit = b.to_int64() - 48
      if digit < 0 || digit > 9 || n > (9223372036854775807L - digit) / 10 {
        raise Invalid("content-length")
      }
      n = n * 10 + digit
    }
    result = Some(n)
  }
  result
}

///|
pub fn Headers::validate_trailers(self : Headers) -> Unit raise HttpError {
  for f in self.entries {
    match f.name {
      "content-length"
      | "transfer-encoding"
      | "host"
      | "trailer"
      | "connection"
      | "te"
      | "upgrade"
      | "keep-alive"
      | "proxy-connection"
      | "content-encoding"
      | "content-type"
      | "content-range"
      | "authorization"
      | "proxy-authorization"
      | "www-authenticate"
      | "proxy-authenticate"
      | "cookie"
      | "set-cookie"
      | "cache-control"
      | "expect" => raise Invalid("forbidden trailer")
      _ => ()
    }
  }
}

///|
fn qif(text : String) -> Array[Array[@pack.Field]] raise {
  let sections = []
  let mut section = []
  for s in text.split("\n") {
    let line = s.strip_suffix("\r").unwrap_or(s)
    if line.has_prefix("#") {
      continue
    }
    if line.is_empty() {
      if !section.is_empty() {
        sections.push(section)
        section = []
      }
    } else {
      guard line.split_once("\t") is Some((name, value)) else {
        fail("invalid QIF field")
      }
      section.push(@pack.Field(@utf8.encode(name), @utf8.encode(value)))
    }
  }
  if !section.is_empty() {
    sections.push(section)
  }
  sections
}

///|
fn number(data : BytesView) -> Int64 {
  let mut n = 0L
  for b in data {
    n = (n << 8) | b.to_int64()
  }
  n
}

///|
fn compare(
  fields : Array[@pack.Field],
  expect : Array[@pack.Field],
  id : Int32,
) -> Unit raise {
  if fields.length() != expect.length() {
    fail("block \{id} count \{fields.length()} vs \{expect.length()}")
  }
  for i, f in fields {
    if !equal_fields(f, expect[i]) {
      fail("block \{id} field \{i} mismatch")
    }
  }
}

///|
/// The offline QPACK draft-06 corpus supplies table capacity out of band.
/// A field section can precede the corresponding encoder instructions.
fn blocks(
  data : Bytes,
  expected : Array[Array[@pack.Field]],
  capacity : Int32,
) -> Unit raise {
  let d = @pack.QpackDecoder(capacity~)
  if capacity != 0 {
    let init = @pack.QpackEncoder(capacity~)
    ignore(d.instruction(init.resize(capacity)))
  }
  let blocked : Map[Int32, (Int64, BytesView)] = Map([])
  let seen : Map[Int32, Unit] = Map([])
  let mut i = 0
  while i < data.length() {
    guard data.length() - i >= 12 else { fail("QIF envelope") }
    let id = number(data[i:i + 8]).to_int()
    let size = number(data[i + 8:i + 12]).to_int()
    i += 12
    if size < 0 || size > data.length() - i {
      fail("QIF size")
    }
    let mut payload = data[i:i + size]
    i += size
    if id == 0 {
      while !payload.is_empty() {
        let consumed = d.instruction(payload)
        payload = payload[consumed:]
        if !blocked.is_empty() {
          for k in blocked.keys().collect() {
            let (needed, bytes) = blocked[k]
            if needed <= d.insert_count() {
              guard d.decode(bytes) is Ready(fields, ..) else {
                fail("still blocked")
              }
              compare(fields, expected[k - 1], k)
              blocked.remove(k)
            }
          }
        }
      }
    } else {
      if id <= 0 || id > expected.length() || seen.contains(id) {
        fail("stream ID \{id}")
      }
      seen[id] = ()
      match d.decode(payload) {
        Ready(fields, ..) => compare(fields, expected[id - 1], id)
        Blocked(needed) => blocked[id] = (needed, payload)
      }
    }
  }
  if !blocked.is_empty() || seen.length() != expected.length() {
    fail("incomplete QIF")
  }
}

///|
async fn qpack(root : String) -> Unit {
  let dir = root + "/encoded/qpack-06/"
  let expected = Map([])
  for
    name in [
      "fb-req", "fb-req-hq", "fb-resp", "fb-resp-hq", "netbsd", "netbsd-hq",
    ] {
    expected[name] = qif(@fs.read_text(root + "/qifs/" + name + ".qif"))
  }
  let mut files = 0
  let mut sections = 0
  for encoder in ["f5", "ls-qpack", "nghttp3", "proxygen", "qthingey", "quinn"] {
    for file in @fs.readdir(dir + encoder, sort=true) {
      guard file.split_once(".out.") is Some((name, suffix)) &&
        suffix.split_once(".") is Some((size, _)) &&
        expected.get(name.to_owned()) is Some(source) else {
        fail("unrecognized QIF file \{file}")
      }
      let capacity : Int32 = @json.from_json(@json.parse(size))
      let path = dir + encoder + "/" + file
      errdefer println(path)
      blocks(@fs.read_binary(path), source, capacity)
      sections += source.length()
      files += 1
    }
  }
  println(
    "QPACK passed \{sections} blocks from \{files} draft-06 offline files",
  )
}

///|
#derive(@json.FromJson)
priv struct Case {
  header_table_size : Json?
  wire : String
  headers : Array[Map[String, String]]
}

///|
#derive(@json.FromJson)
priv struct Story {
  cases : Array[Case]
}

///|
/// These corpora describe compression, including fields that would not
/// pass HTTP semantic validation. Compare octets before interpreting them.
fn equal_fields(a : @pack.Field, b : @pack.Field) -> Bool {
  a.name == b.name && a.value == b.value
}

///|
fn story(path : String, input : String) -> Int32 raise {
  errdefer println(path)
  let s : Story = @json.from_json(@json.parse(input))
  let limits = @http.Limits(fields=4096, header_bytes=1048576)
  let decoder = @pack.HpackDecoder(limits~)
  let encoder = @pack.HpackEncoder()
  let verify = @pack.HpackDecoder(limits~)
  for i, c in s.cases {
    let size : Int32 = match c.header_table_size {
      None | Some(Null) => 4096
      Some(n) => @json.from_json(n)
    }
    decoder.set_limit(size)
    encoder.set_limit(size)
    verify.set_limit(size)
    let fields = decoder.decode(@hex.decode(c.wire)) catch {
      @http.Invalid(reason) | @http.Incomplete(reason) | @http.Limit(reason) =>
        fail("\{path} block \{i} failed \{reason}")
      e => raise e
    }
    let emitted = verify.decode(encoder.encode(fields))
    guard fields.length() == c.headers.length() &&
      emitted.length() == fields.length() else {
      fail("\{path} block \{i} count")
    }
    for j, f in fields {
      let h = c.headers[j]
      guard h.length() == 1 && h.keys().next() is Some(k) && h.get(k) is Some(v) else {
        fail("expected one field")
      }
      if f.name != @utf8.encode(k) ||
        f.value != @utf8.encode(v) ||
        !equal_fields(f, emitted[j]) {
        fail("\{path} block \{i} field \{j} mismatch")
      }
    }
  }
  s.cases.length()
}

///|
async fn hpack(root : String) -> Unit {
  let mut files = 0
  let mut blocks = 0
  for name in @fs.readdir(root, sort=true) {
    if name.contains(".") ||
      name == "raw-data" ||
      name == "util" ||
      name == "LICENSE" {
      continue
    }
    let dir = root + "/" + name
    for file in @fs.readdir(dir, sort=true) {
      if !file.has_suffix(".json") {
        continue
      }
      let path = dir + "/" + file
      blocks += story(path, @fs.read_text(path))
      files += 1
    }
  }
  guard blocks > 0 else { fail("no HPACK blocks") }
  println("HPACK passed \{blocks} blocks in \{files} stories")
}

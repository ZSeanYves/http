///|
fn parse_version(s : BytesView) -> @http.Version raise @http.HttpError {
  match s {
    b"HTTP/1.1" => Http11
    b"HTTP/1.0" => Http10
    _ => raise @http.Invalid("HTTP version")
  }
}

///|
fn ascii(s : BytesView) -> String raise @http.HttpError {
  @ascii.decode(s) catch {
    _ => raise @http.Invalid("expected ASCII")
  }
}

///|
fn request_line(
  line : BytesView,
  scheme : String,
) -> @http.Request raise @http.HttpError {
  guard line.find(b" ") is Some(first) &&
    line.rev_find(b" ") is Some(last) &&
    first > 0 &&
    last > first + 1 else {
    raise @http.Invalid("request line")
  }
  @http.Request(
    ascii(line[:first]),
    ascii(line[first + 1:last]),
    scheme~,
    version=parse_version(line[last + 1:]),
  )
}

///|
fn status_line(line : BytesView) -> @http.Response raise @http.HttpError {
  guard line.length() >= 13 &&
    line[8] == b' ' &&
    line[12] == b' ' &&
    @http.is_field_value(line[13:]) else {
    raise @http.Invalid("status line")
  }
  let mut status = 0
  for i in 9..<12 {
    guard line[i] >= b'0' && line[i] <= b'9' else {
      raise @http.Invalid("status code")
    }
    status = status * 10 + line[i].to_int() - 48
  }
  @http.Response(status, version=parse_version(line[:8]))
}

///|
fn ows(b : Byte) -> Bool {
  b == b' ' || b == b'\t'
}

///|
fn add_field(
  line : BytesView,
  fields : @http.Headers,
  limits : @http.Limits,
) -> Unit raise @http.HttpError {
  if fields.length() >= limits.fields {
    raise @http.Limit("field count")
  }
  guard line.find(b":") is Some(colon) else {
    raise @http.Invalid("field line")
  }
  let mut start = colon + 1
  let mut end = line.length()
  while start < end && ows(line[start]) {
    start += 1
  }
  while end > start && ows(line[end - 1]) {
    end -= 1
  }
  fields.append(@http.Field(ascii(line[:colon]), line[start:end].to_owned()))
}

///|
fn skip_space(line : BytesView, pos : Int32) -> Int32 {
  let mut i = pos
  while i < line.length() && ows(line[i]) {
    i += 1
  }
  i
}

///|
fn skip_token(line : BytesView, pos : Int32) -> Int32 raise @http.HttpError {
  let mut i = pos
  while i < line.length() && @http.is_token_byte(line[i]) {
    i += 1
  }
  guard i > pos else { raise @http.Invalid("chunk extension token") }
  i
}

///|
fn skip_quoted(line : BytesView, start : Int32) -> Int32 raise @http.HttpError {
  let mut i = start + 1
  while i < line.length() {
    if line[i] == b'"' {
      return i + 1
    }
    if line[i] == b'\\' {
      i += 1
    }
    guard i < line.length() && (line[i] >= 32 || line[i] == 9) && line[i] != 127 else {
      raise @http.Invalid("chunk extension quoting")
    }
    i += 1
  }
  raise @http.Invalid("unterminated quoted string")
}

///|
fn chunk_size(line : BytesView) -> Int64 raise @http.HttpError {
  let mut n = 0L
  let mut i = 0
  while i < line.length() {
    let digit = match line[i] {
      b'0'..<=b'9' => line[i].to_int64() - 48
      b'a'..<=b'f' => line[i].to_int64() - 87
      b'A'..<=b'F' => line[i].to_int64() - 55
      _ => break
    }
    if n > 0x07ffffffffffffffL {
      raise @http.Limit("chunk size")
    }
    n = (n << 4) + digit
    i += 1
  }
  if i == 0 {
    raise @http.Invalid("chunk size")
  }
  while i < line.length() {
    i = skip_space(line, i)
    guard line.get(i) == Some(b';') else {
      raise @http.Invalid("chunk extension")
    }
    i = skip_token(line, skip_space(line, i + 1))
    let eq = skip_space(line, i)
    if line.get(eq) == Some(b'=') {
      i = skip_space(line, eq + 1)
      i = if line.get(i) == Some(b'"') {
        skip_quoted(line, i)
      } else {
        skip_token(line, i)
      }
    }
  }
  n
}

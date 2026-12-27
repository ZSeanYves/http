///|
/// The head and the body share the same framing decision. Supplying a length
/// inserts Content-Length unless an identical field is already present.
pub struct Encoder {
  head : Bytes
  framing : Framing
  priv mut remaining : Int64
  priv mut done : Bool
}

///|
fn prepare(
  version : @http.Version,
  fields : @http.Headers,
  length : Int64?,
  kind : @http.Payload?,
) -> @http.Headers raise @http.HttpError {
  let h = fields.copy()
  if kind == Some(ZeroLength) {
    if length is Some(n) && n != 0 {
      raise @http.Invalid("unexpected body")
    }
    if h.get("content-length") is None {
      h.add("content-length", "0")
    }
  } else if kind == Some(Empty) || kind == Some(Tunnel) {
    if length is Some(n) && n != 0 {
      raise @http.Invalid("unexpected body")
    }
  } else if length is Some(n) {
    if n < 0 {
      raise @http.Invalid("negative length")
    }
    if h.content_length() is Some(declared) {
      if n != declared {
        raise @http.Invalid("declared length mismatch")
      }
    } else {
      h.add("content-length", n.to_string())
    }
  } else if kind == Some(Content) &&
    version == Http11 &&
    h.get("content-length") is None &&
    h.get("transfer-encoding") is None {
    h.add("transfer-encoding", "chunked")
  }
  h
}

///|
fn write_fields(b : @buffer.Buffer, headers : @http.Headers) -> Unit {
  for f in headers.fields() {
    b.write_string_utf8(f.name)
    b.write_bytesview(b": ")
    b.write_bytesview(f.value)
    b.write_bytesview(b"\r\n")
  }
  b.write_bytesview(b"\r\n")
}

///|
fn encoder(start : String, h : @http.Headers, framing : Framing) -> Encoder {
  let b = @buffer.Buffer(capacity=256)
  b.write_string_utf8(start)
  b.write_bytesview(b"\r\n")
  write_fields(b, h)
  let remaining = match framing {
    Fixed(n) => n
    _ => 0L
  }
  { head: b.to_bytes(), framing, remaining, done: false, }
}

///|
fn version_text(v : @http.Version) -> String {
  if v == Http10 {
    "HTTP/1.0"
  } else {
    "HTTP/1.1"
  }
}

///|
/// Without length or an explicit Transfer-Encoding a request has no body.
/// Select chunked encoding with the streaming flag for unknown-length uploads.
pub fn Encoder::request(
  req : @http.Request,
  length? : Int64,
  streaming~ : Bool = false,
) -> Encoder raise @http.HttpError {
  let headers = prepare(req.version, req.headers, length, None)
  if streaming &&
    length is None &&
    headers.get("transfer-encoding") is None &&
    headers.get("content-length") is None {
    headers.add("transfer-encoding", "chunked")
  }
  let mode = check_request({ ..req, headers, })
  encoder(
    "\{req.meth} \{req.target} \{version_text(req.version)}",
    headers,
    mode,
  )
}

///|
/// Without an explicit length, content responses stream until finish (HTTP/1.1)
/// or connection close (HTTP/1.0).
pub fn Encoder::response(
  res : @http.Response,
  meth : String,
  length? : Int64,
  reason~ : String = "",
) -> Encoder raise @http.HttpError {
  let kind = @http.payload(meth, res.status)
  let headers = prepare(res.version, res.headers, length, Some(kind))
  let mode = check_response({ ..res, headers, }, meth, kind)
  for c in reason {
    if (c < ' ' && c != '\t') || c > '~' {
      raise @http.Invalid("reason phrase")
    }
  }
  encoder("\{version_text(res.version)} \{res.status} \{reason}", headers, mode)
}

///|
/// Fixed-length writes return a view of the input without copying it.
pub fn Encoder::data(
  self : Encoder,
  bytes : BytesView,
) -> BytesView raise @http.HttpError {
  if self.done {
    raise @http.State("encoder closed")
  }
  if bytes.is_empty() {
    return b""
  }
  match self.framing {
    Chunked => {
      let b = @buffer.Buffer(capacity=bytes.length() + 12)
      b.write_string_utf8(bytes.length().to_string(radix=16))
      b.write_bytesview(b"\r\n")
      b.write_bytesview(bytes)
      b.write_bytesview(b"\r\n")
      b.to_bytes()[:]
    }
    Fixed(_) => {
      if bytes.length().to_int64() > self.remaining {
        raise @http.Invalid("excess body")
      }
      self.remaining -= bytes.length().to_int64()
      bytes
    }
    UntilClose => bytes
    NoBody | Switch => raise @http.State("message cannot carry data")
  }
}

///|
pub fn Encoder::finish(
  self : Encoder,
  trailers? : @http.Headers,
) -> Bytes raise @http.HttpError {
  if self.done {
    raise @http.State("encoder closed")
  }
  if self.remaining != 0 {
    raise @http.Incomplete("short body")
  }
  let end = match trailers {
    Some(h) if h.length() > 0 => {
      guard self.framing == Chunked else {
        raise @http.Invalid("trailers require chunked")
      }
      h.validate_trailers()
      let b = @buffer.Buffer()
      b.write_bytesview(b"0\r\n")
      write_fields(b, h)
      b.to_bytes()
    }
    _ => if self.framing == Chunked { b"0\r\n\r\n" } else { b"" }
  }
  self.done = true
  end
}

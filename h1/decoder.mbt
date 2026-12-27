///|
/// Each decoder handles one message. Data borrows the submitted immutable bytes.
/// A trailers event, when present, is followed by End.
pub(all) enum Event {
  Request(@http.Request, Framing)
  Response(@http.Response, Framing)
  Data(BytesView)
  Trailers(@http.Headers)
  End
}

///|
priv enum Section {
  RequestFields(@http.Request)
  ResponseFields(@http.Response, String)
  TrailerFields(@http.Headers)
}

///|
priv enum Phase {
  Start
  Fields(Section)
  Body(Int64, chunk~ : Bool)
  CloseBody
  ChunkLine
  ChunkTerminator
  Ending
  Done
  Failed
}

///|
struct Decoder {
  limits : @http.Limits
  request_method : String?
  scheme : String
  mut phase : Phase
  mut input : BytesView
  mut partial : @buffer.Buffer?
  mut eof : Bool
  mut head_left : Int32
  mut body_left : Int64
  mut extension_left : Int32
}

///|
fn decoder(limits : @http.Limits, meth : String?, scheme : String) -> Decoder {
  {
    limits,
    request_method: meth,
    scheme,
    phase: Start,
    input: b"",
    partial: None,
    eof: false,
    head_left: limits.header_bytes,
    body_left: limits.body_bytes,
    extension_left: limits.header_bytes,
  }
}

///|
/// Supply a chunk and drain events until None or End before feeding again.
///
/// ```mbt check
/// test {
///   let d = @h1.Decoder::request()
///   d.feed(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
///   assert_true(d.next() is Some(Request(_, NoBody)))
///   assert_true(d.next() is Some(End))
/// }
/// ```
pub fn Decoder::request(
  limits~ : @http.Limits = @http.defaults,
  scheme~ : String = "http",
) -> Decoder {
  decoder(limits, None, scheme)
}

///|
pub fn Decoder::response(
  meth : String,
  limits~ : @http.Limits = @http.defaults,
) -> Decoder {
  decoder(limits, Some(meth), "")
}

///|
pub fn Decoder::feed(
  self : Decoder,
  input : BytesView,
) -> Unit raise @http.HttpError {
  match self.phase {
    Failed => raise @http.State("decoder failed")
    Done | Ending => raise @http.State("message already complete")
    _ => ()
  }
  if !self.input.is_empty() || self.eof {
    raise @http.State("drain before feed")
  }
  self.input = input
}

///|
/// Signal transport EOF, then call next until End. Premature EOF is an error.
pub fn Decoder::finish_input(self : Decoder) -> Unit {
  self.eof = true
}

///|
/// Unconsumed bytes for the next message or tunnel, available after End.
pub fn Decoder::remainder(self : Decoder) -> BytesView raise @http.HttpError {
  guard self.phase is Done else { raise @http.State("message not complete") }
  self.input
}

///|
/// Scan each input byte once. Only lines spanning multiple reads need storage.
fn Decoder::line(
  self : Decoder,
  budget : Int32,
) -> BytesView? raise @http.HttpError {
  let input = self.input
  let max = self.limits.line_bytes.min(budget)
  let saved = match self.partial {
    Some(b) => b.length()
    None => 0
  }
  let stop = input.length().min(max - saved)
  let mut pos = 0
  while pos < stop && input[pos] != b'\n' {
    pos += 1
  }
  if pos == stop {
    if stop == max - saved {
      raise @http.Limit("line or field section")
    }
    if self.eof {
      raise @http.Incomplete("line")
    }
    if !input.is_empty() {
      match self.partial {
        Some(b) => b.write_bytesview(input)
        None => self.partial = Some(@buffer.from_bytes(input))
      }
      self.input = b""
    }
    return None
  }
  let line : BytesView = match self.partial {
    Some(b) => {
      b.write_bytesview(input[:pos])
      self.partial = None
      b.to_bytes()[:]
    }
    None => input[:pos]
  }
  self.input = input[pos + 1:]
  guard line.strip_suffix(b"\r") is Some(s) else {
    raise @http.Invalid("expected CRLF")
  }
  Some(s)
}

///|
fn Decoder::begin_body(
  self : Decoder,
  mode : Framing,
) -> Unit raise @http.HttpError {
  self.phase = match mode {
    NoBody | Switch | Fixed(0) => Ending
    Fixed(n) => {
      if n > self.body_left {
        raise @http.Limit("body length")
      }
      Body(n, chunk=false)
    }
    Chunked => ChunkLine
    UntilClose => CloseBody
  }
}

///|
fn Decoder::advance(self : Decoder) -> Event? raise @http.HttpError {
  for ;; {
    match self.phase {
      Done => return None
      Failed => raise @http.State("decoder failed")
      Ending => {
        self.phase = Done
        return Some(End)
      }
      Body(left, chunk~) => {
        if self.input.is_empty() {
          if self.eof {
            raise @http.Incomplete("body")
          }
          return None
        }
        let n = left.min(self.input.length().to_int64())
        let bytes = self.input[:n.to_int()]
        self.input = self.input[n.to_int():]
        self.body_left -= n
        if n < left {
          self.phase = Body(left - n, chunk~)
        } else {
          self.phase = if chunk { ChunkTerminator } else { Ending }
        }
        return Some(Data(bytes))
      }
      CloseBody => {
        if self.input.is_empty() {
          if !self.eof {
            return None
          }
          self.phase = Ending
          continue
        }
        let bytes = self.input
        self.input = b""
        self.body_left -= bytes.length().to_int64()
        if self.body_left < 0 {
          raise @http.Limit("body length")
        }
        return Some(Data(bytes))
      }
      ChunkTerminator => {
        guard self.line(2) is Some(s) else { return None }
        if !s.is_empty() {
          raise @http.Invalid("chunk terminator")
        }
        self.phase = ChunkLine
      }
      ChunkLine => {
        guard self.line(self.limits.line_bytes) is Some(s) else { return None }
        let size = chunk_size(s)
        if size > self.body_left {
          raise @http.Limit("chunk body")
        }
        // Bound cumulative overhead from extensions and leading zeroes.
        self.extension_left -= (s.length() - 16).max(0)
        if self.extension_left < 0 {
          raise @http.Limit("chunk overhead")
        }
        if size == 0 {
          self.head_left = self.limits.header_bytes
          self.phase = Fields(TrailerFields(@http.Headers()))
        } else {
          self.phase = Body(size, chunk=true)
        }
      }
      Start => {
        guard self.line(self.limits.line_bytes) is Some(line) else {
          return None
        }
        self.phase = match self.request_method {
          None => Fields(RequestFields(request_line(line, self.scheme)))
          Some(meth) => Fields(ResponseFields(status_line(line), meth))
        }
      }
      Fields(section) => {
        guard self.line(self.head_left) is Some(line) else { return None }
        self.head_left -= line.length() + 2
        match section {
          RequestFields(req) => {
            if !line.is_empty() {
              add_field(line, req.headers, self.limits)
              continue
            }
            let mode = check_request(req)
            self.begin_body(mode)
            return Some(Request(req, mode))
          }
          ResponseFields(res, meth) => {
            if !line.is_empty() {
              add_field(line, res.headers, self.limits)
              continue
            }
            let kind = @http.payload(meth, res.status)
            let mode = check_response(res, meth, kind)
            if kind == ZeroLength {
              self.body_left = 0
            }
            self.begin_body(mode)
            return Some(Response(res, mode))
          }
          TrailerFields(h) => {
            if !line.is_empty() {
              add_field(line, h, self.limits)
              continue
            }
            self.phase = Ending
            h.validate_trailers()
            if h.length() > 0 {
              return Some(Trailers(h))
            }
          }
        }
      }
    }
  }
}

///|
/// None asks for more input or follows End. A malformed message permanently
/// poisons the decoder so its suffix cannot be interpreted as a new message.
pub fn Decoder::next(self : Decoder) -> Event? raise @http.HttpError {
  errdefer {
    self.phase = Failed
    self.partial = None
    self.input = b""
  }
  self.advance()
}

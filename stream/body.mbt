///|
/// A source yields nonempty chunks, then exactly one terminal trailer section.
pub(all) enum Part {
  Chunk(BytesView)
  End(@http.Headers)
}

///|
priv enum State {
  Ready
  Reading
  Finished(@http.Headers)
  Cancelled
}

///|
priv enum Source {
  Buffered(BytesView)
  Producer(async () -> Part, () -> Unit)
}

///|
/// Pull-based, single-reader body. A known length excludes trailers.
/// Cancel an abandoned body so the transport can reclaim the stream.
pub struct Body {
  length : Int64?
  priv source : Source
  priv mut state : State
  priv mut read_bytes : Int64
}

///|
pub fn Body::Body(
  pull : async () -> Part,
  length? : Int64,
  cancel~ : () -> Unit = () => (),
) -> Body {
  { length, source: Producer(pull, cancel), state: Ready, read_bytes: 0, }
}

///|
pub fn Body::bytes(data : BytesView) -> Body {
  {
    length: Some(data.length().to_int64()),
    source: Buffered(data),
    state: Ready,
    read_bytes: 0,
  }
}

///|
/// Coalesce only an intact, small buffer with its head. Calling an arbitrary
/// producer before the head is delivered can deadlock a duplex exchange.
fn Body::take_small(self : Body) -> BytesView? {
  guard self.state is Ready &&
    self.read_bytes == 0 &&
    self.source is Buffered(data) &&
    data.length() <= 4096 else {
    return None
  }
  self.state = Finished(@http.Headers())
  self.read_bytes = data.length().to_int64()
  Some(data)
}

///|
pub fn Body::empty() -> Body {
  Body::bytes(b"")
}

///|
pub fn Body::finished(self : Body) -> Bool {
  self.state is Finished(_)
}

///|
pub fn Body::cancel(self : Body) -> Unit {
  match self.state {
    Ready | Reading => {
      self.state = Cancelled
      if self.source is Producer(_, stop) {
        stop()
      }
    }
    _ => ()
  }
}

///|
pub fn Body::trailers(self : Body) -> @http.Headers raise @http.HttpError {
  guard self.state is Finished(h) else {
    raise @http.State("body has not finished")
  }
  h
}

///|
pub async fn Body::read(self : Body) -> BytesView? {
  match self.state {
    Cancelled => raise @http.State("cancelled body")
    Reading => raise @http.State("concurrent body read")
    Finished(_) => return None
    Ready => self.state = Reading
  }
  errdefer self.cancel()
  let part = match self.source {
    Producer(pull, _) => pull()
    Buffered(data) if self.read_bytes == 0 && !data.is_empty() => Chunk(data)
    Buffered(_) => End(@http.Headers())
  }
  if self.state is Cancelled {
    raise @http.State("cancelled body")
  }
  match part {
    Chunk(data) => {
      if data.is_empty() {
        raise @http.Invalid("empty body chunk")
      }
      let n = data.length().to_int64()
      if n > self.length.unwrap_or(0x7fffffffffffffffL) - self.read_bytes {
        raise @http.Invalid("excess body")
      }
      self.read_bytes += n
      self.state = Ready
      Some(data)
    }
    End(trailers) => {
      if self.length is Some(n) &&
        (n != self.read_bytes || trailers.length() > 0) {
        raise @http.Invalid("body length or forbidden trailers")
      }
      trailers.validate_trailers()
      self.state = Finished(trailers)
      None
    }
  }
}

///|
/// Collect at most max_bytes, cancelling the source on overflow.
pub async fn Body::collect(self : Body, max_bytes~ : Int32 = 8388608) -> Bytes {
  errdefer self.cancel()
  if max_bytes < 0 ||
    (self.length is Some(n) && n - self.read_bytes > max_bytes.to_int64()) {
    raise @http.Limit("collected body")
  }
  guard self.read() is Some(first) else { return b"" }
  if first.length() > max_bytes {
    raise @http.Limit("collected body")
  }
  guard self.read() is Some(second) else { return first.to_owned() }
  if second.length() > max_bytes - first.length() {
    raise @http.Limit("collected body")
  }
  let b = @buffer.from_bytes(first)
  b.write_bytesview(second)
  while self.read() is Some(data) {
    if data.length() > max_bytes - b.length() {
      raise @http.Limit("collected body")
    }
    b.write_bytesview(data)
  }
  b.to_bytes()
}

///|
pub(all) struct Incoming {
  head : @http.Request
  body : Body
}

///|
pub(all) struct Reply {
  head : @http.Response
  body : Body
}

///|
pub fn Reply::Reply(
  status : Int32,
  data~ : BytesView = b"",
  headers~ : @http.Headers = @http.Headers(),
) -> Reply {
  { head: @http.Response(status, headers~), body: Body::bytes(data), }
}

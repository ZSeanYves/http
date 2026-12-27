///|
priv struct Cipher {
  io : @stream.Duplex
  h : Handle
  clear : FixedArray[Byte]
  encrypted : FixedArray[Byte]
  output : @async.Mutex
  mut reading : Bool
  mut writing : Bool
  mut closed : Bool
}

///|
fn Cipher::abort_io(self : Cipher) -> Unit {
  if !self.closed {
    self.closed = true
    close(self.h)
    (self.io.close)()
  }
}

///|
async fn Cipher::flush(self : Cipher) -> Unit {
  self.output.acquire()
  defer self.output.release()
  for ;; {
    let n = check(self.h, drain(self.h, self.encrypted))
    if n == 0 {
      break
    }
    (self.io.write)(Bytes::from_array(self.encrypted[:n]))
  }
}

///|
async fn Cipher::refill(self : Cipher) -> Unit {
  guard (self.io.read)() is Some(bytes) && !bytes.is_empty() else {
    raise TlsError("transport ended without close_notify")
  }
  ignore(check(self.h, feed(self.h, bytes)))
}

///|
async fn Cipher::read(self : Cipher) -> Bytes? {
  if self.reading {
    raise TlsError("concurrent TLS read")
  }
  self.reading = true
  defer {
    self.reading = false
  }
  errdefer self.abort_io()
  for ;; {
    let n = check(self.h, read_data(self.h, self.clear))
    self.flush()
    if n == 0 {
      return None
    }
    if n > 0 {
      return Some(Bytes::from_array(self.clear[:n]))
    }
    self.refill()
  }
}

///|
async fn Cipher::write(self : Cipher, bytes : BytesView) -> Unit {
  if self.writing || self.closed {
    raise TlsError("TLS write unavailable")
  }
  self.writing = true
  defer {
    self.writing = false
  }
  errdefer self.abort_io()
  let mut source = bytes
  while !source.is_empty() {
    let n = check(
      self.h,
      write_data(
        self.h,
        source.data(),
        source.start_offset(),
        source.length().min(16384),
      ),
    )
    if n <= 0 {
      raise TlsError("TLS write failed")
    }
    self.flush()
    source = source[n:]
  }
}

///|
/// Graceful shutdown is asynchronous. The Duplex close callback is the
/// immediate cancellation path and does not wait for peer I/O.
pub struct Tls {
  version : @http.Version
  io : @stream.Duplex
  priv cipher : Cipher
}

///|
pub async fn Tls::shutdown(self : Tls) -> Unit {
  let cipher = self.cipher
  if cipher.closed {
    return
  }
  defer cipher.abort_io()
  shutdown(cipher.h)
  cipher.flush()
}

///|
/// Take ownership of a host byte stream and authenticate the TLS peer.
/// A client must supply the expected DNS name or bare IP address.
pub async fn Context::handshake(
  self : Context,
  transport : @stream.Duplex,
  host~ : String = "",
) -> Tls {
  errdefer (transport.close)()
  if self.protocol == Http3 {
    raise TlsError("QUIC requires datagrams")
  }
  let (name, ip) = self.identity(host)
  let h = tls(self.provider, name, ip)
  errdefer close(h)
  verify(h)
  let cipher : Cipher = {
    io: transport,
    h,
    clear: FixedArray::make(16384, 0),
    encrypted: FixedArray::make(17408, 0),
    output: @async.Mutex(),
    reading: false,
    writing: false,
    closed: false,
  }
  for ;; {
    let result = check(h, handshake(h))
    cipher.flush()
    if result == 1 {
      break
    }
    if result == 0 {
      raise TlsError("peer closed during handshake")
    }
    cipher.refill()
  }
  let io : @stream.Duplex = {
    read: () => cipher.read(),
    write: bytes => cipher.write(bytes),
    close: () => cipher.abort_io(),
  }
  { version: self.negotiated(h), io, cipher, }
}

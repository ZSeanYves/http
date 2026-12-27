///|
/// Transfer a connected TCP socket into a host transport. Close through
/// the returned transport so outstanding reads and writes can unwind.
pub fn tcp(sock : @socket.Tcp) -> @stream.Duplex {
  let mut closed = false
  let mut reading = false
  let mut writing = false
  fn release() {
    if closed && !reading && !writing {
      sock.close()
    }
  }
  {
    read: () => {
      if closed || reading {
        raise @http.State("TCP read unavailable")
      }
      reading = true
      defer {
        reading = false
        release()
      }
      sock.read()
    },
    write: b => {
      if closed || writing {
        raise @http.State("TCP write unavailable")
      }
      writing = true
      defer {
        writing = false
        release()
      }
      sock.write(b)
    },
    close: () => {
      if !closed {
        closed = true
        if reading || writing {
          @net.interrupt_tcp(sock.fd())
        } else {
          release()
        }
      }
    },
  }
}

///|
/// Optional policy sees the exact address used for the connection, after DNS.
/// Raising rejects it. No second resolution takes place.
pub type AddressPolicy = (@http.Url, @socket.Addr) -> Unit raise

///|
async fn resolve(url : @http.Url, policy : AddressPolicy?) -> @socket.Addr {
  let addr = @socket.Addr::resolve(url.host, port=url.port)
  if policy is Some(check) {
    check(url, addr)
  }
  addr
}

///|
async fn Client::connect(self : Client, url : @http.Url) -> @stream.Client {
  let secure = url.scheme == "https"
  let tls = if secure {
    if self.tls is None {
      self.tls = Some(@openssl.Context::client())
    }
    self.tls
  } else {
    None
  }
  if tls is Some(ctx) && ctx.protocol == Http3 {
    let addr = resolve(url, self.policy)
    let quic = ctx.connect_quic(self.group, addr, host=url.host)
    return @stream.http3(
      self.group,
      quic,
      limits=self.limits,
      control_timeout_ms=self.connect_ms,
    )
  }
  let socket = if self.policy is None {
    @socket.Tcp::connect_to_host(url.host, port=url.port)
  } else {
    @socket.Tcp::connect(resolve(url, self.policy))
  }
  let transport = tcp(socket)
  errdefer (transport.close)()
  let (version, io) = if tls is Some(ctx) {
    let session = ctx.handshake(transport, host=url.host)
    (session.version, session.io)
  } else {
    (self.cleartext, transport)
  }
  if version == Http2 {
    @stream.http2(self.group, io, limits=self.limits)
  } else {
    @stream.http1(io, version~, limits=self.limits)
  }
}

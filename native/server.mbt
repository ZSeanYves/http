///|
priv enum Socket {
  Tcp(@socket.TcpServer)
  Udp(@socket.UdpServer, @openssl.Context)
}

///|
priv enum State {
  Bound
  Running
  Stopping
  Stopped
}

///|
/// One listening address. A QUIC server context selects UDP. Otherwise the
/// listener uses TCP, with ALPN for TLS and prior-knowledge detection for h2c.
struct Server {
  socket : Socket
  tls : @openssl.Context?
  prior_knowledge : Bool
  mut state : State
  stopped : @async.Cond
  drained : @async.Cond
  mut active : Int32
  permits : @async.Semaphore
  limits : @http.Limits
  handshake_ms : Int32
  request_ms : Int32
  grace_ms : Int32
  on_error : (Error) -> Unit
}

///|
pub async fn Server::listen(
  address : @socket.Addr,
  tls? : @openssl.Context,
  http2_only~ : Bool = false,
  max_connections~ : Int32 = 512,
  limits~ : @http.Limits = @http.defaults,
  handshake_timeout_ms~ : Int32 = 10000,
  request_timeout_ms~ : Int32 = 120000,
  grace_ms~ : Int32 = 5000,
  on_error~ : (Error) -> Unit = _ => (),
) -> Server {
  if max_connections <= 0 ||
    handshake_timeout_ms <= 0 ||
    request_timeout_ms <= 0 ||
    grace_ms < 0 ||
    (tls is Some(ctx) && (!ctx.server || http2_only)) {
    raise @http.Invalid("listener configuration")
  }
  let socket = match tls {
    Some(ctx) if ctx.protocol == Http3 => Udp(@socket.UdpServer(address), ctx)
    _ => Tcp(@socket.TcpServer(address, reuse_addr=true))
  }
  {
    socket,
    tls,
    prior_knowledge: http2_only,
    state: Bound,
    stopped: @async.Cond(),
    drained: @async.Cond(),
    active: 0,
    permits: @async.Semaphore(max_connections),
    limits,
    handshake_ms: handshake_timeout_ms,
    request_ms: request_timeout_ms,
    grace_ms,
    on_error,
  }
}

///|
pub fn Server::address(self : Server) -> @socket.Addr {
  match self.socket {
    Tcp(s) => s.local_addr()
    Udp(s, _) => s.local_addr()
  }
}

///|
fn Server::release(self : Server) -> Unit {
  self.state = Stopped
  match self.socket {
    Tcp(s) => s.close()
    Udp(s, _) => s.close()
  }
}

///|
/// Stop accepting new connections and let in-flight requests finish within
/// the grace period. Await run to observe shutdown completion.
pub fn Server::stop(self : Server) -> Unit {
  match self.state {
    Bound => self.release()
    Running => {
      self.state = Stopping
      self.stopped.broadcast()
    }
    Stopping | Stopped => ()
  }
}

///|
async fn Server::wait_stop(self : Server) -> Unit {
  while self.state is Running {
    self.stopped.wait()
  }
}

///|
async fn detect(sock : @socket.Tcp) -> (@http.Version, Bytes) {
  let mut buf = b""
  while buf.length() < @h2.client_preface.length() {
    guard sock.read() is Some(b) else {
      raise @http.Incomplete("connection preface")
    }
    buf = if buf.is_empty() { b } else { buf + b }
    let n = buf.length().min(@h2.client_preface.length())
    if buf[:n] != @h2.client_preface[:n] {
      return (Http11, buf)
    }
  }
  (Http2, buf)
}

///|
async fn Server::serve_tcp(
  self : Server,
  sock : @socket.Tcp,
  handler : @stream.Handler,
) -> Unit {
  let raw = tcp(sock)
  defer (raw.close)()
  let mut tls : @openssl.Tls? = None
  let (version, io, initial) = match self.tls {
    None if self.prior_knowledge => (@http.Http2, raw, b"")
    None => {
      let (v, initial) = @async.with_timeout(self.handshake_ms, () => {
        detect(sock)
      })
      (v, raw, initial)
    }
    Some(ctx) => {
      let peer = @async.with_timeout(self.handshake_ms, () => ctx.handshake(raw))
      tls = Some(peer)
      (peer.version, peer.io, b"")
    }
  }
  if version == Http2 {
    @stream.serve_http2(
      io,
      handler,
      initial~,
      limits=self.limits,
      frame_timeout_ms=self.handshake_ms,
      request_timeout_ms=self.request_ms,
      shutdown=() => self.wait_stop(),
    )
  } else {
    @stream.serve_http1(
      io,
      handler,
      initial~,
      secure=tls is Some(_),
      limits=self.limits,
      header_timeout_ms=self.handshake_ms,
      request_timeout_ms=self.request_ms,
      shutdown=() => self.wait_stop(),
    )
    if tls is Some(peer) {
      peer.shutdown()
    }
  }
}

///|
async fn Server::accept_loop(
  self : Server,
  group : @async.TaskGroup,
  handler : @stream.Handler,
) -> Unit {
  let accept_one : async () -> async () -> Unit = match self.socket {
    Tcp(listener) =>
      () => {
        let sock = @net.accept(listener, self.on_error)
        async fn() { self.serve_tcp(sock, handler) }
      }
    Udp(socket, ctx) => {
      let listener = ctx.listen_quic(group, socket)
      async fn() {
        let handshake = listener.accept()
        async fn() {
          let quic = @async.with_timeout(self.handshake_ms, handshake)
          @stream.serve_http3(
            quic,
            handler,
            limits=self.limits,
            control_timeout_ms=self.handshake_ms,
            request_timeout_ms=self.request_ms,
            shutdown=() => self.wait_stop(),
          )
        }
      }
    }
  }
  while self.state is Running {
    self.permits.acquire()
    let serve = accept_one()
    self.active += 1
    group.spawn_bg(
      () => {
        defer {
          self.permits.release()
          self.active -= 1
          if self.active == 0 {
            self.drained.broadcast()
          }
        }
        serve() catch {
          e => if self.state is Running { (self.on_error)(e) }
        }
      },
      no_wait=true,
    )
  }
}

///|
pub async fn Server::run(self : Server, handler : @stream.Handler) -> Unit {
  guard self.state is Bound else {
    raise @http.State("listener already started or stopped")
  }
  self.state = Running
  defer self.release()
  @async.with_task_group(group => {
    let accepting = group.spawn(
      () => {
        self.accept_loop(group, req => {
          guard self.state is Running else { return @stream.Reply(503) }
          handler(req) catch {
            e if @async.is_being_cancelled() => raise e
            e => {
              (self.on_error)(e)
              raise e
            }
          }
        })
      },
      no_wait=true,
    )
    self.wait_stop()
    accepting.cancel()
    if self.grace_ms > 0 && self.active > 0 {
      ignore(
        @async.with_timeout_opt(self.grace_ms, () => {
          while self.active > 0 {
            self.drained.wait()
          }
        }),
      )
    }
  })
}

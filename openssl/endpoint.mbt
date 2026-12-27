///|
/// One UDP socket and event pump per listener or outbound connection.
/// Only the pump sends packets. Transport reads and writes never block in C.
priv struct Endpoint {
  root : Handle
  peer : @socket.Addr?
  socket : @socket.UdpServer
  waiters : Map[Int64, Waiter]
  mut next_id : Int64
  output : @async.Cond
  workers : Array[@async.Task[Unit]]
  mut dirty : Bool
  mut received : Bool
  mut closed : Bool
  mut closing : Bool
  mut failure : Error?
}

///|
fn Endpoint::wake(self : Endpoint) -> Unit {
  if self.dirty {
    return
  }
  self.dirty = true
  self.output.signal()
}

///|
fn Endpoint::stop(self : Endpoint) -> Unit {
  if self.closed {
    return
  }
  self.closed = true
  for task in self.workers {
    task.cancel()
  }
  self.workers.clear()
  close(self.root)
  self.notify(all=true)
  self.output.broadcast()
}

///|
fn Endpoint::ensure_open(self : Endpoint) -> Unit raise {
  if self.failure is Some(e) {
    raise e
  }
  if self.closed {
    raise TlsError("QUIC endpoint closed")
  }
}

///|
priv struct Waiter {
  handle : Handle
  events : Int32
  signal : @async.Cond
}

///|
/// Poll only for the direction that blocked, including the associated
/// exception bits. A handshake has no readiness bit and waits on every tick.
fn Endpoint::notify(self : Endpoint, all~ : Bool = false) -> Unit {
  for _, w in self.waiters {
    if all || poll(w.handle, w.events) {
      w.signal.signal()
    }
  }
}

///|
async fn Endpoint::wait(
  self : Endpoint,
  handle : Handle,
  events : Int32,
) -> Unit {
  self.ensure_open()
  let k = self.next_id
  self.next_id += 1
  let signal = @async.Cond()
  self.waiters[k] = { handle, events, signal, }
  defer self.waiters.remove(k)
  signal.wait()
  self.ensure_open()
}

///|
async fn Endpoint::receive(self : Endpoint) -> Unit {
  let mut batch = 0
  while !self.closed {
    let (data, addr) = self.socket.recv(max_len=65535) catch {
      e if self.peer is None && @net.packet_lost(e) => {
        @async.pause()
        continue
      }
      e => raise e
    }
    if self.closed {
      break
    }
    if self.peer is Some(peer) && addr != peer {
      continue
    }
    if data.is_empty() {
      continue
    }
    let ip = address_bytes(addr.ip)
    let port = addr.port.to_int()
    if check(self.root, push_packet(self.root, data, ip, port)) == 0 {
      // Retry exactly once after advancing OpenSSL. Persistent saturation
      // becomes packet loss, recovered by QUIC, without an unbounded queue.
      ignore(check(self.root, tick(self.root)))
      ignore(check(self.root, push_packet(self.root, data, ip, port)))
    }
    if self.dirty {
      self.received = true
    } else {
      // Deliver the first packet immediately. Coalesce subsequent packets
      // already queued before the output worker gets its next turn.
      ignore(check(self.root, tick(self.root)))
      self.notify()
    }
    self.wake()
    // Bound time spent draining a busy UDP socket.
    batch += 1
    if batch == 32 {
      batch = 0
      @async.pause()
    }
  }
}

///|
async fn Endpoint::transmit(self : Endpoint) -> Unit {
  let packet : FixedArray[Byte] = FixedArray::make(65535, 0)
  let address : FixedArray[Byte] = FixedArray::make(19, 0)
  let mut expired = false
  while !self.closed {
    self.dirty = false
    let incoming = self.received
    self.received = false
    ignore(check(self.root, tick(self.root)))
    let mut sent = false
    while !self.closed {
      let n = check(self.root, pop_packet(self.root, packet, address))
      if n == 0 {
        break
      }
      let dest = match self.peer {
        Some(peer) => peer
        None => destination(address)
      }
      self.socket.send(Bytes::from_array(packet[:n]), dest) catch {
        e if self.peer is None && @net.packet_lost(e) => continue
        e => raise e
      }
      sent = true
    }
    if self.closed {
      break
    }
    if sent || expired || incoming {
      self.notify()
    }
    expired = false
    if self.closing && !self.dirty {
      return
    }
    if self.dirty {
      continue
    }
    let delay = check(self.root, timeout(self.root)).max(1)
    expired = @async.with_timeout_opt(delay, () => {
        if !self.dirty && !self.closed {
          self.output.wait()
        }
      })
      is None
  }
}

///|
fn pump(
  group : @async.TaskGroup,
  socket : @socket.UdpServer,
  root : Handle,
  peer? : @socket.Addr,
) -> Endpoint {
  let ep : Endpoint = {
    root,
    socket,
    peer,
    waiters: Map([]),
    next_id: 0,
    output: @async.Cond(),
    workers: [],
    dirty: false,
    received: false,
    closed: false,
    closing: false,
    failure: None,
  }
  let workers = [Endpoint::receive, Endpoint::transmit]
  let mut active = workers.length()
  for run in workers {
    ep.workers.push(
      group.spawn(
        () => {
          defer {
            ep.stop()
            // Cancelling a worker only requests cancellation. Keep the
            // socket registered until the OS has completed both operations.
            active -= 1
            if active == 0 {
              socket.close()
            }
          }
          run(ep) catch {
            e => if !ep.closed { ep.failure = Some(e) }
          }
        },
        no_wait=true,
      ),
    )
  }
  ep
}

///|
async fn Endpoint::authenticate(
  self : Endpoint,
  ctx : Context,
  h : Handle,
) -> Unit {
  for ;; {
    self.ensure_open()
    let state = check(h, handshake(h))
    self.wake()
    if state == 1 {
      break
    }
    if state == 0 {
      raise TlsError("QUIC handshake closed")
    }
    self.wait(h, 0)
  }
  ignore(ctx.negotiated(h))
}

///|
struct Listener {
  ep : Endpoint
  ctx : Context
}

///|
/// Take ownership of the datagram socket. Keep the task group alive while
/// any accepted connections are in use.
pub fn Context::listen_quic(
  self : Context,
  group : @async.TaskGroup,
  socket : @socket.UdpServer,
) -> Listener raise TlsError {
  errdefer socket.close()
  guard self.server && self.protocol == Http3 else {
    raise TlsError("expected a QUIC server context")
  }
  let root = quic(self.provider, b"", false, b"", 0)
  errdefer close(root)
  verify(root)
  { ep: pump(group, socket, root), ctx: self, }
}

///|
pub fn Listener::close(self : Listener) -> Unit {
  self.ep.stop()
}

///|
/// Dispatch the returned handshake to a task before accepting another peer.
/// A slow peer cannot hold up the listener.
pub async fn Listener::accept(self : Listener) -> async () -> @stream.Quic {
  let ep = self.ep
  ep.ensure_open()
  // SSL_POLL_EVENT_IC | SSL_POLL_EVENT_EL
  while check(ep.root, ready(ep.root, true)) == 0 {
    ep.wait(ep.root, 0x102)
  }
  let h = accept(ep.root, true)
  verify(h)
  let mut called = false
  async fn() {
    if called {
      raise TlsError("handshake already used")
    }
    called = true
    errdefer close(h)
    ep.authenticate(self.ctx, h)
    session(ep, h, false)
  }
}

///|
pub async fn Context::connect_quic(
  self : Context,
  group : @async.TaskGroup,
  peer : @socket.Addr,
  host~ : String,
) -> @stream.Quic {
  guard !self.server && self.protocol == Http3 else {
    raise TlsError("expected a QUIC client context")
  }
  let (name, ip) = self.identity(host)
  let root = quic(
    self.provider,
    name,
    ip,
    address_bytes(peer.ip),
    peer.port.to_int(),
  )
  errdefer close(root)
  verify(root)
  let bind = match peer.ip {
    Ipv4(_) => @socket.Addr(@socket.IpAddr::v4(0), 0)
    Ipv6(_, ..) => @socket.Addr(@socket.IpAddr::v6(Bytes::make(16, 0)), 0)
  }
  let socket = @socket.UdpServer(bind)
  let ep = pump(group, socket, root, peer~)
  errdefer ep.stop()
  ep.authenticate(self, root)
  session(ep, root, true)
}

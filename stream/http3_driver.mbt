///|
async fn start_h3(
  group : @async.TaskGroup,
  transport : Quic,
  role : @http.Role,
  limits : @http.Limits,
  control_timeout_ms : Int32,
) -> H3 {
  errdefer (transport.close)(@h3.INTERNAL_ERROR)
  if control_timeout_ms <= 0 {
    raise @http.Invalid("control timeout")
  }
  let conn = @h3.Connection(role, limits~)
  let control = @async.with_timeout(control_timeout_ms, () => {
    let stream = (transport.open_stream)(true)
    errdefer (stream.io.close)()
    (stream.io.write)(conn.control())
    stream
  })
  let driver : H3 = {
    transport,
    conn,
    control,
    control_timeout_ms,
    configured: @async.Cond(),
    limits,
    group,
    idle: @async.Cond(),
    clients: Map([]),
    client: role == Client,
    next_request: 0,
    active: 0,
    remaining: limits.http3_requests,
    uni: 0,
    closed: false,
  }
  // Requests may precede the peer's SETTINGS on another stream. Do not
  // block them, but bound the wait independently of QUIC idle detection.
  group.spawn_bg(
    () => {
      if @async.with_timeout_opt(control_timeout_ms, () => {
          while !driver.closed && !conn.has_settings() {
            driver.configured.wait()
          }
        })
        is None &&
        !conn.has_settings() {
        driver.close(code=@h3.MISSING_SETTINGS)
      }
    },
    no_wait=true,
  )
  driver
}

///|
async fn H3::receive_uni(self : H3, channel : QuicStream) -> Unit {
  defer (channel.io.close)()
  let reader = self.conn.unidirectional(channel.id)
  while (channel.io.read)() is Some(bytes) {
    let previous = self.conn.peer_goaway()
    let configured = self.conn.has_settings()
    reader.receive(bytes)
    if !configured && self.conn.has_settings() {
      self.configured.signal()
    }
    if self.conn.peer_goaway() is Some(first) && previous != Some(first) {
      self.idle.broadcast()
      for ex in self.clients.values().collect() {
        if ex.transport.id >= first {
          ex.error = Some(@h3.StreamError(@h3.REQUEST_REJECTED, "GOAWAY"))
          ex.cancel()
        }
      }
      self.finish_if_idle()
    }
  }
  reader.finish()
}

///|
async fn H3::accept(
  self : H3,
  handler : Handler?,
  timeout : Int32,
  draining~ : Bool = false,
) -> Unit {
  while !self.closed && (draining || handler is None || self.remaining > 0) {
    let channel = (self.transport.accept_stream)() catch {
      _ if draining => return
      e => raise e
    }
    if (channel.id & 2) != 0 {
      // Three critical streams plus a bounded number of peer extensions.
      if self.uni >= 3 && self.uni - 3 >= self.limits.streams {
        (channel.io.close)()
        raise @h3.ConnectionError(
          @h3.EXCESSIVE_LOAD,
          "too many unidirectional streams",
        )
      }
      self.uni += 1
      self.group.spawn_bg(
        () => {
          self.receive_uni(channel) catch {
            @h3.ConnectionError(code, _) => self.close(code~)
            _ => self.close(code=@h3.CLOSED_CRITICAL_STREAM)
          }
        },
        no_wait=true,
      )
    } else {
      guard handler is Some(handle_request) && (channel.id & 3) == 0 else {
        (channel.io.close)()
        raise @h3.ConnectionError(
          @h3.STREAM_CREATION_ERROR,
          "unexpected bidirectional stream",
        )
      }
      if !draining {
        self.remaining -= 1
      }
      if draining || self.active >= self.limits.streams {
        (channel.reset)(@h3.REQUEST_REJECTED)
        (channel.io.close)()
        continue
      }
      let ex = exchange(self, channel)
      self.next_request = self.next_request.max(channel.id + 4)
      self.active += 1
      self.group.spawn_bg(
        () => {
          defer ex.dispose()
          @async.with_timeout(timeout, () => ex.respond(handle_request)) catch {
            e => ex.fail_exchange(e)
          }
        },
        no_wait=true,
      )
    }
  }
}

///|
async fn H3::drive(
  self : H3,
  handler : Handler?,
  timeout : Int32,
  shutdown : (async () -> Unit)?,
) -> Unit {
  if shutdown is Some(wait) {
    @async.any([async fn() { self.accept(handler, timeout) }, wait])
  } else {
    self.accept(handler, timeout)
  }
  if self.closed || handler is None {
    return
  }
  let first = self.next_request.min(0x3ffffffffffffffcL)
  @async.with_timeout(self.control_timeout_ms, () => {
    (self.control.io.write)(self.conn.goaway(first))
  })
  while self.active > 0 && !self.closed {
    self.idle.wait()
  }
  // A transport ACK does not mean the peer application has read the final
  // response. Stay subscribed to connection closure (a stream read alone
  // need not be woken) while rejecting any requests racing with GOAWAY.
  // The listener's grace period bounds this wait during explicit shutdown.
  if !self.closed &&
    @async.with_timeout_opt(timeout, () => {
      self.accept(handler, timeout, draining=true)
    })
    is None &&
    self.transport.drain is Some(drain) {
    @async.with_timeout(timeout, () => drain(@h3.NO_ERROR))
  }
}

///|
async fn H3::run(
  self : H3,
  handler : Handler?,
  timeout : Int32,
  shutdown : (async () -> Unit)?,
) -> Unit {
  defer self.close()
  self.drive(handler, timeout, shutdown) catch {
    @h3.ConnectionError(code, _) => self.close(code~)
    _ => self.close(code=@h3.INTERNAL_ERROR)
  }
}

///|
/// Start a concurrent client on an authenticated h3 transport.
pub async fn http3(
  group : @async.TaskGroup,
  transport : Quic,
  limits~ : @http.Limits = @http.defaults,
  control_timeout_ms~ : Int32 = 15000,
) -> Client {
  let driver = start_h3(group, transport, Client, limits, control_timeout_ms)
  group.spawn_bg(() => driver.run(None, 0, None), no_wait=true)
  {
    version: Http3,
    send_request: (req, body, gate) => driver.request(req, body, gate),
    inspect_status: () => driver.status(),
    shutdown: () => driver.close(),
  }
}

///|
/// Serve an authenticated peer, separating connection errors from per-stream
/// failures. Transport flow control follows the handler's body reads.
pub async fn serve_http3(
  transport : Quic,
  handler : Handler,
  limits~ : @http.Limits = @http.defaults,
  control_timeout_ms~ : Int32 = 15000,
  request_timeout_ms~ : Int32 = 120000,
  shutdown? : async () -> Unit,
) -> Unit {
  @async.with_task_group(group => {
    let driver = start_h3(group, transport, Server, limits, control_timeout_ms)
    driver.run(Some(handler), request_timeout_ms, shutdown)
  })
}

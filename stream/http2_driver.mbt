///|
fn H2::event(self : H2, ev : @h2.Event) -> Unit raise {
  match ev {
    Headers(id, RequestHead(req), end_stream~) => {
      guard self.handler is Some(handler) else {
        raise @http.Invalid("unexpected request")
      }
      // Reset streams no longer count against SETTINGS_MAX_CONCURRENT_STREAMS,
      // but their handler tasks can still be queued until the next yield.
      if self.handlers - self.streams.length() >= 20 {
        raise @h2.ConnectionError(@h2.ENHANCE_YOUR_CALM, "reset backlog")
      }
      let box = inbox(id)
      box.ended = end_stream
      self.streams[id] = box
      self.handlers += 1
      box.task = Some(
        self.group.spawn(
          () => {
            defer {
              self.handlers -= 1
              self.last_activity = @async.now()
            }
            if box.detached {
              return
            }
            @async.with_timeout(self.request_timeout, () => {
              self.check(box)
              self.respond(box, req, handler)
            }) catch {
              e => self.drop_stream(box, e, code=@h2.INTERNAL_ERROR)
            }
          },
          allow_failure=true,
          no_wait=true,
        ),
      )
    }
    Headers(id, head, end_stream~) => {
      guard self.streams.get(id) is Some(box) else { return }
      if box.gate is Some(wait) && head is ResponseHead(response) {
        wait.receive(response.status)
      }
      match head {
        ResponseHead(r) if r.status < 200 => {
          box.hints += 1
          if box.hints > 16 {
            self.drop_stream(box, @http.Limit("informational responses"))
          }
        }
        ResponseHead(r) => box.head = Some(r)
        Trailers(h) => box.trailers = Some(h)
        RequestHead(_) => raise @http.Invalid("unexpected request")
      }
      box.ended = end_stream
      box.ready.broadcast()
    }
    Data(id, data, end_stream~) => {
      guard self.streams.get(id) is Some(box) else { return }
      if !data.is_empty() {
        if box.first is None {
          box.first = Some(data)
        } else if box.more is Some(b) {
          b.write_bytesview(data)
        } else {
          box.more = Some(@buffer.from_bytes(data))
        }
      }
      box.ended = end_stream
      box.ready.broadcast()
    }
    Reset(id, code) =>
      if self.streams.get(id) is Some(box) {
        // RFC 9113 §8.1. A server may stop an upload with NO_ERROR after
        // sending the complete response. Unread bytes remain deliverable.
        if code == 0 && self.handler is None && box.ended {
          box.detach()
        } else {
          self.streams.remove(id)
          box.fail_stream(@h2.StreamError(id, code, "reset"))
        }
        self.credit.broadcast()
        self.admission.signal()
      }
    Goaway(last, code) => {
      self.admission.broadcast()
      if self.handler is None {
        for box in self.streams.values().collect() {
          if box.id > last {
            self.drop_stream(box, @h2.StreamError(box.id, code, "GOAWAY"))
          }
        }
      }
    }
    Settings => {
      self.admission.broadcast()
      self.credit.broadcast()
    }
    Window(_) => self.credit.broadcast()
    PingAck(_) => ()
  }
}

///|
async fn H2::expire_idle(self : H2, timeout : Int32) -> Unit {
  while !self.closed {
    let elapsed = @async.now() - self.last_activity
    if self.handlers != 0 {
      @async.sleep(timeout)
    } else if elapsed >= timeout.to_int64() {
      self.close()
      return
    } else {
      @async.sleep(timeout - elapsed.max(0).to_int())
    }
  }
}

///|
async fn H2::read_loop(self : H2, initial : BytesView) -> Unit {
  let frame_timeout = self.frame_timeout
  let frames = @h2.FrameDecoder()
  let mut preface : BytesView = if self.handler is Some(_) {
    @h2.client_preface[:]
  } else {
    b""
  }
  let mut input = initial
  // Partial bytes never extend the deadline for the preface, a frame, or
  // an entire HEADERS/CONTINUATION sequence. Idle time is separate.
  let mut deadline = @async.now() + frame_timeout.to_int64()
  while !self.closed {
    if input.is_empty() {
      let wait = if deadline != 0 {
        let ms = (deadline - @async.now()).min(frame_timeout.to_int64())
        if ms <= 0 {
          raise @http.Limit("incomplete HTTP/2 frame timed out")
        }
        ms.to_int()
      } else {
        0
      }
      let data = if wait > 0 {
        @async.with_timeout(wait, self.io.read)
      } else {
        (self.io.read)()
      }
      guard data is Some(b) && !b.is_empty() else {
        frames.finish()
        return
      }
      self.last_activity = @async.now()
      input = b[:]
    }
    if !preface.is_empty() {
      let n = preface.length().min(input.length())
      if preface[:n] != input[:n] {
        raise @h2.ConnectionError(@h2.PROTOCOL_ERROR, "invalid client preface")
      }
      preface = preface[n:]
      input = input[n:]
      if input.is_empty() {
        continue
      }
    }
    frames.feed(input)
    input = b""
    while frames.next() is Some(f) {
      let result = self.conn.receive(f)
      if !self.conn.in_headers() {
        deadline = 0
      }
      if result.event is Some(ev) {
        self.event(ev)
      }
      self.write(result.reply)
      if self.closed {
        return
      }
    }
    if deadline == 0 && (frames.partial() || self.conn.in_headers()) {
      deadline = @async.now() + frame_timeout.to_int64()
    }
  }
}

///|
async fn H2::run(self : H2, initial : BytesView) -> Unit {
  defer {
    self.reader = None
    self.close()
  }
  self.read_loop(initial) catch {
    @h2.ConnectionError(code, why) => {
      self.write(self.conn.goaway(code~)) catch {
        _ => ()
      }
      self.shutdown(@h2.ConnectionError(code, why))
    }
    e => self.shutdown(e)
  }
}

///|
/// Start a client driver in group. With cleartext this uses prior knowledge.
pub async fn http2(
  group : @async.TaskGroup,
  io : Duplex,
  limits~ : @http.Limits = @http.defaults,
  frame_timeout_ms~ : Int32 = 15000,
) -> Client {
  if frame_timeout_ms <= 0 {
    raise @http.Invalid("frame timeout")
  }
  let driver = multiplex(group, io, limits, None, 0, frame_timeout_ms)
  driver.write(driver.conn.preface())
  driver.reader = Some(group.spawn(() => driver.run(b""), no_wait=true))
  {
    version: Http2,
    send_request: (req, body, gate) => driver.request(req, body, gate),
    inspect_status: () => {
      if driver.closed {
        Closed
      } else if driver.conn.draining() {
        Draining
      } else if driver.conn.can_open() &&
        driver.streams.length() < limits.streams {
        Available
      } else {
        Busy
      }
    },
    shutdown: () => driver.close(),
  }
}

///|
/// Own the byte stream until disconnection. Every request has an independent
/// handler and deadline. The reader continues to process control frames.
pub async fn serve_http2(
  io : Duplex,
  handler : Handler,
  initial~ : BytesView = b"",
  limits~ : @http.Limits = @http.defaults,
  idle_timeout_ms~ : Int32 = 60000,
  frame_timeout_ms~ : Int32 = 15000,
  request_timeout_ms~ : Int32 = 120000,
  shutdown? : async () -> Unit,
) -> Unit {
  if frame_timeout_ms <= 0 {
    raise @http.Invalid("frame timeout")
  }
  @async.with_task_group(group => {
    let driver = multiplex(
      group,
      io,
      limits,
      Some(handler),
      request_timeout_ms,
      frame_timeout_ms,
    )
    driver.write(driver.conn.preface())
    if idle_timeout_ms > 0 {
      group.spawn_bg(() => driver.expire_idle(idle_timeout_ms), no_wait=true)
    }
    if shutdown is Some(wait) {
      group.spawn_bg(
        () => {
          wait()
          driver.write(driver.conn.goaway())
          if driver.streams.is_empty() {
            driver.close()
          }
        },
        no_wait=true,
      )
    }
    driver.reader = Some(group.spawn(() => driver.run(initial)))
  })
}

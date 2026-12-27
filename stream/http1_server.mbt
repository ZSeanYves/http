///|
async fn Http1::request(self : Http1, scheme : String) -> Incoming? {
  if self.buffered.is_empty() {
    guard (self.io.read)() is Some(bytes) else { return None }
    self.buffered = bytes
  }
  let d = @h1.Decoder::request(limits=self.limits, scheme~)
  guard self.read_event(d) is Request(head, mode) else {
    raise @http.Invalid("expected request")
  }
  let body = self.incoming(d, client=false, reusable=false)
  if mode == NoBody || mode == Fixed(0) {
    ignore(body.read())
  }
  Some({ head, body, })
}

///|
async fn Http1::respond(
  self : Http1,
  req : Incoming,
  handler : Handler,
) -> Bool {
  defer req.body.cancel()
  let head = req.head
  let reply = handle(handler, req, () => {
    (self.io.write)(b"HTTP/1.1 100 Continue\r\n\r\n")
  })
  defer reply.body.cancel()
  let (response, send_body) = response_head(head, reply)
  let keep = self.status == Busy &&
    req.body.finished() &&
    @h1.persistent(head.version, head.headers, NoBody) &&
    !response.headers.has_token("connection", "close") &&
    (
      head.version != Http10 ||
      response.headers.get("content-length") is Some(_) ||
      !send_body
    )
  if !keep {
    response.headers.set("connection", "close")
  } else if head.version == Http10 {
    response.headers.set("connection", "keep-alive")
  }
  let enc = @h1.Encoder::response(response, head.meth)
  if send_body && reply.body.take_small() is Some(bytes) {
    write_fixed(self.io, enc, bytes)
  } else {
    (self.io.write)(enc.head)
    if send_body {
      write_body(self.io, enc, reply.body)
    } else {
      ignore(enc.finish())
    }
  }
  keep && req.body.finished()
}

///|
async fn Http1::serve(
  conn : Http1,
  handler : Handler,
  secure : Bool,
  header_timeout_ms : Int32,
  request_timeout_ms : Int32,
) -> Unit {
  let io = conn.io
  let scheme = if secure { "https" } else { "http" }
  while conn.status == Available {
    let request = @async.with_timeout(header_timeout_ms, () => {
      conn.request(scheme)
    }) catch {
      _ if conn.status == Closed => return
      @http.Invalid(_) | @http.Incomplete(_) | @http.Unsupported(_) => {
        (io.write)(
          b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
        )
        return
      }
      @http.Limit(_) => {
        (io.write)(
          b"HTTP/1.1 413 Content Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
        )
        return
      }
      e => raise e
    }
    guard request is Some(req) && conn.status != Closed else { return }
    conn.status = Busy
    if !@async.with_timeout(request_timeout_ms, () => conn.respond(req, handler)) {
      break
    }
    if conn.status == Busy {
      conn.status = Available
    }
  }
}

///|
/// Serve sequential requests including pipelined input. An unread request
/// body forces connection close after the reply. The caller closes io on
/// return. A shutdown notification interrupts idle reads immediately.
pub async fn serve_http1(
  io : Duplex,
  handler : Handler,
  secure~ : Bool = false,
  initial~ : BytesView = b"",
  limits~ : @http.Limits = @http.defaults,
  header_timeout_ms~ : Int32 = 15000,
  request_timeout_ms~ : Int32 = 120000,
  shutdown? : async () -> Unit,
) -> Unit {
  let conn : Http1 = { io, limits, status: Available, buffered: initial, }
  guard shutdown is Some(wait) else {
    return conn.serve(handler, secure, header_timeout_ms, request_timeout_ms)
  }
  @async.with_task_group(group => {
    group.spawn_bg(
      () => {
        wait()
        if conn.status == Available {
          group.return_immediately()
        } else {
          conn.status = Draining
        }
      },
      no_wait=true,
    )
    conn.serve(handler, secure, header_timeout_ms, request_timeout_ms)
  })
}

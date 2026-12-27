///|
#derive(Eq, Debug)
pub(all) enum Status {
  Available
  Busy
  Draining
  Closed
}

///|
/// A single HTTP connection. The host owns its task group. An application
/// releases a response by reading its body to EOF or calling cancel.
pub struct Client {
  version : @http.Version
  priv send_request : async (@http.Request, Body, ContinueWait?) -> Reply
  priv inspect_status : () -> Status
  priv shutdown : () -> Unit
}

///|
pub fn Client::status(self : Client) -> Status {
  (self.inspect_status)()
}

///|
pub fn Client::close(self : Client) -> Unit {
  (self.shutdown)()
}

///|
/// A multiplexed connection waits for stream capacity. HTTP/1 requires
/// completion of the previous response before submitting another request.
pub async fn Client::send(
  self : Client,
  req : @http.Request,
  body~ : Body = Body::empty(),
) -> Reply {
  errdefer body.cancel()
  match self.status() {
    Available => ()
    Busy if self.version == Http2 || self.version == Http3 => ()
    _ => raise @http.State("connection unavailable")
  }
  if body.length is Some(n) && n < 0 {
    raise @http.Invalid("negative body length")
  }
  let req = { ..req, version: self.version, headers: req.headers.copy(), }
  if req.headers.get("transfer-encoding") is Some(_) {
    raise @http.Invalid("transport owns transfer coding")
  }
  if req.meth == "CONNECT" || req.headers.get("upgrade") is Some(_) {
    raise @http.Unsupported("use codecs for switching protocols")
  }
  let length = req.headers.content_length()
  if body.length is Some(n) {
    if length is Some(m) && n != m {
      raise @http.Invalid("request length mismatch")
    }
    if length is None &&
      (n != 0 || req.meth == "POST" || req.meth == "PUT" || req.meth == "PATCH") {
      req.headers.add("content-length", n.to_string())
    }
  }
  let gate = match expectation(req.headers) {
    Continue => {
      if req.version == Http10 || body.length == Some(0) || length == Some(0) {
        raise @http.Invalid(
          "100-continue requires content and HTTP/1.1 or later",
        )
      }
      Some(ContinueWait::{ ready: @async.Cond(), approved: None, })
    }
    _ => None
  }
  (self.send_request)(req, body, gate)
}

///|
fn response_head(
  req : @http.Request,
  reply : Reply,
) -> (@http.Response, Bool) raise @http.HttpError {
  let res = reply.head
  guard res.status >= 200 else {
    raise @http.Invalid("expected final response")
  }
  let kind = @http.payload(req.meth, res.status)
  if kind == Tunnel {
    raise @http.Unsupported("tunnel")
  }
  let headers = res.headers.copy()
  if headers.get("date") is None {
    headers.add("date", @http.format_date(@async.now() / 1000))
  }
  if headers.get("transfer-encoding") is Some(_) {
    raise @http.Invalid("transport owns transfer coding")
  }
  let length = headers.content_length()
  kind.validate_length(length)
  if kind == Empty || kind == ZeroLength {
    if reply.body.length != Some(0) {
      raise @http.Invalid("unexpected response content")
    }
    if kind == ZeroLength && length is None {
      headers.add("content-length", "0")
    }
  } else if reply.body.length is Some(n) {
    if n < 0 || (kind == Content && length is Some(m) && m != n) {
      raise @http.Invalid("response length mismatch")
    }
    if length is None && (kind == Content || (req.meth == "HEAD" && n > 0)) {
      headers.add("content-length", n.to_string())
    }
  }
  (@http.Response(res.status, headers~, version=req.version), kind == Content)
}

///|
async fn handle(
  handler : Handler,
  request : Incoming,
  inform : async () -> Unit,
) -> Reply {
  let head = request.head
  if head.meth == "CONNECT" {
    return Reply(501)
  }
  match expectation(head.headers) {
    Unsupported => return Reply(417)
    Continue if head.version != Http10 &&
      !request.body.finished() &&
      head.headers.content_length() != Some(0) => inform()
    _ => ()
  }
  handler(request) catch {
    e if @async.is_being_cancelled() => raise e
    @http.Limit(_) => Reply(413)
    @http.Invalid(_) | @http.Incomplete(_) => Reply(400)
    _ => Reply(500)
  }
}

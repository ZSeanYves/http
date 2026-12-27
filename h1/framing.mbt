///|
#derive(Eq, Debug)
pub(all) enum Framing {
  NoBody
  Fixed(Int64)
  Chunked
  UntilClose
  Switch
}

///|
/// An HTTP/1.0 peer must opt in. UntilClose and Switch never return to HTTP.
pub fn persistent(
  version : @http.Version,
  headers : @http.Headers,
  framing : Framing,
) -> Bool {
  framing != UntilClose &&
  framing != Switch &&
  !headers.has_token("connection", "close") &&
  (
    version == Http11 ||
    (version == Http10 && headers.has_token("connection", "keep-alive"))
  )
}

///|
/// RFC 9112 section 6.3. Reject conflicting lengths in all versions, even
/// where the message would normally have no body.
fn framing(
  version : @http.Version,
  headers : @http.Headers,
  response? : @http.Payload,
) -> Framing raise @http.HttpError {
  guard version == Http10 || version == Http11 else {
    raise @http.Invalid("HTTP/1 version")
  }
  let length = headers.content_length()
  if response is Some(kind) {
    kind.validate_length(length)
  }
  let mut chunked = false
  for f in headers.fields() {
    if f.name == "transfer-encoding" {
      if length is Some(_) || version == Http10 || chunked {
        raise @http.Invalid("conflicting transfer framing")
      }
      guard @ascii.decode_lossy(f.value)[:].equal_ignore_ascii_case("chunked") else {
        raise @http.Unsupported("transfer coding")
      }
      chunked = true
    }
  }
  match response {
    Some(Empty) | Some(Tunnel) => {
      if chunked {
        raise @http.Invalid("coding on bodyless message")
      }
      if response == Some(Tunnel) {
        Switch
      } else {
        NoBody
      }
    }
    Some(Metadata) => NoBody
    Some(Content) | Some(ZeroLength) | None =>
      if chunked {
        Chunked
      } else if length is Some(n) {
        Fixed(n)
      } else if response is None {
        NoBody
      } else {
        UntilClose
      }
  }
}

///|
fn check_request(req : @http.Request) -> Framing raise @http.HttpError {
  req.validate()
  let mode = framing(req.version, req.headers)
  if req.meth == "TRACE" && mode != NoBody && mode != Fixed(0) {
    raise @http.Invalid("TRACE body")
  }
  mode
}

///|
fn check_response(
  res : @http.Response,
  meth : String,
  kind : @http.Payload,
) -> Framing raise @http.HttpError {
  if res.status == 101 &&
    (
      res.version != Http11 ||
      !res.headers.has_token("connection", "upgrade") ||
      res.headers.get("upgrade") is None
    ) {
    raise @http.Invalid("invalid switching protocols")
  }
  let mode = framing(res.version, res.headers, response=kind)
  if kind == ZeroLength && meth == "HEAD" {
    NoBody
  } else {
    mode
  }
}

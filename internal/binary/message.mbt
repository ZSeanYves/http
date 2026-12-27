///|
/// Directional message state. A final head changes Awaiting to Content;
/// a trailing section seals the body but a QUIC FIN may arrive later.
#derive(Eq)
pub(all) enum Phase {
  Awaiting
  Content(Int64?)
  Sealed
  Finished
}

///|
pub(all) struct Message {
  phase : Phase
  left : Int64
}

///|
pub fn Message::Message(limit : Int64) -> Message {
  { phase: Awaiting, left: limit, }
}

///|
fn receive_head(
  head : @http.Head,
  response_to : String?,
) -> Phase raise @http.HttpError {
  match (head, response_to) {
    (RequestHead(req), None) => {
      let length = req.headers.content_length()
      if req.meth == "TRACE" {
        if length is Some(n) && n != 0 {
          raise @http.Invalid("TRACE body")
        }
        Content(Some(0))
      } else {
        Content(length)
      }
    }
    (ResponseHead(res), Some(meth)) => {
      let n = res.headers.content_length()
      let kind = @http.payload(meth, res.status)
      kind.validate_length(n)
      match kind {
        Empty if res.status < 200 => Awaiting
        Metadata | Empty | ZeroLength => Content(Some(0))
        Content => Content(n)
        Tunnel => Content(None)
      }
    }
    _ => raise @http.Invalid("unexpected header section")
  }
}

///|
pub fn Message::head(
  self : Message,
  head : @http.Head,
  response_to : String?,
) -> Message raise @http.HttpError {
  let phase = match self.phase {
    Awaiting => receive_head(head, response_to)
    Content(None) | Content(Some(0)) if head is Trailers(_) => Sealed
    _ => raise @http.Invalid("unexpected or premature trailers")
  }
  if phase is Content(Some(n)) && n > self.left {
    raise @http.Limit("body")
  }
  { ..self, phase, }
}

///|
pub fn Message::data(
  self : Message,
  size : Int32,
) -> Message raise @http.HttpError {
  guard self.phase is Content(remaining) else {
    raise @http.Invalid("unexpected DATA")
  }
  let n = size.to_int64()
  if n > self.left {
    raise @http.Limit("body")
  }
  let remaining = match remaining {
    Some(m) if n > m => raise @http.Invalid("excess DATA")
    Some(m) => Some(m - n)
    None => None
  }
  { phase: Content(remaining), left: self.left - n, }
}

///|
pub fn Message::finish(self : Message) -> Message raise @http.HttpError {
  match self.phase {
    Content(None) | Content(Some(0)) | Sealed => { ..self, phase: Finished, }
    _ => raise @http.Invalid("premature or duplicate end")
  }
}

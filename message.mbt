///|
/// Invalid wire data, exhausted resources and local API misuse are distinct.
/// Messages describe the rule, never the contents of a field.
#derive(Eq, Debug)
pub(all) suberror HttpError {
  Invalid(String)
  Incomplete(String)
  Limit(String)
  State(String)
  Unsupported(String)
}

///|
#derive(Eq, Debug)
pub(all) enum Version {
  Http10
  Http11
  Http2
  Http3
}

///|
/// Shared receive budgets. Header limits apply separately to trailers.
/// Streamed bytes count toward the body limit even when never collected.
#derive(Debug)
pub struct Limits {
  line_bytes : Int32
  header_bytes : Int32
  fields : Int32
  body_bytes : Int64
  streams : Int32
  /// Total request streams per HTTP/3 connection in the async drivers.
  /// Some QUIC implementations retain per-stream state until disconnect.
  http3_requests : Int32
}

///|
pub fn Limits::Limits(
  line_bytes~ : Int32 = 8192,
  header_bytes~ : Int32 = 65536,
  fields~ : Int32 = 100,
  body_bytes~ : Int64 = 1073741824L,
  streams~ : Int32 = 100,
  http3_requests~ : Int32 = 4096,
) -> Limits raise HttpError {
  guard line_bytes > 0 &&
    line_bytes <= 16777216 &&
    header_bytes > 0 &&
    header_bytes <= 16777216 &&
    fields > 0 &&
    body_bytes >= 0 &&
    streams > 0 &&
    http3_requests > 0 else {
    raise Invalid("invalid HTTP limits")
  }
  { line_bytes, header_bytes, fields, body_bytes, streams, http3_requests, }
}

///|
pub let defaults : Limits = try! Limits()

///|
/// Request metadata. The Host field carries the authority for all versions.
/// The target is in wire form and does not include a fragment.
pub(all) struct Request {
  meth : String
  target : String
  headers : Headers
  scheme : String
  version : Version
}

///|
/// Build a request head. Framing and authority are checked by the selected codec.
pub fn Request::Request(
  meth : String,
  target : String,
  headers~ : Headers = Headers(),
  scheme~ : String = "http",
  version~ : Version = Http11,
) -> Request {
  { meth, target, headers, scheme, version, }
}

///|
pub(all) struct Response {
  status : Int32
  headers : Headers
  version : Version
}

///|
pub fn Response::Response(
  status : Int32,
  headers~ : Headers = Headers(),
  version~ : Version = Http11,
) -> Response {
  { status, headers, version, }
}

///|
/// Distinguish metadata lengths (HEAD and 304) from message lengths.
#derive(Eq, Debug)
pub(all) enum Payload {
  Content
  Metadata
  // 205 still follows normal message framing, but cannot carry content.
  ZeroLength
  Empty
  Tunnel
}

///|
pub fn payload(meth : String, status : Int32) -> Payload raise HttpError {
  guard status >= 100 && status <= 599 else { raise Invalid("status") }
  if status == 101 || (meth == "CONNECT" && status >= 200 && status < 300) {
    Tunnel
  } else if status < 200 || status == 204 {
    Empty
  } else if status == 205 {
    ZeroLength
  } else if meth == "HEAD" || status == 304 {
    Metadata
  } else {
    Content
  }
}

///|
/// Validate a parsed Content-Length before selecting wire framing.
pub fn Payload::validate_length(
  self : Payload,
  length : Int64?,
) -> Unit raise HttpError {
  guard length is Some(n) else { return }
  if n < 0 || self == Empty || self == Tunnel || (self == ZeroLength && n != 0) {
    raise Invalid("forbidden response length")
  }
}

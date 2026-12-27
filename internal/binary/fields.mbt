///|
fn validate_field(
  f : @http.Field,
  request : Bool,
) -> Unit raise @http.HttpError {
  match f.name {
    "connection"
    | "transfer-encoding"
    | "upgrade"
    | "keep-alive"
    | "proxy-connection" => raise @http.Invalid("connection-specific header")
    "te" =>
      if !request ||
        !@ascii.decode_lossy(f.value)[:].equal_ignore_ascii_case("trailers") {
        raise @http.Invalid("TE must be trailers")
      }
    _ => ()
  }
}

///|
fn ascii(v : Bytes) -> String raise @http.HttpError {
  @ascii.decode(v) catch {
    _ => raise @http.Invalid("non-ASCII field")
  }
}

///|
fn request_fields(
  req : @http.Request,
  fields : Array[@pack.Field],
) -> Unit raise @http.HttpError {
  req.validate()
  guard req.headers.get("host") is Some(authority) else {
    raise @http.Invalid("missing authority")
  }
  fields.push(@pack.Field(b":method", @ascii.encode(req.meth)))
  if req.meth != "CONNECT" {
    guard req.scheme == "http" || req.scheme == "https" else {
      raise @http.Invalid("scheme")
    }
    guard req.target.has_prefix("/") || req.target == "*" else {
      raise @http.Invalid("path")
    }
    fields.push(@pack.Field(b":scheme", @ascii.encode(req.scheme)))
    fields.push(@pack.Field(b":path", @ascii.encode(req.target)))
  }
  fields.push(@pack.Field(b":authority", authority))
}

///|
pub fn encode(
  head : @http.Head,
  max_size : Int64,
) -> Array[@pack.Field] raise @http.HttpError {
  let fields = []
  let headers = match head {
    RequestHead(req) => {
      request_fields(req, fields)
      req.headers
    }
    ResponseHead(res) => {
      if res.status < 100 || res.status > 599 || res.status == 101 {
        raise @http.Invalid("status")
      }
      fields.push(
        @pack.Field(b":status", @ascii.encode(res.status.to_string())),
      )
      res.headers
    }
    Trailers(h) => {
      h.validate_trailers()
      h
    }
  }
  for f in headers.fields() {
    if head is RequestHead(_) && f.name == "host" {
      continue
    }
    validate_field(f, head is RequestHead(_))
    fields.push(
      @pack.Field(@ascii.encode(f.name), f.value, sensitive=f.sensitive),
    )
  }
  let mut left = max_size
  for f in fields {
    left -= (f.name.length() + f.value.length() + 32).to_int64()
    if left < 0 {
      raise @http.Limit("outbound field section")
    }
  }
  fields
}

///|
pub fn decode(
  fields : ArrayView[@pack.Field],
  version : @http.Version,
) -> @http.Head raise @http.HttpError {
  let headers = @http.Headers()
  let mut meth = None
  let mut path = None
  let mut scheme = None
  let mut authority = None
  let mut status = None
  let mut host : Bytes? = None
  let mut cookies = 0
  for f in fields {
    if f.name.has_prefix(b":") {
      if headers.length() != 0 {
        raise @http.Invalid("late pseudo-header")
      }
      match f.name {
        b":method" if meth is None => meth = Some(ascii(f.value))
        b":scheme" if scheme is None => scheme = Some(ascii(f.value))
        b":path" if path is None => path = Some(ascii(f.value))
        b":authority" if authority is None => authority = Some(f.value)
        b":status" if status is None => {
          guard f.value.length() == 3 else {
            raise @http.Invalid("status width")
          }
          let mut value = 0
          for b in f.value {
            guard b >= 48 && b <= 57 else {
              raise @http.Invalid("status syntax")
            }
            value = value * 10 + b.to_int() - 48
          }
          if value < 100 || value > 599 || value == 101 {
            raise @http.Invalid("status")
          }
          status = Some(value)
        }
        _ => raise @http.Invalid("duplicate or unknown pseudo-header")
      }
    } else {
      let name = ascii(f.name)
      let field = @http.Field(name, f.value, sensitive=f.sensitive)
      if field.name != name {
        raise @http.Invalid("uppercase field name")
      }
      validate_field(field, meth is Some(_))
      if name == "host" {
        if host is Some(_) {
          raise @http.Invalid("duplicate host")
        }
        host = Some(f.value)
      } else if name == "cookie" {
        cookies += 1
      }
      headers.append(field)
    }
  }
  if meth is Some(verb) {
    if status is Some(_) {
      raise @http.Invalid("status on request")
    }
    // RFC 9113 §8.2.3 and RFC 9114 §4.2.1 allow compressed Cookie
    // fragments. Generic handlers must receive a single octet string.
    if cookies > 1 {
      let joined = @buffer.Buffer()
      for i, value in headers.all("cookie") {
        if i != 0 {
          joined.write_bytesview(b"; ")
        }
        joined.write_bytesview(value)
      }
      headers.remove("cookie")
      headers.append(@http.Field("cookie", joined.to_bytes()))
    }
    if authority is Some(a) {
      if host is Some(b) {
        guard ascii(a)[:].equal_ignore_ascii_case(ascii(b)) else {
          raise @http.Invalid("host mismatch")
        }
      } else {
        headers.append(@http.Field("host", a))
      }
    }
    let req = if verb == "CONNECT" {
      guard path is None && scheme is None && authority is Some(a) else {
        raise @http.Invalid("CONNECT fields")
      }
      @http.Request(verb, ascii(a), headers~, version~, scheme="")
    } else {
      guard scheme is Some(proto) &&
        (proto == "http" || proto == "https") &&
        path is Some(target) else {
        raise @http.Invalid("missing path or scheme")
      }
      @http.Request(verb, target, scheme=proto, headers~, version~)
    }
    req.validate()
    RequestHead(req)
  } else {
    if path is Some(_) || scheme is Some(_) || authority is Some(_) {
      raise @http.Invalid("request pseudo-header")
    }
    if status is Some(code) {
      ResponseHead(@http.Response(code, headers~, version~))
    } else {
      headers.validate_trailers()
      Trailers(headers)
    }
  }
}

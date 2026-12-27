///|
#derive(Debug)
pub(all) suberror TlsError {
  TlsError(String)
}

///|
/// Auto advertises h2 followed by http/1.1. Explicit Http2 and Http3
/// require a matching ALPN selection. Http3 selects QUIC rather than TCP.
#derive(Eq, Debug)
pub(all) enum Protocol {
  Auto
  Http11
  Http2
  Http3
}

///|
pub struct Context {
  protocol : Protocol
  server : Bool
  priv provider : Provider
}

///|
fn c_string(s : String) -> Bytes raise TlsError {
  if s.contains("\u0000") {
    raise TlsError("embedded NUL")
  }
  @utf8.encode(s) + b"\x00"
}

///|
fn context(
  server : Bool,
  protocol : Protocol,
  cert : String,
  key : String,
  ca : String,
  crl_file : String?,
  staple : Bytes?,
  require_ocsp : Bool,
) -> Context raise TlsError {
  if cert.is_empty() != key.is_empty() || (server && key.is_empty()) {
    raise TlsError("expected certificate chain and key")
  }
  if crl_file is Some(path) && (path.is_empty() || (server && ca.is_empty())) {
    raise TlsError("CRL checking requires a path and peer verification")
  }
  if staple is Some(b) && (b.is_empty() || b.length() > 1048576) {
    raise TlsError("OCSP staple must contain 1 to 1048576 bytes")
  }
  let proto = match protocol {
    Auto => 0
    Http11 => 1
    Http2 => 2
    Http3 => 3
  }
  let p = provider(
    server,
    proto,
    c_string(cert),
    c_string(key),
    c_string(ca),
    c_string(crl_file.unwrap_or("")),
    staple.unwrap_or(b""),
    require_ocsp,
  )
  let err = provider_error(p)
  if !err.is_empty() {
    raise TlsError(@utf8.decode_lossy(err))
  }
  { protocol, server, provider: p, }
}

///|
/// Always verifies the peer and host. Paths refer to PEM files. A custom
/// CA bundle replaces OpenSSL's default trust paths.
/// A CRL file enables whole-chain checks. With require_ocsp, handshakes
/// require a signed, current GOOD response for the verified leaf.
pub fn Context::client(
  protocol~ : Protocol = Auto,
  ca_file~ : String = "",
  cert_file~ : String = "",
  key_file~ : String = "",
  crl_file? : String,
  require_ocsp~ : Bool = false,
) -> Context raise TlsError {
  context(
    false,
    protocol,
    cert_file,
    key_file,
    ca_file,
    crl_file,
    None,
    require_ocsp,
  )
}

///|
/// Supply a client CA to require mutual TLS.
/// A PEM CRL file checks the whole client chain. Supply an OCSP response
/// in DER format for stapling to clients that request certificate status.
pub fn Context::server(
  cert_file~ : String,
  key_file~ : String,
  protocol~ : Protocol = Auto,
  client_ca~ : String = "",
  crl_file? : String,
  ocsp_staple? : Bytes,
) -> Context raise TlsError {
  context(
    true, protocol, cert_file, key_file, client_ca, crl_file, ocsp_staple, false,
  )
}

///|
fn Context::identity(
  self : Context,
  host : String,
) -> (Bytes, Bool) raise TlsError {
  if self.server {
    return (b"", false)
  }
  if host.is_empty() || host.has_prefix(".") || host.contains("%") {
    raise TlsError("invalid peer name")
  }
  let ip = try {
    ignore(@socket.IpAddr(host))
    true
  } catch {
    _ => false
  }
  if !ip &&
    !host
    .iter()
    .all(c => {
      match c {
        'A'..<='Z' | 'a'..<='z' | '0'..<='9' | '.' | '-' | '_' => true
        _ => false
      }
    }) {
    raise TlsError("expected ASCII DNS name or IP")
  }
  (c_string(host), ip)
}

///|
fn check(h : Handle, status : Int32) -> Int32 raise TlsError {
  if status == -1 {
    let err = problem(h)
    raise TlsError(
      if err.is_empty() {
        "closed handle"
      } else {
        @utf8.decode_lossy(err)
      },
    )
  }
  status
}

///|
fn verify(h : Handle) -> Unit raise TlsError {
  let err = problem(h)
  if !err.is_empty() {
    raise TlsError(@utf8.decode_lossy(err))
  }
}

///|
fn Context::negotiated(
  self : Context,
  h : Handle,
) -> @http.Version raise TlsError {
  match (self.protocol, selected(h)) {
    (Http11, 1) | (Auto, 1) => Http11
    (Http2, 2) | (Auto, 2) => Http2
    (Http3, 3) => Http3
    _ => raise TlsError("ALPN mismatch")
  }
}

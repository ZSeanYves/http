///|
#derive(Eq, Debug)
pub(all) enum Role {
  Client
  Server
}

///|
/// A metadata section on one side of an HTTP stream.
pub(all) enum Head {
  RequestHead(Request)
  ResponseHead(Response)
  Trailers(Headers)
}

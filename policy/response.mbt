///|
/// A collected representation at the final URL, including response trailers.
pub(all) struct Response {
  url : @http.Url
  head : @http.Response
  data : Bytes
  trailers : @http.Headers
}

///|
fn Response::copy(self : Response) -> Response {
  {
    ..self,
    head: { ..self.head, headers: self.head.headers.copy(), },
    trailers: self.trailers.copy(),
  }
}

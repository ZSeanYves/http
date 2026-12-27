///|
priv enum Expectation {
  Absent
  Continue
  Unsupported
}

///|
/// RFC 9110 section 10.1.1. Skip empty list members. The server
/// ignores 100-continue on HTTP/1.0 requests.
fn expectation(headers : @http.Headers) -> Expectation {
  let mut result = Absent
  for field in headers.fields() {
    if field.name == "expect" {
      for item in @ascii.decode_lossy(field.value).split(",") {
        let value = item.trim(chars=" \t")
        if value.is_empty() {
          continue
        }
        if !value.equal_ignore_ascii_case("100-continue") {
          return Unsupported
        }
        result = Continue
      }
    }
  }
  result
}

///|
/// Allocated only when the caller asks to wait for an interim response.
/// The reader can run before the producer has started, so remember the
/// decision even if nobody was waiting when the response arrived.
priv struct ContinueWait {
  ready : @async.Cond
  mut approved : Bool?
}

///|
fn ContinueWait::receive(self : ContinueWait, status : Int32) -> Unit {
  if status == 100 || status >= 200 {
    self.approved = Some(status == 100)
    self.ready.signal()
  }
}

///|
async fn ContinueWait::proceed(self : ContinueWait) -> Bool {
  if self.approved is None {
    // Intermediaries need not forward an interim response.
    ignore(
      @async.with_timeout_opt(1000, () => {
        while self.approved is None {
          self.ready.wait()
        }
      }),
    )
  }
  self.approved.unwrap_or(true)
}

///|
fn check_text(s : String) -> Unit raise @http.HttpError {
  if s.length() > 8192 {
    raise @http.Limit("authentication parameter")
  }
  for c in s {
    if c < ' ' || c == '\u007f' {
      raise @http.Invalid("authentication control character")
    }
  }
}

///|
/// Construct an Authorization field using UTF-8 credentials. Send credentials
/// only over an authenticated secure transport to the intended origin.
pub fn basic(
  username : String,
  password : String,
) -> @http.Field raise @http.HttpError {
  check_text(username)
  check_text(password)
  if username.contains(":") {
    raise @http.Invalid("colon in username")
  }
  let token = @base64.encode(@utf8.encode(username + ":" + password))
  @http.Field("authorization", @utf8.encode("Basic " + token))
}

///|
/// RFC 6750 bearer credentials use token68 syntax.
pub fn bearer(token : String) -> @http.Field raise @http.HttpError {
  guard !token.is_empty() && token.length() <= 8192 && token[0] != '=' else {
    raise @http.Invalid("bearer token")
  }
  let mut padding = false
  for c in token {
    match c {
      '=' => padding = true
      '0'..<='9'
      | 'a'..<='z'
      | 'A'..<='Z'
      | '-'
      | '.'
      | '_'
      | '~'
      | '+'
      | '/' if !padding => ()
      _ => raise @http.Invalid("bearer token")
    }
  }
  @http.Field("authorization", @utf8.encode("Bearer " + token))
}

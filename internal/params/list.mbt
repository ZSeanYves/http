///|
fn skip_ows(s : StringView, offset : Int32) -> Int32 {
  let mut i = offset
  while i < s.length() && (s[i] == ' ' || s[i] == '\t') {
    i += 1
  }
  i
}

///|
fn token(
  s : StringView,
  offset : Int32,
) -> (String, Int32) raise @http.HttpError {
  let mut i = offset
  while i < s.length() &&
        s[i].to_int() <= 127 &&
        @http.is_token_byte(s[i].to_int().to_byte()) {
    i += 1
  }
  guard i > offset else { raise @http.Invalid("expected token") }
  (s[offset:i].to_owned(), i)
}

///|
fn quoted(
  s : StringView,
  offset : Int32,
) -> (String, Int32) raise @http.HttpError {
  let value = StringBuilder()
  let mut i = offset + 1
  let mut start = i
  while i < s.length() {
    if s[i] == '"' {
      value.write_stringview(s[start:i])
      return (value.to_string(), i + 1)
    }
    if s[i] == '\\' {
      value.write_stringview(s[start:i])
      i += 1
      if i == s.length() {
        break
      }
      start = i
    }
    if (s[i] < ' ' && s[i] != '\t') || s[i].to_int() == 127 {
      raise @http.Invalid("quoted control")
    }
    i += 1
  }
  raise @http.Invalid("unterminated quoted string")
}

///|
/// Comma-delimited directives with optional token or quoted-string values.
/// Keep duplicates so each field can apply its own conflict rules.
pub fn parse(s : StringView) -> Array[(String, String?)] raise @http.HttpError {
  let result = []
  let mut i = skip_ows(s, 0)
  while i < s.length() {
    if s[i] == ',' {
      i = skip_ows(s, i + 1)
      continue
    }
    let (key, end) = token(s, i)
    i = skip_ows(s, end)
    let mut arg = None
    if i < s.length() && s[i] == '=' {
      i = skip_ows(s, i + 1)
      let (v, next) = if i < s.length() && s[i] == '"' {
        quoted(s, i)
      } else {
        token(s, i)
      }
      i = skip_ows(s, next)
      arg = Some(v)
    }
    if i < s.length() && s[i] != ',' {
      raise @http.Invalid("expected comma")
    }
    result.push((key.to_lower(), arg))
  }
  result
}

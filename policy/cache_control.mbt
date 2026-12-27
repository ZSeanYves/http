///|
priv struct Directives {
  mut no_store : Bool
  mut validate : Bool
  mut only_cached : Bool
  mut must_validate : Bool
  mut max_age : Int64?
  mut min_fresh : Int64
  mut stale_if_error : Int64?
}

///|
fn directives(h : @http.Headers) -> Directives {
  let d : Directives = {
    no_store: false,
    validate: false,
    only_cached: false,
    must_validate: false,
    max_age: None,
    min_fresh: 0,
    stale_if_error: None,
  }
  for raw in h.all("cache-control") {
    let values = @params.parse(@ascii.decode_lossy(raw)) catch {
      _ => {
        d.no_store = true
        continue
      }
    }
    for (key, value) in values {
      match key {
        "no-store" => d.no_store = true
        "no-cache" => d.validate = true
        "only-if-cached" => d.only_cached = true
        "must-revalidate" => d.must_validate = true
        "max-age" | "min-fresh" | "stale-if-error" => {
          guard value is Some(v) && seconds(v) is Some(n) else {
            d.validate = true
            continue
          }
          if key == "max-age" {
            if d.max_age is Some(_) {
              d.validate = true
            }
            d.max_age = Some(n)
          } else if key == "min-fresh" {
            d.min_fresh = d.min_fresh.max(n)
          } else {
            d.stale_if_error = Some(n.min(d.stale_if_error.unwrap_or(n)))
          }
        }
        _ => ()
      }
    }
  }
  d
}

///|
fn cacheable_request(headers : @http.Headers) -> Bool {
  for f in headers.fields() {
    if f.sensitive || f.name.has_prefix("if-") || f.name == "range" {
      return false
    }
  }
  true
}

///|
fn end_to_end(h : @http.Headers) -> @http.Headers {
  let copy = @http.Headers()
  for f in h.fields() {
    match f.name {
      "connection"
      | "keep-alive"
      | "proxy-connection"
      | "proxy-authenticate"
      | "proxy-authorization"
      | "te"
      | "trailer"
      | "transfer-encoding"
      | "upgrade" => continue
      _ => if !h.has_token("connection", f.name) { copy.append(f) }
    }
  }
  copy
}

///|
fn delta(a : Int64, b : Int64) -> Int64 {
  (a.max(0).min(253402300799L) - b.max(-11644473600L).min(253402300799L)).max(0)
}

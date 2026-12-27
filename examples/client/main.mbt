///|
/// Pass a URL, an optional CA file and optionally h3.
fn main {
  let args = @env.args()
  guard args is ([_, _] | [_, _, _] | [_, _, _, "h3"]) else {
    fail("usage: client <URL> [CA.pem [h3]]")
  }
  @async.with_task_group(group => {
    let tls = if args.get(2) is Some(ca_file) {
      Some(
        @openssl.Context::client(
          ca_file~,
          protocol=if args.get(3) == Some("h3") { Http3 } else { Auto },
        ),
      )
    } else {
      None
    }
    let client = @native.Client(group, tls?)
    defer client.close()
    let response = client.fetch("GET", args[1])
    let version = match response.head.version {
      Http10 => "HTTP/1.0"
      Http11 => "HTTP/1.1"
      Http2 => "HTTP/2"
      Http3 => "HTTP/3"
    }
    println(
      "\{version} \{response.head.status} \{response.data.length()} bytes",
    )
  })
}

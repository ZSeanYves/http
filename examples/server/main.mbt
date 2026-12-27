///|
/// Run with an address, optionally followed by certificate, key and h3.
fn main {
  let args = @env.args()
  guard args is ([_, _] | [_, _, "h2c"] | [_, _, _, _] | [_, _, _, _, "h3"]) else {
    fail("usage: server <IP:port> [h2c | cert.pem key.pem [h3]]")
  }
  let address = @socket.Addr::parse(args[1])
  let tls = if args.length() >= 4 {
    Some(
      @openssl.Context::server(
        cert_file=args[2],
        key_file=args[3],
        protocol=if args.get(4) == Some("h3") { Http3 } else { Auto },
      ),
    )
  } else {
    None
  }
  let server = @native.Server::listen(
    address,
    tls?,
    http2_only=args.get(2) == Some("h2c"),
  )
  defer server.stop()
  println("Listening on \{server.address()}")
  server.run(req => {
    let data = req.body.collect()
    match req.head.target {
      "/echo" => @stream.Reply(200, data~)
      _ => @stream.Reply(200, data=b"hello from MoonBit\n")
    }
  })
}

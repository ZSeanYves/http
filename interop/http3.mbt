///|
async fn check_h3(cert_file : String, key_file : String) -> Unit {
  let srv = @openssl.Context::server(cert_file~, key_file~, protocol=Http3)
  let client = @openssl.Context::client(ca_file=cert_file, protocol=Http3)
  @async.with_task_group(g => {
    let udp = @socket.UdpServer(@socket.Addr::parse("127.0.0.1:0"))
    let listener = srv.listen_quic(g, udp)
    defer listener.close()
    let size = 1200000
    g.spawn_bg(
      () => {
        for _ in 0..<2 {
          let connect = listener.accept()
          g.spawn_bg(
            () => {
              let peer = connect()
              @stream.serve_http3(peer, req => {
                if req.head.target == "/slow" {
                  return @stream.Reply(200, data=Bytes::make(size, b's'))
                }
                let received = req.body.collect()
                @stream.Reply(200, data=received)
              })
            },
            no_wait=true,
          )
        }
      },
      no_wait=true,
    )
    async fn exchange(tag : Byte) -> Unit {
      let raw = client.connect_quic(g, udp.local_addr(), host="localhost")
      let conn = @stream.http3(g, raw)
      defer conn.close()
      let origin = @http.Url::parse("https://localhost/")
      let slow = conn.send(origin.resolve("/slow").request("GET"))
      async fn post() -> Unit {
        let payload = Bytes::make(size, tag)
        let response = conn.send(
          origin.request("POST"),
          body=@stream.Body::bytes(payload),
        )
        assert_eq(response.head.status, 200)
        let received = response.body.collect()
        assert_eq(received.length(), size)
        assert_true(received == payload)
      }
      ignore(@async.all([post, post, post]))
      slow.body.cancel()
      let reply = conn.send(origin.request("GET"))
      assert_eq(reply.body.collect(), b"")
    }
    ignore(
      @async.all([async fn() { exchange(b'a') }, async fn() { exchange(b'b') }]),
    )
  })
  println("HTTP/3 concurrent reuse, stalled readers and cancellation passed")
}

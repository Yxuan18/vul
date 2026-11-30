# Evidence

## `r15-login-dos.pcap`

One capture, three TLS connections, in the order section 5.2 of the advisory
describes them: `GetDeviceSettings`, `Login` with all fields, `Login` with an
empty body. The first two are controls and are in the file on purpose — a capture
showing only the crash would not establish that the channel worked.

Taken on the host loopback against the published port of a lab container, so the
device address in the capture is `127.0.0.1` and the port is the ephemeral
published one. The device is reached on 443 in reality; the request bytes are
identical.

## `r15-login-dos.keylog`

The client-side `SSLKEYLOGFILE` written during that run. `httpd` negotiates
TLS 1.3, so without this file the request bodies in the capture are ciphertext.
It holds the session secrets for these three connections and nothing else.

Reading the capture back:

```sh
tshark -r r15-login-dos.pcap -o tls.keylog_file:r15-login-dos.keylog \
       -Y http.request -T fields -e tcp.stream -e http.request.uri -e http.request.line
```

Three rows. The third is the exploit: `Content-Length: 300` and a body with no
fields. None of the three carries a `Cookie` or an `API-AUTH` header.

## `r15-login-dos.txt`

The decrypted transcript produced by `tshark -q -z follow,tls,ascii,<stream>` for
each stream in the capture, concatenated. Present so the evidence can be read
without a packet tool, and so a reader can see the crash's shape: the third
request has a request line and a body, and no response follows it.

## What the capture cannot show

The daemon's death is not visible on the wire. A peer sees a closed connection,
which is indistinguishable from a slow server or a dropped packet. That is why the
advisory's crash oracle is process liveness, and why the capture is evidence of
*what was sent* rather than evidence of the crash. The liveness measurements are in
the advisory's tables, and `poc/poc_login_dos.py --liveness <cmd>` reproduces them.

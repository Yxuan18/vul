#!/usr/bin/env python3
"""A sink that accepts mail and never delivers it.

This exists to make `poc.py`'s INCONCLUSIVE path testable against the real
failure rather than a mock. The failure it reproduces is the one this lab
actually hit: the MTA answers `250 Ok: queued as ...` for both invitations,
the queue never drains, and every check that depends on reading the message
back cannot run.

It does not implement any part of Zimbra. It is a test fixture, lives beside the
PoC rather than in the image, and is never part of the reproduction.

    python3 tests/smtp_sink.py 2526          # listen on 127.0.0.1:2526
    python3 poc/poc.py -u http://127.0.0.1:<8080> --smtp-port 2526

Expected: exit 2, HEADLINE: INCONCLUSIVE, and the delivery row naming the
timeout. Exit 1 here would be the defect this fixture was written to catch.
"""
from __future__ import annotations

import socket
import sys
import threading

HOST = "127.0.0.1"


def handle(conn):
    """Speak just enough SMTP that a client believes the mail was accepted."""
    f = conn.makefile("rwb")
    def say(line):
        f.write(line.encode() + b"\r\n")
        f.flush()
    try:
        say("220 sink.invalid ESMTP accept-and-drop")
        while True:
            line = f.readline()
            if not line:
                return
            verb = line.strip().split(b" ", 1)[0].upper()
            if verb in (b"EHLO", b"HELO"):
                say("250 sink.invalid")
            elif verb == b"MAIL":
                say("250 2.1.0 Ok")
            elif verb == b"RCPT":
                say("250 2.1.5 Ok")
            elif verb == b"DATA":
                say("354 End data with <CR><LF>.<CR><LF>")
                while True:
                    body = f.readline()
                    if not body or body.strip() == b".":
                        break
                # Accepted and discarded. No queue, no delivery, no bounce.
                say("250 2.0.0 Ok: queued as SINK0001")
            elif verb == b"RSET":
                say("250 2.0.0 Ok")
            elif verb == b"QUIT":
                say("221 2.0.0 Bye")
                return
            else:
                say("250 2.0.0 Ok")
    except Exception:
        pass
    finally:
        try:
            conn.close()
        except Exception:
            pass


def main():
    if len(sys.argv) != 2:
        print("usage: smtp_sink.py <port>", file=sys.stderr)
        return 2
    port = int(sys.argv[1])
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, port))
    srv.listen(8)
    print("sink listening on %s:%d (accepts, never delivers)" % (HOST, port),
          flush=True)
    try:
        while True:
            conn, _ = srv.accept()
            threading.Thread(target=handle, args=(conn,), daemon=True).start()
    except KeyboardInterrupt:
        return 0
    finally:
        srv.close()


if __name__ == "__main__":
    sys.exit(main())

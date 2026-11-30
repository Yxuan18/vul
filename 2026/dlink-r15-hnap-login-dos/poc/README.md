# Proof of concept

One script, standard library only.

## `poc_login_dos.py`

Sends three requests to `POST /DHMAPI/` over TLS and reports liveness after each:
two controls, then the exploit.

```sh
./poc_login_dos.py --port 443 --liveness 'curl -sk -o /dev/null -m 3 https://<device>/'
```

The `--liveness` command must exit 0 while the daemon is up. It is not optional in
any meaningful sense: a HTTP status cannot tell a crashed server from a slow one,
and the exploit step is defined by the absence of a response. Without the flag the
script still runs, but it says in its output that it cannot attribute the result,
and exits 3 rather than guessing.

Against a lab container, the container runtime is the natural liveness oracle:

```sh
./poc_login_dos.py --port <published-443> \
    --liveness 'docker exec <container> sh -c "ps|grep bin/httpd|grep -v grep"'
```

## What it does not do

It does not restart anything, does not wait for recovery, and does not loop. A
restart loop turns one measurement into a rate, which is a different experiment;
that one was run separately and its result is in the advisory (8/8), not in this
script.

It does not verify the TLS certificate — the device ships a self-signed one and
the point here is the request, not the transport identity.

## Scope

Written for a device you own or a lab copy of the firmware. It sends three
requests to one host and port and stops.

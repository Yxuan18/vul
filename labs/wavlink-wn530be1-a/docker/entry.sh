#!/bin/sh
# Boot the vendor userland in the order /etc/init.d would, adjusted for a
# container: no network reconfiguration, no kmodloader, no mtd.
#
# Order matters and is the vendor's: mu first (state daemon), then ioos (needs
# mu's IPC), then lighttpd (proxies to ioos). Starting lighttpd first gives a
# server that answers and a back-end that is not listening yet, which reads as
# "the CVE does not reproduce".

set -u

mkdir -p /tmp/run /tmp/log /tmp/lock /tmp/state /tmp/tmp /tmp/ioos /tmp/fwdir \
         /tmp/winstar /tmp/.uci /var/log/lighttpd /var/run /var/lock

# The vendor userland's `ifconfig lo up` blocks in a container: it opens a
# netlink socket the default capability set does not grant. Loopback is already
# up in a container, so the call is simply omitted rather than worked around.

# mu: the state/IPC daemon. ioos talks to it over /tmp/ipc_path_mu. It logs
# ioctl/mtd failures without a real MT76 radio; those are expected and are not
# on the path to either CVE.
/bin/mu >/tmp/mu.log 2>&1 &

# ioos: the CSP/API back-end. Listens on 81, bound to 127.0.0.1, reached only
# through lighttpd's mod_proxy. This is where CVE-2026-120198 and
# CVE-2026-113802 live.
#
# ioos initialises its UCI state before binding, and if that takes longer than
# the front-end is willing to wait it exits and leaves a zombie: the process
# entry survives, port 81 never appears, and lighttpd answers 503 while looking
# perfectly healthy. Restart it until the listener is actually up.
start_ioos() {
    /bin/ioos 81 >>/tmp/ioos.log 2>&1 &
    IOOS_PID=$!
}

start_ioos

# Wait for :81 to be bound before the front-end attaches, so the first requests
# do not race the back-end. 30 attempts is a startup budget, not a probe of the
# exploit -- nothing about the finding depends on this number.
i=0
while [ $i -lt 30 ]; do
    if grep -q ':0051 ' /proc/net/tcp 2>/dev/null; then
        break
    fi
    # ioos died during init: restart it rather than leave a zombie.
    if ! kill -0 "$IOOS_PID" 2>/dev/null; then
        start_ioos
    fi
    i=$((i + 1))
    sleep 1
done

# lighttpd: the front-end. It owns IP-FROM: mod_proxy overwrites whatever the
# client sent with the real peer address, which is the whole reason the
# "unauthenticated" rating does not survive contact.
/usr/sbin/lighttpd -D -f /etc/lighttpd/lighttpd.conf >/tmp/lighttpd.log 2>&1 &

# Supervise. The default `tail -f` hand-off kept the container alive after ioos
# had died, which is the worst state this lab can be in: the front-end answers
# 503 and a PoC records "the CVE does not reproduce" against a dead back-end.
# Instead, restart the back-end when it exits and stop the container when the
# front-end does.
while true; do
    sleep 2
    if ! kill -0 "$IOOS_PID" 2>/dev/null; then
        echo "[entry] ioos exited; restarting" >&2
        start_ioos
    fi
    # lighttpd is the container's reason to exist; if it is gone, so are we.
    if ! grep -q ':0050 ' /proc/net/tcp 2>/dev/null && \
       ! grep -q ':0050 ' /proc/net/tcp6 2>/dev/null; then
        echo "[entry] lighttpd is not listening on :80; exiting" >&2
        exit 1
    fi
done

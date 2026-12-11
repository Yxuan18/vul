#!/bin/sh
# A command channel INTO the guest, for lab work only.
#
# WHY THIS EXISTS
# ---------------
# The guest console is the container's stdout: readable with `docker logs` but
# not writable.  busybox telnetd cannot hand out a pty in this boot, and
# `docker exec` enters the container, not the guest.  Without a channel every
# question about the guest costs an initrd rebuild.
#
# HOW IN
# ------
# apply.cgi writes several attacker-controlled fields into nvram verbatim --
# that is what these CVEs are about.  `dls_url` is one of them and survives the
# value blacklist (measured: ' " | ` < > ; are rejected, newline and $ are not).
# This script polls it and, when it starts with LAB_MARK, runs the rest.
#
# HOW OUT
# -------
# Straight to the console.  Not through /www: this httpd answers every **.txt
# under /www with an empty body whatever is on disk (measured -- a /nonexist.txt
# and a real file give the same 212-byte response), so a result file there is
# unreadable.  The console is interleaved with syslog, which is why every line
# carries the LABOUT| prefix and the reader filters on it.
#
# THIS IS A LAB INSTRUMENT, NOT A VULNERABILITY.  It is not part of any CVE and
# the real device has nothing like it.
BB=/bin/busybox
NVRAM=/usr/sbin/nvram
MARK='LAB_MARK'
KEY=dls_url

echo "LABSHELL: watching nvram $KEY for ${MARK}..."
while :; do
    cmd="$($NVRAM get $KEY 2>/dev/null)"
    case "$cmd" in
        "$MARK"*)
            cmd=${cmd#"$MARK"}
            $NVRAM set $KEY= >/dev/null 2>&1
            echo "LABSHELL: run [$cmd]"
            ( eval "$cmd" ) 2>&1 | $BB sed 's/^/LABOUT| /'
            echo "LABSHELL: rc=$?"
            ;;
    esac
    $BB sleep 1
done

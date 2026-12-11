#!/bin/sh
# Generate /etc/dnsmasq.conf the way systools does, then start dnsmasq.
#
# WHY A REPLICA AND NOT A CALL
# ----------------------------
# The generator lives inside /sbin/systools and is reachable only through
# syswatcher's service table.  syswatcher cannot be used here: its failure path
# runs /sbin/rcS, which on this boot shim is a full reboot -- measured 60 kernel
# boots in 19 minutes, which killed every web session in flight.
#
# So this reproduces the write sequence.  Every format string below is taken
# verbatim from systools' .rodata, in the order it appears there:
#
#   0x9d1ec  conf-dir=/etc/dnsmasq.d      0x9d208  log-debug
#   0x9d214  log-queries=extra            0x9d228  log-facility=%s
#   0x9d254  address=/%s/%s               0x9d270  dhcpd_option_domain
#   0x9d284  _wan0_get_domain             0x9d298  domain=%s
#   0x9d2a4  resolv-file=%s               0x9d2b3  addn-hosts=%s
#   0x9d2c1  expand-hosts                 0x9d338  dhcp-option=6
#   0x9d374  dhcp-range=%s,%s,%s,%s       0x9d38b  dhcp-option=3,%s
#   0x9d39c  dhcp-authoritative           0x9d3bc  dhcp-host=...%d,%s
#   0x9d3dc  dhcp-option=44,%s            0x9d4f4  dhcp-host=%s,%s,%s
#   0x9d570  dnsmasq_custom                0x9d5e0  no-dhcp-interface=%s
#
# WHAT IS AND IS NOT FAITHFUL
# ---------------------------
# Faithful: the values are read from nvram with the same key names, and written
# with the same unquoted `printf`-style formatting.  That is the whole point --
# a newline inside `domainname` therefore lands as a real newline in the file,
# which is CVE-2026-142342 / -142348, and a newline inside `dnsmasq_custom`
# lands the same way, which is CVE-2026-142353.
#
# Not faithful: the interface-count loop and the static-lease parsing (the
# `%s,%s,;` split at 0x9d498 and the ip-validity checks).  The lab has one LAN
# interface and no static leases, so those lines are omitted rather than
# guessed at.  Noted here so a reader does not mistake this file for the
# vendor's exact output.
BB=/bin/busybox
NVRAM=/usr/sbin/nvram
CONF=/etc/dnsmasq.conf
DD=/etc/dnsmasq.d

nv() { $NVRAM get "$1" 2>/dev/null; }

echo "DNSMASQGEN: writing $CONF"
$BB mkdir -p "$DD"
: > "$CONF"

# --- statics, exactly the rodata order
echo "conf-dir=$DD"                          >> "$CONF"
[ "$(nv dnsrelay_enable)" = "1" ] && echo "log-debug" >> "$CONF"
echo "log-queries=extra"                     >> "$CONF"
# log-facility=%s.  The format is 0x9d228 and the file it points at is
# /var/log/dnsmasq.log (0x9d23c, right after it).  `log-facility=` with an empty
# value is NOT harmless -- dnsmasq rejects the whole file with
#   dnsmasq: bad log facility at line 4
# and then refuses to start, which reads as "the injection did not work".
echo "log-facility=/var/log/dnsmasq.log"     >> "$CONF"

# address=/%s/%s   -- the dns relay's own name for the router
echo "address=/router.com/$(nv lan0_ip)"     >> "$CONF"

# --- THE 142342 / 142348 POINT
# dhcpd_option_domain  ->  is the domain option on
# _wan0_get_domain     ->  which domain string to use
# domain=%s            ->  written UNQUOTED, so a newline in the value becomes
#                          a new dnsmasq directive on the next line
if [ "$(nv dhcpd_option_domain)" = "1" ]; then
    dom="$(nv _wan0_get_domain)"
    [ -n "$dom" ] || dom="$(nv domainname)"
    # no quoting on purpose -- `echo` here is the same byte-for-byte append the
    # firmware's own fprintf does
    echo "domain=$dom"                       >> "$CONF"
fi

# resolv-file=%s / addn-hosts=%s / expand-hosts
echo "resolv-file=/etc/resolv.dnsmasq"       >> "$CONF"
echo "addn-hosts=/etc/hosts.dnsmasq"         >> "$CONF"
echo "expand-hosts"                          >> "$CONF"

# dhcp-range=%s,%s,%s,%s
if [ "$(nv dhcpd_enable)" = "1" ]; then
    lease="$(nv dhcpd_lease)"
    case "$lease" in
        ''|*[!0-9]*) lease="1d" ;;
        *) lease="${lease}d" ;;
    esac
    echo "dhcp-range=$(nv dhcpd_start),$(nv dhcpd_end),$(nv lan0_netmask),$lease" >> "$CONF"
    echo "dhcp-option=3,$(nv lan0_ip)"       >> "$CONF"
    echo "dhcp-authoritative"                >> "$CONF"
    [ -n "$(nv dhcpd_wins)" ] && echo "dhcp-option=44,$(nv dhcpd_wins)" >> "$CONF"
fi
# dhcp-option=6 -- the dns handed to clients.  Omitted when the value is empty:
# an empty one is another whole-file reject, same failure mode as log-facility.
[ -n "$(nv _active_link_dns)" ] && echo "dhcp-option=6,$(nv _active_link_dns)" >> "$CONF"

# no-dhcp-interface=%s -- 142342's sink when the pool interface is set
[ -n "$(nv dhcpd_no_interface)" ] && echo "no-dhcp-interface=$(nv dhcpd_no_interface)" >> "$CONF"

# --- THE 142342 / 142353 POINT
# Two "raw extra options" stores, both appended verbatim:
#
#   dhcpd_expert    service-dhcpd.jsp:382 is a textarea bound to it, and the JSP
#                   stores newlines in it as the two-character escape \0A
#                   (`.replace(/\\0A/g, '\n')` on read-back).  0x9d3f0.
#   dnsmasq_custom  0x9d570, the config-import path's copy of the same idea.
#
# Neither is filtered the way the typed fields are -- that is the reported bug --
# so whatever is in them becomes directives.  \0A is turned back into a real
# newline here because that is what the firmware's read-back does.
for k in dhcpd_expert dnsmasq_custom; do
    v="$(nv "$k")"
    [ -n "$v" ] || continue
    echo "$v" | $BB sed 's/\\0A/\n/g'    >> "$CONF"
done

# --- hosts files dnsmasq refuses to start without
[ -f /etc/hosts.dnsmasq ]    || : > /etc/hosts.dnsmasq
[ -f /etc/hosts.fw.dnsmasq ] || : > /etc/hosts.fw.dnsmasq
[ -f /etc/resolv.dnsmasq ]   || echo "nameserver 223.5.5.5" > /etc/resolv.dnsmasq

echo "DNSMASQGEN: --- $CONF ---"
$BB sed 's/^/DNSMASQGEN| /' "$CONF"
echo "DNSMASQGEN: --- syntax check ---"
/usr/sbin/dnsmasq --test 2>&1 | $BB sed 's/^/DNSMASQGEN| /'

# --- start or reload
$BB mkdir -p /var/lib/misc /var/run
$BB killall -q dnsmasq 2>/dev/null
$BB sleep 1
/usr/sbin/dnsmasq 2>&1 | $BB head -5 | $BB sed 's/^/DNSMASQGEN| /'
$BB sleep 1
if $BB ps | $BB grep -q '[d]nsmasq'; then
    echo "DNSMASQGEN: dnsmasq running (pid $($BB pidof dnsmasq 2>/dev/null))"
else
    echo "DNSMASQGEN: WARNING dnsmasq is not running"
fi
echo "DNSMASQGEN: done"

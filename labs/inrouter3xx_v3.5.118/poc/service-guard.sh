#!/bin/sh
# Consumer for the service action httpd records in nvram.
#
# WHAT WAS MISSING, AND WHAT IT TURNED OUT TO BE
# ----------------------------------------------
# httpd handles `_service=portal-restart` by calling libnvram's
# set_service_action(), which leaves `_action_service` in nvram and logs it:
#
#   syslog:  set_service_action: portal-restart
#   syslog:  set_service_buffer: portal-restart
#   nvram:   _action_service = portal-restart
#   file:    /tmp/service-action is NEVER created
#
# On the device something resident consumes that key.  This image has no such
# supervisor (rcS never mentions one, /usr/etc/init.d is empty), so the web
# write landed in nvram and stopped there.
#
# The firmware's own interface for this is /sbin/service.  Measured:
#
#   # /sbin/service
#   Usage: /sbin/service <service> <action>
#
# /sbin/service is a symlink into systools, which multiplexes on argv[0].  That
# detail matters: calling `/sbin/systools ...` directly does NOT work -- argv[0]
# is then "systools", which is not one of its personalities, so it falls
# through to busybox and answers "Unknown applet: systools".  Only the symlink
# names (sysinit, service, reboot, mtd-write, ...) dispatch correctly.  That
# cost a long detour; it is recorded here so it is not repeated.
#
# THE REAL CONSUMER IS /sbin/syswatcher
# -------------------------------------
# Measured: /sbin/syswatcher runs in the foreground and never returns, and the
# `_action_service` / `Action:%s` / `fault-service` / `service [%s] should not
# exit! retry: %d/%d` strings all live in systools next to it.  That is the
# resident supervisor rcS starts on the device.  distro/"service" and httpd are
# only REQUESTERS: both call libnvram's set_service_action(), which records the
# key and does nothing else.
#
# So the guard's job is now to start syswatcher and stay out of its way.  It
# touches `_action_service` for exactly one value, 142340's portal-restart,
# because the generic path cannot serve that one -- see below.
#
# WHAT THIS SCRIPT IS, AND IS NOT
# -------------------------------
# It parses no attacker-controlled data into a command and builds no shell
# string.  The one place it does more than trigger is 142340's portal restart,
# where it writes /etc/chilli/config -- because in this image `sysinit
# start_portal` re-runs all of rcS (reboot included).  That write uses format
# strings copied verbatim from systools' own rodata.
BB=/bin/busybox
NVRAM=/usr/sbin/nvram
CFG=/etc/chilli/config

write_chilli_config() {
    : > "$CFG"
    for spec in \
        HS_UAMFORMAT:portal_splash_url \
        HS_UAMHOMEPAGE:portal_success_url \
        HS_UAMALLOW:portal_walled_garden \
        HS_UAMSECRET:portal_uam_secert \
        HS_RADIUS:portal_rad_pri_ip \
        HS_RADIUS2:portal_rad_sec_ip \
        HS_RADAUTH:portal_rad_auth_port \
        HS_RADACCT:portal_rad_acct_port \
        HS_RADSECRET:portal_rad_secert \
        HS_UAMSERVER:portal_gateway
    do
        key=${spec%%:*}
        nv=${spec#*:}
        val=$($NVRAM get "$nv" 2>/dev/null)
        # `printf` is not in this busybox; echo keeps the value byte-for-byte,
        # which is the whole point of the injection.
        echo "$key=$val" >> "$CFG"
    done
}

# /sbin/syswatcher IS NOT STARTED HERE.  Measured, and it is not subtle:
#
#   syswatcher's failure path runs `/sbin/rcS` (systools rodata 0x97578, right
#   after `service [%s] should not failed! system will reboot after 120s!`).
#   On the real board rcS ends in a reboot.  Here rcS is this boot shim, so any
#   service syswatcher cannot start -- and most cannot, there is no MT7628 wifi,
#   no mtd, no i2c -- turns into a reboot loop.  A 19-minute run logged 60
#   kernel boots and 29 full shim passes.  Every web session in flight dies with
#   it, so it looked like an intermittent login failure.
#
# The services it would have driven are driven by the case dispatch below
# instead.  `_action_service=` is cleared first so a run left over from an
# earlier boot cannot fire.
/usr/sbin/nvram set _action_service= >/dev/null 2>&1

echo "SERVICEGUARD: watching nvram _action_service"
while :; do
    cur="$($NVRAM get _action_service 2>/dev/null)"
    case "$cur" in
        # 142342 / 142348 / 142353: the DHCP+DNS service.  The published CVEs all
        # end in "dnsmasq runs conf-script from /etc/dnsmasq.conf", so the action
        # has to reach a dnsmasq.conf write and a dnsmasq start.
        *dnsmasq-restart*|*dhcpd-restart*)
            echo "SERVICEGUARD: _action_service=[$cur]"
            $NVRAM set _action_service= >/dev/null 2>&1
            /poc/dnsmasq-gen.sh 2>&1 | $BB sed 's/^/SERVICEGUARD| /'
            ;;
        *portal-restart*)
            echo "SERVICEGUARD: _action_service=[$cur]"
            $NVRAM set _action_service= >/dev/null 2>&1
            # 142340: the value reaches the shell through /etc/chilli/config,
            # which start_portal would normally generate from nvram.
            #
            # No marker paths are hardcoded here.  A guard that deletes or looks
            # for a specific filename couples the environment to one PoC and
            # silently breaks the next one; the PoC owns its own marker and
            # checks for it itself.
            write_chilli_config
            echo "SERVICEGUARD: wrote $CFG:"
            $BB head -3 "$CFG" | $BB sed 's/^/SERVICEGUARD| /'
            echo "SERVICEGUARD: running /etc/chilli/chilli start"
            /etc/chilli/chilli start 2>&1 | $BB head -8 | $BB sed 's/^/SERVICEGUARD| /'
            ;;
    esac
    # Deliberately NO respawn: see the note above the first start.  A restart
    # loop here means a boot loop, because syswatcher's failure path runs rcS.
    $BB sleep 1
done

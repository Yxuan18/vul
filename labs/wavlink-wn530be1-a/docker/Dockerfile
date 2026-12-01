# WAVLINK WL-WN530BE1-A, firmware M30BE1_V251117 (released 2025-11-28)
#
# The reproduction IS the vendor userland. This image is the extracted squashfs
# rootfs served as-is: lighttpd, ioos, mu and the CGI binaries are the vendor's
# ARM32 builds, unmodified.
#
# Arch note: host is arm64, target is ARM32 EABI5/musl. Apple Silicon has no
# AArch32 EL0, so execution goes through the host's registered binfmt qemu-arm
# handler. No emulator is installed into the image -- on this host it is not
# image content, and baking one in would be dead weight. The emulator version is
# recorded in report.md under Fidelity and gaps.
#
# rootfs/ is produced once by ./build-rootfs.sh from the vendor .bin. It lives in
# the build context rather than a bind mount because the launch contract is
# `docker run -itdP <image>` and nothing else -- the target must be inside.

FROM scratch

COPY rootfs/ /

# 80 = lighttpd, the front-end a real attacker talks to.
# 81 = ioos, the CSP/API back-end. Exposed on purpose: this reproduction exists
#      to measure what the trusted front-end changes between the two tiers.
EXPOSE 80 81

# A TCP connect proves the socket is bound, not that the app deployed. Require
# the web root that lighttpd serves. busybox sh has no /dev/tcp, so use wget.
HEALTHCHECK --interval=5s --timeout=3s --start-period=10s --retries=20 \
  CMD ["/bin/sh","-c","wget -q -O /dev/null -T 2 http://127.0.0.1/ || exit 1"]

ENTRYPOINT ["/entry.sh"]

#!/bin/sh
# Carve the squashfs out of the vendor image and extract the rootfs.
#
# Run once. The vendor .bin is the only input and must hashes-match before this
# is trusted -- see expected hashes below.
#
#   MD5     6dbe0d886c03898e69a31d9c8f0ac60d   (published by WAVLINK)
#   SHA-256 aeb92a6539b2b90e70cd7ec0997b2d1fa57657f616ab8c2e47bce4229a0bb805
set -eu

BIN=firmware/WN530BE1_WAVLINK-WO-2025-11-17-8fdfa208c7_tclinux.bin
SQSH_OFFSET=3167364          # byte offset of the 'hsqs' superblock, verified
EXPECT_MD5=6dbe0d886c03898e69a31d9c8f0ac60d

[ -f "$BIN" ] || { echo "missing $BIN" >&2; exit 1; }

actual=$( (md5sum "$BIN" 2>/dev/null || md5 -q "$BIN") | cut -d' ' -f1)
if [ "$actual" != "$EXPECT_MD5" ]; then
  echo "hash mismatch: got $actual, want $EXPECT_MD5" >&2
  exit 1
fi

# The extraction tool of record here is sasquatch (vendor squashfs variants),
# run from the unblob image because this host has no squashfs-tools and
# deb.debian.org is unreachable from it. unsquashfs works for stock v4 and is
# the fallback.
docker run --rm -v "$PWD":/w -w /w --entrypoint sh ghcr.io/onekey-sec/unblob:latest -c "
  set -e
  dd if='$BIN' of=/tmp/root.sqsh bs=1 skip=$SQSH_OFFSET status=none
  rm -rf /w/rootfs
  sasquatch -d /w/rootfs /tmp/root.sqsh
"

# Directories the vendor boot creates at runtime and the services expect.
mkdir -p rootfs/tmp/run rootfs/tmp/log rootfs/tmp/lock rootfs/tmp/state \
         rootfs/tmp/tmp rootfs/tmp/ioos rootfs/tmp/fwdir rootfs/tmp/winstar \
         rootfs/tmp/.uci rootfs/var/log/lighttpd rootfs/var/run rootfs/var/lock

echo "rootfs ready: $(du -sh rootfs | cut -f1)"

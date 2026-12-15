#!/bin/sh
# git only preserves the exec bit, so re-apply the deliberately-bad
# permissions the demo image is supposed to have.
chmod 666 examples/demo-rootfs/etc/passwd
chmod 4755 examples/demo-rootfs/bin/true-elf 2>/dev/null || true
echo "demo permissions set — now run: python3 -m qnx_ward.ward examples/demo-rootfs"

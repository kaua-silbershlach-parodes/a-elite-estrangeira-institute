#!/bin/sh
# Remove the Institute release from Linux.
set -eu

PREFIX="${PREFIX:-/opt/a-elite-estrangeira}"

rm -rf "$PREFIX"
echo "Removed $PREFIX"

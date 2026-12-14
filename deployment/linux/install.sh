#!/bin/sh
# Install the Institute release on Linux.
set -eu

PREFIX="${PREFIX:-/opt/a-elite-estrangeira}"
SOURCE_DIR="$(cd "$(dirname "$0")/../.." && pwd)"

mkdir -p "$PREFIX"
cp -R "$SOURCE_DIR/_build/prod/rel/a_elite_estrangeira/." "$PREFIX/"
echo "Installed to $PREFIX"

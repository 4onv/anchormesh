#!/bin/sh
# Install the independent operator tool, not a service, a grant or a key.
set -eu
umask 022
case $# in
    0) root= ;;
    2) [ "$1" = --root ] && [ -d "$2" ] || exit 2
       root=$(cd "$2" && pwd -P) ;;
    *) echo "usage: sh agent/install-management.sh [--root DIR]" >&2; exit 2 ;;
esac
src=$(cd "$(dirname "$0")/.." && pwd -P)
dest="$root/usr/local/bin"
mkdir -p "$dest"
file="$dest/anchormesh-management"
if [ -e "$file" ] || [ -L "$file" ]; then
    [ -f "$file" ] && [ ! -L "$file" ] && cmp -s "$src/lib/anchor_management.py" "$file" && exit 0
    echo "refusing to overwrite $file" >&2
    exit 1
fi
tmp=$(mktemp "$dest/.management.XXXXXX")
trap 'rm -f "$tmp"' EXIT
cp "$src/lib/anchor_management.py" "$tmp"
chmod 755 "$tmp"
ln "$tmp" "$file"

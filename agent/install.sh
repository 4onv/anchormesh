#!/bin/sh
# Install the anchormesh site agent on Linux (systemd) or OpenWrt (procd). POSIX sh (busybox ash is enough).
#   sh agent/install.sh [--dest /usr/lib/anchormesh] [--root /] [--platform auto|openwrt|linux]
# Needs: python3 (OpenWrt: python3-light python3-urllib python3-email python3-openssl
# python3-logging python3-codecs), wireguard-tools, ip (iproute2;
# OpenWrt: ip-full), the site filter: nft (Linux: nftables) or fw4 (OpenWrt); WSS transport: wstunnel in PATH.
# Copies the product (bin, lib, locale, the probe tool node/anchor-flow, the agent start script), links
# /usr/bin/anchormesh and /usr/bin/anchor-flow and installs the service; the service is enabled but not started: join
# first (anchormesh join TOKEN --name N --prefix CIDR), then start it.
# OpenWrt: also the sysupgrade keep list /lib/upgrade/keep.d/anchormesh (state, product, service, boot link) — after a
# firmware upgrade the service restores the dependencies from the feed and the site comes back (anchormesh-agent-run).
# --root DIR --platform openwrt stages the files for a package (packaging/openwrt/build-pkg).
set -eu
SRC=$(cd "$(dirname "$0")/.." && pwd)
DEST=/usr/lib/anchormesh
ROOT=/
PLATFORM=auto
while [ $# -gt 0 ]; do
	case "$1" in
		--dest) DEST=$2; shift 2 ;;
		--root) ROOT=$2; shift 2 ;;
		--platform) PLATFORM=$2; shift 2 ;;
		*) echo "usage: $0 [--dest DIR] [--root DIR] [--platform auto|openwrt|linux]" >&2; exit 2 ;;
	esac
done
R=${ROOT%/}
case "$PLATFORM" in
	auto) if [ -f "$R/etc/openwrt_release" ]; then PLATFORM=openwrt; else PLATFORM=linux; fi ;;
	openwrt|linux) ;;
	*) echo "anchormesh install: --platform auto|openwrt|linux" >&2; exit 2 ;;
esac
if [ -z "$R" ]; then   # tools of this system (a --root test tree is not checked)
	missing=""
	for c in python3 wg ip; do command -v "$c" >/dev/null 2>&1 || missing="$missing $c"; done
	# the site filter (agent v2): nft on Linux (nftables), fw4 on OpenWrt; wstunnel only for the WSS transport
	if [ -f /etc/openwrt_release ]; then need=fw4; else need=nft; fi
	command -v "$need" >/dev/null 2>&1 || missing="$missing $need"
	if [ -n "$missing" ]; then echo "anchormesh install: missing:$missing" >&2; exit 1; fi
	if ! ip -V 2>&1 | grep -q iproute2; then
		echo "anchormesh install: ip is not iproute2 (OpenWrt: install ip-full)" >&2; exit 1
	fi
fi
mkdir -p "$R$DEST" "$R/usr/bin"
rm -rf "$R$DEST/bin" "$R$DEST/lib" "$R$DEST/locale" "$R$DEST/node" "$R$DEST/agent"
cp -R "$SRC/bin" "$SRC/lib" "$SRC/locale" "$R$DEST/"
mkdir -p "$R$DEST/node" "$R$DEST/agent"
cp "$SRC/node/anchor-flow" "$R$DEST/node/anchor-flow"          # the probe "data flows" (anchormesh flow)
cp "$SRC/agent/anchormesh-agent-run" "$SRC/agent/openwrt-deps" "$R$DEST/agent/"
chmod 0755 "$R$DEST/node/anchor-flow" "$R$DEST/agent/anchormesh-agent-run"
cp "$SRC/CONTRACT.md" "$R$DEST/" 2>/dev/null || true
find "$R$DEST" -name __pycache__ -type d -prune -exec rm -rf {} +
ln -sf "$DEST/bin/anchormesh" "$R/usr/bin/anchormesh"
ln -sf "$DEST/node/anchor-flow" "$R/usr/bin/anchor-flow"
if [ "$PLATFORM" = openwrt ]; then
	mkdir -p "$R/etc/init.d" "$R/lib/upgrade/keep.d"
	sed "s|/usr/lib/anchormesh/|$DEST/|" "$SRC/agent/anchormesh-agent.init" > "$R/etc/init.d/anchormesh-agent"
	chmod 0755 "$R/etc/init.d/anchormesh-agent"
	sed "s|^/usr/lib/anchormesh/\$|$DEST/|" "$SRC/agent/openwrt-keep" > "$R/lib/upgrade/keep.d/anchormesh"
	svc="procd /etc/init.d/anchormesh-agent (installed)"
	if [ -z "$R" ]; then /etc/init.d/anchormesh-agent enable && svc="procd /etc/init.d/anchormesh-agent (enabled)"; fi
elif [ -d "$R/etc/systemd/system" ] || command -v systemctl >/dev/null 2>&1; then
	mkdir -p "$R/etc/systemd/system"
	cp "$SRC/agent/anchormesh-agent.service" "$R/etc/systemd/system/anchormesh-agent.service"
	svc="systemd anchormesh-agent.service (installed)"
	if [ -z "$R" ] && [ -d /run/systemd/system ]; then
		systemctl daemon-reload && systemctl enable anchormesh-agent && svc="systemd anchormesh-agent.service (enabled)"
	fi
else
	echo "anchormesh install: neither systemd nor OpenWrt procd; files are in $DEST, run 'anchormesh agent' yourself" >&2
	svc="none"
fi
echo "anchormesh installed to $DEST; service: $svc"
echo "next: anchormesh join TOKEN --name NAME --prefix LAN/CIDR; then start the service"

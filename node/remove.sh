#!/usr/bin/env bash
# remove.sh - remove from the node everything provision-anchor (anchor-core) installed, by /etc/anchor-core/manifest.tsv.
# Packages, the board key and the self-signed TLS pair stay (remove by hand); watchdog and panic sysctl
# are NEVER removed (the hardware watchdog stays armed).
set -uo pipefail
# node messages (M <key> [<name> <value>]...); without the catalog M prints the key
. "${ANCHOR_MESSAGES:-/usr/local/lib/anchor-core/messages.sh}" 2>/dev/null || M() { printf '%s\n' "$1"; }
. /etc/anchor-core/env.sh 2>/dev/null || { M node.remove.no_env >&2; exit 1; }
for pd in /usr/local/lib/anchor-core/plugins/*/; do
  [ -d "$pd" ] || continue
  for h in "$pd"hooks/remove.d/*; do
    [ -x "$h" ] && ANCHOR_NODE_JSON=/etc/anchor-core/node.json ANCHOR_NETNS="$NETNS" ANCHOR_EYE_D=/etc/anchor-core/eye.d \
      ANCHOR_PLUGIN_DIR="$pd" ANCHOR_MESSAGES=/usr/local/lib/anchor-core/messages.sh "$h" < /etc/anchor-core/node.json
  done
done
# board.managed_by (BOARD_OWNER) or no board in the row (the core installed no witness-board units — the manifest
# has none): the board is run by its own installer or was never here - its units and code are not removed
WB_UNITS="witness-board.socket witness-board.service"; WB_LIB=/usr/local/lib/witness-board
if [ -n "${BOARD_OWNER:-}" ] || ! grep -q "witness-board" /etc/anchor-core/manifest.tsv 2>/dev/null; then
  WB_UNITS=""; WB_LIB=""
fi
systemctl disable --now anchor-eye.timer "${GATUS_UNIT:-gatus}.service" $WB_UNITS \
  "${WSS_UNIT:-wstunnel-server}.service" anchor-babeld.service "anchor-netns@$NETNS.service" 2>/dev/null
for r in $RELAYS; do systemctl disable --now "$r.socket" "$r.service" 2>/dev/null; done
for ifc in $WG_IFS; do systemctl disable --now "wg-quick@$ifc" 2>/dev/null; done
rm -f /etc/nginx/sites-enabled/anchor-core.conf
nginx -t 2>/dev/null && systemctl reload nginx
systemctl disable --now anchor-core-firewall.service 2>/dev/null
systemctl disable anchor-softdog.service 2>/dev/null   # unit only: the loaded softdog stays until a reboot
while IFS=$'\t' read -r plane src dest mode; do
  [ -n "$plane" ] && [ "${plane:0:1}" != "#" ] || continue
  case $plane in watchdog) continue ;; esac
  # an adopted file (was on the node before the core and matched byte for byte, anchor-preflight) stays with its owner
  [ -f /etc/anchor-core/adopted.list ] && grep -qxF -- "$dest" /etc/anchor-core/adopted.list && continue
  rm -f "$dest"
done < /etc/anchor-core/manifest.tsv
sshd -t && systemctl reload ssh
userdel -r "$REVTUN_USER" 2>/dev/null
rm -rf /usr/local/lib/anchor-core /etc/anchor-core /var/lib/anchor-core $WB_LIB
systemctl daemon-reload
echo "REMOVE OK $NODE"

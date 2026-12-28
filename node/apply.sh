#!/usr/bin/env bash
# apply.sh - install the anchor from a provision-anchor bundle (anchor-core). Runs on the node as root:
#   bash /root/anchor-bundle/apply.sh
# Idempotent: an identical file is not reinstalled, services are restarted only if their files changed.
# Management safety net: before the filter and sshd change, the anchor-access-rollback timer is armed (rollback_s);
# provision-anchor disarms it from a NEW ssh connection after the apply.
set -euo pipefail
B=$(cd "$(dirname "$0")" && pwd)
. "$B/env.sh"
# node messages (M <key> [<name> <value>]...); without the catalog M prints the key
. "$B/messages.sh" 2>/dev/null || M() { printf '%s\n' "$1"; }
log() { echo "[apply] $*"; }
# install -D: GNU coreutils creates missing parents 0755 whatever the umask; uutils coreutils (the default of Ubuntu
# 25.10+/26.04) applies the umask of the bundle (077) -> 0700 directories, which service users (www-data, DynamicUser)
# cannot enter. Missing parents are created explicitly 0755 - the same result as GNU on 24.04 (T-20261122-41).
installD() { local d; d=$(dirname "${@: -1}"); [ -d "$d" ] || (umask 022; mkdir -p "$d"); install -D "$@"; }
declare -A CHANGED=()

# --- preflight (before packages and files): foreign files and a foreign board - the node is not touched -----
# anchor-preflight: a bundle file already on the node, different and not installed by the core - code 3;
# board.managed_by, but the board does not know the eye tokens - code 4. Byte-identical foreign files are adopted
# (adopted.list, remove.sh will not remove them)
bash "$B/anchor-preflight" "$B" || { rc=$?; echo "[apply] $(M node.apply.preflight_failed rc "$rc")" >&2; exit "$rc"; }

# --- packages -------------------------------------------------------------------------------
# netbase: /etc/protocols for nft rules by protocol name (minimal images, e.g. debian:bookworm, lack it)
need=()
pk="wireguard-tools nftables nginx haproxy jq curl openssl ca-certificates iproute2 logrotate netbase"
[ -n "${BABEL:-}" ] && pk="$pk babeld"
# plugin packages (render hook packages, packages.list of the bundle)
[ -f "$B/packages.list" ] && pk="$pk $(tr '\n' ' ' < "$B/packages.list")"
for p in $pk; do
  dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q 'install ok installed' || need+=("$p")
done
if [ ${#need[@]} -gt 0 ]; then
  log "$(M node.apply.packages list "${need[*]}")"
  export DEBIAN_FRONTEND=noninteractive
  apt-get -q update >/dev/null
  # the nginx package starts at once with the default site on :80 - it is removed below, :80 is closed before the filter
  apt-get -q -y -o Dpkg::Options::=--force-confold install --no-install-recommends "${need[@]}" >/dev/null
fi
# haproxy and nftables packages: no haproxy.cfg of our own (relays are separate units); nftables.service
# with flush ruleset must not be enabled (it would wipe the anchor_core tables)
systemctl disable --now haproxy.service >/dev/null 2>&1 || true
systemctl disable nftables.service >/dev/null 2>&1 || true
# the babeld package service (sysv, /etc/babeld.conf) is not used: carrier Babel is the anchor-babeld unit with its own config
if [ -x /etc/init.d/babeld ]; then systemctl disable --now babeld.service >/dev/null 2>&1 || true; fi

# --- files by the manifest ------------------------------------------------------------------
while IFS=$'\t' read -r plane src dest mode; do
  [ -n "$plane" ] && [ "${plane:0:1}" != "#" ] || continue
  if [ -f "$dest" ] && cmp -s "$B/$src" "$dest"; then
    chmod "$mode" "$dest"; continue
  fi
  installD -m "$mode" "$B/$src" "$dest"
  CHANGED[$plane]=1
  log "$(M node.apply.file dest "$dest" plane "$plane")"
done < "$B/manifest.tsv"
# planes whose files changed in a previous UNfinished run count as changed too:
# otherwise a rerun after a failure would see "files already in place" and not apply them
install -d -m 0755 /var/lib/anchor-core
PENDING=/var/lib/anchor-core/apply.pending
if [ -f "$PENDING" ]; then while read -r p; do [ -n "$p" ] && CHANGED[$p]=1; done < "$PENDING"; fi
for p in "${!CHANGED[@]}"; do echo "$p"; done | sort -u > "$PENDING"
installD -m 0600 "$B/manifest.tsv" /etc/anchor-core/manifest.tsv
installD -m 0600 "$B/adopted.list" /etc/anchor-core/adopted.list
installD -m 0644 "$B/node.json" /etc/anchor-core/node.json
ch() { [ -n "${CHANGED[$1]:-}" ]; }
systemctl daemon-reload

# --- management safety net -----------------------------------------------------------------------
systemctl stop anchor-access-rollback.timer >/dev/null 2>&1 || true
systemctl reset-failed anchor-access-rollback.service anchor-access-rollback.timer >/dev/null 2>&1 || true
systemd-run --quiet --unit=anchor-access-rollback --on-active="${ROLLBACK_S}" \
  --description="$(M node.apply.rollback_desc)" \
  /usr/local/lib/anchor-core/anchor-access-rollback
log "$(M node.apply.rollback_armed s "${ROLLBACK_S}")"

# --- base: sysctl, sshd -----------------------------------------------------------------------
if ch base || ch watchdog; then
  sysctl -q -p /etc/sysctl.d/70-anchor-core.conf
  sysctl -q -p /etc/sysctl.d/90-panic-reboot.conf
fi
id "$REVTUN_USER" >/dev/null 2>&1 || useradd --system --create-home --home-dir "/home/$REVTUN_USER" \
  --shell /usr/sbin/nologin --comment "anchor-core revtun receiver" "$REVTUN_USER"
install -d -m 0700 -o "$REVTUN_USER" -g "$REVTUN_USER" "/home/$REVTUN_USER/.ssh"
install -m 0600 -o "$REVTUN_USER" -g "$REVTUN_USER" "$B/files/revtun/authorized_keys" "/home/$REVTUN_USER/.ssh/authorized_keys"
rm -f /etc/ssh/sshd_config.d/10-anchor-core.conf.rolled-back
if ch base || ch revtun; then
  if ! sshd -t; then
    rm -f /etc/ssh/sshd_config.d/10-anchor-core.conf /etc/ssh/sshd_config.d/99-anchor-revtun.conf
    M node.apply.sshd_bad >&2; exit 1
  fi
  systemctl reload ssh
  log "$(M node.apply.sshd_reloaded)"
fi
# softdog at boot: a unit, not only modules-load.d (Ubuntu deny-lists watchdog drivers)
[ -f /etc/systemd/system/anchor-softdog.service ] && systemctl enable anchor-softdog.service >/dev/null 2>&1
if ch watchdog; then
  modprobe softdog 2>/dev/null || true
  log "$(M node.apply.watchdog)"
fi

# --- filter -----------------------------------------------------------------------------------
nft -c -f /etc/anchor-core/nft/anchor-core.nft
systemctl enable anchor-core-firewall.service >/dev/null 2>&1
if ch firewall || ! nft list table inet anchor_core >/dev/null 2>&1; then
  systemctl restart anchor-core-firewall.service
  log "$(M node.apply.filter_loaded)"
fi

# --- door TLS ---------------------------------------------------------------------------------
T=/etc/anchor-core/tls/$TLS_NAME
if [ "$TLS_MODE" = self-signed ] && [ ! -s "$T/privkey.pem" ]; then
  install -d -m 0700 "$T"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 825 \
    -subj "/CN=$TLS_NAME" -addext "subjectAltName=DNS:$TLS_NAME" \
    -keyout "$T/privkey.pem" -out "$T/fullchain.pem" 2>/dev/null
  chmod 0600 "$T/privkey.pem"; CHANGED[carrier]=1
  log "$(M node.apply.tls_selfsigned name "$TLS_NAME")"
fi
[ -s "$T/fullchain.pem" ] && [ -s "$T/privkey.pem" ] || { M node.apply.no_tls dir "$T" mode "$TLS_MODE" >&2; exit 1; }

# --- interconnect carrier and service channel ---------------------------------------------------
install -m 0755 "$B/artifacts/wstunnel" /usr/local/bin/wstunnel.new && mv /usr/local/bin/wstunnel.new /usr/local/bin/wstunnel
for ifc in $WG_IFS; do
  systemctl enable "wg-quick@$ifc" >/dev/null 2>&1
  if ! ip link show "$ifc" >/dev/null 2>&1; then
    systemctl start "wg-quick@$ifc"; log "$(M node.apply.wg_up ifc "$ifc")"
  elif ch "wg-$ifc"; then
    wg syncconf "$ifc" <(wg-quick strip "$ifc"); log "$(M node.apply.wg_syncconf ifc "$ifc")"
    # syncconf does not touch addresses: missing ones (e.g. the link-local of a link for Babel) are added without
    # restarting the interface - peer sessions are kept; extra addresses are not removed (logged)
    cur=" $(ip -o addr show dev "$ifc" | tr '\n' ' ') "   # no grep -q in a pipeline: under pipefail SIGPIPE = false "no"
    for a in $(sed -n 's/^Address = //p' "/etc/wireguard/$ifc.conf" | tr ',' ' '); do
      case "$cur" in *" $a "*) ;; *) ip addr add "$a" dev "$ifc"; log "$(M node.apply.wg_addr ifc "$ifc" addr "$a")" ;; esac
    done
  fi
done
WSS_UNIT=${WSS_UNIT:-wstunnel-server}   # carrier.wss_unit: the host may already run its own wstunnel-server
systemctl enable "$WSS_UNIT.service" >/dev/null 2>&1
if ch carrier; then systemctl restart "$WSS_UNIT.service"; else systemctl start "$WSS_UNIT.service"; fi
rm -f /etc/nginx/sites-enabled/default
ln -sf /etc/nginx/sites-available/anchor-core.conf /etc/nginx/sites-enabled/anchor-core.conf
nginx -t 2>/dev/null || { nginx -t; exit 1; }
systemctl enable nginx >/dev/null 2>&1
if systemctl is-active -q nginx; then systemctl reload nginx; else systemctl start nginx; fi

# --- carrier Babel (observe) ------------------------------------------------------------------
if [ -n "${BABEL:-}" ]; then
  systemctl enable anchor-babeld.service >/dev/null 2>&1
  if ch babel || ! systemctl is-active -q anchor-babeld.service; then systemctl restart anchor-babeld.service; log "$(M node.apply.babel_restarted)"; fi
fi

# --- relays -----------------------------------------------------------------------------------
for r in $RELAYS; do
  systemctl enable "$r.socket" >/dev/null 2>&1
  systemctl start "$r.socket"
  ch "relay-$r" && systemctl try-restart "$r.service"
done

# --- pulse board ------------------------------------------------------------------------------
if [ -n "${BOARD_OWNER:-}" ]; then
  # board.managed_by: the board is run by its own installer - code, units, tokens.json and TLS are not touched,
  # the socket is not restarted
  log "$(M node.apply.board_owned owner "$BOARD_OWNER")"
elif [ ! -f "$B/artifacts/witness-board" ]; then
  # no board in the node row (board absent or null): the bundle carries no board - the port stays closed
  log "$(M node.apply.board_none)"
else
installD -m 0755 "$B/artifacts/witness-board" /usr/local/lib/witness-board/witness-board
W=/etc/witness-board/tls
if [ ! -s "$W/key.pem" ]; then
  install -d -m 0700 "$W"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
    -subj "/CN=witness-board-$NODE" -keyout "$W/key.pem" -out "$W/cert.pem" 2>/dev/null
  chmod 0600 "$W/key.pem"
fi
systemctl enable witness-board.socket >/dev/null 2>&1
systemctl restart witness-board.socket
ch board && systemctl try-restart witness-board.service
fi

# --- isolated plugin namespace ------------------------------------------------------------------
systemctl enable "anchor-netns@$NETNS.service" >/dev/null 2>&1
if ch isolation; then systemctl restart "anchor-netns@$NETNS.service"; else systemctl start "anchor-netns@$NETNS.service"; fi

# --- Gatus, eye -------------------------------------------------------------------------------
installD -m 0755 "$B/artifacts/gatus" /usr/local/lib/anchor-core/gatus.new && mv /usr/local/lib/anchor-core/gatus.new /usr/local/lib/anchor-core/gatus
GATUS_UNIT=${GATUS_UNIT:-gatus}   # gatus.unit: the host may already run its own Gatus
systemctl enable "$GATUS_UNIT.service" >/dev/null 2>&1
if ch gatus || ! systemctl is-active -q "$GATUS_UNIT.service"; then systemctl restart "$GATUS_UNIT.service"; fi
systemctl enable --now anchor-eye.timer >/dev/null 2>&1

# --- plugins: install hooks ---------------------------------------------------------------------
# A plugin is a plane of its own (CONTRACT §1: files only, nothing between plugins): a failed hook of one plugin does
# not keep the hooks of the others from running. The hooks of the failed plugin itself stop at its failure; the failed
# plugins are named and the apply ends with an error - no "APPLY OK", the safeguard stays armed, the rerun is needed.
# ANCHOR_CHANGED: the planes whose files changed (this apply or an unfinished one before it) - a hook restarts its
# service only then.
export ANCHOR_CHANGED="${!CHANGED[*]}"
declare -A PLUGIN_FAILED=()
for pd in "$B"/plugins/*/; do
  [ -d "$pd" ] || continue
  name=$(basename "$pd")
  dst=/usr/local/lib/anchor-core/plugins/$name
  install -d -m 0755 /usr/local/lib/anchor-core/plugins
  rm -rf "$dst.new"; cp -a "$pd" "$dst.new"; rm -rf "$dst"; mv "$dst.new" "$dst"
  for phase in pre install post; do
    for h in "$dst"/hooks/$phase.d/*; do
      [ -x "$h" ] || continue
      [ -z "${PLUGIN_FAILED[$name]:-}" ] || continue
      log "$(M node.apply.plugin_hook name "$name" phase "$phase" hook "$(basename "$h")")"
      if ! ANCHOR_NODE_JSON=/etc/anchor-core/node.json ANCHOR_NETNS="$NETNS" ANCHOR_EYE_D=/etc/anchor-core/eye.d \
           ANCHOR_PLUGIN_DIR="$dst" ANCHOR_MESSAGES=/usr/local/lib/anchor-core/messages.sh "$h" < /etc/anchor-core/node.json; then
        PLUGIN_FAILED[$name]="$phase/$(basename "$h")"
        echo "[apply] $(M node.apply.plugin_failed name "$name" phase "$phase" hook "$(basename "$h")")" >&2
      fi
    done
  done
done
if [ ${#PLUGIN_FAILED[@]} -gt 0 ]; then
  list=""
  for p in "${!PLUGIN_FAILED[@]}"; do list="${list:+$list, }$p"; done
  echo "[apply] $(M node.apply.plugins_failed list "$list" node "$NODE")" >&2
  exit 1
fi
rm -f "$PENDING"
echo "APPLY OK $NODE"

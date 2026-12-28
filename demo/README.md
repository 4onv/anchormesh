# Anchormesh demo — containers on one machine

```
demo/anchormesh-demo up        # build, init, join, sites, LAN <-> LAN
demo/anchormesh-demo failover  # stop anchor-1 while a PC pings the other site; the sites move to anchor-2
demo/anchormesh-demo restore   # start anchor-1 again; the sites come back to it
demo/anchormesh-demo status    # what anchor-2 and both sites see
demo/anchormesh-demo down      # remove everything the demo created
demo/anchormesh-demo test      # up + failover + restore + down, exit 0 only if every check passed (~1 min)
```

Needs docker (the script uses `sudo -n docker` when the socket is not reachable). The first run builds two images:
Debian trixie and the OpenWrt 25.12 rootfs, both with `python3` and `wireguard-tools`.

```
                 amdemo-wan 10.251.0.0/24 (an internet stand-in)
   anchor-1 .11 ─────────┬──────────────┬──────────── anchor-2 .12
                         │              │
            site-linux .21 (Debian)   site-openwrt .22 (OpenWrt)
            LAN 192.168.81.0/24       LAN 192.168.82.0/24
            pc-linux .10              pc-openwrt .10
```

What happens:

1. `anchor-1` creates the cluster (`anchormesh init`) and serves; `anchor-2` joins with an anchor token — its
   WireGuard key is born on it, the cluster key comes over the carrier, and it becomes an equal anchor.
2. Each site installs the agent (`agent/install.sh`) and joins with a site token and its LAN prefix — `site-linux`
   with a token from `anchor-1`, `site-openwrt` with one from `anchor-2`. Nothing is pushed over SSH.
3. The agents route the other site's prefix through the first anchor that answers (`anchor-1`); `pc-linux` and
   `pc-openwrt` ping each other through it.
4. `failover` stops the `anchor-1` container. Within a few seconds every site moves to `anchor-2`; a continuous
   ping shows the gap. `restore` brings `anchor-1` back and the sites return to it.

Isolation: every demo network is created `--internal` — the containers have no route to the host uplink or
anywhere else, and the demo uses only documentation-style private addresses. The product is mounted read-only.

---

# Демо Anchormesh — контейнеры на одной машине

Команды те же: `up` — поднять (две опоры с чистой системы, вступление по токенам, площадки Debian и OpenWrt,
по компьютеру в LAN каждой), `failover` — погасить первую опору и показать переход площадок на вторую под
непрерывным пингом, `restore` — вернуть её, `status`, `down` — снести всё, `test` — весь сценарий с итогом
(код 0 — все проверки прошли, около минуты). Нужен docker. Все сети демо — `--internal`: наружу из контейнеров
дороги нет.

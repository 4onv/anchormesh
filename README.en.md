# Anchormesh

*[Русская версия](README.ru.md)* · [Project site](https://anchormesh.generalbrain.net/)

Anchormesh joins sites (home or office LANs behind ordinary routers) into one private network through a few small
public servers called **anchors**. Every anchor is the same node built from the same code, and traffic can switch to another
anchor if both sites can reach it. The command is `anchormesh`; a node of the backbone is an *anchor*, a member LAN is
a *site*.

There are **two paths into the network; for anchors they now meet in one data plane** (details:
[Two paths](#two-paths-rollout-and-joining)):

- **Push rollout** (`provision-anchor`) — an admin machine renders a bundle from a node row and installs it over SSH:
  WireGuard inside WSS on `:443`, Babel, an nftables firewall with policy drop and a rollback timer, monitoring and a
  watchdog. This is the path that runs real anchors.
- **Joining by token** (`anchormesh init/token/join/serve/agent`) — a node or a site enrolls itself with a one-time
  token. **Status: tested in containers only** (the demo and the tests). An anchor that joined runs `anchormesh up`:
  it renders the same core bundle as the rollout from its own row and applies it on itself (door and WSS on `:443`,
  firewall with a rollback timer, monitoring, watchdog), and its join endpoint moves behind the door. Sites run the
  agent v2: WireGuard over UDP or inside the anchors' WSS door, MTU/MSS, a filter closed between sites by default,
  every change under a rollback timer; Babel routing by default, see the
  [limitations listed below](#limitations-of-joining-v1).

License: [Apache-2.0](LICENSE).

## Why

- **Identical anchors.** There is no special hub. Every anchor is installed on a clean Linux VPS from the same code
  and holds the same planes (carrier, monitoring, watchdog, firewall). Adding capacity or replacing a provider means
  one more anchor. Recovery time depends on routing and reachability.
- **Joining by token** *(tested in containers only)*. `anchormesh init` creates a cluster on the first anchor,
  `anchormesh token` prints a single-use, short-lived token, `anchormesh join` on a clean node or site does the rest.
  Private keys are born on the node and never leave it, the token secret never travels over the network, nothing is
  pushed over SSH. On an anchor `anchormesh up` then installs the same core bundle as the rollout, locally.
- **Sites on Linux and OpenWrt** *(joining path, tested in containers only)*. The site agent (`agent/install.sh`, busybox `sh`) runs on a Linux box or an
  OpenWrt router, keeps its side of the carrier in shape every round, learns new anchors by itself and reports
  health to all of them.
- **A plugin system.** The core knows nothing about what a plugin does. A plugin is a directory with `plugin.json`:
  its own fields in the node row, render hooks, node phase hooks, monitoring checks and an external probe. Optional
  planes ship as plugins (a public `:443` shared by SNI, services living on the host next to the core); your own
  plugins, wording and defaults live in a separate site settings directory, outside this repository.
- **Never lose management.** Every push rollout arms a rollback timer for the firewall and sshd; only a new SSH login
  after the change disarms it. Foreign files on the node are never overwritten blindly. A hardware or soft watchdog
  and `kernel.panic` are part of every rolled-out anchor. The v2 site agent has its own filter and rollback timer.
- **English and Russian.** All service texts come from catalogs: English by default, Russian included.

## Quick start: the demo on one machine

Use a disposable Linux VM with Git, Bash, Python 3, WireGuard support and a local Docker
Engine that permits `NET_ADMIN` in containers. If needed the script tries `sudo -n docker`.
The first build downloads Debian trixie, the OpenWrt 25.12 rootfs and packages. All three demo
networks are internal to Docker. Use a free prefix and run only one lab at a time.
The test removes matching demo containers and networks at startup and at the end.

```bash
git clone --branch 0.13.0 --single-branch https://github.com/egorchenkov/anchormesh.git
cd anchormesh
export AMDEMO_PREFIX=am-lab-01
demo/anchormesh-demo test
```

The demo exercises token enrollment, WireGuard over UDP, the site filters and Babel routing.
Expect `== result: PASS` and exit code 0. Images remain cached. If interrupted, use `down`
with the same prefix in the same shell.
[Report your result](https://github.com/egorchenkov/anchormesh/issues/new?template=demo.yml).

Or step by step:

```
demo/anchormesh-demo up          # two anchors from clean systems, two sites (Debian, OpenWrt), a PC in each LAN
demo/anchormesh-demo status      # members as anchor-2 and both sites see them
demo/anchormesh-demo failover    # stop anchor-1 under a continuous ping; the sites move to anchor-2
demo/anchormesh-demo restore     # anchor-1 is back; the sites return to it
demo/anchormesh-demo down        # remove demo containers and networks
```

What it shows is described in [demo/README.md](demo/README.md).

## Architecture

```
          site LAN A                                         site LAN B
   pc ── site agent (Linux) ──┐                  ┌── site agent (OpenWrt) ── pc
                              │  WireGuard        │
                              ├──── anchor-1 ─────┤        carrier: rollout — WireGuard inside WSS on :443;
                              │                   │                 joining — plain WireGuard over UDP
                              │       ║  equal    │        anchors sync members with each other
                              └──── anchor-2 ─────┘
                       admin machine (optional): provision-anchor check | render | apply | verify
```

- **Anchors** carry the carrier: WireGuard. With the push rollout it goes inside WSS behind nginx on `:443`
  (`wstunnel`, `carrier.wss_only` closes the UDP port) where the network permits WSS.
  With token enrollment the v2 site agent supports UDP and WSS to an anchor. Anchors are equal: with the rollout each one gets the same
  bundle; on the joining path each one can issue tokens, hands out addresses after checking the member list with the
  other anchors, and gives every site the prefixes of the other sites.
- **Sites** keep one WireGuard link per anchor concurrently. With N anchors, each site has N links and the
  anchors have N×(N−1)/2 peer relationships. Babel selects a next hop per destination, not one global gateway.
  All anchors report the same roles; the bootstrap anchor may leave. Only `--routing static` uses a single
  responding via anchor. Health (`ok`, `degraded`, `down`) is reported to every anchor.
- **One network, a replaceable wrapper.** Inside it is always WireGuard and Babel; how a carrier datagram travels
  between a site and an anchor is a field of the anchor row (`carrier.wrap`, stage 1): `udp` (bare WireGuard), `wss`
  (built in, WebSocket over TLS on `:443`) or a kind provided by a plugin. A wrapper carries datagrams, not
  connections, and its probe checks that data flows, not that a port is open: with `carrier.flow` the anchor runs
  `anchor-flow serve` on its carrier address and a site runs `anchor-flow check` — at least 64 KiB each way, a stall
  after the first kilobytes is red — [CONTRACT.md](CONTRACT.md) §10.
- **Babel** (also optional in a push rollout via `carrier.babel`) lets anchors observe the routes of the interconnect or act as a standby path
  between sites with a worse priority than the primary paths.
- **Two ways to build an anchor.** A push rollout from an admin machine — one **node row** (JSON in your configuration repository) → `provision-anchor render` gives a bundle →
  `apply` installs it with the rollback timer → `verify` runs the anchor's own monitoring (the eye) — or `anchormesh init/join` on the node itself (tested in containers only, see below). The full
  contract of rows, bundles, plugins and joining is [CONTRACT.md](CONTRACT.md).
- **This repository holds no deployment data**: only code, templates, catalogs, the plugins shipped with the core
  and the manifest of binary artifacts. Your wording, defaults and private plugins live in a **site settings
  directory** (CONTRACT §9).

## Two paths: rollout and joining

| | Push rollout (`provision-anchor`) | Joining by token (`anchormesh`) |
|---|---|---|
| Status | runs real anchors | **tested in containers only** (`demo/anchormesh-demo test`, `tests/join-token-test.py`, `tests/site-agent-test.py`, `tests/site-agent-v2-test.py`, `tests/member-lifecycle-test.py`, `tests/join-bundle-test`); no production node has joined by token |
| Who acts | the admin machine over SSH, from a node row in your configuration repository | the node itself, with a one-time token |
| Carrier | WireGuard inside WSS behind nginx `:443`; `carrier.wss_only` — no public UDP port; `carrier.links[]` per site | anchors: plain WireGuard over UDP (`--listen-port`, default 51820); sites: UDP or inside the WSS door of each anchor (`anchormesh site --transport wss`), MTU 1420/1280 and MSS clamp; IPv4 only inside |
| Routing | Babel (`observe` or `standby`) next to your primary paths | Babel by default; optional static via anchor |
| Firewall | nftables `inet anchor_core`, policy drop, narrow transit, rollback timer of firewall and sshd | sites: nft table (Linux) or fw4 zone (OpenWrt), policy "closed" between sites by default, opened by rules on tags (`anchormesh policy`), every change under a rollback timer; anchors: table `inet anchormesh_policy` from the same rules |
| Monitoring, watchdog | the eye, Gatus, the pulse board, watchdog, `kernel.panic` | `anchormesh status` and health reports of sites; no eye, no watchdog |
| Plugins, isolation | yes | no |
| Sites | not managed by the core (your own router configuration) | the site agent on Linux and OpenWrt |
| Keys | the carrier key is a `secret:` file of the admin machine, pushed into the bundle | born on the node, never leave it |

**One data plane for anchors (`anchormesh up`).** Joining is only a way to enroll. After `init` or `join` an anchor
runs `anchormesh up`: it builds its own core row from the join state (carrier = the join carrier, peers = members,
plugin `join-service`), renders the bundle on the node with the same render as `provision-anchor` and runs the
bundle's `apply.sh` locally — no admin machine, no SSH. Every secret (carrier key, cluster key, WSS path, board and
Gatus tokens) is born in `/etc/anchormesh` and never leaves the node; the rendered bundle is deleted after the apply.
`provision-anchor render --node /etc/anchormesh/row.json --secrets /etc/anchormesh` on the node gives a byte-identical
bundle, and `anchormesh verify` runs the same verify as `provision-anchor verify`. After `up` the column "Push
rollout" above holds for this anchor, except: the carrier UDP port stays open (members of the cluster
peer over UDP), and the carrier interface is shared — `wg-quick@<if>` brings it up at boot, `serve` keeps its peers to
the member list. **Sites do not reach each other** through any anchor until a rule opens it — the policy between sites (CONTRACT
§7.2): tag sites with `anchormesh member NAME --tag T`, then `anchormesh policy allow tag:office tag:nas` on any anchor
(selectors `*`, `tag:T`, `site:NAME`; `anchormesh policy` shows rules and the pairs they open). Every anchor enforces
it (nft table `inet anchormesh_policy`, stateless pairs), the receiving site's filter keeps the direction.

**Trusted anchor set (`anchormesh anchor-set`).** By default a site trusts every anchor of the member list.
`anchormesh anchor-set approve NAME` on any anchor pins the trusted anchors in a signed, versioned cluster
document (HMAC with the cluster key, as the join tokens): it reaches every member by sync, and the sites use
only the pinned anchors — a new anchor of the member list is ignored until approved, `anchor-set revoke NAME`
takes one out, `anchor-set drop --yes` returns to the default. The sites follow without an agent restart
(CONTRACT §7.7, "Trusted anchor set").

**Site agent v2 (`anchormesh site`).** A site keeps its settings in `/etc/anchormesh/site.json`:
`anchormesh site --transport wss` (WireGuard inside the WSS door that each anchor publishes — `up` publishes it),
`--mtu N|auto`, `--mss on|off`, `--policy closed|open`, `--allow CIDR` / `--disallow CIDR`, `--forward on|off`,
`--lan-zone` (OpenWrt). Every change is armed with a rollback timer first (`--rollback-s`, default 300 s): confirm it
with `anchormesh site confirm` from a new session, or let it confirm itself once an anchor answers (`--auto-confirm`;
the agent's own first apply does so) — otherwise the previous settings, filter and forwarding come back. A network
with UDP closed: the agent says so after five silent rounds; `anchormesh site --transport wss --auto-confirm` then
replaces its first apply still waiting for an anchor (rolled back as `superseded`).
`anchormesh site show` prints the settings and the state. CONTRACT §7.7, "Site agent v2".

### Limitations of joining (v1)

1. **Removal, leave and key rotation.** `anchormesh remove NAME` (any anchor) and `anchormesh leave` (the node
   itself) take a member out under a tombstone that travels with the sync — a removed key is never admitted or merged
   again, so a leaked site key is revoked by removing the site. A member no anchor has seen for 30 days is expired, one
   never seen a day after admission is a ghost (`anchormesh lifetime`). Keys rotate without a loss (see [Key
   rotation](#key-rotation)): `anchormesh rekey` on a site or an anchor, `anchormesh cluster-key rotate` on any anchor —
   rotate the cluster key after removing an anchor, it still holds the old one. Anchors agree a new member's address before they give it
   (a claim to every other anchor). A missing reply or roster mismatch delays automatic allocations, not forwarding.
   Retry after convergence. Upgrade all anchors first: older nodes do not check the roster fingerprint.
   For planned removal, run `anchormesh drain on` on the departing anchor, verify the alternate routes and traffic,
   then `anchormesh remove NAME` on any remaining anchor. Verify convergence before rotating the cluster key.
   Never remove the last working path or force independent membership edits on both sides of a partition.
2. **One cluster key.** One compromised anchor compromises the whole cluster until the cluster key is rotated and
   the anchor removed (its WireGuard key goes with the removal). An anchor that joined but did not get
   the cluster key is not stuck: `serve` (and `up`) ask every anchor for it until it comes; `status` shows it missing.
3. **Policy between sites** (closed by default, rules on tags) is enforced by every anchor with nft and by the
   receiving site's filter; an anchor without nft logs that its layer is missing (the sites stay closed by their own
   filters). A rule opens whole addresses — no ports or protocols yet. Tested in containers only, not on a live
   router.
4. **Anchors without `up`** have no unit for `serve` and do not survive a reboot unless you supervise `serve`
   yourself. With `up` the bundle carries the unit `anchormesh-serve` and `wg-quick@<if>`.
5. **Transport and addressing.** Token-enrolled anchors use UDP between anchors. The v2 site agent supports UDP
   or WSS to a WSS-enabled anchor and configurable MTU/MSS. Inner traffic is IPv4 only.
6. **Prefixes are bounded and bound to the token.** A site takes only the prefixes of its token (`anchormesh token site
   --prefix`) or narrower ones, at most /20 each by default (`anchormesh limits`, per anchor), at most 16. A prefix
   that overlaps a route a site (or anchor) already has is never routed over it: the site holds it back and says so.
   The limit is per anchor, not cluster-wide: set it on every anchor. A prefix or address change (`anchormesh
   member`) needs no manual cleanup: routes and addresses no longer wanted go with the next round. Clocks: ±300 s;
   a refusal for the clock names both times and the difference.
7. **The join endpoint without `up`** (bare `serve --listen`) is plain HTTP, runs as root, has no rate limit, and one
   listener on `0.0.0.0` serves both parts. With `up` it is only behind the door `:443` (TLS; tokens pin a self-signed
   door certificate), `serve` runs as the unprivileged user `anchormesh` with CAP_NET_ADMIN only, the public listener
   is on loopback, the member listener on the carrier address, the door limits rate (6/min per address, burst 5),
   connections (4 per address) and body size, and port 7946 is open on the carrier interface only.
8. **Partial failures.** A lost join answer: the node repeats the same request and the anchor answers it again (the
   token is not lost); a node that gave up leaves a ghost that the anchors remove after a day.
9. **Clocks.** The tolerance is ±300 s; a router without NTP is refused.
10. **Backup, uninstall, logs — tested in containers only** (`anchormesh backup|restore|uninstall|logs`, see [Backup,
    restore, uninstall, logs](#backup-restore-uninstall-logs)); versions and the upgrade order — see [Versions and
    upgrade](#versions-and-upgrade). On OpenWrt the package keeps the agent and its state over a
    `sysupgrade` (tested in containers, see [the package](#openwrt-package-sysupgrade-anchor-installer)).

### Optional direct WireGuard link (0.13.0)

Use this for **one pair of advertised, non-overlapping RFC1918 IPv4 LANs**. First verify forwarding via
Babel in a dedicated table and grant the required direction with `anchormesh policy allow site-a site-b`
on an anchor. Upgrade both agents and anchors (protocol 3, state 1). Each host must already have a dedicated
WireGuard interface with one trusted peer. Restrict AllowedIPs to the opposite LAN and peer probe /32.
Disable automatic main-table routes to the opposite LAN. Check `ping -4 -I wg-peer 192.0.2.2` from A
and the reverse from B. Allow probes and forwarding in the host firewall, including OpenWrt zones.

```sh
# A: tunnel address 192.0.2.1
anchormesh site --direct-wg wg-peer br-lan 172.21.0.0/24 172.22.0.0/24 192.0.2.2
# B: tunnel address 192.0.2.2
anchormesh site --direct-wg wg-peer br-lan 172.22.0.0/24 172.21.0.0/24 192.0.2.1
```

On **each** site inspect `anchormesh site show` (`direct.path` reports selection, not delivery), test from LAN
hosts in both directions, then run `anchormesh site confirm` from a separate session before the timer expires.
Use `anchormesh site rollback` to undo a pending change. Disable and confirm `anchormesh site --no-direct-wg`
before replacing the link or downgrading. Protect the external interface with host rules even while disabled.

- Only matching forwarded LAN traffic switches. One missed probe selects reserve; recovery needs 8 seconds
  of successful probes. The selection expires after 4 seconds without renewal. ICMP cannot detect every LAN
  or MTU failure. No guarantee of uninterrupted sessions.
- Reserve table 111, `prefix_rule_pref ± 1`, mark bit `0x40000000` and `inet anchormesh_direct`.
  Require iproute2 JSON, nftables interval sets with timeouts, conntrack and interface-bound ping. Avoid
  earlier policy routes, NAT and flow offload for this pair. The agent never provisions or revokes host keys.
- The receiving site enforces the cluster grant on both paths; local `--allow` alone does not grant access.
  During isolation the last policy remains effective, so revocations may be delayed. Sites reject lower
  saved-policy revisions even after restart. On anchors the endpoint guard runs at −10 before policy at −9.

## Ports, forwarding, threat model

### Ports

| Path | Port | Who must reach it |
|------|------|-------------------|
| rollout | tcp `443` — the door (TLS; the carrier WSS on a secret path; with `sni-split` shared with one more TLS service) | sites and other anchors |
| rollout | tcp `firewall.ssh_port` (22) | the admin machine; reverse-SSH legs of sites behind CGNAT (`revtun`) |
| rollout | tcp board port (rate-limited), tcp `relays` ports | as the row declares |
| rollout | udp carrier port — only without `carrier.wss_only`; udp `service.wg_if` port — the admin host | as the row declares |
| rollout | udp `6696` (Babel) — only on carrier interfaces and `carrier.babel.host_ifs`, never on the uplink | anchors and sites over the carrier |
| joining | udp `--listen-port` (51820) — WireGuard of an anchor | sites and anchors; sites need no inbound port, only outbound UDP here (and outbound tcp 443 or 7946 to join) |
| joining, anchor after `up` | tcp `443` — the door, `POST /anchormesh/v1/join` (rate- and connection-limited); `7946` — member endpoints, open on the carrier interface only; `7947` — loopback | joining nodes; members over the carrier |
| joining, bare `serve` | tcp `7946` — `POST /v1/join` public; `/v1/members`, `/v1/cluster-key`, `/v1/report` answer only on the carrier address | joining nodes; members over the carrier |

With the rollout the input chain also accepts ICMP, DHCP replies (udp 68), the board port on carrier interfaces and
everything that arrives on the service channel `service.wg_if`; everything else is dropped; host services are opened with the `host-roles` plugin, plugin ports with
`isolation.publish`. An anchor after `anchormesh up` has the same filter (plugin `join-service` adds the member port
on the carrier interface). A bare joining node opens nothing: if the host has a firewall, open its ports yourself.

### Forwarding

- **Rollout.** `net.ipv4.ip_forward = 1` is set by the core, but the `forward` chain of `inet anchor_core` has policy
  drop: only the isolated plugin namespace to the uplink, Babel standby transit between site prefixes, `service.transit`
  and what `host-roles` lists.
- **Joining.** Site to site passes an anchor only by a rule of the policy between sites (closed by default; table
  `inet anchormesh_policy`, kept by `serve`, also on an anchor without `up` when nft is there).
  A bare anchor and a site router must forward by your own choice; the product enables neither, and once forwarding
  is on nothing filters it.

### Threat model

The full model — assets, actors, every entry point and how it is authenticated, how the cluster key is handed out,
the carrier wrapper against middleboxes, the review log — is in [THREAT-MODEL.md](THREAT-MODEL.md).

- **Trusted:** the admin machine and its secrets directory (rollout); every anchor holding the cluster key (joining).
  Losing one of them means losing the network. The hosting provider of an anchor sees everything on that VM.
- **Tokens** are bearer credentials: single use, lifetime ≤ 24 h, HMAC with the cluster key, checked in constant time,
  the secret never travels. An anchor token is as powerful as the cluster key.
- **A network observer** sees only TLS to `:443` with the rollout and with joining through an anchor after `up`
  (plus WireGuard over UDP between members); joining a bare `serve` is plain HTTP: names, public keys, endpoints and
  prefixes are visible, but an observer can neither forge an answer nor learn a secret.
- **Spoofing.** Member endpoints trust the carrier source address, which WireGuard authenticates, and answer only when
  the route back to it goes into the carrier; a spoofed source from outside cannot complete the TCP handshake.
- **Sites** (joining) are closed to each other by default (anchors and agent v2; rules on tags open pairs); a site claims only the prefixes its token
  allows, within the size limit, and never takes over a route an anchor or a site already has.
- **Plugins** (rollout) run in a network namespace that reaches neither private ranges nor the interconnect
  (`provision-anchor isolation` proves it).
- **Keys.** A leaked site or anchor key: `anchormesh remove` (revoked for good) or `anchormesh rekey` on the node (the
  old key is retired cluster-wide); a leaked cluster key or a removed anchor: `anchormesh cluster-key rotate` — tokens
  of the old key are refused everywhere, an anchor that missed it issues and admits nothing until it fetches the new
  one. A rotation request is proved by the old WireGuard key (the carrier source address), so only the node itself
  rotates its key; an admin replaces a key by removing the node and joining it again.
- **Not covered yet:** denial of service on the join endpoint, ports in inter-site rules.

Something does not work: [TROUBLESHOOTING.md](TROUBLESHOOTING.md) — symptom → check → action, every error code.

## Reference

### Anchor planes

| Plane | What is installed |
|-------|-------------------|
| carrier | WireGuard `carrier.wg_if` inside WSS (`wstunnel` behind nginx :443, the path is a secret) |
| carrier Babel | `carrier.babel` (+ link-local `carrier.address6`): unit `anchor-babeld`; mode `observe` — neighbours and their routes are visible (`anchor-babel dump`), nothing goes into the kernel |
| Babel standby | `carrier.babel.mode = standby` + `carrier.babel.standby`: `kernel_priority` worse than the primary paths, `accept` — site prefixes per carrier interface, `deny` — explicit denials (default included); transit only between sites |
| Babel on host interfaces | `carrier.babel.host_ifs`: interfaces the host already owns (one site each, e.g. an existing WireGuard pair); the core does not create them — their keys, link-local address and AllowedIPs (`fe80::…`, `ff02::1:6`) belong to the host — but lists them in `babeld.conf`, opens udp 6696 on them and lets `standby.accept` name them; test `tests/babel-host-ifs-test.py` |
| carrier links | `carrier.links[]` — one WireGuard interface per site (exactly one peer, link-local `address6`, its own `listen_port` behind wstunnel only) |
| service channel | direct UDP WireGuard `service.wg_if` to the admin host; optional `service.transit` — a spare carrier of the admin to the sites (forward only from the channel peers to listed site prefixes, SNAT to the carrier address; `inbound: true` — the way back without SNAT) |
| management behind CGNAT | receiver of reverse-SSH legs: user `revtun`, keys with `permitlisten`; `revtun.client_alive` — own sshd keepalive |
| relays | role `revtun-relay` (haproxy with retries) from `relays` of the row |
| monitoring | pulse board (witness-board; optional — `board` absent/null or `--no-board`; `board.managed_by` — the board is installed by its own installer), Gatus of the anchor, the eye `anchor-eye` (timer, all planes) |
| watchdog | softdog/hardware + `RuntimeWatchdogSec`, `kernel.panic=10`, `panic_on_oops=1` |
| door :443 | nginx http (TLS, carrier WSS); `carrier.wss_only` — the carrier UDP port is not public |
| firewall | nftables `inet anchor_core` / `ip anchor_core_nat`, policy drop |
| plugin isolation | network namespace `isolation.netns`: veth to the uplink only, private ranges, the interconnect and LANs denied |

Optional planes come as plugins (below): a shared `:443` by SNI, services that live on the host besides the core.

### Admin commands (push rollout)

```
bin/provision-anchor check   --node F [--plugin D ...] [--site S]   # row schema (exit 1 — errors)
bin/provision-anchor render  --node F [...] OUT                      # bundle into OUT (installs nothing)
bin/provision-anchor apply   --node F [...]                          # render -> node -> apply.sh -> verify
bin/provision-anchor verify  --node F [...]                          # the eye + verify hooks of plugins
bin/provision-anchor probe   --node F [...]                          # live requests to the planes from the admin machine
bin/provision-anchor isolation --node F                              # a plugin-namespace client reaches none of our addresses
bin/provision-anchor status  --node F [--json] [--watchers W]        # read-only summary (CONTRACT §7.5)
bin/provision-anchor remove  --node F [...]
```

Secrets are `secret:<file>` references; the files live in the node secrets directory of the admin machine
(`~/secrets/anchors/<node>/`, 0600, configurable in the site settings). Binary artifacts — `artifacts.json`
(version + sha256), files in `~/.cache/anchor-core/artifacts/<name>-<version>-<arch>`.

**Door certificate (`tls.mode`).** `self-signed` — `apply.sh` creates the pair on the node; `pushed` — the admin
issues the pair and puts it into `/etc/anchor-core/tls/<name>/` **before** `apply` on a clean node. `probe` requires
`pushed` and a chain to a trusted CA for `tls.name` valid for ≥ 14 days (`tls/trusted`).

**Never lose management.** `apply.sh` arms a rollback timer of the firewall and sshd on the node
(`firewall.rollback_s`); only a NEW ssh connection after the change disarms it. No login — the node restores the
previous access by itself.

**Foreign files are never overwritten blindly.** Before packages and files `apply.sh` runs `anchor-preflight`: a
bundle file that already exists on the node, differs from the render and is not owned by the core (not in the previous
`/etc/anchor-core/manifest.tsv`) is foreign — the list and exit code 3, the node is not changed. A byte-identical file
is adopted (`/etc/anchor-core/adopted.list`, `remove.sh` keeps it). `board.managed_by`: the board must exist and know
the eye tokens, otherwise code 4. Plugins add their own preflight hooks (`sni-split`: code 5).

### Joining by token

Next to the push rollout from the admin machine, nodes can join by themselves (`bin/anchormesh`, run on the node as
root; CONTRACT §7.7). **Tested in containers only** (`tests/join-bundle-test` for anchors with `up`); read
[the limitations](#limitations-of-joining-v1) first. Put the product where the service user can read it
(`/opt/anchormesh`, `chmod -R a+rX`), install `wireguard-tools` and give `up` the binary artifacts (`artifacts.json`)
and the pulse board code (without a board — `up --no-board`, the code is not needed).

```
anchormesh init  --name anchor-a --endpoint 203.0.113.10:51820 --cidr 10.100.0.0/24   # first anchor
anchormesh up    --host anchor-a.example.net --public-ipv4 203.0.113.10 \
                 --artifacts /var/cache/anchormesh/artifacts --no-board
anchormesh confirm                     # from a NEW ssh session, within firewall.rollback_s (300 s)
anchormesh verify                      # the same verify as provision-anchor verify
anchormesh token anchor --name anchor-b --ttl 1h        # printed once; the endpoint is the door, the cert is pinned
anchormesh join  <token> --name anchor-b --endpoint 198.51.100.20:51820             # on a clean node
anchormesh up --host anchor-b.example.net --public-ipv4 198.51.100.20 --artifacts /var/cache/anchormesh/artifacts --no-board
anchormesh confirm                     # from a new SSH session
anchormesh verify
anchormesh token site --ttl 1h --prefix 192.168.10.0/24 # on any anchor, the joined one too; the prefix is bound
anchormesh join  <token> --name site-1                                              # on a site: takes the token's prefix
anchormesh status | sync | row [--full] | render OUT    # members; pull members; row of up; bundle for inspection
```

`up` keeps its options in `/etc/anchormesh/up.json` and its row in `row.json`; run it again after members change
(the carrier config used at boot then lists them; `serve` keeps live peers in between). Without `up` an anchor runs
the bare `serve --listen 0.0.0.0:7946` of v1 under your own supervisor.

The private WireGuard key never leaves the node, the token secret never travels (the request and the answer are
HMAC-ed with it), the cluster key goes to anchors over the carrier only. State: `/etc/anchormesh` (0700, keys 0600).

#### OpenWrt package, sysupgrade, anchor installer

**Site on OpenWrt — the package.** `packaging/openwrt/build-pkg` builds `anchormesh-<v>-rN.apk` (OpenWrt 25.12+,
apk-tools 3: `apk mkpkg`, locally or in a container `alpine:3.23`) and `anchormesh_<v>-rN_all.ipk` (24.10 and
earlier, opkg). Architecture independent; Depends — `agent/openwrt-deps`; unsigned:
`apk add --allow-untrusted ./anchormesh-0.13.0-r1.apk` or `opkg install ./anchormesh_0.13.0-r1_all.ipk`, then
`anchormesh join TOKEN --name NAME --prefix LAN/CIDR` and `/etc/init.d/anchormesh-agent start`. The package installs
the files of `agent/install.sh --platform openwrt`, enables the service and keeps the state `/etc/anchormesh` on removal
(`anchormesh leave` first).

**sysupgrade.** The package ships `/lib/upgrade/keep.d/anchormesh`: the state, the product, the procd service and its
boot link `/etc/rc.d/S95anchormesh-agent` (and `/usr/bin/wstunnel` if present) go into OpenWrt's own configuration
backup. After the flash preinit restores them; the service starts `agent/anchormesh-agent-run`, which finds the
dependencies missing on the new firmware, installs them from its feed (`apk`/`opkg`, retried with a backoff until the
uplink is up — the router needs the internet once) and starts the agent with the same key and address: the site is
back without a new join. A newer package release installs over the restored files. An image built with the package
(image builder, attended sysupgrade) needs no download at all.

**Clean anchor installation from release 0.13.0.** Read the OS requirements below. Keep an independent way into the server. Check out tag `0.13.0` on each server and run the commands as root from the repository root. Substitute your DNS names, IP addresses and a network range that does not overlap your subnets.

[artifacts.json](artifacts.json) lists the sources and SHA-256 digests. Place the unpacked wstunnel executable and the image’s `/gatus` binary in `/var/cache/anchormesh/artifacts/` as `wstunnel-10.7.1-amd64` and `gatus-5.37.0-amd64`. The installer verifies both files. The pulse board and its service templates are separate, so this example uses `--no-board`.

On the first anchor run

```sh
sh bin/install-anchor --init --name anchor-a --host anchor-a.example.net --public-ipv4 203.0.113.10 \
   --cidr 10.100.0.0/24 --no-board
```

The installer runs `up` and `verify`. Once verification passes, open a new SSH connection. Check access and confirm within 300 seconds or the firewall and SSH settings will roll back. In the new session run

```sh
/opt/anchormesh/bin/anchormesh confirm
/opt/anchormesh/bin/anchormesh verify
```

**Add an anchor.** On the first anchor run `/opt/anchormesh/bin/anchormesh token anchor --name anchor-b --ttl 1h`. Transfer the one-time token securely. On the second anchor set the shell variable `ANCHOR_TOKEN` without saving it in shell history. The token is passed as a command argument. Restrict access to the process list.

```sh
sh bin/install-anchor --join "${ANCHOR_TOKEN:?}" --name anchor-b --host anchor-b.example.net \
   --public-ipv4 198.51.100.20 --no-board
unset ANCHOR_TOKEN
```

On the second anchor repeat the check and confirmation from a fresh SSH session. If a signed trust list is already in use, verify the new anchor and run `/opt/anchormesh/bin/anchormesh anchor-set approve anchor-b` on an existing anchor. Check the list with `/opt/anchormesh/bin/anchormesh anchor-set show`.

**Standalone Linux client without a LAN.** On an anchor run `/opt/anchormesh/bin/anchormesh token site --name host-a --ttl 1h` without `--prefix`. On a clean systemd client prepare Python 3, WireGuard, wireguard-tools, iproute2, nftables and babeld. Keep independent access and set `SITE_TOKEN` as for the anchor token. Run each command separately as root from the repository root. Stop on any error.

```sh
sh agent/install.sh --platform linux
anchormesh join "${SITE_TOKEN:?}" --name host-a
unset SITE_TOKEN
anchormesh site --forward off
systemctl start anchormesh-agent
anchormesh site show
```

Check connectivity and open a fresh SSH session. Run `anchormesh site confirm` before the timer expires (300 seconds by default). Check `anchormesh status` and `sysctl net.ipv4.ip_forward`. The `--forward off` option prevents the agent from enabling forwarding. It preserves the existing kernel setting. Omitting a LAN prefix alone does not disable forwarding. Review the firewall and grant only the required connections with `anchormesh policy`.

##### Linux anchor system requirements

You need root access, systemd, a kernel with WireGuard and nftables, access to package repositories, and the artifacts for the node's architecture listed in `artifacts.json`. Prepare the pulse board code and service templates for the standard installation. Replace the example addresses and names with the anchor's actual public IPv4 address and DNS name.

The 0.13.0 RC9 (`b282a88`) compatibility check covers the first anchor with a pulse board on x86-64. It includes a clean installation, confirmation from a new SSH session, and verification after a reboot.

- **Debian 13, systemd 257.** Passed the full check. This is the Debian baseline for new deployments.
- **Debian 12, systemd 252.** Passed the full check for existing deployments.
- **Ubuntu 24.04, systemd 255.** Passed the full check for existing deployments.
- **Ubuntu 26.04, systemd 259.** Passed the full check with local configuration. Before running `--init`, add `/etc/anchormesh/wg.key r,` to `/etc/apparmor.d/local/wg` and reload the AppArmor profile for `wg`. With a hardware watchdog, check that the driver is allowed to load and starts at boot. The test VM required enabling the virtual `i6300esb` driver.

On build `b282a88`, the first anchor installed with `--no-board` failed the Gatus 5.37.0 check. The updated configuration for `--no-board` adds a loopback health check. Gatus startup and delivery of `anchor-eye` results have been verified with this configuration. The clean-install and reboot results above cover the standard installation with a board.

Regular testing focuses on newer OS releases. The older releases listed here retain their documented test results for existing nodes.

**Probe "data flows".** An anchor with `carrier.flow` publishes the port in its member record; a site checks its own
path with `anchormesh flow` (64 KiB each way per anchor through the carrier; a freeze after the first 16 KiB is red,
exit 1), the agent repeats it every 10 minutes and reports it with the health (`flow` in the report on the anchors).

#### Optional local adapters for individual links

By default there is no configuration file. In a Babel cluster, a node using a separate UDP adapter can store a JSON object in `peer-links.json` inside its state directory. For example, `{"east":52001}` sends traffic for the existing anchor `east` to a listener on `127.0.0.1:52001`. The administrator must provide and monitor the listener. On a site use UDP transport. The adapted site link uses MTU 1280 and the other links retain their configured MTU. An anchor may use `null` instead of a port to omit the initial endpoint and let WireGuard learn it from the peer. This does not clear an already learned address.

Only existing eligible peers are used. Remove stale entries before reusing names. The file is local and included in state backups. Use an ordinary file readable by the service, with no duplicate names. Invalid settings stop link setup. Prepare the adapter and configuration before starting the agent. Keep an independent management connection while testing.

#### Key rotation

Babel clusters only (static: refused). Make-before-break by routing — WireGuard forbids two peers with the same
AllowedIPs and Babel needs one peer per link, so the rotation never runs two keys on one link; it moves the traffic
off a link first:

```
anchormesh rekey [--json]                 # on a site or an anchor: a new WireGuard key, no packet lost
anchormesh cluster-key [show]             # generation, fingerprint, who made it; stale if a newer one is not here
anchormesh cluster-key rotate             # on any anchor: a new cluster key; the others fetch it over the carrier
```

- **A site** drains Babel off one link (udp 6696 dropped on it by an element of nft set `inet anchormesh_drain` with a
  timeout), waits until Babel has moved the routes to the other anchors, asks that anchor over the link
  (`POST /v1/rekey`, the old key proves it) to peer the new key on its link to this site only, puts the new key on
  that link (`wg.key.next`), checks the link answers, lifts the drain, lets Babel settle, then the next link. At the
  end every anchor that answers takes the new record (rev+1) and the old key gets a tombstone with reason `rotated`
  (never admitted or merged again; the member stays); anchors that missed it take it by sync. An anchor off the
  network is skipped: its link takes the new key once it is back.
- **An anchor** drains Babel off all its site links (the sites route through the other anchors), the other anchors
  take its new record, it switches itself, the sites learn its new key from the other anchors in their next round;
  the drain lifts when every site link handshakes on the new key (`--wait-s`, 120 s). The only anchor of a cluster
  cannot rotate (nobody would tell the sites its key) — join a second one first. Under `up` the new key is written
  into `/etc/wireguard/<if>.conf` as well.
- **The cleanup.** A rotation broken in the middle is finished by running `anchormesh rekey` again (`rekey.json` keeps
  the links done; `status` shows it); a drain left behind lifts by itself (120 s). The last path cannot be drained (a
  site with one anchor): its switch costs a handshake.
- **The cluster key** has a generation `{gen, changed, by, fp}` (fp — sha256 prefix of the key). Anchors see a newer
  generation in each other's member answers and fetch it from the anchor that has it (checked against fp); until then
  they are stale — no tokens, no admissions (`key_stale`). Tokens carry the generation; a token of an older key is
  refused (`token_old_key`). Any anchor rotates, any anchor may be off: it fetches the key when it is back; an anchor
  cut off from every other one keeps the old key until it reaches one.
- **Measured in containers** (ping LAN to LAN every 0.1 s): a site with three anchors and an anchor — 0 packets lost;
  a site while one of three anchors is off — 3–4 packets (0.3 s), a Babel retraction race (CONTRACT §7.6).

#### Versions and upgrade

Every build has a product version, a protocol with a window and a state format (`lib/anchor_version.py`; CONTRACT
§7.7 "Versions and upgrade"):

```
anchormesh version [--json]               # this build: version, protocol (and the oldest it talks to), state format;
                                          # what every member runs (anchors tell it in the sync, sites in reports)
python3 NEW/bin/anchormesh version --check   # the NEW build, before it is installed: exit 1 if a member is out of its window
anchormesh drain [on|off] [--ttl 600]     # an anchor moves the sites off itself (Babel dropped on its site links)
```

- **Protocol.** Every request and answer between nodes carries `Anchormesh-Proto` and `Anchormesh-Version` (no header
  — protocol 1, a build before versions); a token carries the protocol of its anchor. A node out of the window gets a
  clear refusal that names both versions and what to upgrade: the anchor answers `426 proto_old` before anything else
  (no admission, no token spent), a node drops an answer of a too old peer (`peer_old`) and says so in its log, a
  joining node stops before it sends anything (`token_proto_old`). A release keeps the window wide enough for the
  release before it, so a cluster always upgrades one node at a time.
- **Carrier wrapper** (CONTRACT §10). Protocol 3 keeps the wrapper contract: a node tells the wrapper kinds it carries
  (`udp`, `wss`) and, a site, the kind its carrier uses; an anchor's record carries its wrapper — the door (`wss`) and
  the port of the probe "data flows" (`flow`). An anchor that publishes the probe admits only nodes that run it: a
  joining node below protocol 3 gets `426 wrap_old` naming the anchor, the probe port and both versions (nobody
  admitted, no token spent); members already in keep their control plane and are named in `version --check` and in
  the anchor's log ("the probe does not run there"). `version --check` of a new build exits 1 when a member uses a
  wrapper kind the new build does not carry (`member:kind`) — the upgrade would cut that carrier; a site below
  protocol 3 has not told its kind and counts as using every kind the anchors offer.
- **State.** `cluster.json` carries its format (`v`) and the build that wrote it (`product`). A newer format is
  refused (`state_newer` — no downgrade over it); an older one is migrated, and written by `serve`/`agent` when they
  start (a read-only `version --check` never changes the state the running build reads).
- **Upgrade of an anchor without the network going down** — one anchor at a time:
  1. `python3 NEW/bin/anchormesh version --check` — exit 0;
  2. `anchormesh backup` — for a rollback over a changed state format (`anchormesh restore --force` brings it back);
  3. only if the release restarts the data plane (babeld, WireGuard, a reboot): `anchormesh drain` — the sites route
     through the other anchors; the drain lifts by itself after `--ttl` should the upgrade die;
  4. stop `serve` (`systemctl stop anchormesh-serve` under `up`), install the new build, start `serve`; if the release
     changes the bundle of `up`, run `anchormesh up` again instead (it re-applies the planes — drain first; this path
     is not measured yet);
  5. wait until `anchormesh version` on it lists the other anchors' versions (it syncs again);
  6. `anchormesh drain off`; then the next anchor;
  7. the wrapper kept: the anchor's record on the other anchors and the sites still has its door and its probe, and on
     a site `anchormesh flow` exits 0 — at least 64 KiB each way through every anchor (a path that freezes after the
     first 16 KiB is red here, never in a ping).

  Then the sites: `agent/install.sh` of the new build and a restart of the agent. A code-only upgrade does not touch
  the data plane (WireGuard and babeld keep running), so it needs no drain. `status` says "an upgrade in progress"
  while versions differ. Rollback: the previous build (with the backup if the state format changed).
- **Measured in containers** (`tests/upgrade-test.py`, ping LAN to LAN every 0.1 s, three anchors and two sites on
  the build before versions upgraded one at a time; three runs): a code-only upgrade of an anchor and of a site — 0
  packets lost; an anchor with a drain — 0–6 packets (0.6 s at most, the retraction race of a hard drain); babeld of
  an anchor restarted without a drain — 4 packets (0.4 s); a reboot or a re-created WireGuard interface under a drain
  is not measured yet; an anchor out of the
  window installed anyway — its control plane refused on both sides with the reason, LAN to LAN keeps working.
  With the wrapper (`tests/upgrade-wrap-test.py`: two anchors with a WSS door and the probe, two sites over WSS, the
  build before protocol 3 upgraded): each anchor upgrade — 0 packets lost, the door and the probe kept, the probe
  moved 256 KiB each way through the upgraded anchor in 0.5 s; a build without `wss` refused by `version --check`.

#### Backup, restore, uninstall, logs

```
anchormesh backup [FILE|-]                # a copy of the state: tar.gz, MANIFEST.json with sha256 of every file;
                                          # 0600, default /var/backups/anchormesh/<name>-<UTC time>.tar.gz; '-' stdout
anchormesh restore --check FILE           # check a copy (nothing written)
anchormesh restore FILE|- [--force]       # on a clean node: the copy becomes /etc/anchormesh (--force: a state that
                                          # is there is kept aside as /etc/anchormesh.before-restore-<ts>)
anchormesh uninstall [--force] [--keep-state] [--keep-product] [--purge-deps]   # leave + remove what it installed
anchormesh logs [-n 100] [-f] [--since T] # the journal of the product
```

- **The copy carries the keys** — the private WireGuard key and, on an anchor, the cluster key (an anchor's copy is as
  powerful as an anchor token). Keep it like a key; copy it off the node: `ssh root@node anchormesh backup - > node.tgz`.
  It is taken under the state lock, so the services keep running. Back up again after `rekey`: a copy with a retired
  key is refused by the cluster.
- **Restore on a clean node** (the original is gone — two nodes with one key fight over one WireGuard peer): put the
  product on the node, `anchormesh restore node.tgz`, then an anchor — `sh bin/install-anchor` again (the state is
  there: `up` with the saved options) and `anchormesh confirm` from a new ssh session; a site — start its agent service.
  The node comes back with the same key and carrier address; the other members need nothing. The node moved to another
  address: `up --public-ipv4 IP` and `anchormesh member NAME --endpoint HOST:PORT`. The copy is checked before anything
  is written: plain files under `state/` only, every sha256, a backup and state format this build reads.
- **Uninstall** leaves the cluster first (the anchors are told over the carrier and keep a tombstone `left`; if none
  answers — refused unless `--force`), then removes the carrier, links, babeld, the product's nft tables and site filter
  (fw4 zone on OpenWrt), the core bundle of `up` (its `remove.sh`: units, the core filter, sshd drop-ins — the system's
  own sshd configuration is in force again; the watchdog stays armed), the unit of `serve` and its user, the agent
  service (systemd unit / procd service, boot link, sysupgrade keep list; the OpenWrt package through `apk del` /
  `opkg remove` — the packages it pulled in stay, another configuration may use them since; `--purge-deps` removes
  them too; packages of Debian stay as well), the commands, the product directory (never a source checkout) and the state. A core rolled out by
  `provision-anchor` is left to `provision-anchor remove`. Backups in `/var/backups/anchormesh` stay. It ends with a
  check of the node: `UNINSTALL OK` (exit 0) or the leftovers named (exit 1). The uplink, its addresses and routes and
  sshd are never touched — the node stays reachable. Run it over the uplink: a session that comes over the carrier
  itself is refused (leave would cut it; `--force` anyway); a closed terminal does not stop it half-way, and a run
  broken anyway is finished by running it again.
- **Logs.** The services write to the system journal; `anchormesh logs` reads the right one:

  | where | what |
  |---|---|
  | `journalctl -u anchormesh-serve` | anchor: admissions and refusals, sync, policy, versions, expiry, key rotation |
  | `journalctl -u anchormesh-agent` | site (Linux): carrier, chosen anchors, filter, rollbacks, the probe "data flows" |
  | `logread -e anchormesh` | site (OpenWrt): the agent under the tag `anchormesh-agent-run` (RAM — set `log_file` of `/etc/config/system` to keep it over a reboot) |
  | `journalctl -u anchor-eye -u anchor-access-rollback -u wg-quick@am0` | anchor after `up`: the eye of the planes, the access safeguard, the carrier |
  | `/var/log/nginx/anchor-door.access` | anchor after `up`: requests through the door :443 (logrotate) |
  | `/etc/anchormesh/babeld.log` | babeld of the node: rotated by `serve` / the agent above 8 MiB (`babeld.log.1` … `.4`, the oldest goes) |
  | `/etc/anchormesh/health.json`, `reports.json` | the last health of the node; on an anchor — the reports of members |

- **Measured in containers** (`tests/ops-test.py`): a cluster of two anchors (`install-anchor`) and two sites
  (Debian with systemd, OpenWrt 25.12 with the package); the copy of anchor a2 taken while it runs, a2 destroyed, a new
  clean node restored from the copy and `install-anchor` run again — the same key and carrier address, verify green,
  a1 and both sites have a fresh handshake with it and ping its carrier address, health ok; uninstall of both sites and
  of a2 — `UNINSTALL OK`, no unit, nft table, interface, route, state or product left, the default route kept, a new ssh
  session logs in (on OpenWrt the router answers, fw4 valid, the packages it pulled in kept); a1 keeps them as left.
  70/70. Known: after `remove.sh` the slice `anchor-monitor.slice` is stopped but stays referenced in systemd's memory
  (inactive, no file) until a reboot.

For site routing and the optional static mode, see CONTRACT §7.7.

### Plugins

A plugin is a directory with `plugin.json`: fields in its namespace of the row, an optional render module with
hooks (`validate`, `env`, `packages`, `transform`, `files`, `nft`, `eye_checks`), optional node hooks
(`preflight`, `pre`, `install`, `post`, `verify`, `remove`), eye fragments and an external probe. The row names the
plugins it needs in `plugins`; they are found in the site's `plugins/` and in the core `plugins/`. The core knows
nothing about what a plugin does — the full contract is [CONTRACT.md](CONTRACT.md) (§8 — render hooks).

Shipped with the core:

#### `sni-split` — public :443 shared by SNI

When `:443` of the host is already used by another TLS service, the door goes **behind the split**: nginx `stream`
with `ssl_preread` holds `:443`, the door names and an empty SNI go to the http door on `127.0.0.1`, everything else
goes to the backend. TLS is not terminated at the split.

```json
"plugins": ["sni-split"],
"door": {"sni_split": {"door_listen": "127.0.0.1:8445", "backend": "127.0.0.1:8446",
                       "names": ["entry.example.net", "*.apps.example.net"], "backend_proxy_protocol": false}}
```

- Door names: `tls.name`, `host` and `names` (`*.zone` — one label in the zone, a regex key of the map; exact names
  win). The split sends **PROXY protocol** to the door (`real_ip_header proxy_protocol` — the door log sees the real
  client); to the backend only with `backend_proxy_protocol: true`, otherwise an internal unix hop strips it.
  `http2` is off behind the split (nginx 1.24 does not know `http2 on`; the carrier WSS is HTTP/1.1 Upgrade).
- Files: `/etc/nginx/modules-enabled/99-anchor-core-stream.conf` (main context, after `50-mod-stream.conf`) and the
  door vhost with a different `listen`. Package `libnginx-mod-stream`.
- Order: preflight refuses (code 5) while `:443` is held by something other than nginx — first move the backend to
  its `127.0.0.1:<port>` under a timed rollback (`at now + 15 minutes`), then `apply`. Rollback: remove the stream file
  and `sites-enabled/anchor-core.conf`, `nginx -t && systemctl reload nginx`, return the backend to `0.0.0.0:443`.

#### `host-roles` — services that live on the host besides the core

The core chains have `policy drop`, so a service that was on the host before the core is listed explicitly:

```json
"plugins": ["host-roles"],
"host_roles": [{"name": "vpn", "input": [{"proto": "udp", "port": 51830}, {"iif": "wg-vpn"}],
                "forward": [{"iif": "wg-vpn", "oif": "eth0"}, {"iif": "eth0", "oif": "wg-vpn", "established": true}]}]
```

`input`: `{proto, port: N | "A-B", saddr?}` or `{iif}`; `forward`: `{iif, oif, established?, saddr?, daddr?}`. Rules
go to the end of `input`/`forward` (after the isolation rules). The validator rejects core ports (also behind
wstunnel), the namespace veth, carrier interfaces, the whole input of the uplink/`lo` and the service channel.

### Site settings and languages

Service texts are catalog-driven: English by default, Russian included (`locale/ru`). A site settings directory
(`--site`, `$ANCHOR_SITE`, `~/.config/anchor-core/site`) chooses the language, overrides any text or template,
adds private plugins and default paths (CONTRACT §9). Example `site.json`:

```json
{"locale": "ru", "registry_fields": ["retired"], "defaults": {"secrets": "~/secrets/anchors/{name}"}}
```

### Tests

- `tests/plugins-test.py` — plugins and catalogs on the synthetic row `examples/node.example.json` (no hosts).
- `tests/node-hooks-test.py` — node phases of plugins on a stand root: `preflight.d` (exit code propagation, sni-split
  `:443` check with a fake `ss`), `remove.d`.
- `tests/anchor-babel-check-test.py` — `anchor-babel check` against canned babeld dumps.
- `tests/join-token-test.py` — joining by token: token limits and refusals offline; in containers (docker) init on one
  anchor, join of a second anchor from a clean system, a site by a site token issued on the joined anchor, ping over
  the carrier both ways, live refusals, no secrets in state, logs or the repository.
- `tests/site-agent-test.py` — the site agent: health, reports, platform, install.sh, site-to-site routes and the via
  anchor offline; in containers Linux and OpenWrt sites join, learn a later anchor, report and repair themselves.
- `tests/site-agent-v2-test.py` — site agent v2 in containers (Debian with nft, OpenWrt 25.12 with fw4, a PC in each
  LAN): UDP and WSS transport (carrier alive with UDP dropped), MTU, policy closed between sites and `--allow`, the
  rollback timer (lost carrier, unconfirmed change, lost timer, OpenWrt firewall restored byte for byte).
- `tests/member-lifecycle-test.py` — member lifecycle: tombstones, versions, lost answers, lifetime offline; in
  containers (two anchors, Debian and OpenWrt sites) a prefix change and an address move without manual cleanup, a
  ghost and an expired member removed on both anchors, a removal that an anchor offline at the time does not undo,
  `leave` (Debian) and `leave --force` (OpenWrt, fw4 sections removed).
- `tests/address-key-test.py` — prefixes, addresses, the cluster key: the race of two anchors and the partition
  offline; in containers (two anchors, Debian and OpenWrt sites) a missed cluster key fetched by `serve` alone, a
  prefix over the limit or not bound to the token refused, a site keeping its own route, a clock 10 min ahead refused
  with both times, six nodes joining at once through both anchors with six different addresses.
- `tests/key-rotation-test.py` — key rotation: overrides, commit, `rotated` tombstones, sync, cluster key generations
  offline; in containers (three anchors, Debian and OpenWrt sites, a ping LAN to LAN every 0.1 s) a site rotates, a
  site rotates with an anchor off, an anchor rotates — no packet lost; the cluster key rotated with one anchor off,
  an old token refused, the anchor back fetches the key, a second rotation from another anchor.
- `tests/upgrade-test.py` — versions and upgrade: headers, the window, state format and migration offline; in
  containers the build before versions on three anchors and two sites (Debian, OpenWrt) upgraded one at a time by the
  documented order with a ping LAN to LAN every 0.1 s, a mixed cluster shown, a build out of the window refused with
  the reason on both sides (join, sync, reports), a rollback refused over a newer state and done with the backup.
- `tests/ops-test.py` — backup, restore, uninstall, logs: the archive and every refusal of restore offline; in
  containers a cluster of two anchors (`install-anchor`) and two sites (Debian, OpenWrt package), an anchor destroyed
  and restored on a clean node from its copy (same key and address, back in the cluster), uninstall of both sites and
  of the anchor without traces with ssh kept, the logs of serve and of the agent.
- `tests/join-bundle-test` — one data plane in containers (systemd): `init` + `up` on one anchor, `join` through its
  door + `up` on a second, a site joins through the door of the second; same verify as the rollout, bundle identical to
  `provision-anchor render`, join only via `:443` (7946/7947 closed outside, rate limit), `serve` unprivileged with
  split listeners, keys never leave their node, restart of an anchor (`ART`, `WB` — artifacts and the board code).
- `demo/anchormesh-demo test` — the demo end to end: LAN to LAN through the anchors, failover and return.
- `tests/openwrt-package-test.py` — the OpenWrt package and the anchor installer: packages offline (structure,
  Depends, keep list); in containers two anchors by `bin/install-anchor` (one command each, verify, the probe
  `carrier/flow-data`), OpenWrt 25.12 (.apk) and 24.10 (.ipk) on a stand firmware with procd: install from the feed,
  join through the door, `anchormesh flow`, `sysupgrade -b` → a clean image restored by preinit → dependencies back,
  same key and address, a newer release over the restored files.
- `tests/troubleshooting-test.py` — TROUBLESHOOTING.md / .ru.md: every error code in the index, quoted keys and
  commands real, no private names; in containers every check command of the guide on an anchor, a Debian and an
  OpenWrt site, and the 16 KB stall seen by `anchormesh flow`.
- `tests/clean-install-test --node F` — clean install of the core alone on a freshly reinstalled node (from the admin
  machine: empty node → check → apply → no plugins → planned reboot → watchdog → verify).

### Layout

```
bin/provision-anchor   admin CLI (push rollout)
bin/anchormesh         node CLI: joining by token (init, token, join, serve, sync, status, row)
lib/anchor_core.py     row schema, bundle render, plugin loading
lib/anchor_i18n.py     message catalogs
lib/anchor_join.py     joining by token
locale/<lang>/         catalogs (core, cli, node) and localized templates
node/                  what runs on the node: apply.sh, anchor-preflight, remove.sh, anchor-netns, anchor-eye,
                       anchor-babel, anchor-isolation-test, anchor-access-rollback
plugins/               plugins shipped with the core (sni-split, host-roles)
templates/             systemd units, sshd/sysctl/haproxy/nginx configs
bin/install-anchor     an anchor on a clean Debian/Ubuntu node in one command
agent/                 site agent install (systemd unit, OpenWrt procd script, start script, sysupgrade keep list)
packaging/openwrt/     the OpenWrt package (.apk, .ipk) of the site agent
demo/                  the demo in containers
examples/              a synthetic node row
artifacts.json         binary manifest (wstunnel, gatus, witness-board)
LICENSE                Apache License 2.0
```

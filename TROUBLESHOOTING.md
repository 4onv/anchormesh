# Anchormesh troubleshooting

For the admin of a cluster who did not build it. Each section goes **symptom → check → action**. The checks are
read-only: they change nothing on the node. The actions say what they change and how to undo it.

Russian: [TROUBLESHOOTING.ru.md](TROUBLESHOOTING.ru.md). Contract and reference: [CONTRACT.md](CONTRACT.md),
[README.en.md](README.en.md).

Before any action on a node you reach only over the network, answer one question: *if this cuts the node off, how do I
get it back without a person next to it?* `up`, `site` and `apply` arm a rollback timer for exactly this reason — do
not disarm it (`confirm`) from the session you used for the change; confirm from a **new** session.

Contents:

1. [Reading the messages](#1-reading-the-messages)
2. [First look](#2-first-look)
3. [The site has no carrier: CGNAT, double NAT, closed UDP](#3-the-site-has-no-carrier-cgnat-double-nat-closed-udp)
4. [Carrier wrappers and the 16 KB stall](#4-carrier-wrappers-and-the-16-kb-stall)
5. [Clocks](#5-clocks)
6. [After a reboot](#6-after-a-reboot)
7. [An anchor changed its address](#7-an-anchor-changed-its-address)
8. [A weak router](#8-a-weak-router)
9. [Joining: tokens, names, prefixes, addresses](#9-joining-tokens-names-prefixes-addresses)
10. [Members: remove, leave, lifetime, changes](#10-members-remove-leave-lifetime-changes)
11. [Routing between sites and the policy](#11-routing-between-sites-and-the-policy)
12. [Key rotation and the cluster key](#12-key-rotation-and-the-cluster-key)
13. [Versions and upgrade](#13-versions-and-upgrade)
14. [Backup, restore, uninstall, logs](#14-backup-restore-uninstall-logs)
15. [Installing an anchor: up, confirm, verify](#15-installing-an-anchor-up-confirm-verify)
16. [Index of error codes](#16-index-of-error-codes)

## 1. Reading the messages

A refused command prints one line and exits non-zero:

```
anchormesh: <code>: <text>
```

`<code>` is the same in every language (`clock_skew`, `token_used`, `wrap_old` …); the text is English by default or
the language of the site settings (`locale` in `site.json`). Search this guide by the code — the
[index](#16-index-of-error-codes) lists every one. A refusal that comes from an anchor over HTTP keeps the anchor's
code: `join` prints `refused` with the anchor's code and text inside.

Exit codes of the check commands: `0` — all good; `1` — something is wrong and the output names it;
`2` — nothing to check (for instance no anchor publishes the probe). Every check command takes `--json` where shown
by `anchormesh <command> --help`.

Long-running parts (`serve` on an anchor, the agent on a site) do not stop on a problem: they write a line into their
log and keep trying. Read the log with `anchormesh logs` (journald, or `logread` on OpenWrt):

```sh
anchormesh logs -n 100          # the last 100 lines of serve / the agent / the carrier
anchormesh logs -f              # follow
anchormesh logs --show          # only print the command it would run
```

## 2. First look

On an anchor:

```sh anchor
anchormesh status
anchormesh version --check
anchormesh cluster-key show
anchormesh policy show
anchormesh lifetime
anchormesh limits
wg show
date -u
```

`status` lists every member with its address, the last WireGuard handshake, the last health report, the version, and
the removed members (tombstones). A site that is joined but shows `no handshake` here is the subject of section 3.
`version --check` exits 1 if a member speaks a protocol this build cannot talk to (section 13).

On a site (Debian, Ubuntu, any Linux with nftables):

```sh site
anchormesh status
anchormesh site show
anchormesh flow
anchormesh version --check
cat /etc/anchormesh/health.json
wg show all latest-handshakes
ip -4 route show proto babel
nft list table inet anchormesh_site
ping -c 3 <anchor-carrier>
```

`status` on a site ends with `health: <state> (<age> s ago), reported to <anchors>` and
`via anchor: <name>, other sites: <prefixes>`. `health.json` is what the agent sent in its last round (anchors
reached, the carrier transport, the result of the probe "data flows"). `site show` prints the transport, MTU, the
policy between sites and whether a change is armed. `ping <anchor-carrier>` is the carrier address of an anchor from
`status`.

On an OpenWrt site the same, except the filter lives in fw4:

```sh openwrt
anchormesh status
anchormesh site show
anchormesh flow
ip -4 route show proto babel
uci show firewall | grep -i anchormesh
```

One more round of the agent by hand, with its verdict as the exit code (0 only if every anchor answered):

```sh site
anchormesh agent --once
```

## 3. The site has no carrier: CGNAT, double NAT, closed UDP

**Symptom.** The site joined (`join` printed `joined cluster …`), but the anchor shows `no handshake` for it, or the
site's `health` says the anchors are not reached.

**What is normal.** Behind a carrier-grade NAT, or a home NAT behind a CGNAT, the site needs nothing open: it starts
every link itself. On the test stand the carrier came up 5–6 s after the join and LAN to LAN 5 s after that; when the
NAT changed its ports, the link broke for about 1 s and came back by itself. Nothing to do in that case — wait one
agent round (30 s by default) before acting.

**Check.**

```sh site
anchormesh status
wg show all latest-handshakes
```

```sh
anchormesh logs -n 50
```

- handshakes are recent with every anchor, but `ping <anchor-carrier>` fails — the filter on the path drops the inner
  traffic: see section 4;
- no handshake with any anchor for minutes, and the agent's log has

  ```
  site: no anchor answered over UDP for 5 rounds - UDP may be closed in this network; anchors with a WSS door (…) can carry it over HTTPS: anchormesh site --transport wss
  ```

  — UDP is closed in this network (some mobile and office networks do that). The hint comes after 5 rounds
  (about a minute with a 3 s interval, a few minutes with the default).

**Action: move the site to WSS.** The carrier then goes inside HTTPS to the WSS door of each anchor that publishes one
(`anchormesh wss` on the anchor; `status` shows `WSS door` for it).

```sh
anchormesh site set --transport wss --auto-confirm
```

This arms a rollback timer: if no anchor answers over the new transport in time, the previous settings, filter and
forwarding come back by themselves (`site: change rolled back (…)`). On the stand the carrier came up over WSS 5 s
after the command. A change you make by hand replaces an automatic change that is still waiting for an anchor (the
older one is rolled back as `superseded`), so you do not have to wait for its timer.

Related messages:

| Message | Meaning | Action |
|---|---|---|
| `site_armed` | another change you made is waiting to be confirmed | `anchormesh site confirm` from a new session, or `anchormesh site rollback` |
| `site.wss_no_client` (`wstunnel client … not found - anchors stay on UDP`) | no wstunnel on the site | install the package (OpenWrt: the agent package pulls it; Debian: put the binary in `PATH` or `--wstunnel PATH`) |
| `site.not_retried` | the agent rolled these settings back and does not try them again | fix the reason, then `anchormesh site set …` again |
| `site.filter_repaired` | someone removed the site filter, the agent put it back | nothing; find out who removes it |
| `site.forward_failed` | IPv4 forwarding could not be switched on | the LAN behind the site will not reach other sites: check `sysctl net.ipv4.ip_forward` and what resets it |
| `site_no_nft` | nftables is missing on a Linux site | `apt install nftables`, then join again |
| `site_bad` | a bad value of a site setting | the message names the setting; see `anchormesh site --help` |

**MTU.** If small packets pass and big ones do not (ssh logs in, a web page hangs), lower the MTU:
`anchormesh site set --mtu 1280` (WSS is 1280 already; UDP defaults to 1420). MSS clamping is on by default
(`--mss on`).

## 4. Carrier wrappers and the 16 KB stall

The carrier is always WireGuard; the **wrapper** is how its packets travel between a site and an anchor. It is a
field of the anchor's row (`carrier.wrap`, CONTRACT §10):

| Kind | What travels | When |
|---|---|---|
| `udp` | WireGuard as is, UDP to the anchor's port | the default; the fastest |
| `wss` | WireGuard inside WebSocket over HTTPS to the anchor's door (MTU 1280) | UDP closed (section 3) |
| a plugin kind | whatever a plugin declares with `carrier_kind` in its `plugin.json` | a network where neither of the above lives |

A site's links can use different kinds to different anchors. The wrapper never changes the routing: Babel sees one
more link and chooses by cost.

**Symptom: the 16 KB stall.** The handshake is there, `ping` over the carrier passes, ssh logs in, small requests
answer — but anything big hangs: a page loads half, a file copy stops, `scp` shows 0 B/s. The connection is not
closed, it just stops moving. The cause is outside Anchormesh: some networks hold a TLS connection after the first
~16 KB, depending on the server name it carries or on the country of the address. Typical sign: the same site works
with one anchor and stalls with another (a far one), or works over UDP and stalls over WSS.

A port check does not see this — the port is open, the handshake is fine. The probe **"data flows"** does: it moves at
least 64 KiB each way through the carrier to every anchor that publishes it, and names the direction and the byte
where the flow stopped.

**Check.**

```sh site
anchormesh flow
anchormesh flow --json
```

Healthy:

```
flow anchor-a 10.99.0.1:7948: 65536 bytes each way in 0.05 s
```

Stalled (exit 1):

```
flow anchor-a 10.99.0.1:7948: FAIL down: stalled at 16384 of 65536 bytes
```

A stall far below 65536 — at 16384 or somewhat above, as much as the buffers on the way held (the stand's emulated stall showed `up: stalled at 32768`) — with ping passing is exactly the case above. `no anchor publishes the probe "data flows"` (exit 2)
means the anchors do not run it: on each anchor `anchormesh up --flow-port 7948` (or the row field `carrier.flow`
under `provision-anchor`) starts it on the carrier address only, never on the public one. The agent runs the same
probe itself at most every 10 minutes and puts the result into its health (`health.json`, `status` on the anchor).
`--bytes` raises the amount (never below 65536 — a smaller probe would pass the stall).

**Action.**

- Keep the stalled path **additional**: the main path of a site goes to an anchor where the flow passes; give the
  stalled anchor a higher cost (`anchormesh member <anchor-name> --cost 512` on any anchor) so Babel uses it only when
  nothing else is left.
- Change the wrapper of that anchor: a different door name (the TLS name the site sends — `anchormesh wss
  wss://<other-name>:<port>/<path>` on the anchor, a certificate for that name), or a plugin kind built for that
  network. After the change run `anchormesh flow` again; the wrapper is right only when the probe passes.
- Do not judge a wrapper by a ping or by a port check: both pass under the stall.

Wrapper errors of a row (`provision-anchor check`): a `wrap` that contradicts `wss_only`, extra fields in `wrap`
(the settings of a plugin kind live in the plugin's namespace), two plugins declaring the same kind, a plugin
claiming `udp` or `wss`. The message names the field.

## 5. Clocks

Tokens carry times, and anchors compare clocks of the nodes they hear. The allowed difference is ±300 s.

**Symptom → message → action.**

| Code / message | Meaning | Action |
|---|---|---|
| `clock_skew` | the joining node's clock differs from the anchor's by more than ±300 s; both times are printed | set the clock of the joining node (NTP), run **the same** join: the token is not spent |
| `clock_behind` | this node's clock is behind the time the token was issued | set the clock, the same join again |
| `token_expired_node` | by this node's clock the token has expired | if the clock is wrong — set it, join again; otherwise ask for a new token |
| `token_expired` | by the anchor's clock the token has expired | ask for a new token (`anchormesh token site --name …`) |
| `clock_tls` | the anchor's TLS certificate is outside its validity by this node's clock | almost always the node's clock: set it, join again |
| `clock_node` | another time error of the node, the text tells which | as the text says |
| `serve.clock_skew` (`clock of <name> differs from this anchor by …`) in the anchor's log | a member that is already joined has a wrong clock | set its clock; the line `clock of <name> agrees with this anchor again` follows |

A joined site with a wrong clock keeps its carrier and LAN (WireGuard does not use the wall clock) — only joins and
the lifetime of members depend on it. Check on the node: `date -u`; on OpenWrt also `uci show system.ntp`.

## 6. After a reboot

Nothing to do in the normal case. An anchor comes back with the same key and address; its sites take it back within
10–20 s (on the stand: LAN gap 2.6 s while the other anchor carried it, sites back with it after 9–16 s). A site
behind CGNAT came back with LAN working 5 s after its boot.

If a node does not come back by itself:

```sh site
anchormesh status
```

```sh
anchormesh logs -n 100
```

- the agent service is not running — `systemctl status anchormesh-agent` / `/etc/init.d/anchormesh-agent status`;
  enable it (`systemctl enable --now anchormesh-agent`, `/etc/init.d/anchormesh-agent enable && … start`);
- on an anchor the carrier interface is missing after a reboot — under `up` it is a `wg-quick@<if>` unit
  (`up: carrier … recreated under wg-quick@…`); `systemctl status wg-quick@<if>` and `anchormesh-serve`;
- after a firmware upgrade on OpenWrt the package keeps the state through `sysupgrade` (keep list); if the image was
  flashed without keeping settings, restore from a backup (section 14).

## 7. An anchor changed its address

**Symptom.** A provider moved an anchor to a new public address; sites lose it.

**What happens by itself.** If the anchor's carrier endpoint and WSS door are **names** (DNS), not addresses: after
the name points to the new address the UDP sites find it in 4–20 s, a WSS site in about a minute (its wstunnel client
is restarted after 3 rounds without an answer and resolves the name again — log line `site.wss_restarted`). This works
even if the other anchor is down.

If the endpoint is an **IP address**, tell the cluster:

```sh
anchormesh member <anchor-name> --endpoint <new-host>:<port>    # on any anchor, or on the anchor itself
anchormesh wss wss://<host>:<port>/<path>                       # on the moved anchor, if it has a door
```

The new version of the record reaches every site through any anchor. With the address by IP and the other anchor
down, sites behind NAT can not find the moved anchor until the other anchor is back (a public site finds it by
WireGuard roaming). Keep endpoints and doors by name.

Errors: `endpoint_bad` (not HOST:PORT), `move_anchor` (an anchor's *carrier* address does not move — only its public
endpoint; to change the carrier address remove it and join again), `wss_bad` (the door is not
`wss://HOST[:PORT]/PATH`).

## 8. A weak router

The agent and babeld together used 0.23 % of one core and the agent at most 25 MB on a router with 64 MB of memory;
one agent round took 5 s. If a router struggles:

- `anchormesh status` on the site shows the age of the last report: an old age means the agent rounds are too slow;
- raise the agent interval (`--interval` in the agent service, 30 s by default) — the carrier
  does not depend on the agent rounds, only the reports and repairs do;
- WSS costs a wstunnel process per anchor: on a weak router keep UDP where it lives.

## 9. Joining: tokens, names, prefixes, addresses

Order: `anchormesh init` (the first anchor) → `anchormesh token anchor|site --name …` → `anchormesh join '<token>'
--name …` on the new node. A token is shown once and stored nowhere.

| Code | Meaning | Action |
|---|---|---|
| `token_malformed` | the token is cut or not a token | copy it again whole (one line) |
| `token_bad` | the signature does not verify — forged or altered | ask for a new token |
| `cluster_mismatch` | the token belongs to another cluster | a token from this cluster |
| `token_used` | the token was already redeemed | a new token |
| `token_old_key` | made under an older cluster key | a new token (section 12) |
| `token_proto_old` | the token's anchor runs an older protocol than this build talks | upgrade the anchors first (section 13); nothing was sent |
| `wrong_anchor` | the token is redeemed only at the anchor that issued it | join through the endpoint in the token |
| `no_endpoint` | the token names no join endpoint | issue it on an anchor that has one (`init --endpoint`, `up`) |
| `unreachable` | the join endpoint does not answer | check DNS, the port (TCP), the anchor's `serve` |
| `refused` | the anchor refused; its code follows | look up that code here |
| `answer_forged` | the answer does not verify — not an anchor of this cluster | someone in the middle, or a wrong endpoint: stop and check |
| `door_pin` | the door's certificate does not match the pin in the token | the door changed its certificate: a new token |
| `door_cert` | the anchor can not read its door certificate | file and permissions on the anchor |
| `name_bad` / `name_taken` / `name_mismatch` | the name is malformed / already a member / not the name the token is bound to | another name, or the name of the token |
| `name_in_policy` | the name is used by a rule of the policy between sites | issue the token bound to it: `anchormesh token site --name <name>` |
| `purpose_bad`, `ttl_bad`, `ttl_limit` | wrong token purpose or lifetime | `anchor` or `site`; a lifetime like `30m`, within the limit |
| `key_bad` / `key_taken` / `key_revoked` | malformed WG key / already a member / the key of a removed member | join with a fresh state (`--state` to a clean directory, or uninstall first) |
| `state_exists` | the node already holds a cluster state | it is joined: `anchormesh status`; to join again — `leave` first |
| `no_state` | no cluster state here | `init` or `join` first, or the right `--state` |
| `prefix_bad` / `prefix_taken` / `prefix_local` | the LAN prefix is not a private network, overlaps another site, or overlaps a network this node already reaches | another prefix; a route the node already has is never taken over |
| `prefix_unbound` | the prefix is not in the token | issue the token with `--prefix` |
| `trust_not_anchor` | Member is not an anchor | Check the member name and role |
| `trust_no_doc` | No explicit trust list exists | Approve the intended anchor first |
| `trust_last` | Revocation would leave sites without trusted anchors | Approve and verify a replacement first |
| `trust_many` | Explicit trust list is full | Review the list, which holds up to 64 anchors |
| `prefix_size`, `prefix_count`, `prefix_len_bad` | larger than the cluster allows / too many prefixes / a bad limit | `anchormesh limits` shows the limits |
| `prefix_not_site` | prefixes on an anchor token | only a site token carries prefixes |
| `cidr_bad` / `cidr_full` / `cidr_local` | bad carrier range / no free address / the range overlaps a network of this node | `init --cidr` with another private range; a node whose own networks overlap the range can not join |
| `address_busy` | the anchors could not agree on an address right now | the join repeats it by itself; run again if it gave up |
| `peer_rejected` | WireGuard on the anchor refused the peer | the anchor's `wg` and log |
| `key_unreachable` | a joining anchor did not get the cluster key over the carrier | the carrier between anchors; `serve` keeps asking (section 12) |
| `no_cluster_key` | this node issues no tokens (a site, or an anchor without the key) | issue tokens on an anchor |
| `wg_if_bad`, `endpoint_bad`, `cost_bad`, `routing_bad`, `routing_ports` | bad option values of init/join | the message names the value; `routing_ports`: listen port + range must fit below 65536 |
| `babel_port_bad` | `init --babel-port` out of range | babel routing only; 1024..39108, outside the anchor link ports (listen port + hosts of the range). Another port than 6696 is for an anchor host that already runs a babeld on 6696 (e.g. anchor-core): one port for two babeld loses unicast Babel packets of one of them |
| `cmd_failed` | a system command failed (`wg`, `ip`, `nft` …) | the command and its error are printed |
| `internal` | a bug | the log and the command, report it |

## 10. Members: remove, leave, lifetime, changes

| Code / message | Meaning | Action |
|---|---|---|
| `no_member`, `not_site`, `not_anchor`, `not_member` | no such member / wrong role / the address is not a member | `anchormesh status` for the names |
| `remove_self` | removing the node you are on | run `anchormesh leave` on it instead |
| `self_removed`; `status` prints `THIS NODE WAS REMOVED` | this node was removed by another | it admits nobody; to come back — a fresh state and a new token |
| `leave_unheard` | no anchor heard the leave | the anchors keep the node until its lifetime ends; `leave --force` tears it down anyway |
| `address_bad`, `address_taken` | the new site address is not in the range / held by another | another address or `auto` |
| `tag_bad`, `tag_many` | a bad tag / too many | lowercase, digits, `-`, ≤ 32 chars |
| `lifetime_bad` | bad `lifetime` value | seconds or `30d`, `0` — off |
| `life.expired` (`removed by lifetime: …`) | members not seen for the ttl, or never seen after admission (ghost) | expected; `anchormesh lifetime` shows the limits |
| `removed_anchor_rotate` | the removed member was an anchor and knows the cluster key | `anchormesh cluster-key rotate` now |
| `sync.conflict_key`, `sync.conflict_addr` | two anchors know a member differently | the first key is kept; check who joined the name twice |

A removed member does not come back from an anchor that missed the removal: the tombstone travels before the
records. `status` lists tombstones as `removed … by … at …`.

## 11. Routing between sites and the policy

Sites reach each other's LANs through the anchors; Babel chooses the anchor. Between sites the default is **closed**:
a site lets in only what the policy and its own `--allow` say.

**Symptom: LAN of one site does not reach LAN of another.**

```sh site
anchormesh status
ip -4 route show proto babel
anchormesh site show
```

```sh anchor
anchormesh policy show
```

- no route to the other prefix: the agent's log has `routing babel: babeld is not installed` (install `babeld`),
  `babeld did not start`, or `routes held back - another site's prefix overlaps a route this site already has` (a
  local route always wins: change one of the prefixes);
- the route is there, packets do not pass: the policy (`policy show` on an anchor) or the site filter
  (`site show`, `nft list table inet anchormesh_site`; on OpenWrt the fw4 zone `anchormesh`). Open on purpose:
  `anchormesh policy allow tag:<a> tag:<b>` on an anchor, or `anchormesh site set --allow <prefix>` on a site;
- `safeguard: anchor link … fenced for … s` in the site's log — an anchor answered handshakes but did not pass
  traffic; the site moved its routes away by itself and lifts the fence when the probes pass again. The last anchor
  is never fenced (`… it is the last anchor - not fenced`).

Policy errors: `policy_selector` (`'*'`, `tag:<tag>` or `site:<name>`), `policy_many` (too many rules);
`policy.no_nft` on an anchor — it forwards site to site unfiltered (the sites' own filters still keep them closed):
install nftables on the anchor.

**Planned work on an anchor:** move the sites away first, then work:

```sh
anchormesh drain --ttl 600       # on the anchor; lifts by itself after the ttl
```

`drain_no_anchor` — no other anchor has a recent handshake, the sites would have nowhere to go; `drain_single_anchor`
— the only anchor; `drain_ttl` — `--ttl` out of 1..3600.

## 12. Key rotation and the cluster key

```sh
anchormesh rekey                 # on a node: a new WireGuard key, link by link, without a gap
anchormesh cluster-key rotate    # on an anchor: a new cluster key, old tokens refused
```

| Code / message | Meaning | Action |
|---|---|---|
| `rekey_static` | the cluster uses static routing | rotation needs `routing babel` |
| `rekey_single_anchor` | the only anchor rotates — nobody would tell the sites | join a second anchor first |
| `rekey_no_anchor` | no anchor took the new key; nothing changed for good | run `rekey` again when an anchor answers |
| `rekey_link_dead` | a link does not answer on the new key; stopped before the next one | run `rekey` again — it resumes (`rekey.resume`) |
| `rekey_bad` | an anchor switches no single link | an anchor commits its new key at once |
| `rekey.pending` in `status` | a rotation is half done | `anchormesh rekey` finishes it |
| `rekey.no_drain` | the only live path: its switch costs a handshake | expected; a short gap |
| `key_stale`, `ckey.newer` | a newer cluster key exists and has not arrived here | `serve` fetches it over the carrier each round; no tokens until then |
| `rotation_conflict` | the saved ticket or the local key state does not match the held key, its generation or fingerprint | nothing changed; no blind retry - compare the generation and the fingerprint (`anchormesh cluster-key show`), then prepare a new ticket |
| `cli.key_pending` / `serve.key_missing` | an anchor without the cluster key | the same — it keeps asking; check the carrier between anchors |

## 13. Versions and upgrade

```sh anchor
anchormesh version
anchormesh version --check
```

`version` prints each member's version, protocol and carrier kind; `versions in the cluster: … - an upgrade in
progress` is normal during an upgrade. Upgrade anchors one at a time, then sites, in the order of README
("Versions and upgrade"). Before installing a new build run `version --check` with it: exit 1 means do not install.

| Code / message | Meaning | Action |
|---|---|---|
| `proto_old` | this node is too old for the anchor | upgrade the node to the anchor's version |
| `peer_old` | the other side is too old for this build | upgrade that node first |
| `proto_refused` | the anchor refused this build; its reason follows | as the reason says |
| `token_proto_old` | the token's anchor is too old for this build | upgrade the anchors first |
| `wrap_old` | the anchor runs the probe "data flows" and admits only nodes that keep the wrapper contract (protocol 3+) | upgrade the joining node |
| `version.check_wrap` | the new build does not carry a wrapper kind a member uses — installing it would cut that carrier | keep the build, or move the member to a kind the build carries |
| `version.check_noprobe` / `serve.noprobe` | members on a build before the wrapper contract: the probe does not run there | upgrade them (not a refusal) |
| `version.check_old` / `check_above` | members outside the protocol window of this build | upgrade through a release in between |
| `state_newer` | the state was written by a newer build | install that version or newer; no downgrade over a newer state (restore the backup taken before the upgrade) |
| `state_bad` | the state's format field is broken | restore from a backup |

`version.migrated` in the log: the state was moved to a newer format; going back needs the backup taken before.

## 14. Backup, restore, uninstall, logs

```sh
anchormesh backup /root/am-backup.tar.gz           # 0600, carries the node key — keep it like a key
anchormesh restore --check /root/am-backup.tar.gz  # check only, writes nothing
anchormesh restore /root/am-backup.tar.gz          # with the service stopped
anchormesh uninstall                               # leave + remove everything of anchormesh
```

| Code | Meaning | Action |
|---|---|---|
| `backup_exists` | the file exists; a backup never writes over | another path |
| `backup_tty` | `-` (stdout) on a terminal | redirect to a file or a pipe |
| `backup_key` | the node key is not a plain file | fix the state: a backup without the key would not bring the node back |
| `backup_name`, `backup_big` | a file outside the state rules / too big | check what lies in the state directory |
| `restore_read`, `restore_bad`, `restore_format` | can not read / not a usable backup (reason given) / a newer format | a good copy; a build that reads the format |
| `restore_exists` | this node is joined already | `--force` keeps the current state aside and restores |
| `restore_busy` | serve or the agent runs on this state | stop the service, restore, start it |
| `uninstall_carrier` | your ssh session comes over the carrier — leave would cut it | log in over the uplink, or `--force` |
| `logs_none` | neither journald nor logread | read the files your supervisor writes |

The original node must be gone after a restore: two nodes with one key fight over one peer. `UNINSTALL: left on the
node — …` (exit 1) lists what remains; `uninstall: … was not installed by anchormesh up` means a rollout by
`provision-anchor` — remove it with `provision-anchor remove`.

## 15. Installing an anchor: up, confirm, verify

`anchormesh up` (or `provision-anchor apply` from an admin machine) installs the core bundle and changes the filter
and sshd. It arms an access safeguard: unless you confirm from a **new** ssh session within the time printed, the
node restores the previous filter and sshd by itself.

```sh
anchormesh up …            # prints: Confirm the access from a NEW ssh session within N s
anchormesh confirm         # from a new session
anchormesh verify
```

| Code / message | Meaning | Action |
|---|---|---|
| `up_option` | a required option is missing (kept in `up.json` afterwards) | add it once |
| `up_exec`, `up_exec_mode` | the product lives under `/root` or `/home`, or is not readable by the service user | install it to `/opt` (or `/usr/local`), `chmod -R a+rX` |
| `up_file_owner` | the options file of up is not root's or is a link | check it, `chown root:root` |
| `up_render` | the bundle was not rendered; the reason follows | fix the row field it names |
| `up.failed` / `cli.apply.failed` | apply.sh exited non-zero; the safeguard is still armed | do not confirm; the node rolls back by itself; read the output |
| `cli.apply.not_confirmed` | the new login was not confirmed | the node rolls back access by itself |
| `no_row` | no `row.json` | run `anchormesh up` first |
| `peer_links` | invalid local adapter settings | check peer-links.json, Babel mode and UDP site transport. Use an integer port from 1 to 65535, or null on an anchor |
| `state_link` | a link out of the state directory | refused on purpose: remove the link |
| `not_carrier` | a member request came over another interface | requests between members go only over the carrier |
| `report_bad` | a malformed health report | version mismatch or a broken agent: `version --check` on the site |
| `core.err.*` (`provision-anchor check`) | a row field is wrong; the message names it | fix the row; `port … taken` names who holds the port |

`verify` lists the eye's checks (`ok/total`), the door, the board; a red line names the check.

## 16. Index of error codes

Every code `anchormesh: <code>: …` can print, and where it is explained.

| Code | Section |
|---|---|
| `address_bad` `address_busy` `address_taken` | [9](#9-joining-tokens-names-prefixes-addresses), [10](#10-members-remove-leave-lifetime-changes) |
| `answer_forged` `cluster_mismatch` `door_cert` `door_pin` `no_endpoint` `refused` `unreachable` `wrong_anchor` | [9](#9-joining-tokens-names-prefixes-addresses) |
| `backup_big` `backup_exists` `backup_key` `backup_name` `backup_tty` | [14](#14-backup-restore-uninstall-logs) |
| `restore_bad` `restore_busy` `restore_exists` `restore_format` `restore_read` `uninstall_carrier` `logs_none` | [14](#14-backup-restore-uninstall-logs) |
| `cidr_bad` `cidr_full` `cidr_local` | [9](#9-joining-tokens-names-prefixes-addresses) |
| `clock_behind` `clock_node` `clock_skew` `clock_tls` `token_expired` `token_expired_node` | [5](#5-clocks) |
| `cmd_failed` `internal` `cost_bad` `endpoint_bad` `wg_if_bad` `routing_bad` `routing_ports` `babel_port_bad` | [9](#9-joining-tokens-names-prefixes-addresses) |
| `drain_no_anchor` `drain_single_anchor` `drain_ttl` `policy_many` `policy_selector` | [11](#11-routing-between-sites-and-the-policy) |
| `flow_port` | [4](#4-carrier-wrappers-and-the-16-kb-stall) |
| `key_bad` `key_revoked` `key_taken` `key_unreachable` `no_cluster_key` `peer_rejected` | [9](#9-joining-tokens-names-prefixes-addresses) |
| `key_stale` `token_old_key` `rekey_bad` `rekey_link_dead` `rekey_no_anchor` `rekey_single_anchor` `rekey_static` `rotation_conflict` | [12](#12-key-rotation-and-the-cluster-key) |
| `leave_unheard` `lifetime_bad` `move_anchor` `no_member` `not_anchor` `not_member` `not_site` `remove_self` `self_removed` `tag_bad` `tag_many` | [10](#10-members-remove-leave-lifetime-changes), [7](#7-an-anchor-changed-its-address) |
| `name_bad` `name_in_policy` `name_mismatch` `name_taken` `purpose_bad` `ttl_bad` `ttl_limit` | [9](#9-joining-tokens-names-prefixes-addresses) |
| `no_state` `state_exists` `token_bad` `token_malformed` `token_used` | [9](#9-joining-tokens-names-prefixes-addresses) |
| `trust_not_anchor` `trust_no_doc` `trust_last` `trust_many` | [9](#9-joining-tokens-names-prefixes-addresses) |
| `prefix_bad` `prefix_count` `prefix_len_bad` `prefix_local` `prefix_not_site` `prefix_size` `prefix_taken` `prefix_unbound` | [9](#9-joining-tokens-names-prefixes-addresses) |
| `peer_old` `proto_old` `proto_refused` `token_proto_old` `wrap_old` `state_bad` `state_newer` | [13](#13-versions-and-upgrade) |
| `site_armed` `site_bad` `site_no_nft` `wss_bad` | [3](#3-the-site-has-no-carrier-cgnat-double-nat-closed-udp), [7](#7-an-anchor-changed-its-address) |
| `no_row` `not_carrier` `report_bad` `peer_links` `state_link` `up_exec` `up_exec_mode` `up_file_owner` `up_option` `up_render` | [15](#15-installing-an-anchor-up-confirm-verify) |

Log lines without a code (the agent, `serve`) are quoted in the sections above: `site.udp_hint`,
`site.wss_restarted`, `site.rolled_back` (3, 7); the fence and held routes (11); `serve.clock_skew` (5);
`serve.wrap_old`, `serve.noprobe`, `version.*` (13); `rekey.*`, `ckey.*` (12).

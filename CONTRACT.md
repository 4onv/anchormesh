# Core ↔ plugin contract

A plugin connects to the core with files only: fields in its own namespace of the node row, a render module
(§8), hook directories for the node (§3) and eye fragments (§5). There are no daemons and no API between the core
and a plugin. Deployment-specific wording, defaults and private plugins live in a **site settings directory**
(§9), not in the core.

**Two paths, two data planes.** §1–§6 and §8 describe the **push rollout** (`provision-anchor`): a node row → a
bundle → `apply` over SSH. It installs the carrier WireGuard inside WSS on `:443`, Babel, the nftables firewall with
policy drop and a rollback timer, monitoring, the watchdog and plugin isolation; real anchors run on it. §7.7
describes **joining by token** (`anchormesh`): **tested in containers only**. For anchors the two paths meet in one
data plane: after joining, `anchormesh up` renders the same bundle from the node's own row and applies it locally
(§7.7, "One data plane"). Sites run the site agent v2 — WireGuard over UDP or inside the WSS door of each anchor,
MTU/MSS, a filter zone closed between sites by default, forwarding, every change under a rollback timer.
Babel is the default; a single via anchor is used in static mode only (§7.7).

## 1. Row: field namespaces

- The core owns the fields `name host ssh public_ipv4 uplink roles plugins watchdog firewall tls carrier service
  revtun relays board gatus eye isolation` and validates only them (`provision-anchor check`).
- `board` (the pulse board) is **optional**: the field absent or `null` — the anchor runs without the board. The
  render carries no board plane (no witness-board code, units or tokens; the monitoring slice travels in the eye
  plane), the filter keeps the board port closed, the eye and Gatus get no board checks, the eye writes no beat,
  `apply.sh` installs nothing of it and `remove.sh` does not touch the units of another installer. A present
  `board` renders byte for byte as before; `board.managed_by` keeps meaning "the board is installed and maintained
  by its own installer". The flag `--no-board` of `provision-anchor` (as if the row had `board: null`),
  `anchormesh up` (kept in `up.json`) and `install-anchor` (no board code needed on the admin machine) selects the
  same mode without editing the row.
- A plugin declares `namespace` in `plugin.json`; its fields live only in the `<namespace>` field of the row
  (an object, or any JSON value if the plugin is loaded). The core does not interpret them. Fields starting with `_`
  are comments. Extra registry fields of a deployment (scalar notes the core does not need) are listed in
  `registry_fields` of the site settings.
- `plugins` — the plugins the row needs, by name. They are looked up in `<site>/plugins/` and then in the core
  `plugins/`. A listed plugin that is not found is an error of `check`/`render` — a row never renders silently
  without its plugin.
- Secrets are `secret:<file>` references; the node and plugins get the row **without secrets**.

## 2. Plugin: `plugin.json`

```json
{"name": "<name>", "namespace": "<row field>", "about": "<one line>",
 "render": "render.py",
 "phases": ["preflight", "pre", "install", "post", "verify", "remove"],
 "eye_fragment": "bin/eye-fragment", "probe_external": "bin/probe-external"}
```

All keys except `name` are optional. A plugin without `phases` is render-only and is not shipped to the node.

## 3. Node hooks

A plugin with `phases` is copied into the bundle and onto the node into `/usr/local/lib/anchor-core/plugins/<name>/`.

| Phase | When |
|-------|------|
| `hooks/preflight.d/*` | by `anchor-preflight` from the bundle, before `apply.sh` changes anything; a non-zero exit code is the preflight code, the node is not changed |
| `hooks/pre.d/*`, `install.d/*`, `post.d/*` | at the end of `apply.sh` |
| `hooks/verify.d/*` | `provision-anchor verify` after the eye |
| `hooks/remove.d/*` | `remove.sh`, **before** the core is removed |

Hooks run in alphabetical order, only executable files. Environment:

| Variable | Value |
|----------|-------|
| `ANCHOR_NODE_JSON` | the row without secrets (also on stdin) |
| `ANCHOR_NETNS` | name of the isolated namespace of plugins |
| `ANCHOR_EYE_D` | `/etc/anchor-core/eye.d` — eye fragments |
| `ANCHOR_PLUGIN_DIR` | the plugin directory |
| `ANCHOR_MESSAGES` | `messages.sh` of the node catalog (`M <key> [<name> <value>]...`) |
| `ANCHOR_BUNDLE`, `ANCHOR_ROOT` | preflight only: the bundle directory; the node root (test stand) |
| `ANCHOR_CHANGED` | `pre`/`install`/`post` only: the planes whose files changed in this apply (or in an unfinished one before it), space-separated — a hook restarts its service only then |

A non-zero exit code of a `preflight.d` or `verify.d` hook is an error (preflight: its code, the node is not changed). In
`apply` the plugins are planes of their own: a failed `pre`/`install`/`post` hook stops the hooks of **that** plugin only,
the other plugins run theirs; the failed plugins are named and `apply` ends with an error — no `APPLY OK`, the access
safeguard stays armed, the planes are treated as changed by the next apply.

## 4. Isolation — a guarantee of the core

Before the `install` hooks the core brings up `anchor-netns@<ns>`: inside only `lo` and a veth with the default
route to the host; IPv6 off; its own `resolv.conf` (`/etc/netns/<ns>/`). In `forward` of the core firewall the veth
goes only to the uplink and only to addresses outside the `deny4` set (private, CGNAT, service ranges, the own
public address, plus `isolation.deny_extra` — the interconnect and site LANs); tcp/25 out is closed.
`provision-anchor isolation` proves it (targets: the isolation requirement and `isolation.test_targets` of the row).
Ports a plugin listens on inside the namespace are published by the core (`isolation.publish`, DNAT on the uplink).
A plugin does not touch the host firewall, routes or interfaces. Services living on the host besides the core
(the `host-roles` plugin) never get the namespace veth rules: the validator rejects `vh-`/`vn-` in their interfaces,
their forward rules go after the isolation rules.

## 5. Watchers

`eye_fragment` gets the row without secrets on stdin and prints `{"checks": [...]}` — checks in the eye format
(`kind: cmd` with `argv` and `timeout`, etc.). The core puts the fragment into `eye.d/<plugin>.json` and into the
Gatus board and the pulse board of the anchor. `probe_external` is a live check of the plugin's planes from the
admin machine (called by `provision-anchor probe`, row on stdin, prints lines, exit code = the result).

## 6. Voice

Notifications are sent by the core through its own channel. A notification transport through a plugin is an optional
hook (not implemented yet).

## 7. Principles of the anchor program (13.11.2026)

Cluster Babel MTU checks are opt-in. An empty regular file `probe-mtu` in the
local state directory enables `default probe-mtu true` for the cluster daemon
only. Stage it on **both** ends before first start, with compatible link MTUs
and a tested babeld (upstream 1.13.1 or compatible). Changing this setting
requires a daemon restart: drain or protect the paths first. Remove the file
to revert. The agent checks parser support before replacing a running daemon.
Padded Hellos consume extra bandwidth and cannot certify sustained TCP/UDP
delivery. A single enabled endpoint cannot detect both directions of loss.

Taken from Tailscale/Headscale (the product itself is not used). **[in force]** — the rule holds now;
**[stage N]** — target rule, until then §1–§6 apply.

1. **Identity and address** [rule — in force; code — stage 5].
   - The permanent identifier of a node is `name`. The public key of the carrier and links is a node attribute
     (current and previous during a rotation). An address is not an identifier.
   - `public_ipv4` and public addresses in filters (`carrier.babel.standby.deny` and the like) are computed fields:
     render resolves them from DNS on the admin machine, never through the interconnect, and writes them into the
     bundle. The last known value is kept; unresolved — render fails; changed — `apply` asks for confirmation.
   - Carrier endpoints never refer to names inside the interconnect.
2. **Policy by tags** [between sites of a joined cluster — in force (`lib/anchor_policy.py`, tested in containers
   only); rollout rows: stage 4 — Babel and nft; stage 5 — SSH keys and leases].
   - **Between sites — closed by default.** Sites do not see each other: without a rule no new connection passes from
     one site (its carrier address or LAN prefixes) to another, in either direction. Owner's decision 20.11.2026.
     The one exception is ping between the carrier /32s of sites (never their LANs): the end-to-end probe of the
     safeguard against a silent anchor (§7.7 Routing) tests the transit of each anchor with it; sites learn those /32s
     from Babel anyway.
   - **Tags.** A site carries `tags` in its member record (lowercase words `[a-z0-9-]`, ≤ 32 characters, ≤ 16 per
     site): `anchormesh member NAME --tag T [--tag T2] | --no-tags` on any anchor — a new record version, synced like
     every record change. Anchors carry no tags. A site never keeps tags (they stay on the anchors).
   - **Rules — the policy document**, `cluster.json` → `policy` of every anchor:
     `{"rules": [{"from": SEL, "to": SEL}, ...], "rev": N, "changed": TS, "by": ANCHOR}`, selectors `*` (every site),
     `tag:<tag>`, `site:<name>` (a bare name means a site); ≤ 256 rules, no duplicates. `anchormesh policy allow|remove
     FROM TO` on any anchor makes a new version (rev+1); anchors pull it with the members (`policy` in `/v1/members`
     to an anchor), a newer `(rev, changed, by)` wins, an older or malformed one is ignored and logged.
     `anchormesh policy [--json]` shows the rules, the tags of sites and the pairs they open. A rule FROM → TO lets a
     site matching FROM open connections to a site matching TO (its carrier /32, the former /32 during an address
     move, its prefixes); answers flow back; a site is never a pair with itself. `* → *` is the old open behaviour.
   - **Enforcement — two layers.** (1) Every anchor keeps nft table `inet anchormesh_policy` (hook forward, priority
     −9, after `anchormesh_guard` at −10; a drop there is final — neither the core filter nor the host filter can
     open more): site ↔ site forwarding
     only between the pairs of a rule, **stateless and both directions of a pair**, so a flow survives when Babel or
     the via choice moves it to an anchor that has no conntrack entry for it; then `drop` of everything between the
     sites' addresses. `serve` keeps the table (start, every change, every round — a removed table comes back);
     `leave` removes it. An anchor without nft logs that its layer is missing. The core row of `up` opens transit
     between site links (babel) or on the carrier interface (static) in the core filter; what of it passes is this
     table. (2) The receiving site's filter (agent v2, `closed`) lets in its own `allow` plus exactly the sources the
     rules allow towards it: the anchor answers a site with `policy: {rev, allow}` — prefixes only (no tags, rules,
     names or keys). Since 0.13.0 the newest answer of a round cannot replace a higher persisted `policy_in.rev`
     (lexicographic `[revision, timestamp, author]`, even after restart). Equal versions can still update the source
     list after a membership or tag change. The site re-applies its filter
     in the next round without a rollback timer (it changes only who may come in over the carrier, never the site's
     own way to the anchors). This layer is stateful and keeps the direction. A local `allow` alone no longer opens
     a path through the anchors — it widens what the site itself lets in (e.g. an anchor's address).
   - Not yet: ports and protocols in a rule (whole addresses only), tags carried by a site token, IPv6 inside.
   The rollout rows (`provision-anchor`) — target: the core defines the schema of a policy file (subject or tag →
   ports, prefixes, transit); the content lives in the configuration. Filters are rendered from the policy; the first
   render must match the manual one byte for byte. Rollout: dry run with a diff, then `apply` with an access rollback
   timer. The admin's emergency key is outside the policy and the validator does not let it be closed.
3. **Node names** [stage 4]. The core puts an `/etc/hosts` block with `<node>.mesh.<zone>` names from the registry.
   No home-made top-level domains.
4. **Roles as row data** [in force]. `anchor`, `relay` and `exit` are roles of a row. A relay is `relays` of the
   row: the core installs and watches it (`tcp_banner` in the eye); there is no separate node type. Role `exit` is a
   plugin namespace. Site routers are not managed by the core and carry no core roles.
5. **One status command** [stage 3, done]. `provision-anchor status --node F [--json] [--watchers W]`, read-only:
   every carrier and link (handshake, rx/tx, wstunnel), Babel neighbours, proto babel routes against the mode, the
   eye verdict. Rows `node:<node>`, `babel:<node>`, `carrier:<node>/<peer>`; every row carries the watcher id from the
   watcher registry (`covers`), a row without a watcher — exit code 2. One ssh under a ceiling, every read under its
   own `timeout`; the public address first, the service channel second. `ANCHOR_STATUS_RUN` — a command prefix
   instead of ssh (test stand).
6. **Key rotation** [joined clusters, babel — in force (`lib/anchor_rekey.py`, tested in containers only); rollout
   rows — stage 6]. A second peer with the same AllowedIPs is forbidden, and Babel needs one peer per link, so a link
   never carries two keys: the traffic is moved off a link by routing before its key changes (make-before-break).
   - **Drain.** Babel (udp 6696, or the cluster's `babel_port`) on a link is dropped both ways by an element of the nft set `inet anchormesh_drain`
     (`drained`, type ifname, timeout 120 s — a dead rotation lifts it by itself). Babel moves the routes to the other
     anchors while the link still forwards; the rotation waits until no Babel route uses the link (≤ `--drain-s`, 20 s)
     plus 1 s. The last live path is not drained (a site with one anchor) — its switch costs a handshake, said in the
     log and in `gap` of the result.
   - **A site** (`anchormesh rekey` on it): a new key `wg.key.next`, `rekey.json {key, from, started, done}`; link by
     link (anchors by name): drain → `POST /v1/rekey {"key": NEW}` to that anchor over the link (carrier address only;
     the source address names the member, the old key proves it) — the anchor peers NEW on its link to this site only
     (`rekey-peers.json {site: {key, from, at}}`, valid while the record still holds `from`; applied 0.5 s after the
     answer) → the site puts NEW on that link (the agent keeps it: the link secret follows `done`) → the link answers
     (≤ `switch_s` 20 s) → drain lifted → `settle_s` (8 s) for Babel → the next link. An anchor that does not answer
     is skipped. Commit: `POST /v1/rekey {"key": NEW, "commit": true}` to every switched anchor; the record gets the
     new key, rev+1 (`by` = the anchor), the old key a tombstone `reason: rotated`; `wg.key.next` → `wg.key`, every
     link (the skipped anchors' too) on NEW. No anchor took the commit — `rekey_no_anchor`, nothing final changed.
   - **An anchor:** drain all its site links → commit to every other anchor (they apply 1 s after the answer: the
     answer leaves over the old key) → the anchor switches its carrier and links → the sites take its new record from
     the other anchors in their next round → the drain lifts once every site link handshakes after the switch
     (≤ `--wait-s`, 120 s; the rest are listed `late`). No other anchor took it — the drain lifts, `rekey_no_anchor`.
     The only anchor of a cluster refuses (`rekey_single_anchor`). Under `up` the `PrivateKey` line of
     `/etc/wireguard/<wg_if>.conf` (the unit of the carrier) gets the new key; peers there follow at the next `up`,
     `serve` keeps the live ones.
   - **Records and sync.** A `rotated` tombstone `{…, reason: rotated, to: NEW}` retires a key, never a member
     (`apply_tomb` skips it, the node itself too); the key is revoked: never admitted, never merged back. A record may
     change the key of a known name only when its old key carries a `rotated` tombstone of that name and the new key
     is no other member's — otherwise a key conflict as before; the key is taken even when an edit elsewhere holds the
     same version (the version is then bumped past both). A removal of a retired key follows the `to` chain: a
     member that rotated at an anchor that had not learnt its removal yet goes too. Last-seen moves to the new key (a
     rotated member is never a ghost).
   - **Resume.** `rekey.json` survives a broken rotation; `anchormesh rekey` again finishes it (`status` shows it): a
     site asks a switched anchor whose link does not answer again; a site stops (`rekey_link_dead`) instead of
     draining the next link while the switched one is dead; an anchor whose commit already reached another anchor
     (`rekey.json` → `committed`) switches first and repeats the commits over the new key. A link request with the
     current key reverts an anchor's override (an abandoned rotation).
   - **Measured** (`tests/key-rotation-test.py`, containers, ping LAN to LAN every 0.1 s): a site with three anchors
     and an anchor rotation — 0 packets lost; a site while one of three anchors is off — 3–4 packets (0.3 s) at the
     moment a drained anchor retracts the routes before the far site has switched (Babel's retraction travels after
     the neighbour timeout). A soft drain (raise the link cost before the hellos are dropped) would remove it; babeld
     here has no runtime config, so it is not done yet.
   - **Cluster key.** `cluster.json` → `key_gen {gen, changed, by, fp}` (fp = first 16 hex of sha256 of the key; no
     field — generation 0). `anchormesh cluster-key rotate` on any anchor writes a new random key of `gen+1`. The
     member answer to an anchor carries `key_gen` (never the key); a newer `(gen, changed, by)` is remembered as
     `key_want` and fetched at once over the carrier (`GET /v1/cluster-key` answers `gen` too; the author first, the
     key checked against fp). While `key_want` is newer than the held key the anchor is stale: `token` and admission
     refuse `key_stale` (503). Tokens of generation > 0 carry `kg`; a request whose HMAC fails under a token of
     another generation is refused `token_old_key`. `serve` runs its first sync round at start, so a returning anchor
     learns a newer generation before it serves a token of its own. A stale anchor may rotate: the new generation is
     above the wanted one (a generation whose author died is superseded, not waited for). An anchor cut off from every
     other anchor cannot learn a rotation: it keeps the old key until it reaches one (remove it if it never does).
     For a retryable rotation, save `T=$(anchormesh cluster-key prepare)` before the first write. Run
     `anchormesh cluster-key rotate --ticket "$T" --json` on that same anchor. After a lost response, repeat
     **with the saved ticket**, never prepare another one. The ticket binds the cluster, anchor, generation,
     fingerprint and a nonce. Under the state lock the command either rotates once or returns the recorded
     result after checking the actual key. A stale anchor, competing change or inconsistent files require
     reconciliation; no blind retry. The last local receipt is saved with `key_gen`, not with the key file.
     This confirms a local commit, not replication: compare generation and fingerprint on the other anchors.
     The unguarded `rotate` command remains a new rotation on every call.
   - Not yet: a static cluster (one interface, one key — refused), rotation pushed to a site by an anchor admin
     (remove and join again instead), the rollout rows (`provision-anchor`, `key_rotated` in the row — stage 6).
7. **Joining by token** [v1 — `bin/anchormesh`, `lib/anchor_join.py`; **tested in containers only**]. A pull scheme
   next to the push rollout (`provision-anchor apply` from the admin machine stays as it is):
   - `init` — the first anchor creates the cluster: cluster id, carrier range, cluster key, its own WireGuard key.
   - `token anchor|site [--name N] [--ttl]` — any anchor issues a token. Limits: purpose (`anchor` or `site`, the
     joining node cannot choose its role), lifetime 1 s … 24 h, single use (the token names its issuing anchor, only
     that anchor admits by it and keeps the redeemed id until expiry), optionally bound to one name. The token is `amj1.<payload>.<secret>`, secret = HMAC(cluster key, payload);
     it is printed once and stored nowhere. A site token carries the prefixes the site may route (`--prefix`, `pf`
     in the payload) and the carrier range (`cidr`).
   - `join TOKEN --name N` — a clean node generates its WireGuard key locally and redeems the token at a join endpoint
     of the token. The secret never travels: the request and the answer are HMAC-ed with it (the node proves the
     token; the answer verifies only from a holder of the cluster key or of this very token — a forged answer is
     refused). Only public data goes in the clear. Malformed input is refused without touching the state; a peer that
     WireGuard does not accept is rolled back.
   - A joined anchor receives the cluster key **over the carrier only** (WireGuard authenticates the source address
     of an anchor member) from any anchor holding it — the admitting one first, then every other; there is no "main"
     anchor. Once it holds the key it is equal to the first: it issues tokens and admits nodes. *A missed key:* if no
     anchor gives it within the join (30 s), the join still succeeds (the node is a member) and says the key is
     pending; `serve` asks every anchor for it at start and each sync round, `up` asks once more before it renders,
     `status` shows it missing — no hand is needed. Until then the anchor issues no tokens.
     A site gets the anchors only and never the cluster key. An anchor token is as powerful as the cluster key — hand
     it over like one.
   - **Prefixes and addresses.** A site's LAN prefixes are bound to its token: it takes the token's prefixes (`join`
     without `--prefix`) or prefixes inside them, nothing else (`prefix_unbound`); a token without prefixes admits a
     site without prefixes; the anchor admin changes them later with `anchormesh member`. Every prefix is inside
     RFC 1918, outside the carrier range, at most `prefix_len` large (cluster field, default /20, `init
     --prefix-len`, `anchormesh limits`; joining anchors inherit it; a record over the limit of an anchor is refused
     there by sync), at most 16 per site, not overlapping another site and not overlapping a network the anchor
     already reaches — its addresses, its endpoint and every route of its main table except the default route, our
     carrier/link interfaces, Babel's routes and unreachable/blackhole entries (`prefix_local`). *A site never
     overrides a route of its own:* another site's prefix overlapping a network the site already reaches (same
     table rules) is not routed there — neither installed by Babel nor as a static route; the agent logs it once
     (`routes held back`) and keeps it in `health.json`, and routes it as soon as the local route goes. A joining node
     refuses a carrier range overlapping a network it already reaches (`cidr_local`) before it asks. *The carrier
     address is agreed between anchors:* the admitting anchor claims a free host number locally (`claims.json`, held
     120 s) and asks every other anchor over the carrier (`POST /v1/claim`, anchors only); an anchor answers busy when
     a member or another admission holds the number. Busy — another number (random among the free ones, 8 tries).
     Every known anchor must acknowledge a new automatic allocation. A missing reply or different anchor roster
     (sorted names, keys and addresses) defers the request with 503 before spending the token. The local hold is
     checked again under the commit lock. `anchormesh member NAME --address auto` agrees the same way.
     The optional `roster` field is ignored by older peers; upgrade all anchors before relying on this check.
     This is not consensus: never force divergent removals in isolated partitions. Explicit address edits are local.
     Membership churn does not require a permanent leader or a particular bootstrap anchor.
   - **Clocks.** Tolerance ±300 s. A refusal for the clock names its reason with both times and the difference:
     the anchor (`clock_skew`: the node's time, the anchor's, the difference, the remedy — the token is not spent and
     the same join works once the clock is set), the joining node itself before it asks (`clock_behind` — a token
     issued "in the future"; `token_expired_node` with the expiry and the node's time), a TLS certificate outside its
     validity by the node's clock (`clock_tls`). A member reporting with a clock off by more than the tolerance is
     named in the anchor log (and back to normal), `skew_s` is kept with its report and shown by `status`.
   - `serve` — the join endpoint (public, `POST /v1/join`) and member endpoints on the carrier address only
     (`GET /v1/members`, `/v1/cluster-key`, `POST /v1/report`, `/v1/leave`, `/v1/claim`, `/v1/rekey`), plus a member sync loop: anchors pull members from each other; records are
     checked like at admission, a known name keeps its first key, an address/prefix clash is refused and logged.
   - `row` prints the `carrier` block of a core node row for the anchor; `row --full` prints the whole row of `up`.
   - **One data plane (`up`, `confirm`, `verify`).** An anchor (after `init` or `join`) runs `anchormesh up`: it builds
     its own core row from the join state and local facts (`--host`, `--public-ipv4`, `--uplink`, `--watchdog`; kept in
     `up.json`): carrier = the join carrier (interface, address, `secret:wg.key`, peers = the member view), core
     defaults for the door, board, Gatus, eye and isolation, `plugins: ["join-service"]` (`up --no-board` — without
     the board, §1: the row gets no `board` key and no board tokens are born). The bundle secrets (WSS path,
     probe key, board and Gatus tokens) are born in the state directory and kept; the row (`row.json`) names them as
     `secret:<file>` of that directory. `up` renders with `anchor_core.render` into a temporary 0700 directory, runs its
     `apply.sh` on the node and deletes the bundle — no admin machine, no SSH; `provision-anchor render --node
     <state>/row.json --secrets <state>` gives a byte-identical bundle. The carrier made by `ip link` at join time is
     recreated under `wg-quick@<if>` once (it comes back after a reboot); `serve` keeps the live peers to the member
     list. The access safeguard of apply.sh stays armed until `anchormesh confirm` from a NEW ssh session.
     `anchormesh verify` runs the text of `provision-anchor verify` (`anchor_core.VERIFY_SH`) locally. Re-run `up`
     after members change. Not yet in the joined row: Babel, eye anchors, other plugins.
   - **The join service in the bundle** — core plugin `join-service` (namespace `join`, §8): the door gets
     `location = /anchormesh/v1/join` (POST only, `limit_req` 6/min per client address with burst 5, `limit_conn` 4,
     body ≤ 16 KiB) proxied to the public listener on loopback; unit `anchormesh-serve` runs `serve --public
     127.0.0.1:7947 --member-port 7946` as the system user `anchormesh` (CAP_NET_ADMIN only, read-only system, the state
     directory the only writable path); the core filter opens the member port only on the carrier interface for the
     carrier address. The install hook makes the state directory when the node has none (0700, the service user) and
     starts the unit only when the product (`join.exec`) and the cluster state (`cluster.json`) are on the node — until
     then the unit stays installed and disabled, with a message in the apply log. It restarts `serve` only when the unit
     file changed (`ANCHOR_CHANGED`), the owner of the state directory changed, the product code changed (a fingerprint
     of `join.exec` and its libraries is kept in `/var/lib/anchor-core/join-service.code`), or the service does not run:
     a restart takes babeld with it, and the cluster transit through the anchor stumbles for some seconds. Split `serve`: the public
     listener answers only `POST /v1/join`, the member listener (carrier address) only the member endpoints; at most 16
     requests at a time per listener. A token of an anchor with the door
     names `https://<host>/anchormesh` as its endpoint and, for a self-signed door, the sha256 of the door certificate
     (`fp`), which the joining node pins; with a trusted certificate (`tls.mode` pushed) the system CA store checks it.
   - `agent` — the site agent (Linux and OpenWrt; `agent/install.sh` installs the product, a systemd unit or a
     procd init script). Every round (`--interval`, default 30 s) it re-applies its side of the carrier (interface,
     key, peers to every anchor, routes — a removed peer or interface comes back), pulls the anchor list over the
     carrier (a new anchor is learnt without re-joining) and reports its health to every anchor: `POST /v1/report`
     on the carrier address only; the sender is the member owning the carrier source address, never a name in the
     body. Health: `ok` — every anchor has a handshake within 180 s, `degraded` — some, `down` — none. Anchors keep
     the last report of each member (`reports.json`) and show it in `status`; the site keeps its own (`health.json`).
     `agent --once` — one round, exit 0 only when every anchor is reached. An anchor counts toward `ok` only if it also answers the agent's probe
     (ping of its carrier address): one that stopped answering is not reached even with a recent handshake.
   - **Site to site.** An anchor peers with every member and routes each site prefix to its site (the node must
     forward IPv4). A site peers with anchors only; the anchors tell it the other sites' prefixes (`routes` in the
     `/v1/members` answer to a site — prefixes only, no keys or addresses), it keeps the private ones outside the
     carrier range and outside its own networks. The agent probes every anchor each round and hands the carrier
     range and those prefixes to the **via anchor** — the first one that answers in member order (`via.json`). Every
     site uses the same order, so both directions of a flow go through one anchor and the WireGuard source check
     holds; when the via anchor stops answering, every site moves to the next one within about one round, and back
     when it returns. An anchor syncs members from the other anchors before it allocates an address for a join.
     OpenWrt needs the packages of `agent/openwrt-deps` (`python3-light python3-urllib python3-email python3-logging
     python3-codecs python3-openssl wireguard-tools ip-full babeld`; `python3-openssl` — the join through the door
     `:443`); the OpenWrt package (`packaging/openwrt/build-pkg`) depends on them and restores them after a sysupgrade.
   - **Site agent v2** (`anchormesh site`, `lib/anchor_site.py`; settings `site.json` in the state directory, applied
     by the command and by every agent round). *Transport:* `udp` (default) or `wss` — the carrier WireGuard of the
     site goes inside the WSS door of every anchor that publishes one (a local `wstunnel client` per anchor,
     `-L udp://127.0.0.1:<port>:127.0.0.1:<carrier port>`, the WireGuard endpoint becomes `127.0.0.1:<port>`, ports
     kept in `wss.json`); an anchor without a door stays on UDP. An anchor publishes its door in its own member record
     (`wss`: `wss://HOST[:PORT]/PATH`) — `anchormesh up` does it itself (`wss://<host>/<carrier path>`), a bare anchor
     with `anchormesh wss URL`, as a new version of its record made by itself (`rev`+1, `by` = the anchor); the other
     members learn it by sync from that anchor or from any anchor holding that version — a door is never taken from a
     version another anchor made (an anchor that moved and changed its door is found by its sites through the other
     anchors). The door path is a
     secret shared with the members of the cluster. *MTU/MSS:* carrier MTU 1420 (udp) / 1280 (wss) or `--mtu`; TCP
     MSS clamped to the route MTU on the carrier. *Filter:* policy `closed` by default — new connections arriving over
     the carrier (from other sites and from anchors) into the site and its LAN are refused, except ping of the site
     itself, the prefixes of `--allow` and the sources the policy between sites (§7.2) lets in (one direction: an
     allow on site B lets A in, not B into A; between sites the anchors pass only what the policy opens); `open` accepts
     them; outgoing flows and their answers always pass. Linux — own nft table `inet anchormesh_site` (hooks input and
     forward at priority -5; the host's own filter is not touched — a host filter that drops forwarding must let the
     carrier through itself); OpenWrt — fw4 zone `anchormesh` (device = carrier interface, `mtu_fix`, input and
     forward REJECT), forwarding `<lan_zone>` → `anchormesh`, rules `anchormesh*` in `/etc/config/firewall`,
     `fw4 reload`. With a closed policy and permitted sources, the agent checks the named forward
     grant in the running fw4 chain after sync. If absent, a confirmed unchanged firewall with no pending
     UCI firewall edits may be reloaded once; failure to verify the grant degrades an otherwise healthy
     report. This presence check is not an audit of all source prefixes or end-to-end reachability.
     *Forwarding:* `ip_forward` switched on (never off). *Rollback timer* (the rule "do not lose
     management" is part of the product): every change is armed before it is made — snapshot of `site.json`, the nft
     table or `/etc/config/firewall`, `ip_forward` — and restored after `rollback_s` (default 300 s) unless confirmed:
     `anchormesh site confirm --id ID` from a new session (ID from `site show` → `armed.id`; unqualified `confirm`
     remains for compatibility). The caller must verify the new management session independently; an ID binds the
     change, not the SSH connection. Alternatively, auto-confirm (`--auto-confirm`, and the agent's own first apply)
     once an anchor answers over the carrier. Missing probes, expired changes and stale automatic confirmations do
     not cancel rollback. Carrier reachability is not proof of administrative access; use manual confirmation for
     remote management changes. The timer is a transient systemd timer or a detached process; a timer
     lost to a reboot is caught on the first agent round with a changed boot ID. On the same boot the earlier
     of the wall and monotonic deadlines closes confirmation and triggers fallback on the next round. Legacy
     wall-only records retain their 30 s fallback grace. Settings rolled back by the timer are not
     re-applied by the agent until set again; a filter removed by hand is re-applied (same settings, no new timer).
     An operator's change while the agent's own apply still waits for an anchor (the first round in a network with
     UDP closed) supersedes it: that apply is rolled back (`superseded`), then the new change is armed; an armed
     operator's change still refuses another (`site_armed`). On UDP with no anchor answering five rounds in a row
     while some anchor has a WSS door the agent says once that UDP may be closed and names `--transport wss`.
     A WSS client whose anchor does not answer three rounds in a row is started anew (the door's name resolved again:
     an anchor that moved under the same name, a silently dead TCP path).
     Linux needs `nftables`; the WSS transport needs `wstunnel` (client) in PATH.
   - **Member lifecycle** (`lib/anchor_join.py`). *Removal:* `anchormesh remove NAME` on any anchor takes the member
     out under a **tombstone** `{name, role, public_key, address, removed, by, reason}` (reasons `removed`, `left`,
     `expired`, `ghost`) kept in `cluster.json` for a year. Tombstones travel with `/v1/members` (to anchors all of
     them, to a site those of anchors) and are merged before the members: a member whose key has a tombstone is
     dropped and never merged again, so an anchor that missed the removal does not bring it back; the removed key is
     refused at admission (`key_revoked`), the name is free for a new key. Its peers, links, Babel accept and routes go
     with the next apply on every anchor, the other sites lose its prefixes by sync. A node that learns its own
     tombstone keeps its list, is marked `removed` and admits nobody. *Leave:* `anchormesh leave` tells every anchor
     (`POST /v1/leave` on the member listener; the carrier source names the member, the body is not trusted), then
     takes the node down: agent service, links, carrier, babeld, safeguard table, site filter (nft table / fw4
     sections `anchormesh*`) and WSS clients; the state is kept aside as `<dir>.left-<ts>` without keys; no anchor
     answering — refused unless `--force`. An anchor installed by `up` keeps its bundle (core `remove.sh`). *Versions
     of a record:* `anchormesh member NAME` on any anchor changes a site's prefixes (`--prefix`, `--no-prefixes`) or
     carrier address (`--address IP|auto`; an anchor's address does not move), an anchor's endpoint or cost; the record
     gets `rev+1, changed, by`, and sync takes a version newer by `(rev, changed, by)` — an older one never reverts it.
     A site learns its own record from `you` in the `/v1/members` answer. *Address move:* the record keeps its
     link number (`link_n`: the link interface, its port and link-local address stay — one link per pair, so the
     WireGuard roaming of the site never flips between two ports of the same anchor key) and `prev {address, until}`
     for `move_s`: the link lets the former /32 in and the member endpoints accept it until the grace ends, so the
     site learns its new address over its own link; the link number stays reserved (never allocated or taken by a
     move), the former address until the grace ends. An address clash of two anchors (two admissions at the same
     second) is resolved by removing one member — it joins again. Every apply removes addresses (IPv4 and the link-local twin) and static routes no longer wanted
     on our interfaces. *Lifetime:* anchors keep last-seen times per key (`seen.json`: handshakes, member requests and
     reports) and merge them as a maximum by sync; each sync round an anchor expires a member not seen for `ttl_s`
     (30 days) and removes a ghost never seen `ghost_s` (1 day) after admission (`anchormesh lifetime`, 0 — off; each
     anchor keeps its own, the shortest wins in effect). Guards: with other anchors only in a round that merged their
     times; expiry (not ghosts) only while some other member was seen within 600 s, so a cut-off anchor removes
     nobody. *Lost answer:* a join repeats the same request (3 rounds over the token endpoints, also on 5xx/429) and
     the anchor answers a spent token again for the same name and key (`admitted.json`) — the token is not lost.
   - **Versions and upgrade** (`lib/anchor_version.py`). *Three numbers per build:* the product version `VERSION`
     (0.9.0 — the first build that has one; earlier builds count as "before versions"; 0.10.0 — protocol 3; 0.11.0 — protocol 3, a cluster beside another layer: own route table, policy of the cluster interfaces only, unreachable range; 0.12.0 — protocol 3, rules of the cluster table by role: an anchor sends only the cluster's own traffic there (to/from the range, iif of the cluster interfaces; `anchor_rule` `selector`|`all`), the host keeps its former path to the sites' prefixes; a site puts `to <range>` and `to <each other site's prefix>` at `prefix_rule_pref` (28900) before the host's rules — e.g. `lookup main suppress_prefixlength 1`; every rule of the cluster table is the cluster's), the
     protocol `PROTO` it speaks (3; protocol 1 — every build before versions, 2 — 0.9.0) with the window `PROTO_MIN` (1) of the oldest protocol it still
     talks to, and the state format `STATE` (cluster.json `v`, 1). *Protocol:* every request and every answer between
     nodes carries `Anchormesh-Proto` and `Anchormesh-Version`; no header means protocol 1. A token carries the protocol
     of its anchor (`pv`). Between two nodes the lower protocol is used. *Refusal* — both sides, always naming both
     versions and what to upgrade: an anchor answers a request of a node below its window `426 proto_old` before
     anything else (no admission, no token spent, no state touched; logged once per node and protocol); a node that
     reads an answer of a protocol below its window drops it (`peer_old`) — the error is an OSError as well, so every
     caller treats that anchor as unreachable and logs why; a 426 answer is said as `proto_refused` with the peer's
     reason; a joining node checks `pv` of the token before it sends anything (`token_proto_old`, no ghost).
     *Carrier wrapper (§10) in the window:* protocol 3 (`WRAP_PROTO`) keeps the wrapper contract — a node tells the
     kinds it carries (`wrap` in `/v1/members` and in health reports; `WRAP_KINDS`, this build `udp`, `wss`) and a site
     the kind its carrier uses (`carrier`); the wrapper of an anchor is its record (`wss` — the door, `flow` — the
     port of the probe "data flows"), taken in a sync only from the anchor itself. A peer below protocol 3 carries the
     implied kinds (`udp`, `wss`) and does not run the probe. An anchor that publishes the probe answers a join of a
     node below protocol 3 `426 wrap_old` before the token is read (names the anchor, the probe port, both versions;
     nobody admitted, no token spent; the asking side says it as `proto_refused`); members already in keep their
     control plane — the anchor logs once "the probe does not run there" and `version --check` lists them
     (`noprobe`, not a refusal). *State:*
     every save stamps `product` (the build that wrote it last, data only); a format newer than the build reads is
     refused (`state_newer`: a downgrade never runs over a newer state); an older format is migrated on load in memory
     (`MIGRATIONS[v]`: v → v+1) and written by `serve` and `agent` at their start, never by a read-only command.
     *Versions known in the cluster:* anchors tell theirs in `/v1/members` (kept as `versions.json`, a change logged),
     sites in their health reports; `anchormesh status` shows the version of every member and "an upgrade in progress"
     while they differ; `anchormesh version [--check] [--json]` prints the build, its window and the members, and with
     `--check` — run by the new build from its unpacked tree before it is installed — exits 1 when a member speaks a
     protocol below the new window or uses a wrapper kind the new build does not carry (`wrap_lost`, `member:kind`:
     an anchor — `udp` and `wss` with a door; a site — the kind it reported, a site below protocol 3 — every kind the
     anchors offer, shown with `?`). *Release rule:* a release keeps `PROTO_MIN` at most the `PROTO` of the release
     before it, so a cluster always upgrades one node at a time; a format change ships its migration. *Upgrade of an
     anchor without the network going down* — one anchor at a time, the next only when the previous one syncs again:
     (1) `python3 NEW/bin/anchormesh version --check`; (2) back up the state (`anchormesh backup`, below); (3) only when the
     release restarts the data plane of the anchor (babeld, WireGuard, the node) — `anchormesh drain` (the new build
     from its tree if the installed one has no `drain`): see below; (4) stop `serve`, install the new build,
     start `serve` (a code-only upgrade leaves WireGuard and babeld running: `serve` re-applies the same peers and
     keeps babeld unless its config changed; a release that changes the bundle of `up` runs `anchormesh up` again
     instead — it re-applies the planes, so under a drain; not measured yet); (5) wait until `anchormesh version` on it knows the other anchors'
     versions; (6) `anchormesh drain off`; (7) the wrapper kept — the other anchors and the sites still hold its door and its
     probe, and `anchormesh flow` on a site exits 0 (at least 64 KiB each way through every anchor; a freeze after
     16 KiB is red there, not in a ping). Sites: install the new build (`agent/install.sh`), restart the agent — the
     carrier and babeld keep running. Anchors first, sites after: a newer node talks to older anchors within the
     window. *Rollback:* the previous build over the same state while the format is the same; after a format change —
     the previous build with the backup of step 2 (the newer state is refused, never misread). *Measured in
     containers* (`tests/upgrade-test.py`: three anchors and two sites on the build before versions, upgraded one at a
     time, ping LAN to LAN every 0.1 s; three runs): a code-only upgrade of an anchor and of a site — 0 packets lost; an
     anchor with a drain — 0–6 packets, the longest gap 0.6 s (the retraction race of a hard drain, as in §7.6); an
     anchor with babeld restarted under a drain — 0–2 packets, without a drain — 4 packets, 0.4 s (babeld retracts
     its routes when it stops). The drain is meant for longer outages of the data plane (WireGuard re-created, a
     reboot) — those are not measured yet. An anchor out of the window of the others (installed
     anyway) keeps the data plane: LAN to LAN keeps working, only its control plane is refused with the reason on both
     sides. With the wrapper (`tests/upgrade-wrap-test.py`: two anchors with a WSS door and the probe, two sites over
     WSS, the build of protocol 2 upgraded one at a time): 0 packets lost per anchor, the door and the probe kept, the
     probe moved 256 KiB each way through the upgraded anchor (0.5 s); a build without `wss` refused by `--check`; a
     protocol-2 node refused at the anchor with the probe (`wrap_old`), the same token admitted on the new build.
   - **Backup, uninstall, logs** (`lib/anchor_ops.py`). *Backup:* `anchormesh backup [FILE|-]` — one tar.gz:
     `MANIFEST.json` (format `anchormesh-state-backup` v1, product version, state format, node, role, cluster, time,
     every file with sha256 and size) and the state directory under `state/` (plain files only: no link followed, no
     lock, no temp files), taken under the state lock — a consistent copy while `serve`/`agent` run. It holds the
     private WireGuard key and, on an anchor, the cluster key: written 0600, never over an existing file, by default
     `/var/backups/anchormesh/<name>-<UTC time>.tar.gz` (0700); `-` — to stdout (`ssh node anchormesh backup - > copy`).
     *Restore:* `anchormesh restore FILE|- [--force] [--check]` — the archive is checked first (only plain files under
     `state/` with safe names, every sha256 against the manifest, the set of files exactly the manifest's, a backup
     format and a state format this build reads — else `restore_format` / `state_newer`, cluster.json of the node the
     manifest names) and nothing is written on a refusal; the state is written beside the directory (0700, files 0600)
     and renamed into place; a state present is refused (`restore_exists`), `--force` keeps it aside with its keys
     (`<dir>.before-restore-<ts>`). The node comes back with its own key and address — an anchor with `anchormesh up`
     (the saved options; `install-anchor` again does it: the state is there) and `confirm`, a bare anchor with its
     `serve`, a site with its agent service; the other members need nothing. Moved to another address: `--public-ipv4`
     of `up` and `anchormesh member NAME --endpoint`. The original must be gone (two nodes with one key fight over one
     peer); a backup older than a key rotation or a removal is refused by the cluster (`key_revoked`) — back up again
     after `rekey`. *Uninstall:* `anchormesh uninstall [--force] [--keep-state] [--keep-product] [--purge-deps]` — `leave` first (the
     anchors are told over the carrier: tombstone `left`; none answers — refused unless `--force`), then what the
     product put on the node: the core bundle of `up` (its `remove.sh`: units, the core filter, sshd drop-ins — the
     system's own sshd configuration stays in force; the watchdog and panic sysctl are never removed), the unit of
     `serve` and its user, the site agent service (systemd unit; procd service, boot link, sysupgrade keep list; the
     OpenWrt package through `apk del`/`opkg remove`; the packages it pulled in stay — apk would purge them as orphans,
     yet another configuration of the router may use them since, e.g. its own WireGuard needs `kmod-wireguard` after
     the next reboot; `--purge-deps` removes them too; nothing unloads a kernel module), transient rollback timers, the commands in `/usr/bin`, the
     product directory (never a source checkout with `.git` or a system directory), the state and its own siblings
     (`.left-N`, `.before-restore-N`) unless `--keep-state`. Refused when the ssh session itself comes over the carrier
     (`uninstall_carrier`: leave would cut it; log in over the uplink, or `--force`); a closed terminal does not stop it
     half-way (SIGHUP ignored); the serve user is removed only if the product created it (system account, its comment,
     no home); only the entries of an installed product are removed from its directory; a run broken after `leave` is
     finished by a second run (the state set aside says whether `up` installed the core); every failure is a leftover. A core rolled out by `provision-anchor` is not the
     product's and stays (`provision-anchor remove`). Backups stay. At the end the node is checked: nft tables of the
     product, the carrier and link interfaces, routes over them, units, services, files — `UNINSTALL OK` (exit 0) or the
     leftovers named (exit 1). The management path is never touched: the uplink, its addresses and routes, sshd itself.
     *Logs:* the services log to the system journal — systemd: `anchormesh-serve` (admissions, refusals, sync, policy,
     versions, expiry), `anchormesh-agent` (site), `anchor-eye`, `anchor-babeld`, `anchor-access-rollback`,
     `wg-quick@<carrier>`, transient `anchormesh-site-rollback-*`; OpenWrt: `logread`, tag `anchormesh-agent-run`
     (RAM, lost at a reboot unless `system.@system[0].log_file` is set). `anchormesh logs [-n N] [-f] [--since T]` reads
     them; files: the door access log of `up` (`/var/log/nginx/anchor-door.access`, logrotate), `babeld.log` of the state
     directory (rotated by `serve` / the agent above 8 MiB: `babeld.log.1` … `.4`, a copy then truncate — babeld keeps its
     appending descriptor; no signal: SIGHUP ends babeld), the last health of the
     node (`health.json`), the reports of members on an anchor (`reports.json`). Commands run by hand print to their
     terminal only. *Measured in containers* (`tests/ops-test.py`): see the README, "Backup, restore, uninstall, logs".
   - **Temporary site sync.** Before starting a maintenance transition, an operator may atomically
     write `sync-window.json` in the site's state directory. `cluster` and `site` match the local cluster
     ID and site name, `boot` is the Linux boot ID, `start` and `until` are monotonic seconds at most
     150 seconds apart. At the end of each round during this window the agent sleeps at most two
     seconds. An existing sleep is not interrupted. Expiry, a reboot, missing or invalid data restore
     the configured pause. This request grants no access and does not confirm a pending change.
   - **Cold link readiness (library).** `anchor_routing.wait_link_ready(dst, src, dev)` is for
     a directly addressed IPv4 peer on a new point-to-point link. Two consecutive 1200-byte
     payload echoes on the named interface, separated by at least 100 ms, are required within
     eight seconds. The return value is the attempt count on success, otherwise `None`.
     Run outside the state lock. This does not authorize transit, change routes, or prove
     application reachability. Existing agents do not implicitly wait on every peer.
   - **Protected site handoff (library).** `anchor_routing.handoff_site_link` is an explicit
     supervisor operation on a single-peer, dynamically bound site link. The caller pins the
     interface and both keys, supplies numeric IPv4 endpoints (one direct, one `127.0.0.1`),
     stops competing writers, protects traffic independently and runs outside the state lock.
     A successful move returns the new port after two echoes. `None` means the old endpoint
     and port were restored and verified. On exception keep protection until independently
     verified. The supervisor must survive the operation; this is not crash recovery for
     the supervisor itself. Normal agent rounds do not call it.
   - **Optional half-second Hello.** A local `hello-500ms` file in the state directory of a site or anchor
     selects `default hello-interval 0.5` for its cluster daemon. Without the file, new and upgraded nodes
     use one second. This is independent of route smoothing and does not shorten rekey or recovery timers.
     Check overhead and short control-plane losses on the intended links first. Changing the marker in
     either direction requires a protected daemon restart; fractional syntax is checked before replacing
     a running daemon. It is not distributed by membership.
   - **Site route smoothing.** A new Babel site writes `fast-convergence` in its own state directory at join.
     With this marker its Babel config uses `smoothing-half-life 1` instead of the daemon default. This is a
     nonzero half-life for route selection, not a failover deadline. Existing sites without the marker keep their
     previous behavior across upgrades. Anchors ignore it. Adding or removing the marker on an existing site
     changes the daemon config and requires a protected restart; the agent checks parser support before stopping
     the old daemon.
   - **Babel port of a cluster.** `init --babel-port P` (babel routing; default 6696, field absent) puts Babel of the
     whole cluster on udp P: babeld of anchors and sites (`protocol-port`), the site filter (nft, fw4), the fence and
     drain tables, the link rule of `join-service`; anchors shift their babeld `local-port` by the same offset
     (6697 -> 33124). The port travels in the join answer. It is for an anchor host that already runs a babeld on
     6696 (another mesh, e.g. a core bundle): two babeld on one port both bind it and unicast Babel reaches one of
     them only (`tests/two-babeld-test.py`). The port is chosen at init and is not changed later.
   - **Direct carrier returns.** In a dedicated cluster table an anchor reserves route protocol 197,
     metric 514, for the current carrier /32 of each directly attached site on its own WireGuard link.
     This keeps membership and reports reachable when Babel installs an unreachable route above `main`.
     Babel (512) and drain (513) still win. No LAN or indirect peer is covered.
   - **Changing the anchor pool.** Any current anchor can invite another. Start its `serve`, check convergence
     of membership and policy, then verify every site's links. With default equal costs, a site running babeld
     with writable local control updates the interface list in place (`interface`, `flush interface`).
     No control port is opened over IP: the agent uses `-G` with a Unix socket in its private root-owned
     directory and checks the daemon's PID and UID. Upgrade old site daemons in a separate maintenance window.
     Without socket support, or if prefix filters or per-anchor metrics change, expect a daemon restart.
     `drain on` for planned maintenance requires fresh site reports with a common alternate anchor.
     It first suppresses outgoing Babel advertisements for eight hello periods while retaining return routes.
     During this transition the retiring anchor adds less preferred direct routes (metric 513) for the site's
     previously verified Babel paths only. A helper removes its own additions on completion, CLI disconnect
     or timeout; a conflicting route aborts setup without replacing it. The retiring anchor
     then asks a surviving anchor (`GET /v1/drain-witness`, anchors only) for fresh reports covering
     every remote LAN on every site, including clients with no published LAN. Missing paths, old agents
     without path reports or a different roster block the drain. Upgrade the sites and at least one
     remaining witness first. Check each required path with real traffic before removal.
     `--wait-s` applies per wait (90 s by default to allow two 30 s agent cycles and probe time);
     `--ttl` for the final drain is 9–3600 s. On failure do not remove the node.
     `drain off` cancels a completed drain. `remove` remains a revocation command, not a planned switchover.
     Abrupt failures still require Babel convergence. Size the CIDR for all members and reserve port space
     for the full range. Each site has N tunnels, the anchor mesh has N×(N−1)/2 peer relationships.
   - **Trusted anchor set** [in force (`lib/anchor_trust.py`, tested in containers only)]. *The document.* By
     default a site trusts every anchor of the member list (legacy trust). The anchor-set document makes the
     trust explicit: `cluster.json` → `anchorset`, changed on any anchor holding the cluster key with
     `anchormesh anchor-set approve|revoke NAME`:
     `{"anchors": [{"name", "key", "address", "endpoint"}, ...], "rev", "changed", "by", "c", "kg", "sig"}` —
     `key` is sha256 of the anchor's carrier public key (the pin), `c` the cluster id, `kg` the cluster key
     generation, `sig` = HMAC(cluster key, label | canonical signed body), the scheme of the join tokens.
     A change is a new version (rev+1); it travels with the member sync (`anchorset` of `/v1/members` and of
     the join answer), a newer `(rev, changed, by)` wins, as of the policy (§7.2). An anchor verifies the
     signature before taking a version — a forged document, another cluster's one or one made under another
     cluster key generation is refused and logged; an anchor without the cluster key yet takes nothing (the
     document comes again after the key). A site holds no cluster key: it takes the document of an anchor's
     answer over the carrier with the trust it already gives the member list of that answer. After a cluster
     key rotation the document is re-issued by any `approve`/`revoke` (versions signed under the old key stop
     verifying). *The working set.* While no document exists nothing changes (a site says so at most once an
     hour). With a document a site uses only the anchors it pins — links, Babel neighbours, sync, reports,
     probes; an anchor of the member list outside the document is ignored and named in the log. Anchors
     between themselves are not limited: the carrier and Babel of the anchors follow the member list as
     before. An entry matches only a live member with the same name and key, so an anchor removed with a
     tombstone leaves the working set with its membership, no new version needed (its entry stays in the
     document as inactive — `anchor-set show` says `absent`), and an anchor whose key rotated falls out
     until approved again (`stale`) — the pin is the key. A re-approval refreshes the pin (address, endpoint,
     key). A site follows a new version in its next sync round, without an agent restart. Revoking down to
     one anchor keeps the sites on it; revoking the last entry is refused (an empty set is never a document) —
     `anchormesh anchor-set drop --yes` removes the document and returns the cluster to legacy trust. The
     removal is itself signed: a drop notice (`cluster.json` → `anchorset_dropped`, same fields and gates,
     its own HMAC label) with the next version travels by sync like the document, and no version of the
     document it supersedes comes back; a document issued after the drop beats the notice.
     Older builds ignore `anchorset` in the answers (the field is additive): issue the first document when
     every anchor runs a build that carries the anchor set, or anchors of older builds simply do not carry it.
   - **Status and limits.** Verified only in containers (`demo/anchormesh-demo test`, `tests/join-token-test.py`,
     `tests/site-agent-test.py`, `tests/site-agent-v2-test.py`, `tests/site-routing-test.py`,
     `tests/member-lifecycle-test.py`, `tests/address-key-test.py`, `tests/site-policy-test.py`,
     `tests/key-rotation-test.py`, `tests/two-babeld-test.py`, `tests/upgrade-test.py`, `tests/upgrade-wrap-test.py`, `tests/ops-test.py`, `tests/anchor-set-test.py`, `tests/join-bundle-test` — anchors with `up`); no
     production node has joined by token, the site filter and WSS transport have not run on a live router.
     Anchors after `up` carry the rollout planes (door, WSS, filter with policy drop, eye, Gatus, board, watchdog,
     isolation); the policy between sites is closed by default on every anchor (§7.2); members still peer
     over plain UDP (the carrier UDP port stays open). Sites have the agent v2 side (above) and use Babel by default
     (IPv4 payloads); no eye, no watchdog on sites. Anchors without `up`
     keep the thin plane: plain WireGuard over UDP, no firewall (the product does not switch on `ip_forward` there). Every round `apply_wg`
     removes peers that are not members, so a joining interface must never be one a rollout row of another node
     manages. Without `up` the join endpoint is the bare `serve` — plain HTTP on `0.0.0.0:7946` as root, one listener,
     no rate limit. Clock tolerance is ±300 s.
   Key rotation of sites, anchors and the cluster key: §7.6 (`anchormesh rekey`, `anchormesh cluster-key rotate`;
   rotate the cluster key after removing an anchor — it still holds the old one). Versions and upgrade, backup, uninstall, logs: above. Not in v1: a via
   anchor per site pair when an anchor is reachable from some sites only, a cluster-wide prefix limit (each anchor
   keeps its own `prefix_len`; set it on every anchor). An address clash can still arise only when anchors that
   cannot reach each other disagree on the anchor list itself; it is refused by sync and logged until one member is
   removed and joins again.
   Ports, forwarding and the threat model of both paths: README, "Ports, forwarding, threat model".

## 8. Render plugins (extension point of the render)

`render` in `plugin.json` names a Python module of the plugin. The core imports it (`anchor_core` and `anchor_i18n`
are importable from it) and calls the functions it defines — every hook is optional:

| Hook | Signature → result | Where it lands |
|------|--------------------|----------------|
| `validate` | `(node, ctx) → [error, ...]` | after the core validation; `ctx.take(proto, port, who)` takes a port in the core tables (`tcp`/`udp` public, `local` behind wstunnel), `ctx.ports` — the tables themselves; a taken port is an error |
| `env` | `(node) → {VAR: value}` | `env.sh` of the bundle and the node, after the core variables |
| `packages` | `(node) → [deb, ...]` | `packages.list` of the bundle; `apply.sh` installs them with the core packages |
| `transform` | `(dest, text, node) → text` | any file the core renders, before it is written (e.g. a different `listen` of the door) |
| `files` | `(node, ctx) → [(plane, dest, text, mode), ...]` | own files: into the beginning of an existing plane (in order) or as a new plane at the end of the manifest; `ctx.read(rel)` reads a file of the plugin, `ctx.secret(node, ref)` resolves a secret |
| `nft` | `(node) → {"input": [...], "forward": [...]}` | rules at the end of the `input`/`forward` chains of `inet anchor_core` |
| `eye_checks` | `(node, checks) → checks` | the eye check list (insert where needed) |

Texts of a plugin come from its own catalogs (§9). Plugins shipped with the core:

- `plugins/sni-split` (namespace `door`): public `:443` shared by SNI between the door and one more TLS service of
  the host — nginx `stream` + `ssl_preread`; preflight hook (`:443` held by something else — code 5), package
  `libnginx-mod-stream`, eye checks `door/sni-door`, `door/sni-backend`.
- `plugins/host-roles` (namespace `host_roles`): services living on the host besides the core, passed by the
  core firewall explicitly (input ports/interfaces, forward interface pairs).
- `plugins/join-service` (namespace `join`): the join service of an anchor in the bundle (§7.7, "The join service in
  the bundle") — door location with limits, unit `anchormesh-serve` of an unprivileged user, the member port on the
  carrier interface only, eye checks `join/serve`, `join/door-join`, `join/member-listener`, verify hook (user,
  listeners, filter). `anchormesh up` writes it into the row.

## 9. Site settings and message catalogs

The site settings directory: `--site DIR`, else `$ANCHOR_SITE`, else `~/.config/anchor-core/site` if it exists
(`ANCHOR_SITE=` — none). It holds `site.json`, private plugins in `plugins/`, and catalog overrides in `locale/`:

```json
{"locale": "en", "registry_fields": ["retired"],
 "defaults": {"secrets": "~/secrets/anchors/{name}", "artifacts": "~/.cache/anchor-core/artifacts",
              "wb": "/usr/local/lib/witness-board/witness-board"}}
```

Service texts (validation errors, CLI output, comments in rendered files, messages of node scripts) come from
catalogs `locale/<lang>/<domain>.json` (domains `core`, `cli`, `node`) and localized templates
`locale/<lang>/templates/<name>`. English is the default and the fallback; roots are loaded core → plugins → site,
a later root overrides a key or a template. The node gets the `node` domain in the active language as
`/usr/local/lib/anchor-core/messages.json` (Python scripts) and `messages.sh` (bash, function `M`).

## 10. Carrier wrapper [stage 1]

**One network, a replaceable wrapper.** Inside the interconnect there is always WireGuard and Babel: addresses,
failover, policy, the eye and the filters do not depend on how a carrier datagram travels between a site and an
anchor. How it travels is a **field of the row**, not a second network: `carrier.wrap` of the anchor (and `wrap` of a
link in `carrier.links[]`), chosen per place of the anchor. Until stage 1 the wrapper is implied: `carrier.wss_only`
or a door → `wss`, otherwise `udp`; the rendered bundle of an existing row must stay byte-identical after stage 1.

| `wrap.kind` | What | Where it comes from |
|---|---|---|
| `udp` | bare WireGuard, no wrapper; the fastest | core |
| `wss` | WireGuard inside WebSocket over TLS behind the door on `:443` (`wstunnel`, `wss_listen`, `path`, the door name) — today's rollout carrier | core (the only built-in wrapper) |
| any other | provided by a plugin that declares `"carrier_kind": "<kind>"` in `plugin.json`; its settings live in the plugin namespace of the row | plugin (§2, §8) |

`check` refuses a kind no loaded plugin provides and two plugins providing the same kind.

**Contract of a wrapper** (a plugin of a carrier kind keeps all of it; the built-in `wss` is held to the same rules):

1. **Datagrams, not connections.** A wrapper carries WireGuard datagrams unchanged between a local UDP endpoint of
   the site and the carrier WireGuard of the anchor. A proxy of connections (TCP/SOCKS level) is not a wrapper: it
   loses the source address and Babel.
2. **Anchor side.** Units and files come from the render hooks (`files`, `packages`, `nft`); a public port is taken
   with `ctx.take`. The wrapper delivers to the carrier on `127.0.0.1:<listen_port>`; the carrier UDP port stays closed
   to the outside unless the kind is `udp`.
3. **Site side.** The site agent asks the wrapper for a local endpoint `127.0.0.1:<port>` and uses it as the WireGuard
   endpoint of that anchor; the wrapper keeps its tunnel up and restarts it by itself. No other program is installed
   on the site than the packages the wrapper declares.
4. **MTU.** The wrapper declares the inner MTU (a wrapper over TCP — at most 1280, as `wss`); the agent sets the
   carrier MTU and the MSS clamp from it.
5. **Probe "data flows", not "port open".** The eye check of a wrapper moves at least **64 KiB in each direction**
   through the wrapped carrier and checks that the flow does not stall. A path may complete the handshake and pass the
   first kilobytes, then freeze: a probe of "connected" or of a few packets is green on such a path and is not enough.
6. **Parameters may change at run time.** A wrapper may change its own outer parameters (port, TLS name, path) without
   touching the WireGuard layer: the change goes through the row (rollout) or the member record (joining); Babel sees
   at most a short loss on that link.
7. **Diversity.** Several wrappers to one anchor are several links; Babel chooses between them by metric. A link of a
   plugin kind is an **additional** path: management of a site keeps at least one path of another kind.
8. **Choice by place.** The row names the kind; the core does not guess. A rule of thumb: direct site-to-site links
   that pass UDP — `udp`; networks that let only HTTPS out — `wss`; anything else — a plugin kind.

**Interface (stage 1, in the core).**

- Row: `carrier.wrap` / `carrier.links[].wrap` = `{"kind": "udp" | "wss" | <plugin kind>}` — no other fields (settings
  of a plugin kind live in its namespace). Without the field the kind is implied as before (main carrier: `wss` with
  `wss_only`, else `udp`; a link inherits the main carrier) and the render is byte-identical. Only `udp` opens the
  carrier WG port outside; an explicit `wrap` that contradicts `wss_only` is an error.
- Plugin of a kind: `plugin.json` `"carrier_kind": "<kind>"` (not `udp`/`wss`, one plugin per kind). Anchor side —
  the usual hooks (`validate`, `files`, `packages`, `nft`, `eye_checks`; `anchor_core.wrap_blocks(node, kind)` lists
  the blocks of its kind). Site side — hook `carrier_client(node, block)` returning `{"endpoint": "local" |
  "127.0.0.1:<port>", "mtu": 1200..1420 (over TCP at most 1280; `"over_tcp": false` for a datagram wrapper),
  "packages": [...], ...own fields}`; `anchor_core.wrap_client(node, plugins, link=None)` answers for every kind
  (built-in `udp`: public endpoint, MTU 1420; `wss`: local endpoint, MTU 1280, `wstunnel`, the path stays a secret
  reference) and checks a plugin answer against this contract.
- Probe "data flows": `carrier.flow` = `{"port": 1024..65535, "bytes": 65536..4194304 (default 65536), "stall_s":
  1..30 (default 5)}`. The core then attaches its plugin `carrier-flow` by itself: `anchor-flow serve` on the carrier
  address (unit `anchor-flow.service`, unprivileged), the port open on the carrier interfaces only, eye checks
  `carrier/flow` (unit) and `carrier/flow-data`. A site checks its wrapped path with the same tool:
  `anchor-flow check <carrier address>:<port> --bytes N` (the target is `wrap_client(...)["flow"]`) — exit 1 with the
  direction and the byte offset where the flow stalled (e.g. `down: stalled at 16384 of 65536 bytes`). Fewer than
  64 KiB is refused by the tool.

Status: `udp` and `wss` exist (rollout — `wss`; joining — `udp` or `wss`, `anchormesh site --transport`); since stage 1
— the field `wrap`, plugin kinds with `carrier_client`, the probe `carrier.flow`/`anchor-flow` (test
`tests/carrier-wrap-test.py`). The joining agent (`anchormesh site`) still chooses only `udp`/`wss`; plugin kinds on
the joining path are a later stage. In versions (§7.7 "Versions and upgrade"): protocol 3 keeps this contract — the kinds a
node carries and its carrier kind are told, an anchor with the probe admits only nodes that run it (`wrap_old`), and
`version --check` refuses a build that does not carry a kind in use (test `tests/upgrade-wrap-test.py`). A new kind
on the joining path goes with a new protocol, so older nodes are named, never misled.

### Direct WireGuard between advertised IPv4 LANs (site mode, 0.13.0, protocol 3, state 1)

`anchormesh site --direct-wg WG LAN LOCAL_CIDR REMOTE_CIDR PEER_PROBE` opts one site in.
Set it on both sites, with the LAN prefixes and the tunnel probe addresses reversed.
The interface and its peer remain managed by the host. Use one WireGuard peer
with AllowedIPs covering the remote LAN and its IPv4 probe address. The probe
must answer through that interface. Publish the two LANs in a Babel cluster
with a dedicated routing table. A directed cluster grant allows initiation in
that direction and replies to that exchange. The sites use the last received policy on both paths. A direct
link can keep carrying an authorized pair when both anchors are unreachable.

For the configured pair and LAN ingress, the site selects direct WireGuard
while a bound echo round trip succeeds. The first missed round deactivates
the direct route. Eight seconds of successful probes are required before it
returns. The route selection lease expires in four seconds if the agent stops.
The ordinary cluster rule selects the reserve. If neither path is available,
that pair is unreachable before any legacy or default route is tried.

The option reserves route table 111, the rule priorities on either side of
`prefix_rule_pref`, packet mark bit `0x40000000` and nft table
`inet anchormesh_direct`. Keep those resources available. Remove conflicting
legacy routes to the partner LAN before publishing the prefixes. On OpenWrt,
check the existing firewall zone of the provisioned WireGuard interface for
IPv4 probe and LAN forwarding. The site looks up the cluster grants for both
the direct and relayed incoming forwards before other site filters.

Confirm a change from a separate session with `anchormesh site confirm`.
`anchormesh site rollback` or the existing timer restores the prior settings.
`anchormesh site --no-direct-wg` disables the option and removes its kernel
objects. The host's WireGuard keys, peer, addresses and endpoint stay under
their current owner. Remove the option before downgrading to a build that
predates it.

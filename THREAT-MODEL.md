# Anchormesh — threat model

Scope: the joining path (`anchormesh init / token / join / serve / up / site / agent`, `lib/anchor_join.py`,
`anchor_rekey.py`, `anchor_policy.py`, `anchor_routing.py`, `anchor_up.py`, plugin `join-service`) and the carrier it
builds, including the carrier wrapper (CONTRACT §10). The rollout path (`provision-anchor` from an admin machine) is
covered only where both paths meet. README, "Ports, forwarding, threat model", has the short form of this document.

## 1. Assets

| Asset | Where it lives | Losing it means |
|-------|----------------|-----------------|
| Cluster key (32 bytes) | `cluster.key` on every anchor (0600; state directory 0700, owner — the `serve` user) | anyone can mint anchor tokens, i.e. become an anchor: the whole network |
| Anchor token | printed once, never stored | the same as the cluster key until it expires or is redeemed (≤ 24 h) |
| Site token | printed once, never stored | one site with the name/prefixes the token allows, until redeemed or expired |
| WireGuard private key of a node | `wg.key` on the node only; never sent | impersonation of that node on the carrier (its carrier address and prefixes) |
| Member list, tombstones, policy, seen | `cluster.json`, `seen.json` on anchors; sites get a subset | keys, addresses, endpoints, prefixes, tags: integrity matters, secrecy does not |
| WSS door path, probe key | anchor state, member records | who may open a WSS tunnel to the door; not access to the carrier (WireGuard still needs a member key) |
| Carrier traffic | WireGuard between members | confidentiality and integrity come from WireGuard only |
| Management access to the node | sshd, the filter of the node | an anchor or a site router nobody can reach without hands on site |

## 2. Actors and trust

| Actor | Trusted for | Not trusted for |
|-------|-------------|-----------------|
| Anchor holding the cluster key | everything: admits, issues tokens, hands out the key | — (one compromised anchor is a compromised cluster; recovery — §6 T7) |
| Anchor that missed a cluster-key rotation (`key_stale`) | routing, sync | issuing tokens, admitting (refused by the code) |
| Root on a node | everything on that node | — |
| The join service user (`anchormesh`, runs `serve` after `up`) | reading and writing the cluster state, `CAP_NET_ADMIN` | choosing code or paths root runs (`up.json`, `row.json` are root's; nothing root writes follows a link) |
| Other local users, services, containers on a node | — | speaking to member endpoints as that node (guard, §3) |
| Site | its own carrier /32 and the prefixes its record holds | other sites' prefixes, the carrier range, any anchor endpoint, the cluster key, other sites' keys and addresses |
| Holder of an unredeemed token | redeeming it once, under the name/prefixes it binds | anything else; a spent token makes no anchor hold an address |
| Network observer on the uplink | — | sees: TLS to `:443` (door) or plain HTTP to `7946` (bare `serve`), WireGuard UDP, the outer form of the wrapper |
| On-path middlebox (DPI, a censoring network) | — | may drop, reset, throttle or freeze flows by address, port, SNI, protocol fingerprint or volume |
| Host on the same L2 / provider segment as an anchor | — | can deliver packets with any destination to the anchor's uplink, the carrier address included |
| LAN host behind a site, a container masqueraded by a node | its LAN address | carrier addresses of members (guard, §3) |
| Hosting provider of an anchor | — | sees everything on that VM (out of scope: choose providers) |
| Plugin code (wrapper, door, host roles) | runs as root at install, like the core | — a plugin is part of the trusted base of the node that installs it |

## 3. Entry points and how each is authenticated

| Entry point | Listener | Who may call | Authentication |
|-------------|----------|--------------|----------------|
| `POST /v1/join` | public: loopback behind the door `:443` (after `up`: nginx rate 6/min per address, 4 connections, body 16 KiB) or `0.0.0.0:7946` (bare `serve`, no rate limit) | anyone with a token | HMAC(token secret, request) in constant time before any state is touched; only the issuing anchor (name and its admission time `aa`); single use (`redeemed.json`), expiry, clock window ±300 s; bound name/prefixes; a name a policy rule names only with a token bound to it; spent token, taken name or key, revoked key refused before any sync or address claim |
| `GET /v1/members` | member: `<carrier address>:<member port>` | members | source address on the carrier → member record (below) |
| `GET /v1/cluster-key` | member | anchors only | as above + role `anchor` |
| `POST /v1/report`, `/v1/leave`, `/v1/claim`, `/v1/rekey` | member | members (claim: anchors) | as above; the body never names the caller |
| Babel udp 6696 | carrier and link interfaces | members | WireGuard + per-link accept filters of babeld (a site announces only its /32 and prefixes) |
| WSS carrier door (`wss`) | nginx `:443`, secret path | members | the path keeps strangers from opening tunnels; WireGuard inside authenticates |
| `carrier.flow` probe port | carrier interfaces only | members | none needed: a data sink/source, no state |

**Source address as identity.** Every member endpoint names the caller by the source address of the TCP connection
to the carrier address. That is sound only while four things hold:

1. **WireGuard checks the source.** A packet decrypted from peer P is accepted only if its source is in P's
   AllowedIPs. AllowedIPs of an anchor's peer = its carrier /32; of a site's link = its carrier /32 (+ the former /32
   while an address move lasts) and its LAN prefixes. Site prefixes never overlap the carrier range (admission and
   sync both check), the former /32 of a moved member is never given to another member (`allocate` skips it), and
   the current address of a member always wins over somebody's former one (`member_by_ip`).
2. **The connection came in over a carrier interface.** A packet to the carrier address may also arrive on the uplink
   (Linux accepts any local address on any interface). After `up` the core filter opens the member port only on
   carrier interfaces. In every form the code refuses a source whose route back does not go out through a carrier or
   link interface of this cluster (`carrier_src_ok`, `not_carrier`).
3. **The answer goes back into WireGuard.** When the route to the source points into WireGuard, a spoofed SYN from
   outside never sees the SYN-ACK (random ISN), so it cannot read an answer. With SYN cookies under a SYN flood a
   blind attacker could in theory complete a handshake by guessing (~2^28 packets in the cookie window) and post a
   request whose answer still goes to the real member: it would never read the cluster key; side effects (report,
   claim) are bounded, `leave`/`rekey` need nothing but the source — accepted as theoretical.
4. **The carrier address stands for the node only.** On the calling node the carrier address is shared by every
   process and by everything the node forwards or masquerades (a container, a LAN host behind a site with NAT).
   The guard table `inet anchormesh_guard` (set by `serve` on anchors and by the agent on sites, idempotent, removed
   by `leave`) closes it: to member ports of the carrier range only processes of root and of the join service user
   (output, `meta skuid`), and only what comes in over the carrier and link interfaces (forward). Without nft the
   guard is not set and the node says so once in its journal — on such a node every local process is as trusted as
   root.

## 4. The cluster key: how it is handed out

- Born on the first anchor (`init`), 32 random bytes; travels only as the answer of `GET /v1/cluster-key` over the
  carrier (WireGuard), only to a member whose record has role `anchor`, under the four conditions of §3.
- A node becomes an anchor only by an anchor token, an HMAC under the cluster key: whoever can mint one already holds
  the key. A site token cannot become an anchor token: the purpose is under the HMAC.
- Rotation (`cluster-key rotate`): a new generation `{gen, changed, by, fp}` reaches the anchors in sync answers; each
  fetches the key over the carrier and checks the fingerprint. Until then the anchor is stale: it neither issues nor
  admits. Old-generation tokens are refused (`token_old_key`).
- A removed anchor is under a tombstone: its peers are removed and its source address is no longer a member, so it
  cannot fetch the key — but it **still knows the old one** and could mint anchor tokens under it. `remove` of an
  anchor says so: rotate the cluster key right after.

**Checked suspicion "the cluster key leaks over /v1/cluster-key"** (review 2026-11-21). Confirmed in two forms, both
closed and covered by `tests/join-token-test.py`:

- bare `serve` (no filter) on a host where the route to a member's carrier address was missing (peer not installed,
  carrier down) answered a spoofed source from the uplink, and the answer left over the uplink: a host on the same
  segment could finish TCP and read the key (offline cases `3b`; reproduced on the previous code — 200 with the key);
- any local process of an anchor (another user, a service, a container in the host namespace) could ask another
  anchor for the key: the kernel gives the connection the carrier address of the anchor (stand case `6`, guard).

A site, a LAN host behind a site, a holder of a site token, an observer and a spoofing host on the Internet do not
get the key (offline `3b`, stand `6`).

## 5. Carrier wrapper (CONTRACT §10) and middleboxes

The wrapper (`carrier.wrap.kind`: `udp`, `wss`, or a kind a plugin provides) only changes how WireGuard datagrams
look on the wire. **It is not a security layer**: confidentiality, integrity and member identity come from WireGuard
inside it. Consequences:

- **Observer.** With `udp` the observer sees WireGuard; with `wss` — TLS to the anchor's name and `:443`; with a
  plugin kind — whatever that plugin shows. In every kind the observer learns that this endpoint talks to that one,
  when and how much; nothing inside.
- **The WSS path** keeps strangers from opening tunnels to the door; leaking it gives no access to the carrier. It is
  carried in the anchors' member records, so a joining site gets it in the join answer: through the door (TLS) it
  stays hidden, through a bare `serve` (plain HTTP) an observer sees it. A removed member keeps knowing it.
- **Plugin kinds are trusted code.** A wrapper plugin runs as root at install on both sides. The contract places it
  outside WireGuard (it carries ciphertext), but the code is part of the trusted base: install wrapper plugins only
  from sources you trust.
- **Middleboxes that freeze flows by name.** Some networks let a TLS flow to a foreign address through only for its
  first ~16 KB when the SNI is not on their allow list; the TCP connection stays open, data stops. A wrapper over such
  a path looks healthy to a "port open" check and to WireGuard keepalives and Babel hellos (small packets) while bulk
  data stalls — an availability threat, not a confidentiality one. Countermeasures in the product: the probe
  `carrier.flow` pushes ≥ 64 KiB each way (more than any such window) and names the side and the byte where the flow
  stopped; the site safeguard fences a "silent" anchor whose transit fails; several anchors with different wrappers
  and paths (diversity of paths, CONTRACT §10). A wrapper whose disguise depends on the SNI must let the SNI change
  without a new join (outer parameters change on the fly). The choice of wrapper and name is local knowledge of the
  site's network, not a product default.
- **The joining path under such a middlebox.** A join exchange is a few KiB — below a freezing window — so a join that
  succeeds proves nothing about bulk data: check `carrier.flow` after `up`/`site`.

## 6. Threats, mitigations, residual risk

| # | Threat | Mitigation | Residual |
|---|--------|------------|----------|
| T1 | Forged or replayed join | HMAC, constant-time compare, single use on the issuing anchor, the token bound to that anchor's admission (`aa`), expiry ≤ 24 h, clock window, bound name/prefixes; the answer is HMAC'd and carries the joiner's nonce | a stolen unredeemed token works once (bearer); an anchor token = the cluster key; restoring an older state directory makes tokens spent after that copy valid again until they expire (≤ 24 h) — after a restore wait a day or rotate the cluster key |
| T2 | Site takes over another site's / an anchor's network | prefixes only private, outside the carrier range, within `prefix_len`, ≤ 16, bound by the token, no overlap with other sites or with networks the node reaches (addresses, routes of main, resolvers); babeld accept filters per link | a network an anchor reaches only by its default route and that is no resolver (an NTP server, a provider service) is checked by nothing: bind site prefixes in tokens |
| T3 | Site reaches other sites | default closed: the policy table on anchors + the agent filter on sites; rules open pairs; a name a rule names only with a token bound to it | ports inside a rule are not filtered; ICMP echo between carrier /32 of sites is always open (the end-to-end probe of the fence) — no size or rate limit |
| T4 | Someone but an anchor gets the cluster key | role check + source identity under the four conditions of §3 | a node without nft has no guard (journal says so) |
| T5 | Spoofed source from the uplink | core filter after `up`; `carrier_src_ok` in every form; TCP cannot complete into WireGuard | SYN-cookie guessing (§3.3), theoretical |
| T6 | Leaked node key | `anchormesh remove` (tombstone, never back) or `anchormesh rekey` on the node (proved by the old key) | until done, the leaked key works |
| T7 | Leaked cluster key / compromised or removed anchor | `cluster-key rotate`; stale anchors issue and admit nothing; old tokens refused; `remove` of an anchor tells to rotate | a compromised anchor that is still a member follows a rotation: remove it first, then rotate; the WSS path and the probe key are not rotated by the product |
| T8 | Observer reads join data | door `:443` TLS (pinned or CA) | bare `serve` is plain HTTP: names, public keys, prefixes and the WSS path of the anchors are visible — nothing that admits or decrypts |
| T9 | DoS of the join endpoint | door: nginx rate/connection/body limits; `serve`: ≤ 16 requests at a time per pool, 10 s timeout; a request without a valid HMAC touches no state; refusals that need no address come before the address round; member requests have their own pool on bare `serve` too | a flood keeps joins away while it lasts; bare `serve` has no rate limit; nginx limits per address (an IPv6 /64 is many addresses) |
| T10 | Middlebox freezes or blocks the carrier | wrapper per path, `carrier.flow` ≥ 64 KiB probe, Babel, fence, several anchors | a network that blocks every path to every anchor |
| T11 | Service user escalates to root | nothing root writes into the state directory follows a link (temp files `O_EXCL|O_NOFOLLOW`, `fchown` on the descriptor, the lock `O_NOFOLLOW`, subdirectories must stay inside); `up.json`/`row.json` root's and refused under root otherwise (`up_file_owner`) | the service user can change the cluster state (data): root commands validate it as data, never run it |
| T12 | Lost management of a node by the product itself | access safeguard on `apply`/`up` (rollback timer, confirm from a new session), site agent filter rollback timer | — |
| T13 | Malicious plugin | none at run time: plugins are trusted code | choose plugin sources |
| T14 | Hosting provider of an anchor | out of scope | — |

## 7. Review log

### 2026-11-21 — independent review of the joining path

Author review plus an independent review by a model that knew only the code and the first version of this document
(without the author's findings). Findings and outcome (`fixed` — code and a test):

| # | Finding | Outcome |
|---|---------|---------|
| F1 | Bare `serve`: a spoofed source from the uplink got the cluster key when the route to that member did not point into WireGuard (author) | fixed — `carrier_src_ok` on every member endpoint; `join-token-test` 3b (reproduced on the old code) |
| F2 | Bare `serve`: one pool of 16 slots for public and member requests — 16 slow public connections stopped sync, reports, key fetches (author + review) | fixed — member connections have their own pool; 3b |
| F3 | Any local process or masqueraded host speaks as the node: the cluster key from another anchor, `leave`/`rekey` of the node (review, high) | fixed — guard table `inet anchormesh_guard`; 3c + stand 6 |
| F4 | A spent (or any valid) token made every anchor hold an address 120 s per request: the carrier range exhausted in minutes (review) | fixed — refusals before the address round, a refused admission releases its claim; 3c |
| F5 | Service user → root: links in the state directory redirected root's writes and chown; `up.json` chose the plugin directory root runs (review) | fixed — T11; 3c |
| F6 | A new site with the name of a removed one inherited its `site:NAME` rules (review) | fixed — `name_in_policy`; 3c |
| F7 | Single use was local to the issuing anchor: a later anchor of the same name admitted its tokens; a restored state revives spent tokens (review, low) | fixed for the name (`aa`); the restore — residual, T1 |
| F8 | `up` could wait for itself for ever: the state lock taken again while the cluster key arrived (review, low) | fixed — the lock is re-entrant per thread; 3c |
| F9 | A site prefix could pull a resolver reached by the default route into a tunnel (review, low) | fixed for resolvers; other services — residual, T2 |
| F10 | `member_by_ip` took the first match of an address or a former address (review, low) | fixed — the current address wins, an ambiguous former one names nobody; 3c |
| F11 | SYN cookies make "never sends a request" too strong (review, low) | model corrected (§3.3), accepted as theoretical |
| M1 | Model: the WSS path is visible in a bare join answer; ICMP between sites; a removed member keeps the WSS path and the probe key; NAT/local processes missing from the identity conditions (review) | model corrected (§3, §5, T3, T7, T8) |

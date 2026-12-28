### Bounded symmetric probes (experimental)

`echo-lease-test.py` runs only in a disposable Linux container with no
external interfaces, network namespace support, WireGuard, nft and iproute2.
It uses two WireGuard links to model the two exit choices, not a complete
cluster with Babel transit.

The site agent checks an optional local `echo-window.json` in its state
directory at Fence tick boundaries. The operator must provision corresponding
profiles on both sites, with local boot IDs and local monotonic timestamps
in seconds (`start <= now < until <= start + 150`). Write by atomic rename.
`pins` contains `cluster` (cluster ID), `site` (local name) and `targets`
(remote carrier IPv4 addresses mapped to lists of locally approved LAN
prefixes, possibly empty). The profile is local, never learned from a peer.
Remove it to release on the next tick. A restart does not extend the deadline.

Reserve nft table `ip anchormesh_echo`, routing tables, priorities and
marks `19600 + anchor IPv4 host number` on each end exclusively. Only carrier
echoes are tested. A successful probe is not proof of LAN service or TCP
continuity. If a request is absent or cannot be installed the ordinary
Fence operates; the existence of a request file is not an acknowledgement.
Do not start a change until both paths have been separately verified.

The owner unwinds additions on normal exit, setup failure, pipe EOF or
deadline. Killing the owner itself or the entire service cgroup can leave
residue; inspect the reserved objects before reuse. No automatic takeover
of preexisting routes or tables.

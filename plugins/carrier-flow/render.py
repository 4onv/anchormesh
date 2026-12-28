"""carrier-flow: the probe "data flows" of the carrier (CONTRACT §10 item 5).

Row field (core schema, `carrier.flow`): {"port": 7948, "bytes": 65536, "stall_s": 5}. The core attaches this plugin
by itself when the field is present; without it nothing is rendered.

- tool /usr/local/lib/anchor-core/anchor-flow (the same file a site runs as `anchor-flow check`);
- unit anchor-flow.service: `anchor-flow serve` on <carrier address>:<port>, DynamicUser, at most 4 MiB a connection;
- filter: the port only on the carrier interfaces (`iifname <carrier ifs> tcp dport <port>`), never from the uplink;
- eye: `anchor-flow check <carrier address>:<port> --bytes N` — the server answers N bytes each way.
"""
import os

import anchor_core as ac
from anchor_i18n import T

UNIT = "anchor-flow.service"
HERE = os.path.dirname(os.path.realpath(__file__))
TOOL = "/usr/local/lib/anchor-core/anchor-flow"


def unit(node):
    ft = ac.flow_target(node)
    with open(os.path.join(HERE, "anchor-flow.service.in"), encoding="utf-8") as f:
        t = f.read()
    return (t.replace("@LISTEN@", ft["target"]).replace("@MAX@", str(4 << 20))
             .replace("@STALL@", str(ft["stall_s"])))


def files(node, ctx):
    if not ac.flow(node):
        return []
    with open(os.path.join(ac.NODE_DIR, "anchor-flow"), encoding="utf-8") as f:
        tool = f.read()
    return [("carrier-flow", TOOL, tool, "0755"), ("carrier-flow", f"/etc/systemd/system/{UNIT}", unit(node), "0644")]


def nft(node):
    fl = ac.flow(node)
    if not fl:
        return {}
    cif = "{ " + ", ".join(f'"{i}"' for i in ac.carrier_ifs(node)) + " }"
    return {"input": [f'\t\tiifname {cif} tcp dport {fl["port"]} accept comment "{T("carrier_flow.nft.port")}"']}


def eye_checks(node, checks):
    ft = ac.flow_target(node)
    if not ft:
        return checks
    return checks + [{"group": "carrier", "name": "flow", "kind": "systemd", "unit": UNIT},
                     {"group": "carrier", "name": "flow-data", "kind": "cmd", "timeout": 40,
                      "argv": ["python3", "-I", TOOL] + ft["argv"][1:]}]

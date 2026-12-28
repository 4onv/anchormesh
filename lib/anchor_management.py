#!/usr/bin/python3 -IB
"""Optional management client. Standalone: no imports from the VPN, cluster state or plugins."""
import argparse
import concurrent.futures
import itertools
import json
import os
import re
import shlex
import subprocess
import sys


def require(condition, message):
    if not condition:
        raise ValueError(message)


def boot_id(value):
    # Linux emits canonical UUIDs. OpenWrt python3-light omits the uuid module.
    require(re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", value, re.I),
            "invalid Linux boot ID")
    return value.lower()


def name(value):
    require(isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", value),
            "invalid management name")
    return value


def port(value):
    require(type(value) is int and 0 < value <= 65535, "invalid port")
    return value


def path(value):
    require(isinstance(value, str) and re.fullmatch(r"/[A-Za-z0-9_./-]+", value), "absolute path required")
    return value


def endpoint(row):
    require(isinstance(row, dict) and set(row) == {"host", "port", "user", "alias", "identity"},
            "expected host, port, user, alias, identity")
    name(row["host"])
    name(row["user"])
    name(row["alias"])
    port(row["port"])
    path(row["identity"])
    return row


def ssh(peer, known):
    return ["/usr/bin/ssh", "-F", "/dev/null", "-oBatchMode=yes", "-oConnectTimeout=6",
            "-oStrictHostKeyChecking=yes", "-oUpdateHostKeys=no", "-oControlPath=none",
            "-oForwardAgent=no", "-oIdentityAgent=none", "-oIdentitiesOnly=yes",
            "-oGlobalKnownHostsFile=/dev/null", "-oUserKnownHostsFile="+known,
            "-oHostKeyAlias="+peer["alias"], "-i", peer["identity"], "-p", str(peer["port"]),
            "-l", peer["user"]]


def channels(cfg):
    require(isinstance(cfg, dict) and set(cfg) == {"known_hosts", "target", "channels"}, "bad operator profile")
    known = path(cfg["known_hosts"])
    target = cfg["target"]
    require(isinstance(target, dict) and set(target) == {"alias", "user", "identity"}, "bad target")
    rows = cfg["channels"]
    require(isinstance(rows, list) and 1 <= len(rows) <= 16, "expected 1..16 channels")
    out = {}
    for row in rows:
        require(isinstance(row, dict) and set(row) in ({"name", "host", "port", "domains"},
                {"name", "host", "port", "domains", "jump"}), "bad channel")
        key = name(row["name"])
        require(key not in out, "duplicate channel")
        domains = row["domains"]
        require(isinstance(domains, list) and domains, "declare shared dependencies")
        deps = {name(d) for d in domains}
        peer = endpoint(dict(target, host=row["host"], port=row["port"]))
        argv = ssh(peer, known)
        if "jump" in row:
            jump = endpoint(row["jump"])
            proxy = ssh(jump, known) + ["-T", "-W", f'{peer["host"]}:{peer["port"]}', jump["host"]]
            argv.append("-oProxyCommand="+shlex.join(proxy))
            deps.add("relay:"+jump["host"].lower())
        else:
            deps.add("direct:"+peer["host"].lower()+":"+str(peer["port"]))
        out[key] = (argv + [peer["host"]], deps)
    return out


def probe(argv):
    try:
        p = subprocess.run(argv + ["cat /proc/sys/kernel/random/boot_id"], stdin=subprocess.DEVNULL,
                           capture_output=True, text=True, timeout=16)
        if p.returncode == 0:
            return boot_id(p.stdout.strip())
    except (OSError, ValueError, subprocess.TimeoutExpired):
        pass
    return None


def assess(routes, exclude=()):
    """Choose disjoint paths if possible; independence is relative to the supplied inventory."""
    available = {k: v for k, v in routes.items() if not v[1].intersection(exclude)}
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        jobs = {k: pool.submit(probe, v[0]) for k, v in available.items()}
        results = {k: job.result() for k, job in jobs.items()}
    live = [k for k, identity in results.items() if identity]
    states = {k: ("excluded" if k not in results else "login" if k in live else "failed") for k in routes}
    report = dict(channels=states, primary=None, reserve=None, status="down",
                  shared={k: sorted(dep for dep in routes[k][1]
                                    if any(dep in routes[j][1] for j in live if j != k)) for k in live})
    if not live:
        return report
    if len({results[k] for k in live}) != 1:
        return dict(report, status="identity-conflict")
    report["boot_id"] = results[live[0]]
    for a, b in itertools.combinations(live, 2):
        if routes[a][1].isdisjoint(routes[b][1]):
            return dict(report, status="redundant", primary=a, reserve=b)
    return dict(report, status="single-domain", primary=live[0])


def confirm_site(routes, report, expected_boot, rid):
    """Only the operator explicitly requests this after verifying the data path."""
    require(report["status"] == "redundant" and report.get("boot_id") == expected_boot,
            "two fresh independent logins to the expected boot required")
    require(re.fullmatch("[0-9a-f]{16}", rid or ""), "invalid site change ID")
    boot = boot_id(expected_boot)
    command = (f'test "$(cat /proc/sys/kernel/random/boot_id)" = {boot} && '
               f'anchormesh site confirm --id {rid} && echo confirmed:{rid}')
    try:
        result = subprocess.run(routes[report["reserve"]][0] + [command], stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, timeout=20)
    except subprocess.TimeoutExpired:
        raise ValueError("confirmation outcome unknown; inspect site state") from None
    require(result.returncode == 0 and result.stdout.splitlines()[-1:] == ["confirmed:"+rid],
            "confirmation not acknowledged; inspect site state")
    report["confirmed"] = rid


def reverse(cfg):
    require(isinstance(cfg, dict) and set(cfg) - {"client"} == {"receiver", "known_hosts", "listen", "local_port"},
            "bad reverse client profile")
    peer = endpoint(cfg["receiver"])
    listen = port(cfg["listen"])
    require(listen >= 1024, "use an unprivileged loopback listener")
    if cfg.get("client") == "dbclient":
        require(cfg["known_hosts"] == "/root/.ssh/known_hosts" and peer["alias"] == peer["host"],
                "dbclient needs root's known_hosts and alias equal to host")
        return ["/usr/bin/dbclient", "-N", "-T", "-K", "15", "-o", "BatchMode=yes",
                "-o", "StrictHostKeyChecking=yes", "-o", "PasswordAuthentication=no",
                "-o", "ExitOnForwardFailure=yes", "-i", peer["identity"], "-p", str(peer["port"]),
                "-R", f'127.0.0.1:{listen}:127.0.0.1:{port(cfg["local_port"])}',
                peer["user"]+"@"+peer["host"]]
    require(cfg.get("client", "openssh") == "openssh", "unknown SSH client")
    return ssh(peer, path(cfg["known_hosts"])) + [
        "-NT", "-oExitOnForwardFailure=yes", "-oServerAliveInterval=15", "-oServerAliveCountMax=3",
        "-R", f'127.0.0.1:{listen}:127.0.0.1:{port(cfg["local_port"])}', peer["host"]]


def unit(argv, platform):
    # The supervisor runs the SSH client directly, even after the VPN is removed.
    command = shlex.join(argv)
    if platform == "systemd":
        return f"""[Unit]
Description=Independent SSH management path
After=network.target
StartLimitIntervalSec=0
[Service]
ExecStart={command}
Restart=always
RestartSec=15
NoNewPrivileges=yes
ProtectSystem=strict
PrivateTmp=yes
[Install]
WantedBy=multi-user.target"""
    return f"""#!/bin/sh /etc/rc.common
START=98
USE_PROCD=1
start_service() {{
    procd_open_instance
    procd_set_param env HOME=/root
    procd_set_param command {command}
    procd_set_param respawn 3600 15 0
    procd_close_instance
}}"""


def main(argv=None):
    parser = argparse.ArgumentParser(prog="anchormesh management")
    parser.add_argument("action", choices=["check", "guard", "connect", "render", "confirm-site"])
    parser.add_argument("--id", help="exact pending site change ID for confirm-site")
    parser.add_argument("profile", help="local JSON file, never supplied by the cluster")
    parser.add_argument("--exclude", action="append", default=[], help="omit paths using this failure domain")
    parser.add_argument("--boot-id", type=boot_id, help="require the same boot as before the change")
    parser.add_argument("--platform", choices=["systemd", "openwrt"], default="systemd")
    args = parser.parse_args(argv)
    try:
        if args.action == "confirm-site":
            require(args.boot_id and re.fullmatch("[0-9a-f]{16}", args.id or ""),
                    "confirm-site requires --boot-id and --id")
        else:
            require(args.id is None, "--id only applies to confirm-site")
        with open(args.profile, encoding="utf-8") as f:
            cfg = json.load(f)
        if args.action == "render":
            require(not args.exclude and not args.boot_id, "operator options do not apply to render")
            print(unit(reverse(cfg), args.platform))
            return 0
        routes = channels(cfg)
        for domain in args.exclude:
            require(any(domain in deps for _, deps in routes.values()), "unknown failure domain")
        report = assess(routes, args.exclude)
        if args.boot_id and report.get("boot_id") and report["boot_id"] != str(args.boot_id):
            report.update(status="boot-changed", primary=None, reserve=None)
        if args.action == "connect" and report["primary"]:
            command = routes[report["primary"]][0]
            os.execv(command[0], command)
        if args.action == "confirm-site":
            confirm_site(routes, report, args.boot_id, args.id)
        print(json.dumps(report, sort_keys=True))
        return int(not report["primary"] or (args.action == "guard" and not report["reserve"]))
    except (ValueError, KeyError, OSError) as error:
        print(f"management: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

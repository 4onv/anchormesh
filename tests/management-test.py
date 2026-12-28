"""Offline checks. --lab additionally runs ephemeral loopback-only SSH servers in an empty container."""
import json
import os
import shlex
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import anchor_management as m


class Paths(unittest.TestCase):
    def test_boot_id(self):
        value = str(uuid.uuid4())
        self.assertEqual(m.boot_id(value.upper()), value)
        for invalid in ("not-a-boot-id", value + "\n" + value, value[:-1]):
            with self.assertRaises(ValueError):
                m.boot_id(invalid)

    def test_dropbear_does_not_silently_ignore_pins(self):
        receiver = dict(host="relay.example", alias="relay.example", port=22, user="leg", identity="/keys/leg")
        cfg = dict(client="dbclient", receiver=receiver, known_hosts="/root/.ssh/known_hosts",
                   listen=22001, local_port=22)
        self.assertIn("StrictHostKeyChecking=yes", m.reverse(cfg))
        for change in (dict(receiver=dict(receiver, alias="different")), dict(known_hosts="/other"),
                       dict(client="unknown")):
            with self.assertRaises(ValueError):
                m.reverse(dict(cfg, **change))

    def test_shared_dependency_is_not_redundancy(self):
        routes = {"main": (["a"], {"wan", "relay"}), "other": (["b"], {"relay"}),
                  "third": (["c"], {"alternate"})}
        with patch.object(m, "probe", return_value="same"):
            self.assertEqual(m.assess(routes)["reserve"], "third")
            self.assertEqual(m.assess(routes, ["alternate"])["status"], "single-domain")
            self.assertEqual(m.assess(routes, ["relay"])["primary"], "third")
        with patch.object(m, "probe", side_effect=lambda cmd: cmd[0]):
            self.assertEqual(m.assess(routes)["status"], "identity-conflict")
            self.assertIsNone(m.assess(routes)["primary"])

    def test_bad_configuration(self):
        for value in ["-oProxyCommand=x", "aa\nbb", "a;uname", "$(hostname)", "a%b"]:
            with self.assertRaises(ValueError):
                m.name(value)
        for p in [None, 0, 65536, "22", True]:
            with self.assertRaises(ValueError):
                m.port(p)

    def test_no_replay_after_lost_receipt(self):
        report = dict(status="redundant", boot_id=str(uuid.uuid4()), reserve="b")
        with patch.object(m.subprocess, "run", side_effect=subprocess.TimeoutExpired("ssh", 20)) as run:
            with self.assertRaisesRegex(ValueError, "outcome unknown"):
                m.confirm_site({"b": (["ssh"], set())}, report, report["boot_id"], "a"*16)
            run.assert_called_once()
            self.assertNotIn("confirmed", report)


def lab(timer=False):
    if not Path("/.dockerenv").exists() or os.listdir("/sys/class/net") != ["lo"]:
        raise SystemExit("requires a disposable --network none container")
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as d:
        base = Path(d)
        procs = []

        def run(*args, rc=0):
            p = subprocess.run(args, capture_output=True, text=True, timeout=25)
            assert p.returncode == rc, (p.returncode, p.stdout, p.stderr)
            return p.stdout

        def start(*args):
            proc = subprocess.Popen(args, stdin=subprocess.DEVNULL)
            procs.append(proc)
            return proc

        def listening(*ports):
            end = time.monotonic() + 5
            while time.monotonic() < end:
                rows = Path("/proc/net/tcp").read_text().splitlines()[1:]
                live = {int(row.split()[1].split(":")[1], 16) for row in rows if row.split()[3] == "0A"}
                if set(ports) <= live:
                    return
                time.sleep(.05)
            raise AssertionError(f"missing fixture listeners: {set(ports)-live}")

        def key(label):
            f = base / label
            run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", f)
            return str(f), Path(str(f)+".pub").read_text()

        def server(label, port, keys):
            secret, public = key(label)
            with known.open("a") as f:
                f.write(label+" "+public)
            auth = base / (label+".auth")
            auth.write_text(keys)
            conf = base / (label+".conf")
            extra = f"ListenAddress 127.0.0.2:{port}" if label == "relay1" else ""
            conf.write_text(f"""ListenAddress 127.0.0.1:{port}
{extra}
SetEnv ANCHORMESH_STATE={base}/state PATH={base}/fault:{tree}/bin:/usr/bin:/bin
HostKey {secret}
PidFile {base}/{label}.pid
AuthorizedKeysFile {auth}
StrictModes no
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
GatewayPorts no
LogLevel ERROR
""")
            return start("/usr/sbin/sshd", "-D", "-e", "-f", conf)

        known = base/"known"
        tree = base/"vpn"
        for directory in ("bin", "lib", "locale", "agent"):
            shutil.copytree(ROOT/directory, tree/directory)
        cli = [sys.executable, "-IB", str(tree/"bin/anchormesh"), "management"]
        run("sh", tree/"agent/install-management.sh", "--root", base)
        tool = [base/"usr/local/bin/anchormesh-management"]
        operator, admin = key("operator")
        jump_key, jump_pub = key("jump")
        link_key, link_pub = key("tunnel")
        profile = base/"operator.json"
        cfg = dict(known_hosts=str(known), target=dict(alias="device", user="root", identity=operator),
                   channels=[])
        try:
            device = server("device", 21001, admin)
            for i in range(2):
                label = "relay"+str(i)
                listen = 22001+i
                server(label, 21101+i, f'restrict,port-forwarding,permitlisten="127.0.0.1:{listen}" '+link_pub+jump_pub)
                jump = dict(host="127.0.0.1", port=21101+i, alias=label, user="root", identity=jump_key)
                cfg["channels"].append(dict(name=label, host="127.0.0.1", port=listen,
                                            domains=[label], jump=jump))
            profile.write_text(json.dumps(cfg))
            listening(21001, 21101, 21102)
            legs = []
            for row in cfg["channels"]:
                spec = base/(row["name"]+".json")
                spec.write_text(json.dumps(dict(known_hosts=str(known), listen=row["port"], local_port=21001,
                                                receiver=dict(row["jump"], identity=link_key))))
                service = run(*cli, "render", spec)
                script = run(*cli, "render", spec, "--platform", "openwrt")
                (base/"init").write_text(script)
                run("sh", "-n", base/"init")
                assert "anchormesh" not in service.lower()
                command = service.split("ExecStart=")[1].splitlines()[0]
                legs.append(start(*shlex.split(command)))
            listening(22001, 22002)
            # Both receivers live on the same machine: do not count two ports as independent.
            report = json.loads(run(*cli, "guard", profile, rc=1))
            assert report["status"] == "single-domain" and list(report["channels"].values()) == ["login"]*2, report
            print("PASS two real reverse SSH logins, shared host not counted twice", flush=True)
            state = base/"state"
            rollback = state/"rollback/rollback.json"
            applied = state/"site-applied.json"
            if timer:
                state.mkdir(mode=0o700)
                private = run("wg", "genkey")
                (state/"wg.key").write_text(private)
                def public(secret):
                    return subprocess.check_output(["wg", "pubkey"], input=secret, text=True).strip()
                members = [dict(name="hub", role="anchor", address="10.99.0.1/32",
                                public_key=public(run("wg", "genkey")), endpoint="192.0.2.1:51820",
                                join="192.0.2.1:7946", via="hub", added=1),
                           dict(name="branch", role="site", address="10.99.0.2/32",
                                public_key=public(private), prefixes=[], via="hub", added=2)]
                (state/"cluster.json").write_text(json.dumps(dict(v=1, id="abcdef0123456789",
                    self="branch", members=members, cidr="10.99.0.0/26", wg_if="am0",
                    listen_port=51820, join_port=7946, routing="babel")))
                def arm(mtu, seconds):
                    run(*cli[:-1], "--state", state, "site", "--mtu", str(mtu), "--rollback-s", str(seconds))
                    record = json.loads(rollback.read_text())
                    assert not record["auto"]
                    os.kill(record["pid"], 0)
                    assert f"mtu {mtu} " in run("ip", "link", "show", "am0l1")
                    return record["id"]
                rid = arm(1360, 60)
                armed = json.loads(rollback.read_text())
                # The agent normally starts Babel; site changes alone only apply WG.
                sys.path.insert(0, str(tree/"lib"))
                import anchor_join as join
                import anchor_routing as routing
                import anchor_site as site
                st = join.State(str(state))
                st.load()
                # A stale PID must never terminate an unrelated process.
                site.disarm_timer(dict(armed, pid=device.pid))
                site.disarm_timer(dict(armed, id="0"*16))
                routing.babeld_ensure(st, routing.site_babeld_conf(st, join.site_routes(st)))
                pid = routing.babeld_pid(st)
                assert pid
            else:
                rollback.parent.mkdir(parents=True)
                (state/"cluster.json").write_text(json.dumps({"v":1, "self":"branch", "members":[
                    {"name":"branch", "role":"site"}]}))
                applied.write_text(json.dumps(dict(fp="lab")))
                rid = "abcdef0123456789"
                rollback.write_text(json.dumps(dict(id=rid, deadline=int(time.time())+90, auto=False, fp="lab")))
            def confirm(boot, change, rc):
                return run(*tool, "confirm-site", profile, "--boot-id", boot, "--id", change, rc=rc)
            boot = report["boot_id"]
            confirm(boot, rid, 1)
            # Separate loopback addresses exercise the dependency selector, not physical redundancy.
            cfg["channels"][1]["jump"]["host"] = "127.0.0.2"
            profile.write_text(json.dumps(cfg))
            confirm(str(uuid.uuid4()), rid, 1)
            confirm(boot, "0"*16, 1)
            assert rollback.exists()
            assert json.loads(confirm(boot, rid, 0))["confirmed"] == rid
            assert not rollback.exists() and json.loads(applied.read_text())["confirmed"] == rid
            print("PASS reserve SSH confirmation bound to boot and pending site ID", flush=True)
            if timer:
                if hasattr(os, "pidfd_open") and hasattr(site.signal, "pidfd_send_signal"):
                    dead = os.pidfd_open(armed["pid"]) if Path(f'/proc/{armed["pid"]}').exists() else None
                    if dead is not None:
                        import select
                        try:
                            assert select.select([dead], [], [], 2)[0], "confirmed timer still running"
                        finally:
                            os.close(dead)
                second = arm(1320, 12)
                assert second != rid
                device.terminate()
                device.wait(timeout=4)
                assert json.loads(run(*tool, "check", profile, rc=1))["status"] == "down"
                deadline = time.monotonic() + 20
                while time.monotonic() < deadline:
                    if not rollback.exists() and "mtu 1360 " in run("ip", "link", "show", "am0l1"):
                        break
                    time.sleep(.25)
                assert not rollback.exists() and json.loads(applied.read_text())["confirmed"] == rid
                assert "mtu 1360 " in run("ip", "link", "show", "am0l1")
                assert json.loads((state/"site-rolled-back.json").read_text())["why"] == "timer"
                assert routing.babeld_pid(st) == pid
                print("PASS detached rollback restored confirmed MTU without SSH, Babel running", flush=True)
                # Drop the receipt after the real CLI commits the change. Count
                # every attempt, including a would-be retry against a stale ID.
                device = start("/usr/sbin/sshd", "-D", "-e", "-f", base/"device.conf")
                listening(21001)
                third = arm(1340, 30)
                fault = base/"fault"
                fault.mkdir()
                wrapper = fault/"anchormesh"
                wrapper.write_text(f"""#!/bin/sh
echo "$@" >> {base}/calls
{tree}/bin/anchormesh "$@" >/dev/null || exit 1
exit 75
""")
                wrapper.chmod(0o700)
                p = subprocess.run([*tool, "confirm-site", profile, "--boot-id", boot, "--id", third],
                                   capture_output=True, text=True, timeout=30)
                assert p.returncode == 1 and "confirmation not acknowledged" in p.stderr, p.stderr
                assert (base/"calls").read_text().splitlines() == [f"site confirm --id {third}"]
                # Reconcile using a new read-only login instead of replaying confirmation.
                cmd = m.channels(cfg)["relay0"][0]
                observed = run(*cmd, 'test ! -e "$ANCHORMESH_STATE/rollback/rollback.json" && '
                               'cat "$ANCHORMESH_STATE/site-applied.json"')
                assert json.loads(observed)["confirmed"] == third
                assert "mtu 1340 " in run("ip", "link", "show", "am0l1")
                print("PASS lost receipt: one real confirmation, state reconciled through fresh SSH", flush=True)
                return
            shutil.rmtree(tree)
            legs[0].terminate()
            legs[0].wait(timeout=4)
            time.sleep(.3)
            # No imports from the product, no cluster, state or VPN services.
            report = json.loads(run(*tool, "check", profile, "--boot-id", report["boot_id"]))
            assert report["primary"] == "relay1" and report["channels"]["relay0"] == "failed", report
            assert json.loads(run(*tool, "guard", profile, "--boot-id", str(uuid.uuid4()),
                                  rc=1))["status"] == "boot-changed"
            print("PASS after removing the VPN tree: standby login, mismatched boot rejected", flush=True)
            device.terminate()
            device.wait(timeout=4)
            assert legs[1].poll() is None
            assert json.loads(run(*tool, "check", profile, rc=1))["status"] == "down"
            print("PASS a listening reverse port cannot mask a dead target", flush=True)
        finally:
            for proc in reversed(procs):
                proc.terminate()
                proc.wait(timeout=5)


if __name__ == "__main__":
    if sys.argv[1:] == ["--timer-lab"]:
        lab(timer=True)
    elif sys.argv[1:] == ["--lab"]:
        lab()
    else:
        unittest.main()

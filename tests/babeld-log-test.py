#!/usr/bin/env python3
"""babeld.log of the state directory is rotated where babeld is kept (anchor_routing.babeld_ensure): above
BABELD_LOG_MAX (8 MiB) a copy becomes babeld.log.1 (the older ones shift, the oldest goes), the log is truncated.
babeld goes on writing: its descriptor was opened for appending, so it writes at the new end.

Offline - a fake state directory:
  1. no log, a small log: nothing is done;
  2. a big log with four archives: shifted, the oldest gone, the copy byte-identical with the mode of the log, the
     log empty, one message;
  3. a writer that keeps its descriptor open for appending (like babeld) goes on at the new end - no hole;
  4. babeld_ensure rotates before its early return: an unchanged config beside a big log is "nothing to restart"
     and the log is rotated all the same.
In a container with babeld, root and CAP_NET_ADMIN (the stand images; /.dockerenv): the real daemon on a dummy
interface - alive after the rotation (an unchanged config through babeld_ensure), its new lines in the new file. No signal is ever sent to it (SIGHUP ends babeld).
Run: python3 tests/babeld-log-test.py   (exit 0 - all PASS)."""
import os
import shutil
import stat as statmod
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
import anchor_routing as ar  # noqa: E402

fails = []


def check(name, ok, msg=""):
    print(f"{'PASS' if ok else 'FAIL'} {name}" + (f": {msg}" if msg and not ok else ""), flush=True)
    if not ok:
        fails.append(name)


class St:
    """The state directory as babeld_ensure sees it."""
    role = "anchor"

    def __init__(self, d):
        self.dir = d

    def p(self, name):
        return os.path.join(self.dir, name)

    def write(self, name, text):
        with open(self.p(name), "w", encoding="utf-8") as fh:
            fh.write(text)


def rd(p):
    with open(p, "rb") as fh:
        return fh.read()


TMP = tempfile.mkdtemp(prefix="babeld-log-test-")
st = St(os.path.join(TMP, "state"))
os.mkdir(st.dir, 0o700)
LOG = st.p("babeld.log")
logs = []

# 1. nothing to do
check("1 no log: nothing", ar.rotate_babeld_log(st, logs.append) is False and not os.path.exists(LOG) and not logs)
with open(LOG, "wb") as fh:
    fh.write(b"small\n")
check("1 a small log: nothing", ar.rotate_babeld_log(st, logs.append) is False and rd(LOG) == b"small\n"
      and not os.path.exists(LOG + ".1") and not logs)

# 2. a big log with four archives
old_max = ar.BABELD_LOG_MAX
ar.BABELD_LOG_MAX = 1000
try:
    with open(LOG, "wb") as fh:
        fh.write(b"x" * 1500 + b"\n")
    os.chmod(LOG, 0o640)
    keep = ar.BABELD_LOG_KEEP
    for i in range(1, keep + 1):
        with open(f"{LOG}.{i}", "wb") as fh:
            fh.write(f"archive {i}\n".encode())
    n0 = len(logs)
    check(f"2 a big log: rotated, {keep} kept, the oldest gone",
          ar.rotate_babeld_log(st, logs.append) is True and rd(LOG) == b"" and rd(LOG + ".1") == b"x" * 1500 + b"\n"
          and rd(LOG + ".2") == b"archive 1\n" and rd(f"{LOG}.{keep}") == f"archive {keep - 1}\n".encode()
          and not os.path.exists(f"{LOG}.{keep + 1}"), str(sorted(os.listdir(st.dir))))
    check("2 the copy has the mode of the log; one message",
          statmod.S_IMODE(os.stat(LOG + ".1").st_mode) == 0o640 and len(logs) == n0 + 1 and "babeld_log" in logs[-1],
          (oct(statmod.S_IMODE(os.stat(LOG + ".1").st_mode)), logs[n0:]))

    # 3. a writer with its descriptor kept open for appending goes on at the new end
    with open(LOG, "ab") as w:
        with open(LOG, "wb") as fh:
            fh.write(b"y" * 1500)
        ar.rotate_babeld_log(st, logs.append)
        w.write(b"after the rotation\n")
    check("3 a writer that appends goes on at the new end - no hole", rd(LOG) == b"after the rotation\n", rd(LOG)[:80])

    # 4. babeld_ensure rotates before its early return
    conf = "skip-kernel-setup true\ninterface x0 type tunnel\n"
    st.write("babeld.conf", conf)
    with open(LOG, "wb") as fh:
        fh.write(b"z" * 1500)
    real_pid, real_rotate, seen = ar.babeld_pid, ar.rotate_babeld_log, []
    ar.babeld_pid = lambda s: 4242   # "alive": nothing may be started or stopped
    ar.rotate_babeld_log = lambda s, log=None: seen.append(1) or real_rotate(s, log)
    try:
        r = ar.babeld_ensure(st, conf, logs.append)
    finally:
        ar.babeld_pid, ar.rotate_babeld_log = real_pid, real_rotate
    check("4 babeld_ensure: an unchanged config beside a big log - no restart, the log rotated",
          r is False and seen == [1] and os.path.getsize(LOG) == 0 and rd(LOG + ".1") == b"z" * 1500,
          (r, seen, sorted(os.listdir(st.dir))))
finally:
    ar.BABELD_LOG_MAX = old_max
shutil.rmtree(TMP, ignore_errors=True)

# ------------------------------------------------------------------------------------------------ containers
if os.geteuid() == 0 and os.path.exists("/.dockerenv") and shutil.which("babeld") and shutil.which("ip"):
    TMP = tempfile.mkdtemp(prefix="babeld-log-test-real-")
    st = St(os.path.join(TMP, "state"))
    os.mkdir(st.dir, 0o700)
    LOG = st.p("babeld.log")
    IF = "amlog0"
    conf = f"skip-kernel-setup true\ninterface {IF} type tunnel\nredistribute local\n"
    ar.run("ip", "link", "add", IF, "type", "dummy")
    ar.run("ip", "link", "set", IF, "up")
    ar.babeld_stop(st)
    logs = []
    try:
        # the daemon as babeld_ensure starts it (pid, state and log files of the state directory, the config of this
        # directory), only with the debug level on: at the default level babeld has little to say in a quiet container
        st.write("babeld.conf", conf)
        ar.run("babeld", "-d", "3", "-D", "-I", st.p("babeld.pid"), "-S", st.p("babeld.state"), "-L", LOG,
               "-c", st.p("babeld.conf"))
        time.sleep(2)
        for i in range(5):
            ar.run("ip", "addr", "add", f"192.0.2.{10 + i}/32", "dev", IF)
        time.sleep(2)
        pid = ar.babeld_pid(st)
        size0 = os.path.getsize(LOG)
        with open(LOG, "ab") as fh:   # the log of weeks: above the limit
            fh.write(b"x" * 9000)
        old_max = ar.BABELD_LOG_MAX
        ar.BABELD_LOG_MAX = 8192
        try:
            again = ar.babeld_ensure(st, conf, logs.append)
        finally:
            ar.BABELD_LOG_MAX = old_max
        ar.run("ip", "addr", "add", "192.0.2.99/32", "dev", IF)
        time.sleep(3)
        new = rd(LOG)
        check("real 1 babeld runs and has logged before the rotation", pid and size0 > 100, (pid, size0))
        check("real 2 the unchanged config did not restart babeld; the big log was rotated", again is False
              and ar.babeld_pid(st) == pid and os.path.getsize(LOG + ".1") == size0 + 9000
              and any("babeld_log" in x for x in logs), (again, ar.babeld_pid(st), logs[-3:]))
        check("real 3 babeld is alive and writes its new lines into the new log, without a hole",
              ar.babeld_pid(st) == pid and b"192.0.2.99/32" in new and b"\x00" not in new, new[-300:])
    finally:
        ar.babeld_stop(st)
        ar.run("ip", "link", "del", IF)
        shutil.rmtree(TMP, ignore_errors=True)
else:
    print("SKIP real babeld: not in a stand container")

print(f"TOTAL: {'PASS' if not fails else 'FAIL'} ({len(fails)} failed)")
sys.exit(1 if fails else 0)

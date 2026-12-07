#!/usr/bin/env python3
"""test_supervisor.py — host tests for the KB-driver supervisor.

Runs the REAL supervisor + REAL kb-ctl against a stub daemon, under a
temp KB_SUP_HOME, with SHORT timings (same code path, smaller
constants — the production defaults are asserted separately in
test_production_defaults). Production timings are exercised by
test_supervisor_slow.py. Live-phone procedures for tests 6-7 are
staged in test-live-procedures.md.

Neon's 7-test plan:
  T1 daemon crash -> respawn after ~2 s, healthy
  T2 wedged daemon (SIGSTOP) -> 3 missed probes, clean kill, respawn
  T3 mid-flight protection -> kill deferred until OUTCOME / cap
  T4 epoch_live null -> max one restart, then degraded-main-channel
  T5 circuit breaker -> fast-exiting stub trips after N deaths
  T6 stop latch + idempotent knock (host version)
  T7 kill Termux & reboot -> LIVE ONLY, staged as a procedure

Run: python3 test_supervisor.py [-v]
Slow (production timings): python3 test_supervisor_slow.py
"""
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
WORKDIR = os.path.dirname(HERE)  # kbdriver-supervisor-2026-12-06
SUPERVISOR = os.path.join(WORKDIR, "kb_driver_supervisor.py")
KBCTL = os.path.join(WORKDIR, "kb-ctl")
STUB = os.path.join(HERE, "stub_daemon.py")

# Short timings for the fast suite (same code path, smaller constants).
FAST_ENV = {
    "KB_SUP_SETTLE_S": "3",
    "KB_SUP_SETTLE_POLL_S": "0.5",
    "KB_SUP_PROBE_TIMEOUT_S": "1",
    "KB_SUP_PROBE_INTERVAL_S": "2",
    "KB_SUP_MISS_INTERVAL_S": "2",
    "KB_SUP_WEDGED_MISSES": "3",
    "KB_SUP_DEGRADED_S": "5",
    "KB_SUP_DEFERRAL_S": "10",
    "KB_SUP_DEFERRAL_POLL_S": "1",
    "KB_SUP_KILL_GRACE_S": "2",
    "KB_SUP_PORT_FREE_WAIT_S": "3",
    "KB_SUP_HEALTHY_RESET_S": "30",
    "KB_SUP_CIRCUIT_DEATHS": "3",
    "KB_SUP_CIRCUIT_WINDOW_S": "60",
}


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def wait_for(fn, timeout=30, interval=0.25, desc="condition"):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if fn():
                return True
        except Exception:
            pass
        time.sleep(interval)
    raise AssertionError("timeout waiting for: %s" % desc)


def pid_alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def iso_now():
    from datetime import datetime, timezone, timedelta
    tz = timezone(timedelta(hours=3))
    return datetime.now(tz).strftime("%Y-%m-%dT%H:%M:%S+03:00")


class SupTest(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="kb-sup-test-")
        self.port = free_port()
        self.state = os.path.join(self.home, ".local", "state",
                                  "kb-driver")
        self.env = dict(os.environ)
        self.env.update(FAST_ENV)
        self.env["KB_SUP_HOME"] = self.home
        self.env["KB_SUP_PORT"] = str(self.port)
        self.env["KB_SUP_DAEMON"] = STUB
        self.env["STUB_CONTROL"] = os.path.join(self.home,
                                                "stub-control.json")
        self.env["PYTHONUNBUFFERED"] = "1"
        # Token file (the supervisor reads it for probes; never logs it).
        with open(os.path.join(self.home, "kb_driver_token"), "w") as f:
            f.write("test-token-00000000000000000000000000000000")
        # kb-ctl + supervisor under temp ~/bin so the boot-hook line
        # (~/bin/kb-ctl ensure) resolves exactly as on the phone.
        bindir = os.path.join(self.home, "bin")
        os.makedirs(bindir)
        shutil.copy(SUPERVISOR, os.path.join(bindir,
                                             "kb_driver_supervisor.py"))
        shutil.copy(KBCTL, os.path.join(bindir, "kb-ctl"))
        os.chmod(os.path.join(bindir, "kb-ctl"), 0o755)
        self.kbctl = os.path.join(bindir, "kb-ctl")
        self.supervisor_py = os.path.join(
            bindir, "kb_driver_supervisor.py")
        self.set_control({"epoch_live": 0})
        self._refresher = None
        self._refresh_stop = threading.Event()

    def tearDown(self):
        self._refresh_stop.set()
        self._run_kbctl("stop", "--force")
        self._kill_leftovers()
        shutil.rmtree(self.home, ignore_errors=True)

    # -- helpers ----------------------------------------------------
    def _run_kbctl(self, *args, timeout=90):
        r = subprocess.run(
            [sys.executable, self.kbctl, *args],
            env=self.env, capture_output=True, text=True, timeout=timeout)
        return r

    def _kill_leftovers(self):
        # Any process whose cmdline names this temp HOME.
        try:
            for name in os.listdir("/proc"):
                if not name.isdigit():
                    continue
                try:
                    with open("/proc/%s/cmdline" % name, "rb") as f:
                        cmd = f.read().decode("utf-8", "replace")
                    if self.home in cmd and int(name) != os.getpid():
                        os.kill(int(name), signal.SIGKILL)
                except Exception:
                    pass
        except Exception:
            pass

    def set_control(self, obj):
        with open(self.env["STUB_CONTROL"], "w") as f:
            json.dump(obj, f)

    def state_json(self):
        p = os.path.join(self.state, "sup_state.json")
        try:
            with open(p, encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {}

    def daemon_pid(self):
        p = os.path.join(self.state, "daemon.pid")
        try:
            with open(p, encoding="utf-8") as f:
                return json.load(f).get("pid")
        except Exception:
            return None

    def sup_log(self):
        p = os.path.join(self.state, "supervisor.log")
        try:
            with open(p, encoding="utf-8", errors="replace") as f:
                return f.read()
        except Exception:
            return ""

    def status_ok(self):
        try:
            req = urllib.request.Request(
                "http://127.0.0.1:%d/status" % self.port)
            with urllib.request.urlopen(req, timeout=2) as r:
                return json.loads(r.read().decode())
        except Exception:
            return None

    def write_lastjob(self, phase, send=None, job=None):
        rec = {"phase": phase, "ts": iso_now()}
        if send is not None:
            rec["send"] = send
        if phase == "exchange":
            rec.update({"pkg": "com.whatsapp",
                        "sha256": "aabbcc", "chars": 5})
        if phase == "send_armed":
            rec.update({"job": job or "job-1", "seq": 1,
                        "text_hash": "aabbcc"})
        if phase == "idle":
            rec["last_outcome"] = {"status": "sent", "pkg": "com.whatsapp",
                                   "sha256": "aabbcc", "ms": 120}
        with open(os.path.join(self.home, "kb_driver_lastjob.json"),
                  "w") as f:
            json.dump(rec, f)

    def start_refreshing_intent(self):
        """Keep a fresh open INTENT on disk (re-written every 2 s)
        until stop_refreshing_intent() is called."""
        self._refresh_stop.clear()

        def _loop():
            while not self._refresh_stop.is_set():
                try:
                    self.write_lastjob("exchange", send=True)
                except Exception:
                    pass
                self._refresh_stop.wait(2.0)

        self._refresher = threading.Thread(target=_loop, daemon=True)
        self._refresher.start()

    def stop_refreshing_intent(self):
        self._refresh_stop.set()
        if self._refresher:
            self._refresher.join(timeout=3)

    def start_supervisor(self):
        r = self._run_kbctl("start")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        wait_for(lambda: self.state_json().get("state") == "healthy",
                 timeout=30, desc="supervisor healthy")
        self.assertIsNotNone(self.status_ok())

    # -- T0: production defaults + open_intent unit checks ----------
    def test_production_defaults(self):
        code = (
            "import sys; sys.path.insert(0, %r);"
            "import kb_driver_supervisor as s;"
            "print(s.SETTLE_S); print(s.PROBE_TIMEOUT_S);"
            "print(s.MISS_INTERVAL_S); print(s.DEGRADED_S);"
            "print(s.DEFERRAL_S); print(s.CIRCUIT_DEATHS);"
            "print(s.CIRCUIT_WINDOW_S); print(s.BACKOFF_LADDER);"
            "print(s.HEALTHY_RESET_S)"
            % os.path.dirname(SUPERVISOR))
        env = dict(os.environ)
        for k in list(env):
            if k.startswith("KB_SUP_"):
                del env[k]
        out = subprocess.run(
            [sys.executable, "-c", code], capture_output=True, text=True,
            env=env, timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        vals = out.stdout.strip().splitlines()
        self.assertEqual(vals[0], "25.0")     # SETTLE_S
        self.assertEqual(vals[1], "5.0")      # PROBE_TIMEOUT_S
        self.assertEqual(vals[2], "15.0")     # MISS_INTERVAL_S
        self.assertEqual(vals[3], "45.0")     # DEGRADED_S
        self.assertEqual(vals[4], "45.0")     # DEFERRAL_S
        self.assertEqual(vals[5], "5")        # CIRCUIT_DEATHS
        self.assertEqual(vals[6], "600.0")    # CIRCUIT_WINDOW_S
        self.assertEqual(vals[7], "[2.0, 5.0, 15.0, 30.0, 60.0]")
        self.assertEqual(vals[8], "300.0")    # HEALTHY_RESET_S

    def test_open_intent_unit(self):
        code = (
            "import sys, json, os; sys.path.insert(0, %r);"
            "os.environ['KB_SUP_HOME'] = %r;"
            "import kb_driver_supervisor as s;"
            "print(s.open_intent())"
            % (os.path.dirname(SUPERVISOR), self.home))
        env = dict(os.environ)
        env["KB_SUP_HOME"] = self.home
        for phase, send, want in (
                ("exchange", True, True),
                ("exchange", False, False),
                ("send_armed", None, True),
                ("idle", None, False)):
            self.write_lastjob(phase, send=send)
            out = subprocess.run(
                [sys.executable, "-c", code], capture_output=True,
                text=True, env=env, timeout=30)
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertEqual(out.stdout.strip().startswith(
                "(%s," % ("True" if want else "False")), True,
                "phase=%s send=%s -> %s" % (phase, send, out.stdout))
        # Stale ts (older than the deferral window) is not open.
        rec = {"phase": "exchange", "send": True,
               "ts": "2026-01-01T00:00:00+03:00"}
        with open(os.path.join(self.home, "kb_driver_lastjob.json"),
                  "w") as f:
            json.dump(rec, f)
        out = subprocess.run(
            [sys.executable, "-c", code], capture_output=True, text=True,
            env=env, timeout=30)
        self.assertTrue(out.stdout.strip().startswith("(False,"),
                        out.stdout)
        # Missing file is not open.
        os.remove(os.path.join(self.home, "kb_driver_lastjob.json"))
        out = subprocess.run(
            [sys.executable, "-c", code], capture_output=True, text=True,
            env=env, timeout=30)
        self.assertTrue(out.stdout.strip().startswith("(False,"),
                        out.stdout)

    # -- T1: daemon crash -------------------------------------------
    def test_crash_respawn(self):
        self.start_supervisor()
        pid1 = self.daemon_pid()
        self.assertTrue(pid_alive(pid1))
        os.kill(pid1, signal.SIGKILL)
        wait_for(lambda: self.daemon_pid() not in (None, pid1),
                 timeout=20, desc="respawned daemon pid")
        pid2 = self.daemon_pid()
        self.assertTrue(pid_alive(pid2))
        wait_for(lambda: self.state_json().get("state") == "healthy",
                 timeout=20, desc="healthy after respawn")
        self.assertIsNotNone(self.status_ok())
        self.assertGreaterEqual(
            self.state_json().get("restart_count", 0), 1)

    # -- T2: wedged daemon ------------------------------------------
    def test_wedged_respawn(self):
        self.start_supervisor()
        pid1 = self.daemon_pid()
        os.kill(pid1, signal.SIGSTOP)
        wait_for(lambda: self.daemon_pid() not in (None, pid1),
                 timeout=30, desc="respawned after wedge")
        self.assertFalse(pid_alive(pid1))
        pid2 = self.daemon_pid()
        self.assertTrue(pid_alive(pid2))
        wait_for(lambda: self.state_json().get("state") == "healthy",
                 timeout=20, desc="healthy after wedge respawn")
        self.assertIn("wedged", self.sup_log())

    # -- T3: mid-flight protection ----------------------------------
    def test_midflight_deferred_until_outcome(self):
        self.start_supervisor()
        pid1 = self.daemon_pid()
        self.start_refreshing_intent()
        os.kill(pid1, signal.SIGSTOP)
        # Wedged detection (~6 s) + deferral: the old PID must stay
        # alive while the INTENT is fresh and open.
        time.sleep(10)
        self.assertTrue(pid_alive(pid1),
                        "daemon killed while INTENT still open")
        # OUTCOME lands -> the kill proceeds.
        self.stop_refreshing_intent()
        self.write_lastjob("idle")
        wait_for(lambda: self.daemon_pid() not in (None, pid1),
                 timeout=30, desc="respawn after OUTCOME")
        self.assertFalse(pid_alive(pid1))
        wait_for(lambda: self.state_json().get("state") == "healthy",
                 timeout=20, desc="healthy after deferred kill")

    def test_midflight_deferred_until_cap(self):
        self.start_supervisor()
        pid1 = self.daemon_pid()
        self.start_refreshing_intent()
        os.kill(pid1, signal.SIGSTOP)
        time.sleep(8)
        self.assertTrue(pid_alive(pid1),
                        "daemon killed while INTENT still open")
        # No OUTCOME ever arrives: the kill proceeds when the
        # deferral cap (10 s in this suite) elapses.
        self.stop_refreshing_intent()
        os.remove(os.path.join(self.home, "kb_driver_lastjob.json"))
        wait_for(lambda: self.daemon_pid() not in (None, pid1),
                 timeout=40, desc="respawn after deferral cap")
        self.assertFalse(pid_alive(pid1))
        wait_for(lambda: self.state_json().get("state") == "healthy",
                 timeout=20, desc="healthy after cap kill")

    # -- T4: epoch_live null ----------------------------------------
    def test_degraded_main_channel(self):
        self.set_control({"epoch_live": None})
        r = self._run_kbctl("start")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        # One clean restart, then degraded-main-channel with the
        # daemon left running and :8773 answering.
        wait_for(
            lambda: self.state_json().get("state")
            == "degraded-main-channel",
            timeout=60, desc="degraded-main-channel")
        self.assertEqual(self.state_json().get("restart_count"), 1)
        pid = self.daemon_pid()
        self.assertTrue(pid_alive(pid))
        body = self.status_ok()
        self.assertIsNotNone(body)
        self.assertIsNone(body.get("epoch_live"))
        # Still degraded (no second restart) after more probing.
        time.sleep(6)
        self.assertEqual(self.state_json().get("restart_count"), 1)
        self.assertEqual(
            self.state_json().get("state"), "degraded-main-channel")

    # -- T5: circuit breaker ----------------------------------------
    def test_circuit_breaker(self):
        self.set_control({"mode": "exit"})
        r = self._run_kbctl("start")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        wait_for(
            lambda: self.state_json().get("state") == "circuit-open",
            timeout=60, desc="circuit-open")
        self.assertFalse(
            self._run_kbctl("status").returncode == 0,
            "status should report unhealthy after circuit-open")
        # No respawn after the trip.
        pid = self.daemon_pid()
        time.sleep(5)
        self.assertEqual(self.daemon_pid(), pid)
        if pid is not None:
            self.assertFalse(pid_alive(pid))

    # -- T6: stop latch + idempotent knock (host version) ------------
    def test_stop_latch_and_knock(self):
        self.start_supervisor()
        pid1 = self.daemon_pid()
        # Fake boot script: exactly the shipped hook line.
        bootdir = os.path.join(self.home, ".termux", "boot")
        os.makedirs(bootdir)
        boot = os.path.join(bootdir, "00-start-services.sh")
        with open(boot, "w") as f:
            f.write("#!/data/data/com.termux/files/usr/bin/bash\n"
                    "~/bin/kb-ctl ensure\n")
        os.chmod(boot, 0o755)
        boot_env = dict(self.env)
        boot_env["HOME"] = self.home

        def knock():
            return subprocess.run(
                ["bash", boot], env=boot_env, capture_output=True,
                text=True, timeout=30)

        # kb-ctl stop -> daemon stops, latch set, stays down.
        r = self._run_kbctl("stop", "--reason", "test stop")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertFalse(pid_alive(pid1))
        self.assertIsNone(self.status_ok())
        self.assertTrue(os.path.exists(
            os.path.join(self.state, "STOPPED")))
        # Boot script twice -> stays down (ensure is a silent no-op).
        knock()
        knock()
        time.sleep(2)
        self.assertIsNone(self.status_ok())
        self.assertIsNone(self.daemon_pid())
        # kb-ctl start + knock twice -> exactly one supervisor and
        # one daemon.
        r = self._run_kbctl("start")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        wait_for(lambda: self.state_json().get("state") == "healthy",
                 timeout=30, desc="healthy after start")
        knock()
        knock()
        time.sleep(2)
        self.assertFalse(
            os.path.exists(os.path.join(self.state, "STOPPED")))
        pid2 = self.daemon_pid()
        self.assertTrue(pid_alive(pid2))
        self.assertIsNotNone(self.status_ok())
        # Exactly one supervisor: the lock is held, a second start
        # is a no-op, and only one daemon PID answers.
        r = self._run_kbctl("start")
        self.assertIn("already running", r.stdout)
        self.assertEqual(self.daemon_pid(), pid2)


if __name__ == "__main__":
    unittest.main(verbosity=2)

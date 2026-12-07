#!/usr/bin/env python3
"""test_supervisor_slow.py — production-timing tests for the supervisor.

Same real supervisor + stub daemon as test_supervisor.py, but with the
PRODUCTION timing constants (settle 25 s, wedged 3x5 s / 15 s apart,
deferral cap 45 s, backoff 2->5->15->30->60, circuit 5 deaths / 10 min).
Slow (~3 min total); run once and record the results in BUILDNOTES.

  S1 wedged daemon (SIGSTOP) with production timings
  S2 mid-flight deferral cap (no OUTCOME) with production timings
  S3 circuit breaker with production timings

Run: python3 test_supervisor_slow.py [-v]
"""
import os
import signal
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_supervisor import SupTest, wait_for, pid_alive  # noqa: E402


class SlowTest(SupTest):
    """Same harness, production timings (no FAST_ENV overrides)."""

    def setUp(self):
        super().setUp()
        # Drop the fast-timing overrides: production defaults govern.
        for k in list(self.env):
            if k.startswith("KB_SUP_") and k not in (
                    "KB_SUP_HOME", "KB_SUP_PORT", "KB_SUP_DAEMON"):
                del self.env[k]

    def test_slow_wedged(self):
        """S1: wedged with production timings (3x5 s, 15 s apart)."""
        self.start_supervisor()
        pid1 = self.daemon_pid()
        os.kill(pid1, signal.SIGSTOP)
        # Steady probes are 60 s apart, so the first miss can land up
        # to 60 s after the stop; then 3 misses 15 s apart.
        wait_for(lambda: self.daemon_pid() not in (None, pid1),
                 timeout=180, desc="respawn after wedge (production)")
        self.assertFalse(pid_alive(pid1))
        wait_for(lambda: self.state_json().get("state") == "healthy",
                 timeout=60, desc="healthy after wedge respawn")
        self.assertIn("wedged", self.sup_log())

    def test_slow_midflight_cap(self):
        """S2: no OUTCOME ever arrives; kill proceeds at the 45 s cap."""
        self.start_supervisor()
        pid1 = self.daemon_pid()
        self.start_refreshing_intent()
        os.kill(pid1, signal.SIGSTOP)
        time.sleep(10)
        self.assertTrue(pid_alive(pid1),
                        "daemon killed while INTENT still open")
        self.stop_refreshing_intent()
        os.remove(os.path.join(self.home, "kb_driver_lastjob.json"))
        wait_for(lambda: self.daemon_pid() not in (None, pid1),
                 timeout=180, desc="respawn after deferral cap")
        self.assertFalse(pid_alive(pid1))
        wait_for(lambda: self.state_json().get("state") == "healthy",
                 timeout=60, desc="healthy after cap kill")

    def test_slow_circuit_breaker(self):
        """S3: fast-exiting stub, production circuit (5 deaths/10 min)."""
        self.set_control({"mode": "exit"})
        r = self._run_kbctl("start")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        wait_for(
            lambda: self.state_json().get("state") == "circuit-open",
            timeout=180, desc="circuit-open (production)")
        pid = self.daemon_pid()
        time.sleep(10)
        self.assertEqual(self.daemon_pid(), pid)
        if pid is not None:
            self.assertFalse(pid_alive(pid))


def load_tests(loader, standard_tests, pattern):
    """Run ONLY the three slow tests. SlowTest inherits SupTest's
    harness (setUp/tearDown/helpers), but its nine fast tests must
    NOT run here: they were written with fast-timing timeouts and
    would spuriously fail under production timings (they are already
    covered by test_supervisor.py). Without this, unittest also
    discovers the imported SupTest class itself."""
    suite = unittest.TestSuite()
    for name in ("test_slow_wedged", "test_slow_midflight_cap",
                 "test_slow_circuit_breaker"):
        suite.addTest(SlowTest(name))
    return suite


if __name__ == "__main__":
    unittest.main(verbosity=2)

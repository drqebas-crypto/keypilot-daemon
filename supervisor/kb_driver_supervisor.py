#!/usr/bin/env python3
"""kb_driver_supervisor.py — Termux-side supervisor for ~/kb_driver.py (:8773).

Feature A (Neon's design, 2026-12-06; corrections in
neon-answer-kbdriver-features-verify-2026-12-06.md). Stdlib only.

Owns ONLY ~/kb_driver.py on 127.0.0.1:8773. Never touches Tailscale,
SSH, tunnels, daylog, Shizuku, ADB, or port 8799. Never named
"watchdog" — the Shizuku deadman watchdog deleted on the owner's
2026-12-01 order must not be revived or confused with this.

State lives under ~/.local/state/kb-driver/ only:
  sup.lock         flock — a single supervisor instance
  sup.pid          supervisor PID
  daemon.pid       daemon PID (spawned or adopted)
  STOPPED          stop latch (atomic JSON: timestamp, actor, reason)
  sup_state.json   atomic-replaced JSON state
  supervisor.log / daemon.log   2 MB x 2 rotating

Premises verified against staged v5.2.6 (sha256 405e0c01...):
  - Daemon is already ThreadingHTTPServer (lines 150, 4276). No
    threading migration in this ticket (or in Feature B).
  - SO_REUSEADDR is ON by inheritance (HTTPServer.allow_reuse_address
    = 1). The daemon never sets it explicitly. Confirmed, not added.
  - GET /status never acquires _bg_lock (or any lock): it answers
    from the refresher thread's cache, needs no auth, and never
    blocks on exchange work. Probes depend on this.
  - ~/kb_driver_lastjob.json is the daemon's durable in-flight state
    (writer _lastjob, atomic tmp+fsync+replace): phase "exchange"
    (send bool) at exchange start, "send_armed" (job/seq/text_hash)
    at /armed, "idle" (last_outcome) at completion. /status exposes
    it as last_job. The pre-kill check reads this file ONLY.
  - Token file ~/kb_driver_token (mode 600). Read for /status probes,
    NEVER logged.

Timing (production defaults; env-overridable for host tests only):
  settle 25 s; wedged = 3 consecutive 5 s timeouts, 15 s apart
  (~45 s); degraded = epoch_live null for 45 continuous s after
  settle (max 1 restart); backoff 2->5->15->30->60 s + jitter,
  reset after 5 continuous healthy minutes; circuit breaker =
  5 deaths in 10 minutes -> circuit-open, exit cleanly.
"""

import argparse
import fcntl
import json
import logging
import logging.handlers
import os
import random
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

VERSION = "1.0.0"

# ---------------------------------------------------------------- paths
# KB_SUP_HOME remaps $HOME for host tests. Production: the real HOME.
HOME = os.environ.get("KB_SUP_HOME") or os.path.expanduser("~")
BIN_DIR = os.path.join(HOME, "bin")
DAEMON_PATH = os.environ.get("KB_SUP_DAEMON") or os.path.join(
    HOME, "kb_driver.py")
TOKEN_FILE = os.path.join(HOME, "kb_driver_token")
LASTJOB_FILE = os.path.join(HOME, "kb_driver_lastjob.json")
STATE_DIR = os.path.join(HOME, ".local", "state", "kb-driver")
SUP_LOCK = os.path.join(STATE_DIR, "sup.lock")
SUP_PID = os.path.join(STATE_DIR, "sup.pid")
DAEMON_PID = os.path.join(STATE_DIR, "daemon.pid")
STOPPED_FILE = os.path.join(STATE_DIR, "STOPPED")
STATE_JSON = os.path.join(STATE_DIR, "sup_state.json")
SUP_LOG = os.path.join(STATE_DIR, "supervisor.log")
DAEMON_LOG = os.path.join(STATE_DIR, "daemon.log")
PORT = int(os.environ.get("KB_SUP_PORT", "8773"))
HOST = "127.0.0.1"

# ---------------------------------------------------------------- timing
# Env overrides exist ONLY so host tests can run the same code path
# with short timings. Production defaults are the governed values.


def _env_int(name, default):
    try:
        return int(os.environ.get(name, str(default)))
    except ValueError:
        return default


def _env_float(name, default):
    try:
        return float(os.environ.get(name, str(default)))
    except ValueError:
        return default


SETTLE_S = _env_float("KB_SUP_SETTLE_S", 25.0)
SETTLE_POLL_S = _env_float("KB_SUP_SETTLE_POLL_S", 2.0)
PROBE_TIMEOUT_S = _env_float("KB_SUP_PROBE_TIMEOUT_S", 5.0)
PROBE_INTERVAL_S = _env_float("KB_SUP_PROBE_INTERVAL_S", 60.0)
MISS_INTERVAL_S = _env_float("KB_SUP_MISS_INTERVAL_S", 15.0)
WEDGED_MISSES = _env_int("KB_SUP_WEDGED_MISSES", 3)
DEGRADED_S = _env_float("KB_SUP_DEGRADED_S", 45.0)
DEFERRAL_S = _env_float("KB_SUP_DEFERRAL_S", 45.0)
DEFERRAL_POLL_S = _env_float("KB_SUP_DEFERRAL_POLL_S", 5.0)
KILL_GRACE_S = _env_float("KB_SUP_KILL_GRACE_S", 5.0)
PORT_FREE_WAIT_S = _env_float("KB_SUP_PORT_FREE_WAIT_S", 5.0)
PORT_FREE_POLL_S = 0.5
BACKOFF_LADDER = [2.0, 5.0, 15.0, 30.0, 60.0]
HEALTHY_RESET_S = _env_float("KB_SUP_HEALTHY_RESET_S", 300.0)
CIRCUIT_DEATHS = _env_int("KB_SUP_CIRCUIT_DEATHS", 5)
CIRCUIT_WINDOW_S = _env_float("KB_SUP_CIRCUIT_WINDOW_S", 600.0)
LOG_MAX_BYTES = 2 * 1024 * 1024
LOG_BACKUPS = 1  # 2 MB x 2 files each

# ---------------------------------------------------------------- logging
_log = logging.getLogger("kb-driver-sup")


def setup_logging(verbose=False):
    _log.setLevel(logging.DEBUG)
    _log.handlers.clear()
    _log.propagate = False
    os.makedirs(STATE_DIR, exist_ok=True)
    fh = logging.handlers.RotatingFileHandler(
        SUP_LOG, maxBytes=LOG_MAX_BYTES, backupCount=LOG_BACKUPS,
        encoding="utf-8")
    fh.setFormatter(logging.Formatter(
        "%(asctime)s %(levelname)s %(message)s", "%Y-%m-%dT%H:%M:%S%z"))
    _log.addHandler(fh)
    if verbose:
        sh = logging.StreamHandler(sys.stderr)
        sh.setFormatter(logging.Formatter(
            "%(asctime)s %(levelname)s %(message)s", "%H:%M:%S"))
        _log.addHandler(sh)


def rotate_daemon_log():
    """Rotate daemon.log (2 MB x 2) — only valid between spawns, when
    no child holds the file open."""
    try:
        if os.path.exists(DAEMON_LOG) and \
                os.path.getsize(DAEMON_LOG) >= LOG_MAX_BYTES:
            old = DAEMON_LOG + ".1"
            if os.path.exists(old):
                os.remove(old)
            os.replace(DAEMON_LOG, old)
    except OSError as e:
        _log.warning("daemon log rotate failed: %s", e)


# ---------------------------------------------------------------- files
def atomic_write_json(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def read_json_file(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def _utc_now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")


# ---------------------------------------------------------------- token
def read_token():
    """Read ~/kb_driver_token. The value is NEVER logged."""
    try:
        with open(TOKEN_FILE, encoding="utf-8") as f:
            t = f.read().strip()
        return t or None
    except Exception:
        return None


# ---------------------------------------------------------------- latch
def read_latch():
    """Return the STOPPED latch dict, or None if not set."""
    return read_json_file(STOPPED_FILE)


def write_latch(actor, reason, force=False):
    atomic_write_json(STOPPED_FILE, {
        "timestamp": _utc_now_iso(),
        "actor": actor,
        "reason": reason,
        "force": bool(force),
    })


def clear_latch():
    try:
        os.remove(STOPPED_FILE)
    except FileNotFoundError:
        pass
    except OSError:
        pass


# ---------------------------------------------------------------- process
def _cmdline_has_kb_driver(pid):
    """True if /proc/<pid>/cmdline names the configured daemon."""
    try:
        with open("/proc/%d/cmdline" % pid, "rb") as f:
            parts = f.read().split(b"\0")
        base = os.path.basename(DAEMON_PATH)
        return any(p.decode("utf-8", "replace").endswith(base)
                   for p in parts if p)
    except Exception:
        return False


def _pid_alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except Exception:
        return False


def _pid_is_zombie(pid):
    """True when /proc/<pid>/stat reports state Z. A zombie is a
    dead process not yet reaped by its parent — os.kill(pid, 0)
    still answers True for it, so liveness checks must not treat
    it as alive. Returns False when the state cannot be read
    (the process may be gone already, or /proc is unavailable)."""
    try:
        with open("/proc/%d/stat" % pid, "r") as f:
            stat = f.read()
    except OSError:
        return False
    try:
        # comm is parenthesised and may contain spaces/parens;
        # the state is the field right after the closing paren.
        state = stat.rsplit(")", 1)[1].split()[0]
    except (IndexError, ValueError):
        return False
    return state == "Z"


def find_daemon_pid():
    """Locate a running kb_driver.py: daemon.pid first (validated),
    then a /proc scan. Returns a PID or None."""
    rec = read_json_file(DAEMON_PID)
    pid = None
    if isinstance(rec, dict):
        pid = rec.get("pid")
    elif isinstance(rec, int):
        pid = rec
    if isinstance(pid, int) and _pid_alive(pid) and \
            _cmdline_has_kb_driver(pid):
        return pid
    # /proc scan (skip ourselves and our parent).
    try:
        for name in os.listdir("/proc"):
            if not name.isdigit():
                continue
            p = int(name)
            if p in (os.getpid(), os.getppid()):
                continue
            if _cmdline_has_kb_driver(p):
                return p
    except Exception:
        pass
    return None


def write_daemon_pid(pid):
    atomic_write_json(DAEMON_PID, {"pid": pid, "ts": _utc_now_iso()})


def port_free():
    """True if nothing answers a loopback connect on :8773."""
    try:
        with socket.create_connection((HOST, PORT), timeout=1.0):
            return False
    except ConnectionRefusedError:
        return True
    except OSError:
        return True


def wait_port_free(timeout=PORT_FREE_WAIT_S):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if port_free():
            return True
        time.sleep(PORT_FREE_POLL_S)
    return port_free()


# ---------------------------------------------------------------- /status
def probe_status(timeout=PROBE_TIMEOUT_S):
    """GET /status. Returns (ok, epoch_live, body, error).

    ok=True only on HTTP 200 with parseable JSON. epoch_live is the
    cached epoch from the daemon's refresher thread (None while the
    daemon is still settling). /status never acquires _bg_lock and
    needs no auth in v5.2.6; the token is sent anyway (read from
    file, never logged) so the probe survives a future auth change.
    """
    req = urllib.request.Request("http://%s:%d/status" % (HOST, PORT))
    token = read_token()
    if token:
        req.add_header("X-KB-Token", token)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status != 200:
                return False, None, None, "http-%d" % resp.status
            body = json.loads(resp.read().decode("utf-8", "replace"))
            return True, body.get("epoch_live"), body, None
    except Exception as e:
        return False, None, None, type(e).__name__


# ---------------------------------------------------------------- lastjob
def _parse_ts(value, mtime):
    """Parse the daemon's ISO ts (+03:00) to epoch seconds; fall back
    to the file mtime when the ts is missing or unparseable."""
    if isinstance(value, str):
        try:
            return datetime.fromisoformat(value).timestamp()
        except ValueError:
            pass
    return mtime


def open_intent():
    """Read ~/kb_driver_lastjob.json ONLY and decide whether a
    mutating/send job is still open.

    Open = a mutating/send job — phase "exchange" with send=true,
    or phase "send_armed" (ARMED marker posted) — with ts younger
    than 45 s. Phase "idle" is terminal (carries last_outcome).
    Returns (is_open, age_s, record) — age_s is None when no
    record exists.
    """
    try:
        mtime = os.path.getmtime(LASTJOB_FILE)
    except OSError:
        return False, None, None
    rec = read_json_file(LASTJOB_FILE)
    if not isinstance(rec, dict):
        return False, None, None
    phase = rec.get("phase")
    if phase == "idle":
        return False, None, rec
    if phase == "exchange" and not rec.get("send"):
        return False, None, rec
    if phase not in ("exchange", "send_armed"):
        return False, None, rec
    ts = _parse_ts(rec.get("ts"), mtime)
    age = time.time() - ts
    return age < DEFERRAL_S, age, rec


def wait_intent_close(timeout=DEFERRAL_S):
    """Defer a kill while a fresh open INTENT exists: re-check every
    5 s until OUTCOME lands or the timeout elapses. Returns True if
    the intent closed, False if we timed out (caller proceeds)."""
    deadline = time.time() + timeout
    while True:
        is_open, age, _rec = open_intent()
        if not is_open:
            return True
        if time.time() >= deadline:
            _log.info("open INTENT still fresh after %.0fs; proceeding "
                      "with kill (age %s)", timeout,
                      ("%.1fs" % age) if age is not None else "unknown")
            return False
        _log.info("deferring kill: open INTENT age %s",
                  ("%.1fs" % age) if age is not None else "unknown")
        time.sleep(DEFERRAL_POLL_S)


def kill_process_group(pid, force=False, gone=None):
    """SIGTERM the process group (5 s grace), then SIGKILL.
    Returns True when the PID is gone.

    `gone` is a callable(pid) returning True when the process is
    gone; it defaults to os.kill(pid, 0). Callers that SPAWNED the
    child must pass a poll-based check: a zombie child still answers
    os.kill(pid, 0) until its parent reaps it, so a kill that
    actually worked would look like a failure.
    """
    if gone is None:
        def gone(p):
            return not _pid_alive(p)
    if gone(pid):
        return True
    if not force:
        wait_intent_close()
    try:
        pgid = os.getpgid(pid)
    except Exception:
        pgid = pid
    try:
        os.killpg(pgid, signal.SIGTERM)
    except Exception as e:
        _log.warning("SIGTERM pgid %s failed: %s", pgid, e)
    deadline = time.time() + KILL_GRACE_S
    while time.time() < deadline:
        if gone(pid):
            return True
        time.sleep(0.1)
    try:
        os.killpg(pgid, signal.SIGKILL)
    except Exception as e:
        _log.warning("SIGKILL pgid %s failed: %s", pgid, e)
    deadline = time.time() + KILL_GRACE_S
    while time.time() < deadline:
        if gone(pid):
            return True
        time.sleep(0.1)
    return gone(pid)


def tail_file(path, max_bytes=4096):
    try:
        with open(path, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - max_bytes))
            return f.read().decode("utf-8", "replace")
    except Exception:
        return ""


# ---------------------------------------------------------------- supervisor
class Supervisor:
    """Watches one ~/kb_driver.py child (:8773).

    States: starting / healthy / degraded-main-channel /
    circuit-open / stopped-by-latch. "crashed" and "wedged" are
    transient — they are recorded as last_restart_reason, then the
    supervisor respawns (after backoff) and re-enters starting.
    """

    def __init__(self, verbose=False):
        self.verbose = verbose
        self.shutdown = threading.Event()
        self.child = None          # subprocess.Popen, when we spawned it
        self.daemon_pid = None     # PID we monitor (spawned or adopted)
        self.adopted = False
        self.state = "starting"
        self.epoch_live = None
        self.restart_count = 0
        self.backoff_idx = 0
        self.deaths = []           # epoch timestamps of daemon deaths
        self.last_restart_reason = None
        self.last_error = None
        self.last_healthy_ts = None
        self.healthy_since = None
        self.misses = 0
        self.epoch_null_since = None
        self.degraded_restarts = 0
        self.settle_until = 0.0
        self.next_probe_at = 0.0
        self.lock_fd = None
        self.daemon_log_fp = None

    # -- state file -------------------------------------------------
    def write_state(self):
        latch = read_latch()
        atomic_write_json(STATE_JSON, {
            "state": self.state,
            "daemon_pid": self.daemon_pid,
            "epoch_live": self.epoch_live,
            "restart_count": self.restart_count,
            "last_restart_reason": self.last_restart_reason,
            "last_healthy_ts": self.last_healthy_ts,
            "latch_set": bool(latch),
            "last_error": self.last_error,
            "version": VERSION,
            "started_ts": _utc_now_iso(),
        })

    # -- lifecycle --------------------------------------------------
    def acquire_lock(self):
        os.makedirs(STATE_DIR, exist_ok=True)
        self.lock_fd = os.open(SUP_LOCK, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(self.lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(self.lock_fd)
            self.lock_fd = None
            return False
        return True

    def spawn_daemon(self):
        """Spawn ~/kb_driver.py in its own process group; returns the
        Popen object. Rotates daemon.log first (no child holds it)."""
        rotate_daemon_log()
        if self.daemon_log_fp:
            try:
                self.daemon_log_fp.close()
            except Exception:
                pass
        self.daemon_log_fp = open(DAEMON_LOG, "ab")
        env = dict(os.environ)
        proc = subprocess.Popen(
            [sys.executable, DAEMON_PATH],
            start_new_session=True,
            stdin=subprocess.DEVNULL,
            stdout=self.daemon_log_fp,
            stderr=subprocess.STDOUT,
            cwd=HOME, env=env)
        self.child = proc
        self.daemon_pid = proc.pid
        self.adopted = False
        write_daemon_pid(proc.pid)
        _log.info("spawned daemon pid=%d", proc.pid)
        return proc

    def adopt_daemon(self):
        """Adopt a daemon that is already running (knock restart):
        daemon.pid first, then a /proc scan. Returns True if a live
        daemon PID was found; if :8773 answers but no PID is found,
        we monitor by port only (daemon_pid stays None) and never
        spawn a duplicate."""
        pid = find_daemon_pid()
        if pid is not None:
            self.child = None
            self.daemon_pid = pid
            self.adopted = True
            write_daemon_pid(pid)
            _log.info("adopted running daemon pid=%d", pid)
            return True
        ok, _epoch, _body, _err = probe_status(timeout=2.0)
        if ok:
            self.child = None
            self.daemon_pid = None
            self.adopted = True
            _log.warning(":8773 answers but no daemon PID found; "
                         "monitoring by port only (no kill possible)")
            return True
        return False

    def child_alive(self):
        if self.child is not None:
            return self.child.poll() is None
        if self.daemon_pid is not None:
            # An adopted zombie is dead, not alive (os.kill(pid, 0)
            # still answers True until init reaps it).
            return _pid_alive(self.daemon_pid) and not _pid_is_zombie(
                self.daemon_pid)
        return False

    def _daemon_gone(self, pid=None):
        """True when the daemon process is gone. For a child we
        spawned, Popen.poll() reaps the zombie — os.kill(pid, 0)
        alone would still answer True for an unreaped zombie. For
        an adopted daemon (not our child) init reaps it, but until
        then os.kill(pid, 0) ALSO answers True for the zombie, so
        check /proc state Z first: a zombie is already dead, and
        the respawn path must never fail on a daemon that is
        already dead."""
        if self.child is not None:
            return self.child.poll() is not None
        pid = pid if pid is not None else self.daemon_pid
        if pid is None:
            return True
        if _pid_is_zombie(pid):
            return True
        return not _pid_alive(pid)

    def record_death(self, reason):
        now = time.time()
        self.deaths.append(now)
        self.deaths = [d for d in self.deaths
                       if now - d <= CIRCUIT_WINDOW_S]
        self.last_restart_reason = reason
        _log.warning("daemon died (%s); deaths in window: %d",
                     reason, len(self.deaths))

    def circuit_tripped(self):
        return len(self.deaths) >= CIRCUIT_DEATHS

    def backoff_sleep(self):
        idx = min(self.backoff_idx, len(BACKOFF_LADDER) - 1)
        base = BACKOFF_LADDER[idx]
        self.backoff_idx = min(self.backoff_idx + 1,
                               len(BACKOFF_LADDER) - 1)
        wait = base + random.uniform(0, base * 0.2)
        _log.info("backoff %.1fs (step %d)", wait, idx)
        deadline = time.time() + wait
        while time.time() < deadline:
            if self.shutdown.is_set():
                return False
            time.sleep(0.2)
        return True

    def respawn(self, reason):
        """Kill any live child (graceful, INTENT-aware), verify :8773
        is free, back off, then spawn fresh and enter settle."""
        if self.daemon_pid is not None and self.child_alive():
            latch = read_latch()
            force = bool(latch and latch.get("force"))
            if not kill_process_group(self.daemon_pid, force=force,
                                     gone=self._daemon_gone):
                self.last_error = "kill failed pid=%d" % self.daemon_pid
                _log.error("could not kill daemon pid=%d; not "
                           "respawning into a held port", self.daemon_pid)
                return False
        if not wait_port_free():
            self.last_error = ":8773 still busy after kill"
            _log.error(":8773 still busy after kill; not respawning")
            return False
        if not self.backoff_sleep():
            return False
        self.spawn_daemon()
        self.restart_count += 1
        self.state = "starting"
        self.misses = 0
        self.epoch_null_since = None
        self.settle_until = time.time() + SETTLE_S
        self.next_probe_at = time.time()
        self.write_state()
        _log.info("respawned (%s); settle %.0fs", reason, SETTLE_S)
        return True

    def enter_circuit_open(self):
        self.state = "circuit-open"
        tail = tail_file(DAEMON_LOG)
        self.last_error = ("circuit-open: %d deaths in %.0fs; "
                           "last stderr:\n%s" % (
                               len(self.deaths), CIRCUIT_WINDOW_S,
                               tail[-2000:]))
        _log.error("circuit-open after %d deaths in %.0fs; exiting",
                   len(self.deaths), CIRCUIT_WINDOW_S)
        try:
            os.remove(DAEMON_PID)
        except OSError:
            pass
        self.write_state()

    # -- probes -----------------------------------------------------
    def do_probe(self):
        """One /status probe; drives healthy / wedged / degraded
        transitions. Returns False when the caller should stop."""
        ok, epoch, _body, err = probe_status()
        now = time.time()
        if not ok:
            self.misses += 1
            self.epoch_null_since = None
            _log.info("probe miss %d/%d (%s)", self.misses,
                      WEDGED_MISSES, err)
            if self.misses >= WEDGED_MISSES:
                self.last_restart_reason = "wedged"
                _log.warning("wedged: %d consecutive probe misses",
                             self.misses)
                if not self.respawn("wedged"):
                    return False
            else:
                self.next_probe_at = now + MISS_INTERVAL_S
            return True
        # Probe answered.
        self.misses = 0
        self.next_probe_at = now + PROBE_INTERVAL_S
        self.epoch_live = epoch
        if epoch is not None:
            if self.state != "healthy":
                _log.info("healthy (epoch_live=%r)", epoch)
            self.state = "healthy"
            self.epoch_null_since = None
            self.degraded_restarts = 0
            self.last_healthy_ts = _utc_now_iso()
            if self.healthy_since is None:
                self.healthy_since = now
            elif now - self.healthy_since >= HEALTHY_RESET_S:
                # 5 continuous healthy minutes: reset the ladder.
                self.deaths = []
                self.backoff_idx = 0
                self.healthy_since = now
                _log.info("5 continuous healthy minutes; backoff and "
                          "death history reset")
            return True
        # HTTP 200 with epoch_live null.
        if self.healthy_since is not None:
            self.healthy_since = None
        if self.epoch_null_since is None:
            self.epoch_null_since = now
            _log.info("epoch_live null (probe ok); degraded clock "
                      "started")
        elif now - self.epoch_null_since >= DEGRADED_S:
            if self.state == "degraded-main-channel":
                return True  # already degraded; keep running
            if self.degraded_restarts < 1:
                self.degraded_restarts += 1
                self.last_restart_reason = "degraded-main-channel"
                _log.warning("epoch_live null for %.0fs; one clean "
                             "restart", DEGRADED_S)
                self.epoch_null_since = None
                if not self.respawn("degraded-main-channel"):
                    return False
            else:
                self.state = "degraded-main-channel"
                _log.warning("epoch_live still null after restart; "
                             "degraded-main-channel, daemon left "
                             "running")
        self.write_state()
        return True

    # -- main loop --------------------------------------------------
    def clean_shutdown(self):
        """Stop the child (INTENT-aware unless the latch says force)
        and exit. Only used on a clean SIGTERM/SIGINT or a latch set
        while running — never on a supervisor crash, so a crashed
        supervisor leaves the daemon running unmonitored."""
        _log.info("clean shutdown requested")
        latch = read_latch()
        force = bool(latch and latch.get("force"))
        if self.daemon_pid is not None and self.child_alive():
            kill_process_group(self.daemon_pid, force=force,
                               gone=self._daemon_gone)
        self.state = "stopped-by-latch" if latch else "stopped"
        self.daemon_pid = None
        self.write_state()
        for p in (SUP_PID, DAEMON_PID):
            try:
                os.remove(p)
            except OSError:
                pass

    def run(self):
        setup_logging(self.verbose)
        if not self.acquire_lock():
            _log.info("another supervisor holds sup.lock; exiting")
            return 2
        try:
            atomic_write_json(SUP_PID, {"pid": os.getpid(),
                                        "ts": _utc_now_iso()})
        except OSError as e:
            _log.error("cannot write sup.pid: %s", e)
            return 2
        # Log the effective timings at startup (env overrides apply).
        _log.info("timings: settle=%.1f settle_poll=%.1f "
                  "probe=%.1f/%.1f miss=%.1f/%d degraded=%.1f "
                  "deferral=%.1f/%.1f kill_grace=%.1f "
                  "port_free=%.1f backoff=%s circuit=%d/%.0f "
                  "healthy_reset=%.1f log=%dBx%d",
                  SETTLE_S, SETTLE_POLL_S, PROBE_TIMEOUT_S,
                  PROBE_INTERVAL_S, MISS_INTERVAL_S, WEDGED_MISSES,
                  DEGRADED_S, DEFERRAL_S, DEFERRAL_POLL_S,
                  KILL_GRACE_S, PORT_FREE_WAIT_S, BACKOFF_LADDER,
                  CIRCUIT_DEATHS, CIRCUIT_WINDOW_S, HEALTHY_RESET_S,
                  LOG_MAX_BYTES, LOG_BACKUPS)
        for sig in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, lambda *_a: self.shutdown.set())
        latch = read_latch()
        if latch:
            _log.info("STOPPED latch set (%s); exiting without "
                      "launching", latch.get("reason"))
            self.state = "stopped-by-latch"
            self.write_state()
            return 0
        # Adopt a live daemon if one is already answering; else spawn.
        if self.adopt_daemon():
            self.settle_until = time.time() + SETTLE_S
            self.next_probe_at = time.time()
            _log.info("adopted daemon; settle %.0fs", SETTLE_S)
        else:
            self.spawn_daemon()
            self.restart_count = 0
            self.settle_until = time.time() + SETTLE_S
            self.next_probe_at = time.time()
        self.write_state()
        exit_code = 0
        clean_exit = False  # True only for SIGTERM/SIGINT or latch
        try:
            while not self.shutdown.is_set():
                # Latch set while running: stop cleanly and exit.
                if read_latch():
                    _log.info("STOPPED latch appeared; stopping")
                    clean_exit = True
                    break
                # Child exit is event-driven (poll, zero delay).
                if not self.child_alive():
                    if self.daemon_pid is not None:
                        self.record_death("crashed")
                        self.daemon_pid = None
                        self.child = None
                        if self.circuit_tripped():
                            self.enter_circuit_open()
                            break  # state kept; do NOT clean_shutdown
                        if not self.respawn("crashed"):
                            exit_code = 1
                            break  # fatal; leave the daemon alone
                        continue
                # Probes: every 2 s during settle, every 60 s steady
                # (15 s after a miss), per the governed thresholds.
                now = time.time()
                if now >= self.settle_until:
                    if now < self.next_probe_at:
                        time.sleep(0.5)
                        continue
                    if not self.do_probe():
                        exit_code = 1
                        break  # fatal; leave the daemon alone
                    self.write_state()
                else:
                    if now < self.next_probe_at:
                        time.sleep(0.5)
                        continue
                    ok, epoch, _body, _err = probe_status()
                    self.epoch_live = epoch
                    if ok and epoch is not None:
                        self.state = "healthy"
                        self.last_healthy_ts = _utc_now_iso()
                        if self.healthy_since is None:
                            self.healthy_since = time.time()
                        self.settle_until = 0.0  # settle early
                        _log.info("settled early: healthy "
                                  "(epoch_live=%r)", epoch)
                    self.next_probe_at = now + SETTLE_POLL_S
                    self.write_state()
                time.sleep(0.2)
            if self.shutdown.is_set():
                clean_exit = True
        except Exception:
            # A supervisor crash must NOT kill the daemon: it keeps
            # running unmonitored until kb-ctl ensure re-runs.
            _log.exception("supervisor crashed; daemon left running")
            self.last_error = "supervisor exception (daemon left running)"
            self.write_state()
            return 1
        finally:
            if self.daemon_log_fp:
                try:
                    self.daemon_log_fp.close()
                except Exception:
                    pass
        if clean_exit:
            self.clean_shutdown()
        else:
            # Circuit-open or fatal: state already written; do not
            # touch the daemon, just drop the stale sup.pid.
            self.write_state()
            try:
                os.remove(SUP_PID)
            except OSError:
                pass
        return exit_code


# ---------------------------------------------------------------- kb-ctl
def supervisor_running():
    """True if a live supervisor holds sup.lock."""
    try:
        os.makedirs(STATE_DIR, exist_ok=True)
        fd = os.open(SUP_LOCK, os.O_CREAT | os.O_RDWR, 0o600)
    except OSError:
        return False
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(fd, fcntl.LOCK_UN)
        return False
    except BlockingIOError:
        return True
    finally:
        os.close(fd)


def supervisor_pid():
    rec = read_json_file(SUP_PID)
    if isinstance(rec, dict):
        return rec.get("pid")
    try:
        with open(SUP_PID, encoding="utf-8") as f:
            return int(f.read().strip())
    except Exception:
        return None


def stop_daemon_direct(force=False):
    """Stop a daemon with no supervisor running: INTENT-aware wait
    (unless --force), SIGTERM the process group (5 s grace), then
    SIGKILL. Returns True when :8773 is free."""
    pid = find_daemon_pid()
    if pid is None:
        return wait_port_free(timeout=2.0)
    if not kill_process_group(pid, force=force):
        return False
    return wait_port_free()


def cmd_start(args):
    """kb-ctl start: clear the latch (only start may do this) and
    start the supervisor detached — unless one is already running."""
    if supervisor_running():
        print("supervisor already running")
        return 0
    clear_latch()
    return _launch_supervisor()


def _launch_supervisor():
    os.makedirs(STATE_DIR, exist_ok=True)
    # stdout/stderr go to DEVNULL: the supervisor owns SUP_LOG itself
    # (RotatingFileHandler); a second writer would fight rotation.
    proc = subprocess.Popen(
        [sys.executable, os.path.abspath(__file__)],
        start_new_session=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        cwd=HOME, env=dict(os.environ))
    # Wait briefly for it to take the lock (or exit on latch/error).
    for _ in range(20):
        time.sleep(0.25)
        if supervisor_running():
            print("supervisor started pid=%d" % proc.pid)
            return 0
        if proc.poll() is not None:
            print("supervisor exited immediately (see %s)" % SUP_LOG)
            return 1
    print("supervisor starting pid=%d" % proc.pid)
    return 0


def cmd_stop(args):
    """kb-ctl stop: write STOPPED FIRST (no crash-restart race),
    then SIGTERM the supervisor (clean child shutdown, 45 s open
    INTENT wait) — or stop the daemon directly when no supervisor
    runs. --force skips the INTENT wait."""
    actor = args.actor or "owner-local"
    write_latch(actor, args.reason or "kb-ctl stop",
                force=args.force)
    pid = supervisor_pid()
    if pid is not None and _pid_alive(pid) and supervisor_running():
        try:
            os.kill(pid, signal.SIGTERM)
        except Exception as e:
            print("SIGTERM supervisor failed: %s" % e)
        deadline = time.time() + (15.0 if args.force else 60.0)
        while time.time() < deadline:
            if not supervisor_running():
                break
            time.sleep(0.5)
        if supervisor_running():
            print("supervisor did not exit; SIGKILL")
            try:
                os.killpg(os.getpgid(pid), signal.SIGKILL)
            except Exception:
                pass
            time.sleep(1.0)
    # The supervisor's clean shutdown stops the daemon; if no
    # supervisor was running (or it failed), stop it directly.
    if not wait_port_free(timeout=2.0):
        if not stop_daemon_direct(force=args.force):
            print("daemon did not stop")
            return 1
    print("stopped (latch set)")
    return 0


def cmd_restart(args):
    rc = cmd_stop(args)
    if rc != 0:
        return rc
    return cmd_start(args)


def cmd_status(_args):
    st = read_json_file(STATE_JSON) or {}
    sup = supervisor_running()
    dpid = find_daemon_pid()
    ok, epoch, _body, err = probe_status(timeout=2.0)
    print("supervisor: %s" % ("running" if sup else "not running"))
    print("daemon: %s" % (
        "running pid=%d" % dpid if dpid else "not running"))
    if ok:
        print(":8773: answering epoch_live=%r" % (epoch,))
    else:
        print(":8773: not answering (%s)" % (err,))
    print("state: %s" % st.get("state", "unknown"))
    print("restarts: %s last: %s" % (
        st.get("restart_count"), st.get("last_restart_reason")))
    latch = read_latch()
    if latch:
        print("latch: SET (%s, %s, %s)" % (
            latch.get("actor"), latch.get("reason"),
            latch.get("timestamp")))
    else:
        print("latch: clear")
    if st.get("last_error"):
        print("last_error: %s" % st.get("last_error"))
    healthy = sup and dpid and ok and epoch is not None
    return 0 if healthy else 1


def cmd_ensure(_args):
    """kb-ctl ensure (boot hook / knock): silent no-op when STOPPED
    is set or a supervisor already runs; otherwise start one
    detached. Clearing circuit-open happens here only when STOPPED
    is absent — a fresh supervisor starts with a clean death count."""
    if read_latch():
        return 0
    if supervisor_running():
        return 0
    return _launch_supervisor()


def main(argv=None):
    """Direct invocation runs the supervisor. kb-ctl is a separate
    file that imports this module for the shared helpers."""
    p = argparse.ArgumentParser(prog="kb_driver_supervisor")
    p.add_argument("--verbose", action="store_true",
                   help="also log to stderr")
    args = p.parse_args(argv)
    return Supervisor(verbose=args.verbose).run()


if __name__ == "__main__":
    sys.exit(main())

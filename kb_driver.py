#!/usr/bin/env python3
"""KB Driver daemon v2 (keyboard-driver project, 2026-11-05).
v5.2.8-daemon (stale_ref + compact tree, 2026-12-30): digest
lists carry seq/boot_id/tree_hash/taken_ms; tap_n takes
seq/boot_id/format; a stale tap refuses HTTP 409 stale_ref
with the fresh list inline and not_dispatched=true (nothing
was tapped), so the caller re-decides in one round trip.
Digest format=md adds a compact Markdown rendering.
v5.2.7-daemon (tap-by-number, 2026-12-07): each digest now
carries a numbered element list (number, label, kind, flags,
resource-id, centre + list hash, F4.1 principle from
screen_list.py), and /act gains a "tap_n" verb that taps element
N from the most recent list — refusing (stale-list) when the
screen changed since the list was produced, never tapping blind.
Main display: the list is parsed from a fresh uiautomator dump
(rish, unique path per run, F4.6); the tap goes through the
existing allowlist + epoch gate to GESTURE. Background: the list
is built from the vscreen look elements (kind = source,
res_id unavailable); the tap goes through tap_element ("tap #N",
STALE_ELEMENT fails instead of tapping the wrong control — no
coordinate fallback). A dump that breaks the XML parser (live:
Solus Model Manager screen, likely the star) is sanitised
(illegal XML 1.0 chars stripped, deterministically) and retried;
if it still fails, the digest returns a degraded empty list and
reports what was dropped — the digest never fails because of one
bad node. /status now reports version "5.2.7". No APK change in
this ticket.
v5.2.6-daemon (shot-proof fix round, 2026-12-06): shot() never
verified X-VScreen-Proof — the live probe of 2026-12-06 (~18:47,
Muse 1) settled AlphaCode's one open concern: the gap is REAL.
A signed GET /v2/shot/<name> DOES carry X-VScreen-Proof (status
200, 45,535-byte JPEG, proof present); Bearer <redacted> replies carry
none (as Neon said). shot() now verifies the proof with the SAME
API.md 7.2 formula as _verify_proof, threading the nonce from
_request_raw's 4-tuple return, and fails closed on a missing OR
mismatched proof — the same rule as signed /v2/run. Error replies
never reach verification (_request_raw raises http-* first), so
there is no legitimate missing-proof case to hold. Severity is
narrow (shots are visual verification only; no send, tap or
control-flow decision reads image bytes), but fail-closed now
extends to shots. /status now reports version "5.2.6". No APK
change in this ticket.
v5.2.5-daemon (bad-proof fix round, 2026-12-06): the background
route failed live with "bad-proof" — every background call died in
_verify_proof. Root cause: v5.2.4 hashed method + target where the
server puts nonce + "resp" (API.md Section 7.2, Neon answer
2026-12-06, oracle-tested live on the phone by Muse 1, MATCH:
True). The proof formula is sha256_hex(K + "\n" + nonce + "\n" +
"resp" + "\n" + sha256_hex(raw) + "\n" + K), K identical to _sign;
nonce is the exact X-VScreen-Nonce sent on the request; METHOD,
target and ts are NOT in it. _verify_proof now takes the
per-request nonce (threaded through _sign -> _request_raw ->
_request) and fails closed when X-VScreen-Proof is missing OR
mismatched on signed /v2/run replies; a missing header is allowed
only on streaming/event endpoints, which omit it by design. Never warn-and-proceed on a mismatch. Signed requests +
strict verification stay on 127.0.0.1:18765 (no Bearer switch).
The vscreen_runner.py reference already had this exact formula
(nonce + "resp") — the daemon had diverged from it. Daemon
/status now reports version "5.2.5". No APK change in this
ticket — KbService is untouched and stays strictly display 0.
v5.2.4-daemon (Option (c) fix round, 2026-12-06): the background
route failed live ("no-display", twice, two real causes — Muse 1
room 1432). Rebuilt against Neon's vscreen-contract answer
(2026-12-06, the design authority — it overrules the 14:32 ticket
on two points): the session "kbdriver-bg" is the handle (no LIST,
no display id, no "screen N" prose parse); LAUNCH_NOT_ON_TOP is
handled by look — satisfied when the desired UI is already visible
under a host package, else back out once and return the screen
state, never blind done → launch; done is called at the end of a
completed kbdriver-bg job so the turn is released. The composer is
caller-supplied only (target_text/target_n/target_xy, tap then
type as one act chain; no target → fail closed). Non-zero /v2
exits are structured control signals handled by their `next`
(look/fix_command/ask_user/retry_later/none), never blind-retried;
only socket errors, timeouts, non-JSON replies and unrecoverable
HTTP 5xx are transport errors. Home/recents keys are blocked on
the background route. Every mutating call carries a uuid
request_id (idempotency, reused on retry_later backoff). The
vscreen token loader also accepts VSCREEN_TOKEN (the key the
phone's own setup writes). Daemon /status now reports version
"5.2.4". No APK change in this ticket — KbService is untouched
and stays strictly display 0.
v5.2.3-daemon (Option (c) background router, 2026-12-06): a display
router in the daemon ONLY. Every HTTP verb accepts a `display`
target ("main" = default, "background"); main goes to KbService
exactly as before, background delegates to Agent-VScreen v1.3.0
on 127.0.0.1:18765 via its HTTP /v2 API (stdlib urllib, no shell).
v5.2.2-daemon (hardening, 2026-12-06): ContentProvider.call()
transport replaces broadcast as the daemon-to-service transport
(WRITE_SECURE_SETTINGS-gated; SET_TOKEN works on a fresh install
with no STATUS-first dependency); tokenLoad() safety net + a
deterministic startup log line in the service. Broadcast remains
only as a last-resort fallback when the provider is unavailable.
v5.2.1-daemon (AlphaCode fix, 2026-12-06): onAccessibilityEvent
restores unconditional modelDirty=true (v5.1.0 behaviour — the v5.2.0
A4 early return starved the model refresh loop EPOCH_GET depends on);
com.whatsapp added to ALLOW on the owner's word, so the anchor gate
can be proved end-to-end through the daemon.
v5.2.0-daemon (anchor ticket, 2026-12-05): Fix #4 wired live — the
daemon passes the expected chat anchor + send_resid into
SEND_VERIFIED/SEND_ARMED; operator_disarmed is a deterministic
terminal exchange status and delivery state (rev26); the /act
send_armed path closes its ARMED marker with a terminal record
(rev23 — no more dangling-arm false-positive quarantine); the
canonical arming/status vocabulary is defined once at the top.
v5.1.0-daemon (v2 build, 2026-11-12, spec
kb-driver-fixes-spec-v2-2026-11-12.md; see "Stage 8" below).
v5.0.2-daemon (2026-11-06 night, step 4 phase 1: service_up STATUS/SET_TOKEN, /shot STATUS and /status STATUS switched to the channel (fields) form - the last broadcast-only bootstrap reads; the one legitimate broadcast moment left is first-ever token present on a fresh install. Base v5.0.1 (2026-11-06 evening, KB-A/KB-K consult step 0: /epoch and /tap handlers fetch EPOCH_GET in the fields form - channel-first, same-seq broadcast fallback - instead of the legacy broadcast-only form that made every epoch read depend on rish; base v5.0 (2026-11-06, Aragon review + Claude FIX-1106): a persistent
long-poll channel replaces the per-command `am` spawn (~1.6 s
each) - the service polls /next, commands carry the same fields a
broadcast would, results return via /result; delivery is
at-least-once with service-side seq dedup (effectively-once
actuation); broadcast remains for bootstrap/wake-up/fallback.
Sends are split at the journal boundary (set_text, then
SEND_ARMED) and every send posts a write-ahead ARMED marker
(/armed) before it may click; the composite SEND_VERIFIED keeps
the same marker + owner-touch checkpoints. The touch gate is
12 s + IME-absent; QUIET_COPY posts /progress heartbeats and the
exchange aborts a stalled extraction instead of waiting blind.

v4.0 (2026-11-06, implementing the Kimi evaluation): token auth on
the loopback API and on every broadcast verb (the service enforces
token + current epoch + fresh sequence on actuating verbs);
composite SEND_VERIFIED and QUIET_COPY replace the multi-trip send
and copy paths; extraction is anchored to the sent message;
an owner-touch admission gate waits for a quiet gap before an
exchange takes the screen; /status reports a wedge state whose
vocabulary is ok / anomaly / indeterminate - never a verdict the
evidence cannot carry.
v3.5 (2026-11-06): after the clipboard read the exchange no longer
returns to the target app before finishing - validation is local,
the target is re-foregrounded only for a genuine copy retry, and
the final restore fires only when the foreground is one this job
put there (target or Termux), never over the owner's own move.
v3.4 (2026-11-06): restore the OWNER's original foreground at the end
of every exchange (v3.3 restored the target app instead and left it
in front of him); extraction is validated (optional "expect" marker,
changed-vs-last-reply, non-empty) and retried before it may return,
so a stale clipboard can no longer be reported as the new reply;
a screen guard holds the display awake during an exchange and
restores the owner's exact screen_off_timeout afterwards.

Loopback HTTP on 127.0.0.1:8773, bus pattern. POST /exchange runs a
whole job through the KB Driver accessibility service v3:

  bank gate -> on-demand service enable -> STATUS pre-checks
  (sensitive foreground aborts before anything moves) ->
  SET_TEXT -> read-back SHA-256 verify (clear + abort on mismatch)
  -> CLICK Send -> WAIT_QUIET settle -> CLICK Copy -> clipboard
  read (Termux foregrounded, per the clipboard law) -> restore
  the owner's foreground and the accessibility list byte-equal
  if this job enabled it.

Banking considerations: ~/bankmode/active aborts any exchange; a
banking/finance foreground aborts before the target is foregrounded;
banking packages are never valid targets; the accessibility list is
left exactly as found after every job, so bank mode's save set is
never disturbed.

Design: ~/workspace/claude-design-keyboard-driver-2026-11-05.md
"""
import base64
import hashlib
import hmac
import http.client
import json
import os
import re
import secrets
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOME = os.path.expanduser("~")
PORT = 8773
ALLOW = {"com.anthropic.claude", "com.termux", "com.moonshot.kimichat", "com.google.android.apps.bard",
 "com.google.android.googlequicksearchbox", "ai.qwenlm.chat.android", "com.openai.chatgpt",
 "io.bigmoeonedge.example.dev", "com.google.android.packageinstaller",
 "com.whatsapp"}  # added 2026-12-06 on the owner's word, so the anchor
# gate can be proved end-to-end through the daemon (WhatsApp sends were
# refused with "not-allowlisted" before this).

# Anchor ticket (2026-12-05, rev23/rev26): the canonical arming and
# status vocabulary shared by this daemon (:8773), the service, and
# the test-responder harness. One source of truth — the words below
# are spelled exactly as here everywhere the daemon emits or reads
# them, so the recon/quarantine pairing and the harness ReportPolicy
# read the same words. (The harness side of the alignment is the
# checker's to apply; this file aligns the daemon side.)
#   arming: "armed" — the service's write-ahead marker (/armed),
#     posted synchronously before any send click.
#   exchange terminal statuses: "sent", "aborted",
#     "operator_disarmed", "refused", "error".
#   delivery job states: "running", "held", "interrupted",
#     "operator_disarmed", "sent", "done".
#   refusal reasons: "anchor-missing", "operator-disarmed",
#     "aborted-touch", "no-send-control", "quarantine", ...
REASON_OPERATOR_DISARMED = "operator-disarmed"
STATUS_OPERATOR_DISARMED = "operator_disarmed"
REASON_ANCHOR_MISSING = "anchor-missing"
# Phone atlas (2026-11-07, phase 1 integration): the daemon reads the
# surface entry for a job package at exchange start and branches ONLY
# on its typed fields (window_pkg, extraction_allowed, patience_s) -
# per Kimi's ATLAS-1107 contract, prose notes never drive behaviour.
ATLAS_DIR = os.path.join(HOME, "phone-atlas", "surfaces")


def _atlas_entry(pkg):
    """(entry, snapshot_hash) for a job package. Lookup: the file
    <pkg>.json first, else any entry whose window_pkg == pkg, so a
    caller may address either the atlas package or its window."""
    try:
        names = sorted(os.listdir(ATLAS_DIR))
    except Exception:
        return None, ""
    fallback = (None, "")
    for fn in names:
        if not fn.endswith(".json"):
            continue
        try:
            raw = open(os.path.join(ATLAS_DIR, fn), "rb").read()
            e = json.loads(raw.decode("utf-8"))
        except Exception:
            continue
        h = hashlib.sha256(raw).hexdigest()[:12]
        if fn == pkg + ".json":
            return e, h
        if e.get("window_pkg") == pkg and fallback[0] is None:
            fallback = (e, h)
    return fallback
NEVER_SUBSTR = ("bank", "finance", "wallet", "superqi", "pay")
BANK_FLAG = os.path.join(HOME, "bankmode", "active")
SVC = "com.qebas.kbdriver/com.qebas.kbdriver.KbService"
RECEIPTS = os.path.join(HOME, "kb_driver_receipts.jsonl")

env = dict(os.environ)
env.setdefault("RISH_APPLICATION_ID", "com.termux")

_jobs = {}
_jobs_lock = threading.Lock()
_exchange_lock = threading.Lock()

# v5.0 channel state: a queue of pending commands the service
# long-polls for, the last time a poll was seen, per-job progress
# heartbeats, and ARMED markers received from the service.
_chan = {"cond": threading.Condition(), "queue": [],
         "poller_seen": 0.0}
_progress = {}
_armed = {}


def _channel_fresh():
    return time.time() - _chan["poller_seen"] < 10.0


# B.7 (2026-11-08, absorption): holder detection. A background
# thread periodically reads dumpsys accessibility + the process
# list through rish and parses WHO holds the accessibility floor:
# the bound services (vs the standing known set), crashed
# services, accessibility proxy connections, and running
# UiAutomation-class holder processes (uiautomator2 / Appium).
# /status serves the cached snapshot; it never blocks on dumpsys.
_KNOWN_A11Y = {
    "com.arlosoft.macrodroid/com.arlosoft.macrodroid.action.services.UIInteractionAccessibilityService",
    "com.arlosoft.macrodroid/com.arlosoft.macrodroid.triggers.services.MacroDroidAccessibilityServiceJellyBean",
    "com.artemis.helper/com.artemis.helper.ArtemisAccessibilityService",
    "com.catalinagroup.callrecorder.helper/com.catalinagroup.callrecorder.service.AnyCallListenerService",
    "com.qebas.kbdriver/com.qebas.kbdriver.KbService",
}
_KB_A11Y = "com.qebas.kbdriver/com.qebas.kbdriver.KbService"
_UIAUTO_PKGS = ("com.github.uiautomator",
                "io.appium.uiautomator2.server")
_HOLDER_PROC_PAT = ("com.github.uiautomator",
                    "io.appium.uiautomator2.server", "atx-agent")
_holders = {"ts": 0.0, "data": None, "error": None}


def _norm_a11y_id(raw):
    raw = raw.strip()
    if "/" not in raw:
        return raw
    pkg, cls = raw.split("/", 1)
    if cls.startswith("."):
        cls = pkg + cls
    return pkg + "/" + cls


def _parse_a11y_dump(text):
    bound = []
    for m in re.finditer(r"Service\[label=[^,\]]+,\s*id=([^\],]+)",
                         text):
        cid = _norm_a11y_id(m.group(1))
        if cid not in bound:
            bound.append(cid)
    crashed = []
    for m in re.finditer(r"Crashed services:\{([^}]*)\}", text):
        inner = m.group(1).strip()
        if inner:
            for part in inner.split(","):
                part = part.strip().strip("{}")
                if part:
                    crashed.append(_norm_a11y_id(part))
    proxy = None
    m = re.search(r"Number of proxy connections:\s*(\d+)", text)
    if m:
        proxy = int(m.group(1))
    return bound, crashed, proxy


def _holder_probe_once():
    dump = rish("dumpsys accessibility", timeout=25)
    bound, crashed, proxy = _parse_a11y_dump(dump or "")
    procs = []
    ps = rish("ps -A", timeout=20) or ""
    for line in ps.splitlines():
        for pat in _HOLDER_PROC_PAT:
            if pat in line:
                name = line.split()[-1]
                if name not in procs:
                    procs.append(name)
                break
    foreign = [b for b in bound if b not in _KNOWN_A11Y]
    uiauto = [b for b in foreign
              if b.split("/")[0] in _UIAUTO_PKGS]
    return {"kb_bound": _KB_A11Y in bound, "bound": bound,
            "foreign_bound": foreign, "uiautomation_bound": uiauto,
            "crashed": crashed, "proxy_connections": proxy,
            "holder_processes": procs}


def _holder_thread():
    while True:
        try:
            _holders["data"] = _holder_probe_once()
            _holders["error"] = None
        except Exception as e:
            _holders["error"] = str(e)[:120]
        _holders["ts"] = time.time()
        time.sleep(20)


def _holders_view():
    age = (round(time.time() - _holders["ts"], 1)
           if _holders["ts"] else None)
    d = _holders["data"]
    if d is None:
        return {"probe_age_s": age, "probe_error": _holders["error"],
                "kb_bound": None, "bound": [], "foreign_bound": [],
                "uiautomation_bound": [], "crashed": [],
                "proxy_connections": None, "holder_processes": []}
    out = dict(d)
    out["probe_age_s"] = age
    out["probe_error"] = _holders["error"]
    return out

# v4.0 (Kimi evaluation): the loopback API and the broadcast verb
# channel are authenticated with a per-install random token. The
# daemon holds it in a mode-600 file; the driver service holds its
# own copy in its private files (set via SET_TOKEN at first contact)
# and stamps every result post with it. Before v4.0 any app on the
# phone could drive this keyboard - that hole is closed.
TOKEN_FILE = os.path.join(HOME, "kb_driver_token")


def _load_token():
    try:
        with open(TOKEN_FILE, encoding="utf-8") as f:
            t = f.read().strip()
        if t:
            return t
    except Exception:
        pass
    t = secrets.token_hex(16)
    fd = os.open(TOKEN_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(t)
    return t


TOKEN = _load_token()
_seq = [int(time.time() * 1000)]
_seq_lock = threading.Lock()
_broadcast_lock = threading.Lock()
_svc_token_active = [False]


def _next_seq():
    with _seq_lock:
        _seq[0] += 1
        return _seq[0]


def _auth_ok(handler):
    return hmac.compare_digest(handler.headers.get("X-KB-Token", ""), TOKEN)


def rish(cmd, timeout=40):
    o = subprocess.run(["sh", os.path.join(HOME, "shizuku/rish"), "-c", cmd],
                       capture_output=True, text=True, timeout=timeout, env=env)
    return (o.stdout or "") + (o.stderr or "")


def sh(cmd, timeout=30):
    o = subprocess.run(cmd, shell=True, capture_output=True, text=True,
                       timeout=timeout, env=env)
    return (o.stdout or "") + (o.stderr or "")


def broadcast(action, pkg, job, extra="", seq=None):
    # Every broadcast carries the token and a fresh sequence number;
    # the service enforces both (sequence on actuating verbs).
    # Broadcasts are serialized: with multi-second delivery latency,
    # parallel sends could land out of order and trip the replay
    # guard against ourselves.
    if seq is None:
        seq = _next_seq()
    cmd = ("am broadcast -p com.qebas.kbdriver -a %s --es pkg %s --es job %s %s"
           " --es t '%s' --el seq %d"
           % (action, pkg, job, extra, TOKEN, seq))
    with _broadcast_lock:
        rish(cmd)


# Hardening (2026-12-06): ContentProvider transport. Replaces
# broadcast as the daemon-to-service transport: a direct binder
# call into the app process, gated by WRITE_SECURE_SETTINGS.
# Invoked via `content call` from the shell (rish/Shizuku), which
# holds that grant; a plain app uid does not. The token travels
# inside the JSON arg, never in code. Returns True when the
# provider accepted the command — the result still arrives via
# /result, as with the channel and broadcast, so the caller waits
# on await_job exactly as before. Returns False when the provider
# is unavailable, refused, or the output is unrecognized; the
# caller falls back to broadcast. SET_TOKEN goes through this
# path with no STATUS call first, so a fresh install provisions
# even when STATUS never replies.
PROVIDER_URI = "content://com.qebas.kbdriver.provider/cmd"


def provider_call(action, pkg, job, fields, seq):
    cmd = {"job": job, "pkg": pkg, "fields": fields}
    import shlex
    c = ("content call --uri %s --method %s --arg %s"
         % (PROVIDER_URI, action, shlex.quote(json.dumps(cmd))))
    try:
        out = rish(c, timeout=10)
    except Exception:
        return False
    # `content call` prints: Result: Bundle[{accepted=true, job=...}]
    # Accept either spacing; any error/exception dump is a refusal.
    if "accepted=true" in out or "accepted = true" in out:
        return True
    return False


def _am_extra(fields):
    import shlex
    parts = []
    for k, v in (fields or {}).items():
        if isinstance(v, bool):
            parts.append("--ez %s %s" % (k, "true" if v else "false"))
        elif isinstance(v, int):
            parts.append("--el %s %d" % (k, v))
        else:
            parts.append("--es %s %s" % (k, shlex.quote(str(v))))
    return " ".join(parts)


def await_job(job, timeout=8.0):
    with _jobs_lock:
        ev = _jobs.setdefault(job, {"event": threading.Event(), "result": None})
    if ev["event"].wait(timeout):
        return ev["result"]
    return None


def await_job_stall(job, timeout, stall_after=15.0, stall_gap=12.0):
    """Like await_job, but a long verb that stops posting progress
    heartbeats is declared stalled instead of waited out blind
    (Claude FIX-1106 Q3: two missed beats = UNKNOWN)."""
    with _jobs_lock:
        ev = _jobs.setdefault(job, {"event": threading.Event(), "result": None})
    t0 = time.time()
    while time.time() - t0 < timeout:
        if ev["event"].wait(1.0):
            return ev["result"]
        el = time.time() - t0
        last = _progress.get(job, t0)
        if el > stall_after and time.time() - last > stall_gap:
            return {"ok": False, "reason": "progress-stalled",
                    "synthetic": True}
    return None


def new_job(prefix):
    return "%s-%d" % (prefix, int(time.time() * 1000))


def call(action, pkg, fields=None, timeout=8.0, extra="", job=None,
         stall_watch=False):
    """Dispatch one verb. With `fields` (the v5.0 form) the command
    goes over the persistent channel when the service's poller is
    fresh - no `am` spawn - and falls back to the ContentProvider
    transport (WRITE_SECURE_SETTINGS-gated, `content call` from the
    shell) when the poller never picks it up, or when no poller is
    live; broadcast is the last resort if the provider is
    unavailable. The legacy string-`extra` form is provider-first
    too and remains for bootstrap paths (STATUS / SET_TOKEN /
    EPOCH_BUMP). A command that was picked up but whose result never
    arrives is NOT re-issued: its outcome is unknown, not absent."""
    job = job or new_job(action.rsplit(".", 1)[-1].lower())
    if fields is None:
        # Bootstrap form: no field dict. SET_TOKEN and STATUS go
        # through the provider (no STATUS-first dependency);
        # broadcast only if the provider refuses.
        seq = _next_seq()
        flds = {"t": TOKEN, "seq": seq}
        if provider_call(action, pkg, job, flds, seq):
            return await_job(job, timeout)
        broadcast(action, pkg, job, extra)
        return await_job(job, timeout)
    seq = _next_seq()
    flds = dict(fields)
    flds["t"] = TOKEN
    flds["seq"] = seq
    # The broadcast path carries pkg + job as extras; the channel
    # must too - handle() reads them from the intent, and a result
    # posted with job=null is dropped by the /result correlator.
    flds["pkg"] = pkg
    flds["job"] = job
    awaiter = (lambda: await_job_stall(job, timeout)) if stall_watch \
        else (lambda: await_job(job, timeout))
    if _channel_fresh():
        cmd = {"job": job, "action": action, "pkg": pkg, "fields": flds}
        with _chan["cond"]:
            _chan["queue"].append(cmd)
            _chan["cond"].notify_all()
        # Pickup grace: if the poller dies before taking it, the
        # command is provably unexecuted - provider (then broadcast)
        # may take over.
        deadline = time.time() + 3.0
        picked = False
        while time.time() < deadline:
            with _chan["cond"]:
                if cmd not in _chan["queue"]:
                    picked = True
                    break
            r = await_job(job, 0.2)
            if r is not None:
                return r
        if not picked:
            with _chan["cond"]:
                if cmd in _chan["queue"]:
                    _chan["queue"].remove(cmd)
                else:
                    picked = True
        if not picked:
            if not provider_call(action, pkg, job, flds, seq):
                broadcast(action, pkg, job, _am_extra(fields), seq=seq)
    else:
        # No live poller: provider first, broadcast as fallback.
        if not provider_call(action, pkg, job, flds, seq):
            broadcast(action, pkg, job, _am_extra(fields), seq=seq)
    return awaiter()


def call_text(action, pkg, text, timeout=8.0, fields=None, job=None,
              stall_watch=False):
    f = {"b64": base64.b64encode(text.encode("utf-8")).decode()}
    if fields:
        f.update(fields)
    return call(action, pkg, f, timeout, job=job,
                stall_watch=stall_watch)


# ---- Option (c) daemon router (2026-12-06, v5.2.4-daemon) ----
# A display router in the daemon. Every HTTP verb accepts a
# `display` target ("main" = default, "background"). Main goes to
# KbService exactly as today — no behaviour change. Background
# delegates to Agent-VScreen v1.3.0 on 127.0.0.1:18765 (HTTP /v2
# API, stdlib urllib only — no shell, no CLI fork, no rish).
#
# Hard guardrails (Neon, 2026-12-05):
# - com.qebas.kbdriver (KbService) is NOT touched by this section
#   in any way — no APK change in this ticket. KbService stays
#   strictly display 0.
# - No background route switches the default input method or
#   broadcasts the ADB input base64 action — ever. Background typing
#   is node-targeted
#   ACTION_SET_TEXT only (vscreen's `type` prefers ACTION_SET_TEXT
#   and this section makes ZERO rish/sh calls, so no shell input
#   path exists at all on the background route).
# - epoch_live, ReportPolicy quarantine state and WhatsApp send
#   locks are NOT shared: the background route has its own state
#   (_bg, _bg_xchg), no epoch (background has none), never reads
#   or writes _recon, and serialises on _bg_lock only.
# - Agent-VScreen stays v1.3.0 (never 2.0.3-beta1).
# - Anchor/send_resid, rev23/rev26, A4 modelDirty, the
#   ContentProvider transport and tokenLoad behaviour are untouched.
# - The vscreen token is read at runtime only (env AVS_TOKEN or
#   VSCREEN_TOKEN, else ~/.config/agent-vscreen/env), held in memory
#   only for the call, and NEVER written to disk, a receipt, a log
#   or an error string. The signing scheme never sends the token on
#   the wire (only the derived key id + signature).
#
# LIVE 1.3.0 facts (Muse 1 room 1432 + Neon's vscreen-contract
# answer, 2026-12-06 — the contract governs; the v5.2.3
# assumptions it replaces are struck through in BUILDNOTES):
# - There is NO LIST verb in 1.3.0 (a LIST call returns
#   UNKNOWN_COMMAND, exit 2). The router never sends LIST. There is
#   NO display-id field in any real reply; the session
#   ("kbdriver-bg") is the handle the /v2 API is scoped by, and one
#   virtual display belongs to one session at a time. A screen id
#   appears ONLY in prose ("The top of screen N is ...") and is
#   NEVER parsed or routed on — the session plus screen.generation
#   are the only handles.
# - LAUNCH is NOT unconditional: launching an app that is not on
#   top returns LAUNCH_NOT_ON_TOP (exit 1, next "look"). NEVER blind
#   done → launch. On LAUNCH_NOT_ON_TOP, look and inspect
#   screen.app/activity/elements: if the desired UI is already
#   visible under a host package (Bard inside
#   com.google.android.googlequicksearchbox), launch is SATISFIED —
#   retrying it loops forever. If a genuinely different app blocks
#   the display, back out once (key back) and re-look; if still
#   blocked, return the screen state to the caller (never
#   force-stop another session's app). done (or release) is called
#   at the END of a completed kbdriver-bg job so the turn is freed
#   for Muse's default / vscreen-drive sessions.
# - Live elements carry exactly {box, n, source, text, x, y} — NO
#   focus/editable flag. The composer is therefore always named by
#   the caller (target_text / target_n / target_xy) and typed as a
#   two-step act chain (tap <target>; type <text>); no target →
#   fail closed with a look-first hint. Never guess from source,
#   box, or bottom-of-screen heuristics.
# - Exits are handled by `next` (live code table): look → return
#   the structured reply (or one read-only look), never blind-retry;
#   fix_command → terminal client error (surface code + text);
#   ask_user → terminal pause, return directly; retry_later →
#   bounded backoff-retry with the SAME request_id; none → return
#   directly. Only socket errors, timeouts, non-JSON replies and
#   unrecoverable HTTP 5xx are transport errors. Steps and
#   stopped_at are surfaced verbatim on non-atomic act chains.
#   "text" is never used for control flow — only the structured
#   keys (ok, exit, code, next, steps, stopped_at, screen, notes,
#   meanwhile, done).
# - Home and recents keys are BLOCKED on the background route (they
#   act on the main display). The `scroll` spelling is
#   "scroll up|down|left|right [#N | x y]" (direction only; px NOT
#   forwarded); close is `stop <package>` (never --force); the
#   `home` key has no verified spelling and is refused. Screenshots
#   come from screen.image (GET /v2/shot/<name>); /v2/events is
#   never called inline during a synchronous /act. Background
#   requests serialise on _bg_lock (an RLock, separate from the
#   :8773 main-display locks); one vscreen connection at a time.
class _VScreenError(RuntimeError):
    pass


_VSCREEN_BASE = "http://127.0.0.1:18765"
_VSCREEN_SESSION = "kbdriver-bg"
_VSCREEN_ENV_FILE = os.path.join(HOME, ".config", "agent-vscreen", "env")
# Next-value handling follows the LIVE v1.3.0 code table (Neon
# answer, 2026-12-06 — vs-table-help-codes.json): look /
# fix_command / ask_user / retry_later / none. The old
# /v2/codes sets (read 14 Nov 2026) are superseded and deleted;
# _request implements the table, it does not hardcode code lists.


def _vscreen_token():
    """Read the Agent-VScreen token at runtime only. Precedence
    (fix v5.2.4 — finding 5): env AVS_TOKEN, env VSCREEN_TOKEN,
    then ~/.config/agent-vscreen/env — VSCREEN_TOKEN first (the key
    the phone's own setup writes and maintains across reconnects;
    see vscreen-cli.sh line 120, which regenerates that file on
    connect), then AVS_TOKEN (Muse 1's duplicate, wiped on
    reconnect), then a bare avs_... line. Returns the token string
    or None. The token is never written anywhere and never logged."""
    for var in ("AVS_TOKEN", "VSCREEN_TOKEN"):
        t = os.environ.get(var, "")
        if t and t.strip():
            return t.strip()
    try:
        with open(_VSCREEN_ENV_FILE, encoding="utf-8") as f:
            lines = f.readlines()
    except Exception:
        return None
    for want in ("VSCREEN_TOKEN", "AVS_TOKEN"):
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" in line:
                k, _, v = line.partition("=")
                if k.strip() == want and v.strip():
                    return v.strip().strip('"').strip("'")
    for line in lines:
        line = line.strip()
        if line.startswith("avs_"):
            return line
    return None


class _VScreenClient(object):
    """Minimal Agent-VScreen /v2 HTTP client (stdlib urllib only),
    adapted from the verified reference implementation
    (~/workspace/vscreen-runner-adapted/vscreen_runner.py,
    AgentVScreenClient — read against the phone's own /v2/help and
    the vscreen CLI script, 14 Nov 2026).
    Auth is HMAC-style sha256 signing: K = sha256hex(secret);
    sig = sha256hex(K + "\\n" + time + "\\n" + nonce + "\\n" +
    METHOD + "\\n" + target + "\\n" + sha256hex(body) + "\\n" + K).
    The raw token is never sent on the wire and never stored — only
    the key id and the derived key K are kept. The request body is
    command argv one argument per line, hex-encoded (empty argument
    = "00"), Content-Type application/x-vscreen-hex.
    Session is fixed to "kbdriver-bg" so the router's requests are
    identifiable in vscreen's logs and do not collide with the
    vscreen_job runner's "default" session."""

    def __init__(self, token, base_url=_VSCREEN_BASE,
                 session=_VSCREEN_SESSION):
        self._base_url = base_url.rstrip("/")
        self._session = session
        tok = token.strip()
        # Token format avs_<kid>_<secret>; legacy tokens (no kid)
        # use kid "main" and the whole token as the secret.
        parts = tok.split("_")
        if len(parts) >= 3 and parts[0] == "avs":
            self._kid = parts[1]
            secret = "_".join(parts[2:])
        else:
            self._kid = "main"
            secret = tok
        # Only the derived key is kept; the raw secret is discarded
        # as soon as K is computed.
        self._k = hashlib.sha256(secret.encode("utf-8")).hexdigest()
        secret = None

    @staticmethod
    def _sha256_hex(data):
        if isinstance(data, str):
            data = data.encode("utf-8")
        return hashlib.sha256(data).hexdigest()

    @staticmethod
    def _hex_args(argv):
        """One argument per line, hex-encoded; an empty argument is
        the literal "00". A trailing newline follows the last line.
        The caller must never pass the token here."""
        if not argv:
            return b""
        lines = [(a.encode("utf-8").hex() if a else "00")
                 for a in argv]
        return ("\n".join(lines) + "\n").encode("utf-8")

    def _sign(self, method, target, body):
        """Build the X-VScreen-* signing headers. Returns
        (headers, nonce) — the nonce is the exact X-VScreen-Nonce
        sent, and _verify_proof needs that same string."""
        ts = str(int(time.time()))
        nonce = secrets.token_hex(8)
        parts = [self._k, ts, nonce, method, target,
                 self._sha256_hex(body), self._k]
        sig = self._sha256_hex("\n".join(parts))
        return ({"X-VScreen-Key": self._kid,
                 "X-VScreen-Time": ts,
                 "X-VScreen-Nonce": nonce,
                 "X-VScreen-Sign": sig}, nonce)

    def _verify_proof(self, response, nonce, raw, target=""):
        """Verify the reply's X-VScreen-Proof (API.md Section 7.2,
        Neon answer 2026-12-06, oracle-tested live, MATCH: True):
        expect = sha256_hex(K + "\\n" + nonce + "\\n" + "resp" +
        "\\n" + sha256_hex(raw) + "\\n" + K), compared via
        hmac.compare_digest. K is the same sha256_hex(secret) as
        _sign; nonce is the exact X-VScreen-Nonce sent on the
        request; "resp" is a literal ASCII string. METHOD, target
        and ts are NOT in it — v5.2.4 hashed method + target and
        every proof-bearing reply failed ("bad-proof"). Signed
        /v2/run replies fail closed when the header is missing OR
        mismatched; a missing header is allowed only on
        streaming/event endpoints, which omit it by design.
        Never warn-and-proceed on a mismatch."""
        proof = response.headers.get("X-VScreen-Proof")
        if not proof:
            if target.startswith("/v2/events"):
                return
            raise _VScreenError("bad-proof")
        expect = self._sha256_hex("\n".join(
            [self._k, nonce, "resp", self._sha256_hex(raw), self._k]))
        if not hmac.compare_digest(proof, expect):
            raise _VScreenError("bad-proof")

    def _request_raw(self, method, target, body=b"", timeout=30.0):
        """One signed HTTP request. Returns (status, headers, raw,
        nonce) — nonce is the exact X-VScreen-Nonce sent, for
        _verify_proof. Raises _VScreenError on connection failure
        or HTTP != 200. Feature B: the transport is http.client
        (not urllib) so the live connection is reachable — it is
        registered in the background cancel handle while the read
        is in flight, and /abort shuts its socket down to wake a
        blocked read at once. A read that fails while an abort is
        requested raises _AbortError, never a transport error."""
        headers, nonce = self._sign(method, target, body)
        if method == "POST":
            headers["Content-Type"] = "application/x-vscreen-hex"
            headers["Accept"] = "application/json"
        parsed = urllib.parse.urlparse(self._base_url)
        conn = http.client.HTTPConnection(
            parsed.hostname, parsed.port or 80, timeout=timeout)
        _bg_register_conn(conn)
        try:
            conn.request(method, target,
                         body=body if method == "POST" else None,
                         headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            status = resp.status
            resp_headers = dict(resp.getheaders())
        except (OSError, http.client.HTTPException):
            if _bg_aborted():
                raise _AbortError("aborted")
            raise _VScreenError("vscreen-unreachable")
        finally:
            _bg_clear_conn(conn)
            try:
                conn.close()
            except Exception:
                pass
        if status == 503:
            raise _VScreenError("http-503")
        if status != 200:
            raise _VScreenError("http-%s" % status)
        return status, resp_headers, raw, nonce

    def _request(self, method, target, argv, timeout=30.0):
        """Run one command and return the parsed JSON dict (or
        {"ok": True} when the body is empty). Neon contract
        (2026-12-06): HTTP 200 with ANY exit value is a normal
        structured control signal — it is returned as-is, never
        raised. Only socket errors, timeouts, non-JSON replies and
        unrecoverable HTTP 5xx are transport errors
        (_VScreenError). next == "retry_later" (BUSY, QUEUE_TIMEOUT,
        NO_FRAME, TASK_RUNNING, RATE_LIMITED, SERVER_BUSY,
        REQUEST_TIMEOUT) is retried with the SAME request_id
        (the target is unchanged across attempts, so the rid is
        reused) — bounded to 3 retries, backoff 1s/2s/4s, or the
        reply's frees_in_s when it reports one (capped at 10s);
        after the bound the last reply is returned, not raised.
        HTTP 503 SERVER_BUSY is retried the same way (bounded);
        other HTTP 5xx and all 4xx raise at once. A non-JSON body
        raises "bad-json". "text" is never read for control flow."""
        body = self._hex_args(argv)
        last_data = None
        for attempt in range(4):
            # Feature B: an abort requested between attempts (e.g.
            # during a retry_later backoff) ends the chain as
            # aborted instead of re-issuing the request. The turn
            # release itself (["done"] / ["release"]) is exempt —
            # an aborted job's unwind must always free the turn.
            if _bg_aborted() and argv not in (["done"], ["release"]):
                raise _AbortError("aborted")
            try:
                status, headers, raw, nonce = self._request_raw(
                    method, target, body, timeout)
            except _VScreenError as e:
                if str(e) == "http-503" and attempt < 3:
                    time.sleep(1.0 * (2 ** attempt))
                    continue
                raise
            if status != 200:
                raise _VScreenError("http-%s" % status)
            self._verify_proof(_FakeResp(headers), nonce, raw, target)
            if not raw:
                return {"ok": True}
            try:
                data = json.loads(raw.decode("utf-8"))
            except Exception:
                raise _VScreenError("bad-json")
            if not isinstance(data, dict):
                raise _VScreenError("bad-json")
            last_data = data
            if data.get("next") == "retry_later" and attempt < 3:
                wait = data.get("frees_in_s")
                if isinstance(wait, (int, float)) and wait > 0:
                    time.sleep(min(wait, 10.0))
                else:
                    time.sleep(1.0 * (2 ** attempt))
                continue
            return data
        return last_data if last_data is not None else {"ok": True}

    def run_command(self, argv, timeout=30.0):
        """POST /v2/run with the argv; returns the parsed result.
        A coded non-zero exit is returned as a dict (see _request),
        never raised. Every mutating call carries a uuid request_id
        (idempotency — re-sending the same id within 10 minutes
        executes at most once); a retry_later retry reuses this
        call's id because _request retries with the same target."""
        rid = uuid.uuid4().hex
        target = "/v2/run?format=json&session=%s&request_id=%s" % (
            self._session, rid)
        return self._request("POST", target, argv, timeout=timeout)

    def ping(self, timeout=5.0):
        """GET /v2/ping — public preflight, no signing. Any HTTP
        status counts as answered; False only on connection failure."""
        try:
            req = urllib.request.Request(self._base_url + "/v2/ping",
                                         method="GET")
            resp = urllib.request.urlopen(req, timeout=timeout)
            try:
                return resp.status < 500
            finally:
                try:
                    resp.close()
                except Exception:
                    pass
        except Exception:
            return False

    def launch(self, pkg, timeout=30.0):
        """Launch an app on the virtual display (creates the display
        automatically when there is none). Returns the parsed result
        — a coded failure (e.g. LAUNCH_NOT_ON_TOP, next "look") is
        returned as a dict, never raised; the caller branches on
        its "code"/"next" (see _bg_ensure_app)."""
        return self.run_command(["launch", pkg], timeout=timeout)

    def act(self, steps, timeout=30.0):
        return self.run_command(["act", steps], timeout=timeout)

    def look(self, timeout=30.0):
        """act with no steps = look at the current screen."""
        return self.run_command(["act"], timeout=timeout)

    def done(self, timeout=10.0):
        return self.run_command(["done"], timeout=timeout)

    def release(self, timeout=10.0):
        return self.run_command(["release"], timeout=timeout)

    def shot(self, name="kbdriver-bg", timeout=15.0):
        """GET /v2/shot/<name>. Returns the raw response bytes
        (PNG or JPEG — live shots are JPEG, see the look fixture).
        Signed like /v2/run; the reply's X-VScreen-Proof is
        verified with the SAME API.md 7.2 formula as _verify_proof
        (v5.2.6 shot-proof fix — the live probe of 2026-12-06
        shows the server attaches the proof to signed shot
        replies, so a missing proof fails closed here, as on
        signed /v2/run; a mismatched proof fails closed too).
        The nonce is threaded from _request_raw's 4-tuple return.
        The magic is checked by the caller (_bg_shot)."""
        target = "/v2/shot/%s" % name
        _status, headers, raw, nonce = self._request_raw(
            "GET", target, b"", timeout)
        self._verify_proof(_FakeResp(headers), nonce, raw, target)
        return raw

    @staticmethod
    def _normalize_element(el):
        """Normalise one screen element into {n, text, x, y, box,
        raw}. Live 1.3.0 elements carry exactly {box, n, source,
        text, x, y} — there is NO focus/editable flag, so none is
        synthesised. Number/text/coordinates accept the reference
        runner's alternate spellings; box is passed through as-is
        (and kept in raw)."""
        if not isinstance(el, dict):
            return None
        n = el.get("n", el.get("num", el.get("id", el.get("index"))))
        try:
            n = int(n) if n is not None else None
        except (TypeError, ValueError):
            n = None
        text = el.get("text", el.get("label", el.get("desc",
                       el.get("content", el.get("value", "")))))
        if text is None:
            text = ""
        x = el.get("x", el.get("cx", el.get("center_x",
               el.get("centerX"))))
        y = el.get("y", el.get("cy", el.get("center_y",
               el.get("centerY"))))
        try:
            x = int(x) if x is not None else None
        except (TypeError, ValueError):
            x = None
        try:
            y = int(y) if y is not None else None
        except (TypeError, ValueError):
            y = None
        return {"n": n, "text": str(text), "x": x, "y": y,
                "box": el.get("box"), "raw": el}

    def get_elements(self, data=None, timeout=30.0):
        """Elements of the last look, top-to-bottom. Pass a look
        result or omit it to do a fresh look."""
        if data is None:
            data = self.look(timeout=timeout)
        if isinstance(data, dict):
            els = data.get("screen", {}).get("elements", []) \
                if isinstance(data.get("screen"), dict) else \
                data.get("elements", [])
        else:
            els = []
        out = []
        for el in els or []:
            norm = self._normalize_element(el)
            if norm is not None:
                out.append(norm)
        return out

    def find_element(self, desc, elements=None, timeout=30.0):
        """Find an element by desc: exact text match first, then a
        substring match. Returns the normalised element or None."""
        if elements is None:
            elements = self.get_elements(timeout=timeout)
        want = (desc or "").strip()
        if not want:
            return None
        for el in elements:
            if el["text"] == want:
                return el
        low = want.lower()
        for el in elements:
            if low in el["text"].lower():
                return el
        return None

    def tap_element(self, el, timeout=30.0):
        """Tap an element by #N. Returns the parsed result. Fix
        v5.2.4 (Neon): on STALE_ELEMENT there is NO coordinate
        fallback — #N is safer than raw coordinates precisely
        because a stale #N fails instead of tapping the wrong
        control. The caller must look again and use the new
        numbers. A coded failure raises _VScreenError("tap:<code>")
        with the reply attached as exc.vscreen (steps/stopped_at
        for the caller to surface verbatim)."""
        if el.get("n") is not None:
            try:
                r = self.act("tap #%d" % el["n"], timeout=timeout)
            except _VScreenError as e:
                if "STALE_ELEMENT" not in str(e):
                    raise
                err = _VScreenError("tap:STALE_ELEMENT")
                err.vscreen = None
                raise err
            code = _vscreen_fail_code(r)
            if code is None:
                return r
            err = _VScreenError("tap:%s" % code)
            err.vscreen = r
            raise err
        if el.get("x") is not None and el.get("y") is not None:
            return self.act("tap %d %d" % (el["x"], el["y"]),
                            timeout=timeout)
        raise _VScreenError("no-tap-target")


def _vscreen_fail_code(data):
    """Failure code of a coded /v2 reply, or None when the reply
    counts as ok. A reply counts as failed ONLY when it carries
    "ok": false; a missing "ok" (older replies) counts as ok.
    Used by the background route to branch on codes (e.g.
    LAUNCH_NOT_ON_TOP) instead of treating them as transport
    errors."""
    if isinstance(data, dict) and data.get("ok") is False:
        code = data.get("code")
        return code if isinstance(code, str) and code else "failed"
    return None


def _vscreen_chain_info(data):
    """Structured failure detail from a coded /v2 reply, for the
    caller to surface verbatim (Neon: non-atomic act chains surface
    steps and stopped_at so the caller knows which steps already
    executed). Only keys the reply actually carries are included.
    "detail" is the reply's message (or text) truncated — surfaced
    for humans, never used for control flow."""
    info = {}
    if not isinstance(data, dict):
        return info
    code = data.get("code")
    if isinstance(code, str) and code:
        info["code"] = code
    if "steps" in data:
        info["steps"] = data.get("steps")
    if "stopped_at" in data:
        info["stopped_at"] = data.get("stopped_at")
    detail = data.get("message")
    if not isinstance(detail, str) or not detail:
        detail = data.get("text")
    if isinstance(detail, str) and detail:
        info["detail"] = detail[:200]
    return info


def _vscreen_exc_info(exc):
    """Chain info from a _VScreenError raised by tap_element (the
    reply is attached as exc.vscreen), or {} when there is none."""
    data = getattr(exc, "vscreen", None)
    return _vscreen_chain_info(data) if data is not None else {}


class _FakeResp(object):
    """Minimal response object carrying headers, for the client's
    proof/exit-code helpers (urlopen objects are not re-usable
    after read())."""

    def __init__(self, headers):
        self.headers = headers


def _bg_client():
    """A fresh _VScreenClient for one background call, or None when
    no vscreen token is available. The token is read fresh on every
    call so a re-copied token is picked up without a daemon restart;
    it lives only in this call's locals and is never logged."""
    tok = _vscreen_token()
    if not tok:
        return None
    return _VScreenClient(tok)


# ---- Background state (separate — the guardrail) ----
# _bg holds ONLY background-route state. It never touches _recon,
# _status_cache["epoch"], _xchg or any WhatsApp send lock. No epoch
# lives here at all (background has none). Background receipts use
# kind prefix BG_ with text_hash (not sha256) so recon/quarantine
# scans never pick them up. "blocked" records the screen state the
# last LAUNCH_NOT_ON_TOP left behind (app/activity/elements), for
# the caller and /status — it is never routed on.
_bg = {"seq": 0,
       "last_digest_hash": None, "last_digest_ts": 0.0,
       "pkg": None, "jobs": {}, "ping": None, "ping_ts": 0.0,
       "blocked": None, "blocked_ts": 0.0}
# One queue/lock for ALL kbdriver-bg requests (Neon: separate from
# the :8773 main-display locks). An RLock so a background entry
# point that already holds it (bg_exchange) can call helpers that
# take it again. One vscreen connection at a time — far under the
# server's cap of 24.
_bg_lock = threading.RLock()
_bg_xchg = {"job": None, "done": False, "result": None,
            "started": 0.0, "pkg": None, "text": "", "before": "",
            "verdict": None}
# Host packages a target app is known to run inside (live evidence
# + Neon): Gemini/Bard runs inside the Google app, so a launch of
# com.google.android.apps.bard that finds
# com.google.android.googlequicksearchbox on top is SATISFIED, not
# blocked. Anything else on top is a genuinely different app.
_BG_HOST_PKGS = {
    "com.google.android.apps.bard": {
        "com.google.android.googlequicksearchbox"},
}


# ---- Feature B (/abort, 2026-12-07) — Neon answer governs ----
# POST /abort cancels an in-flight mutating job on one display.
# Design (Neon, kbdriver-feature-b-2026-12-07/):
#  * Atomic commit boundary: the ARMED->click handoff in send_armed
#    is irrevocable. The commit flag flips BEFORE the SEND broadcast
#    leaves the daemon, under _abort_lock — /abort can never report
#    "aborted" on a broadcast that already left the process.
#  * Never kill rish once the broadcast is enqueued (it cannot recall
#    an ActivityManager broadcast and only blinds the daemon into
#    UNKNOWN_ACTION). Never auto-clear the composer on abort (extra
#    main-display UI actions violate the non-intrusive rule; a left
#    draft is safe because send_armed refuses mismatched sends).
#  * Background cancellation closes the vscreen socket: the daemon's
#    blocked read wakes at once (shutdown(), not close() — close()
#    alone does not interrupt a blocked recv on Linux). The
#    connection object is registered in the handle by _request_raw
#    so /abort can reach it without taking _bg_lock.
#  * _abort_lock is a LEAF lock: it guards only the cancel handles,
#    is never held across a network call, and is never acquired
#    while holding _exchange_lock or _bg_lock in the other order
#    (exchange() holds _exchange_lock, then takes _abort_lock
#    briefly; background paths hold _bg_lock, then take _abort_lock
#    briefly; /abort takes _abort_lock alone). No lock-order
#    inversion, no deadlock. /abort therefore answers even while a
#    slow job holds either display lock.
#  * 409 busy applies ONLY to overlapping mutating /act calls on the
#    background display (non-blocking _bg_lock acquire). Read-only
#    endpoints (/status, /epoch, /digest, /abort) never 409; the
#    main /act path has no daemon-side busy slot (single service
#    verbs, serialised by the service channel), so no 409 there.
#  * The turn release (done) is exempt from the abort: _request
#    never raises _AbortError for a ["done"] / ["release"] call,
#    so an aborted job's unwind always frees the turn — unless the
#    abort asked release_turn=false (hold_turn), in which case the
#    caller inspects the partial chain first and the next job's
#    release frees it. /abort waits, bounded (5 s), for the job
#    thread to unwind before reporting turn_released; it never
#    hangs. Main-display /abort returns at once (the commit
#    guarantee holds regardless; the terminal receipt lands when
#    the job unwinds at its next check point).
#  * In-flight state for aborts is the live handle only — never
#    ~/kb_driver_receipts.jsonl (epilogues only).
class _AbortError(Exception):
    """Raised inside a background job when /abort cancels it. It is
    NOT a _VScreenError, so the existing transport-error handlers
    never swallow it; the entry points convert it to the aborted
    reply."""


_abort_lock = threading.Lock()
_main_handle = None
_bg_handle = None


def _abort_new_handle(display, act_id=None):
    if act_id is None:
        act_id = "%s-%d-%s" % (
            display, int(time.time() * 1000), secrets.token_hex(3))
    return {"display": display, "act_id": str(act_id),
            "cancel": threading.Event(),
            "finished": threading.Event(),
            "committed": False, "conn": None,
            "hold_turn": False,
            "turn_released": None, "release_reason": None}


def _abort_register(display, act_id=None):
    """Register the in-flight cancel handle for one display. The
    caller holds _exchange_lock (main) or _bg_lock (background)
    while registering, so /abort's nothing-running check cannot
    race a job starting."""
    global _main_handle, _bg_handle
    handle = _abort_new_handle(display, act_id)
    with _abort_lock:
        if display == "main":
            _main_handle = handle
        else:
            _bg_handle = handle
    return handle


def _abort_unregister(display, handle):
    """Detach the handle and mark the job finished. Called in the
    entry point's finally, AFTER the job's own turn release, so
    /abort's bounded wait sees the release outcome."""
    global _main_handle, _bg_handle
    with _abort_lock:
        cur = _main_handle if display == "main" else _bg_handle
        if cur is handle:
            if display == "main":
                _main_handle = None
            else:
                _bg_handle = None
    handle["finished"].set()


def _abort_current_act_id(display):
    with _abort_lock:
        handle = _main_handle if display == "main" else _bg_handle
        return handle["act_id"] if handle is not None else None


def _main_abort_requested():
    """True when an abort was requested for the current main send
    (checked at safe points before the commit boundary)."""
    with _abort_lock:
        return bool(_main_handle is not None
                    and _main_handle["cancel"].is_set())


def _main_commit_check():
    """Atomic pre-broadcast gate for a main-display send. Under
    _abort_lock: if an abort was requested, return False (the
    caller must NOT broadcast); otherwise flip committed=True and
    return True. The flip happens BEFORE the SEND broadcast leaves
    the daemon, so /abort can never report aborted on a send that
    already left."""
    with _abort_lock:
        if _main_handle is not None \
                and _main_handle["cancel"].is_set():
            return False
        if _main_handle is not None:
            _main_handle["committed"] = True
        return True


def _bg_aborted():
    """True when an abort was requested for the current background
    job. Read by the vscreen transport so a blocked request fails
    as aborted instead of retrying or hanging."""
    with _abort_lock:
        return bool(_bg_handle is not None
                    and _bg_handle["cancel"].is_set())


def _bg_register_conn(conn):
    """Hand the live vscreen connection to the cancel handle so
    /abort can shut its socket down. No-op when no background job
    is registered (e.g. a release issued after the job detached)."""
    with _abort_lock:
        if _bg_handle is not None:
            _bg_handle["conn"] = conn


def _bg_clear_conn(conn):
    with _abort_lock:
        if _bg_handle is not None \
                and _bg_handle.get("conn") is conn:
            _bg_handle["conn"] = None


def _abort_request(display, act_id=None, release_turn=True):
    """POST /abort implementation. Never acquires _exchange_lock
    or _bg_lock — it only touches the cancel handle under
    _abort_lock, so it answers even while a slow job holds either
    lock. Background: shuts the vscreen socket down, then waits,
    bounded (5 s), for the job thread to unwind and release (or
    hold) the turn. Main: returns at once once the cancel event
    is set — the commit guarantee holds regardless, and the
    terminal aborted receipt lands when the job unwinds at its
    next check point."""
    with _abort_lock:
        handle = _main_handle if display == "main" else _bg_handle
        if handle is None:
            return {"status": "nothing-running", "display": display}
        if act_id is not None and str(act_id) != handle["act_id"]:
            return {"status": "act-id-mismatch", "display": display,
                    "act_id": handle["act_id"]}
        if handle["committed"]:
            return {"status": "too-late", "display": display,
                    "act_id": handle["act_id"]}
        already = handle["cancel"].is_set()
        handle["cancel"].set()
        if display == "background" and release_turn is False:
            handle["hold_turn"] = True
        conn = None if already else handle["conn"]
        finished = handle["finished"]
    if conn is not None:
        # shutdown() wakes a blocked recv; close() alone does not.
        try:
            sock = conn.sock
            if sock is not None:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
        except Exception:
            pass
        try:
            conn.close()
        except Exception:
            pass
    if display == "main":
        return {"status": "aborted", "display": display,
                "act_id": handle["act_id"], "turn_released": None}
    if not finished.wait(5.0):
        return {"status": "aborted", "display": display,
                "act_id": handle["act_id"],
                "turn_released": False, "reason": "unwind-timeout"}
    return {"status": "aborted", "display": display,
            "act_id": handle["act_id"],
            "turn_released": handle["turn_released"],
            "release_reason": handle["release_reason"]}


def _display_of(data):
    """Display target for a verb: "main" (default) or "background".
    Accepts a POST body dict or a GET query dict (parse_qs lists)."""
    d = "main"
    if isinstance(data, dict):
        d = data.get("display", "main")
        if isinstance(d, list):
            d = d[0] if d else "main"
    if d is None:
        return "main"
    return str(d).strip().lower()


def _bg_ensure_app(client, pkg):
    """Make sure pkg's UI is on top of the virtual display for this
    session, creating the display by launching when needed. The
    session ("kbdriver-bg") is the handle — there is NO display id
    in 1.3.0 and NO LIST verb, so nothing here resolves an id.
    Look first: when the top app (screen.app, a live-verified
    structured field) is already pkg, no launch is needed.
    Otherwise launch; on LAUNCH_NOT_ON_TOP (next "look") look and
    inspect screen.app/activity/elements:
    - screen.app == pkg, or a known host of pkg (see
      _BG_HOST_PKGS — Bard inside the Google app): launch is
      SATISFIED. Retrying launch would loop forever.
    - a genuinely different app blocks the display: back out once
      (key back), re-look; if the desired UI is now visible,
      satisfied; otherwise the screen state is recorded in
      _bg["blocked"] and the call fails with "launch-blocked:<app>"
      so the caller can decide. NEVER blind done → launch, and
      never force-stop another session's app.
    Returns (True, None) or (False, reason)."""
    try:
        data = client.look()
    except _VScreenError:
        data = None
    if isinstance(data, dict) and data.get("ok") is not False:
        screen = data.get("screen")
        app = screen.get("app") if isinstance(screen, dict) else None
        if app == pkg or app in _BG_HOST_PKGS.get(pkg, ()):
            return True, None
    try:
        r = client.launch(pkg)
    except _VScreenError as e:
        return False, str(e)
    code = _vscreen_fail_code(r)
    if code is None:
        return True, None
    if code != "LAUNCH_NOT_ON_TOP":
        return False, "launch:%s" % code
    # LAUNCH_NOT_ON_TOP (next "look"): inspect the screen.
    try:
        data = client.look()
    except _VScreenError:
        data = None
    app = None
    activity = None
    elements = None
    if isinstance(data, dict):
        screen = data.get("screen")
        if isinstance(screen, dict):
            app = screen.get("app")
            activity = screen.get("activity")
            elements = screen.get("elements")
    if app == pkg or app in _BG_HOST_PKGS.get(pkg, ()):
        return True, None
    # A genuinely different app is on top: back out once, re-look.
    try:
        client.act("key back")
    except _VScreenError:
        pass
    try:
        data = client.look()
    except _VScreenError:
        data = None
    if isinstance(data, dict):
        screen = data.get("screen")
        if isinstance(screen, dict):
            app = screen.get("app")
            activity = screen.get("activity")
            elements = screen.get("elements")
    if app == pkg or app in _BG_HOST_PKGS.get(pkg, ()):
        return True, None
    _bg["blocked"] = {"app": app, "activity": activity,
                      "elements": elements, "pkg": pkg}
    _bg["blocked_ts"] = time.time()
    return False, "launch-blocked:%s" % (app or "unknown")


def _bg_elements_text(elements):
    """Screen text top-to-bottom (elements are already in reading
    order), one line per element."""
    return "\n".join(e["text"] for e in elements if e.get("text"))


def _bg_launch(pkg):
    """Ping vscreen, then make sure pkg is on top of the virtual
    display for this session. Returns (client, None) or (None,
    reason). The ping result is cached in _bg (read by /status) —
    no refresher, no /status blocking. No display id is recorded
    anywhere — the session is the handle."""
    client = _bg_client()
    if client is None:
        return None, "vscreen-token-missing"
    ok = client.ping()
    _bg["ping"] = ok
    _bg["ping_ts"] = time.time()
    if not ok:
        return None, "vscreen-unreachable"
    good, err = _bg_ensure_app(client, pkg)
    if not good:
        return None, err
    _bg["pkg"] = pkg
    return client, None


def _bg_release_turn_report():
    """End this session's turn (done), reporting the outcome.
    Returns (released, reason). Never raises. The done call is
    exempt from the Feature B abort (see _request), so an aborted
    job's unwind always frees the turn unless the abort asked to
    hold it."""
    try:
        client = _bg_client()
        if client is None:
            return False, "no-client"
        r = client.done()
        if isinstance(r, dict) and r.get("ok"):
            return True, None
        return False, str((r or {}).get("reason") or "done-not-ok")
    except Exception as e:
        return False, "exc:%s" % e


def _bg_release_turn():
    """End this session's turn (done) so the virtual display is
    free for Muse's default / vscreen-drive sessions. Called at
    the END of a completed kbdriver-bg job (try/finally) — never
    in the middle, never before a launch. Uses a fresh client for
    the same session (the session is the handle — any client for
    "kbdriver-bg" releases that session's turn). Best-effort:
    never raises, never changes the job's result. done frees the
    turn, not the app (the page is kept). Feature B: the outcome
    is recorded on the current background cancel handle (when
    one is registered) so /abort can report turn_released
    truthfully; when the abort asked release_turn=false the
    release is skipped (hold_turn) so the caller can inspect the
    partial act chain first."""
    with _abort_lock:
        if _bg_handle is not None and _bg_handle.get("hold_turn"):
            _bg_handle["turn_released"] = False
            _bg_handle["release_reason"] = "held-by-abort"
            return
    released, reason = _bg_release_turn_report()
    with _abort_lock:
        if _bg_handle is not None:
            _bg_handle["turn_released"] = released
            _bg_handle["release_reason"] = reason


def _bg_composer_target(spec):
    """Resolve a caller-supplied composer target to a single act
    step target string (Neon: caller-supplied ONLY — target_text,
    target_n, or target_xy). Returns (target, None) or (None,
    reason). target_text is the element's text (vscreen resolves
    it: exact match first, then contains); target_n is "#N";
    target_xy is [x, y]. No target → (None,
    "composer-desc-required"). A target containing ";" or a
    newline cannot be sent in an act chain → (None, "bad-target").
    Legacy keys (target/desc) are read as target_text."""
    if not isinstance(spec, dict):
        return None, "composer-desc-required"
    n = spec.get("composer_n")
    if n is None:
        n = spec.get("target_n")
    if n is not None:
        try:
            return "#%d" % int(n), None
        except (TypeError, ValueError):
            return None, "bad-target"
    xy = spec.get("composer_xy")
    if xy is None:
        xy = spec.get("target_xy")
    if xy is not None:
        try:
            x, y = xy
            return "%d %d" % (int(x), int(y)), None
        except (TypeError, ValueError):
            return None, "bad-target"
    text = spec.get("composer_desc")
    if text is None:
        text = spec.get("target_text")
    if text is None:
        text = spec.get("target") or spec.get("desc")
    if not text:
        return None, "composer-desc-required"
    text = str(text)
    if ";" in text or "\n" in text:
        return None, "bad-target"
    return text, None


def _bg_tap(pkg, desc, max_ms=15000):
    """Tap an element by desc (exact, then contains) on the virtual
    display. Mirrors the main /act tap's max_ms semantics (a poll
    loop) but through vscreen look/tap, never the service. On
    STALE_ELEMENT the poll loop continues (re-look, new numbers) —
    #N is safer than raw coordinates precisely because a stale #N
    fails instead of tapping the wrong control. The turn is
    released (done) at the end of the job."""
    if not desc:
        return {"ok": False, "reason": "no-desc"}
    client, err = _bg_launch(pkg)
    if client is None:
        return {"ok": False, "reason": err}
    try:
        deadline = time.time() + max_ms / 1000.0
        last = "not-found"
        while True:
            try:
                els = client.get_elements()
            except _VScreenError as e:
                last = str(e)
                els = []
            el = client.find_element(desc, els) if els else None
            if el is not None:
                try:
                    client.tap_element(el)
                except _VScreenError as e:
                    if "STALE_ELEMENT" in str(e):
                        last = "stale-element"
                        if time.time() >= deadline:
                            return {"ok": False,
                                    "reason":
                                    "tap-failed:STALE_ELEMENT"}
                        time.sleep(0.5)
                        continue
                    out = {"ok": False,
                           "reason": "tap-failed:%s" % e}
                    info = _vscreen_exc_info(e)
                    if info:
                        out["vscreen"] = info
                    return out
                return {"ok": True, "display": "background",
                        "pkg": pkg, "desc": desc, "n": el.get("n")}
            if time.time() >= deadline:
                return {"ok": False, "reason": last}
            time.sleep(0.5)
        return {"ok": False, "reason": last}
    finally:
        _bg_release_turn()


def _bg_set_text(pkg, text, target=None, max_ms=15000):
    """Node-targeted ACTION_SET_TEXT on the virtual display (never
    IME). The composer MUST be named by the caller — `target` is
    the resolved step target from _bg_composer_target (text, "#N",
    or "x y"): one act chain "tap <target>; type <text>", then
    verify by a fresh look that the text is present. No target →
    fail closed ("composer-desc-required" + a look-first hint).
    Unverified -> "verify-mismatch". A refused chain (coded
    reply) is "type-failed:<code>" with steps/stopped_at surfaced
    verbatim under "vscreen". The turn is NOT released here —
    this composes into _bg_send / _bg_act, which release it."""
    if text is None or str(text) == "":
        return {"ok": False, "reason": "empty-text"}
    if ";" in text or "\n" in text:
        return {"ok": False, "reason": "bad-text"}
    if not target:
        return {"ok": False, "reason": "composer-desc-required",
                "hint": "look first, then pass composer_desc "
                        "(text), composer_n (#N) or composer_xy "
                        "([x, y])"}
    client, err = _bg_launch(pkg)
    if client is None:
        return {"ok": False, "reason": err}
    try:
        r = client.act("tap %s; type %s" % (target, text))
    except _VScreenError as e:
        return {"ok": False, "reason": "type-failed:%s" % e}
    code = _vscreen_fail_code(r)
    if code:
        out = {"ok": False, "reason": "type-failed:%s" % code}
        info = _vscreen_chain_info(r)
        if info:
            out["vscreen"] = info
        return out
    try:
        els = client.get_elements()
    except _VScreenError as e:
        return {"ok": False, "reason": str(e)}
    after = _bg_elements_text(els)
    probe = str(text).strip()[:80]
    if probe and probe not in after:
        return {"ok": False, "reason": "verify-mismatch"}
    return {"ok": True, "display": "background", "pkg": pkg,
            "chars": len(text), "verified": True}


def _bg_send(pkg, text, send_desc=None, composer_desc=None,
             composer_n=None, composer_xy=None):
    """set_text (one act chain) then tap the send control on the
    virtual display. The send control is found by label
    (send_desc, or "send"). The composer is named by the caller
    (composer_desc / composer_n / composer_xy — REQUIRED, see
    _bg_composer_target; live elements carry no focus flag).
    NO anchor check — the anchor is a KbService/display-0
    property and does not exist on the virtual display. send_resid
    is not accepted here (vscreen elements carry no resid); the
    caller passes send_desc instead. The send tap gets one
    re-look retry on STALE_ELEMENT (new numbers). The turn is NOT
    released here — this composes into _bg_act, which releases
    it."""
    target, terr = _bg_composer_target({
        "composer_desc": composer_desc, "composer_n": composer_n,
        "composer_xy": composer_xy})
    if target is None:
        out = {"ok": False, "reason": terr}
        if terr == "composer-desc-required":
            out["hint"] = "look first, then pass composer_desc " \
                          "(text), composer_n (#N) or composer_xy " \
                          "([x, y])"
        return out
    r = _bg_set_text(pkg, text, target=target)
    if not r.get("ok"):
        return r
    client, err = _bg_launch(pkg)
    if client is None:
        return {"ok": False, "reason": err}
    for attempt in range(2):
        try:
            els = client.get_elements()
        except _VScreenError as e:
            return {"ok": False, "reason": str(e)}
        el = None
        if send_desc:
            el = client.find_element(send_desc, els)
        if el is None:
            el = client.find_element("send", els)
        if el is None:
            return {"ok": False, "reason": "no-send-control"}
        try:
            client.tap_element(el)
        except _VScreenError as e:
            if "STALE_ELEMENT" in str(e) and attempt == 0:
                continue
            out = {"ok": False, "reason": "tap-failed:%s" % e}
            info = _vscreen_exc_info(e)
            if info:
                out["vscreen"] = info
            return out
        break
    return {"ok": True, "display": "background", "pkg": pkg,
            "chars": len(text), "verified": True}


def _bg_get_text(pkg):
    """Read the virtual display's current screen text (elements
    top-to-bottom) with a sha256 of the merged text."""
    client, err = _bg_launch(pkg)
    if client is None:
        return {"ok": False, "reason": err}
    try:
        els = client.get_elements()
    except _VScreenError as e:
        return {"ok": False, "reason": str(e)}
    text = _bg_elements_text(els)
    return {"ok": True, "display": "background", "pkg": pkg,
            "text": text,
            "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest()}


def _bg_scroll(pkg, direction, px=600):
    """Scroll the virtual display. Live spelling (help-all):
    "scroll up|down|left|right [#N | x y]" — only the direction
    is forwarded; px is accepted by the interface but NOT
    forwarded (no verified px spelling). A coded failure is
    returned with steps/stopped_at surfaced verbatim."""
    if direction not in ("up", "down", "left", "right"):
        return {"ok": False, "reason": "bad-dir"}
    client, err = _bg_launch(pkg)
    if client is None:
        return {"ok": False, "reason": err}
    try:
        r = client.act("scroll %s" % direction)
    except _VScreenError as e:
        return {"ok": False, "reason": "scroll-failed:%s" % e}
    code = _vscreen_fail_code(r)
    if code:
        out = {"ok": False, "reason": "scroll-failed:%s" % code}
        info = _vscreen_chain_info(r)
        if info:
            out["vscreen"] = info
        return out
    return {"ok": True, "display": "background", "pkg": pkg,
            "dir": direction}


def _bg_key(pkg, which):
    """One key on the virtual display. "back" only — "home" and
    "recents" are BLOCKED on the background route (Neon: they act
    on the main display) and are refused with "blocked-key". Any
    other key has no verified spelling and is refused with
    "bad-kind"."""
    if which in ("home", "recents"):
        return {"ok": False, "reason": "blocked-key",
                "detail": "home/recents act on the main display; "
                          "not available on the background route"}
    if which not in ("back",):
        return {"ok": False, "reason": "bad-kind"}
    client, err = _bg_launch(pkg)
    if client is None:
        return {"ok": False, "reason": err}
    try:
        r = client.act("key back")
    except _VScreenError as e:
        return {"ok": False, "reason": "key-failed:%s" % e}
    code = _vscreen_fail_code(r)
    if code:
        out = {"ok": False, "reason": "key-failed:%s" % code}
        info = _vscreen_chain_info(r)
        if info:
            out["vscreen"] = info
        return out
    return {"ok": True, "display": "background", "pkg": pkg,
            "which": which}


def _bg_tap_xy(pkg, x, y, dur=80):
    """Tap absolute coordinates on the virtual display. dur is
    accepted by the interface but NOT forwarded in v1 (no verified
    step spelling for a held tap)."""
    if x is None or y is None or x < 0 or y < 0:
        return {"ok": False, "reason": "bad-coords"}
    client, err = _bg_launch(pkg)
    if client is None:
        return {"ok": False, "reason": err}
    try:
        r = client.act("tap %d %d" % (int(x), int(y)))
    except _VScreenError as e:
        return {"ok": False, "reason": "tap-failed:%s" % e}
    code = _vscreen_fail_code(r)
    if code:
        out = {"ok": False, "reason": "tap-failed:%s" % code}
        info = _vscreen_chain_info(r)
        if info:
            out["vscreen"] = info
        return out
    return {"ok": True, "display": "background", "pkg": pkg,
            "x": int(x), "y": int(y)}


def _bg_shot(pkg, name="kbdriver-bg"):
    """Screenshot of the virtual display (base64). Neon: the shot
    name lives in screen.image (a full /v2/shot/<name> URL); the
    bytes come from GET /v2/shot/<name>. `name` is only a fallback
    when the look carries no image. PNG or JPEG magic is accepted
    (live shots are JPEG — see the look fixture); anything else is
    "shot-not-image". Returns "image_b64" + "format" ("png_b64"
    is kept as an alias when the shot is PNG). The turn is
    released (done) at the end of the job."""
    client, err = _bg_launch(pkg)
    if client is None:
        return {"ok": False, "reason": err}
    try:
        shot_name = name
        try:
            data = client.look()
        except _VScreenError:
            data = None
        if isinstance(data, dict):
            screen = data.get("screen")
            if isinstance(screen, dict):
                image = screen.get("image")
                if isinstance(image, str) and image:
                    shot_name = image.rsplit("/", 1)[-1]
        try:
            raw = client.shot(shot_name)
        except _VScreenError as e:
            return {"ok": False, "reason": str(e)}
        if raw and raw[:8] == b"\x89PNG\r\n\x1a\n":
            fmt = "png"
        elif raw and raw[:3] == b"\xff\xd8\xff":
            fmt = "jpeg"
        else:
            return {"ok": False, "reason": "shot-not-image"}
        out = {"ok": True, "display": "background", "pkg": pkg,
               "image_b64": base64.b64encode(raw).decode(),
               "format": fmt, "bytes": len(raw)}
        if fmt == "png":
            out["png_b64"] = out["image_b64"]
        return out
    except _AbortError:
        # Feature B: a shot in flight when /abort fires ends as
        # aborted, like any other interrupted background call.
        return {"ok": False, "reason": "aborted"}
    finally:
        _bg_release_turn()


# ---- Tap-by-number (2026-12-07) ----
# The screen-list parser (screen_list.py, MIT-borrowed from
# phone-connector-for-claude) ported into the daemon, so each
# digest carries a numbered element list and /act gains a "tap_n"
# verb. Main display: the list comes from a fresh uiautomator
# dump (rish, unique path per run — F4.6); background: from the
# vscreen look elements (no uiautomator on the virtual display).
# The list hash follows the F4.1 principle (sha256 over
# label|kind|bounds, 12 hex chars) so a tap can detect that the
# screen changed since the list was printed. A tap NEVER uses a
# cached list: tap_n re-reads the screen and compares hashes, so
# a stale list is refused, never tapped blind.
# Dump transport (2026-12-07): the dump file lives in
# _SL_DUMP_DIR and is read DIRECTLY by the daemon process — it
# must never travel through rish stdout. The rish/Shizuku pipe
# garbles multi-KB stdout at 4KB boundaries (live: first 4096
# bytes dropped, last 4096 duplicated), which made every main
# digest parse-error. rish only runs the dump command.
_SL_DUMP_DIR = "/sdcard"
_SL_ILLEGAL_XML = re.compile(
    "[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x84\x86-\x9f"
    "\ud800-\udfff\ufdd0-\ufddf\ufffe\uffff]")


def _sl_bounds(el):
    m = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]",
                 el.get("bounds") or "")
    return tuple(int(v) for v in m.groups()) if m else (0, 0, 0, 0)


def _sl_own_label(el):
    return ((el.get("text") or "").strip()
            or (el.get("content-desc") or "").strip())


def _sl_kind(cls):
    return (cls or "").split(".")[-1] or "node"


def _sl_parse_screen(root):
    """Turn the UI tree into a numbered list: everything you can
    act on, plus text that isn't already part of an actionable
    element. Faithful port of screen_list.py's parse_screen —
    same traversal, same label/kind/flags rules — returning plain
    dicts (with full bounds) instead of Element objects."""
    elements = []
    covered = set()

    def descendant_text(el, limit=80):
        parts = []
        for d in el.iter("node"):
            if d is el:
                continue
            t = _sl_own_label(d)
            if t and t not in parts:
                parts.append(t)
            if sum(len(p) for p in parts) > limit:
                break
        return " | ".join(parts)[:limit]

    def visit(el, ctx=""):
        x1, y1, x2, y2 = _sl_bounds(el)
        if x2 <= x1 or y2 <= y1:
            return
        own = _sl_own_label(el)
        actionable = any(el.get(a) == "true" for a in
                         ("clickable", "long-clickable", "checkable",
                          "scrollable"))
        cls = el.get("class") or ""
        is_field = "EditText" in cls
        scroll_only = actionable and not is_field and not any(
            el.get(a) == "true" for a in
            ("clickable", "long-clickable", "checkable"))
        label = ""
        if actionable or is_field:
            label = own or ("(scrollable area)" if scroll_only
                            else descendant_text(el))
            if not label and ctx:
                # An unnamed control (often a switch) inside a
                # named row: say which row it belongs to, so nobody
                # flips the wrong toggle.
                label = "%s for: %s" % (_sl_kind(cls), ctx[:60])
            res_id = (el.get("resource-id") or "").split("/")[-1]
            if label or res_id:
                e = {"label": label, "kind": _sl_kind(cls),
                     "res_id": res_id,
                     "text": (el.get("text") or "").strip(),
                     "desc": (el.get("content-desc") or "").strip(),
                     "flags": [], "x1": x1, "y1": y1, "x2": x2,
                     "y2": y2}
                flags = []
                if el.get("clickable") == "true":
                    flags.append("tap")
                if el.get("long-clickable") == "true":
                    flags.append("hold")
                if is_field:
                    flags.append("edit")
                if el.get("scrollable") == "true":
                    flags.append("scroll")
                if el.get("checkable") == "true":
                    flags.append("on" if el.get("checked") == "true"
                                 else "off")
                if el.get("selected") == "true":
                    flags.append("selected")
                if el.get("focused") == "true":
                    flags.append("focused")
                e["flags"] = flags
                elements.append(e)
                if not own and not scroll_only:
                    for d in el.iter("node"):
                        covered.add(id(d))
        elif own and id(el) not in covered:
            e = {"label": own, "kind": _sl_kind(cls),
                 "res_id": (el.get("resource-id") or "").split("/")[-1],
                 "text": (el.get("text") or "").strip(),
                 "desc": (el.get("content-desc") or "").strip(),
                 "flags": [], "x1": x1, "y1": y1, "x2": x2, "y2": y2}
            elements.append(e)
        row_name = label if (label and (actionable or is_field)
                             and not scroll_only
                             and not label.startswith(
                                 _sl_kind(cls) + " for:")) else ctx
        for child in el.findall("node"):
            visit(child, row_name)

    for top in root.findall("node"):
        visit(top)
    return elements


def _sl_signature(label, kind, x1, y1, x2, y2):
    return "%s|%s|%d,%d,%d,%d" % (label, kind, x1, y1, x2, y2)


def _sl_list_hash(elements):
    """F4.1: hash of the whole element list (12 hex chars). The
    same screen always hashes the same; any moved/added/removed
    element changes it."""
    h = hashlib.sha256()
    for e in elements:
        h.update(_sl_signature(e["label"], e["kind"], e["x1"],
                               e["y1"], e["x2"], e["y2"]
                               ).encode("utf-8"))
    return h.hexdigest()[:12]


def _sl_wire(elements):
    """Wire shape of a parsed list: 1-based numbers matching the
    printed list, centre coordinates (not bounds)."""
    out = []
    for i, e in enumerate(elements, 1):
        out.append({"n": i, "label": e["label"], "kind": e["kind"],
                    "flags": list(e["flags"]), "res_id": e["res_id"],
                    "x": (e["x1"] + e["x2"]) // 2,
                    "y": (e["y1"] + e["y2"]) // 2})
    return out


def _sl_parse_dump(xml_text):
    """Parse a uiautomator dump into (elements, info). Never
    raises. On XML ParseError (live: the Solus Model Manager
    screen, likely the star) the dump is sanitised — characters
    illegal in XML 1.0 stripped, deterministically — and retried;
    if it still fails, the result is a degraded empty list with
    the error reported, so the digest still returns. `info`
    reports what was dropped: dropped_chars (chars stripped by
    the sanitiser) and error (None on a clean parse)."""
    info = {"degraded": False, "dropped_chars": 0, "error": None}
    if not xml_text:
        info["degraded"] = True
        info["error"] = "dump-empty"
        return [], info
    try:
        root = ET.fromstring(xml_text)
        return _sl_parse_screen(root), info
    except ET.ParseError as e:
        pass
    # Sanitise and retry once: strip characters XML 1.0 forbids
    # (control chars, lone surrogates, noncharacters). The star
    # itself is legal XML and survives; what breaks the parser is
    # the illegal byte next to it.
    cleaned, dropped = _SL_ILLEGAL_XML.subn("", xml_text)
    info["dropped_chars"] = dropped
    try:
        root = ET.fromstring(cleaned)
        info["degraded"] = dropped > 0
        return _sl_parse_screen(root), info
    except ET.ParseError as e:
        info["degraded"] = True
        info["error"] = "parse-error: %s" % str(e)[:120]
        return [], info


def _sl_remove_dump(path):
    """Best-effort removal of a dump file: unlink directly first
    (the daemon runs in Termux and can write _SL_DUMP_DIR), rish
    rm as a fallback (the file is owned by the shell UID). Never
    raises — a leftover dotfile is harmless (unique path)."""
    try:
        os.remove(path)
        return
    except OSError:
        pass
    try:
        rish("rm -f %s" % path, timeout=10)
    except Exception:
        pass


def _sl_fetch_dump_xml():
    """Dump the live main screen via rish (Shizuku shell UID —
    Termux UID cannot run uiautomator dump, no DUMP permission)
    and return (xml_text, error). rish runs `uiautomator dump
    <path>` ONLY (small/no stdout); the daemon then reads the
    dump file DIRECTLY — the dump must never travel through rish
    stdout, whose pipe garbles multi-KB output at 4KB boundaries
    (live 2026-12-07: first 4096 bytes dropped, last 4096
    duplicated; splices at col ~4098). The dump path is unique
    per call (pid + sequence, F4.6) so concurrent digests never
    race on one file, and the file is deleted after the read.
    Returns (None, reason) when the dump cannot be read — the
    caller degrades, it never raises."""
    dump_path = os.path.join(
        _SL_DUMP_DIR, ".kb_window_dump_%d_%d.xml" % (
            os.getpid(), _next_seq()))
    try:
        rish("uiautomator dump %s >/dev/null 2>&1" % dump_path,
             timeout=30)
    except Exception as e:
        return None, "dump-failed: %s" % str(e)[:80]
    try:
        with open(dump_path, "r", encoding="utf-8") as f:
            xml_text = f.read()
    except (OSError, UnicodeDecodeError):
        _sl_remove_dump(dump_path)
        return None, "dump-unreadable"
    _sl_remove_dump(dump_path)
    if not xml_text:
        return None, "dump-unreadable"
    start = xml_text.find("<?xml")
    if start == -1:
        start = xml_text.find("<hierarchy")
    if start == -1:
        return None, "dump-unreadable"
    return xml_text[start:], None


# ---- stale_ref + compact md (2026-12-30, spec stale-ref-compact) ----
_SNAP_LOCK = threading.Lock()
_SNAP_SEQ = [0]
_BOOT_ID = secrets.token_hex(4)


def _snap_issue():
    with _SNAP_LOCK:
        _SNAP_SEQ[0] += 1
        return _SNAP_SEQ[0]


def _snap_last():
    with _SNAP_LOCK:
        return _SNAP_SEQ[0]


def _sl_escape_label(label):
    t = " ".join(str(label or "").split())
    if len(t) > 80:
        t = t[:79] + "\u2026"
    t = t.replace("*", "\\*")
    if t[:1] in ("#", "*"):
        t = "\\" + t
    return t


def _sl_md(lst, title="", interactive=False, coords=False):
    head = "# %s seq=%s hash=%s n=%s" % (
        _sl_escape_label(title) or "screen", lst.get("seq"),
        lst.get("tree_hash") or lst.get("hash"), lst.get("count"))
    if lst.get("degraded"):
        head += " [degraded]"
    if interactive:
        head += " interactive-only"
    lines = [head]
    for e in lst.get("elements") or []:
        flags = e.get("flags") or []
        actionable = any(f in flags for f in ("tap", "edit", "scroll"))
        if interactive and not actionable:
            continue
        label = _sl_escape_label(e.get("label")) or _sl_escape_label(
            e.get("kind")) or _sl_escape_label(e.get("res_id"))
        badges = []
        for b in ("tap", "edit", "scroll", "focused", "ocr"):
            if b in flags:
                badges.append("[%s]" % b)
        if "on" in flags or "off" in flags:
            badges.append("[check]")
        if e.get("label") == "[password]":
            badges.append("[password]")
        ref = "**[e%d]**" % e["n"] if actionable else "[e%d]" % e["n"]
        line = "%s %s (%s)" % (ref, label, e.get("kind") or "node")
        if badges:
            line += " " + " ".join(badges)
        if coords:
            line += " @%s,%s" % (e.get("x"), e.get("y"))
        lines.append(line)
    return "\n".join(lines)


def _sl_stamp(lst, title="", fmt=None, interactive=False, coords=False):
    lst["seq"] = _snap_issue()
    lst["boot_id"] = _BOOT_ID
    lst["tree_hash"] = lst.get("hash")
    lst["taken_ms"] = int(time.time() * 1000)
    if fmt == "md":
        lst["md"] = _sl_md(lst, title, interactive, coords)
    return lst


def _sl_add_md(lst, title="", fmt=None, interactive=False, coords=False):
    if fmt == "md" and isinstance(lst, dict):
        lst["md"] = _sl_md(lst, title, interactive, coords)
    return lst


def _stale_ref(reason, seq, list_hash, fresh, n, title="",
               fmt=None, interactive=False, coords=False,
               fresh_error=None):
    if fresh is not None:
        _sl_add_md(fresh, title, fmt, interactive, coords)
        els = fresh.get("elements") or []
        target = ({"n": els[n - 1]["n"], "label": els[n - 1]["label"]}
                  if 1 <= n <= len(els) else None)
    else:
        target = None
    out = {"ok": False, "error": "stale_ref", "reason": reason,
           "not_dispatched": True,
           "legacy_reason": "stale-list",
           "detail": "screen changed since the list was printed; "
                     "re-decide from fresh, never resend blind",
           "decided_from": {"seq": seq, "tree_hash": list_hash},
           "fresh": fresh, "target_now": target}
    if fresh_error:
        out["fresh_error"] = fresh_error
    return out


def _seq_stale(seq, boot_id):
    """True if caller decided from a superseded snapshot. Omitted
    seq/boot_id = transition behaviour (hash check still applies)."""
    if seq is None or boot_id is None:
        return False
    if boot_id != _BOOT_ID:
        return True
    try:
        return int(seq) < _snap_last()
    except (TypeError, ValueError):
        return True


def _sl_main_list():
    """Numbered list for the main display: fresh dump + parse.
    Never raises and never fails the caller — on any dump/parse
    failure the list is empty with the error reported, so the
    digest still returns."""
    xml_text, err = _sl_fetch_dump_xml()
    if xml_text is None:
        return _sl_stamp({"elements": [], "hash": None, "count": 0,
                "degraded": True, "dropped_chars": 0, "error": err})
    elements, info = _sl_parse_dump(xml_text)
    return _sl_stamp({"elements": _sl_wire(elements),
            "hash": _sl_list_hash(elements) if elements else None,
            "count": len(elements),
            "degraded": info["degraded"],
            "dropped_chars": info["dropped_chars"],
            "error": info["error"]})


def _sl_bg_kept(els):
    """Raw look elements that survive into the numbered list: an
    element is kept iff it has a 4-item box or an (x, y) centre.
    The keep predicate is defined HERE, once — _sl_bg_list and
    _bg_tap_n both use it, so the numbered list and the tap can
    never disagree on indexing. Elements with neither (OCR/A11y
    merges produce them) have no tappable point and are skipped.
    F1 fix (2026-12-07): _bg_tap_n used to index the RAW list,
    so one skipped element shifted every later tap onto the
    wrong control — including potentially sending a message."""
    kept = []
    for el in els or []:
        box = el.get("box")
        if isinstance(box, (list, tuple)) and len(box) == 4:
            kept.append(el)
        elif el.get("x") is not None and el.get("y") is not None:
            kept.append(el)
    return kept


def _sl_bg_list(els):
    """Numbered list for the background display, from the vscreen
    look elements (already normalised: {n, text, x, y, box, raw}).
    Numbers are 1-based positions in the printed list — the
    vscreen `n` is NOT the list number (live looks number
    elements out of order) and is kept separately for the tap.
    kind is the element source ("a11y"/"ocr" — vscreen exposes no
    widget class); res_id is unavailable from vscreen (always
    ""); flags mark OCR provenance. The hash follows the same
    F4.1 principle as the main list, over label|kind|bounds."""
    elements = []
    for el in _sl_bg_kept(els):
        raw = el.get("raw") or {}
        source = raw.get("source") or "a11y"
        box = el.get("box")
        if (isinstance(box, (list, tuple)) and len(box) == 4):
            x1, y1, x2, y2 = (int(v) for v in box)
        else:
            # No box: degenerate bounds at the centre point.
            # (x, y) are present here — _sl_bg_kept guarantees it.
            x1 = x2 = int(el["x"])
            y1 = y2 = int(el["y"])
        elements.append({"label": el.get("text", ""),
                         "kind": source,
                         "res_id": "",
                         "text": el.get("text", ""), "desc": "",
                         "flags": ["ocr"] if source == "ocr" else [],
                         "x1": x1, "y1": y1, "x2": x2, "y2": y2,
                         "vscreen_n": el.get("n")})
    return _sl_stamp({"elements": _sl_wire(elements),
            "hash": _sl_list_hash(elements) if elements else None,
            "count": len(elements),
            "degraded": False, "dropped_chars": 0, "error": None})


def _main_tap_n(pkg, n, list_hash, epoch, seq=None, boot_id=None,
                fmt=None, interactive=False, coords=False):
    """Tap element N (1-based) from the most recent main-display
    list. The caller passes the list hash from its digest; the
    screen is re-dumped here and the hash compared — a mismatch
    refuses with "stale-list", never taps blind. No list_hash at
    all fails closed ("no-list-hash"). The GESTURE tap goes
    through the service with the caller's epoch (the /act handler
    already applied the allowlist + epoch gates)."""
    try:
        n = int(n)
    except (TypeError, ValueError):
        return {"ok": False, "reason": "bad-number"}
    if n < 1:
        return {"ok": False, "reason": "bad-number"}
    if not list_hash or not isinstance(list_hash, str):
        return {"ok": False, "reason": "no-list-hash"}
    seq_behind = _seq_stale(seq, boot_id)
    lst = _sl_main_list()
    if lst["error"] and not lst["elements"]:
        return _stale_ref("fresh_unavailable", seq, list_hash, None, n,
                          pkg, fmt, interactive, coords,
                          fresh_error="list-unavailable: %s" % lst["error"])
    if seq_behind:
        return _stale_ref("seq_behind", seq, list_hash, lst, n,
                          pkg, fmt, interactive, coords)
    if lst["hash"] != list_hash:
        return _stale_ref("hash_mismatch", seq, list_hash, lst, n,
                          pkg, fmt, interactive, coords)
    if n > len(lst["elements"]):
        return {"ok": False, "reason": "bad-number",
                "detail": "list has %d elements" % len(lst["elements"])}
    e = lst["elements"][n - 1]
    r = call("com.qebas.kbdriver.GESTURE", pkg,
             {"x": e["x"], "y": e["y"], "dur": 80,
              "epoch": int(epoch)}, timeout=12.0)
    return {"ok": bool(r and r.get("ok")),
            "reason": (r or {}).get("reason"),
            "display": "main", "n": n, "label": e["label"],
            "x": e["x"], "y": e["y"]}


def _bg_tap_n(pkg, n, list_hash, seq=None, boot_id=None,
              fmt=None, interactive=False, coords=False):
    """Tap element N (1-based) from the most recent background
    list. Same staleness rule as the main route: the screen is
    re-looked here and the hash compared — mismatch refuses with
    "stale-list". The tap goes through tap_element ("tap #N"):
    a STALE_ELEMENT from vscreen refuses as "stale-list" too —
    there is NO coordinate fallback (Neon v5.2.4: #N is safer than
    raw coordinates precisely because a stale #N fails instead of
    tapping the wrong control)."""
    try:
        n = int(n)
    except (TypeError, ValueError):
        return {"ok": False, "reason": "bad-number"}
    if n < 1:
        return {"ok": False, "reason": "bad-number"}
    if not list_hash or not isinstance(list_hash, str):
        return {"ok": False, "reason": "no-list-hash"}
    client, err = _bg_launch(pkg)
    if client is None:
        return {"ok": False, "reason": err}
    try:
        els = client.get_elements()
    except _VScreenError as e:
        return {"ok": False, "reason": "tap-failed:%s" % e}
    seq_behind = _seq_stale(seq, boot_id)
    lst = _sl_bg_list(els)
    if seq_behind:
        return _stale_ref("seq_behind", seq, list_hash, lst, n,
                          pkg, fmt, interactive, coords)
    if lst["hash"] != list_hash:
        return _stale_ref("hash_mismatch", seq, list_hash, lst, n,
                          pkg, fmt, interactive, coords)
    if n > len(lst["elements"]):
        return {"ok": False, "reason": "bad-number",
                "detail": "list has %d elements" % len(lst["elements"])}
    # F1: index the SAME filtered list the digest printed, not
    # the raw look — a skipped element (no box, no x/y) must not
    # shift the tap onto a later control. len(kept) ==
    # len(lst["elements"]) by construction (_sl_bg_kept is the
    # single keep predicate), so the bounds check above covers
    # this index too.
    kept = _sl_bg_kept(els)
    el = kept[n - 1]
    try:
        client.tap_element(el)
    except _VScreenError as e:
        if "STALE_ELEMENT" in str(e):
            try:
                fresh = _sl_bg_list(client.get_elements())
                return _stale_ref("element_gone", seq, list_hash,
                                  fresh, n, pkg, fmt, interactive,
                                  coords)
            except Exception as e2:
                return _stale_ref("element_gone", seq, list_hash,
                                  None, n, pkg, fmt, interactive,
                                  coords,
                                  fresh_error="stale-list: %s" % e2)
        out = {"ok": False, "reason": "tap-failed:%s" % e}
        info = _vscreen_exc_info(e)
        if info:
            out["vscreen"] = info
        return out
    e = lst["elements"][n - 1]
    return {"ok": True, "display": "background", "pkg": pkg,
            "n": n, "label": e["label"], "x": e["x"], "y": e["y"],
            "vscreen_n": el.get("n")}


def _bg_digest(pkg, fmt=None, interactive=False, coords=False):
    """Background digest: the virtual display's current elements,
    with a background-only sequence number. Separate from the main
    DIGEST (different seq space, different source). No epoch. The
    turn is released (done) at the end of the job."""
    client, err = _bg_launch(pkg)
    if client is None:
        return {"ok": False, "reason": err}
    try:
        try:
            els = client.get_elements()
        except _VScreenError as e:
            return {"ok": False, "reason": str(e)}
        text = _bg_elements_text(els)
        h = hashlib.sha256(text.encode("utf-8")).hexdigest()
        _bg["seq"] += 1
        changed = _bg.get("last_digest_hash") != h
        _bg["last_digest_hash"] = h
        _bg["last_digest_ts"] = time.time()
        nodes = [[el.get("n"), "", el.get("text", ""), ""]
                 for el in els]
        return {"ok": True, "display": "background", "pkg": pkg,
                "seq": _bg["seq"], "changed": changed, "hash": h,
                "digest": {"pkg": pkg, "nodes": nodes},
                "list": _sl_add_md(_sl_bg_list(els), pkg, fmt,
                                   interactive, coords)}
    finally:
        _bg_release_turn()


def _bg_act(data):
    """Background branch of POST /act. The handler already applied
    the bank/never-list/allowlist gates; the epoch check is skipped
    (background has no epoch). kind dispatch mirrors the main path
    where a vscreen spelling exists; kinds with no verified spelling
    are refused. "home"/"recents" are BLOCKED (they act on the
    main display — _bg_key refuses them). The composer target for
    set_text/send_armed is resolved by _bg_composer_target
    (caller-supplied only). The turn is released (done) at the end
    of the job."""
    try:
        pkg = data.get("pkg", "")
        kind = data.get("kind", "")
        if kind == "tap":
            return _bg_tap(pkg, str(data.get("desc", "")),
                           int(data.get("max_ms", 15000)))
        if kind == "tap_n":
            return _bg_tap_n(pkg, data.get("n"),
                             data.get("list_hash"),
                             seq=data.get("seq"),
                             boot_id=data.get("boot_id"),
                             fmt=data.get("format"),
                             interactive=bool(data.get("interactive")),
                             coords=bool(data.get("coords")))
        if kind == "set_text":
            target, terr = _bg_composer_target(data)
            if target is None:
                out = {"ok": False, "reason": terr}
                if terr == "composer-desc-required":
                    out["hint"] = "look first, then pass " \
                                  "composer_desc (text), composer_n " \
                                  "(#N) or composer_xy ([x, y])"
                return out
            return _bg_set_text(pkg, str(data.get("text", "")),
                                target=target)
        if kind == "send_armed":
            return _bg_send(pkg, str(data.get("text", "")),
                            send_desc=data.get("send_desc") or
                            data.get("desc") or None,
                            composer_desc=data.get("composer_desc"),
                            composer_n=data.get("composer_n"),
                            composer_xy=data.get("composer_xy"))
        if kind == "get_text":
            return _bg_get_text(pkg)
        if kind == "tap_path":
            return _bg_tap(pkg, str(data.get("path", "")))
        if kind == "scroll":
            direction = str(data.get("dir", "up"))
            if direction not in ("up", "down", "left", "right"):
                direction = "up"
            return _bg_scroll(pkg, direction,
                              int(data.get("px", 600)))
        if kind == "global":
            return _bg_key(pkg, str(data.get("which", "back")))
        if kind == "tap_xy":
            return _bg_tap_xy(pkg, int(data.get("x", -1)),
                              int(data.get("y", -1)),
                              int(data.get("dur", 80)))
        return {"ok": False, "reason": "bad-kind"}
    finally:
        _bg_release_turn()


def _bg_exchange(spec):
    """Background composite (daemon-level gates only: bank flag,
    never-list, ALLOW). No service_up, no touch gate, no epoch, no
    recon/quarantine check, no respondent claim, no anchor fields.
    Launch -> one act chain "tap <target>; type <text>" (the
    composer target is caller-supplied ONLY — spec["composer_desc"]
    / spec["composer_n"] / spec["composer_xy"]; no target → fail
    closed) -> verify -> send if requested -> extraction by polling
    `look` for reply text (hash of merged element texts; change
    from pre-send state + 3 stable polls; `expect` marker required
    if given; timeout -> "extract-stale"). Returns the same verdict
    vocabulary as the main split path so the delivery loop can
    consume it. Split path stores the job in _bg_xchg; the
    background exchange makes ZERO rish/sh calls (all vscreen
    traffic is urllib to 127.0.0.1:18765). The turn is released
    (done) by bg_exchange at the end of the job."""
    pkg = spec.get("pkg", "")
    text = spec.get("text", "")
    path = spec.get("path", "wait")
    if os.path.exists(BANK_FLAG):
        return {"status": "error", "reason": "bank-mode"}
    if any(s in pkg.lower() for s in NEVER_SUBSTR):
        return {"status": "error", "reason": "never-list"}
    if pkg not in ALLOW:
        return {"status": "error", "reason": "not-allowlisted"}
    if spec.get("paste"):
        return {"status": "aborted", "reason": "paste-not-supported"}
    if ";" in text or "\n" in text:
        return {"status": "aborted", "reason": "bad-text"}
    if spec.get("wait_only"):
        # The send already happened in the /send step; harvest the
        # reply. The pre-send state is the screen text stored by the
        # split send (after the send tap).
        if not _bg_xchg.get("job"):
            return {"status": "error", "reason": "unknown-job"}
        client, err = _bg_launch(pkg)
        if client is None:
            return {"status": "error", "reason": err}
        return _bg_extract(spec, client, _bg_xchg.get("before", ""),
                           _bg_xchg.get("text", ""),
                           _bg_xchg.get("job"),
                           _bg_xchg.get("verdict") or
                           {"band": "clean", "chunk_state": "VERIFIED",
                            "cer": 0.0, "readback_chars": 0})
    client, err = _bg_launch(pkg)
    if client is None:
        out = {"status": "error", "reason": err}
        if err.startswith("launch-blocked:") and _bg.get("blocked"):
            out["blocked"] = _bg["blocked"]
        return out
    target, terr = _bg_composer_target(spec)
    if target is None:
        out = {"status": "aborted", "reason": terr}
        if terr == "composer-desc-required":
            out["hint"] = "look first, then pass composer_desc " \
                          "(text), composer_n (#N) or composer_xy " \
                          "([x, y])"
        return out
    try:
        r = client.act("tap %s; type %s" % (target, text))
    except _VScreenError as e:
        return {"status": "error", "reason": str(e)}
    code = _vscreen_fail_code(r)
    if code:
        out = {"status": "error",
               "reason": "type-failed:%s" % code}
        info = _vscreen_chain_info(r)
        if info:
            out["vscreen"] = info
        return out
    try:
        els = client.get_elements()
    except _VScreenError as e:
        return {"status": "error", "reason": str(e)}
    after = _bg_elements_text(els)
    probe = str(text).strip()[:80]
    if probe and probe not in after:
        return {"status": "aborted", "reason": "verify-mismatch"}
    verdict = {"band": "clean", "chunk_state": "VERIFIED", "cer": 0.0,
               "readback_chars": len(text)}
    job_id = "BG_%s" % secrets.token_hex(6)
    # Background receipt: kind prefix BG_ and text_hash (NOT sha256)
    # so recon/quarantine scans never pick it up.
    receipt({"kind": "BG_EXCHANGE", "job": job_id, "pkg": pkg,
             "text_hash": hashlib.sha256(
                 text.encode("utf-8")).hexdigest(),
             "status": "sent", "verdict": verdict,
             "display": "background"})
    if not spec.get("send", True):
        # Draft: typed and verified, no send requested.
        return {"status": "sent", "verified": True, "verdict": verdict,
                "job_id": job_id, "display": "background"}
    # Send: tap the send control (the split path sends too — /send
    # must actually send; /wait only harvests the reply). One
    # re-look retry on STALE_ELEMENT (new numbers).
    el = None
    for attempt in range(2):
        try:
            els = client.get_elements()
        except _VScreenError:
            els = []
        sd = spec.get("send_desc")
        el = None
        if sd:
            el = client.find_element(sd, els)
        if el is None:
            el = client.find_element("send", els)
        if el is None:
            break
        try:
            client.tap_element(el)
        except _VScreenError as e:
            if "STALE_ELEMENT" in str(e) and attempt == 0:
                el = None
                continue
            out = {"status": "error", "reason": str(e)}
            info = _vscreen_exc_info(e)
            if info:
                out["vscreen"] = info
            return out
        break
    if el is None:
        return {"status": "aborted", "reason": "no-send-control"}
    try:
        els = client.get_elements()
    except _VScreenError:
        els = []
    after_send = _bg_elements_text(els)
    if path == "split":
        _bg_xchg["job"] = job_id
        _bg_xchg["done"] = False
        _bg_xchg["result"] = None
        _bg_xchg["started"] = time.time()
        _bg_xchg["pkg"] = pkg
        _bg_xchg["text"] = text
        _bg_xchg["before"] = after_send
        _bg_xchg["verdict"] = verdict
        return {"status": "sent", "verified": True, "verdict": verdict,
                "job_id": job_id, "display": "background"}
    if not spec.get("wait", True):
        return {"status": "sent", "verified": True, "verdict": verdict,
                "job_id": job_id, "display": "background"}
    return _bg_extract(spec, client, after_send, text, job_id, verdict)


def _bg_extract(spec, client, before, text, job_id, verdict):
    """Poll `look` until the screen text changes from the pre-send
    state and stays identical for 3 consecutive polls (4.5 s).
    `expect` marker required if given. Returns the new reply text
    with the sent text's lines removed (best-effort). Timeout ->
    "extract-stale"."""
    patience = float(spec.get("patience_s", 120) or 120)
    expect = spec.get("expect")
    deadline = time.time() + patience
    stable = 0
    last = None
    reply = None
    while time.time() < deadline:
        try:
            els = client.get_elements()
        except _VScreenError:
            els = []
        cur = _bg_elements_text(els)
        if cur != before and cur == last:
            stable += 1
        else:
            stable = 0
        last = cur
        if stable >= 3:
            reply = cur
            break
        time.sleep(1.5)
    if reply is None:
        return {"status": "aborted", "reason": "extract-stale"}
    if expect and expect not in reply:
        return {"status": "aborted", "reason": "extract-stale"}
    sent_lines = set(str(text).splitlines())
    lines = [l for l in reply.splitlines() if l not in sent_lines]
    reply_text = "\n".join(lines).strip()
    if not reply_text:
        return {"status": "aborted", "reason": "extract-stale"}
    receipt({"kind": "BG_EXCHANGE", "job": job_id,
             "pkg": spec.get("pkg", ""),
             "text_hash": hashlib.sha256(
                 text.encode("utf-8")).hexdigest(),
             "status": "done", "reply": reply_text, "verdict": verdict,
             "display": "background"})
    return {"status": "done", "reply": reply_text,
            "verified": True, "verdict": verdict, "job_id": job_id,
            "display": "background"}


def bg_exchange(spec):
    """Public background composite (mirrors exchange()). Serialises
    on _bg_lock only — never on the main _exchange_lock, never on
    any WhatsApp send lock. The turn is released (done) at the end
    of the job so the virtual display is free for Muse's default /
    vscreen-drive sessions. Feature B: the job registers its
    cancel handle while holding _bg_lock, and an _AbortError
    raised anywhere inside becomes the clean aborted reply."""
    with _bg_lock:
        handle = _abort_register("background", spec.get("act_id"))
        try:
            try:
                return _bg_exchange(spec)
            except _AbortError:
                return {"status": "aborted", "reason": "aborted",
                        "display": "background"}
        finally:
            _bg_release_turn()
            _abort_unregister("background", handle)


def launch_app(pkg, epoch=None):
    """Foreground an app through the service's LAUNCH verb (v5.0.3,
    channel path - no shell spawn, works with Shizuku dead). Falls
    back to the rish monkey road only when the verb itself fails:
    the day the service is the thing that is down, the old road
    still exists."""
    if epoch is None:
        er = call("com.qebas.kbdriver.EPOCH_GET", "any", {})
        epoch = (er or {}).get("epoch")
    if epoch is not None:
        r = call("com.qebas.kbdriver.LAUNCH", pkg,
                 {"launch": pkg, "epoch": int(epoch)}, timeout=10.0)
        if r and r.get("ok"):
            return True
    rish("monkey -p %s -c android.intent.category.LAUNCHER 1" % pkg)
    return False

def a11y_get():
    out = rish("settings get secure enabled_accessibility_services")
    lines = [l.strip() for l in out.splitlines() if l.strip()]
    return lines[-1] if lines else ""


def a11y_put(value, via_verb=False):
    # v5.0.9 (step 4 phase 3): when the service is running to hear
    # it, the write rides the channel and the service performs it
    # under its WRITE_SECURE_SETTINGS grant - no shell bridge. The
    # write that FIRST lists the service cannot be served by it
    # (it is not running yet), and any verb failure falls back to
    # the rish road as before.
    if via_verb:
        er = call("com.qebas.kbdriver.EPOCH_GET", "any", {})
        ep = (er or {}).get("epoch")
        if ep is not None:
            r = call("com.qebas.kbdriver.SETTING_PUT", "any",
                     {"key": "enabled_accessibility_services",
                      "value_b64": base64.b64encode(
                          value.encode("utf-8")).decode(),
                      "epoch": int(ep)}, timeout=12.0)
            if r and r.get("ok"):
                return
    rish('settings put secure enabled_accessibility_services "%s"' % value)


def service_up(timeout=8.0):
    deadline = time.time() + timeout
    # Hardening (2026-12-06): no STATUS-first dependency. If
    # STATUS never replies at all (no poller, no receiver yet, or
    # the broadcast is lost), the old loop retried STATUS forever
    # without ever provisioning — the STATUS-first deadlock.
    # Provision directly through the provider (SET_TOKEN needs no
    # prior STATUS) once, then retry STATUS.
    tried_direct_provision = False
    while time.time() < deadline:
        r = call("com.qebas.kbdriver.STATUS", "status", {}, timeout=2.0)
        if r and r.get("ok"):
            if not r.get("auth_set"):
                # First contact: hand the service its token. It
                # accepts only while unset (or the same token).
                call("com.qebas.kbdriver.SET_TOKEN", "any", {}, timeout=4.0)
                r2 = call("com.qebas.kbdriver.STATUS", "status",
                          {}, timeout=2.0)
                if r2 and r2.get("ok") and r2.get("auth_set"):
                    _svc_token_active[0] = True
                    return r2
                return r
            _svc_token_active[0] = True
            return r
        if r and r.get("reason") == "auth":
            # v5.1.0 (keypilot-fixes-2026-11-26, RT finding 1):
            # the service now refuses every verb except SET_TOKEN
            # until provisioned, so an "auth" STATUS means
            # "unprovisioned" - provision now (the one-time
            # trusted shell step) and retry once. Without this
            # a fresh install could never provision: STATUS is
            # refused before SET_TOKEN ever runs.
            call("com.qebas.kbdriver.SET_TOKEN", "any", {}, timeout=4.0)
            r2 = call("com.qebas.kbdriver.STATUS", "status", {}, timeout=2.0)
            if r2 and r2.get("ok") and r2.get("auth_set"):
                _svc_token_active[0] = True
                return r2
            return r
        if (r is None or not r.get("ok")) and not tried_direct_provision:
            # AlphaCode review 2026-12-06 00:44 (MEDIUM): STATUS
            # answering {"ok": false} with any reason other than
            # "auth" (e.g. "no-result", "busy") used to fall
            # through to the sleep and poll STATUS blind until
            # the deadline — no branch ever provisioned the
            # token. Provision directly through the provider
            # (SET_TOKEN needs no prior STATUS), then retry
            # STATUS once. One direct-provision episode per
            # service_up() call; if the service is simply not
            # running yet, the next STATUS either answers or
            # returns "auth" (handled above) and provisions
            # through the normal branch.
            tried_direct_provision = True
            sr = call("com.qebas.kbdriver.SET_TOKEN", "any", {}, timeout=4.0)
            if not sr or not sr.get("ok"):
                # A failed provider SET_TOKEN used to be ignored
                # and never retried within the same service_up()
                # call. Retry it once here; SET_TOKEN is
                # idempotent (accepted only while unset, or the
                # same token), so a duplicate is harmless.
                sr = call("com.qebas.kbdriver.SET_TOKEN", "any", {}, timeout=4.0)
            r2 = call("com.qebas.kbdriver.STATUS", "status", {}, timeout=2.0)
            if r2 and r2.get("ok") and r2.get("auth_set"):
                _svc_token_active[0] = True
                return r2
        time.sleep(0.5)
    return None


def receipt(rec):
    rec["ts"] = time.strftime("%Y-%m-%dT%H:%M:%S+03:00")
    with open(RECEIPTS, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        f.flush()
        os.fsync(f.fileno())


LASTJOB = os.path.join(HOME, "kb_driver_lastjob.json")
DEATHS = os.path.join(HOME, "kb_deaths.jsonl")


def _lastjob(**kw):
    """Stage 1 (KB rebuild 2026-11-08): durable 'what is in flight'
    state, read by the supervisor wrapper at daemon death and by
    /status. Written atomically; failures are silent by design."""
    try:
        kw["ts"] = time.strftime("%Y-%m-%dT%H:%M:%S+03:00")
        tmp = LASTJOB + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(kw, f, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, LASTJOB)
    except Exception:
        pass


def _read_lastjob():
    try:
        with open(LASTJOB, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def _tail_jsonl(path, max_bytes=262144):
    try:
        with open(path, "rb") as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - max_bytes))
            lines = f.read().decode("utf-8", "replace").splitlines()
    except Exception:
        return []
    out = []
    for ln in lines:
        try:
            out.append(json.loads(ln))
        except Exception:
            pass
    return out


def _unreconciled():
    """EXCHANGE_ARMED text_hashes with no terminal exchange record
    carrying the same sha256. Bounded tail scan (stage 1); stage 2
    replaces this with maintained reconciliation state."""
    armed = {}
    closed = set()
    for r in _tail_jsonl(RECEIPTS, 1048576):
        if r.get("kind") == "EXCHANGE_ARMED":
            armed[r.get("text_hash")] = r.get("job")
        elif r.get("sha256"):
            closed.add(r["sha256"])
    open_jobs = [j for h, j in armed.items() if h not in closed]
    return {"count": len(open_jobs), "jobs": open_jobs[:10]}


RECON = os.path.join(HOME, "kb_recon.json")
_recon_lock = threading.Lock()
_recon = {"open": {}, "quarantined": {}}


def _recon_save():
    try:
        tmp = RECON + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(_recon, f, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, RECON)
    except Exception:
        pass


def _recon_import():
    """First boot with reconciliation (Stage 2, KB rebuild
    2026-11-08): rebuild open/quarantined state from the receipts
    journal. Pairing is FIFO per text_hash, and only send==True
    terminal records close an ARMED job - a draft's record must not
    mask a killed send of the same text (proven live in stage 1)."""
    queues = {}
    for r in _tail_jsonl(RECEIPTS, 8388608):
        if r.get("kind") == "EXCHANGE_ARMED":
            job = r.get("job")
            if job:
                queues.setdefault(r.get("text_hash"), []).append(job)
                _recon["open"][job] = {"text_hash": r.get("text_hash"),
                                       "armed_ts": r.get("ts")}
        elif r.get("send") is True and r.get("sha256"):
            q = queues.get(r["sha256"])
            if q:
                _recon["open"].pop(q.pop(0), None)
    _recon["quarantined"] = dict(_recon["open"])
    _recon["open"] = {}
    _recon_save()
    receipt({"kind": "RECON_IMPORT",
             "open_jobs": sorted(_recon["quarantined"].keys())})


def _recon_boot():
    """At daemon start, any job still open was in flight when the
    previous instance died: close it UNKNOWN with identity and
    quarantine it. Sends refuse until each quarantined job is
    acknowledged via /recon_ack after far-side reading."""
    global _recon
    if os.path.exists(RECON):
        try:
            with open(RECON, encoding="utf-8") as f:
                _recon = json.load(f)
        except Exception:
            _recon = {"open": {}, "quarantined": {}}
        stranded = dict(_recon.get("open") or {})
        for job, info in stranded.items():
            receipt({"kind": "RECONCILED_UNKNOWN", "job": job,
                     "text_hash": (info or {}).get("text_hash"),
                     "armed_ts": (info or {}).get("armed_ts")})
            _recon.setdefault("quarantined", {})[job] = info
        _recon["open"] = {}
        _recon_save()
    else:
        _recon_import()


def _recon_armed(job, text_hash):
    if not job:
        return
    with _recon_lock:
        _recon.setdefault("open", {})[job] = {
            "text_hash": text_hash,
            "armed_ts": time.strftime("%Y-%m-%dT%H:%M:%S+03:00")}
        _recon_save()


def _recon_close(sha256, since_ts):
    """Close the earliest still-open job with this text hash armed at
    or after since_ts (i.e. armed by the exchange now completing);
    returns the job id or None."""
    with _recon_lock:
        best = None
        for job, info in (_recon.get("open") or {}).items():
            if (info or {}).get("text_hash") == sha256 and \
                    (info or {}).get("armed_ts", "") >= since_ts:
                if best is None or info["armed_ts"] < \
                        _recon["open"][best]["armed_ts"]:
                    best = job
        if best is not None:
            _recon["open"].pop(best, None)
            _recon_save()
        return best


# ---- Stage 8 (KB v2 build, 2026-11-12): spec
# kb-driver-fixes-spec-v2-2026-11-12.md (ChatGPT KB-CHUNK-1112 verdict
# adopted by the owner). Fixes:
#  1. Explicit focused-field check before typing (strengthens the
#     stage-6 respondent gate): wrong field or nothing focused stops
#     the job before any keystroke.
#  2. Chip + sender-side digest is diagnostic telemetry ONLY, never
#     proof. VERIFIED needs receiver-side readable content; otherwise
#     STAGED_UNVERIFIED / REJECTED / UNKNOWN, with the v2 retry rule.
#  3. Per-app chunk ceilings (defaults below) + calibration logging.
#     Shortcut/web-surface calibration is OUT OF SCOPE (owner dropped
#     it as not worthy) - nothing here measures a shortcut surface.
#  4. Standing error rule verified by inspection (see _exchange done()
#     + _send_verdict readback_copy + DELIVER_HELD part_text): every
#     error returns the exact chunk, the error and a message copy,
#     never silent. Enforced, not rebuilt.

# Fix 3: per-app chunk ceilings, used when neither the caller nor the
# atlas surface carries one. Gemini (Bard app, window Google app)
# 2100, Claude 2400, Kimi 2000; hard cap CHUNK_CAP (2554).
CHUNK_DEFAULTS = {"com.google.android.apps.bard": 2100,
                  "com.google.android.googlequicksearchbox": 2100,
                  "com.anthropic.claude": 2400,
                  "com.moonshot.kimichat": 2000}

CALIB_LOG = os.path.join(HOME, "kb_calibration.jsonl")


def _calib_log(entry):
    """Fix 3: per-part calibration log (app, surface, chunk size,
    result, failure shape). Best-effort; never fails a send."""
    try:
        line = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S+03:00")}
        line.update(entry)
        with open(CALIB_LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps(line, ensure_ascii=False) + "\n")
    except Exception:
        pass


# Fix 2 retry rule: failure classification for a delivery part.
# 'definite' = evidence the chunk was not accepted (the verb failed
# before typing, the focus gate stopped it, or the read-back proved
# the content wrong after the exchange cleared it): safe to retry
# the same chunk ONCE. 'size-limit' = split only this chunk.
# Anything else is 'ambiguous' (the chunk may already have landed):
# stop and report UNKNOWN, never blind-retry.
_DEFINITE_REASONS = frozenset({
    "set-text-failed", "paste-mismatch", "paste-no-focus",
    "paste-foreground-lost", "respondent-mismatch",
    "no-focused-field", "focus-wrong-field",
    "focus-status-unavailable", "cannot-foreground"})
_SIZE_LIMIT_MARKERS = ("too-long", "size-limit", "too_long")


def _classify_part_failure(resp):
    reason = str(resp.get("reason") or "")
    if reason == REASON_OPERATOR_DISARMED:
        # Anchor ticket (rev26): an operator disarm is its own
        # kind — never a retry ("definite") and never a resumable
        # hold ("ambiguous"). The delivery loop terminates the job
        # on it; see _delivery_run.
        return "operator-disarmed"
    if any(m in reason for m in _SIZE_LIMIT_MARKERS):
        return "size-limit"
    if reason.startswith("verify-"):
        if reason in ("verify-unknown", "verify-stale-chip"):
            return "ambiguous"
        return "definite"
    if reason in _DEFINITE_REASONS:
        return "definite"
    return "ambiguous"


def _chip_snapshot(win_pkg):
    """Chip nodes in the live tree: (paths, payloads). A payload is
    text/description carried by a chip node beyond the generic label
    itself. Returns None when the digest is unavailable (UNKNOWN)."""
    try:
        dg = call("com.qebas.kbdriver.DIGEST", win_pkg,
                  {"since": 0, "wait_ms": 0}, timeout=20.0)
    except Exception:
        return None
    nodes = ((dg or {}).get("digest") or {}).get("nodes") or []
    paths, payloads = set(), []
    for n in nodes:
        t = (n[2] if len(n) > 2 else "") or ""
        d = (n[3] if len(n) > 3 else "") or ""
        if "pasted" in (t + " " + d).lower():
            paths.add(n[0] if len(n) > 0 else "")
            for cand in (t, d):
                c = (cand or "").strip()
                if c and "pasted" not in c.lower():
                    payloads.append((n[0] if len(n) > 0 else "", c))
    return paths, payloads


def _focus_check(win_pkg):
    """Fix 1: explicit focused-field check before typing.
    Returns (ok, detail). ok only when the service reports a focused
    field AND the tree shows an EditText composer to type into.
    detail names expected vs actual for the receipt. When the tree
    is empty the field cannot be verified from it, so the check
    falls back to the STATUS focused flag alone and says so
    (code ok-status-only) instead of inventing a field. Termux has
    no EditText composer, so STATUS focused alone is the check there."""
    try:
        st = call("com.qebas.kbdriver.STATUS", "status", {}, timeout=2.0)
    except Exception:
        st = None
    if not st or not st.get("ok"):
        return False, {"expected": "composer EditText",
                       "actual": "unknown (STATUS unavailable)",
                       "code": "focus-status-unavailable"}
    if not st.get("focused"):
        return False, {"expected": "composer EditText",
                       "actual": "none focused",
                       "code": "no-focused-field"}
    if win_pkg == "com.termux":
        return True, {"expected": "composer EditText",
                      "actual": "focused (termux: no composer; "
                      "STATUS focused only)",
                      "code": "ok-status-only"}
    try:
        dg = call("com.qebas.kbdriver.DIGEST", win_pkg,
                  {"since": 0, "wait_ms": 0}, timeout=20.0)
    except Exception:
        dg = None
    nodes = ((dg or {}).get("digest") or {}).get("nodes") or []
    if not nodes:
        return True, {"expected": "composer EditText",
                      "actual": "focused (digest empty; field not "
                      "verified from tree)",
                      "code": "ok-status-only"}
    edits = [n for n in nodes
             if "EditText" in str(n[1] if len(n) > 1 else "")]
    if not edits:
        return False, {"expected": "composer EditText",
                       "actual": "focused, no EditText in tree",
                       "code": "focus-wrong-field"}
    last = edits[-1]
    return True, {"expected": "composer EditText",
                  "actual": "EditText path=%s" % (
                      last[0] if len(last) > 0 else "?"),
                  "code": "ok"}


# ---- Stage 4 (KB rebuild 2026-11-08): verdict engine + split send --
# The owner's send-with-error rule (2026-11-08): for owner/consult
# traffic a message that was set with a small, measurable error is
# SENT and reported, not silently dropped; the erred read-back copy
# is journalled so the difference can be judged. Canonicalisation
# (Class A: unicode form, bidi/zero-width controls, whitespace, line
# endings, smart quotes/dashes) consumes no margin. Class C is zero
# margin at any rate: truncation (head/tail loss), any digit change,
# any caller-named critical token missing. Bands on character error
# rate after canonicalisation: 0 = clean; <=0.1% clean-noted;
# <=1% sent-with-error; >1% hold. "strict" policy restores the old
# hash-exact-or-abort discipline.
import difflib
import re
import unicodedata

_BIDI = dict.fromkeys(
    [0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0xFEFF]
    + list(range(0x202A, 0x202F)) + list(range(0x2066, 0x206A)), None)


def _canon(s):
    s = unicodedata.normalize("NFC", s or "")
    s = s.translate(_BIDI)
    s = s.replace("\r\n", "\n").replace("\r", "\n")
    s = (s.replace("‘", "'").replace("’", "'")
          .replace("“", '"').replace("”", '"')
          .replace("–", "-").replace("—", "-"))
    s = re.sub(r"[ \t]+", " ", s)
    s = re.sub(r"\n{3,}", "\n\n", s)
    return s.strip()


def _digits(s):
    return re.findall(r"\d+", s or "")


def _lev_band(a, b, band):
    """Levenshtein distance, banded: returns the exact distance when
    it fits the band, else a value > band (a lower bound, which is
    all the margin bands need)."""
    la, lb = len(a), len(b)
    if abs(la - lb) > band:
        return band + 1
    INF = band + 1
    prev = [j if j <= band else INF for j in range(lb + 1)]
    for i in range(1, la + 1):
        lo = max(1, i - band)
        hi = min(lb, i + band)
        cur = [INF] * (lb + 1)
        if i <= band:
            cur[0] = i
        ca = a[i - 1]
        row_min = INF
        for j in range(lo, hi + 1):
            cost = 0 if ca == b[j - 1] else 1
            v = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            cur[j] = v if v <= band else INF
            if v < row_min:
                row_min = v
        if row_min > band:
            return band + 1
        prev = cur
    return prev[lb]


def _cer(a, b):
    """Character error rate between canonical strings. Common
    prefix/suffix stripping localises the difference (the normal
    case: a few local errors in a long text), so the banded
    Levenshtein on the differing middle is exact and cheap."""
    if a == b:
        return 0.0
    n = min(len(a), len(b))
    p = 0
    while p < n and a[p] == b[p]:
        p += 1
    s = 0
    while s < (n - p) and a[len(a) - 1 - s] == b[len(b) - 1 - s]:
        s += 1
    ma = a[p:len(a) - s if s else len(a)]
    mb = b[p:len(b) - s if s else len(b)]
    if not ma and not mb:
        return 0.0
    if len(ma) > 6000 or len(mb) > 6000:
        # Wholesale-difference fallback: windowed sampling estimate
        # (bounded cost; band precision is all the verdict needs).
        wins, wlen = 40, 250
        tot, cnt = 0.0, 0
        for i in range(wins):
            off = i * (max(len(ma), len(mb)) - wlen) // max(1, wins - 1)
            wa = ma[off:off + wlen]
            wb = mb[off:off + wlen]
            if not wa and not wb:
                continue
            band = max(48, abs(len(wa) - len(wb)) + 24)
            tot += _lev_band(wa, wb, band) / max(1, max(len(wa), len(wb)))
            cnt += 1
        return (tot / cnt) if cnt else 0.0
    band = max(48, abs(len(ma) - len(mb)) + 24)
    edits = _lev_band(ma, mb, band)
    return edits / max(1, max(len(a), len(b)))


def _verdict_engine(intended, recovered, critical):
    """Judge a recovered read-back against the intended text."""
    a, b = _canon(intended), _canon(recovered)
    fails = []
    if a and len(b) < len(a) and (a.startswith(b) or a.endswith(b)):
        fails.append("head-tail")  # truncated at either end
    elif a and len(b) < 0.85 * len(a):
        fails.append("gutted")
    elif a and len(b) > 1.15 * len(a) and a in b:
        fails.append("duplicated")
    if _digits(a) != _digits(b):
        fails.append("digits")
    for tok in critical or []:
        if tok and tok not in recovered:
            fails.append("critical-missing")
    cer = _cer(a, b)
    return {"cer": round(cer, 5), "class_c_fail": bool(fails),
            "class_c": fails,
            "readback_sha": hashlib.sha256(
                recovered.encode("utf-8")).hexdigest(),
            "readback_chars": len(recovered)}


def _digest_composer(win_pkg):
    """Recover the composer text from the service's tree model.
    Returns (text, chip_present): long pastes can collapse into a
    'Pasted content' chip above an empty composer, in which case the
    text is structurally unrecoverable from the tree."""
    dg = call("com.qebas.kbdriver.DIGEST", win_pkg,
              {"since": 0, "wait_ms": 0}, timeout=20.0)
    nodes = ((dg or {}).get("digest") or {}).get("nodes") or []
    comp = ""
    chip = False
    for n in nodes:
        cls = str(n[1]) if len(n) > 1 else ""
        t = (n[2] if len(n) > 2 else "") or ""
        d = (n[3] if len(n) > 3 else "") or ""
        if "pasted" in (t + " " + d).lower():
            chip = True
        if "EditText" in cls and len(t) > len(comp):
            comp = t
    return comp, chip


def _send_verdict(win_pkg, text, getres, spec, pre_chip_paths=None):
    """Decide whether a daemon-side set may be armed, and how the
    send will be reported. getres is the GET_TEXT result.
    v2 (KB-CHUNK-1112): chip presence + sender-side digest is
    diagnostic telemetry ONLY, never proof. chunk_state is one of
    VERIFIED / STAGED_UNVERIFIED / REJECTED / UNKNOWN:
    - VERIFIED: receiver-side readable content read back and matched
      within the standing tolerance (CER bands; exact digest match
      is the clean case). The band still records fidelity.
    - STAGED_UNVERIFIED: a fresh chip node and an empty editor, no
      readable payload. Staged, not proven.
    - REJECTED: definite evidence the chunk was not accepted as
      intended (class-C fail, CER > 1%).
    - UNKNOWN: ambiguous - digest unavailable, or the only chip is
      stale (predates this chunk)."""
    want = hashlib.sha256(text.encode("utf-8")).hexdigest()
    got = (getres or {}).get("sha256")
    if got == want:
        return {"band": "clean", "chunk_state": "VERIFIED", "cer": 0.0,
                "class_c_fail": False}
    policy = spec.get("policy") or "send_with_report"
    base = {"readback_sha": got,
            "readback_chars": (getres or {}).get("chars")}
    try:
        comp, chip = _digest_composer(win_pkg)
    except Exception:
        # Digest unreadable: the chunk may or may not have landed.
        # v2 reports UNKNOWN rather than crashing the exchange.
        v = {"band": "hold", "code": "digest-unavailable",
             "chunk_state": "UNKNOWN", "cer": None,
             "class_c_fail": False}
        v.update(base)
        return v
    if comp:
        v = _verdict_engine(text, comp, spec.get("critical") or [])
        v["recovered_via"] = "digest"
        v.update(base)
        if v["class_c_fail"]:
            v["band"] = "hold"
            v["chunk_state"] = "REJECTED"
        elif v["cer"] == 0:
            v["band"] = "clean"
            v["chunk_state"] = "VERIFIED"
        elif v["cer"] <= 0.001:
            v["band"] = "clean-noted"
            v["chunk_state"] = "VERIFIED"
        elif v["cer"] <= 0.01:
            v["band"] = "sent-with-error"
            v["chunk_state"] = "VERIFIED"
        else:
            v["band"] = "hold"
            v["chunk_state"] = "REJECTED"
        if v["band"] == "sent-with-error":
            v["readback_copy"] = comp[:20000]
        if policy == "strict" and v["band"] != "clean":
            v["band"] = "hold"
            v["chunk_state"] = "REJECTED"
            v["code"] = "strict"
        return v
    if chip:
        # A chip with no composer text: try the chip's own payload
        # before declaring the chunk unverified.
        snap = _chip_snapshot(win_pkg)
        if snap is None:
            v = {"band": "hold", "code": "unknown",
                 "chunk_state": "UNKNOWN", "cer": None,
                 "class_c_fail": False}
            v.update(base)
            return v
        paths, payloads = snap
        fresh = bool(pre_chip_paths is not None and
                     (paths - pre_chip_paths))
        for _path, payload in payloads:
            if pre_chip_paths is not None and \
                    _path in pre_chip_paths:
                continue  # stale node: never proof for this chunk
            pv = _verdict_engine(text, payload,
                                 spec.get("critical") or [])
            if not pv["class_c_fail"] and pv["cer"] <= 0.01:
                v = dict(pv)
                v["recovered_via"] = "chip-payload"
                v["chunk_state"] = "VERIFIED"
                v["band"] = ("clean" if pv["cer"] == 0 else
                             "clean-noted" if pv["cer"] <= 0.001 else
                             "sent-with-error")
                v["chip_fresh"] = fresh or pre_chip_paths is None
                if v["band"] == "sent-with-error":
                    v["readback_copy"] = payload[:20000]
                v.update(base)
                if policy == "strict" and v["band"] != "clean":
                    v["band"] = "hold"
                    v["chunk_state"] = "REJECTED"
                    v["code"] = "strict"
                return v
        if pre_chip_paths is not None and not fresh and paths:
            # The only chip predates this chunk: it may belong to an
            # earlier chunk. Ambiguous - stop, do not arm on it.
            v = {"band": "hold", "code": "stale-chip",
                 "chunk_state": "UNKNOWN", "cer": None,
                 "class_c_fail": False}
            v.update(base)
            return v
        v = {"band": "staged-unverified", "cer": None,
             "class_c_fail": False, "chunk_state": "STAGED_UNVERIFIED",
             "chip_fresh": fresh}
        v.update(base)
        return v
    if policy == "strict":
        v = {"band": "hold", "cer": None, "class_c_fail": False,
             "code": "mismatch", "chunk_state": "REJECTED"}
        v.update(base)
        return v
    # No readable content and no chip: the service accepted the set
    # (SET_TEXT returned ok) but nothing is observable. Labelled
    # honestly as staged-unverified; the old band name is kept so
    # callers that key on it keep working.
    v = {"band": "sent-with-error-unmeasured", "cer": None,
         "class_c_fail": False, "chunk_state": "STAGED_UNVERIFIED"}
    v.update(base)
    return v


def _paste_commit(win_pkg, launch_pkg, epoch, text, rec, saved_box):
    """Stage 7 paste road: put the text into the focused composer
    via the clipboard, the way the owner's hand-paste works - one
    commit down the app's own input path. Saves the owner's
    clipboard first (restored in the exchange's finally); aborts on
    owner touch at the commit moment. Returns None or a reason."""
    launch_app("com.termux", epoch)
    time.sleep(1.0)
    saved = sh("termux-clipboard-get") or ""
    saved_box["text"] = saved
    rec["clip_saved_chars"] = len(saved)
    tmp = os.path.join(HOME, "kb_paste_tmp.txt")
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    sh("termux-clipboard-set < " + tmp)
    try:
        os.remove(tmp)
    except Exception:
        pass
    launch_app(launch_pkg, epoch)
    time.sleep(1.2)
    st = call("com.qebas.kbdriver.STATUS", "status", {})
    if not st or st.get("pkg") != win_pkg:
        return "paste-foreground-lost"
    if not st.get("focused"):
        dg = call("com.qebas.kbdriver.DIGEST", win_pkg,
                  {"since": 0, "wait_ms": 0}, timeout=20.0)
        nodes = ((dg or {}).get("digest") or {}).get("nodes") or []
        edits = [n[0] for n in nodes if "EditText" in str(n[1])]
        if edits:
            call("com.qebas.kbdriver.CLICK_PATH", win_pkg,
                 {"path": edits[-1], "expect": "",
                  "epoch": int(epoch)}, timeout=12.0)
            time.sleep(0.8)
            st = call("com.qebas.kbdriver.STATUS", "status", {})
        if not st or not st.get("focused"):
            return "paste-no-focus"
    # v2 Fix 1: re-check the focused field after the window
    # switches above; a re-focus can land on the wrong control.
    fok, fdetail = _focus_check(win_pkg)
    rec["focus_check"] = fdetail
    if not fok:
        return "paste-no-focus"
    lt = int(st.get("last_touch_ms") or 0)
    if lt and (int(time.time() * 1000) - lt) < 3000:
        return "owner-touch"
    rish("input keyevent 279")
    time.sleep(0.8)
    rec["paste"] = True
    return None


def _send_anchor_fields(spec, entry, claim):
    """Anchor ticket (2026-12-05, Fix #4 live proof): the extras the
    daemon passes into SEND_VERIFIED / SEND_ARMED so the service's
    (26 Nov) anchor check and findSendControl actually run.
    anchor precedence: explicit caller anchor > expect_respondent >
    the stage-6 respondent claim (read from the live tree just
    before the send). send_resid: caller > atlas entry; absent =
    the service falls back to its structural heuristic. Returns a
    dict with only the non-empty extras (absent = no check)."""
    fields = {}
    anchor = (spec.get("anchor") or spec.get("expect_respondent")
              or claim or "")
    anchor = str(anchor).strip()
    if anchor:
        fields["anchor"] = anchor
    resid = (spec.get("send_resid")
             or (entry or {}).get("send_resid") or "")
    resid = str(resid).strip()
    if resid:
        fields["send_resid"] = resid
    return fields


def _send_armed_posted(result):
    """Anchor ticket (rev23): did the service post its ARMED marker
    for this send? True when the send succeeded, or when it failed
    after ARMED (click-failed, operator-disarmed). False for every
    pre-ARMED refusal (anchor-missing, no-send-control, no-node,
    not-armed-text-mismatch, aborted-touch, armed-post-failed) —
    those never opened a recon entry, so there is nothing to close.
    Used by the /act send_armed path (which has no exchange() to
    close the arm) to decide whether a terminal record is owed."""
    if not result:
        return False
    if result.get("ok"):
        return True
    return str(result.get("reason") or "") in (
        "click-failed", REASON_OPERATOR_DISARMED)


def _respondent_claim(win_pkg, entry):
    """Stage 6: read WHO is answering, per the atlas locator, from
    the live tree - never assumed from the package. Returns the
    claim string or None (no locator, or label unreadable). The
    claim is a claim: recorded as respondent_claimed, not verified
    identity."""
    loc = (entry or {}).get("respondent") or {}
    if loc.get("kind") != "header_text_prefix":
        return None
    prefixes = loc.get("prefixes") or []
    dg = call("com.qebas.kbdriver.DIGEST", win_pkg,
              {"since": 0, "wait_ms": 0}, timeout=20.0)
    nodes = ((dg or {}).get("digest") or {}).get("nodes") or []
    for n in nodes:
        t = (n[2] if len(n) > 2 else "") or ""
        if not t or len(t) > 60:
            continue
        y1 = n[6] if len(n) > 6 else 9999
        if isinstance(y1, (int, float)) and y1 > 300:
            continue
        for p in prefixes:
            if t.startswith(p):
                return t
    return None


_xchg = {}


# ---- Stage 5 (KB rebuild 2026-11-08): resident multi-part delivery.
# One job in (whole text + target + policy); the daemon chunks AT the
# target, paces the parts itself, journals every part, checkpoints to
# ~/kb_deliveries/<job>.json after each part, extracts ONCE at the
# end. Design per RESD-1108 (Claude) as amended by the owner:
# conservative chunking (atlas chunk_chars when the surface carries
# one, else 2400; hard cap 2554), paragraph boundaries first, adapt
# DOWN only (-30% when a part runs >2x the running median or its
# anchor is unbound; adaptation journalled), floor 500 chars (two
# floor failures -> HOLD floor-reached), one same-part retry on
# definite rejection only (v2), per-part verdicts from the
# stage-4 engine, parts carry the job tag and a
# final-part flag (no upfront N: adaptive re-chunking would make it
# a lie; the payload's own END sentinel is the completeness
# contract). A daemon death mid-job marks the job INTERRUPTED at
# boot - never auto-resumed; /deliver_resume continues it by
# explicit order only.
DELIV_DIR = os.path.join(HOME, "kb_deliveries")
_deliveries = {}
_delivery_lock = threading.Lock()
_delivery_active = {"job": None}

CHUNK_CAP = 2554
CHUNK_FLOOR = 500


def _chunk_text(text, ceiling):
    parts = []
    rest = text
    while rest:
        if len(rest) <= ceiling:
            parts.append(rest)
            break
        window = rest[:ceiling]
        cut = window.rfind("\n\n")
        if cut < ceiling * 0.4:
            cut = window.rfind("\n")
        if cut < ceiling * 0.4:
            cut = window.rfind(". ")
        if cut < 200:
            cut = ceiling
        parts.append(rest[:cut])
        rest = rest[cut:]
        if rest.startswith("\n\n"):
            rest = rest[2:]
        elif rest.startswith("\n"):
            rest = rest[1:]
    return [p for p in parts if p.strip()]


def _delivery_save(job):
    try:
        os.makedirs(DELIV_DIR, exist_ok=True)
        tmp = os.path.join(DELIV_DIR, job["job"] + ".json.tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(job, f, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, os.path.join(DELIV_DIR, job["job"] + ".json"))
    except Exception:
        pass


def _delivery_boot():
    """Mark jobs that were running when the daemon died as
    interrupted. Never auto-resume (RESD-1108 stage 2 rule)."""
    try:
        os.makedirs(DELIV_DIR, exist_ok=True)
        for name in os.listdir(DELIV_DIR):
            if not name.endswith(".json"):
                continue
            try:
                with open(os.path.join(DELIV_DIR, name),
                          encoding="utf-8") as f:
                    job = json.load(f)
            except Exception:
                continue
            if job.get("state") == "running":
                job["state"] = "interrupted"
                job["updated"] = time.strftime("%Y-%m-%dT%H:%M:%S+03:00")
                _delivery_save(job)
                receipt({"kind": "DELIVER_INTERRUPTED",
                         "job": job.get("job"),
                         "parts_sent": job.get("parts_sent")})
            _deliveries[job["job"]] = job
    except Exception:
        pass


def _delivery_run(job):
    """Worker: sends the job's remaining parts, then one wait."""
    short = job["job"][-6:]
    try:
        while job["remaining"]:
            part_text = job["remaining"][0]
            k = job["parts_sent"] + 1
            final = len(job["remaining"]) == 1
            # Stage 6: a respondent CHANGE stops the job at this
            # part boundary, before the part is sent. An unreadable
            # label (None) does not stop it - claims are claims.
            ctx = _delivery_ctx.get(job["job"]) or {}
            if job.get("respondent_claimed"):
                now_claim = _respondent_claim(
                    ctx.get("win_pkg") or job["pkg"], ctx.get("entry"))
                if now_claim and \
                        now_claim != job["respondent_claimed"]:
                    job["state"] = "held"
                    job["hold_reason"] = "respondent-changed:%s->%s" % (
                        job["respondent_claimed"], now_claim)
                    job["updated"] = time.strftime(
                        "%Y-%m-%dT%H:%M:%S+03:00")
                    _delivery_save(job)
                    receipt({"kind": "DELIVER_HELD", "job": job["job"],
                             "reason": job["hold_reason"]})
                    return
            marker = "[dlv-%s %d%s]\n" % (short, k,
                                          " final" if final else "")
            crit = [t for t in (job.get("critical") or [])
                    if t in part_text]
            spec = {"pkg": job["pkg"], "text": marker + part_text,
                    "send": True, "path": "split",
                    "display": job.get("display", "main"),
                    "policy": job.get("policy"),
                    "critical": crit,
                    "paste": bool(job.get("paste")),
                    "expect_respondent": job.get("expect_respondent")}
            # Background composer passthrough (Option (c)): the
            # caller-supplied composer target rides with the job so
            # the background exchange can build its tap;type chain.
            # Only when present — the main path never reads these.
            for _ck in ("composer_desc", "composer_n", "composer_xy"):
                if job.get(_ck) is not None:
                    spec[_ck] = job[_ck]
            t0 = time.time()
            resp = exchange(spec)
            wall = time.time() - t0
            verdict = resp.get("verdict") or {}
            band = verdict.get("band")
            chunk_state = verdict.get("chunk_state")
            job.setdefault("chunk_states", []).append(chunk_state)
            if chunk_state == "STAGED_UNVERIFIED":
                job["unverified_parts"] = \
                    job.get("unverified_parts", 0) + 1
            _calib_log({"job": job["job"], "app": job["pkg"],
                        "surface": (ctx.get("win_pkg") or job["pkg"]),
                        "chunk_size": job["ceiling"],
                        "result": chunk_state or band,
                        "failure_shape": resp.get("reason") or ""})
            receipt({"kind": "DELIVER_PART", "job": job["job"], "k": k,
                     "status": resp.get("status"), "band": band,
                     "chunk_state": chunk_state,
                     "reason": resp.get("reason"),
                     "sha256": hashlib.sha256(
                         part_text.encode("utf-8")).hexdigest(),
                     "ms": int(wall * 1000),
                     "ceiling": job["ceiling"]})
            if resp.get("status") != "sent":
                # Anchor ticket (rev26): an operator disarm is a
                # deterministic TERMINAL state — never retried,
                # never held for resume. No further part dispatches
                # after the operator intervenes. Checked before the
                # retry classifier, which must never see it.
                if resp.get("status") == STATUS_OPERATOR_DISARMED or \
                        resp.get("reason") == REASON_OPERATOR_DISARMED:
                    job["state"] = STATUS_OPERATOR_DISARMED
                    job["hold_reason"] = "operator-disarmed"
                    job["updated"] = time.strftime(
                        "%Y-%m-%dT%H:%M:%S+03:00")
                    _delivery_save(job)
                    receipt({"kind": "DELIVER_DISARMED",
                             "job": job["job"],
                             "reason": job["hold_reason"],
                             "part_index": k,
                             "part_sha256": hashlib.sha256(
                                 part_text.encode(
                                     "utf-8")).hexdigest()})
                    return
                # v2 Fix 2 retry rule: classify the failure first.
                job.setdefault("retries", {})
                kind = _classify_part_failure(resp)
                if kind == "size-limit":
                    # Split ONLY this failed chunk into smaller
                    # numbered pieces and verify each independently.
                    new_ceiling = job["ceiling"] // 2
                    if new_ceiling < CHUNK_FLOOR:
                        job["state"] = "held"
                        job["hold_reason"] = "floor-reached"
                    else:
                        pieces = _chunk_text(part_text, new_ceiling)
                        if len(pieces) <= 1:
                            job["state"] = "held"
                            job["hold_reason"] = (
                                "size-limit-unsplittable")
                        else:
                            job["remaining"] = (
                                pieces + job["remaining"][1:])
                            job["parts_total"] = (
                                job["parts_sent"] +
                                len(job["remaining"]))
                            receipt({"kind": "DELIVER_SPLIT",
                                     "job": job["job"], "k": k,
                                     "from": job["ceiling"],
                                     "to": new_ceiling,
                                     "pieces": len(pieces)})
                            job["ceiling"] = new_ceiling
                    if job["state"] == "held":
                        job["updated"] = time.strftime(
                            "%Y-%m-%dT%H:%M:%S+03:00")
                        _delivery_save(job)
                        receipt({"kind": "DELIVER_HELD",
                                 "job": job["job"],
                                 "reason": job["hold_reason"],
                                 "chunk_state": chunk_state,
                                 "part_index": k,
                                 "part_sha256": hashlib.sha256(
                                     part_text.encode(
                                         "utf-8")).hexdigest(),
                                 "part_text": part_text})
                        return
                    _delivery_save(job)
                    time.sleep(2)
                    continue
                if kind == "definite" and \
                        job["retries"].get(k, 0) < 1:
                    # Definite rejection, evidence the chunk was not
                    # accepted: retry this same chunk ONCE.
                    job["retries"][k] = job["retries"].get(k, 0) + 1
                    receipt({"kind": "DELIVER_RETRY",
                             "job": job["job"], "k": k,
                             "reason": resp.get("reason"),
                             "sha256": hashlib.sha256(
                                 part_text.encode("utf-8")).hexdigest(),
                             "attempt": job["retries"][k]})
                    _delivery_save(job)
                    time.sleep(2)
                    continue
                # Ambiguous, or the one retry already failed: stop
                # and report UNKNOWN with the exact chunk, the error
                # and the message copy. Never blind-retry.
                job["state"] = "held"
                job["hold_reason"] = "%s:%s" % (
                    resp.get("status"), resp.get("reason"))
                job["updated"] = time.strftime(
                    "%Y-%m-%dT%H:%M:%S+03:00")
                _delivery_save(job)
                receipt({"kind": "DELIVER_HELD", "job": job["job"],
                         "reason": job["hold_reason"],
                         "chunk_state": chunk_state,
                         "part_index": k,
                         "part_sha256": hashlib.sha256(
                             part_text.encode("utf-8")).hexdigest(),
                         "part_text": part_text})
                return
            claim = resp.get("respondent_claimed")
            if claim and not job.get("respondent_claimed"):
                job["respondent_claimed"] = claim
            job["remaining"].pop(0)
            job["parts_sent"] = k
            job["last_sent_text"] = marker + part_text
            job["bands"].append(band)
            job["walls"].append(int(wall))
            job["updated"] = time.strftime("%Y-%m-%dT%H:%M:%S+03:00")
            # Adapt down only: a slow part (>2x running median) or an
            # unbound anchor shrinks the ceiling for the remainder.
            walls = job["walls"]
            med = sorted(walls)[len(walls) // 2]
            slow = wall > 2 * max(med, 20)
            if slow and len(job["remaining"]) > 0:
                new_ceiling = int(job["ceiling"] * 0.7)
                if new_ceiling < CHUNK_FLOOR:
                    job["floor_hits"] = job.get("floor_hits", 0) + 1
                    if job["floor_hits"] >= 2:
                        job["state"] = "held"
                        job["hold_reason"] = "floor-reached"
                        _delivery_save(job)
                        return
                else:
                    rest = "\n\n".join(job["remaining"])
                    job["remaining"] = _chunk_text(rest, new_ceiling)
                    receipt({"kind": "DELIVER_ADAPT",
                             "job": job["job"],
                             "from": job["ceiling"], "to": new_ceiling,
                             "after_part": k})
                    job["ceiling"] = new_ceiling
            _delivery_save(job)
            time.sleep(2)
        job["state"] = "sent"
        _delivery_save(job)
        if job.get("expect"):
            last = job.get("last_sent_text") or ""
            w = exchange({"pkg": job["pkg"], "text": last,
                          "send": False, "wait_only": True,
                          "display": job.get("display", "main"),
                          "expect": job.get("expect"),
                          "patience_s": job.get("patience_s"),
                          "xchg": job["job"]})
            job["wait"] = {"status": w.get("status"),
                           "reason": w.get("reason"),
                           "reply": w.get("reply"),
                           "reply_chars": w.get("reply_chars")}
        job["state"] = "done"
        job["updated"] = time.strftime("%Y-%m-%dT%H:%M:%S+03:00")
        _delivery_save(job)
        receipt({"kind": "DELIVER_DONE", "job": job["job"],
                 "parts": job["parts_sent"], "bands": job["bands"],
                 "chunk_states": job.get("chunk_states"),
                 "unverified_parts": job.get("unverified_parts", 0),
                 "wait_status": (job.get("wait") or {}).get("status")})
    except Exception as e:
        job["state"] = "held"
        job["hold_reason"] = "exc:%s" % e
        _delivery_save(job)
    finally:
        _delivery_ctx.pop(job["job"], None)
        with _delivery_lock:
            if _delivery_active.get("job") == job["job"]:
                _delivery_active["job"] = None


_delivery_ctx = {}


def _delivery_start(job):
    with _delivery_lock:
        if _delivery_active.get("job"):
            return None
        _delivery_active["job"] = job["job"]
    entry, _ah = _atlas_entry(job["pkg"])
    _delivery_ctx[job["job"]] = {
        "entry": entry,
        "win_pkg": (entry or {}).get("window_pkg") or job["pkg"]}
    _deliveries[job["job"]] = job
    _delivery_save(job)
    threading.Thread(target=_delivery_run, args=(job,),
                     daemon=True).start()
    return job["job"]


# ---- Stage 4: /status cache - the supervisor's health probe must
# never queue behind exchange work on the service channel (the
# stage-3 named cause). A refresher thread owns the channel calls;
# /status answers from memory and reports the cache age.
_status_cache = {"ts": 0.0, "wedge": {"state": "indeterminate"},
                 "epoch": None}


def _status_refresher():
    while True:
        try:
            st = call("com.qebas.kbdriver.STATUS", "status", {},
                      timeout=2.0)
            if not st or not st.get("ok"):
                wedge = {"state": "indeterminate"}
            else:
                streak = int(st.get("root_null_streak") or 0)
                evc = int(st.get("ev_count") or 0)
                pkg_now = st.get("pkg") or ""
                if streak >= 5 and evc > 0 and pkg_now:
                    wedge = {"state": "anomaly",
                             "signature": "events-grow-nodes-zero",
                             "root_null_streak": streak,
                             "ev_count": evc, "pkg": pkg_now}
                else:
                    wedge = {"state": "ok", "root_null_streak": streak,
                             "ev_count": evc}
            er = call("com.qebas.kbdriver.EPOCH_GET", "any", {},
                      timeout=3.0)
            _status_cache["wedge"] = wedge
            _status_cache["epoch"] = (er or {}).get("epoch")
            _status_cache["ts"] = time.time()
        except Exception:
            pass
        time.sleep(4)


_last_reply_sha = [""]


def exchange(spec):
    """Composite router (Option (c)): display=background goes to the
    vscreen route; display=main (or absent) goes to _exchange
    exactly as before. /send and _delivery_run call exchange() and
    get routing for free. Feature B: a main-display SEND registers
    its cancel handle (act_id from the spec, generated when
    absent) so POST /abort can find it; the handle is detached in
    the finally, after _exchange's own terminal receipt."""
    if _display_of(spec) == "background":
        return bg_exchange(spec)
    if _display_of(spec) not in ("main", "background"):
        return {"status": "error", "reason": "bad-display"}
    if spec.get("send"):
        handle = _abort_register("main", spec.get("act_id"))
        try:
            with _exchange_lock:
                return _exchange(spec)
        finally:
            _abort_unregister("main", handle)
    with _exchange_lock:
        return _exchange(spec)


def _exchange(spec):
    t0 = time.time()
    t0_str = time.strftime("%Y-%m-%dT%H:%M:%S+03:00")
    pkg = spec.get("pkg", "")
    text = spec.get("text", "")
    send = bool(spec.get("send", False))
    rec = {"pkg": pkg, "chars": len(text),
           "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
           "send": send}
    if send and _recon.get("quarantined"):
        receipt({"kind": "EXCHANGE_REFUSED", "reason": "quarantine",
                 "pkg": pkg, "sha256": rec["sha256"],
                 "quarantined_jobs": sorted(_recon["quarantined"].keys())})
        return {"status": "refused", "reason": "quarantine",
                "quarantined_jobs": sorted(_recon["quarantined"].keys())}
    if spec.get("xchg"):
        rec["xchg"] = spec["xchg"]
    _lastjob(phase="exchange", pkg=pkg, sha256=rec["sha256"],
             chars=rec["chars"], send=send)
    modified_a11y = None
    restore_to = None
    screen_guard = None
    paste_saved = {"text": None}

    def done(status, **kw):
        rec["status"] = status
        rec["ms"] = int((time.time() - t0) * 1000)
        rec.update(kw)
        aid = _abort_current_act_id("main")
        if aid is not None:
            rec["act_id"] = aid
        if rec.get("send"):
            armed_job = _recon_close(rec["sha256"], t0_str)
            if armed_job and "armed_job" not in rec:
                rec["armed_job"] = armed_job
        receipt(rec)
        _lastjob(phase="idle",
                 last_outcome={"status": status, "pkg": pkg,
                               "sha256": rec["sha256"],
                               "reason": kw.get("reason"),
                               "ms": rec["ms"]})
        out = {"status": status, **kw}
        if rec.get("respondent_claimed"):
            out["respondent_claimed"] = rec["respondent_claimed"]
        return out

    try:
        # Banking gate: never run inside the bank room.
        if os.path.exists(BANK_FLAG):
            return done("aborted", reason="bank-mode")
        if any(s in pkg.lower() for s in NEVER_SUBSTR):
            return done("aborted", reason="never-list")
        if pkg not in ALLOW:
            return done("aborted", reason="not-allowlisted")

        # Atlas resolution: the package a caller names may be the
        # atlas package (e.g. the Bard app) while its window lives
        # under another package (the Google app). All foreground,
        # focus, send and extraction work below targets the WINDOW
        # package; launches go through the atlas package.
        entry, atlas_hash = _atlas_entry(pkg)
        win_pkg = (entry or {}).get("window_pkg") or pkg
        launch_pkg = (entry or {}).get("package") or pkg
        pat_ms = int((entry or {}).get("patience_s") or 120) * 1000
        rec["window_pkg"] = win_pkg
        rec["atlas"] = {"id": (entry or {}).get("id"),
                        "status": (entry or {}).get("status")
                        if entry else "missing-defaults",
                        "hash": atlas_hash}

        # On-demand enable: leave the list exactly as found.
        # modified_a11y only records that THIS job added the
        # service; the finally block removes just our component
        # (v5.1.0, RT finding 3) instead of restoring the
        # whole saved list.
        current = a11y_get()
        if SVC not in current:
            modified_a11y = current
            a11y_put((current + ":" + SVC) if current else SVC,
                     via_verb=False)
            rec["svc_on_demand"] = True
        st = service_up()
        if not st:
            return done("aborted", reason="service-unavailable")
        if not st.get("ok"):
            # The service holds a token ours does not match (its
            # private store survived something ours did not).
            return done("aborted", reason="auth-mismatch")

        fg = st.get("pkg", "")
        if any(s in fg.lower() for s in NEVER_SUBSTR):
            return done("aborted", reason="sensitive-foreground")
        # The owner's app, captured before anything moves: every exit
        # from here on restores it in the finally block. fg passed the
        # sensitive check above, so restoring to it is safe.
        if fg and fg not in (win_pkg, launch_pkg, "com.termux"):
            restore_to = fg
        # Screen guard: an exchange (plus a long generated answer) can
        # outlast the owner's screen timeout; hold the display awake
        # and restore his exact timeout afterwards. Settings go via
        # rish - plain Termux settings access throws.
        try:
            cur_to = rish("settings get system screen_off_timeout").strip()
            if cur_to.isdigit() and int(cur_to) < 600000:
                rish("settings put system screen_off_timeout 600000")
                screen_guard = int(cur_to)
                rec["screen_guard_from"] = screen_guard
        except Exception:
            screen_guard = None
        # Owner-touch admission gate (Kimi Q6d), hardened per
        # Aragon Q5 + Claude FIX-1106 Q4: a 12-second quiet gap
        # AND no input-method window up (a visible IME means he is
        # mid-typing even between taps), up to 30 s, instead of
        # yanking the screen mid-use or mid-read.
        if not spec.get("urgent"):
            tw0 = time.time()
            while True:
                # Feature B: an abort requested while waiting for
                # the owner to go quiet ends the send here, before
                # anything is typed or sent.
                if _main_abort_requested():
                    return done("aborted", reason="aborted")
                lt = int(st.get("last_touch_ms") or 0)
                idle = int(time.time() * 1000) - lt
                if (not lt or idle >= 12000) \
                        and not st.get("ime_present"):
                    break
                if time.time() - tw0 > 30:
                    break
                time.sleep(2)
                st2 = call("com.qebas.kbdriver.STATUS", "status",
                           {}, timeout=2.0)
                if st2 and st2.get("ok"):
                    st = st2
            rec["touch_wait_ms"] = int((time.time() - tw0) * 1000)
        # The epoch fences every actuating verb from here on; fetch
        # it AFTER the touch gate so it is as fresh as possible.
        er = call("com.qebas.kbdriver.EPOCH_GET", "any", {})
        epoch = (er or {}).get("epoch")
        if epoch is None:
            return done("aborted", reason="no-epoch")
        rec["epoch"] = epoch
        if fg != win_pkg:
            launch_app(launch_pkg, epoch)
            time.sleep(1.5)
            st = call("com.qebas.kbdriver.STATUS", "status", {})
            if not st or st.get("pkg") != win_pkg:
                return done("aborted", reason="cannot-foreground")
        if not st.get("focused"):
            # Cold start: tap the composer through the service's
            # own model - CLICK_PATH on the digest's last EditText
            # node (in a conversation the composer is the only one).
            # The old road (shell uiautomator dump + rish input tap)
            # was doubly rish-walled, and the dump's transient
            # UiAutomation collides with the live service binding
            # (KB-A/KB-K Q1) - it is what made cold starts abort
            # no-focused-field while the composer sat visible.
            dg = call("com.qebas.kbdriver.DIGEST", win_pkg,
                      {"since": 0, "wait_ms": 0}, timeout=20.0)
            nodes = ((dg or {}).get("digest") or {}).get("nodes") or []
            edits = [n[0] for n in nodes if "EditText" in str(n[1])]
            if edits:
                call("com.qebas.kbdriver.CLICK_PATH", win_pkg,
                     {"path": edits[-1], "expect": "",
                      "epoch": int(epoch)}, timeout=12.0)
                time.sleep(0.8)
                st = call("com.qebas.kbdriver.STATUS", "status", {})
            if not st or not st.get("focused"):
                return done("aborted", reason="no-focused-field")

        # Stage 6: respondent claim, read from the live tree after
        # foregrounding and BEFORE anything is set or sent. A caller
        # that requires a named respondent is gated here.
        claim = _respondent_claim(win_pkg, entry)
        rec["respondent_claimed"] = claim
        if spec.get("expect_respondent") and \
                claim != spec["expect_respondent"]:
            return done("aborted", reason="respondent-mismatch",
                        respondent_claimed=claim)
        phases = {}
        # v2 Fix 1: explicit focused-field check before anything
        # is typed. The cold-start tap above may have re-focused
        # the composer; this verifies the result instead of
        # assuming it. Skipped for wait-only passes (no typing).
        if not spec.get("wait_only"):
            fok, fdetail = _focus_check(win_pkg)
            rec["focus_check"] = fdetail
            if not fok:
                return done("aborted", reason=fdetail["code"],
                            phases=phases, focus=fdetail)
        # Anchor ticket (2026-12-05, Fix #4): the expected chat
        # anchor + send-control resid for this send, derived once
        # here and passed to both send verbs below. The service
        # re-verifies the anchor in the target window at send
        # time, so a window change between the claim and the click
        # is caught instead of sending into the wrong chat.
        # (rec["anchor"] below, set during extraction, is the
        # unrelated sent-message anchor for QUIET_COPY — these
        # keys are deliberately distinct.)
        send_fields = _send_anchor_fields(
            spec, entry, rec.get("respondent_claimed"))
        rec["send_anchor"] = send_fields.get("anchor")
        rec["send_resid"] = send_fields.get("send_resid")
        if spec.get("wait_only"):
            # Stage 4 split: the send already happened in /send; this
            # pass runs only the extraction below.
            pass
        elif send and spec.get("path") == "split":
            # Stage 4 daemon-side verified send: SET_TEXT, GET_TEXT,
            # verdict engine, SEND_ARMED - the send/wait split at the
            # service-verb level. Returns as soon as the send is
            # decided; the reply is harvested by a separate /wait.
            # Stage 7: with "paste": true the text enters via the
            # clipboard instead (flagged surfaces only).
            # v2 Fix 2: snapshot the chip nodes BEFORE the text
            # enters the composer, so the verdict can tell a fresh
            # chip for this chunk from a stale one.
            _pre_chip = _chip_snapshot(win_pkg)
            pre_chip_paths = _pre_chip[0] if _pre_chip else None
            t_ph = time.time()
            # Feature B: abort before anything is typed — the
            # composer stays exactly as found.
            if _main_abort_requested():
                return done("aborted", reason="aborted",
                            phases=phases)
            if spec.get("paste"):
                if not (entry or {}).get("paste_allowed"):
                    return done("aborted", reason="paste-not-enabled",
                                phases=phases)
                perr = _paste_commit(win_pkg, launch_pkg, epoch, text,
                                     rec, paste_saved)
                if perr:
                    return done("aborted", reason=perr, phases=phases)
                phases["paste_ms"] = int((time.time() - t_ph) * 1000)
            else:
                r = call_text("com.qebas.kbdriver.SET_TEXT", win_pkg,
                              text, fields={"epoch": int(epoch)})
                if not r or not r.get("ok"):
                    return done("aborted", reason="set-text-failed",
                                phases=phases)
            g = call("com.qebas.kbdriver.GET_TEXT", win_pkg, {})
            verdict = _send_verdict(win_pkg, text, g, spec,
                            pre_chip_paths=pre_chip_paths)
            verdict["via"] = "paste" if spec.get("paste") else "set"
            if spec.get("paste") and \
                    verdict.get("band") == "sent-with-error-unmeasured" \
                    and verdict.get("readback_chars") == 0:
                # The paste landed as NOTHING (no chip, no text):
                # a landing failure, not a fidelity drift - the
                # distinct stage-7 code, and never armed.
                verdict["band"] = "hold"
                verdict["code"] = "paste-mismatch"
            phases["verdict_ms"] = int((time.time() - t_ph) * 1000)
            rec["verdict"] = {k: v for k, v in verdict.items()
                              if k != "readback_copy"}
            if verdict.get("readback_copy"):
                rec["verdict"]["readback_copy"] = verdict["readback_copy"]
            if verdict["band"] == "hold":
                call("com.qebas.kbdriver.CLEAR", win_pkg,
                     {"epoch": int(epoch)})
                return done("aborted",
                            reason="verify-" + str(verdict.get(
                                "code", "held")),
                            phases=phases, verdict=rec["verdict"])
            t_ph = time.time()
            send_flds = {"epoch": int(epoch)}
            send_flds.update(send_fields)
            # Feature B: the atomic commit boundary — the flag
            # flips here, BEFORE the SEND_ARMED broadcast leaves
            # the daemon. An abort after this point is too late.
            if not _main_commit_check():
                return done("aborted", reason="aborted",
                            phases=phases, verdict=rec["verdict"])
            r = call_text("com.qebas.kbdriver.SEND_ARMED", win_pkg, text,
                          timeout=15.0,
                          fields=send_flds)
            phases["send_ms"] = int((time.time() - t_ph) * 1000)
            if not r or not r.get("ok"):
                reason = (r or {}).get("reason", "send-failed")
                # Anchor ticket (rev26): an operator disarm is a
                # deterministic terminal status, not an abort — the
                # delivery loop terminates the job on it (never
                # retried, never held for resume).
                status = (STATUS_OPERATOR_DISARMED
                          if reason == REASON_OPERATOR_DISARMED
                          else "aborted")
                return done(status,
                            reason=reason,
                            phases=phases, verdict=rec["verdict"])
            aj = _recon_close(rec["sha256"], t0_str)
            if aj:
                rec["armed_job"] = aj
            xchg = "xchg-%d" % int(time.time() * 1000)
            _xchg[xchg] = {"pkg": pkg, "text": text,
                           "sha256": rec["sha256"], "ts": t0_str,
                           "wait_outcome": None}
            rec["xchg"] = xchg
            return done("sent", verified=(verdict["band"] == "clean"),
                        verdict=rec["verdict"], job_id=xchg,
                        phases=phases)
        elif send:
            # Composite (v4.0): set + hash-verify + Send in ONE trip
            # inside the service. The verify discipline is identical;
            # the dead air between typing and sending is gone.
            t_ph = time.time()
            send_flds = {"epoch": int(epoch)}
            send_flds.update(send_fields)
            # Feature B: the atomic commit boundary — see the
            # SEND_ARMED path above.
            if not _main_commit_check():
                return done("aborted", reason="aborted",
                            phases=phases)
            r = call_text("com.qebas.kbdriver.SEND_VERIFIED", win_pkg, text,
                          timeout=30.0,
                          fields=send_flds)
            phases["send_ms"] = int((time.time() - t_ph) * 1000)
            if not r or not r.get("ok"):
                reason = (r or {}).get("reason", "send-failed")
                # Anchor ticket (rev26): see the split path above.
                status = (STATUS_OPERATOR_DISARMED
                          if reason == REASON_OPERATOR_DISARMED
                          else "aborted")
                return done(status,
                            reason=reason,
                            phases=phases)
            if spec.get("wait") is False:
                # Send-only (intermediate parts): no extraction.
                return done("sent", verified=True, phases=phases)
        else:
            r = call_text("com.qebas.kbdriver.SET_TEXT", win_pkg, text,
                          fields={"epoch": int(epoch)})
            if not r or not r.get("ok"):
                return done("aborted", reason="set-text-failed")
            r = call("com.qebas.kbdriver.GET_TEXT", win_pkg, {})
            want = hashlib.sha256(text.encode("utf-8")).hexdigest()
            if not r or r.get("sha256") != want:
                call("com.qebas.kbdriver.CLEAR", win_pkg,
                     {"epoch": int(epoch)})
                return done("aborted", reason="verify-mismatch")
            return done("ok", verified=True, phases=phases)
        # Atlas gate: on surfaces whose copy road is unmapped or known
        # destructive (extraction_allowed false), a successful send
        # ends the job - no anchor hunt, no QUIET_COPY. The reply is
        # simply not harvested; the receipt says why.
        if entry is not None and entry.get("extraction_allowed") is False:
            return done("ok", verified=True, reply="",
                        extraction="gated-by-atlas", phases=phases)
        # Extraction, validated (v3.4): WAIT_QUIET can settle during a
        # pause in a long generation, when the bottom-most Copy control
        # still belongs to the PREVIOUS reply - the clipboard then
        # returns the old answer and v3.3 happily reported it as new
        # (the EL-1105 election exchange, 2026-11-05). A candidate is
        # accepted only if it is non-empty, differs from the last
        # reply when it is long, and contains the caller's "expect"
        # marker when one was given. Otherwise wait and copy again;
        # after 3 attempts the exchange aborts as extract-stale
        # instead of lying.
        expect = spec.get("expect") or None
        # Anchor (Kimi Q3): locate my own sent message; QUIET_COPY
        # will only accept a Copy control below it, so the previous
        # reply's control is ineligible by construction. The marker /
        # changed-hash validation below stays as the backstop.
        t_ph = time.time()
        ra = call_text("com.qebas.kbdriver.FIND_ANCHOR", win_pkg, text,
                       timeout=15.0, fields={})
        phases["anchor_ms"] = int((time.time() - t_ph) * 1000)
        anchor_bottom = -1
        if ra and ra.get("ok") and ra.get("bottom") is not None:
            anchor_bottom = int(ra["bottom"])
        rec["anchor"] = "bound" if anchor_bottom >= 0 else "unbound"
        reply = None
        cand = ""
        attempts = 0
        t_ph = time.time()
        while attempts < 3:
            attempts += 1
            qc_job = new_job("quiet_copy")
            r = call("com.qebas.kbdriver.QUIET_COPY", win_pkg,
                     {"quiet_ms": 2000, "max_ms": pat_ms,
                      "descs": "Copy message,Copy",
                      "anchor_bottom": anchor_bottom,
                      "epoch": int(epoch),
                      "anchor_b64": base64.b64encode(
                          text.encode("utf-8")).decode()},
                     timeout=pat_ms / 1000.0 + 10.0, job=qc_job,
                     stall_watch=True)
            if not r or not r.get("ok"):
                return done("aborted",
                            reason=(r or {}).get("reason", "extract-timeout"),
                            phases=phases)
            time.sleep(0.4)
            # Clipboard reads are empty while Termux is backgrounded.
            launch_app("com.termux", epoch)
            time.sleep(1.1)
            cand = sh("termux-clipboard-get") or ""
            # Validation is string work - it does not need the target
            # back in front. v3.4 returned to the target here for a
            # foreground check left over from the design that ENDED
            # at the target; with the owner's restore in the finally
            # block, that stop was pure overhead (an extra window
            # switch in front of him). The target is re-foregrounded
            # only when another copy attempt is actually needed.
            cand_sha = hashlib.sha256(cand.encode("utf-8")).hexdigest()
            same_as_last = cand_sha == _last_reply_sha[0] and len(cand) > 200
            expect_missing = bool(expect) and expect not in cand
            if cand and not same_as_last and not expect_missing:
                reply = cand
                _last_reply_sha[0] = cand_sha
                break
            rec.setdefault("extract_retries", []).append(
                {"attempt": attempts, "chars": len(cand),
                 "same_as_last": bool(same_as_last),
                 "expect_missing": bool(expect_missing)})
            if attempts < 3:
                launch_app(launch_pkg, epoch)
                time.sleep(1.0)
                st = call("com.qebas.kbdriver.STATUS", "status", {})
                if not st or st.get("pkg") != win_pkg:
                    return done("aborted", reason="foreground-changed",
                                reply=cand)
                time.sleep(4)
        phases["extract_ms"] = int((time.time() - t_ph) * 1000)
        if reply is None:
            return done("aborted", reason="extract-stale", reply=cand,
                        extract_attempts=attempts, phases=phases)
        return done("ok", verified=True, reply=reply,
                    reply_chars=len(reply), extract_attempts=attempts,
                    phases=phases)
    finally:
        epi = {"kind": "exchange-epilogue"}
        if screen_guard is not None:
            try:
                rish("settings put system screen_off_timeout %d" % screen_guard)
                back = rish("settings get system screen_off_timeout").strip()
                epi["screen_guard_restored"] = (back == str(screen_guard))
            except Exception:
                epi["screen_guard_restored"] = False
        if paste_saved.get("text") is not None:
            # Stage 7 residue duty: the owner's clipboard goes back
            # exactly as found, whatever the send's outcome was.
            try:
                launch_app("com.termux", epoch)
                tmp = os.path.join(HOME, "kb_paste_tmp.txt")
                with open(tmp, "w", encoding="utf-8") as f:
                    f.write(paste_saved["text"])
                sh("termux-clipboard-set < " + tmp)
                os.remove(tmp)
                receipt({"kind": "CLIP_RESTORED",
                         "chars": len(paste_saved["text"])})
            except Exception:
                receipt({"kind": "CLIP_RESTORE_FAILED"})
            paste_saved["text"] = None
        if restore_to:
            # Restore only a foreground WE put there (the target, or
            # Termux from the clipboard detour). If the owner has
            # already moved somewhere himself, leave his screen alone.
            try:
                # Foreground from the service's own model over the
                # channel - the old rish dumpsys read died with the
                # bridge and left the restore decision blind
                # (drill 2026-11-06 21:31: left-as-found with an
                # empty name while rish was dead).
                st_now = call("com.qebas.kbdriver.STATUS", "status", {})
                cur_pkg = (st_now or {}).get("pkg", "")
                if cur_pkg in ("com.termux", win_pkg, launch_pkg):
                    launch_app(restore_to)
                    epi["restored_fg"] = restore_to
                else:
                    epi["restored_fg"] = "left-as-found:" + cur_pkg
            except Exception:
                pass
        if modified_a11y is not None:
            # v5.1.0 (keypilot-fixes-2026-11-26, RT finding 3):
            # surgical remove - re-read the current list, drop
            # only our own component, write back. The old full
            # snapshot restore overwrote any change the owner made
            # mid-job. The bank flow's full restore is untouched:
            # no other a11y_put call site exists in this file,
            # and the bank gate aborts before any list change.
            # Runs before receipt(epi) so the outcome is recorded.
            # If the surgical write fails, the service stays
            # enabled (fail-safe: the next job sees it present
            # and leaves the list alone).
            try:
                cur = a11y_get()
                parts = [p for p in cur.split(":")
                         if p and p != SVC]
                a11y_put(":".join(parts), via_verb=True)
                epi["a11y_restored"] = "surgical-remove"
            except Exception:
                epi["a11y_restored"] = "surgical-remove-failed"
        if len(epi) > 1:
            receipt(epi)


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(n) if n else b""
        try:
            data = json.loads(body.decode("utf-8")) if body else {}
        except Exception:
            data = {}
        # Feature B: only the background-/act busy branch changes
        # the status (409); every other reply stays 200.
        status_code = 200
        if self.path == "/armed":
            # The service's write-ahead marker, posted synchronously
            # BEFORE a send clicks (Claude FIX-1106 Q1). Landing it
            # in the receipts means a restarted daemon can still
            # tell a half-done exchange from idle.
            if data.get("t") != TOKEN and not _auth_ok(self):
                out = {"ok": False, "reason": "auth"}
            else:
                _armed[data.get("job")] = data
                receipt({"kind": "EXCHANGE_ARMED",
                         "job": data.get("job"),
                         "seq": data.get("seq"),
                         "text_hash": data.get("text_hash")})
                _lastjob(phase="send_armed", job=data.get("job"),
                         seq=data.get("seq"),
                         text_hash=data.get("text_hash"))
                _recon_armed(data.get("job"), data.get("text_hash"))
                out = {"ok": True}
        elif self.path == "/progress":
            if data.get("t") != TOKEN and not _auth_ok(self):
                out = {"ok": False, "reason": "auth"}
            else:
                if data.get("job"):
                    _progress[data["job"]] = time.time()
                out = {"ok": True}
        elif self.path == "/result":
            # The service stamps its posts with the token once one is
            # configured; before that, posts are accepted (bootstrap).
            if _svc_token_active[0] and data.get("t") != TOKEN \
                    and not _auth_ok(self):
                out = {"ok": False, "reason": "auth"}
            else:
                job = data.get("job")
                if job:
                    with _jobs_lock:
                        ev = _jobs.setdefault(job,
                                              {"event": threading.Event(),
                                               "result": None})
                        ev["result"] = data
                        ev["event"].set()
                out = {"ok": True}
        elif not _auth_ok(self):
            payload = json.dumps({"ok": False, "reason": "auth"}).encode()
            self.send_response(403)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        elif self.path == "/epoch/bump":
            reason = str(data.get("reason", "bump"))[:40]
            r = call("com.qebas.kbdriver.EPOCH_BUMP", "any",
                     {"reason": reason})
            out = {"epoch": (r or {}).get("epoch")}
        elif self.path == "/abort":
            # Feature B: cancel an in-flight mutating job on one
            # display. Auth is enforced by the gate above (an
            # unauthenticated call never reaches this branch).
            # display: "main" / "background"; optional act_id
            # (a mismatch is refused, never applied to the wrong
            # job); optional release_turn (default true — an
            # aborted background job must not hold the shared
            # kbdriver-bg turn; false lets the caller inspect a
            # partial act chain first, then release).
            display = _display_of(data)
            if display not in ("main", "background"):
                out = {"status": "error", "reason": "bad-display"}
            else:
                out = _abort_request(display, data.get("act_id"),
                                     data.get("release_turn", True))
        elif self.path == "/act":
            # Epoch-fenced primitives for the plan executor. The
            # service itself refuses a stale epoch; the daemon adds
            # the standing gates (bank flag, never-list, allowlist).
            pkg = data.get("pkg", "")
            kind = data.get("kind", "")
            epoch = data.get("epoch")
            if os.path.exists(BANK_FLAG):
                out = {"ok": False, "reason": "bank-mode"}
            elif any(s in pkg.lower() for s in NEVER_SUBSTR):
                out = {"ok": False, "reason": "never-list"}
            elif pkg not in ALLOW:
                out = {"ok": False, "reason": "not-allowlisted"}
            elif _display_of(data) not in ("main", "background"):
                out = {"ok": False, "reason": "bad-display"}
            elif _display_of(data) == "background":
                # Background branch: after the bank/never-list/
                # allowlist gates, BEFORE the epoch check (background
                # has no epoch). Serialised on _bg_lock (an RLock —
                # _bg_act's helpers take it again); separate from
                # the :8773 main-display locks. Feature B: the lock
                # is taken NON-BLOCKING here — a second concurrent
                # mutating /act on this display fails fast with 409
                # busy instead of queueing behind a slow chain.
                # Read-only endpoints never take this path, so they
                # never 409. The job registers its cancel handle
                # while holding the lock, and an _AbortError raised
                # anywhere inside becomes the clean aborted reply.
                if not _bg_lock.acquire(blocking=False):
                    status_code = 409
                    out = {"ok": False, "reason": "busy"}
                else:
                    _bg_handle_act = _abort_register(
                        "background", data.get("act_id"))
                    try:
                        try:
                            out = _bg_act(data)
                        except _AbortError:
                            out = {"ok": False, "reason": "aborted"}
                        if isinstance(out, dict):
                            out["act_id"] = _bg_handle_act["act_id"]
                    finally:
                        _abort_unregister("background",
                                          _bg_handle_act)
                        _bg_lock.release()
            elif epoch is None:
                out = {"ok": False, "reason": "no-epoch"}
            elif kind == "tap":
                desc = str(data.get("desc", ""))
                max_ms = int(data.get("max_ms", 15000))
                r = call("com.qebas.kbdriver.WAIT_TAP", pkg,
                         {"desc": desc, "max_ms": max_ms,
                          "epoch": int(epoch)},
                         timeout=max_ms / 1000.0 + 10.0)
                out = {"ok": bool(r and r.get("ok")),
                       "reason": (r or {}).get("reason")}
            elif kind == "tap_n":
                # Tap-by-number (2026-12-07): taps element N from
                # the most recent digest list. The allowlist +
                # epoch gates above already applied; _main_tap_n
                # re-dumps and refuses on a stale list hash.
                out = _main_tap_n(pkg, data.get("n"),
                                  data.get("list_hash"), int(epoch),
                                  seq=data.get("seq"),
                                  boot_id=data.get("boot_id"),
                                  fmt=data.get("format"),
                                  interactive=bool(
                                      data.get("interactive")),
                                  coords=bool(data.get("coords")))
            elif kind == "set_text":
                text = data.get("text", "")
                b64 = base64.b64encode(text.encode("utf-8")).decode()
                r = call("com.qebas.kbdriver.SET_TEXT", pkg,
                         {"b64": b64, "epoch": int(epoch)})
                if not r or not r.get("ok"):
                    out = {"ok": False,
                           "reason": (r or {}).get("reason", "set-failed")}
                else:
                    g = call("com.qebas.kbdriver.GET_TEXT", pkg, {})
                    want = hashlib.sha256(text.encode("utf-8")).hexdigest()
                    ok = bool(g and g.get("sha256") == want)
                    out = {"ok": ok, "verified": ok,
                           "reason": None if ok else "verify-mismatch"}
            elif kind == "send_armed":
                # v5.0: the second half of the split send. The
                # composer must already hold exactly this text; the
                # service posts ARMED, then clicks. Journalled by
                # the executor like any other act. Feature B: the
                # job registers its cancel handle and the commit
                # flag flips immediately before the SEND_ARMED
                # dispatch — an abort before that point ends here
                # with a terminal aborted receipt and NO broadcast.
                text = data.get("text", "")
                b64 = base64.b64encode(text.encode("utf-8")).decode()
                t0_str = time.strftime("%Y-%m-%dT%H:%M:%S+03:00")
                flds = {"b64": b64, "epoch": int(epoch)}
                # Anchor ticket (Fix #4): the plan executor may
                # supply the same anchor/send_resid as a send.
                if data.get("anchor"):
                    flds["anchor"] = str(data.get("anchor"))
                if data.get("send_resid"):
                    flds["send_resid"] = str(data.get("send_resid"))
                sha = hashlib.sha256(
                    text.encode("utf-8")).hexdigest()
                _main_handle_act = _abort_register(
                    "main", data.get("act_id"))
                try:
                    if not _main_commit_check():
                        # Pre-commit abort: no broadcast was
                        # dispatched, so no ARMED marker exists and
                        # no recon entry is opened or closed — the
                        # terminal aborted receipt is the record.
                        receipt({"kind": "EXCHANGE", "send": True,
                                 "sha256": sha,
                                 "status": "aborted",
                                 "reason": "aborted",
                                 "via": "act-send_armed"})
                        out = {"ok": False, "reason": "aborted",
                               "sha256": sha,
                               "act_id": _main_handle_act["act_id"]}
                    else:
                        r = call("com.qebas.kbdriver.SEND_ARMED", pkg,
                                 flds, timeout=15.0)
                        sha = (r or {}).get("sha256") or sha
                        if _send_armed_posted(r):
                            # Anchor ticket (rev23): the service posted
                            # ARMED before it clicked, opening a recon
                            # entry; the /act path has no exchange() to
                            # close it, so the terminal record is written
                            # here — otherwise the next boot quarantines
                            # it as a dangling send (false positive).
                            # Only when ARMED was actually posted: a
                            # pre-ARMED refusal opens no entry, and its
                            # terminal record must not mask a killed send
                            # of the same text (see _recon_import).
                            receipt({"kind": "EXCHANGE", "send": True,
                                     "sha256": sha,
                                     "status": ("sent" if r.get("ok")
                                                else STATUS_OPERATOR_DISARMED
                                                if (r or {}).get("reason")
                                                == REASON_OPERATOR_DISARMED
                                                else "aborted"),
                                     "reason": (r or {}).get("reason"),
                                     "via": "act-send_armed"})
                            _recon_close(sha, t0_str)
                        out = {"ok": bool(r and r.get("ok")),
                               "reason": (r or {}).get("reason"),
                               "sha256": sha,
                               "act_id": _main_handle_act["act_id"],
                               "recipient_identity_status": (r or {}).get(
                                   "recipient_identity_status")}
                finally:
                    _abort_unregister("main", _main_handle_act)
            elif kind == "setting_get":
                r = call("com.qebas.kbdriver.SETTING_GET", pkg,
                         {"key": str(data.get("key", ""))}, timeout=12.0)
                out = {"ok": bool(r and r.get("ok")),
                       "value": (r or {}).get("text"),
                       "reason": (r or {}).get("reason")}
            elif kind == "setting_put":
                f = {"key": str(data.get("key", "")),
                     "epoch": int(epoch)}
                if data.get("delete"):
                    f["delete"] = 1
                else:
                    f["value_b64"] = base64.b64encode(
                        str(data.get("value", "")).encode(
                            "utf-8")).decode()
                r = call("com.qebas.kbdriver.SETTING_PUT", pkg, f,
                         timeout=12.0)
                out = {"ok": bool(r and r.get("ok")),
                       "reason": (r or {}).get("reason")}
            elif kind == "tap_xy":
                x = int(data.get("x", -1))
                y = int(data.get("y", -1))
                dur = int(data.get("dur", 80))
                r = call("com.qebas.kbdriver.GESTURE", pkg,
                         {"x": x, "y": y, "dur": dur,
                          "epoch": int(epoch)}, timeout=12.0)
                out = {"ok": bool(r and r.get("ok")),
                       "reason": (r or {}).get("reason")}
            elif kind == "get_text":
                g = call("com.qebas.kbdriver.GET_TEXT", pkg, {})
                if not g or not g.get("ok"):
                    out = {"ok": False,
                           "reason": (g or {}).get("reason", "get-failed")}
                else:
                    out = {"ok": True, "sha256": g.get("sha256"),
                           "chars": g.get("chars")}
            elif kind == "tap_path":
                path = str(data.get("path", ""))
                expect = str(data.get("expect", ""))
                r = call("com.qebas.kbdriver.CLICK_PATH", pkg,
                         {"path": path, "expect": expect,
                          "epoch": int(epoch)},
                         timeout=12.0)
                out = {"ok": bool(r and r.get("ok")),
                       "reason": (r or {}).get("reason")}
            elif kind == "scroll":
                direction = "down" if data.get("dir") == "down" else "up"
                px = int(data.get("px", 600))
                r = call("com.qebas.kbdriver.SCROLL", pkg,
                         {"dir": direction, "px": px,
                          "epoch": int(epoch)}, timeout=12.0)
                out = {"ok": bool(r and r.get("ok")),
                       "reason": (r or {}).get("reason")}
            elif kind == "global":
                which = "home" if data.get("which") == "home" else "back"
                r = call("com.qebas.kbdriver.GLOBAL", pkg,
                         {"which": which, "epoch": int(epoch)},
                         timeout=12.0)
                out = {"ok": bool(r and r.get("ok")),
                       "reason": (r or {}).get("reason")}
            else:
                out = {"ok": False, "reason": "bad-kind"}
        elif self.path == "/recon_ack":
            if not _auth_ok(self):
                out = {"ok": False, "reason": "auth"}
            else:
                job = data.get("job")
                verdict = str(data.get("verdict", ""))[:60]
                with _recon_lock:
                    hit = job in (_recon.get("quarantined") or {})
                    if hit:
                        _recon["quarantined"].pop(job, None)
                        _recon_save()
                if hit:
                    receipt({"kind": "RECONCILED_VERDICT", "job": job,
                             "verdict": verdict})
                out = {"ok": hit, "job": job,
                       "quarantine_remaining":
                           len(_recon.get("quarantined") or {})}
        elif self.path == "/deliver":
            # Stage 5 resident delivery: accept the whole text, run
            # it as a background job, return the job id at once.
            if not _auth_ok(self):
                out = {"status": "error", "reason": "auth"}
            else:
                text = data.get("text", "")
                pkg = data.get("pkg", "")
                entry, _ah = _atlas_entry(pkg)
                # v2 Fix 3: caller > atlas chunk_chars > per-app
                # default > 2400; hard cap CHUNK_CAP (2554).
                # Shortcut/web-surface calibration is out of scope.
                ceiling = int(data.get("ceiling") or
                              (entry or {}).get("chunk_chars") or
                              CHUNK_DEFAULTS.get(pkg) or 2400)
                ceiling = max(CHUNK_FLOOR, min(CHUNK_CAP, ceiling))
                ceiling_source = ("caller" if data.get("ceiling")
                                  else "atlas"
                                  if (entry or {}).get("chunk_chars")
                                  else "app-default"
                                  if pkg in CHUNK_DEFAULTS
                                  else "default")
                job = {"job": "dlv-%d" % int(time.time() * 1000),
                       "pkg": pkg, "state": "running",
                       "display": _display_of(data),
                       "ceiling": ceiling,
                       "ceiling_source": ceiling_source,
                       "expect_respondent": data.get(
                           "expect_respondent"),
                       "respondent_claimed": None,
                       "parts_sent": 0,
                       "remaining": _chunk_text(text, ceiling),
                       "bands": [], "walls": [], "floor_hits": 0,
                       "retries": {}, "chunk_states": [],
                       "unverified_parts": 0,
                       "critical": data.get("critical") or [],
                       "paste": bool(data.get("paste")),
                       "policy": data.get("policy"),
                       "expect": data.get("expect"),
                       "patience_s": data.get("patience_s"),
                       "last_sent_text": None,
                       "created": time.strftime(
                           "%Y-%m-%dT%H:%M:%S+03:00"),
                       "updated": time.strftime(
                           "%Y-%m-%dT%H:%M:%S+03:00")}
                # Background composer passthrough (Option (c)):
                # the caller-supplied composer target rides with
                # the job so _delivery_run can pass it into each
                # part's exchange spec. Only when present.
                for _ck in ("composer_desc", "composer_n",
                            "composer_xy"):
                    if data.get(_ck) is not None:
                        job[_ck] = data[_ck]
                job["parts_total"] = len(job["remaining"])
                started = _delivery_start(job)
                if started is None:
                    out = {"status": "refused",
                           "reason": "delivery-active",
                           "job": _delivery_active.get("job")}
                else:
                    out = {"status": "accepted", "job_id": job["job"],
                           "parts": job["parts_total"],
                           "ceiling": ceiling,
                           "ceiling_source": ceiling_source}
        elif self.path == "/deliver_status":
            if not _auth_ok(self):
                out = {"status": "error", "reason": "auth"}
            else:
                job = _deliveries.get(data.get("job_id") or "")
                if job is None:
                    out = {"status": "error", "reason": "unknown-job"}
                else:
                    out = {"status": job["state"], "job_id": job["job"],
                           "pkg": job["pkg"],
                           "display": job.get("display", "main"),
                           "respondent_claimed": job.get(
                               "respondent_claimed"),
                           "ceiling_source": job.get("ceiling_source"),
                           "parts_sent": job["parts_sent"],
                           "parts_total": job.get("parts_total"),
                           "parts_remaining": len(job["remaining"]),
                           "bands": job["bands"],
                           "chunk_states": job.get("chunk_states"),
                           "unverified_parts": job.get(
                               "unverified_parts", 0),
                           "ceiling": job["ceiling"],
                           "hold_reason": job.get("hold_reason"),
                           "wait": job.get("wait")}
        elif self.path == "/deliver_resume":
            # Explicit-order resume of an interrupted/held job whose
            # remaining parts were never sent. Never automatic.
            if not _auth_ok(self):
                out = {"status": "error", "reason": "auth"}
            else:
                job = _deliveries.get(data.get("job_id") or "")
                if job is None:
                    out = {"status": "error", "reason": "unknown-job"}
                elif job["state"] not in ("interrupted", "held"):
                    out = {"status": "error",
                           "reason": "not-resumable:" + job["state"]}
                elif not job["remaining"]:
                    out = {"status": "error", "reason": "nothing-left"}
                else:
                    job["state"] = "running"
                    job.pop("hold_reason", None)
                    started = _delivery_start(job)
                    out = {"status": "resumed" if started else "refused",
                           "job_id": job["job"],
                           "reason": None if started
                           else "delivery-active"}
        elif self.path == "/send":
            # Stage 4 split send: daemon-side verified send that
            # returns when the send is decided (job_id keys the
            # later /wait). No extraction happens here.
            if not _auth_ok(self):
                out = {"status": "error", "reason": "auth"}
            else:
                spec = {"pkg": data.get("pkg", ""),
                        "text": data.get("text", ""), "send": True,
                        "path": "split",
                        "display": _display_of(data),
                        "policy": data.get("policy"),
                        "critical": data.get("critical") or [],
                        "paste": bool(data.get("paste")),
                        "expect_respondent": data.get(
                            "expect_respondent")}
                # Background composer passthrough (Option (c)):
                # the caller-supplied composer target rides with
                # the spec so the background exchange can build
                # its tap;type chain. Only when present.
                for _ck in ("composer_desc", "composer_n",
                            "composer_xy"):
                    if data.get(_ck) is not None:
                        spec[_ck] = data[_ck]
                if data.get("urgent"):
                    spec["urgent"] = True
                try:
                    out = exchange(spec)
                except Exception as e:
                    out = {"status": "error", "reason": "exc:%s" % e}
        elif self.path == "/wait":
            # Stage 4 split wait: harvest the reply for a /send job.
            # Idempotent - a completed wait returns its stored
            # outcome without re-extracting.
            if not _auth_ok(self):
                out = {"status": "error", "reason": "auth"}
            elif _display_of(data) == "background":
                # Background split wait: the job lives in _bg_xchg
                # (separate from _xchg; no epoch, no recon).
                if _bg_xchg.get("job") != data.get("job_id"):
                    out = {"status": "error", "reason": "unknown-job"}
                elif _bg_xchg.get("done"):
                    out = _bg_xchg.get("result") or {
                        "status": "error", "reason": "no-outcome"}
                else:
                    spec = {"pkg": _bg_xchg["pkg"],
                            "text": _bg_xchg["text"],
                            "send": False, "wait_only": True,
                            "expect": data.get("expect"),
                            "patience_s": data.get("patience_s"),
                            "display": "background"}
                    try:
                        out = exchange(spec)
                    except Exception as e:
                        out = {"status": "error",
                               "reason": "exc:%s" % e}
                    _bg_xchg["done"] = True
                    _bg_xchg["result"] = out
            elif _display_of(data) not in ("main", "background"):
                out = {"status": "error", "reason": "bad-display"}
            else:
                job = _xchg.get(data.get("job_id") or "")
                if job is None:
                    out = {"status": "error", "reason": "unknown-job"}
                elif job.get("wait_outcome") is not None:
                    out = job["wait_outcome"]
                else:
                    spec = {"pkg": job["pkg"], "text": job["text"],
                            "send": False, "wait_only": True,
                            "expect": data.get("expect"),
                            "patience_s": data.get("patience_s"),
                            "xchg": data.get("job_id")}
                    if data.get("urgent"):
                        spec["urgent"] = True
                    try:
                        out = exchange(spec)
                    except Exception as e:
                        out = {"status": "error",
                               "reason": "exc:%s" % e}
                    job["wait_outcome"] = out
        elif self.path == "/exchange":
            try:
                out = exchange(data)
            except Exception as e:
                out = {"status": "error", "reason": "exc:%s" % e}
        elif self.path == "/tap":
            # One instruction per choice: the service watches for the
            # labelled node event-side and taps it the moment it
            # appears — nothing crosses the tunnel per look or tap.
            pkg = data.get("pkg", "")
            desc = data.get("desc", "")
            max_ms = int(data.get("max_ms", 60000))
            if os.path.exists(BANK_FLAG):
                out = {"status": "aborted", "reason": "bank-mode"}
            elif any(s in pkg.lower() for s in NEVER_SUBSTR):
                out = {"status": "aborted", "reason": "never-list"}
            elif pkg not in ALLOW:
                out = {"status": "aborted", "reason": "not-allowlisted"}
            elif _display_of(data) not in ("main", "background"):
                out = {"status": "aborted", "reason": "bad-display"}
            elif _display_of(data) == "background":
                # Background: vscreen look/tap, no epoch, no service.
                # Serialised on _bg_lock (separate from the :8773
                # main-display locks).
                with _bg_lock:
                    r = _bg_tap(pkg, desc, max_ms)
                if r.get("ok"):
                    out = {"status": "ok", "tapped": desc,
                           "display": "background"}
                else:
                    out = {"status": "aborted",
                           "reason": r.get("reason", "no-result")}
            else:
                er = call("com.qebas.kbdriver.EPOCH_GET", "any", {})
                ep = (er or {}).get("epoch")
                if ep is None:
                    out = {"status": "aborted", "reason": "no-epoch"}
                else:
                    r = call("com.qebas.kbdriver.WAIT_TAP", pkg,
                             {"desc": desc, "max_ms": max_ms,
                              "epoch": int(ep)},
                             timeout=max_ms / 1000.0 + 10.0)
                    if r and r.get("ok"):
                        out = {"status": "ok", "tapped": desc}
                    else:
                        out = {"status": "aborted",
                               "reason": (r or {}).get("reason", "no-result")}
        else:
            out = {"error": "unknown path"}
        payload = json.dumps(out, ensure_ascii=False).encode("utf-8")
        self.send_response(409 if isinstance(out, dict)
                           and out.get("error") == "stale_ref"
                           else status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        if self.path.startswith("/next"):
            # v5.0 channel: the service long-polls for commands.
            # The token rides in the X-KB-Token header.
            if not _auth_ok(self):
                payload = json.dumps({"ok": False,
                                      "reason": "auth"}).encode()
                self.send_response(403)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            cmd = None
            deadline = time.time() + 25.0
            with _chan["cond"]:
                _chan["poller_seen"] = time.time()
                while time.time() < deadline:
                    if _chan["queue"]:
                        cmd = _chan["queue"].pop(0)
                        break
                    _chan["poller_seen"] = time.time()
                    _chan["cond"].wait(1.0)
            if cmd is None:
                self.send_response(204)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            payload = json.dumps(cmd, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        if self.path.startswith(("/shot", "/epoch", "/digest")) \
                and not _auth_ok(self):
            payload = json.dumps({"ok": False, "reason": "auth"}).encode()
            self.send_response(403)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        if self.path.startswith("/shot"):
            # Phase 4 escalation: capture the screen so the remote
            # side can SEE a stuck state the tree cannot express.
            # Never inside bank mode or a never-list foreground.
            from urllib.parse import urlparse, parse_qs
            q = parse_qs(urlparse(self.path).query)
            if _display_of(q) == "background":
                # Background: vscreen screenshot of the virtual
                # display. pkg from the query, else the last
                # background pkg. No epoch, no service.
                pkg = q.get("pkg", [""])[0] or _bg.get("pkg") or ""
                if not pkg:
                    out = {"ok": False, "reason": "no-pkg"}
                else:
                    seg = urlparse(self.path).path.split("/")
                    name = seg[2] if len(seg) > 2 and seg[2] \
                        else "kbdriver-bg"
                    # Serialised on _bg_lock (separate from the
                    # :8773 main-display locks).
                    with _bg_lock:
                        out = _bg_shot(pkg, name)
            elif _display_of(q) not in ("main", "background"):
                out = {"ok": False, "reason": "bad-display"}
            elif os.path.exists(BANK_FLAG):
                out = {"ok": False, "reason": "bank-mode"}
            else:
                st = call("com.qebas.kbdriver.STATUS", "shot", {})
                fg = (st or {}).get("pkg", "")
                if any(s in fg.lower() for s in NEVER_SUBSTR):
                    out = {"ok": False, "reason": "sensitive-foreground"}
                else:
                    # v5.0.5: the service captures its own screen
                    # (takeScreenshot) - no rish screencap, no
                    # /sdcard staging file.
                    er = call("com.qebas.kbdriver.EPOCH_GET", "any", {})
                    ep = (er or {}).get("epoch")
                    if ep is None:
                        out = {"ok": False, "reason": "no-epoch"}
                    else:
                        r = call("com.qebas.kbdriver.SCREENSHOT", "shot",
                                 {"epoch": int(ep)}, timeout=25.0)
                        if r and r.get("ok") and r.get("text"):
                            out = {"ok": True, "pkg": fg,
                                   "png_b64": r["text"],
                                   "bytes": r.get("chars", 0)}
                        else:
                            out = {"ok": False,
                                   "reason": (r or {}).get(
                                       "reason", "shot-failed")}
            payload = json.dumps(out).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        if self.path.startswith("/epoch"):
            from urllib.parse import urlparse, parse_qs
            q = parse_qs(urlparse(self.path).query)
            if _display_of(q) == "background":
                # Background has no epoch (no KbService, no model
                # refresh loop) — None by construction.
                out = {"epoch": None, "display": "background"}
            elif _display_of(q) not in ("main", "background"):
                out = {"epoch": None, "reason": "bad-display"}
            else:
                r = call("com.qebas.kbdriver.EPOCH_GET", "any", {})
                out = {"epoch": (r or {}).get("epoch")}
            payload = json.dumps(out).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        if self.path.startswith("/digest"):
            from urllib.parse import urlparse, parse_qs
            q = parse_qs(urlparse(self.path).query)
            try:
                since = int(q.get("since", ["-1"])[0])
            except Exception:
                since = -1
            try:
                wait_ms = int(q.get("wait_ms", ["0"])[0])
            except Exception:
                wait_ms = 0
            wait_ms = max(0, min(wait_ms, 120000))
            _fmt = q.get("format", [None])[0]
            _inter = q.get("interactive", ["0"])[0] == "1"
            _coords = q.get("coords", ["0"])[0] == "1"
            if _display_of(q) == "background":
                # Background digest: the virtual display's elements,
                # own seq space. pkg from the query, else the last
                # background pkg.
                pkg = q.get("pkg", [""])[0] or _bg.get("pkg") or ""
                if not pkg:
                    out = {"status": "aborted", "reason": "no-pkg"}
                else:
                    # Serialised on _bg_lock (separate from the
                    # :8773 main-display locks). Feature B: a
                    # digest interrupted by /abort ends as aborted.
                    try:
                        with _bg_lock:
                            d = _bg_digest(pkg, _fmt, _inter, _coords)
                    except _AbortError:
                        d = {"ok": False, "reason": "aborted"}
                    if d.get("ok"):
                        out = {"seq": d.get("seq"),
                               "changed": d.get("changed"),
                               "hash": d.get("hash"),
                               "digest": d.get("digest"),
                               "list": d.get("list")}
                    else:
                        out = {"status": "aborted",
                               "reason": d.get("reason")}
            elif _display_of(q) not in ("main", "background"):
                out = {"status": "aborted", "reason": "bad-display"}
            elif os.path.exists(BANK_FLAG):
                out = {"status": "aborted", "reason": "bank-mode"}
            else:
                r = call("com.qebas.kbdriver.DIGEST", "any",
                         {"since": since, "wait_ms": wait_ms},
                         timeout=wait_ms / 1000.0 + 20.0)
                if not r or not r.get("ok"):
                    out = {"status": "aborted", "reason": "no-result"}
                else:
                    dg = r.get("digest") or {}
                    if any(s in (dg.get("pkg") or "").lower()
                           for s in NEVER_SUBSTR):
                        out = {"seq": r.get("seq"), "changed": r.get("changed"),
                               "refused": "sensitive-foreground"}
                    else:
                        # Numbered element list (tap-by-number,
                        # 2026-12-07): a fresh uiautomator dump,
                        # parsed by the integrated screen-list
                        # parser. A dump/parse failure never fails
                        # the digest — the list degrades to empty
                        # with the error reported.
                        out = {"seq": r.get("seq"), "changed": r.get("changed"),
                               "hash": r.get("hash"), "digest": dg,
                               "list": _sl_add_md(
                                   _sl_main_list(), dg.get("pkg") or "",
                                   _fmt, _inter, _coords)}
            payload = json.dumps(out, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        # /status stays open for health checks but reports no
        # content - only counters and the wedge state (Kimi Q5 L0):
        # ANOMALY when events flow yet the model stays empty for a
        # real foreground; INDETERMINATE when the probe itself fails.
        # Stage 4: answered from the refresher thread's cache - no
        # channel calls on this path, so the supervisor's probe can
        # never be wedged by exchange work (stage-3 named cause).
        wedge = _status_cache["wedge"]
        out = {"service": "kb_driver", "port": PORT, "version": "5.2.8",
               "build": "v2-2026-11-12",
               "allow": sorted(ALLOW), "wedge": wedge,
               "epoch_live": _status_cache["epoch"],
               "status_cache_age_s": round(
                   time.time() - _status_cache["ts"], 1)
               if _status_cache["ts"] else None,
               "holders": _holders_view(),
               "channel": {"fresh": _channel_fresh(),
                           "poller_age_s": round(
                               time.time() - _chan["poller_seen"], 1)
                           if _chan["poller_seen"] else None,
                           "queued": len(_chan["queue"])}}
        _deaths = _tail_jsonl(DEATHS)
        out["last_death"] = _deaths[-1] if _deaths else None
        out["last_job"] = _read_lastjob()
        out["unreconciled_armed"] = {
            "count": len(_recon.get("quarantined") or {}) +
                     len(_recon.get("open") or {}),
            "jobs": sorted((_recon.get("quarantined") or {}).keys())[:10]}
        out["quarantine"] = {
            "count": len(_recon.get("quarantined") or {}),
            "jobs": sorted((_recon.get("quarantined") or {}).keys())}
        out["deliveries"] = {
            "active": _delivery_active.get("job"),
            "held": sorted(j for j, jb in _deliveries.items()
                           if jb.get("state") in ("held", "interrupted"))}
        # Background route (Option (c)): cached state only — no
        # refresher change, no /status blocking. The ping cache is
        # updated by background calls themselves (None if never
        # pinged). No epoch, no quarantine on this route by design.
        # No display id anywhere — the session is the handle;
        # "blocked" is the screen state the last LAUNCH_NOT_ON_TOP
        # left behind (None when the last launch was clean).
        out["background"] = {
            "session": _VSCREEN_SESSION,
            "pkg": _bg.get("pkg"),
            "seq": _bg.get("seq"),
            "last_job": _bg_xchg.get("job"),
            "last_job_done": _bg_xchg.get("done"),
            "blocked": _bg.get("blocked"),
            "blocked_age_s": round(
                time.time() - _bg.get("blocked_ts", 0), 1)
            if _bg.get("blocked") else None,
            "vscreen": {"base": _VSCREEN_BASE,
                        "session": _VSCREEN_SESSION,
                        "ping": _bg.get("ping"),
                        "ping_age_s": round(
                            time.time() - _bg.get("ping_ts", 0), 1)
                        if _bg.get("ping_ts") else None}}
        payload = json.dumps(out).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


if __name__ == "__main__":
    _recon_boot()
    _delivery_boot()
    threading.Thread(target=_status_refresher, daemon=True).start()
    threading.Thread(target=_holder_thread, daemon=True).start()
    ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()

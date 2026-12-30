#!/usr/bin/env python3
"""Host-only unit tests for the kb-driver anchor ticket (2026-12-05).

Run: python3 test_anchor_ticket.py
Imports kb_driver with HOME pointed at a temp dir, so the token file,
receipts, deliveries and recon state all land in temp space — nothing
touches the real home or any phone. No network, no adb, no device.

Covers:
  T1  _send_anchor_fields precedence + omission (A1)
  T2  _classify_part_failure operator-disarmed kind + regressions (B5)
  T3  _send_armed_posted gating (B6 — only a posted ARMED is closable)
  T4  _delivery_run: operator-disarmed is terminal, part NOT dispatched (B5)
  T5  _delivery_run regression: ambiguous -> held; definite -> retry once then held
  T6  recon open/close pairing (B6)
  T7  constants + /status version string
  T8  com.whatsapp in ALLOW (2026-12-06, owner's word)
  T9  ContentProvider transport (hardening, 2026-12-06)
  T10 tokenLoad() safety net + startup log line (static)
  T11 service_up() AlphaCode fix (2026-12-06)
  T12 Option (c) background router (2026-12-06): display routing,
      session handle (no LIST, no display id), no IME/ADB input,
      separate state, token hygiene, background /epoch + /digest,
      extraction stability
  T13 v5.2.4 fix round (2026-12-06, Neon contract governs):
      live-fixture tests (vs-fixture-{list,launch,look}.json),
      live help-table spellings, LAUNCH_NOT_ON_TOP host
      satisfaction, caller-supplied composer targets, the
      next-table (retry_later reuses request_id), home/recents
      blocked, done at end of job, STALE_ELEMENT handling,
      JPEG/PNG shots from screen.image
  T14 v5.2.5 bad-proof fix round (2026-12-06, Neon answer governs,
      API.md 7.2, oracle-tested live MATCH: True): the proof
      formula is nonce + "resp" (not method + target); fail-closed
      on a missing/mismatched proof on /v2/run, missing allowed
      only on /v2/events; the staged live triple replayed
      (vs-proof-triple-2026-12-06.json)
  T15 v5.2.6 shot-proof fix round (2026-12-06, live probe
      ~18:47: a signed GET /v2/shot DOES carry X-VScreen-Proof):
      shot() verifies the proof with the same API.md 7.2 formula,
      fail-closed on a missing/mismatched proof; the FakeVScreen
      stub can serve a tampered, wrong-nonce or missing shot
      proof, and shot() itself is proved to verify
  T16 v5.2.7 tap-by-number (2026-12-07): the digest carries a
      numbered element list (screen_list.py parser ported in,
      F4.1 hash); /act gains "tap_n" (main + background) that
      refuses on a stale list hash, never taps blind; a dump that
      breaks the XML parser (star + illegal char) is sanitised
      and retried, and the digest still returns
  T16i F1 fix round (2026-12-07, AlphaCode review): _bg_tap_n
      used to index the RAW look list while the numbered list
      skips elements with neither box nor x/y — one skipped
      element shifted every later tap onto the wrong control.
      _bg_tap_n now indexes the same filtered kept list
      (_sl_bg_kept, single keep predicate shared with
      _sl_bg_list); regression test proves a skipped ghost
      element before the target does not shift the tap
  T16j main-display dump transport (2026-12-07, live garbling):
      the old fetch piped the dump through rish stdout and the
      rish/Shizuku pipe garbled multi-KB output at 4KB
      boundaries (first 4096 bytes dropped, last 4096
      duplicated). The new fetch has rish run only
      `uiautomator dump <path>` and reads the file directly;
      regression tests push a >8KB and a >20KB dump through the
      new fetch and assert byte-exactness, and prove the same
      bytes through the old transport garble and fail to parse
  T17 Feature B /abort (2026-12-07, Neon answer governs):
      POST /abort cancels an in-flight mutating job per display
      (atomic commit boundary on main, socket-close cancellation
      on background, turn release or hold, act_id matching,
      409 busy only for overlapping mutating /act on
      background); the vscreen transport moved from urllib to
      http.client so /abort can shut the live socket down, and
      the T12m/T12n/T13a/T13c transport stubs moved with it
"""
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import socket
import sys
import tempfile
import time
import urllib.error

# The daemon under test lives next to this file (the v5.2.4 work
# tree). The anchor-ticket repo path used by earlier versions held
# v5.2.3 — this test must run against the patched daemon, not the
# base.
REPO = os.path.dirname(os.path.abspath(__file__))
FIXTURES = os.path.join(REPO, "fixtures")
# v5.2.4 is daemon-only (no APK change): the service sources the
# T10 static checks read are unchanged since v5.2.2 and still live
# in the anchor-ticket repo.
# Android service sources (KbService.java etc.) live in
# the keypilot repo, not here. Set KB_APP_REPO to that
# checkout to run the T10 static checks; otherwise they
# skip cleanly.
APP_REPO = os.environ.get("KB_APP_REPO", "")

PASSED = []
FAILED = []


def check(name, cond, detail=""):
    if cond:
        PASSED.append(name)
        print("PASS %s" % name)
    else:
        FAILED.append(name)
        print("FAIL %s %s" % (name, detail))


SKIPPED = []


def skip(name, reason=""):
    SKIPPED.append(name)
    print("SKIP %s %s" % (name, reason))


def load_kb():
    tmp = tempfile.mkdtemp(prefix="kbtest-")
    os.environ["HOME"] = tmp
    spec = importlib.util.spec_from_file_location(
        "kb_driver", os.path.join(REPO, "kb_driver.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod, tmp


kb, TMPHOME = load_kb()

# ---- T1: _send_anchor_fields ----
f = kb._send_anchor_fields({"anchor": "Alice"}, {}, None)
check("T1a explicit anchor wins",
      f == {"anchor": "Alice"}, str(f))
f = kb._send_anchor_fields({"expect_respondent": "Bob"}, {}, "Carol")
check("T1b expect_respondent beats claim",
      f == {"anchor": "Bob"}, str(f))
f = kb._send_anchor_fields({}, {}, "Carol")
check("T1c claim used when nothing else",
      f == {"anchor": "Carol"}, str(f))
f = kb._send_anchor_fields({}, {}, None)
check("T1d no anchor, no claim -> no anchor key",
      "anchor" not in f, str(f))
f = kb._send_anchor_fields({}, {"send_resid": "com.app:id/send"}, None)
check("T1e atlas send_resid",
      f == {"send_resid": "com.app:id/send"}, str(f))
f = kb._send_anchor_fields({"send_resid": "caller:id/x"},
                           {"send_resid": "atlas:id/y"}, None)
check("T1f caller send_resid beats atlas",
      f == {"send_resid": "caller:id/x"}, str(f))
f = kb._send_anchor_fields({"anchor": "  "}, {}, None)
check("T1g blank anchor omitted",
      "anchor" not in f, str(f))

# ---- T2: _classify_part_failure ----
check("T2a operator-disarmed classifies as operator-disarmed",
      kb._classify_part_failure({"reason": "operator-disarmed"})
      == "operator-disarmed")
check("T2b aborted-touch stays ambiguous (pre-ARMED, resumable)",
      kb._classify_part_failure({"reason": "aborted-touch"})
      == "ambiguous")
check("T2c set-text-failed stays definite",
      kb._classify_part_failure({"reason": "set-text-failed"})
      == "definite")
check("T2d verify-unknown stays ambiguous",
      kb._classify_part_failure({"reason": "verify-unknown"})
      == "ambiguous")
check("T2e unknown reason stays ambiguous",
      kb._classify_part_failure({"reason": "something-else"})
      == "ambiguous")

# ---- T3: _send_armed_posted ----
check("T3a ok=True -> posted",
      kb._send_armed_posted({"ok": True, "reason": None}) is True)
check("T3b click-failed -> posted",
      kb._send_armed_posted({"ok": False, "reason": "click-failed"})
      is True)
check("T3c operator-disarmed -> posted",
      kb._send_armed_posted({"ok": False,
                             "reason": "operator-disarmed"}) is True)
for reason in ("anchor-missing", "no-send-control", "no-node",
               "not-armed-text-mismatch", "aborted-touch",
               "armed-post-failed"):
    check("T3d %s -> NOT posted" % reason,
          kb._send_armed_posted({"ok": False, "reason": reason})
          is False)
check("T3e None result -> NOT posted",
      kb._send_armed_posted(None) is False)

# ---- T4/T5: _delivery_run with a stubbed exchange ----
orig_exchange = kb.exchange
orig_sleep = time.sleep
time.sleep = lambda s: None  # no real sleeps in tests


def make_job(parts):
    job = {"job": "dlv-test-%d" % int(time.time() * 1000),
           "pkg": "com.anthropic.claude", "state": "running",
           "ceiling": 2400, "expect_respondent": None,
           "respondent_claimed": None, "parts_sent": 0,
           "remaining": list(parts), "bands": [], "walls": [],
           "floor_hits": 0, "retries": {}, "chunk_states": [],
           "unverified_parts": 0, "critical": [], "paste": False,
           "policy": None, "expect": None, "patience_s": None,
           "last_sent_text": None,
           "created": "2026-12-05T00:00:00+03:00",
           "updated": "2026-12-05T00:00:00+03:00"}
    job["parts_total"] = len(parts)
    kb._delivery_ctx[job["job"]] = {"entry": None,
                                    "win_pkg": job["pkg"]}
    return job


def run_delivery(job, exchange_stub):
    kb.exchange = exchange_stub
    try:
        kb._delivery_run(job)
    finally:
        kb.exchange = orig_exchange
    return job


# T4: operator-disarmed is terminal, part NOT dispatched, no retry.
calls = []


def stub_disarmed(spec):
    calls.append(spec)
    return {"status": "operator_disarmed",
            "reason": "operator-disarmed",
            "verdict": {"band": "clean", "chunk_state": "clean"}}


job = make_job(["hello world"])
job = run_delivery(job, stub_disarmed)
check("T4a disarmed job reaches terminal state operator_disarmed",
      job.get("state") == "operator_disarmed", str(job.get("state")))
check("T4b disarmed part was NOT dispatched (still remaining)",
      job.get("remaining") == ["hello world"], str(job.get("remaining")))
check("T4c disarmed: exchange called exactly once (no retry)",
      len(calls) == 1, str(len(calls)))
check("T4d disarmed: hold_reason is operator-disarmed",
      job.get("hold_reason") == "operator-disarmed",
      str(job.get("hold_reason")))
# The disarmed state is not resumable via /deliver_resume's rule.
check("T4e disarmed state is outside the resumable set",
      job.get("state") not in ("interrupted", "held"))

# T5a: ambiguous failure -> held (resumable), part not dispatched.
job = make_job(["part one"])
job = run_delivery(
    job, lambda spec: {"status": "aborted", "reason": "weird-failure",
                       "verdict": {"band": "hold",
                                   "chunk_state": "STAGED_UNVERIFIED"}})
check("T5a ambiguous failure -> held",
      job.get("state") == "held", str(job.get("state")))
check("T5b ambiguous: part still remaining",
      job.get("remaining") == ["part one"], str(job.get("remaining")))

# T5c: definite failure -> exactly one retry, then held.
nattempts = [0]


def stub_definite(spec):
    nattempts[0] += 1
    return {"status": "aborted", "reason": "set-text-failed",
            "verdict": {"band": "hold", "chunk_state": "clean"}}


job = make_job(["part two"])
job = run_delivery(job, stub_definite)
check("T5c definite failure retried exactly once (2 attempts)",
      nattempts[0] == 2, str(nattempts[0]))
check("T5d definite failure ends held (not terminal, resumable)",
      job.get("state") == "held", str(job.get("state")))

time.sleep = orig_sleep

# ---- T6: recon open/close pairing ----
kb._recon = {"open": {}, "quarantined": {}}
h = hashlib.sha256(b"test text").hexdigest()
kb._recon_armed("job-1", h)
check("T6a armed entry opens",
      "job-1" in kb._recon.get("open", {}))
closed = kb._recon_close(h, "2026-12-05T00:00:00+03:00")
check("T6b close returns the armed job",
      closed == "job-1", str(closed))
check("T6c entry closed after close",
      "job-1" not in kb._recon.get("open", {}))
closed2 = kb._recon_close(h, "2026-12-05T00:00:00+03:00")
check("T6d second close finds nothing",
      closed2 is None, str(closed2))

# ---- T7: constants + version ----
check("T7a REASON_OPERATOR_DISARMED spelled operator-disarmed",
      kb.REASON_OPERATOR_DISARMED == "operator-disarmed")
check("T7b STATUS_OPERATOR_DISARMED spelled operator_disarmed",
      kb.STATUS_OPERATOR_DISARMED == "operator_disarmed")
src = open(os.path.join(REPO, "kb_driver.py"),
           encoding="utf-8").read()
check("T7c /status version is 5.2.8",
      '"version": "5.2.8"' in src)
check("T7d no 5.1.0 version string left in /status",
      '"version": "5.1.0"' not in src)
check("T7e send_fields wired into both send verbs",
      src.count("send_flds.update(send_fields)") == 2)
check("T7f no 5.2.1 version string left in /status",
      '"version": "5.2.1"' not in src)
check("T7g no 5.2.0 version string left in /status",
      '"version": "5.2.0"' not in src)
check("T7h no 5.2.2 version string left in /status",
      '"version": "5.2.2"' not in src)
check("T7i no 5.2.3 version string left in /status",
      '"version": "5.2.3"' not in src)
check("T7j no 5.2.4 version string left in /status",
      '"version": "5.2.4"' not in src)
check("T7k no 5.2.5 version string left in /status",
      '"version": "5.2.5"' not in src)

# ---- T8: com.whatsapp in ALLOW (2026-12-06, owner's word) ----
# The daemon refuses any send for a package outside ALLOW with
# "not-allowlisted" (the _exchange gate and the /act gate both read
# this same set). WhatsApp must pass the gate so the anchor gate can
# be proved end-to-end through the daemon.
check("T8a com.whatsapp is in ALLOW",
      "com.whatsapp" in kb.ALLOW)
check("T8b ALLOW gate passes com.whatsapp, refuses an unlisted package",
      ("com.whatsapp" not in kb.ALLOW) is False
      and ("com.example.notlisted" not in kb.ALLOW) is True)

# ---- T9: ContentProvider transport (hardening, 2026-12-06) ----
# SET_TOKEN must work on a fresh install with no prior provisioning
# and no STATUS-first dependency. The provider is the transport;
# broadcast is only the last-resort fallback.
orig_rish = kb.rish
orig_provider_call = kb.provider_call
orig_broadcast = kb.broadcast
orig_await_job = kb.await_job
orig_call = kb.call


def _restore_transport():
    kb.rish = orig_rish
    kb.provider_call = orig_provider_call
    kb.broadcast = orig_broadcast
    kb.await_job = orig_await_job
    kb.call = orig_call


# T9a: provider_call builds the right `content call` command.
captured = {}


def fake_rish_ok(cmd, timeout=40):
    captured["cmd"] = cmd
    return "Result: Bundle[{accepted=true, job=job-1}]"


kb.rish = fake_rish_ok
ok = kb.provider_call("com.qebas.kbdriver.SET_TOKEN", "any", "job-1",
                      {"t": "tok123", "seq": 123}, 123)
check("T9a provider_call returns True on accepted=true",
      ok is True, str(ok))
check("T9a provider_call uses content call + provider URI",
      "content call" in captured.get("cmd", "")
      and "content://com.qebas.kbdriver.provider/cmd"
      in captured.get("cmd", ""), captured.get("cmd", ""))
check("T9a provider_call passes method + JSON arg (job/pkg/fields)",
      "--method com.qebas.kbdriver.SET_TOKEN" in captured.get("cmd", "")
      and '"job": "job-1"' in captured.get("cmd", "")
      and '"pkg": "any"' in captured.get("cmd", "")
      and '"t": "tok123"' in captured.get("cmd", ""),
      captured.get("cmd", ""))
_restore_transport()

# T9b: provider_call returns False on a refusal/error output.
kb.rish = lambda cmd, timeout=40: "Error: SecurityException: permission denied"
check("T9b provider_call returns False on an error dump",
      kb.provider_call("com.qebas.kbdriver.STATUS", "status", "job-2",
                       {"t": "tok", "seq": 1}, 1) is False)
kb.rish = lambda cmd, timeout=40: "Result: Bundle[{accepted=false, reason=no-service}]"
check("T9b provider_call returns False on accepted=false",
      kb.provider_call("com.qebas.kbdriver.STATUS", "status", "job-3",
                       {"t": "tok", "seq": 1}, 1) is False)
kb.rish = lambda cmd, timeout=40: (_ for _ in ()).throw(
    RuntimeError("rish failed"))
check("T9b provider_call returns False when rish raises",
      kb.provider_call("com.qebas.kbdriver.STATUS", "status", "job-4",
                       {"t": "tok", "seq": 1}, 1) is False)
_restore_transport()

# T9c: call() with fields uses the provider (not broadcast) when
# the channel is not fresh.
provider_calls = []
broadcast_calls = []
kb.provider_call = lambda a, p, j, f, s: provider_calls.append(
    (a, p, j)) or True
kb.broadcast = lambda a, p, j, e="", seq=None: broadcast_calls.append(
    (a, p, j))
kb.await_job = lambda job, timeout=8.0: {"ok": True, "mode": "status"}
kb._chan["poller_seen"] = 0.0  # channel not fresh
r = kb.call("com.qebas.kbdriver.STATUS", "status", {})
check("T9c call() prefers provider over broadcast (channel stale)",
      len(provider_calls) == 1
      and provider_calls[0][0] == "com.qebas.kbdriver.STATUS"
      and len(broadcast_calls) == 0,
      "provider=%s broadcast=%s" % (provider_calls, broadcast_calls))
check("T9c call() returns the awaited result",
      r == {"ok": True, "mode": "status"}, str(r))
_restore_transport()

# T9d: call() falls back to broadcast when the provider refuses.
provider_calls = []
broadcast_calls = []
kb.provider_call = lambda a, p, j, f, s: provider_calls.append(
    (a, p, j)) or False
kb.broadcast = lambda a, p, j, e="", seq=None: broadcast_calls.append(
    (a, p, j))
kb.await_job = lambda job, timeout=8.0: {"ok": True, "mode": "status"}
kb._chan["poller_seen"] = 0.0
r = kb.call("com.qebas.kbdriver.STATUS", "status", {})
check("T9d call() falls back to broadcast when provider refuses",
      len(provider_calls) == 1 and len(broadcast_calls) == 1,
      "provider=%s broadcast=%s" % (provider_calls, broadcast_calls))
_restore_transport()

# T9e: call() with fields=None (bootstrap/SET_TOKEN) is
# provider-first too.
provider_calls = []
broadcast_calls = []
kb.provider_call = lambda a, p, j, f, s: provider_calls.append(
    (a, p, j)) or True
kb.broadcast = lambda a, p, j, e="", seq=None: broadcast_calls.append(
    (a, p, j))
kb.await_job = lambda job, timeout=8.0: {"ok": True, "mode": "set_token"}
r = kb.call("com.qebas.kbdriver.SET_TOKEN", "any", None)
check("T9e bootstrap SET_TOKEN (fields=None) goes via provider",
      len(provider_calls) == 1
      and provider_calls[0][0] == "com.qebas.kbdriver.SET_TOKEN"
      and len(broadcast_calls) == 0,
      "provider=%s broadcast=%s" % (provider_calls, broadcast_calls))
check("T9e bootstrap SET_TOKEN returns the awaited result",
      r == {"ok": True, "mode": "set_token"}, str(r))
_restore_transport()

# T9f: service_up() provisions even when STATUS never replies
# (no STATUS-first dependency). The first STATUS returns None;
# SET_TOKEN is still sent, and the retry STATUS then succeeds.
call_log = []
call_count = [0]


def stub_call(action, pkg, fields=None, timeout=8.0, extra="",
              job=None, stall_watch=False):
    call_log.append(action)
    call_count[0] += 1
    if action.endswith("STATUS") and call_count[0] == 1:
        return None  # STATUS never replies (the deadlock case)
    if action.endswith("SET_TOKEN"):
        return {"ok": True, "mode": "set_token"}
    if action.endswith("STATUS"):
        return {"ok": True, "auth_set": True}
    return None


kb.call = stub_call
orig_sleep2 = time.sleep
time.sleep = lambda s: None
try:
    r = kb.service_up(timeout=5)
finally:
    time.sleep = orig_sleep2
    _restore_transport()
check("T9f service_up provisions when first STATUS returns None",
      r is not None and r.get("ok") and r.get("auth_set"),
      str(r))
check("T9f SET_TOKEN was sent despite STATUS never replying",
      "com.qebas.kbdriver.SET_TOKEN" in call_log, str(call_log))
check("T9f SET_TOKEN came before the second STATUS (no STATUS-first)",
      call_log.index("com.qebas.kbdriver.SET_TOKEN")
      < len(call_log) - 1
      and call_log[0] == "com.qebas.kbdriver.STATUS",
      str(call_log))

# ---- T10: tokenLoad() safety net + startup log line (static) ----
# The service side cannot run on host (no Android runtime), so
# these assert the safety-net structure in the source: a try/catch
# around tokenLoad() in onServiceConnected, a deterministic startup
# log line reporting the token state, and receiver registration
# after the try/catch (so it runs even if tokenLoad throws).
# Set KB_APP_REPO to the keypilot checkout to run these;
# otherwise they skip.
_APP_OK = bool(APP_REPO) and os.path.isfile(
    os.path.join(APP_REPO, "app", "src", "com", "qebas",
                 "kbdriver", "KbService.java"))
if _APP_OK:
    _svc_src = open(os.path.join(APP_REPO, "app", "src", "com",
                                  "qebas", "kbdriver", "KbService.java"),
                      encoding="utf-8").read()
    _osc_start = _svc_src.find("protected void onServiceConnected()")
    _osc_end = _svc_src.find("public void onAccessibilityEvent",
                             _osc_start)
    _osc = _svc_src[_osc_start:_osc_end] if _osc_start >= 0 else ""
    check("T10a onServiceConnected wraps tokenLoad() in try/catch",
          "try {" in _osc and "tokenLoad();" in _osc
          and "} catch (Throwable" in _osc, _osc[:200])
    check("T10b deterministic startup log line present",
          '"kbdriver startup v5.2.2 token=" + tokenState' in _osc)
    check("T10c startup line reports loaded/absent/failed states",
          'tokenState = (authToken != null) ? "loaded" : "absent"' in _osc
          and 'tokenState = "failed:"' in _osc)
    check("T10d registerReceiver runs after the tokenLoad try/catch",
          _osc.find("registerReceiver(receiver") > _osc.find("} catch (Throwable"),
          "register=%d catch=%d" % (_osc.find("registerReceiver(receiver"),
                                    _osc.find("} catch (Throwable")))
    check("T10e tokenLoad failure is logged as a warning",
          '"kbdriver startup tokenLoad failed: "' in _osc)

    # ---- T10f: KbProvider gate (static) ----
    _prov_src = open(os.path.join(APP_REPO, "app", "src", "com",
                                   "qebas", "kbdriver", "KbProvider.java"),
                       encoding="utf-8").read()
    _manifest = open(os.path.join(APP_REPO, "app",
                                  "AndroidManifest.xml"),
                     encoding="utf-8").read()
    check("T10f provider checks WRITE_SECURE_SETTINGS in call()",
          "checkCallingPermission" in _prov_src
          and "WRITE_SECURE_SETTINGS" in _prov_src
          and "permission-denied" in _prov_src)
    check("T10f provider dispatches through enqueueCommand",
          "enqueueCommand(in, job, cmdSeq)" in _prov_src)
    check("T10f manifest declares the provider gated by "
          "WRITE_SECURE_SETTINGS",
          ".KbProvider" in _manifest
          and "com.qebas.kbdriver.provider" in _manifest
          and 'android:permission="android.permission.WRITE_SECURE_SETTINGS"'
          in _manifest)
    check("T10f service exposes a static instance for the provider",
          "public static KbService getInstance()" in _svc_src
          and "instance = this;" in _svc_src
          and "instance = null;" in _svc_src)
else:
    for _t10n in (
        'T10a onServiceConnected wraps tokenLoad() in try/catch',
        'T10b deterministic startup log line present',
        'T10c startup line reports loaded/absent/failed states',
        'T10d registerReceiver runs after the tokenLoad try/catch',
        'T10e tokenLoad failure is logged as a warning',
        'T10f provider checks WRITE_SECURE_SETTINGS in call()',
        'T10f provider dispatches through enqueueCommand',
        'T10f manifest declares the provider gated by WRITE_SECURE_SETTINGS',
        'T10f service exposes a static instance for the provider',
    ):
        skip(_t10n, "KB_APP_REPO not set")
    _svc_src = _prov_src = _manifest = ""

# ---- T11: service_up() AlphaCode fix (2026-12-06) ----
# STATUS answering {"ok": false} with a reason other than "auth"
# (e.g. "no-result", "busy") used to poll STATUS blind until the
# deadline with no branch ever provisioning the token. The fix
# widens the direct-provision condition to any non-ok STATUS, and
# retries a failed SET_TOKEN once within the same service_up()
# call. One direct-provision episode per call; SET_TOKEN is
# idempotent so a duplicate is harmless.
orig_sleep = time.sleep


def _run_service_up(stub, timeout=5):
    kb.call = stub
    time.sleep = lambda s: None
    try:
        return kb.service_up(timeout=timeout)
    finally:
        time.sleep = orig_sleep
        _restore_transport()


# T11a: STATUS {"ok": false, "reason": "no-result"} provisions.
call_log = []


def stub_t11a(action, pkg, fields=None, timeout=8.0, extra="",
              job=None, stall_watch=False):
    call_log.append(action)
    if action.endswith("STATUS") and call_log.count(
            "com.qebas.kbdriver.STATUS") == 1:
        return {"ok": False, "reason": "no-result"}
    if action.endswith("SET_TOKEN"):
        return {"ok": True, "mode": "set_token"}
    if action.endswith("STATUS"):
        return {"ok": True, "auth_set": True}
    return None


r = _run_service_up(stub_t11a)
check("T11a service_up provisions on STATUS {ok:false, no-result}",
      r is not None and r.get("ok") and r.get("auth_set"), str(r))
check("T11a SET_TOKEN was sent after a non-ok STATUS",
      "com.qebas.kbdriver.SET_TOKEN" in call_log, str(call_log))
check("T11a SET_TOKEN sent exactly once when it succeeds",
      call_log.count("com.qebas.kbdriver.SET_TOKEN") == 1, str(call_log))

# T11b: STATUS {"ok": false, "reason": "busy"} provisions too.
call_log = []


def stub_t11b(action, pkg, fields=None, timeout=8.0, extra="",
              job=None, stall_watch=False):
    call_log.append(action)
    if action.endswith("STATUS") and call_log.count(
            "com.qebas.kbdriver.STATUS") == 1:
        return {"ok": False, "reason": "busy"}
    if action.endswith("SET_TOKEN"):
        return {"ok": True, "mode": "set_token"}
    if action.endswith("STATUS"):
        return {"ok": True, "auth_set": True}
    return None


r = _run_service_up(stub_t11b)
check("T11b service_up provisions on STATUS {ok:false, busy}",
      r is not None and r.get("ok") and r.get("auth_set"), str(r))
check("T11b SET_TOKEN was sent after a busy STATUS",
      "com.qebas.kbdriver.SET_TOKEN" in call_log, str(call_log))

# T11c: a failed first SET_TOKEN ({ok:false}) is retried once
# within the same service_up() call, and the retry succeeds.
call_log = []
set_token_results = [{"ok": False, "reason": "busy"},
                     {"ok": True, "mode": "set_token"}]


def stub_t11c(action, pkg, fields=None, timeout=8.0, extra="",
              job=None, stall_watch=False):
    call_log.append(action)
    if action.endswith("STATUS") and call_log.count(
            "com.qebas.kbdriver.STATUS") == 1:
        return {"ok": False, "reason": "no-result"}
    if action.endswith("SET_TOKEN"):
        return set_token_results.pop(0)
    if action.endswith("STATUS"):
        return {"ok": True, "auth_set": True}
    return None


r = _run_service_up(stub_t11c)
check("T11c service_up succeeds after a failed SET_TOKEN is retried",
      r is not None and r.get("ok") and r.get("auth_set"), str(r))
check("T11c failed SET_TOKEN was retried within the same call",
      call_log.count("com.qebas.kbdriver.SET_TOKEN") == 2, str(call_log))

# T11d: SET_TOKEN failing twice and STATUS staying non-ok ends in
# None after the deadline, with exactly one episode (2 attempts) —
# no unbounded re-provisioning loop.
call_log = []


def stub_t11d(action, pkg, fields=None, timeout=8.0, extra="",
              job=None, stall_watch=False):
    call_log.append(action)
    if action.endswith("SET_TOKEN"):
        return None
    if action.endswith("STATUS"):
        return {"ok": False, "reason": "no-result"}
    return None


r = _run_service_up(stub_t11d, timeout=0.5)
check("T11d service_up returns None when provisioning keeps failing",
      r is None, str(r))
check("T11d SET_TOKEN attempted exactly twice (one episode + retry)",
      call_log.count("com.qebas.kbdriver.SET_TOKEN") == 2, str(call_log))

# T11e: happy-path regression — STATUS ok + auth_set on the first
# call returns immediately with no SET_TOKEN at all.
call_log = []


def stub_t11e(action, pkg, fields=None, timeout=8.0, extra="",
              job=None, stall_watch=False):
    call_log.append(action)
    if action.endswith("STATUS"):
        return {"ok": True, "auth_set": True}
    return None


r = _run_service_up(stub_t11e)
check("T11e STATUS ok+auth_set returns at once, no SET_TOKEN",
      r is not None and r.get("ok") and r.get("auth_set")
      and "com.qebas.kbdriver.SET_TOKEN" not in call_log, str(call_log))

# ---- T12: Option (c) background router (2026-12-06) ----
# Background verbs route to vscreen (stubbed); the display id is
# resolved dynamically (no hardcoded id); the background path never
# emits an IME switch or an ADB input broadcast and makes zero
# shell calls; main and background keep separate epoch/quarantine
# state; the vscreen token is never written to a receipt or log.
_orig_bg_client = kb._bg_client
_orig_bg_exchange = kb.bg_exchange
_orig_exchange_fn = kb._exchange
_orig_rish2 = kb.rish
_orig_sh = kb.sh
_orig_urlopen = kb.urllib.request.urlopen
_orig_httpconn = kb.http.client.HTTPConnection
_orig_sleep3 = time.sleep
time.sleep = lambda s: None


def _reset_bg():
    kb._bg.update({"seq": 0,
                   "last_digest_hash": None, "last_digest_ts": 0.0,
                   "pkg": None, "ping": None, "ping_ts": 0.0,
                   "blocked": None, "blocked_ts": 0.0})
    kb._bg_xchg.update({"job": None, "done": False, "result": None,
                        "started": 0.0, "pkg": None, "text": "",
                        "before": "", "verdict": None})


def _hdr(headers, name):
    """Case-insensitive header lookup (urllib capitalises keys)."""
    low = name.lower()
    for k, v in headers.items():
        if k.lower() == low:
            return v
    return None


def _live_headers(exit_code, code):
    """Live-shaped /v2 reply headers (from the fixture .txt
    captures)."""
    return {"X-VScreen-Exit": str(exit_code),
            "X-VScreen-Code": code,
            "X-VScreen-Session": "kbdriver-bg",
            "X-VScreen-Version": "1.3.0-en"}


def _proof_for(secret, nonce, raw):
    """The API.md Section 7.2 proof formula (Neon answer
    2026-12-06, oracle-tested live on the phone, MATCH: True):
    sha256_hex(K + "\\n" + nonce + "\\n" + "resp" + "\\n" +
    sha256_hex(raw) + "\\n" + K), K = sha256_hex(secret).
    The server-side half: the fake server and the transport stubs
    compute the proof the live server would, from the request
    nonce they see."""
    k = hashlib.sha256(secret.encode("utf-8")).hexdigest()
    return hashlib.sha256("\n".join(
        [k, nonce, "resp", hashlib.sha256(raw).hexdigest(), k]
    ).encode("utf-8")).hexdigest()


def _to_json(data):
    return json.dumps(data).encode("utf-8")


class FakeVScreen(kb._VScreenClient):
    """A _VScreenClient subclass whose transport (_request_raw)
    is stubbed to return canned LIVE-shaped /v2 replies. The REAL
    _request (next-table handling, retry_later backoff with the
    same request_id, uuid request_id), run_command, look,
    get_elements / find_element / tap_element / _normalize_element
    are all exercised — nothing about the client is re-stubbed.
    argv arrives hex-encoded (the real transport) and is decoded
    here to dispatch. Elements carry exactly the live shape
    {box, n, source, text, x, y} — NO focus flag (1.3.0 has none).
    `screens` scripts get_elements directly, for the
    extraction-stability test. `top_app` is the app on top of the
    virtual display; `back_pops_to` is what a `key back` leaves on
    top (None = the blocker stays). The composer (n=2) accepts
    typing after a tap; Send (n=3) posts a fake reply that appears
    after `reply_delay` looks (so the extraction poll sees a real
    change then stability)."""

    def __init__(self, top_app="com.whatsapp", screens=None,
                 reply_delay=2, type_broken=False, no_send=False,
                 not_on_top_once=False, busy_once=False,
                 stale_once=False, shot_mode="jpeg",
                 shot_proof_mode="valid",
                 back_pops_to=None):
        super(FakeVScreen, self).__init__(
            "avs_testkid_TESTSECRET123")
        self.top_app = top_app
        self.back_pops_to = back_pops_to
        self.screens = list(screens) if screens else None
        self._last_screen = None
        self.reply_delay = reply_delay
        self.type_broken = type_broken
        self.not_on_top_once = not_on_top_once
        self.busy_once = busy_once
        self.stale_once = stale_once
        self.shot_mode = shot_mode
        # T15: how the stub proves /v2/shot replies — "valid" is
        # what the live server does (API.md 7.2 proof over the
        # reply bytes + this fake's nonce). "tampered" proves a
        # different body, "wrong-nonce" proves with another nonce,
        # "missing" attaches no proof at all. Applies to shot
        # replies only; /v2/run replies always carry a valid
        # proof, so T1–T14 keep passing.
        self.shot_proof_mode = shot_proof_mode
        self.ping_ok = True
        self.calls = []
        self.request_ids = []
        self.done_calls = 0
        self.shot_calls = []
        self._fake_nonce = "fake-nonce-001"
        self._generation = 11
        self._tapped = None
        self._reply_pending = False
        self._send_looks = 0
        self.elements = [
            {"n": 1, "text": "Alice", "x": 100, "y": 100,
             "box": [80, 80, 200, 120], "source": "ocr"},
            {"n": 2, "text": "Type a message", "x": 200, "y": 900,
             "box": [150, 880, 400, 920], "source": "ocr"},
        ]
        if not no_send:
            self.elements.append(
                {"n": 3, "text": "Send", "x": 400, "y": 900,
                 "box": [350, 880, 450, 920], "source": "ocr"})

    def ping(self, timeout=5.0):
        self.calls.append(("ping",))
        return self.ping_ok

    # -- stubbed transport: the only two methods overridden --
    def _request_raw(self, method, target, body=b"", timeout=30.0):
        """The stubbed transport, returning the 4-tuple the real
        _request_raw returns (status, headers, raw, nonce). The
        proof attached here is the one the live server would send
        (API.md 7.2, from this fake's nonce + the raw body + the
        test token's K) — the real client verifies it with the
        same formula, so if either side's formula drifts the call
        fails closed with bad-proof, exactly as live."""
        status, headers, raw = self._request_raw_inner(
            method, target, body, timeout)
        return self._reply(status, headers, raw, target)

    def _reply(self, status, headers, raw, target=""):
        headers = dict(headers)
        if target.startswith("/v2/shot/"):
            # T15: the shot-proof mode applies here only.
            if self.shot_proof_mode == "missing":
                return status, headers, raw, self._fake_nonce
            if self.shot_proof_mode == "tampered":
                proof = _proof_for("TESTSECRET123", self._fake_nonce,
                                   raw + b"x")
            elif self.shot_proof_mode == "wrong-nonce":
                proof = _proof_for("TESTSECRET123", "other-nonce-002",
                                   raw)
            else:
                proof = _proof_for("TESTSECRET123", self._fake_nonce,
                                   raw)
        else:
            proof = _proof_for("TESTSECRET123", self._fake_nonce, raw)
        headers["X-VScreen-Proof"] = proof
        return status, headers, raw, self._fake_nonce

    def _request_raw_inner(self, method, target, body=b"",
                           timeout=30.0):
        if method == "GET" and target.startswith("/v2/shot/"):
            name = target[len("/v2/shot/"):]
            self.shot_calls.append(name)
            if self.shot_mode == "png":
                return 200, {}, b"\x89PNG\r\n\x1a\n" + b"fake-png"
            return 200, {}, b"\xff\xd8\xff\xe0" + b"fake-jpeg"
        argv = []
        if body:
            for line in body.decode("utf-8").splitlines():
                line = line.strip()
                if line:
                    argv.append(bytes.fromhex(line).decode("utf-8"))
        rid = None
        if "request_id=" in target:
            rid = target.split("request_id=", 1)[1].split("&")[0]
        self.request_ids.append(rid)
        self.calls.append(("run", tuple(argv)))
        # retry_later once: the real _request must retry with the
        # SAME request_id (the retry reuses the target).
        if self.busy_once:
            self.busy_once = False
            data = {"ok": False, "exit": 1, "code": "BUSY",
                    "next": "retry_later", "session": "kbdriver-bg",
                    "request_id": rid, "frees_in_s": 0}
            return 200, _live_headers(1, "BUSY"), _to_json(data)
        if argv == ["LIST"]:
            # Live 1.3.0: there is NO LIST verb.
            data = {"ok": False, "exit": 2,
                    "code": "UNKNOWN_COMMAND", "next": "fix_command",
                    "session": "kbdriver-bg", "request_id": rid,
                    "text": "vscreen: no command 'LIST'"}
            return 200, _live_headers(2, "UNKNOWN_COMMAND"), \
                _to_json(data)
        if argv and argv[0] == "launch":
            return self._fake_launch(
                argv[1] if len(argv) > 1 else "", rid)
        if argv == ["act"]:
            return 200, _live_headers(0, "OK"), \
                _to_json(self._look_reply(rid))
        if argv and argv[0] == "act":
            return self._fake_act(
                argv[1] if len(argv) > 1 else "", rid)
        if argv in (["done"], ["release"]):
            self.done_calls += 1
            return 200, _live_headers(0, "OK"), \
                _to_json(self._ok_reply(rid))
        data = {"ok": False, "exit": 2, "code": "UNKNOWN_COMMAND",
                "next": "fix_command", "session": "kbdriver-bg",
                "request_id": rid}
        return 200, _live_headers(2, "UNKNOWN_COMMAND"), _to_json(data)

    def _ok_reply(self, rid):
        return {"ok": True, "exit": 0, "code": "OK", "next": "none",
                "session": "kbdriver-bg", "request_id": rid,
                "steps": [], "stopped_at": None}

    def _screen_elements(self):
        if self.screens is not None:
            if self.screens:
                self._last_screen = self.screens.pop(0)
            return [dict(e) for e in (self._last_screen or [])]
        if self._reply_pending:
            self._send_looks += 1
            if self._send_looks >= self.reply_delay:
                self.elements.append(
                    {"n": 4, "text": "hello from the other side",
                     "x": 200, "y": 300,
                     "box": [150, 280, 400, 320], "source": "ocr"})
                self._reply_pending = False
        return [dict(e) for e in self.elements]

    def _current_elements(self):
        if self.screens is not None:
            return self._last_screen or []
        return self.elements

    def _look_reply(self, rid, steps=None, stopped_at=None,
                    ok=True, exit_code=0, code="OK",
                    next_="none"):
        self._generation += 1
        els = self._screen_elements()
        return {"ok": ok, "exit": exit_code, "code": code,
                "next": next_, "session": "kbdriver-bg",
                "request_id": rid,
                "screen": {"app": self.top_app,
                           "activity": "MainActivity",
                           "width": 720, "height": 1560,
                           "generation": self._generation,
                           "image": "http://127.0.0.1:18765/v2/shot/"
                           "vscreen_act_fake.jpg",
                           "image_has_strip": True,
                           "elements": els,
                           "elements_total": len(els)},
                "steps": steps if steps is not None else [],
                "stopped_at": stopped_at,
                "done": list(steps) if steps else
                ["looked (screen settled, 0.5s)"],
                "notes": [],
                "images": [{"name": "vscreen_act_fake.jpg",
                            "url": "http://127.0.0.1:18765/v2/shot/"
                            "vscreen_act_fake.jpg"}],
                "meanwhile": [], "picture_changed": False,
                "outcome": "done",
                "text": "\n".join(e.get("text", "") for e in els)}

    def _fake_launch(self, pkg, rid):
        if self.not_on_top_once:
            self.not_on_top_once = False
            # Live shape (vs-fixture-launch.json): no "screen" key.
            data = {"ok": False, "exit": 1,
                    "code": "LAUNCH_NOT_ON_TOP", "next": "look",
                    "session": "kbdriver-bg", "request_id": rid,
                    "message": "The top of screen 24 is %s, not "
                    "%s; check the screen with read"
                    % (self.top_app, pkg),
                    "text": "[Error]LAUNCH_NOT_ON_TOP: the top of "
                    "screen 24 is %s" % self.top_app,
                    "images": []}
            return 200, _live_headers(1, "LAUNCH_NOT_ON_TOP"), \
                _to_json(data)
        self.top_app = pkg
        return 200, _live_headers(0, "OK"), \
            _to_json(self._ok_reply(rid))

    def _fake_act(self, steps_str, rid):
        steps = [s.strip() for s in steps_str.split(";")
                 if s.strip()]
        done_steps = []
        for i, step in enumerate(steps):
            err = self._apply_step(step)
            if err is not None:
                code, next_ = err
                data = self._look_reply(rid, steps=done_steps,
                                        stopped_at=i, ok=False,
                                        exit_code=1, code=code,
                                        next_=next_)
                return 200, _live_headers(1, code), _to_json(data)
            done_steps.append(step)
        data = self._look_reply(rid, steps=done_steps)
        return 200, _live_headers(0, "OK"), _to_json(data)

    def _apply_step(self, step):
        if step.startswith("tap #"):
            try:
                n = int(step[5:].strip())
            except ValueError:
                return ("INVALID_STEP", "fix_command")
            if self.stale_once:
                self.stale_once = False
                return ("STALE_ELEMENT", "look")
            for el in self._current_elements():
                if el.get("n") == n:
                    self._tap_el(el)
                    return None
            return ("NOT_FOUND", "look")
        if step.startswith("tap "):
            rest = step[4:].strip()
            parts = rest.split()
            if len(parts) == 2:
                try:
                    x, y = int(parts[0]), int(parts[1])
                except ValueError:
                    return ("INVALID_STEP", "fix_command")
                for el in self._current_elements():
                    if el.get("x") == x and el.get("y") == y:
                        self._tap_el(el)
                        return None
                return ("NOT_FOUND", "look")
            # Text target: exact match first, then contains; an
            # ambiguous contains match is a terminal client error.
            matches = [el for el in self._current_elements()
                       if el.get("text") == rest]
            if not matches:
                low = rest.lower()
                matches = [el for el in self._current_elements()
                           if low in (el.get("text") or "").lower()]
                if len(matches) > 1:
                    return ("AMBIGUOUS", "fix_command")
            if not matches:
                return ("NOT_FOUND", "look")
            self._tap_el(matches[0])
            return None
        if step.startswith("type "):
            if self.type_broken:
                return None  # step ok, text never lands
            t = step[5:]
            if self._tapped is not None:
                self._tapped["text"] = t
            return None
        if step == "key back":
            if self.back_pops_to is not None:
                self.top_app = self.back_pops_to
            return None
        if step.startswith("scroll "):
            return None
        return ("INVALID_STEP", "fix_command")

    def _tap_el(self, el):
        self._tapped = el
        if (el.get("text") or "") == "Send":
            for e in self.elements:
                if e.get("n") == 2:
                    e["text"] = "Type a message"
            self._reply_pending = True
            self._send_looks = 0


def _bg_spec(text="hello there", **kw):
    spec = {"pkg": "com.whatsapp", "text": text,
            "composer_desc": "Type a message", "send": True,
            "wait": False}
    spec.update(kw)
    return spec


# T12a: main path unchanged — exchange() with no display calls the
# main _exchange, never the background route.
_reset_bg()
_main_called = []
_bg_called = []


def _stub_main(spec):
    _main_called.append(spec)
    return {"status": "done", "marker": "main"}


def _stub_bg_raises(spec):
    _bg_called.append(spec)
    raise AssertionError("background route called for a main spec")


kb._exchange = _stub_main
kb.bg_exchange = _stub_bg_raises
try:
    r = kb.exchange({"pkg": "com.whatsapp", "text": "hi"})
finally:
    kb._exchange = _orig_exchange_fn
    kb.bg_exchange = _orig_bg_exchange
check("T12a main spec routes to _exchange, not bg_exchange",
      r.get("marker") == "main" and len(_main_called) == 1
      and len(_bg_called) == 0, str(r))

# T12b: background spec routes to bg_exchange, never _exchange.
_reset_bg()
_main_called = []
_bg_called = []


def _stub_main_raises(spec):
    _main_called.append(spec)
    raise AssertionError("main route called for a background spec")


def _stub_bg(spec):
    _bg_called.append(spec)
    return {"status": "sent", "marker": "bg"}


kb._exchange = _stub_main_raises
kb.bg_exchange = _stub_bg
try:
    r = kb.exchange({"pkg": "com.whatsapp", "text": "hi",
                     "display": "background"})
finally:
    kb._exchange = _orig_exchange_fn
    kb.bg_exchange = _orig_bg_exchange
check("T12b background spec routes to bg_exchange, not _exchange",
      r.get("marker") == "bg" and len(_bg_called) == 1
      and len(_main_called) == 0, str(r))

# T12c: the session is the handle — LIST is never sent, there is
# no display id anywhere in the router, and a launch happens only
# when the look shows a different app on top.
_reset_bg()
fake = FakeVScreen()
kb._bg_client = lambda: fake
try:
    r = kb.bg_exchange(_bg_spec())
finally:
    kb._bg_client = _orig_bg_client
check("T12c background exchange succeeds with the session handle",
      r.get("status") == "sent", str(r))
check("T12c LIST is never sent (no LIST verb in 1.3.0)",
      not any(c[0] == "run" and c[1] == ("LIST",)
              for c in fake.calls), str(fake.calls))
check("T12c no display id is recorded anywhere in _bg",
      "display_id" not in kb._bg and "screen" not in kb._bg
      and kb._bg.get("blocked") is None, str(kb._bg))
check("T12c no launch call when the app is already on top",
      not any(c[0] == "run" and c[1][:1] == ("launch",)
              for c in fake.calls), str(fake.calls))
_router_start = src.find("# ---- Option (c) daemon router")
_router_end = src.find("def launch_app", _router_start)
_router_src = src[_router_start:_router_end] if _router_start >= 0 \
    else ""
check("T12c no LIST call site in the router section",
      _router_start >= 0 and '["LIST"]' not in _router_src,
      "router section %d..%d" % (_router_start, _router_end))
check("T12c no display-id routing helper in the router section",
      "_display_id_from_response" not in _router_src
      and "_bg_display_id" not in _router_src
      and "last_screen" not in _router_src,
      "router section %d..%d" % (_router_start, _router_end))
# Launch path: the look shows a different app -> launch creates
# the display (the session's turn) for the package.
_reset_bg()
fake = FakeVScreen(top_app="com.other.app")
kb._bg_client = lambda: fake
try:
    r = kb.bg_exchange(_bg_spec())
finally:
    kb._bg_client = _orig_bg_client
check("T12c launch runs when another app is on top",
      r.get("status") == "sent"
      and any(c[0] == "run" and c[1][:2] == ("launch",
                                             "com.whatsapp")
              for c in fake.calls),
      str(r) + " " + str(fake.calls))

# T12d: the background path never emits an IME switch or an ADB
# input broadcast, and makes zero shell calls.
check("T12d no default_input_method string anywhere in the source",
      "default_input_method" not in src)
check("T12d no ADB_INPUT_B64 string anywhere in the source",
      "ADB_INPUT_B64" not in src)
_reset_bg()
fake = FakeVScreen()
shell_calls = []
kb._bg_client = lambda: fake
kb.rish = lambda cmd, timeout=40: shell_calls.append(
    ("rish", cmd)) or ""
kb.sh = lambda cmd, timeout=30: shell_calls.append(
    ("sh", cmd)) or ""
try:
    r = kb.bg_exchange(_bg_spec())
finally:
    kb._bg_client = _orig_bg_client
    kb.rish = _orig_rish2
    kb.sh = _orig_sh
check("T12d background exchange makes zero rish/sh calls",
      len(shell_calls) == 0, str(shell_calls))
check("T12d background exchange still succeeds with no shell",
      r.get("status") == "sent", str(r))

# T12e: separate state — a background exchange leaves _recon,
# the main epoch cache and _xchg untouched; its job lands in
# _bg_xchg; its receipt carries text_hash, never sha256.
_reset_bg()
kb._recon = {"open": {}, "quarantined": {}}
kb._status_cache["epoch"] = 7
kb._xchg = {"job": "main-job", "done": False}
_recon_before = json.dumps(kb._recon, sort_keys=True)
fake = FakeVScreen()
kb._bg_client = lambda: fake
try:
    r = kb.bg_exchange(_bg_spec(path="split"))
finally:
    kb._bg_client = _orig_bg_client
check("T12e background exchange succeeds",
      r.get("status") == "sent", str(r))
check("T12e _recon untouched by background exchange",
      json.dumps(kb._recon, sort_keys=True) == _recon_before)
check("T12e main epoch cache untouched by background exchange",
      kb._status_cache.get("epoch") == 7)
check("T12e _xchg untouched by background exchange",
      kb._xchg.get("job") == "main-job")
check("T12e background job lands in _bg_xchg with a BG_ id",
      (kb._bg_xchg.get("job") or "").startswith("BG_"),
      str(kb._bg_xchg.get("job")))
_receipts = open(kb.RECEIPTS, encoding="utf-8").read() \
    if os.path.exists(kb.RECEIPTS) else ""
_bg_lines = [json.loads(l) for l in _receipts.splitlines()
             if l.strip()]
_bg_lines = [rec for rec in _bg_lines
             if rec.get("kind") == "BG_EXCHANGE"]
check("T12e background receipt written with kind BG_EXCHANGE",
      len(_bg_lines) >= 1, "bg receipts=%d" % len(_bg_lines))
check("T12e background receipt uses text_hash, never sha256",
      all("text_hash" in rec and "sha256" not in rec
          for rec in _bg_lines),
      str(_bg_lines[:1]))
_unrec = kb._unreconciled()
check("T12e background receipt never opens a recon job",
      _unrec.get("count") == 0, str(_unrec))

# T12f: background set_text verifies by look; verify-mismatch when
# the text is absent after typing; fail closed with no target.
_reset_bg()
fake = FakeVScreen()
kb._bg_client = lambda: fake
try:
    r = kb._bg_set_text("com.whatsapp", "hello there",
                        target="Type a message")
finally:
    kb._bg_client = _orig_bg_client
check("T12f background set_text succeeds and verifies",
      r.get("ok") is True and r.get("verified") is True, str(r))
check("T12f set_text sends one tap;type act chain",
      any(c[0] == "run" and len(c[1]) == 2 and c[1][0] == "act"
          and c[1][1] == "tap Type a message; type hello there"
          for c in fake.calls), str(fake.calls))
_reset_bg()
fake = FakeVScreen(type_broken=True)
kb._bg_client = lambda: fake
try:
    r = kb._bg_set_text("com.whatsapp", "hello there",
                        target="Type a message")
finally:
    kb._bg_client = _orig_bg_client
check("T12f background set_text is verify-mismatch when text absent",
      r.get("ok") is False and r.get("reason") == "verify-mismatch",
      str(r))
_reset_bg()
fake = FakeVScreen()
kb._bg_client = lambda: fake
try:
    r = kb._bg_set_text("com.whatsapp", "hello there", target=None)
finally:
    kb._bg_client = _orig_bg_client
check("T12f set_text with no target fails closed",
      r.get("ok") is False
      and r.get("reason") == "composer-desc-required"
      and "look first" in (r.get("hint") or ""), str(r))

# T12g: background send taps the send control; no-send-control when
# it is absent.
_reset_bg()
fake = FakeVScreen()
kb._bg_client = lambda: fake
try:
    r = kb._bg_send("com.whatsapp", "hello there",
                    composer_desc="Type a message")
finally:
    kb._bg_client = _orig_bg_client
check("T12g background send succeeds by tapping the send control",
      r.get("ok") is True, str(r))
_reset_bg()
fake = FakeVScreen(no_send=True)
kb._bg_client = lambda: fake
try:
    r = kb._bg_send("com.whatsapp", "hello there",
                    composer_desc="Type a message")
finally:
    kb._bg_client = _orig_bg_client
check("T12g background send is no-send-control when absent",
      r.get("ok") is False and r.get("reason") == "no-send-control",
      str(r))

# T12h: version is 5.2.7 (daemon-only change, APK untouched).
check("T12h /status version is 5.2.8",
      '"version": "5.2.8"' in src)
check("T12h no 5.2.3 version string left in /status",
      '"version": "5.2.3"' not in src)

# T12i: a bad display value is refused; no route is called.
_reset_bg()
_main_called = []
_bg_called = []
kb._exchange = _stub_main_raises
kb.bg_exchange = _stub_bg_raises
try:
    r = kb.exchange({"pkg": "com.whatsapp", "text": "hi",
                     "display": "sideways"})
finally:
    kb._exchange = _orig_exchange_fn
    kb.bg_exchange = _orig_bg_exchange
check("T12i bad display value is refused with bad-display",
      r.get("reason") == "bad-display", str(r))
check("T12i bad display calls neither route",
      len(_main_called) == 0 and len(_bg_called) == 0)

# T12j: background /epoch has no epoch; background /digest has its
# own seq space.
check("T12j _display_of reads the GET query list form",
      kb._display_of({"display": ["background"]}) == "background")
check("T12j _display_of defaults to main",
      kb._display_of({}) == "main"
      and kb._display_of({"display": ["main"]}) == "main")
check("T12j background state carries no epoch at all",
      "epoch" not in kb._bg)
_reset_bg()
fake = FakeVScreen()
kb._bg_client = lambda: fake
try:
    d1 = kb._bg_digest("com.whatsapp")
    d2 = kb._bg_digest("com.whatsapp")
finally:
    kb._bg_client = _orig_bg_client
check("T12j background digest returns elements with its own seq",
      d1.get("ok") is True and d1.get("seq") == 1
      and d2.get("seq") == 2, str(d1) + " " + str(d2))
check("T12j background digest changed flag flips on second read",
      d1.get("changed") is True and d2.get("changed") is False,
      str(d1) + " " + str(d2))
check("T12j background digest nodes carry the screen text",
      any(n[2] == "Alice" for n in
          (d1.get("digest") or {}).get("nodes", [])),
      str(d1.get("digest")))

# T12k: vscreen token loader + token hygiene. Precedence (fix
# v5.2.4, finding 5): env AVS_TOKEN, env VSCREEN_TOKEN, then the
# env file — VSCREEN_TOKEN first (the key the phone's own setup
# writes and maintains across reconnects), then AVS_TOKEN, then a
# bare avs_ line.
_old_env = os.environ.get("AVS_TOKEN")
_old_venv = os.environ.get("VSCREEN_TOKEN")
_env_file = kb._VSCREEN_ENV_FILE
os.makedirs(os.path.dirname(_env_file), exist_ok=True)
try:
    os.environ["AVS_TOKEN"] = "avs_testkid_TESTSECRET123"
    os.environ["VSCREEN_TOKEN"] = "avs_vskid_VSSECRET123"
    check("T12k env AVS_TOKEN beats env VSCREEN_TOKEN",
          kb._vscreen_token() == "avs_testkid_TESTSECRET123")
    del os.environ["AVS_TOKEN"]
    check("T12k token loader reads the VSCREEN_TOKEN env var",
          kb._vscreen_token() == "avs_vskid_VSSECRET123")
    del os.environ["VSCREEN_TOKEN"]
    with open(_env_file, "w", encoding="utf-8") as f:
        f.write("AVS_TOKEN=avs_filekid_FILESECRET456\n"
                "VSCREEN_TOKEN=avs_vsfile_VSFILESECRET789\n")
    check("T12k file VSCREEN_TOKEN beats file AVS_TOKEN",
          kb._vscreen_token() == "avs_vsfile_VSFILESECRET789")
    with open(_env_file, "w", encoding="utf-8") as f:
        f.write("AVS_TOKEN=avs_filekid_FILESECRET456\n")
    check("T12k token loader reads AVS_TOKEN= from the env file",
          kb._vscreen_token() == "avs_filekid_FILESECRET456")
    with open(_env_file, "w", encoding="utf-8") as f:
        f.write("avs_barekidx_BARESECRET789\n")
    check("T12k token loader reads a bare token line",
          kb._vscreen_token() == "avs_barekidx_BARESECRET789")
    os.unlink(_env_file)
    check("T12k token loader returns None when no token exists",
          kb._vscreen_token() is None)
finally:
    if _old_env is None:
        os.environ.pop("AVS_TOKEN", None)
    else:
        os.environ["AVS_TOKEN"] = _old_env
    if _old_venv is None:
        os.environ.pop("VSCREEN_TOKEN", None)
    else:
        os.environ["VSCREEN_TOKEN"] = _old_venv
# The token value never appears in the receipts file.
os.environ["AVS_TOKEN"] = "avs_testkid_TESTSECRET123"
_reset_bg()
fake = FakeVScreen()
kb._bg_client = lambda: fake
try:
    kb.bg_exchange(_bg_spec())
finally:
    kb._bg_client = _orig_bg_client
    os.environ.pop("AVS_TOKEN", None)
_receipts = open(kb.RECEIPTS, encoding="utf-8").read() \
    if os.path.exists(kb.RECEIPTS) else ""
check("T12k token value never appears in the receipts file",
      "TESTSECRET123" not in _receipts
      and "avs_testkid" not in _receipts)

# T12l: background extraction stability — the look returns
# changing text, then stable text; the reply is harvested.
_reset_bg()
_before = "Alice\nType a message\nSend"
_s1 = [{"n": 1, "text": "Alice", "x": 100, "y": 100,
        "box": [80, 80, 200, 120], "source": "ocr"},
       {"n": 2, "text": "Type a message", "x": 200, "y": 900,
        "box": [150, 880, 400, 920], "source": "ocr"},
       {"n": 3, "text": "Send", "x": 400, "y": 900,
        "box": [350, 880, 450, 920], "source": "ocr"},
       {"n": 4, "text": "typing...", "x": 200, "y": 300,
        "box": [150, 280, 400, 320], "source": "ocr"}]
_s2 = [{"n": 1, "text": "Alice", "x": 100, "y": 100,
        "box": [80, 80, 200, 120], "source": "ocr"},
       {"n": 2, "text": "hello there", "x": 200, "y": 900,
        "box": [150, 880, 400, 920], "source": "ocr"},
       {"n": 3, "text": "Send", "x": 400, "y": 900,
        "box": [350, 880, 450, 920], "source": "ocr"},
       {"n": 4, "text": "hello from the other side", "x": 200,
        "y": 300, "box": [150, 280, 400, 320], "source": "ocr"}]
fake = FakeVScreen(screens=[_s1, _s2, _s2, _s2,
                                              _s2, _s2])
_verdict = {"band": "clean", "chunk_state": "VERIFIED", "cer": 0.0,
            "readback_chars": 11}
r = kb._bg_extract({"pkg": "com.whatsapp",
                    "expect": "hello from the other side",
                    "patience_s": 30}, fake, _before, "hello there",
                   "BG_test", _verdict)
check("T12l changing-then-stable look harvests the reply",
      r.get("status") == "done"
      and "hello from the other side" in (r.get("reply") or ""),
      str(r))
check("T12l the harvested reply excludes the sent text",
      "hello there" not in (r.get("reply") or ""), str(r))
fake = FakeVScreen(screens=[_s2, _s2, _s2, _s2,
                                              _s2, _s2])
r = kb._bg_extract({"pkg": "com.whatsapp",
                    "expect": "a marker that never arrives",
                    "patience_s": 30}, fake, _before, "hello there",
                   "BG_test2", _verdict)
check("T12l a missing expect marker ends extract-stale",
      r.get("status") == "aborted"
      and r.get("reason") == "extract-stale", str(r))

# T12m: the vscreen client signs requests and never sends the token.
captured = {}


class _FakeHTTPResp(object):
    def __init__(self, status=200, body=b'{"ok": true}',
                 headers=None):
        self.status = status
        self._body = body
        self.headers = headers or {}

    def read(self):
        return self._body

    def getheaders(self):
        # Feature B: the real client transport is http.client, so
        # the stub response must answer getheaders() like the real
        # http.client.HTTPResponse does.
        return list(self.headers.items())

    def close(self):
        pass


class _FakeHTTPConn(object):
    """Stub for http.client.HTTPConnection (Feature B: the real
    client transport is http.client, not urllib). Records the
    request the real client builds; getresponse() serves whatever
    `serve` returns. `serve` is a callable (request-dict) ->
    (status, headers, body). Shared state, like the
    _fake_conn_serve.raise_401 flag — one test at a time installs
    it and restores the real class in a finally."""
    serve = None
    last = None

    def __init__(self, host, port=None, timeout=None):
        self.host = host
        self.port = port
        self.timeout = timeout
        # The live connection object: /abort shuts this socket
        # down. The stub has no socket (nothing blocks), so None.
        self.sock = None

    def request(self, method, url, body=None, headers=None):
        _FakeHTTPConn.last = {"method": method, "url": url,
                              "body": body,
                              "headers": dict(headers or {})}

    def getresponse(self):
        status, headers, body = _FakeHTTPConn.serve(_FakeHTTPConn.last)
        return _FakeHTTPResp(status, body, headers)

    def close(self):
        pass


def _fake_conn_serve(last):
    """The stub server for T12m/T12n: records the request the real
    client built, then proves the reply with the nonce the client
    sent, exactly as the live server does."""
    captured["url"] = "http://127.0.0.1:18765" + last["url"]
    captured["data"] = last["body"]
    captured["headers"] = dict(last["headers"])
    captured["method"] = last["method"]
    if _fake_conn_serve.raise_401:
        return 401, {}, b""
    body = b'{"ok": true, "screen": {"elements": []}}'
    headers = {"X-VScreen-Exit": "0"}
    nonce = _hdr(last["headers"], "X-VScreen-Nonce")
    if nonce:
        # The stub plays the server: it proves the reply with the
        # nonce the client sent, exactly as the live server does.
        headers["X-VScreen-Proof"] = _proof_for(
            "TESTSECRET123", nonce, body)
    return 200, headers, body


_fake_conn_serve.raise_401 = False
_FakeHTTPConn.serve = _fake_conn_serve
kb.http.client.HTTPConnection = _FakeHTTPConn
try:
    client = kb._VScreenClient("avs_testkid_TESTSECRET123")
    data = client.run_command(["act"])
finally:
    kb.http.client.HTTPConnection = _orig_httpconn
check("T12m client posts to /v2/run with the kbdriver-bg session",
      captured.get("method") == "POST"
      and captured.get("url", "").startswith(
          "http://127.0.0.1:18765/v2/run?format=json&session=kbdriver-bg"),
      str(captured.get("url")))
check("T12m request_id is a uuid4 hex in the query (idempotency)",
      re.search(r"request_id=[0-9a-f]{32}(&|$)",
                captured.get("url", "")) is not None,
      str(captured.get("url")))
check("T12m client sends hex-encoded argv, Content-Type set",
      captured.get("data") == b"616374\n"
      and _hdr(captured.get("headers", {}), "Content-Type")
      == "application/x-vscreen-hex",
      str(captured.get("data")) + " " + str(captured.get("headers")))
check("T12m client sends no Authorization header",
      _hdr(captured.get("headers", {}), "Authorization") is None)
check("T12m raw token appears nowhere in the request",
      "TESTSECRET123" not in captured.get("url", "")
      and "TESTSECRET123" not in str(captured.get("headers", {}))
      and "TESTSECRET123" not in
      (captured.get("data") or b"").decode("utf-8", "replace"))
_K = hashlib.sha256(b"TESTSECRET123").hexdigest()
_ts = _hdr(captured.get("headers", {}), "X-VScreen-Time")
_nonce = _hdr(captured.get("headers", {}), "X-VScreen-Nonce")
_target = captured.get("url", "")[len("http://127.0.0.1:18765"):]
_sig = hashlib.sha256("\n".join(
    [_K, _ts or "", _nonce or "", "POST", _target,
     hashlib.sha256(captured.get("data") or b"").hexdigest(),
     _K]).encode("utf-8")).hexdigest()
check("T12m the signature verifies with the documented formula",
      _hdr(captured.get("headers", {}), "X-VScreen-Sign") == _sig,
      "got=%s want=%s" % (_hdr(captured.get("headers", {}),
                               "X-VScreen-Sign"), _sig))

# T12n: a 401 from vscreen surfaces as a client error.
_fake_conn_serve.raise_401 = True
kb.http.client.HTTPConnection = _FakeHTTPConn
try:
    client = kb._VScreenClient("avs_testkid_TESTSECRET123")
    try:
        client.run_command(["act"])
        _raised = None
    except kb._VScreenError as e:
        _raised = str(e)
finally:
    kb.http.client.HTTPConnection = _orig_httpconn
    _fake_conn_serve.raise_401 = False
check("T12n a 401 raises _VScreenError (token rejected)",
      _raised is not None and "401" in _raised, str(_raised))

# ---- T13: v5.2.4 fix round — live fixtures + Neon contract ----
# Fixture files MUST exist: a missing fixture is a FAIL, never a
# skip (a test that passes against FakeVScreen shapes we now know
# are wrong is not a pass).


def _load_fixture(name):
    path = os.path.join(FIXTURES, name)
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _fixture_keys(data):
    """Every key anywhere in a fixture (recursive), for the
    no-display-id / no-focus-flag scans."""
    keys = set()
    if isinstance(data, dict):
        for k, v in data.items():
            keys.add(k)
            keys |= _fixture_keys(v)
    elif isinstance(data, list):
        for v in data:
            keys |= _fixture_keys(v)
    return keys


def _httpconn_fixture(body, exit_code="0", code="OK"):
    """Serve function for _FakeHTTPConn: the canned fixture body
    with live-shaped headers + a valid proof (the stub plays the
    server, proving with the nonce the client sent)."""
    def _serve(last):
        headers = {"X-VScreen-Exit": exit_code,
                   "X-VScreen-Code": code}
        nonce = _hdr(last["headers"], "X-VScreen-Nonce")
        if nonce:
            headers["X-VScreen-Proof"] = _proof_for(
                "TESTSECRET123", nonce, body)
        return 200, headers, body
    return _serve


# T13a: the LIST fixture — a coded non-zero exit is returned as a
# dict by the real client, never raised.
_list_fix = _load_fixture("vs-fixture-list.json")
check("T13a LIST fixture loads (staged live fixture)",
      _list_fix.get("code") == "UNKNOWN_COMMAND"
      and _list_fix.get("exit") == 2
      and _list_fix.get("next") == "fix_command",
      str(_list_fix))
check("T13a LIST fixture has no display-id field anywhere",
      not (_fixture_keys(_list_fix)
           & {"displayId", "display_id", "display", "screenId"}),
      str(sorted(_fixture_keys(_list_fix))))
_FakeHTTPConn.serve = _httpconn_fixture(
    _to_json(_list_fix), "2", "UNKNOWN_COMMAND")
kb.http.client.HTTPConnection = _FakeHTTPConn
try:
    client = kb._VScreenClient("avs_testkid_TESTSECRET123")
    data = client.run_command(["LIST"])
finally:
    kb.http.client.HTTPConnection = _orig_httpconn
check("T13a LIST reply returns the coded dict, not a raise",
      data.get("code") == "UNKNOWN_COMMAND"
      and data.get("exit") == 2
      and data.get("next") == "fix_command", str(data))
check("T13a _vscreen_fail_code reads the fixture code",
      kb._vscreen_fail_code(data) == "UNKNOWN_COMMAND")

# T13b: the launch fixture + LAUNCH_NOT_ON_TOP handling.
_launch_fix = _load_fixture("vs-fixture-launch.json")
check("T13b launch fixture is LAUNCH_NOT_ON_TOP, next look",
      _launch_fix.get("code") == "LAUNCH_NOT_ON_TOP"
      and _launch_fix.get("exit") == 1
      and _launch_fix.get("next") == "look", str(_launch_fix))
check("T13b launch fixture message names the app on top",
      "com.google.android.googlequicksearchbox"
      in (_launch_fix.get("message") or ""), str(_launch_fix))
_reset_bg()
fake = FakeVScreen(
    top_app="com.google.android.googlequicksearchbox",
    not_on_top_once=True)
r = fake.launch("com.google.android.apps.bard")
check("T13b fake NOT_ON_TOP matches the fixture code/exit/next",
      r.get("code") == _launch_fix.get("code")
      and r.get("exit") == _launch_fix.get("exit")
      and r.get("next") == _launch_fix.get("next"), str(r))
# Bard already visible under its host (the Google app) -> launch
# is SATISFIED without any launch call (retrying would loop).
_reset_bg()
fake = FakeVScreen(
    top_app="com.google.android.googlequicksearchbox")
good, err = kb._bg_ensure_app(fake, "com.google.android.apps.bard")
check("T13b launch satisfied under a host package (no relaunch)",
      good is True and err is None
      and not any(c[0] == "run" and c[1][:1] == ("launch",)
                  for c in fake.calls), str((good, err, fake.calls)))
# NOT_ON_TOP, then look: the host is on top -> satisfied.
_reset_bg()
fake = FakeVScreen(
    top_app="com.google.android.googlequicksearchbox",
    not_on_top_once=True)
good, err = kb._bg_ensure_app(fake, "com.google.android.apps.bard")
check("T13b NOT_ON_TOP + host on top -> satisfied, no blind relaunch",
      good is True and err is None, str((good, err)))
# A genuinely different app blocks: back out once; if it stays,
# the screen state is returned to the caller (never force-stopped).
_reset_bg()
fake = FakeVScreen(top_app="com.other.app", not_on_top_once=True)
good, err = kb._bg_ensure_app(fake, "com.google.android.apps.bard")
check("T13b a different blocker ends launch-blocked with the screen",
      good is False and (err or "").startswith("launch-blocked:")
      and kb._bg.get("blocked", {}).get("app") == "com.other.app",
      str((good, err, kb._bg.get("blocked"))))
# Back-out clears the blocker -> satisfied.
_reset_bg()
fake = FakeVScreen(top_app="com.other.app", not_on_top_once=True,
                   back_pops_to="com.google.android.apps.bard")
good, err = kb._bg_ensure_app(fake, "com.google.android.apps.bard")
check("T13b back-out clearing the blocker satisfies the launch",
      good is True and err is None, str((good, err)))

# T13c: the look fixture — exact live shapes, no display id, no
# focus flag, and the real client reads it.
_look_fix = _load_fixture("vs-fixture-look.json")
check("T13c look fixture loads with session kbdriver-bg",
      _look_fix.get("session") == "kbdriver-bg"
      and _look_fix.get("ok") is True
      and _look_fix.get("exit") == 0, str(_look_fix))
_look_keys = set(_look_fix.keys())
check("T13c look fixture top-level keys are the live set",
      _look_keys == {"code", "done", "exit", "images", "meanwhile",
                     "next", "notes", "ok", "outcome",
                     "picture_changed", "request_id", "screen",
                     "session", "steps", "stopped_at", "text",
                     "timing"},
      str(sorted(_look_keys)))
_screen = _look_fix.get("screen", {})
check("T13c look fixture screen keys are the live set",
      set(_screen.keys()) == {"activity", "app", "elements",
                              "elements_total", "generation",
                              "height", "image", "image_has_strip",
                              "width"}, str(sorted(_screen.keys())))
_all_keys = _fixture_keys(_look_fix)
check("T13c no display-id field anywhere in the look fixture",
      not (_all_keys & {"displayId", "display_id", "display",
                        "screenId"}), str(sorted(_all_keys)))
check("T13c no focus flag anywhere in the look fixture",
      not (_all_keys & {"input_focused", "focused", "editable",
                        "is_editable"}), str(sorted(_all_keys)))
_els = _screen.get("elements", [])
check("T13c look fixture carries 12 elements",
      len(_els) == 12 and _screen.get("elements_total") == 12,
      str(len(_els)))
check("T13c every look element has exactly the live key set",
      all(set(e.keys()) == {"box", "n", "source", "text", "x", "y"}
          for e in _els), str(_els[:2]))
_normed = [kb._VScreenClient._normalize_element(e) for e in _els]
check("T13c the real normaliser keeps all 12 fixture elements",
      len(_normed) == 12 and all(n is not None for n in _normed)
      and all(n["n"] == e["n"] and n["text"] == e["text"]
              and n["x"] == e["x"] and n["y"] == e["y"]
              and n["box"] == e["box"]
              for n, e in zip(_normed, _els)), str(_normed[:2]))
_FakeHTTPConn.serve = _httpconn_fixture(_to_json(_look_fix))
kb.http.client.HTTPConnection = _FakeHTTPConn
try:
    client = kb._VScreenClient("avs_testkid_TESTSECRET123")
    els = client.get_elements()
finally:
    kb.http.client.HTTPConnection = _orig_httpconn
check("T13c the real client reads 12 elements from the fixture",
      len(els) == 12, str(len(els)))
check("T13c fixture screen.app/activity are the live values",
      _screen.get("app") == "com.google.android.googlequicksearchbox"
      and "MainActivity" in (_screen.get("activity") or ""),
      str((_screen.get("app"), _screen.get("activity"))))
check("T13c fixture screen.image is a /v2/shot URL",
      (_screen.get("image") or "").startswith(
          "http://127.0.0.1:18765/v2/shot/"),
      str(_screen.get("image")))

# T13d: spellings pinned against the live help tables.
_help_all = _load_fixture("vs-table-help-all.json")
_help_codes = _load_fixture("vs-table-help-codes.json")
_help_text = _help_all.get("text", "")
_codes_text = _help_codes.get("text", "")
check("T13d help-all table loads (ok, code OK)",
      _help_all.get("ok") is True
      and _help_all.get("code") == "OK", str(_help_all)[:120])
check("T13d scroll spelling is up|down|left|right [#N | x y]",
      "scroll up|down|left|right [#N | x y]" in _help_text)
check("T13d tap spelling is tap <target>",
      "tap <target>" in _help_text)
check("T13d type spelling is type <text>",
      "type <text>" in _help_text)
check("T13d launch spelling is launch <app name|package>",
      "launch <app name|package>" in _help_text)
check("T13d close spelling is stop [package]",
      "stop [package]" in _help_text)
check("T13d the key list has no home key",
      "(no home: the screen has no launcher)" in _help_text)
check("T13d done and release commands exist in the table",
      "\n  done\n" in _help_text and "\n  release\n" in _help_text)
_code_next = dict(re.findall(
    r"^  ([A-Z_]+) \((look|fix_command|ask_user|retry_later|none)\)",
    _codes_text, re.MULTILINE))
check("T13d code table parses (LAUNCH_NOT_ON_TOP is look)",
      _code_next.get("LAUNCH_NOT_ON_TOP") == "look"
      and _code_next.get("UNKNOWN_COMMAND") == "fix_command"
      and _code_next.get("STALE_ELEMENT") == "look"
      and _code_next.get("BUSY") == "retry_later"
      and _code_next.get("AMBIGUOUS") == "fix_command"
      and _code_next.get("NOT_FOUND") == "look",
      str({k: _code_next.get(k) for k in
           ("LAUNCH_NOT_ON_TOP", "UNKNOWN_COMMAND", "STALE_ELEMENT",
            "BUSY", "AMBIGUOUS", "NOT_FOUND")}))
_code_lines = [l for l in src.splitlines()
               if not l.strip().startswith("#")]
_ev_lines = [l.strip() for l in _code_lines if "/v2/events" in l]
check("T13d the daemon never calls /v2/events inline",
      _ev_lines == ['if target.startswith("/v2/events"):'],
      str(_ev_lines))
check("T13d the daemon scrolls by direction only (no px)",
      '"scroll %s" % direction' in src)

# T13e: retry_later reuses the same request_id (bounded backoff).
_reset_bg()
fake = FakeVScreen(busy_once=True)
kb._bg_client = lambda: fake
try:
    r = kb.bg_exchange(_bg_spec())
finally:
    kb._bg_client = _orig_bg_client
check("T13e BUSY retry_later still succeeds (bounded retry)",
      r.get("status") == "sent", str(r))
check("T13e the retry reuses the same request_id",
      len(fake.request_ids) >= 2
      and fake.request_ids[0] == fake.request_ids[1]
      and fake.request_ids[0] is not None,
      str(fake.request_ids))
check("T13e every request_id is a uuid4 hex",
      all(rid is not None and re.fullmatch(r"[0-9a-f]{32}", rid)
          for rid in fake.request_ids),
      str(fake.request_ids))

# T13f: done() at the end of a completed background job.
_reset_bg()
fake = FakeVScreen()
kb._bg_client = lambda: fake
try:
    r = kb.bg_exchange(_bg_spec())
finally:
    kb._bg_client = _orig_bg_client
check("T13f done() is called at the end of a background job",
      fake.done_calls >= 1, str(fake.done_calls))
check("T13f done is the last vscreen call of the job",
      bool(fake.calls) and fake.calls[-1][0] == "run"
      and fake.calls[-1][1] == ("done",), str(fake.calls[-3:]))
_reset_bg()
fake = FakeVScreen()
kb._bg_client = lambda: fake
try:
    r = kb._bg_act({"pkg": "com.whatsapp", "kind": "get_text",
                    "display": "background"})
finally:
    kb._bg_client = _orig_bg_client
check("T13f _bg_act releases the turn at the end (done called)",
      r.get("ok") is True and fake.done_calls >= 1, str(r))

# T13g: home and recents are blocked on the background route.
fake = FakeVScreen()
kb._bg_client = lambda: fake
try:
    r_home = kb._bg_key("com.whatsapp", "home")
    r_rec = kb._bg_key("com.whatsapp", "recents")
finally:
    kb._bg_client = _orig_bg_client
check("T13g home is blocked on the background route",
      r_home.get("reason") == "blocked-key", str(r_home))
check("T13g recents is blocked on the background route",
      r_rec.get("reason") == "blocked-key", str(r_rec))
check("T13g blocked keys make no vscreen call",
      fake.calls == [], str(fake.calls))
_reset_bg()
fake = FakeVScreen()
kb._bg_client = lambda: fake
try:
    r = kb._bg_act({"pkg": "com.whatsapp", "kind": "global",
                    "which": "home", "display": "background"})
finally:
    kb._bg_client = _orig_bg_client
check("T13g /act global home is blocked, not mapped to back",
      r.get("reason") == "blocked-key", str(r))
_reset_bg()
fake = FakeVScreen()
kb._bg_client = lambda: fake
try:
    r = kb._bg_act({"pkg": "com.whatsapp", "kind": "global",
                    "which": "back", "display": "background"})
finally:
    kb._bg_client = _orig_bg_client
check("T13g /act global back still works",
      r.get("ok") is True, str(r))

# T13h: caller-supplied composer targets only.
check("T13h composer_desc resolves to the text target",
      kb._bg_composer_target({"composer_desc": "Type a message"})
      == ("Type a message", None))
check("T13h composer_n resolves to #N",
      kb._bg_composer_target({"composer_n": 2}) == ("#2", None))
check("T13h composer_xy resolves to x y",
      kb._bg_composer_target({"composer_xy": [200, 900]})
      == ("200 900", None))
check("T13h no composer target fails closed",
      kb._bg_composer_target({})
      == (None, "composer-desc-required"))
_reset_bg()
fake = FakeVScreen()
kb._bg_client = lambda: fake
try:
    r = kb.bg_exchange({"pkg": "com.whatsapp", "text": "hello",
                        "send": True, "wait": False})
finally:
    kb._bg_client = _orig_bg_client
check("T13h exchange with no composer target aborts",
      r.get("status") == "aborted"
      and r.get("reason") == "composer-desc-required", str(r))
_reset_bg()
fake = FakeVScreen()
kb._bg_client = lambda: fake
try:
    r = kb.bg_exchange(_bg_spec(composer_desc=None, composer_n=2))
finally:
    kb._bg_client = _orig_bg_client
check("T13h exchange with composer_n succeeds",
      r.get("status") == "sent", str(r))

# T13i: a failed act chain surfaces steps/stopped_at verbatim.
_reset_bg()
fake = FakeVScreen()
kb._bg_client = lambda: fake
try:
    r = kb._bg_set_text("com.whatsapp", "hello there",
                        target="No such element")
finally:
    kb._bg_client = _orig_bg_client
check("T13i a failed chain tap surfaces type-failed:NOT_FOUND",
      r.get("ok") is False
      and r.get("reason") == "type-failed:NOT_FOUND", str(r))
check("T13i the chain failure surfaces steps/stopped_at verbatim",
      (r.get("vscreen") or {}).get("stopped_at") == 0
      and (r.get("vscreen") or {}).get("code") == "NOT_FOUND",
      str(r.get("vscreen")))

# T13j: shots come from screen.image; PNG or JPEG magic accepted.
_reset_bg()
fake = FakeVScreen(shot_mode="jpeg")
kb._bg_client = lambda: fake
try:
    r = kb._bg_shot("com.whatsapp")
finally:
    kb._bg_client = _orig_bg_client
check("T13j JPEG shot returns image_b64 + format jpeg",
      r.get("ok") is True and r.get("format") == "jpeg"
      and (r.get("image_b64") or "").startswith("/9j/"),
      str(r)[:80])
check("T13j the shot name comes from screen.image",
      fake.shot_calls == ["vscreen_act_fake.jpg"],
      str(fake.shot_calls))
_reset_bg()
fake = FakeVScreen(shot_mode="png")
kb._bg_client = lambda: fake
try:
    r = kb._bg_shot("com.whatsapp")
finally:
    kb._bg_client = _orig_bg_client
check("T13j PNG shot returns format png + the png_b64 alias",
      r.get("ok") is True and r.get("format") == "png"
      and r.get("png_b64") == r.get("image_b64"), str(r)[:80])

# T13k: STALE_ELEMENT — tap_element raises (no coordinate
# fallback); _bg_tap re-looks and succeeds.
fake = FakeVScreen(stale_once=True)
el = {"n": 2, "text": "Type a message", "x": 200, "y": 900,
      "box": [150, 880, 400, 920]}
try:
    fake.tap_element(el)
    _stale_raised = None
except kb._VScreenError as e:
    _stale_raised = str(e)
check("T13k tap_element raises tap:STALE_ELEMENT (no coord fallback)",
      _stale_raised is not None
      and "STALE_ELEMENT" in _stale_raised, str(_stale_raised))
_reset_bg()
fake = FakeVScreen(stale_once=True)
kb._bg_client = lambda: fake
try:
    r = kb._bg_tap("com.whatsapp", "Type a message")
finally:
    kb._bg_client = _orig_bg_client
check("T13k _bg_tap survives one STALE_ELEMENT and taps",
      r.get("ok") is True, str(r))

# ---- T14: v5.2.5 bad-proof fix round — API.md 7.2 proof formula ----
# Neon's answer (2026-12-06, oracle-tested live on the phone by
# Muse 1, MATCH: True): the proof is
#   sha256_hex(K + "\n" + nonce + "\n" + "resp" + "\n" +
#              sha256_hex(raw) + "\n" + K)
# K identical to _sign; nonce is the exact X-VScreen-Nonce sent;
# METHOD, target and ts are NOT in it. v5.2.4 hashed method +
# target — that was the whole bug. The reference runner
# (vscreen_runner.py) already had this exact formula; the daemon
# had diverged from it.

_T14_SECRET = "TESTSECRET123"
_T14_K = hashlib.sha256(_T14_SECRET.encode("utf-8")).hexdigest()
_T14_NONCE = "94f4f729b7c73ba2"  # the live triple's nonce
_T14_RAW = b'{"ok": true, "exit": 0}'


def _t14_expected(secret, nonce, raw):
    """Independent transcription of the API.md 7.2 formula
    (from Neon's answer, NOT from the daemon's code): the oracle
    for the synthetic vector and the triple replay."""
    k = hashlib.sha256(secret.encode("utf-8")).hexdigest()
    return hashlib.sha256("\n".join(
        [k, nonce, "resp", hashlib.sha256(raw).hexdigest(), k]
    ).encode("utf-8")).hexdigest()


def _t14_old_proof(secret, method, target, raw):
    """The v5.2.4 (broken) formula: method + target where the
    server puts nonce + "resp". Must be rejected everywhere."""
    k = hashlib.sha256(secret.encode("utf-8")).hexdigest()
    return hashlib.sha256("\n".join(
        [k, method, target, hashlib.sha256(raw).hexdigest(), k]
    ).encode("utf-8")).hexdigest()


def _t14_verify(client, proof, nonce, raw, target):
    """Run the daemon's _verify_proof; return the raised message
    or None when it accepts."""
    try:
        client._verify_proof(
            kb._FakeResp({"X-VScreen-Proof": proof} if proof else {}),
            nonce, raw, target)
        return None
    except kb._VScreenError as e:
        return str(e)


_t14_client = kb._VScreenClient("avs_testkid_" + _T14_SECRET)
_t14_proof = _t14_expected(_T14_SECRET, _T14_NONCE, _T14_RAW)
check("T14a synthetic vector verifies (API.md 7.2 formula)",
      _t14_verify(_t14_client, _t14_proof, _T14_NONCE, _T14_RAW,
                  "/v2/run?format=json&session=kbdriver-bg")
      is None)
check("T14a the daemon rejects the old method+target proof",
      _t14_verify(_t14_client,
                  _t14_old_proof(_T14_SECRET, "POST",
                                 "/v2/run?format=json&session=kbdriver-bg",
                                 _T14_RAW),
                  _T14_NONCE, _T14_RAW,
                  "/v2/run?format=json&session=kbdriver-bg")
      == "bad-proof")
check("T14b tampered raw body fails closed (bad-proof)",
      _t14_verify(_t14_client, _t14_proof, _T14_NONCE,
                  _T14_RAW + b" ",
                  "/v2/run?format=json&session=kbdriver-bg")
      == "bad-proof")
check("T14c wrong nonce fails closed (bad-proof)",
      _t14_verify(_t14_client, _t14_proof, "deadbeefdeadbeef",
                  _T14_RAW,
                  "/v2/run?format=json&session=kbdriver-bg")
      == "bad-proof")
check("T14d missing proof on /v2/run fails closed (bad-proof)",
      _t14_verify(_t14_client, None, _T14_NONCE, _T14_RAW,
                  "/v2/run?format=json&session=kbdriver-bg")
      == "bad-proof")
check("T14e missing proof on /v2/events is allowed (streams omit it)",
      _t14_verify(_t14_client, None, _T14_NONCE, _T14_RAW,
                  "/v2/events?session=kbdriver-bg&wait=30s&again=1")
      is None)
check("T14f mismatched proof on /v2/events still fails closed",
      _t14_verify(_t14_client, "0" * 64, _T14_NONCE, _T14_RAW,
                  "/v2/events?session=kbdriver-bg&wait=30s&again=1")
      == "bad-proof")

# The reference runner settles the formula: import it and run
# ITS _verify_proof over the same vectors. It must accept the
# API.md proof and reject the old method+target proof — if it
# had the same bug, the fix would have nowhere to stand.
# Set KB_REFERENCE_RUNNER to a vscreen_runner.py checkout to
# run these; otherwise they skip cleanly.
_REF_RUNNER = os.environ.get(
    "KB_REFERENCE_RUNNER",
    os.path.join(REPO, "vscreen_runner.py"))
_REF_OK = bool(_REF_RUNNER) and os.path.isfile(_REF_RUNNER)
if _REF_OK:
    _ref_spec = importlib.util.spec_from_file_location(
        "vscreen_runner_ref",
        _REF_RUNNER)
    _ref_mod = importlib.util.module_from_spec(_ref_spec)
    _ref_spec.loader.exec_module(_ref_mod)
    _ref_client = _ref_mod.AgentVScreenClient(
        "avs_testkid_" + _T14_SECRET)
    check("T14g the reference runner verifies the synthetic vector",
          _ref_client._verify_proof(
              _T14_NONCE, _T14_RAW,
              {"X-VScreen-Proof": _t14_proof}) is True)
    check("T14g the reference rejects the old method+target proof",
          _ref_client._verify_proof(
              _T14_NONCE, _T14_RAW,
              {"X-VScreen-Proof": _t14_old_proof(
                  _T14_SECRET, "POST",
                  "/v2/run?format=json&session=kbdriver-bg",
                  _T14_RAW)}) is False)
    check("T14g the reference has no proof (absent -> False, not raise)",
          _ref_client._verify_proof(_T14_NONCE, _T14_RAW, {}) is False)
else:
    for _t14gn in (
        'T14g the reference runner verifies the synthetic vector',
        'T14g the reference rejects the old method+target proof',
        'T14g the reference has no proof (absent -> False, not raise)',
    ):
        skip(_t14gn, "KB_REFERENCE_RUNNER not set")
    _ref_client = None

# Triple replay: the staged (request, response, proof)
# triple (vs-proof-triple-2026-12-06.json). The response
# body is synthetic content substituted for publication
# (the live body held real screen text); the nonce, kid
# and stored proof value are the live ones. On host, the
# formula is exercised over the triple's nonce and the
# (synthetic) response bytes with a synthetic key: the
# daemon must accept the API.md proof and reject the
# old-formula proof over those exact inputs.
_triple = _load_fixture("vs-proof-triple-2026-12-06.json")
_triple_raw = _triple["response_text"].encode("utf-8")
check("T14h triple oracle is internally consistent (response sha)",
      hashlib.sha256(_triple_raw).hexdigest()
      == _triple["response_sha256"]
      and len(_triple_raw) == _triple["response_bytes"],
      str((len(_triple_raw), _triple["response_bytes"])))
check("T14h triple body sha matches the decoded hex body",
      hashlib.sha256(
          bytes.fromhex(_triple["body_hex"])).hexdigest()
      == _triple["body_sha256"])
check("T14h triple proof is the live value 2b55a2f4...",
      _triple["proof"].startswith("2b55a2f4")
      and _triple["kid"] == "main"
      and _triple["nonce"] == "94f4f729b7c73ba2",
      str(_triple["proof"]))
_triple_proof = _t14_expected(_T14_SECRET, _triple["nonce"],
                              _triple_raw)
check("T14h daemon accepts the API.md proof over the live triple inputs",
      _t14_verify(_t14_client, _triple_proof, _triple["nonce"],
                  _triple_raw, _triple["target"]) is None)
_triple_old = _t14_old_proof(_T14_SECRET, _triple["method"],
                             _triple["target"], _triple_raw)
check("T14h daemon rejects the old proof over the live triple inputs",
      _t14_verify(_t14_client, _triple_old, _triple["nonce"],
                  _triple_raw, _triple["target"]) == "bad-proof")
if _REF_OK:
    check("T14h reference accepts the API.md proof over the live triple inputs",
          _ref_client._verify_proof(
              _triple["nonce"], _triple_raw,
              {"X-VScreen-Proof": _triple_proof}) is True)
else:
    skip('T14h reference accepts the API.md proof over the live triple inputs', "KB_REFERENCE_RUNNER not set")
if _REF_OK:
    check("T14h reference rejects the old proof over the live triple inputs",
          _ref_client._verify_proof(
              _triple["nonce"], _triple_raw,
              {"X-VScreen-Proof": _triple_old}) is False)
else:
    skip('T14h reference rejects the old proof over the live triple inputs', "KB_REFERENCE_RUNNER not set")

# Static checks: the new formula is in the daemon, the old one
# is gone, and the nonce is threaded _sign -> _request_raw ->
# _request -> _verify_proof.
check("T14i _verify_proof signature takes the nonce (not method/target)",
      "def _verify_proof(self, response, nonce, raw" in src)
check("T14i the new nonce+resp formula is in _verify_proof",
      '[self._k, nonce, "resp", self._sha256_hex(raw), self._k]'
      in src)
check("T14i the old method+target verify formula is gone",
      "[self._k, method, target, self._sha256_hex(raw), self._k]"
      not in src)
check("T14i _sign returns (headers, nonce)",
      "headers, nonce = self._sign(method, target, body)" in src)
check("T14i _request_raw returns the nonce (4-tuple)",
      "status, headers, raw, nonce = self._request_raw(" in src)
check("T14i _request passes the nonce to _verify_proof",
      "self._verify_proof(_FakeResp(headers), nonce, raw, target)"
      in src)
check("T14i the daemon never warns-and-proceeds on a bad proof",
      "proof_absent_or_mismatch" not in src
      and src.count('raise _VScreenError("bad-proof")') == 2)

# ---- T15: v5.2.6 shot-proof fix round — shot() verifies ----
# Live probe 2026-12-06 ~18:47 (Muse 1): a signed GET /v2/shot/<name>
# DOES carry X-VScreen-Proof (200, 45,535-byte JPEG). shot() must
# verify it with the SAME API.md 7.2 formula as _verify_proof and
# fail closed on a missing OR mismatched proof — the same rule as
# signed /v2/run. These tests call shot() itself (not just the
# helper in isolation): the FakeVScreen stub serves a valid,
# tampered, wrong-nonce or missing shot proof per shot_proof_mode.

def _t15_shot(client):
    """Call shot() on a fake client; return the raised message or
    the raw bytes when it accepts."""
    try:
        return client.shot("vscreen_act_fake.jpg")
    except kb._VScreenError as e:
        return str(e)


# T15a: valid proof passes — shot() returns the JPEG bytes.
_t15_valid = _t15_shot(FakeVScreen(shot_mode="jpeg"))
check("T15a valid shot proof passes (JPEG bytes returned)",
      isinstance(_t15_valid, bytes)
      and _t15_valid[:3] == b"\xff\xd8\xff",
      str(_t15_valid)[:80])

# T15b: tampered raw fails closed.
check("T15b tampered shot proof fails closed (bad-proof)",
      _t15_shot(FakeVScreen(shot_mode="jpeg",
                            shot_proof_mode="tampered")) == "bad-proof")

# T15c: wrong nonce fails closed.
check("T15c wrong-nonce shot proof fails closed (bad-proof)",
      _t15_shot(FakeVScreen(shot_mode="jpeg",
                            shot_proof_mode="wrong-nonce")) == "bad-proof")

# T15d: missing proof fails closed (same rule as signed /v2/run).
check("T15d missing shot proof fails closed (bad-proof)",
      _t15_shot(FakeVScreen(shot_mode="jpeg",
                            shot_proof_mode="missing")) == "bad-proof")

# T15e: end to end — _bg_shot surfaces a bad shot proof as reason
# "bad-proof" instead of returning image bytes.
_reset_bg()
fake = FakeVScreen(shot_mode="jpeg", shot_proof_mode="tampered")
kb._bg_client = lambda: fake
try:
    r = kb._bg_shot("com.whatsapp")
finally:
    kb._bg_client = _orig_bg_client
check("T15e _bg_shot surfaces a bad shot proof (bad-proof, no bytes)",
      r.get("ok") is False and r.get("reason") == "bad-proof",
      str(r)[:80])

# T15f: end to end — a valid shot proof still flows through
# _bg_shot (the T13j path, now with verification on).
_reset_bg()
fake = FakeVScreen(shot_mode="jpeg")
kb._bg_client = lambda: fake
try:
    r = kb._bg_shot("com.whatsapp")
finally:
    kb._bg_client = _orig_bg_client
check("T15f _bg_shot still returns the JPEG with a valid proof",
      r.get("ok") is True and r.get("format") == "jpeg",
      str(r)[:80])

# Static checks: shot() itself calls _verify_proof with the nonce
# threaded from _request_raw's 4-tuple — not just the helper.
_shot_src = src.split("    def shot(self", 1)[1].split("\n    def ", 1)[0]
check("T15g shot() verifies the proof (nonce threaded from _request_raw)",
      "self._verify_proof(_FakeResp(headers), nonce, raw, target)"
      in _shot_src)
check("T15g shot() unpacks the nonce (no longer ignored)",
      "_status, headers, raw, nonce = self._request_raw(" in _shot_src)
check("T15g shot() builds the target once and verifies against it",
      'target = "/v2/shot/%s" % name' in _shot_src)

# ---- T16: tap-by-number (2026-12-07) ----
# The digest carries a numbered element list (the screen_list.py
# parser ported into the daemon, F4.1 hash); /act gains "tap_n"
# (main + background) that refuses on a stale list hash, never
# taps blind. A dump that breaks the XML parser (star + illegal
# char, live on the Solus Model Manager screen) is sanitised and
# retried; the digest still returns.
import threading
import urllib.request
import xml.etree.ElementTree as _T16ET


def _sl_fixture(name):
    with open(os.path.join(FIXTURES, name), encoding="utf-8") as f:
        return f.read()


_SL_SAMPLE = _sl_fixture("sample.xml")
_SL_CHANGED = _sl_fixture("sample_changed.xml")
_SL_STAR = _sl_fixture("sample_star.xml")
_SL_SAMPLE_HASH = kb._sl_list_hash(
    kb._sl_parse_dump(_SL_SAMPLE)[0])
_SL_CHANGED_HASH = kb._sl_list_hash(
    kb._sl_parse_dump(_SL_CHANGED)[0])

# T16j needs the dump dir pointed at temp space: the new fetch
# reads the dump file directly, and the fake rish below writes
# the fixture to the path named in the dump command.
_SL_DUMP_TMP = tempfile.mkdtemp(prefix="kb_dump_")
_orig_dump_dir = kb._SL_DUMP_DIR
kb._SL_DUMP_DIR = _SL_DUMP_TMP


def _sl_rish_dump(text):
    """Fake rish() for the new dump transport: uiautomator writes
    the dump to the path named in the command; the daemon reads
    the file directly (it never travels through rish stdout).
    Returns the small dump line, as the real command does. Any
    other command fails loudly — the fetch must not cat the dump
    through rish stdout any more."""
    _calls = []

    def _fake(cmd, timeout=40):
        _calls.append(cmd)
        if cmd.startswith("uiautomator dump "):
            path = cmd.split()[2]
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
            return "UI hierchary dumped to: %s" % path
        if cmd.startswith("rm -f "):
            try:
                os.remove(cmd.split()[2])
            except OSError:
                pass
            return ""
        raise AssertionError("unexpected rish cmd: %r" % cmd)

    _fake.calls = _calls
    return _fake


# T16a: sample.xml parses — numbering stable, 1-based, with the
# label/kind/flags/res_id/centre the ticket specifies.
_sl_els, _sl_info = kb._sl_parse_dump(_SL_SAMPLE)
_sl_wire = kb._sl_wire(_sl_els)
check("T16a sample.xml parses to 4 elements",
      len(_sl_els) == 4, str(len(_sl_els)))
check("T16a clean parse is not degraded",
      _sl_info == {"degraded": False, "dropped_chars": 0,
                   "error": None}, str(_sl_info))
check("T16a element 2 is Alex Example at (550,250), tap+hold",
      _sl_wire[1] == {"n": 2, "label": "Alex Example",
                      "kind": "TextView", "flags": ["tap", "hold"],
                      "res_id": "conversations_row_contact_name",
                      "x": 550, "y": 250}, str(_sl_wire[1]))
check("T16a element 3 is the Message EditText, edit+focused",
      _sl_wire[2]["label"] == "Message"
      and _sl_wire[2]["kind"] == "EditText"
      and "edit" in _sl_wire[2]["flags"]
      and "focused" in _sl_wire[2]["flags"]
      and _sl_wire[2]["x"] == 475 and _sl_wire[2]["y"] == 2250,
      str(_sl_wire[2]))
check("T16a element 4 is the Send button",
      _sl_wire[3]["label"] == "Send"
      and _sl_wire[3]["kind"] == "ImageButton"
      and _sl_wire[3]["flags"] == ["tap"], str(_sl_wire[3]))
check("T16a list hash is 12 hex chars and stable across parses",
      len(_SL_SAMPLE_HASH) == 12
      and all(c in "0123456789abcdef" for c in _SL_SAMPLE_HASH)
      and _SL_SAMPLE_HASH == kb._sl_list_hash(
          kb._sl_parse_dump(_SL_SAMPLE)[0]), _SL_SAMPLE_HASH)
check("T16a daemon port matches screen_list.py element-for-element",
      [ (e["label"], e["kind"], e["res_id"], tuple(e["flags"]),
         (e["x1"] + e["x2"]) // 2, (e["y1"] + e["y2"]) // 2)
        for e in _sl_els ] == [
        ("WhatsApp", "TextView", "toolbar", (), 200, 140),
        ("Alex Example", "TextView", "conversations_row_contact_name",
         ("tap", "hold"), 550, 250),
        ("Message", "EditText", "entry",
         ("tap", "hold", "edit", "focused"), 475, 2250),
        ("Send", "ImageButton", "send", ("tap",), 990, 2250)],
      str(_sl_wire))

# T16b: the changed sample hashes differently — a tap built from
# the old list is refused, and the tap never reaches the service.
check("T16b changed sample hashes differently",
      _SL_CHANGED_HASH != _SL_SAMPLE_HASH
      and len(kb._sl_parse_dump(_SL_CHANGED)[0]) == 3,
      _SL_CHANGED_HASH)
_orig_rish_t16 = kb.rish
_orig_call_t16 = kb.call
_call_log_t16 = []
kb.rish = _sl_rish_dump(_SL_CHANGED)
kb.call = lambda action, pkg, fields=None, timeout=8.0, **kw: \
    _call_log_t16.append((action, pkg, fields)) or {"ok": True}
try:
    _r = kb._main_tap_n("com.whatsapp", 2, _SL_SAMPLE_HASH, 7)
finally:
    kb.rish = _orig_rish_t16
    kb.call = _orig_call_t16
check("T16b tap against a changed screen is refused (stale_ref)",
      _r.get("ok") is False and _r.get("error") == "stale_ref"
      and _r.get("reason") == "hash_mismatch"
      and (_r.get("fresh") or {}).get("hash") == _SL_CHANGED_HASH,
      str(_r))
check("T16b refused tap never reaches the service",
      _call_log_t16 == [], str(_call_log_t16))

# T16c: the star dump — raw ET raises ParseError (the fixture is
# genuinely bad); the daemon repairs it, keeps the star, and the
# digest still returns. A truncated dump degrades, never raises.
try:
    _T16ET.fromstring(_SL_STAR)
    _star_raw_ok = True
except _T16ET.ParseError:
    _star_raw_ok = False
check("T16c raw ET.fromstring raises ParseError on the star dump",
      _star_raw_ok is False)
_star_els, _star_info = kb._sl_parse_dump(_SL_STAR)
check("T16c sanitised parse returns the full list, star kept",
      len(_star_els) == 4
      and any("\u2b50" in e["label"] for e in _star_els),
      str([e["label"] for e in _star_els]))
check("T16c sanitiser reports exactly the dropped illegal char",
      _star_info["degraded"] is True
      and _star_info["dropped_chars"] == 1
      and _star_info["error"] is None, str(_star_info))
kb.rish = _sl_rish_dump(_SL_STAR)
try:
    _star_list = kb._sl_main_list()
finally:
    kb.rish = _orig_rish_t16
check("T16c _sl_main_list still returns a list for the star dump",
      _star_list["count"] == 4 and _star_list["hash"] is not None
      and _star_list["degraded"] is True
      and _star_list["dropped_chars"] == 1, str(_star_list))
_trunc_els, _trunc_info = kb._sl_parse_dump("<hierarchy><node")
check("T16c a truncated dump degrades to an empty list, no raise",
      _trunc_els == [] and _trunc_info["degraded"] is True
      and (_trunc_info["error"] or "").startswith("parse-error"),
      str(_trunc_info))
kb.rish = _sl_rish_dump("no xml here at all")
try:
    _nodump_list = kb._sl_main_list()
finally:
    kb.rish = _orig_rish_t16
check("T16c an unreadable dump degrades, never raises",
      _nodump_list["elements"] == []
      and _nodump_list["hash"] is None
      and _nodump_list["error"] == "dump-unreadable",
      str(_nodump_list))

# T16d: tap_n validation — no hash fails closed, bad numbers fail
# closed, and a correct hash + number taps the centre.
kb.rish = _sl_rish_dump(_SL_SAMPLE)
_call_log_t16 = []
kb.call = lambda action, pkg, fields=None, timeout=8.0, **kw: \
    _call_log_t16.append((action, pkg, fields)) or {"ok": True}
try:
    _r_nohash = kb._main_tap_n("com.whatsapp", 2, None, 7)
    _r_bad0 = kb._main_tap_n("com.whatsapp", 0, _SL_SAMPLE_HASH, 7)
    _r_bad99 = kb._main_tap_n("com.whatsapp", 99, _SL_SAMPLE_HASH, 7)
    _r_badstr = kb._main_tap_n("com.whatsapp", "x", _SL_SAMPLE_HASH, 7)
    _r_ok = kb._main_tap_n("com.whatsapp", 2, _SL_SAMPLE_HASH, 7)
finally:
    kb.rish = _orig_rish_t16
    kb.call = _orig_call_t16
check("T16d tap with no list hash fails closed (no-list-hash)",
      _r_nohash.get("reason") == "no-list-hash", str(_r_nohash))
check("T16d tap number 0 is refused (bad-number)",
      _r_bad0.get("reason") == "bad-number", str(_r_bad0))
check("T16d tap number 99 is refused (bad-number)",
      _r_bad99.get("reason") == "bad-number", str(_r_bad99))
check("T16d tap number 'x' is refused (bad-number)",
      _r_badstr.get("reason") == "bad-number", str(_r_badstr))
check("T16d tap 2 with the right hash succeeds",
      _r_ok.get("ok") is True and _r_ok.get("n") == 2
      and _r_ok.get("label") == "Alex Example"
      and _r_ok.get("x") == 550 and _r_ok.get("y") == 250
      and _r_ok.get("display") == "main", str(_r_ok))
check("T16d the tap reaches GESTURE with the centre + epoch",
      len(_call_log_t16) == 1
      and _call_log_t16[0][0] == "com.qebas.kbdriver.GESTURE"
      and _call_log_t16[0][2]["x"] == 550
      and _call_log_t16[0][2]["y"] == 250
      and _call_log_t16[0][2]["epoch"] == 7,
      str(_call_log_t16))

# T16e: main tap_n through the real HTTP /act handler — the
# allowlist + epoch gates apply before any dump or tap, and the
# main GET /digest carries the numbered list.
def _t16_http():
    srv = kb.ThreadingHTTPServer(("127.0.0.1", 0), kb.H)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def _t16_req(srv, method, path, body=None):
    url = "http://127.0.0.1:%d%s" % (srv.server_address[1], path)
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        url, data=data, method=method,
        headers={"X-KB-Token": kb.TOKEN,
                 "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return {"http_error": e.code,
                "body": e.read().decode("utf-8")}


_call_log_t16 = []
_orig_call_t16b = kb.call


def _t16_call(action, pkg, fields=None, timeout=8.0, **kw):
    if action == "com.qebas.kbdriver.DIGEST":
        return {"ok": True, "seq": 5, "changed": True,
                "hash": "abc123", "digest": {"pkg": "com.whatsapp",
                                             "nodes": []}}
    _call_log_t16.append((action, pkg, fields))
    return {"ok": True}


kb.rish = _sl_rish_dump(_SL_SAMPLE)
kb.call = _t16_call
_srv = _t16_http()
try:
    _r_ok = _t16_req(_srv, "POST", "/act",
                     {"pkg": "com.whatsapp", "kind": "tap_n", "n": 2,
                      "list_hash": _SL_SAMPLE_HASH, "epoch": 7})
    _r_evil = _t16_req(_srv, "POST", "/act",
                       {"pkg": "com.evil.app", "kind": "tap_n", "n": 1,
                        "list_hash": _SL_SAMPLE_HASH, "epoch": 7})
    _r_noepoch = _t16_req(_srv, "POST", "/act",
                          {"pkg": "com.whatsapp", "kind": "tap_n",
                           "n": 2, "list_hash": _SL_SAMPLE_HASH})
    _r_stale = _t16_req(_srv, "POST", "/act",
                        {"pkg": "com.whatsapp", "kind": "tap_n", "n": 2,
                         "list_hash": _SL_CHANGED_HASH, "epoch": 7})
    _r_digest = _t16_req(_srv, "GET",
                         "/digest?since=-1&wait_ms=0")
finally:
    _srv.shutdown()
    _srv.server_close()
    kb.rish = _orig_rish_t16
    kb.call = _orig_call_t16b
check("T16e /act tap_n succeeds end-to-end (main display)",
      _r_ok.get("ok") is True and _r_ok.get("n") == 2
      and _r_ok.get("label") == "Alex Example"
      and _r_ok.get("x") == 550 and _r_ok.get("y") == 250,
      str(_r_ok))
check("T16e tap in a non-allowlisted app is refused (main display)",
      _r_evil.get("ok") is False
      and _r_evil.get("reason") == "not-allowlisted", str(_r_evil))
check("T16e tap_n with no epoch is refused (no-epoch)",
      _r_noepoch.get("ok") is False
      and _r_noepoch.get("reason") == "no-epoch", str(_r_noepoch))
check("T16e tap_n with a stale hash is refused 409 stale_ref",
      _r_stale.get("http_error") == 409
      and json.loads(_r_stale.get("body") or "{}").get("error") == "stale_ref", str(_r_stale)[:200])
check("T16e refused taps never reach the service (one GESTURE)",
      len(_call_log_t16) == 1
      and _call_log_t16[0][0] == "com.qebas.kbdriver.GESTURE",
      str(_call_log_t16))
check("T16e GET /digest (main) carries the numbered list",
      (_r_digest.get("list") or {}).get("count") == 4
      and (_r_digest.get("list") or {}).get("hash") == _SL_SAMPLE_HASH
      and (_r_digest.get("list") or {}).get("elements", [{}])[1]
      .get("label") == "Alex Example", str(_r_digest)[:200])

# T16f: background tap_n through _bg_act — list numbers are
# positions (vscreen n values are non-sequential), the tap uses
# "tap #<vscreen_n>", a changed screen refuses, and home/recents
# stay blocked on the background route.
_BG_A = [
    {"n": 5, "text": "Alice", "x": 100, "y": 100,
     "box": [80, 80, 200, 120], "source": "ocr"},
    {"n": 9, "text": "Type a message", "x": 200, "y": 900,
     "box": [150, 880, 400, 920], "source": "a11y"},
    {"n": 3, "text": "Send", "x": 400, "y": 900,
     "box": [350, 880, 450, 920], "source": "ocr"},
]
_BG_B = [dict(e) for e in _BG_A]
_BG_B[0] = dict(_BG_B[0], text="Bob")


def _bg_list_hash(els):
    return kb._sl_list_hash([
        {"label": e["text"], "kind": e["source"], "x1": e["box"][0],
         "y1": e["box"][1], "x2": e["box"][2], "y2": e["box"][3]}
        for e in els])


_reset_bg()
_fake = FakeVScreen(screens=[list(_BG_A)] * 4)
kb._bg_client = lambda: _fake
try:
    _d = kb._bg_digest("com.whatsapp")
finally:
    kb._bg_client = _orig_bg_client
check("T16f background digest carries the numbered list",
      (_d.get("list") or {}).get("count") == 3
      and (_d.get("list") or {}).get("hash") is not None,
      str(_d.get("list"))[:160])
check("T16f background list numbers are positions, not vscreen n",
      [e["n"] for e in (_d.get("list") or {}).get("elements", [])]
      == [1, 2, 3]
      and (_d.get("list") or {}).get("elements", [{}, {}])[1]
      .get("label") == "Type a message", str(_d.get("list")))
check("T16f background list hash matches the F4.1 recomputation",
      (_d.get("list") or {}).get("hash") == _bg_list_hash(_BG_A),
      str((_d.get("list") or {}).get("hash")))
_reset_bg()
_fake = FakeVScreen(screens=[list(_BG_A)] * 4)
kb._bg_client = lambda: _fake
try:
    _r = kb._bg_act({"pkg": "com.whatsapp", "kind": "tap_n", "n": 2,
                     "list_hash": _bg_list_hash(_BG_A),
                     "display": "background"})
finally:
    kb._bg_client = _orig_bg_client
check("T16f background tap_n succeeds and taps the right element",
      _r.get("ok") is True and _r.get("n") == 2
      and _r.get("label") == "Type a message"
      and _r.get("vscreen_n") == 9
      and (_fake._tapped or {}).get("text") == "Type a message",
      str(_r) + " tapped=" + str(_fake._tapped))
check("T16f the background tap used tap #9, not coordinates",
      any(c == ("run", ("act", "tap #9")) for c in _fake.calls),
      str(_fake.calls))
_reset_bg()
_fake = FakeVScreen(screens=[list(_BG_A)] * 2 + [list(_BG_B)] * 2)
kb._bg_client = lambda: _fake
try:
    _d2 = kb._bg_digest("com.whatsapp")
    _r_stale_bg = kb._bg_act(
        {"pkg": "com.whatsapp", "kind": "tap_n", "n": 1,
         "list_hash": (_d2.get("list") or {}).get("hash"),
         "display": "background"})
finally:
    kb._bg_client = _orig_bg_client
check("T16f background tap on a changed screen is refused",
      _r_stale_bg.get("ok") is False
      and _r_stale_bg.get("error") == "stale_ref", str(_r_stale_bg)[:200])
check("T16f refused background tap taps nothing",
      _fake._tapped is None, str(_fake._tapped))
_reset_bg()
_fake = FakeVScreen()
kb._bg_client = lambda: _fake
try:
    _r_home = kb._bg_act({"pkg": "com.whatsapp", "kind": "global",
                          "which": "home", "display": "background"})
    _r_rec = kb._bg_act({"pkg": "com.whatsapp", "kind": "global",
                         "which": "recents",
                         "display": "background"})
finally:
    kb._bg_client = _orig_bg_client
check("T16f home is still blocked on the background route",
      _r_home.get("reason") == "blocked-key", str(_r_home))
check("T16f recents is still blocked on the background route",
      _r_rec.get("reason") == "blocked-key", str(_r_rec))

# T16g: GET /digest (background) carries the numbered list, and
# the background tap_n with no hash fails closed.
_reset_bg()
_fake = FakeVScreen(screens=[list(_BG_A)] * 4)
kb._bg_client = lambda: _fake
_srv = _t16_http()
try:
    _r_bdigest = _t16_req(
        _srv, "GET",
        "/digest?display=background&pkg=com.whatsapp")
    _r_nohash_bg = kb._bg_act(
        {"pkg": "com.whatsapp", "kind": "tap_n", "n": 1,
         "display": "background"})
finally:
    _srv.shutdown()
    _srv.server_close()
    kb._bg_client = _orig_bg_client
check("T16g GET /digest (background) carries the numbered list",
      (_r_bdigest.get("list") or {}).get("count") == 3
      and (_r_bdigest.get("list") or {}).get("hash")
      == _bg_list_hash(_BG_A), str(_r_bdigest)[:200])
check("T16g background tap_n with no hash fails closed",
      _r_nohash_bg.get("reason") == "no-list-hash",
      str(_r_nohash_bg))

# T16h: version bump — /status reports 5.2.7, no 5.2.6 left.
check("T16h /status version is 5.2.8",
      '"version": "5.2.8"' in src)
check("T16h no 5.2.6 version string left in /status",
      '"version": "5.2.6"' not in src)

# T16i: F1 regression (2026-12-07) — a look element with
# neither a box nor x/y is SKIPPED from the numbered list, and
# the tap must land on the numbered element, not the raw-indexed
# one. _BG_SKIP puts such a ghost element FIRST: raw index 1 is
# Alice, but list #2 is "Type a message". On the unfixed code
# tap_n 2 tapped Alice (tap #5); with the fix it taps
# "Type a message" (tap #9).
_BG_SKIP = [
    {"n": 4, "text": "Ghost", "source": "a11y"},
    {"n": 5, "text": "Alice", "x": 100, "y": 100,
     "box": [80, 80, 200, 120], "source": "ocr"},
    {"n": 9, "text": "Type a message", "x": 200, "y": 900,
     "box": [150, 880, 400, 920], "source": "a11y"},
    {"n": 3, "text": "Send", "x": 400, "y": 900,
     "box": [350, 880, 450, 920], "source": "ocr"},
]
_BG_SKIP_KEPT = _BG_SKIP[1:]
_reset_bg()
_fake = FakeVScreen(screens=[list(_BG_SKIP)] * 4)
kb._bg_client = lambda: _fake
try:
    _d_skip = kb._bg_digest("com.whatsapp")
finally:
    kb._bg_client = _orig_bg_client
check("T16i skipped element is dropped from the numbered list",
      (_d_skip.get("list") or {}).get("count") == 3
      and [e["label"] for e in
           (_d_skip.get("list") or {}).get("elements", [])]
      == ["Alice", "Type a message", "Send"]
      and (_d_skip.get("list") or {}).get("hash")
      == _bg_list_hash(_BG_SKIP_KEPT),
      str(_d_skip.get("list"))[:200])
_reset_bg()
_fake = FakeVScreen(screens=[list(_BG_SKIP)] * 4)
kb._bg_client = lambda: _fake
try:
    _r_skip = kb._bg_act(
        {"pkg": "com.whatsapp", "kind": "tap_n", "n": 2,
         "list_hash": _bg_list_hash(_BG_SKIP_KEPT),
         "display": "background"})
finally:
    kb._bg_client = _orig_bg_client
check("T16i tap_n 2 taps the numbered element, not the raw one",
      _r_skip.get("ok") is True and _r_skip.get("n") == 2
      and _r_skip.get("label") == "Type a message"
      and _r_skip.get("vscreen_n") == 9
      and (_fake._tapped or {}).get("text") == "Type a message",
      str(_r_skip) + " tapped=" + str(_fake._tapped))
check("T16i the skipped-element tap used tap #9, not tap #5",
      any(c == ("run", ("act", "tap #9")) for c in _fake.calls)
      and not any(c == ("run", ("act", "tap #5"))
                  for c in _fake.calls),
      str(_fake.calls))
check("T16i _sl_bg_kept and _sl_bg_list agree on the kept set",
      [e["text"] for e in kb._sl_bg_kept(_BG_SKIP)]
      == ["Alice", "Type a message", "Send"],
      "kept mismatch")

# T16j: main-display dump transport (2026-12-07, live
# garbling). The old fetch piped the dump through rish stdout
# and the rish/Shizuku pipe garbled multi-KB output at 4KB
# boundaries (diag2: a 20,400-char pattern came back the same
# length with the first 4096 bytes dropped and the last 4096
# duplicated). The new fetch has rish run only
# `uiautomator dump <path>` and reads the file directly. A >8KB
# and a >20KB dump through the new fetch must come back
# byte-exact; the same bytes through the old transport garble
# and fail to parse.

def _sl_big_dump(n_nodes):
    """Deterministic large dump: n clickable TextView rows with
    distinct labels, sample-shaped."""
    rows = []
    for i in range(n_nodes):
        rows.append(
            '    <node index="%d" text="Contact %04d" '
            'resource-id="com.whatsapp:id/row_%04d" '
            'class="android.widget.TextView" package="com.whatsapp" '
            'content-desc="" checkable="false" checked="false" '
            'clickable="true" enabled="true" focusable="true" '
            'focused="false" scrollable="false" '
            'long-clickable="true" password="false" '
            'selected="false" bounds="[%d,220][900,280]" />'
            % (i, i, i, 200 + (i % 5) * 10))
    return ("<?xml version='1.0' encoding='UTF-8' "
            "standalone='yes' ?>\n"
            "<hierarchy rotation=\"0\">\n"
            "  <node index=\"0\" text=\"\" resource-id=\"\" "
            "class=\"android.widget.FrameLayout\" "
            "package=\"com.whatsapp\" content-desc=\"\" "
            "checkable=\"false\" checked=\"false\" clickable=\"false\" "
            "enabled=\"true\" focusable=\"false\" focused=\"false\" "
            "scrollable=\"false\" long-clickable=\"false\" "
            "password=\"false\" selected=\"false\" "
            "bounds=\"[0,0][1080,2400]\">\n"
            + "\n".join(rows) + "\n  </node>\n</hierarchy>\n")


def _sl_garble_4k(text):
    """The live rish-stdout corruption (diag2, 2026-12-07): same
    length, first 4096 bytes dropped, last 4096 duplicated."""
    return text[4096:] + text[-4096:]


_SL_BIG8 = _sl_big_dump(30)
_SL_BIG20 = _sl_big_dump(60)
check("T16j 8KB fixture is over 8KB",
      len(_SL_BIG8) > 8192, str(len(_SL_BIG8)))
check("T16j 20KB fixture is over 20KB",
      len(_SL_BIG20) > 20480, str(len(_SL_BIG20)))
check("T16j big dumps parse cleanly (fixture sanity)",
      len(kb._sl_parse_dump(_SL_BIG8)[0]) == 30
      and len(kb._sl_parse_dump(_SL_BIG20)[0]) == 60,
      str((len(kb._sl_parse_dump(_SL_BIG8)[0]),
           len(kb._sl_parse_dump(_SL_BIG20)[0]))))
_fake8 = _sl_rish_dump(_SL_BIG8)
kb.rish = _fake8
try:
    _xml8, _err8 = kb._sl_fetch_dump_xml()
finally:
    kb.rish = _orig_rish_t16
check("T16j >8KB dump comes back byte-exact through the new fetch",
      _err8 is None and _xml8 == _SL_BIG8,
      "err=%r len=%s" % (_err8, len(_xml8) if _xml8 else 0))
_fake20 = _sl_rish_dump(_SL_BIG20)
kb.rish = _fake20
try:
    _xml20, _err20 = kb._sl_fetch_dump_xml()
finally:
    kb.rish = _orig_rish_t16
check("T16j >20KB dump comes back byte-exact through the new fetch",
      _err20 is None and _xml20 == _SL_BIG20,
      "err=%r len=%s" % (_err20, len(_xml20) if _xml20 else 0))
check("T16j >20KB fetch parses to all 60 elements",
      len(kb._sl_parse_dump(_xml20)[0]) == 60
      if _xml20 else False,
      str(len(kb._sl_parse_dump(_xml20)[0]) if _xml20 else 0))
check("T16j the fetch issues a dump-only command, never cat",
      all(c.startswith("uiautomator dump ") or c.startswith("rm -f ")
          for c in _fake20.calls)
      and any(c.startswith("uiautomator dump ") for c in _fake20.calls)
      and not any("cat" in c for c in _fake20.calls),
      str(_fake20.calls))
check("T16j the dump file is deleted after the read (no leftover)",
      os.listdir(_SL_DUMP_TMP) == [], str(os.listdir(_SL_DUMP_TMP)))
_garbled20 = _sl_garble_4k(_SL_BIG20)
check("T16j old-transport garble keeps the length (diag2 shape)",
      len(_garbled20) == len(_SL_BIG20), str(len(_garbled20)))
check("T16j old-transport garble diverges at byte 0",
      _garbled20[:60] != _SL_BIG20[:60]
      and _garbled20[:60] == _SL_BIG20[4096:4156],
      repr(_garbled20[:60]))
_garb_els, _garb_info = kb._sl_parse_dump(_garbled20)
check("T16j the same bytes through the old transport fail to parse",
      _garb_els == [] and _garb_info["degraded"] is True
      and (_garb_info["error"] or "").startswith("parse-error"),
      str(_garb_info))


def _sl_rish_nodump(cmd, timeout=40):
    """Fake rish() that runs the dump command but writes nothing
    — the dump file is absent, as when uiautomator fails."""
    if cmd.startswith("uiautomator dump "):
        return "UI hierchary dumped to: nowhere"
    if cmd.startswith("rm -f "):
        return ""
    raise AssertionError("unexpected rish cmd: %r" % cmd)


kb.rish = _sl_rish_nodump
try:
    _xml_none, _err_none = kb._sl_fetch_dump_xml()
    _list_none = kb._sl_main_list()
finally:
    kb.rish = _orig_rish_t16
check("T16j a missing dump file degrades, never raises",
      _xml_none is None and _err_none == "dump-unreadable",
      str((_xml_none, _err_none)))
check("T16j a missing dump degrades the main list, never raises",
      _list_none["elements"] == [] and _list_none["hash"] is None
      and _list_none["error"] == "dump-unreadable",
      str(_list_none))


def _sl_rish_raises(cmd, timeout=40):
    raise RuntimeError("rish timeout")


kb.rish = _sl_rish_raises
try:
    _xml_raise, _err_raise = kb._sl_fetch_dump_xml()
finally:
    kb.rish = _orig_rish_t16
check("T16j a rish failure degrades as dump-failed, never raises",
      _xml_raise is None
      and (_err_raise or "").startswith("dump-failed"),
      str(_err_raise))

# ---- T17: Feature B (/abort, 2026-12-07, Neon answer governs) ----
# POST /abort cancels an in-flight mutating job on one display:
# atomic commit boundary on main (ARMED->click), socket-close
# cancellation on background, turn release (or hold), act_id
# matching, 409 busy only for overlapping mutating /act on the
# background display. Version stays 5.2.7.
class _SlowFakeVScreen(FakeVScreen):
    """FakeVScreen whose stepped act calls block until released
    (or aborted). The block cooperates with the abort: it polls
    kb._bg_aborted() and raises _AbortError when set — the stub
    stands in for a slow server; the abort path under test is the
    daemon's (handle, event, unwind, turn release)."""

    def __init__(self, *a, **kw):
        super(_SlowFakeVScreen, self).__init__(*a, **kw)
        self.act_started = threading.Event()
        self.act_release = threading.Event()

    def _request_raw(self, method, target, body=b"", timeout=30.0):
        argv = []
        if body:
            for line in body.decode("utf-8").splitlines():
                if line.strip():
                    argv.append(bytes.fromhex(line.strip())
                                .decode("utf-8"))
        if argv and argv[0] == "act" and len(argv) > 1:
            self.act_started.set()
            t0 = time.time()
            while not self.act_release.is_set():
                if kb._bg_aborted():
                    raise kb._AbortError("aborted")
                if time.time() - t0 > 8.0:
                    break
                self.act_release.wait(0.05)
        return super(_SlowFakeVScreen, self)._request_raw(
            method, target, body, timeout)


_srv17 = _t16_http()

# T17a: idle abort + bad display (through the real HTTP handler).
_a_idle_main = _t16_req(_srv17, "POST", "/abort",
                        {"display": "main"})
_a_idle_bg = _t16_req(_srv17, "POST", "/abort",
                      {"display": "background"})
_a_bad = _t16_req(_srv17, "POST", "/abort",
                  {"display": "sideways"})
check("T17a idle abort on main returns nothing-running",
      _a_idle_main.get("status") == "nothing-running",
      str(_a_idle_main))
check("T17a idle abort on background returns nothing-running",
      _a_idle_bg.get("status") == "nothing-running",
      str(_a_idle_bg))
check("T17a bad display is refused on /abort",
      _a_bad.get("status") == "error"
      and _a_bad.get("reason") == "bad-display", str(_a_bad))

# T17b: background socket cancellation (Neon test 2) — a slow
# multi-step act chain is aborted mid-flight: /abort returns
# aborted with the turn released, the original /act ends cleanly
# as aborted, and a fresh act runs at once (no BUSY).
_slow17b = _SlowFakeVScreen()
_orig_bg17 = kb._bg_client
kb._bg_client = lambda: _slow17b
_act17b = []


def _run_act17b():
    _act17b.append(_t16_req(
        _srv17, "POST", "/act",
        {"pkg": "com.whatsapp", "kind": "tap", "desc": "Alice",
         "display": "background"}))


_t17b = threading.Thread(target=_run_act17b, daemon=True)
_t17b.start()
_started17b = _slow17b.act_started.wait(5.0)
_ab17b = _t16_req(_srv17, "POST", "/abort", {"display": "background"})
_t17b.join(5.0)
check("T17b slow background act started before the abort",
      _started17b, "act never started")
check("T17b /abort returns aborted with the turn released",
      _ab17b.get("status") == "aborted"
      and _ab17b.get("turn_released") is True, str(_ab17b))
check("T17b the original /act terminates cleanly as aborted",
      bool(_act17b) and _act17b[0].get("ok") is False
      and _act17b[0].get("reason") == "aborted", str(_act17b))
check("T17b the turn was released (done issued on unwind)",
      _slow17b.done_calls >= 1, str(_slow17b.done_calls))
_look17b = _t16_req(_srv17, "POST", "/act",
                    {"pkg": "com.whatsapp", "kind": "get_text",
                     "display": "background"})
kb._bg_client = _orig_bg17
check("T17b a fresh background act runs at once after the abort",
      _look17b.get("ok") is True, str(_look17b))

# T17c: per-display isolation + 409 busy (Neon test 3) — while a
# slow background call runs, GET /status and GET /digest on main
# respond immediately, and a second concurrent background /act
# returns 409 busy. Read-only endpoints never 409.
_slow17c = _SlowFakeVScreen()
kb._bg_client = lambda: _slow17c
kb.call = _t16_call
kb.rish = _sl_rish_dump(_SL_SAMPLE)
_act17c = []


def _run_act17c():
    _act17c.append(_t16_req(
        _srv17, "POST", "/act",
        {"pkg": "com.whatsapp", "kind": "tap", "desc": "Alice",
         "display": "background"}))


_t17c = threading.Thread(target=_run_act17c, daemon=True)
_t17c.start()
_started17c = _slow17c.act_started.wait(5.0)
_st17c = _t16_req(_srv17, "GET", "/status")
_dg17c = _t16_req(_srv17, "GET", "/digest?since=-1&wait_ms=0")
_ep17c = _t16_req(_srv17, "GET", "/epoch")
_busy17c = _t16_req(_srv17, "POST", "/act",
                    {"pkg": "com.whatsapp", "kind": "tap",
                     "desc": "Alice", "display": "background"})
_ab17c = _t16_req(_srv17, "POST", "/abort", {"display": "background"})
_t17c.join(5.0)
kb._bg_client = _orig_bg17
kb.call = _orig_call_t16b
kb.rish = _orig_rish_t16
check("T17c slow background act started before the probes",
      _started17c, "act never started")
check("T17c GET /status answers immediately while background busy",
      _st17c.get("service") == "kb_driver", str(_st17c)[:200])
check("T17c GET /digest (main) answers while background busy",
      (_dg17c.get("list") or {}).get("count") == 4,
      str(_dg17c)[:200])
check("T17c GET /epoch answers while background busy",
      "epoch" in _ep17c, str(_ep17c)[:200])
check("T17c a second concurrent background /act returns 409 busy",
      _busy17c.get("http_error") == 409
      and json.loads(_busy17c.get("body") or "{}").get("reason")
      == "busy", str(_busy17c))
check("T17c /abort itself never 409s while background busy",
      _ab17c.get("status") == "aborted", str(_ab17c))
check("T17c the first act ends aborted, not busy",
      bool(_act17c) and _act17c[0].get("ok") is False
      and _act17c[0].get("reason") == "aborted", str(_act17c))

# T17d: main pre-commit abort (Neon test 4) — the job is held
# just before the commit boundary (gated commit check); /abort
# returns aborted, the journal records terminal aborted (not
# UNKNOWN_ACTION), and no broadcast is dispatched.
_call17d = []


def _call17d_stub(action, pkg, fields=None, timeout=8.0, **kw):
    _call17d.append((action, pkg))
    return {"ok": True}


_orig_call17d = kb.call
kb.call = _call17d_stub
_orig_commit17d = kb._main_commit_check
_gate17d = threading.Event()
_gated17d = threading.Event()


def _gated_commit17d():
    _gated17d.set()
    _gate17d.wait(10)
    return _orig_commit17d()


kb._main_commit_check = _gated_commit17d
_act17d = []


def _run_act17d():
    _act17d.append(_t16_req(
        _srv17, "POST", "/act",
        {"pkg": "com.whatsapp", "kind": "send_armed",
         "text": "hello abort me", "epoch": 7}))


_t17d = threading.Thread(target=_run_act17d, daemon=True)
_t17d.start()
_in_gate17d = _gated17d.wait(5.0)
_ab17d = _t16_req(_srv17, "POST", "/abort", {"display": "main"})
_gate17d.set()
_t17d.join(5.0)
kb.call = _orig_call17d
kb._main_commit_check = _orig_commit17d
_sha17d = hashlib.sha256("hello abort me".encode("utf-8")).hexdigest()
_recs17d = kb._tail_jsonl(kb.RECEIPTS)
check("T17d the job reached the pre-commit gate",
      _in_gate17d, "job never reached the gate")
check("T17d /abort on main returns aborted",
      _ab17d.get("status") == "aborted", str(_ab17d))
check("T17d the /act returns aborted",
      bool(_act17d) and _act17d[0].get("ok") is False
      and _act17d[0].get("reason") == "aborted", str(_act17d))
check("T17d no broadcast was dispatched (SEND_ARMED never called)",
      not any(a == "com.qebas.kbdriver.SEND_ARMED"
              for a, _p in _call17d), str(_call17d))
check("T17d the journal records terminal aborted (not UNKNOWN)",
      any(r.get("kind") == "EXCHANGE"
          and r.get("sha256") == _sha17d
          and r.get("status") == "aborted"
          and r.get("via") == "act-send_armed" for r in _recs17d),
      str(_recs17d[-3:]))
check("T17d no recon entry opened (no ARMED was posted)",
      not any((i or {}).get("text_hash") == _sha17d
              for i in (kb._recon.get("open") or {}).values()),
      str(kb._recon.get("open")))

# T17e: main post-commit fence (Neon test 5) — the SEND_ARMED
# broadcast has already left when /abort fires: /abort returns
# too-late, the send completes, and the real OUTCOME is fsynced.
_call17e = []
_release17e = threading.Event()


def _call17e_stub(action, pkg, fields=None, timeout=8.0, **kw):
    _call17e.append((action, pkg))
    if action == "com.qebas.kbdriver.SEND_ARMED":
        _release17e.wait(10)
        return {"ok": True,
                "sha256": hashlib.sha256(
                    "hello too late".encode("utf-8")).hexdigest()}
    return {"ok": True}


_orig_call17e = kb.call
kb.call = _call17e_stub
_act17e = []


def _run_act17e():
    _act17e.append(_t16_req(
        _srv17, "POST", "/act",
        {"pkg": "com.whatsapp", "kind": "send_armed",
         "text": "hello too late", "epoch": 7}))


_t17e = threading.Thread(target=_run_act17e, daemon=True)
_t17e.start()
_deadline17e = time.time() + 5.0
while time.time() < _deadline17e and not any(
        a == "com.qebas.kbdriver.SEND_ARMED" for a, _p in _call17e):
    time.sleep(0.05)
_dispatched17e = any(a == "com.qebas.kbdriver.SEND_ARMED"
                     for a, _p in _call17e)
_ab17e = _t16_req(_srv17, "POST", "/abort", {"display": "main"})
_release17e.set()
_t17e.join(5.0)
kb.call = _orig_call17e
_sha17e = hashlib.sha256("hello too late".encode("utf-8")).hexdigest()
_recs17e = kb._tail_jsonl(kb.RECEIPTS)
check("T17e the SEND_ARMED broadcast left before the abort",
      _dispatched17e, str(_call17e))
check("T17e /abort after commit returns too-late",
      _ab17e.get("status") == "too-late", str(_ab17e))
check("T17e the send completes (the abort cannot recall it)",
      bool(_act17e) and _act17e[0].get("ok") is True, str(_act17e))
check("T17e the real OUTCOME is fsynced cleanly",
      any(r.get("kind") == "EXCHANGE"
          and r.get("sha256") == _sha17e
          and r.get("status") == "sent"
          and r.get("via") == "act-send_armed" for r in _recs17e),
      str(_recs17e[-3:]))

# T17f: regression — the commit-boundary rule (abort between
# ARMED and click is refused) is the T17e too-late verdict; the
# never-kill-rish rule is structural: no abort path in the daemon
# kills rish, and the 409-busy scoping is the T17c verdict.
_src17f = open(os.path.join(REPO, "kb_driver.py"),
               encoding="utf-8").read()
_start17f = _src17f.index("def _abort_request")
_rest17f = _src17f[_start17f:]
_abort_src17f = _rest17f[:_rest17f.index("\ndef ", 1)]
check("T17f no abort path kills rish (no pkill/kill in _abort)",
      "pkill" not in _abort_src17f
      and "SIGKILL" not in _abort_src17f
      and "SIGTERM" not in _abort_src17f
      and ".kill(" not in _abort_src17f,
      "kill-like token in _abort_request")
check("T17f /abort never acquires _bg_lock or _exchange_lock",
      "with _bg_lock" not in _abort_src17f
      and "with _exchange_lock" not in _abort_src17f
      and "_bg_lock.acquire" not in _abort_src17f
      and "_exchange_lock.acquire" not in _abort_src17f,
      "lock acquisition in _abort_request")

# T17g: act_id matching — a mismatched act_id is refused and the
# job is NOT disturbed; the matching id aborts it.
_slow17g = _SlowFakeVScreen()
kb._bg_client = lambda: _slow17g
_act17g = []


def _run_act17g():
    _act17g.append(_t16_req(
        _srv17, "POST", "/act",
        {"pkg": "com.whatsapp", "kind": "tap", "desc": "Alice",
         "display": "background", "act_id": "job-1"}))


_t17g = threading.Thread(target=_run_act17g, daemon=True)
_t17g.start()
_started17g = _slow17g.act_started.wait(5.0)
_ab_wrong17g = _t16_req(_srv17, "POST", "/abort",
                        {"display": "background", "act_id": "wrong"})
_still_running17g = _slow17g.act_started.is_set() \
    and not _act17g
_ab_right17g = _t16_req(_srv17, "POST", "/abort",
                        {"display": "background", "act_id": "job-1"})
_t17g.join(5.0)
kb._bg_client = _orig_bg17
check("T17g slow act started before the mismatched abort",
      _started17g, "act never started")
check("T17g a mismatched act_id is refused (act-id-mismatch)",
      _ab_wrong17g.get("status") == "act-id-mismatch"
      and _ab_wrong17g.get("act_id") == "job-1",
      str(_ab_wrong17g))
check("T17g the mismatched abort does not disturb the job",
      _still_running17g, str(_act17g))
check("T17g the matching act_id aborts the job",
      _ab_right17g.get("status") == "aborted", str(_ab_right17g))
check("T17g the job ends aborted after the matching abort",
      bool(_act17g) and _act17g[0].get("ok") is False
      and _act17g[0].get("reason") == "aborted", str(_act17g))

# T17h: release_turn=false holds the turn — /abort reports
# turn_released false with the reason, no done is issued, and
# the caller can inspect the partial chain with a look (whose
# own release then frees the turn).
_slow17h = _SlowFakeVScreen()
kb._bg_client = lambda: _slow17h
_act17h = []


def _run_act17h():
    _act17h.append(_t16_req(
        _srv17, "POST", "/act",
        {"pkg": "com.whatsapp", "kind": "tap", "desc": "Alice",
         "display": "background"}))


_t17h = threading.Thread(target=_run_act17h, daemon=True)
_t17h.start()
_started17h = _slow17h.act_started.wait(5.0)
_ab17h = _t16_req(_srv17, "POST", "/abort",
                  {"display": "background", "release_turn": False})
_t17h.join(5.0)
check("T17h slow act started before the hold abort",
      _started17h, "act never started")
check("T17h /abort with release_turn=false reports held turn",
      _ab17h.get("status") == "aborted"
      and _ab17h.get("turn_released") is False
      and _ab17h.get("release_reason") == "held-by-abort",
      str(_ab17h))
check("T17h no done was issued while the turn is held",
      _slow17h.done_calls == 0, str(_slow17h.done_calls))
_look17h = _t16_req(_srv17, "POST", "/act",
                    {"pkg": "com.whatsapp", "kind": "get_text",
                     "display": "background"})
kb._bg_client = _orig_bg17
check("T17h the caller can inspect with a look after the hold",
      _look17h.get("ok") is True, str(_look17h))
check("T17h the look's own release then frees the turn",
      _slow17h.done_calls >= 1, str(_slow17h.done_calls))

# T17i: the real transport — a blocked read on a live local HTTP
# server wakes at once when its socket is shut down (the exact
# mechanism /abort uses), and the client call fails as aborted,
# not as a transport error or a timeout.
import http.server


class _SlowHTTPHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        _slow_http_seen.set()
        # The suite stubs time.sleep to a no-op (T13e); use the
        # saved real sleep so this server is genuinely slow.
        _orig_sleep3(10)
        body = b'{"ok": true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except Exception:
            pass


_slow_http_seen = threading.Event()
_srv17i = http.server.ThreadingHTTPServer(
    ("127.0.0.1", 0), _SlowHTTPHandler)
_t17i_srv = threading.Thread(target=_srv17i.serve_forever,
                            daemon=True)
_t17i_srv.start()
_client17i = kb._VScreenClient(
    "avs_testkid_TESTSECRET123",
    base_url="http://127.0.0.1:%d" % _srv17i.server_address[1])
_handle17i = kb._abort_register("background", "t17i-socket")
_res17i = {}


def _run_client17i():
    try:
        _res17i["out"] = _client17i.run_command(["act"])
    except kb._AbortError as e:
        _res17i["err"] = str(e)
    except Exception as e:
        _res17i["exc"] = "%s: %s" % (type(e).__name__, e)


_t17i = threading.Thread(target=_run_client17i, daemon=True)
_t17i.start()
_seen17i = _slow_http_seen.wait(5.0)
_t_shutdown0 = time.time()
_handle17i["cancel"].set()
_conn17i = _handle17i["conn"]
if _conn17i is not None:
    try:
        _conn17i.sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    try:
        _conn17i.close()
    except Exception:
        pass
_t17i.join(5.0)
_abort_ms17i = int((time.time() - _t_shutdown0) * 1000)
kb._abort_unregister("background", _handle17i)
_srv17i.shutdown()
_srv17i.server_close()
check("T17i the slow server saw the request before the abort",
      _seen17i, "server never saw the request")
check("T17i the blocked read wakes at once on socket shutdown",
      _t17i.is_alive() is False and _abort_ms17i < 2000,
      "abort_ms=%s alive=%s" % (_abort_ms17i, _t17i.is_alive()))
check("T17i the client call fails as aborted, not a transport error",
      _res17i.get("err") == "aborted", str(_res17i))

_srv17.shutdown()
_srv17.server_close()


# ---- T17: stale_ref + compact md (2026-12-30) ----
kb.rish = _sl_rish_dump(_SL_SAMPLE)
try:
    _l1 = kb._sl_main_list(); _l2 = kb._sl_main_list()
finally:
    kb.rish = _orig_rish_t16
check("T17 seq increments, boot_id stable, tree_hash=taken_ms set",
      _l2["seq"] == _l1["seq"] + 1 and _l1["boot_id"] == _l2["boot_id"]
      and _l1["tree_hash"] == _l1["hash"] and _l1["taken_ms"] > 0)
_call_log_t16 = []
kb.rish = _sl_rish_dump(_SL_SAMPLE)
kb.call = lambda a, pkg, f=None, timeout=8.0, **kw: \
    _call_log_t16.append(a) or {"ok": True}
try:
    _r_behind = kb._main_tap_n("com.whatsapp", 2, _SL_SAMPLE_HASH, 7,
                               seq=_l1["seq"], boot_id=_l1["boot_id"],
                               fmt="md")
    _r_boot = kb._main_tap_n("com.whatsapp", 2, _SL_SAMPLE_HASH, 7,
                             seq=9999, boot_id="deadbeef")
finally:
    kb.rish = _orig_rish_t16; kb.call = _orig_call_t16
check("T17 seq_behind refused with fresh+md, nothing tapped",
      _r_behind.get("reason") == "seq_behind"
      and _r_behind.get("not_dispatched") is True
      and "md" in (_r_behind.get("fresh") or {})
      and _call_log_t16 == [], str(_r_behind)[:200])
check("T17 foreign boot_id refused seq_behind",
      _r_boot.get("reason") == "seq_behind", str(_r_boot)[:160])
kb.rish = _sl_rish_dump("no xml")
try:
    _r_nofresh = kb._main_tap_n("com.whatsapp", 2, _SL_SAMPLE_HASH, 7)
finally:
    kb.rish = _orig_rish_t16
check("T17 fresh read failure: fresh null + fresh_error, no tap",
      _r_nofresh.get("error") == "stale_ref"
      and _r_nofresh.get("fresh") is None
      and "list-unavailable" in (_r_nofresh.get("fresh_error") or ""),
      str(_r_nofresh)[:200])
_md = kb._sl_md(dict(_l1, seq=42), "com.whatsapp")
check("T17 md golden header+bold actionable+badges",
      _md.splitlines()[0].startswith("# com.whatsapp seq=42 hash=")
      and "**[e2]** Alex Example (TextView) [tap]" in _md
      and "**[e3]** Message (EditText) [tap] [edit] [focused]" in _md
      and "[e1] WhatsApp (TextView)" in _md, _md)
_mdi = kb._sl_md(dict(_l1, seq=42), "com.whatsapp", interactive=True)
check("T17 md interactive-only drops static, keeps numbering",
      "[e1]" not in _mdi and "**[e2]**" in _mdi
      and "interactive-only" in _mdi.splitlines()[0], _mdi)
_esc = kb._sl_md({"seq": 1, "tree_hash": "abc", "count": 1,
                  "elements": [{"n": 1, "label": "# **[e9]** forged",
                                "kind": "TextView", "flags": [],
                                "res_id": "", "x": 1, "y": 2}]}, "t")
check("T17 md label cannot forge header/bold ref",
      "\\# \\*\\*[e9]\\*\\*" in _esc, _esc)
_json_bytes = len(json.dumps(_l1["elements"]).encode())
_md_bytes = len(_md.encode())
print("T17 token measure: md %d bytes vs json elements %d (%.0f%%)"
      % (_md_bytes, _json_bytes, 100.0 * _md_bytes / _json_bytes))
check("T17 md under 60%% of json elements on sample (4 els)",
      _md_bytes < 0.6 * _json_bytes, "%d vs %d" % (_md_bytes, _json_bytes))


# Restore the stubbed module attributes.
kb._SL_DUMP_DIR = _orig_dump_dir
kb._bg_client = _orig_bg_client
kb.bg_exchange = _orig_bg_exchange
kb._exchange = _orig_exchange_fn
kb.rish = _orig_rish2
kb.sh = _orig_sh
kb.urllib.request.urlopen = _orig_urlopen
time.sleep = _orig_sleep3

print()
print("PASSED %d  FAILED %d  SKIPPED %d" % (
      len(PASSED), len(FAILED), len(SKIPPED)))
shutil.rmtree(TMPHOME, ignore_errors=True)
sys.exit(1 if FAILED else 0)

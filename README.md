# KB Driver — phone keyboard driver daemon + supervisor

A small stdlib-only Python daemon that drives an Android phone's
keyboard and input from Termux, over two displays, plus a supervisor
that keeps it alive. It was built to let an agent operate a phone in
the background — typing, tapping and reading the screen — without
taking over the screen the owner is using.

## Components

- `kb_driver.py` — the daemon (HTTP on `127.0.0.1:8773`). Version
  5.2.8.
- `test_anchor_ticket.py` — the daemon's host test suite (318 checks
  passing, 14 skipped without `KB_APP_REPO`).
- `fixtures/` — canned screen dumps, vscreen responses and a proof
  triple the suite replays.
- `supervisor/` — `kb_driver_supervisor.py` + `kb-ctl`: the Feature A
  supervisor. Spawns the daemon, watches it via `GET /status`,
  respawns on crash/wedge, enforces a stop latch, backoff and a
  circuit breaker. `test-live-procedures.md` documents the live-phone
  checks; `supervisor/tests/` holds the host suites.

## How it works — the display router

- **Main display** (display 0): the daemon talks to the KB-driver
  accessibility service (`com.qebas.kbdriver`, installed from the
  keypilot Android project) over a ContentProvider transport, with an
  allowlist + epoch gate on every tap. Sends go through an
  ARMED → click commit boundary: once the commit flag flips, the send
  is irrevocable.
- **Background display**: the daemon drives Agent-VScreen's virtual
  display over its HTTP `/v2` API on `127.0.0.1:18765`, session
  `kbdriver-bg`, with `LAUNCH_NOT_ON_TOP` so the real screen is never
  disturbed. One vscreen connection at a time; the turn is released
  with `done` at the end of a job.

Both displays expose the same verbs: `look` (numbered element list
with a list hash), `tap_n` (tap element N from the most recent list —
refuses a stale list, never taps blind), `type`, `act` (a chain of
steps), `digest`, `epoch`, `status`. `POST /abort` cancels an
in-flight mutating job per display (`nothing-running` /
`act-id-mismatch` / `too-late` / `aborted`); it never kills the
broadcast process and never auto-clears the composer.

## Proof (general terms)

Requests to the vscreen server are signed, and replies are verified
with a SHA-256 proof computed over the per-request nonce, the literal
`"resp"`, and the SHA-256 of the raw response body, keyed by a
per-device secret. The secret lives only in a token file on the phone
(see below) and is never sent, logged, or stored in this repo.
Verification fails closed: a missing or mismatched proof on a signed
reply is rejected. The exact formula is documented in the daemon's
header and in `test_anchor_ticket.py` (T14).

## Setup (on the phone, in Termux)

1. Install the KB-driver accessibility service (keypilot Android
   project) and enable it.
2. Install Agent-VScreen; note its token.
3. Put the daemon at `~/kb_driver.py` and the supervisor at
   `~/bin/kb_driver_supervisor.py` + `~/bin/kb-ctl`.
4. Token: the daemon reads `~/kb_driver_token` (mode 600) or the
   `VSCREEN_TOKEN` / `AVS_TOKEN` environment variable, and generates
   one if absent. The token value is never logged.
5. Start: `kb-ctl start` (clears the STOPPED latch and starts the
   supervisor, which spawns the daemon). `kb-ctl status` shows
   supervisor / daemon / `:8773` / latch state. `kb-ctl stop`
   writes the STOPPED latch first, then stops everything; while
   latched, the daemon stays down across reboots and knocks — only
   `kb-ctl start` clears it.
6. Boot hook (manual, at install time only): append
   `~/bin/kb-ctl ensure` to `~/.termux/boot/00-start-services.sh`.
   Back the file up first
   (`cp ~/.termux/boot/00-start-services.sh
   ~/.termux/boot/00-start-services.sh.kb-bak`), check the line is
   not already there (`grep -qxF "$HOME/bin/kb-ctl ensure" ...`),
   append it, then verify exactly one copy
   (`grep -c -xF "$HOME/bin/kb-ctl ensure" ...` must print 1) and
   run the boot script twice to confirm idempotency (test 6).
   `ensure` is a silent no-op while latched or already running.
   If anything about the boot script looks wrong after the edit,
   restore from the `.kb-bak` backup and stop — do not proceed.

Health: `GET /status` on `:8773` is cache-only and needs no auth.

## Tests

Daemon suite (host only, no phone, no network):

```sh
python3 test_anchor_ticket.py
```

Two optional environment variables enable checks that need files
outside this repo; without them those checks skip cleanly:

- `KB_APP_REPO` — a checkout of the keypilot Android sources, for
  the T10 static checks on the service side.
- `KB_REFERENCE_RUNNER` — a `vscreen_runner.py` reference client,
  for the T14g/h proof-formula cross-checks.

Supervisor suites (host only, real supervisor + stub daemon):

```sh
cd supervisor/tests
python3 -m unittest test_supervisor.py       # fast suite
python3 -m unittest test_supervisor_slow.py  # production timings
```

## Security notes

- No secret, token, phone number, or personal path is stored in this
  repo. Test secrets are synthetic placeholders (`TESTSECRET123`,
  `test-token-0000…`).
- The `fixtures/vs-proof-triple-2026-12-06.json` response body is
  synthetic content substituted for publication; the stored proof
  value is the original live hash (a one-way SHA-256, not a secret).
- `com.qebas.kbdriver` is the Android package name of the companion
  accessibility service; it is functional, not personal data.

## Licence

MIT — see `LICENCE`.

## stale_ref + compact tree (v5.2.8)

Digest lists carry `seq`, `boot_id`, `tree_hash`, `taken_ms`.
`GET /digest?format=md` adds a compact Markdown rendering (`md`):
bold `**[eN]**` = actionable, plain `[eN]` = static; add
`&interactive=1` to drop static lines (numbering kept), `&coords=1`
for centres. Pass `seq`/`boot_id`/`format` back with `tap_n`.
A stale tap returns HTTP 409 `{"error":"stale_ref","reason":...,
"not_dispatched":true,"fresh":{...new list...},
"target_now":{...}}` — nothing was tapped; re-decide from
`fresh`; never resend the same n with the new hash without
re-reading its label. Two stale_refs in a row on one target: stop
and report, the screen is unstable. The driver never retries or
re-targets itself.

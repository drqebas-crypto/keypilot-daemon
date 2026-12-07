# Live-phone test procedures — KB-driver supervisor (Feature A)

Staged, NOT run. Run these on the S24 at install time, after the
v5.2.7 daemon is live and the supervisor files are installed to
~/bin/ (kb_driver_supervisor.py, kb-ctl) and the boot hook is applied
(see install-boot-hook.sh). All commands over SSH as the Termux user unless
marked "on the phone".

Preconditions for every procedure:
- ~/kb_driver.py is live v5.2.7 and answering GET /status.
- ~/bin/kb_driver_supervisor.py and ~/bin/kb-ctl are installed and
  executable; ~/.local/state/kb-driver/ does not exist yet (or is
  empty — a stale STOPPED from an earlier run must be cleared first
  with kb-ctl start, on the owner's word).
- No STOPPED latch is set at the start of a procedure.

## Test 6 — Stop latch + idempotent knock (live)

Purpose: the latch is authoritative; the boot hook is a silent no-op
while latched; a knock starts exactly one supervisor and one daemon.

1. `~/bin/kb-ctl status` — record the baseline (supervisor running,
   daemon PID, :8773 answering, epoch_live non-null).
2. `~/bin/kb-ctl stop --reason "test 6"` — expect exit 0. Verify:
   `~/bin/kb-ctl status` shows supervisor not running, daemon not
   running, :8773 not answering; `~/.local/state/kb-driver/STOPPED`
   exists with actor/reason/timestamp; sup_state.json state is
   "stopped-by-latch".
3. `bash ~/.termux/boot/00-start-services.sh` — run it twice. After
   each run: `~/bin/kb-ctl status` must still show the daemon down
   and no supervisor running. (kb-ctl ensure is a silent no-op while
   STOPPED is set.)
4. `~/bin/kb-ctl start` — expect "supervisor started". Wait ~30 s
   (25 s settle + margin). `~/bin/kb-ctl status` must show healthy,
   epoch_live non-null, latch clear.
5. `bash ~/.termux/boot/00-start-services.sh` — run it twice. After
   each run: exactly ONE supervisor PID (`pgrep -f
   kb_driver_supervisor.py` returns one line) and exactly ONE daemon
   PID (`pgrep -f kb_driver.py` returns one line, and it matches
   ~/.local/state/kb-driver/daemon.pid). :8773 answers.
6. `~/bin/kb-ctl start` again — expect "supervisor already running"
   and no second daemon (daemon.pid unchanged).

Pass criteria: daemon stays down through steps 2–3; exactly one
supervisor and one daemon after steps 4–6; no duplicate spawns.

## Test 7 — Kill Termux & full reboot (live)

Purpose: honest failure mode — a Termux-wide SIGKILL kills
supervisor and daemon together; recovery is Termux:Boot on reboot
or the owner's knock. Also verifies STOPPED survives a reboot.

Part A — Termux kill (honest failure):
1. Baseline: `~/bin/kb-ctl status` healthy.
2. Force-stop the Termux app (Android Settings > Apps > Termux >
   Force stop) or `am force-stop com.termux` from an adb shell.
3. Verify both are dead: :8773 stops answering (SSH will also be
   down — this is expected; Termux holds sshd too).
4. Knock: reopen Termux on the phone (the owner's manual knock).
   Termux:Boot runs 00-start-services.sh, which runs
   `~/bin/kb-ctl ensure`, which starts the supervisor, which spawns
   ~/kb_driver.py. Within ~60 s of the knock, :8773 answers with
   epoch_live settled (non-null).
5. `~/bin/kb-ctl status` healthy; exactly one supervisor, one daemon.

Part B — Full reboot:
1. Baseline healthy (as in part A step 5).
2. Reboot the phone. After boot + Termux:Boot (~2 min), :8773
   answers with epoch_live settled. `~/bin/kb-ctl status` healthy.
3. `~/bin/kb-ctl stop --reason "test 7 latch across reboot"`.
   Reboot again. After boot, :8773 must NOT answer and no supervisor
   or daemon may be running (STOPPED survives the reboot).
4. `~/bin/kb-ctl start` (owner's word) — healthy again within ~60 s.

Pass criteria: part A — :8773 back within ~60 s of the knock;
part B — :8773 back automatically after reboot, and stays down
across reboot while STOPPED is set.

## Notes
- Never present Feature A as fixing the 2026-12-05/06 night outage:
  a Termux-wide SIGKILL kills the supervisor in the same instant as
  the daemon (part A step 2–3 is the honest demonstration).
- The boot-script edit is the riskiest single line: install-boot-hook.sh
  backs 00-start-services.sh up first and is idempotent. If anything
  about the boot script looks wrong after the edit, restore from
  ~/.termux/boot/00-start-services.sh.kb-bak and tell Muse 1.
- The X-KB-Token is read from ~/kb_driver_token for /status probes
  and is NEVER logged (check supervisor.log contains no token value).

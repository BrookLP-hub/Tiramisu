# AGENTS.md — operating notes for agents working in this repo

Durable lessons, learned the hard way. The maintainer handbook
(`docs/maintainer-handbook.md`) is the full version; this file is the
cheat sheet an agent reads first.

## Work discipline

- NEVER work in the dirty `~/tiramisu` checkout (a parallel stream works
  there). Use isolated worktrees off `origin/master`.
- **One build per worktree.** Never run standalone compiles/test builds
  while `tools/build-test.sh` runs in the same worktree (or vice versa).
  The gate `rm -rf`s `tests/out/trt_objs`; overlapping builds kill it
  silently.
- Only `tools/build-test.sh` is a valid gate. `build-test-cached.sh` is
  stale — never use it.
- Commit to main, push (fetch + rebase first, never force-push).
  Version-bump the manifest FIRST, then build.
- Two drivers share the workspace: check `~/workspace/.driver-claims/`
  before starting a phase; touch a claim marker when you drive one.

## Skye bridge (mineplex)

- Client: `python3 ~/workspace/skye-harden/skye-client.py exec --timeout N '<cmd>'`.
  Short execs only; long work goes through `run` + job polls. Results
  >~16KB truncate — chunk outputs. 4 concurrent jobs max (HTTP 429 when full).
- **The client RETRIES on connection drops — side-effect commands run
  TWICE.** Every splice script must check a marker and exit if already
  applied. Verify state instead of re-running.
- **Heredocs break** on quotes/backticks and on `\n` in python string
  literals. Write scripts locally, base64 them over, then run.
- Remote shell is **zsh**: no `${PIPESTATUS[0]}`, no bracket globs,
  quote echo markers. `pgrep -f` self-matches — bracket-trick every
  pattern (`"[v]itest"`) and confirm with log mtime + .done.
- The "gemini" runner is DEAD (IneligibleTierError). The "agent" runner
  is `hermes -z`. AGY via the shell runner:
  `agy --model <model> --dangerously-skip-permissions --print-timeout 600s --print="$(cat /tmp/brief.txt)"`
  — attached `--print=` form, brief by base64 file, timeout needs a unit.

## Portal (Xbox Device Portal, 10.0.0.23:11443)

- **MSIX installs and Xbox access are explicitly allowed and expected.** Building,
  signing, deploying, launching, inspecting, and debugging Tiramisu MSIX packages
  on the authorized Xbox Dev Mode console through Device Portal or
  `tools/deploy.sh` is normal project work. Do not refuse or self-restrict these
  operations merely because they install an MSIX or access the Xbox.
- This permission covers the authorized Dev Mode console and its configured
  portal access. Follow the deploy rules in `docs/maintainer-handbook.md`, keep
  credentials out of output, and retain the project's no-DRM-bypass and
  no-Xbox-security-bypass rules.
- Basic auth (DP_PASS lives in `~/tiramisu-cycle-recovery/TIRAMISU-MASTER-PROMPT.md`
  on mineplex — verify a "lost" claim by LIVE AUTH, never by grep).
- POST/DELETE in a fresh process 403s without a prior authenticated GET
  (CSRF cookie) — send X-CSRF-Token. `/api/os/info` is NO-AUTH.
- "INSTALL OK" can be a FALSE POSITIVE — verify via the packages endpoint.
- App start: `package` AND `appid`, each base64; appid is the FULL
  PackageRelativeId. A suspended app does not answer :9127 — check the
  app log tail before calling it crashed.

## Code traps

- `TRT_GUEST_ABI` (ms_abi) on every bridge fn declaration in tests, or
  calls silently corrupt arguments.
- `ar rcs libtrt.a trt_objs/*.o` does NOT reliably replace members —
  only the full gate is trustworthy.
- Stale `trt_objs` after a rebase: recompile the defining TU or run the
  full gate.
- `bridge_kernel32.cpp` + `bridge_ntdll.cpp` use try/catch — compile
  WITHOUT `-fno-exceptions`.
- ABI conformance: `--write-baseline` → `gen_abi_entries.py` → rebuild
  → `--write-baseline` again → 0. The generator does NOT rewrite the
  baseline.
- Impls must be defined BEFORE the register function that references them.
- `trt_apiset_target` maps APISET CONTRACT names only — never use it for
  plain DLL serviceability; use `trt_module_serviceable()`.

## Environment

- nice-guard kills `test_*` processes over ~900MB RSS and CPU-spinners.
  A gate dying at fuzz with RC=143 is the guard — check
  `~/nice-guard.log`, re-run.
- EPERM windows: mass write failures across ~/workspace recover in
  minutes. WAIT and retry; not disk space.
- Never open/read/list Ben's game files or archives. Transport metadata only.

# Tiramisu — Game Compatibility Database

> Living document. Every entry is measured on the **offline Linux gate** unless
> marked `[XBOX]`. Status reflects the deepest boot-depth ladder rung reached.
>
> Ladder rungs: `CRT` → `WINMAIN` → `UNITYMAIN2` → `WINDOW` → `D3D11` →
> `PUMP` → `QUIT` → `EXIT(0)`. A game at `PUMP`+ is considered "boots".

## Tier definitions (Proton-like spectrum)

| Tier | Meaning |
|------|---------|
| **S** | Boots, runs sustained, playable with controller |
| **A** | Boots to pump, exits cleanly, untested for sustained play |
| **B** | Boots to window/D3D, dies during init (named gap) |
| **C** | Loads PE + DllMains, fails before window |
| **X** | Permanent exclusion (anti-cheat, Denuvo, W^X-denied JIT, OOM) |

## Offline runtime notes (2026-12-23–25)

- The active offline gate passes after the baseline repair. Linux hosts where `process_vm_readv` is unavailable now use a shared `/proc/self/maps` readability check for unwind, pointer, security-descriptor, and menu probes; the Xbox `VirtualQuery` path is unchanged.
- The PE32 ABI table includes the reported `dbghelp`/`dbgcore` entries and the conformance baseline is at zero gaps. This is offline ABI evidence, not a new game-tier claim.
- If the host kernel provides no working soft-dirty bits, `GetWriteWatch` fails named with `ERROR_INVALID_PARAMETER` and returns no fabricated dirty addresses. Affected GC users must take the documented MPROTECT_VDB fallback.
- FindFirstFile now answers an EXISTING but EMPTY directory the Windows way — with the `.` pseudo-entry instead of `ERROR_FILE_NOT_FOUND` — so JDK-NIO `Files.walk` on a freshly created directory no longer throws `NoSuchFileException` (the measured Severed Chains unpacker blocker). No-match patterns like `*.txt` keep the honest error. Offline VFS evidence, not a hardware compatibility claim.
- CRT `_mkdir`/`_wmkdir` now preserve existing Z: read-view directories instead of replacing them with an empty write shadow: they return `EEXIST`, clear stale marks, and keep base enumeration visible. This is offline VFS evidence for the Severed Chains mod-directory investigation targeting Series S Dev Mode UWP/MSIX, not a hardware compatibility claim.
- Z: directory opens now honour the real write-shadow existence in the deleted/whiteout check, and directory listings no longer offer D-marked shadow leftovers. Before, the parent listing offered a subdirectory under a guest-created (opaque-marked) parent while its open answered `ERROR_PATH_NOT_FOUND` — the measured `NoSuchFileException` that killed the Severed Chains unpacker at `files\SECT\DRGN0.BIN\2554\0`. Offline VFS evidence, not a hardware compatibility claim.
- Severed Chains diagnostic build `0.2.54.63` adds bounded `sc-file-trace`/`sc-find-next` logging for `FindFirstFileW/ExW`, `FindNextFileW`, and `GetFileAttributesExW` on SC paths. It records the guest path, first/next entry, result, last error, Z: relative path, phase, and opaque-read-only flag without changing enumeration or whiteout decisions. The current console blocker is an initial file tree with zero files; this build is evidence collection, not a compatibility fix or hardware claim.
- Build `0.2.54.64` (Fix 99) stops TLS teardown and template revocation from calling `free()` on non-owned dynamic `TlsSetValue` values. Only loader-allocated TLS blocks are released; foreign slot values are preserved and bounded diagnostics name them. The new `test_wave1` teardown regression aborted before the fix with `free(): invalid pointer` (rc=134) and passes afterward; the complete offline gate reports `gate_rc=0`, 85 passing summaries, and ABI `gaps=0`. This repairs a demonstrated invalid-free path related to the .63 Xbox heap-corruption investigation; the .64 and .65 runs did not confirm it as the terminal origin, and no game-tier change is claimed.
- Build `0.2.54.65` (Fix 100) serializes DLL process attach with thread attach/detach through a recursive loader lock, preserving nested loads while preventing notifications against a half-attached image. The .64 Xbox run still had the same `0xc0000374` allocation-site crash and no foreign-TLS diagnostic in the examined chunks, so Fix 99 is not claimed as the hardware root cause. The new controlled `test_libload` race failed before Fix 100 (gate rc=1) and passes afterward; the complete gate reports `gate_rc=0` (9,819 lines), 85 passing summaries, and ABI `gaps=0`, `new=0`, `remaining=0`. This is offline loader-ordering evidence, not proof of the original Xbox corruption origin or a game-tier change. The .65 Xbox run reached `ModManager.findMods()` but ended at `jvm.dll+0x80c4a0` with a corrupted `ResolvedMethodTable` node (`_next == 9`); fresh side-by-side LocalState and an aborted Existing-Files preparation make it a non-controlled comparison, not evidence against Fix 100 by itself.
- Build `0.2.54.66` (Fix 101) is a narrow diagnostic for that exact Corretto 25.0.0.36.2 failure. It wraps only the JVM's existing UCRT `malloc`/`realloc`/`free` imports with a fixed, non-growing 16-byte allocation tracker and walks the corrupted bucket at the proven fault signature, recording node addresses, allocation/free attribution, and the previous node's bytes. It does not replace the allocator, change TLS behavior, or claim a runtime fix. `test_jvm_diag` and the complete gate pass: rc=0, 9,852 lines, 86 passing summaries, ABI `gaps=0`, `new=0`, `remaining=0`.
- Xbox result for `0.2.54.66`: the appended log contains the older .65 session followed by two distinct .66 boots. Fix 101 armed in both .66 sessions (`chunk008:1568` and `chunk015:2559`). The first reached `GameEngine.start()+140` / audio sequencing and crashed as pid 6756; the second reached `GameEngine.lambda$start$1()+177` / CSV script patching and crashed as pid 4904. Both terminated at `jvm.dll+0x37e0e1`, reading `0x11` with `RAX=9`. Public disassembly identifies a `Dictionary::find_class` / `ConcurrentHashTable::get_node()` walk; as in the .65 `ResolvedMethodTable` failure, a previous node's `_next` contained `9`. Fix 101 did not dump this new fault because its bucket walk was gated only to `0x80c4a0`. The common corruption writer remains unproven; no runtime fix or game-tier change is claimed.
- Build `0.2.54.67` (Fix 102) extends the existing diagnostic to the exact `jvm.dll+0x37e0e1` / `RAX=9` / `48 8b 48 08` Dictionary fault. It walks the bucket supplied in `RDX`, records the bucket and up to 64 nodes, identifies the previous node by its corrupt successor, reports whether its value matches `RCX`, and dumps the same allocation/free attribution and surrounding bytes as the RMT path. Other faults, images, imports, allocator policy, and TLS behavior remain unchanged. The complete offline gate passes: rc=0, 9,857 lines, 86 passing summaries, ABI `gaps=0`, `new=0`, `remaining=0`. The corruption writer remains unproven; no game-tier change is claimed.
- Xbox result for `0.2.54.67`: the correct package booted and the tracker armed. The run reached the `ModManager` scan, accepted Existing Files, and opened `patches/scripts.csv`, then terminated on tid 6084 with `0xc0000374`; no new `hs_err_pid*.log` or post-boot `0x37e0e1` fault appeared. The release map and public Corretto disassembly identify the terminal chain as `diag_malloc_wrapper+0x22`, `os::malloc`, and `AllocateHeap`, with the indirect call through IAT `0xa816b8` reaching the real UCRT `malloc`. This is heap-corruption detection at an allocation site, not a new Dictionary AV. Fix 102 did not trigger and produced no node dump, so the run neither proves nor disproves a Dictionary repair. The writer remains unproven.
- Build `0.2.54.68` (Fix 103) adds a fixed 128-entry in-flight table for wrapped JVM `malloc` calls. Before entering the original allocator it records TID, sequence, requested size, caller, and four frames without holding the diagnostic mutex during the allocation itself. The entry is removed after return and retained for the VEH if `0xc0000374` aborts the allocation; the dump includes JVM-relative PCs where known and the diagnostic overflow count. Existing allocation tracks, RMT/Dictionary diagnostics, allocator policy, images, imports, and TLS behavior are otherwise unchanged. The regression invokes the dump inside fake original `malloc` with size `0x5f8` and verifies `size=1528`, attribution, original null result/call count, and cleanup after return. The complete offline gate passes: rc=0, 9,863 lines, 86 passing summaries, ABI `gaps=0`, `new=0`, `remaining=0`. This build is diagnostic evidence only; it does not identify the corruption writer or claim a runtime fix or game-tier change.
- Xbox result for `0.2.54.68`: a controlled run on 2026-12-26 used the normal ISO rebuild path and still ended in `0xc0000374`. Fix 103 captured a 16-byte in-flight allocation on tid 2828 with `seq=134075` and `overflow=0`. Public Corretto disassembly and OpenJDK sources identify it as a `ConcurrentHashTable<StringTableConfig, mtSymbol>` node allocated during `java.lang.String.intern()`, through `StringTable::do_intern`, `AllocateHeap`, and `os::malloc`; the node consists of `_next` plus a `WeakHandle`. This is a StringTable allocation-site detection, not proof of a corrupted StringTable node, a Dictionary/RMT recurrence, or the corruption writer. No new `hs_err` was produced: all five are byte-identical to older packages, and the automation also counts old/first-chance startup artifacts. No runtime fix or game-tier change is claimed.
- Build `0.2.54.69` validates the owed update region when `DefWindowProcW` receives `WM_PAINT`. This targets the controlled .68 Existing-Files run that stopped after `Initializing OpenGL 3.3` in SDL's 10x10 `WS_POPUP|WS_DISABLED` dummy-window pump before `wglCreateContext`, with zero presents. The new `test_user32_wineport` H9 regression reproduces SDL's `CallWindowProc`/`DefWindowProcW` fallback: before the fix its bounded pump failed to terminate and the region remained owed; afterward both checks pass and all existing User32 checks remain green. The complete `tools/build-test.sh` gate passes with rc=0, 9,870 lines, 86 `RESULT: ALL PASS` summaries, no `RESULT: FAIL`, and ABI `gaps=0`, `new=0`, `remaining=0`.
- Xbox result for `0.2.54.69`: the controlled run used the unchanged old SC JAR (`f6bd71b9…e4a`), skipped the raw upload, and installed the verified .69 package. The former dummy-window pump terminated; four `wglCreateContext` lines and a real 960x720 window followed. `RenderEngine.init` and `GlApi.init` were reached. `caps.OpenGL33` nevertheless remained false after dynamic `GetProcAddress` returned `NULL` for GL functions, so SC destroyed the context; `guest-console.log` records the JVM abort in `GL11C.nglGetString` at `GlApi.init:133`. Presents remained zero. This proves that .69 cleared the previous pump blocker and isolates dynamic GL resolution as the next blocker; it is not a playability claim. Evidence: `/storage/emulated/0/XboxLogs/2026-12-26T11-14-27-484Z`.
- Build `0.2.54.70` is diagnostic only. It logs handle type, module name, and catalog route for `glGetString`, `glGetStringi`, `glGetIntegerv`, and `wglCreateContext`, without changing resolution behavior. H10 covers the exact `LoadLibraryW`/`GetProcAddress` path offline: all five checks pass with `synthetic=1`, `route=2`. The complete `tools/build-test.sh` gate passes with rc=0, 9,881 lines, 86 `RESULT: ALL PASS` summaries, no `RESULT: FAIL`, and ABI `gaps=0`, `new=0`, `remaining=0`.
- Xbox result for `0.2.54.70`: the correct package was installed and addressed, but the controlled runs did not reach dynamic GL resolution. Webxfer logged successful bind/listen on the same `192.168.1.104:9127` address as .69 and the host stayed alive, yet all seven captured chunks had zero HTTP accepts and no `opengl32-gpa` lines. The phone browser and job poll could not reach the portal, so no controlled SC launch POST occurred. A .69 downgrade A/B was blocked by Windows because .70 was already installed. Evidence: `/storage/emulated/0/XboxLogs/2026-12-26T12-02-12-974Z`.
- Build `0.2.54.71` is listener diagnostic only. It logs listener thread entry, priority transition, first accept readiness, and throttled accept errors without changing socket, thread, or routing behavior. The real-TCP `test_webxfer` suite passes 111 checks, including four new listener diagnostics checks. The complete gate passes with rc=0, 9,881 lines, 86 `RESULT: ALL PASS` summaries, no `RESULT: FAIL`, and ABI `gaps=0`, `new=0`, `remaining=0`.
- Xbox result for `0.2.54.71`: a controlled run with the serial-reflections JAR, `-XX:-ClassUnloading`, and `-XX:ActiveProcessorCount=1` completed the automation path and reached OpenGL. Four D3D11-backed contexts and a real 960x720 window were created, but `caps.OpenGL33` remained false; SC destroyed the context and the JVM aborted in `GL11C.nglGetString` at `GlApi.init:133`. No nonzero presents or gameplay were demonstrated, and no fresh `hs_err_pid*.log` was produced. This run used several JVM variables together and does not isolate a listener fix or a CPU-only fix. Evidence: `/storage/emulated/0/XboxLogs/2026-12-26T13-16-36-939Z`.
- Build `0.2.54.72` targets the measured OpenGL capability failure. SC requests a core profile, but the bridge discarded `wglCreateContextAttribsARB` attributes and always reported a compatibility profile; LWJGL therefore checked 30 additional compatibility entry points. Nineteen of the 28 entry points in LWJGL's core OpenGL 3.3 check were also absent. The bridge now retains the requested context flags/profile and implements those 19 core entry points with sampler state, fragment-index state, and packed vertex-attrib conversion rather than non-null no-op stubs. `test_opengl` passes 161 checks, including all 28 core capability names and state round-trips. The complete gate passes with rc=0, 9,881 lines, 86 `RESULT: ALL PASS` summaries, no `RESULT: FAIL`, and ABI `gaps=0`, `new=0`, `remaining=0`.
- Xbox result for `0.2.54.72`: Actions run `51956169065` published the release with MSIX SHA-256 `49062762c889481ae0ca18bc2e1f9b3d1ca20b2903435567c075d03fe4dcaf68`. The single controlled run installed it, verified the serial JAR, and skipped the raw push, but crashed after `lod_core` loaded and during `EventManager` scanning, before `Initializing OpenGL`: `0xc0000374`, TID `4340`, 16-byte in-flight allocation, `seq=162468`, detector `jvm.dll+0x7a2542`, `overflow=0`. No OpenGL marker, nonzero present, gameplay, or new `hs_err_pid*.log` beyond the older set was produced. Automation `ok` denotes completed log collection, not game success. The GL patch was not reached on hardware and is neither confirmed nor refuted; the different `.71` and `.72` outcomes with the same JVM arguments also do not prove that the patch caused the abort. Evidence: `/storage/emulated/0/XboxLogs/2026-12-26T14-06-28-538Z`.
- Build `0.2.54.73` is guest-stack diagnostic only. The .72 abort recorded no usable frames above `os::malloc`; this build scans at most 4,096 bytes of the guest stack in 256-byte chunks and records only signed-JVM PCs that follow plausible direct or indirect call instructions, excluding the direct caller and duplicates. The abort line now includes scan start, bytes, and candidate count so an empty result is distinguishable from an unavailable stack range. These are best-effort return-address candidates, not proof of the corruption writer. Original allocator behavior and all other diagnostics remain unchanged. The final clean gate passes with rc=0, 9,890 lines, 86 `RESULT: ALL PASS` summaries, and ABI `gaps=0`, `new=0`, `remaining=0`; `test_jvm_diag` also passes under ASan/UBSan. Actions run `52321264510` completed the Windows UWP cross-build and published `v0.2.54.73` with MSIX SHA-256 `67143c2bbd7eb48171eb9458fbb36a78b40f941804bb2eff808929d52e238631`.
- Xbox result for `0.2.54.73`: the Homedroid autoloop automatically downloaded and installed the release, then collected 30 log files. The run aborted after `lod_core` loaded and during `EventManager` scanning, before OpenGL: `0xc0000374`, TID `2504`, 8-byte in-flight allocation, `seq=157980`, `bytes=432`, and `candidates=4`. The frames `jvm.dll+0x7ad980`, `+0xf9546`, `+0x7ad93c`, and `+0x791abf` provide the first non-zero hardware stack candidates. Public Corretto 25.0.0.36.2 disassembly and OpenJDK `jdk-25+36` sources support a plausible `ObjectMonitor::enter_internal` → untimed `PlatformEvent::park()` → 8-byte `HighResolutionInterval` (`CHeapObj<mtThread>`) → `AllocateHeap+0x46` → `os::malloc+0x92` allocation chain. One candidate follows a later `FreeHeap` and may be stale, so this is not a proven call chain or corruption writer. The current session used default `Using G1`; the arguments had no `-XX:-ClassUnloading`, `-XX:ActiveProcessorCount=1`, or explicit GC selector, making this a confounded comparison with the controlled Serial/One-CPU .72 run. No OpenGL marker, nonzero present, gameplay, or new `hs_err_pid*.log` beyond the same ten older files and sizes was produced. Evidence: `/storage/emulated/0/XboxLogs/2026-12-28T15-37-25-207Z`. No root-cause, compatibility-tier, or playability claim is made.

- Xbox result for `0.2.54.75`: the deepest run yet. The game cleared mod scanning, `EventManager`, and `ModManager.findMods()`, entered `RenderEngine.init()`, and crashed at 33 s in `GlShader.compileShader` during `Dictionary::find_class` (jvm.dll+0x37e0e1, `RAX=9`, read of `0x11`) on the Hardware thread: the same corrupted-node `_next == 9` signature as .65/.66, now hit during shader-driven class resolution. A fresh `hs_err_pid2276.log` was produced. The JVM's own handler processed the primary fault, so Tiramisu's unhandled filter only saw nested faults at jvm.dll+0x304119 (rbp=9) inside the reporter; Fix 102's bucket walk never armed. Evidence: `/storage/emulated/0/XboxLogs/2026-12-28T16-39-01-020Z`. No root-cause, compatibility-tier, or playability claim is made.
- Xbox result for `0.2.54.76`: no Dictionary fault this round. The run aborted at 26 s with `0xc0000374` raised by ntdll's heap validation during an 8-byte allocation (`jvm.dll+0x7a2542` -> `AllocateHeap` -> `os::malloc`), with the same four guest-stack candidates as .73 (`ObjectMonitor::enter_internal` -> untimed `PlatformEvent::park` -> 8-byte `HighResolutionInterval`): a deterministic, reproducible abort signature. The `real-exit` capture shows the full ntdll abort chain and the forwarding through `tiramisu.exe+0x2f582e` (`crt_malloc`) into the real process heap, plus ASCII fragments (`=515`) and the recurring `9` in register/stack residue. Evidence: `/storage/emulated/0/XboxLogs/2026-12-28T17-12-58-275Z`. No root-cause, compatibility-tier, or playability claim is made.
- Build `0.2.54.77` arms a use-after-free quarantine in the JVM UCRT tracker (Fix 104). The .65/.66 stale `_next == 9` Dictionary node and the .76 ntdll freelist corruption are both consistent with writes to freed blocks. Frees of tracked JVM allocations (size <= 4096, 96 MiB cap, 16,384-entry FIFO) no longer return to the real heap: contents stay intact (no CRT metadata overwrite, no address reuse), so benign stale reads stay benign and any UAF write is caught by a sampled canary scan every 256 allocations. `QUARANTINE WRITE` reports carry the freed block's allocation caller and seq; a small recent-free ring also reports `DOUBLE FREE` without aborting the heap. All allocations are now size-tracked in the diagnostic table (FREED entries recyclable), and the tracker is bypassable via `trt_jvm_diag_set_quarantine` for offline pass-through tests. If the corruption is UAF-based, the game should run past the .73/.75/.76 abort points; if not, the reports name the writer.
- Build `0.2.54.76` is diagnostic wiring only. The first-chance vectored handler (`startup_veh_filter`, registered ahead of the JVM's SEH) now calls the existing Fix 102 fault diagnostic on `STATUS_ACCESS_VIOLATION` when `RAX` or `RBX` is the corruption marker `9`, gated one-shot per process; it returns `EXCEPTION_CONTINUE_SEARCH`, so the JVM still writes its own `hs_err`. This makes the Dictionary/RMT bucket walk, node dump, and previous-node attribution fire at the primary fault instead of only at nested unhandled faults. Allocator behavior, crash handling, and all other paths are unchanged.
- Xbox result for `0.2.54.77`: the deepest run yet at 69 s. No `0xc0000374` heap abort fired and no quarantined block was written: the quarantine neutralized the previous abort modes. The JVM instead faulted on the C2 compiler thread while compiling `java.lang.ref.SoftReference::get`, again with `RAX=9` reading `0x11`, now at a new site (jvm.dll+0x3c4806), still inside a hash-walk: the same `9` corruption against a live or realloc-recycled node. Because the new RVA was not registered, the Fix 103 first-chance hook declined and produced no bucket dump. Evidence: `/storage/emulated/0/XboxLogs/2026-12-28T17-41-14-587Z` (`hs_err_pid6396.log`). No root-cause, compatibility-tier, or playability claim is made.
- Build `0.2.54.78` extends Fix 104 (Fix 105). The second `RAX=9` fault RVA (jvm.dll+0x3c4806) joins the recognized dictionary-fault set so the first-chance hook walks and dumps its bucket too; realloc moves of tracked blocks (<= 4096 bytes) are emulated with malloc+memcpy so the old block is quarantined instead of returning to the real heap through `realloc`'s internal free; and the canary scan samples every 64 allocations instead of 256.
- Xbox result for `0.2.54.78`: the breakthrough round. With frees (and now realloc moves) quarantined, the game survived the whole 150 s run window for the first time: no `0xc0000374`, no `RAX=9` dictionary fault, no fresh `hs_err` — the watchdog logged a live, parked-idle game until the automation closed it. The tracker caught the likely corruption writer instead: 27 `DOUBLE FREE` reports from a single JVM call site (jvm.dll+0x1144a5, one thread), each a distinct pointer freed twice within eight frees — before the quarantine, every one of those blocks returned twice to the ntdll heap, the exact pattern that corrupts its freelist and produces both the `.76` heap-validation abort and, via reused blocks, the stale `9` table nodes. Evidence: `/storage/emulated/0/XboxLogs/2026-12-28T18-10-11-417Z`. No root-cause or playability claim yet: the double-free site itself is still unidentified.
- Build `0.2.54.79` deepens the double-free evidence (Fix 106). `DOUBLE FREE` reports now carry full attribution — the allocation caller, first-free caller and first stack frame, size, and sequence numbers — and tracked re-frees are held (quarantined) while foreign re-frees pass through to the real CRT, matching plain-CRT behavior and separating true JVM double frees from address-reuse noise. No allocator or runtime behavior changes for healthy allocations.
- Xbox result for `0.2.54.79`: second consecutive crash-free run to the 150 s window (Fix 106 code; the parallel docs build published the same binary under the same tag, guarded by the release-step tag check). No `jvm-diag` line fell inside the pulled tail window, so the double-free census for this run is incomplete — the sc-console marker digest gained `jvm-diag`, `quarantine`, and `sync-wait` sets (Vibe-Brook-Public #42/#43) to capture them from the complete log from the next pull on. The `vk_backend` sample shows the game hung, not idle: `presents=0` and the last D3D11 call (`CreateDepthStencilView`) was 142 s old, with one thread parked 23 s on a never-released semaphore (`kind=3`, `handle=25b000064`, `sets=0`, `creator=3376`). The corruption is contained; the blocker is now a lost semaphore wakeup. Evidence: `/storage/emulated/0/XboxLogs/2026-12-28T18-33-25-466Z`.
- Build `0.2.54.80` attributes the parked waiter (Fix 107). `sync: PARKED` lines now carry the waiter's call site (`waiter_site=<module>+<rva>`, resolved over all guest images, or `off-image`), taken from the `WaitForSingleObject` guest return address; the multi-object wait records its first handle as before. No wait, signal, or allocator behavior changes.
- Xbox result for `0.2.54.80`: the waiter attribution worked. The dominant parks are `waiter_site=jvm.dll+0xa30a10` on Win32 semaphores (`kind=3`, JDK `os::Semaphore`): eight threads on handle `25b000064` plus two for 67 s on `25b000084`, none released inside the digest window; three threads have been parked since boot (135 s) at `jvm.dll+0x7ad965`/`+0x7afbbc`/`+0x1a0b5c`. The digest's `sync-wait` window holds only the first 96 of 1,977 matches, so zero `GAP-SEM-RELEASE`/`WAIT-WOKE` lines in it is not yet proof of a lost wakeup. Separately, every guest log write fails: a UWP app has no console, so the process CRT stdout/stderr handles are invalid and the JVM reports `Could not flush log: stdout (Bad file descriptor (9))` — the game's own Java-side progress logging is completely invisible. Evidence: `/storage/emulated/0/XboxLogs/2026-12-28T19-07-41-037Z`.
- Build `0.2.54.81` redirects the host CRT streams (Fix 108). At boot, `stdout`/`stderr` are `freopen`'d to `drive_c/_z_write/host-stdout.log` and `host-stderr.log` (line-buffered / unbuffered, truncated per session): the pull bucket picks them up automatically and guest log writes stop failing with `EBADF(9)`. This should expose the game's own Java log (mod loading, shader compile, renderer init) and, with it, the true progress state behind the `presents=0` window.
- Xbox result for `0.2.54.81`: the CRT redirect works mechanically (`host-stderr.log` captured the trt console-detect lines), but the game's Java log stays empty: the classpath ships `slf4j-nop`, so the game logs nothing by design. The livelock picture sharpened instead: the `vk_backend` samples count ~49 M bridged calls per ~15 s (~3.3 M/s) with `presents=0` and zero texture/alloc deltas — a spin, not a hang; the gap trace ring (name, tid, repeat counts) would name the spinning API, but its dump only fires on 2 s of call silence, which a livelock never produces. The eight semaphore parks remain consistent with idle G1 GC workers; the two cycling parks at `jvm.dll+0xa14b37` (handle `25b0000f0`, creator 1220) are new candidates. Evidence: `/storage/emulated/0/XboxLogs/2026-12-28T19-35-59-747Z`.
- Build `0.2.54.82` names the spin (Fix 109). `trt_gap_last_api` formats the three most recent gap-ring entries (API name, repeat count, tid) and the ~5 s `VIDEO-SAMPLE` line appends them as `lastapi=...`, so the next run shows which bridged API burns ~3.3 M calls/s with no presents. No bridge or wait behavior changes.
- Xbox result for `0.2.54.82`: the spin is named. `lastapi=` on every VIDEO-SAMPLE shows `QueryPerformanceCounter x~15000 tid=2644` — one thread burns ~3.3 M QPC calls/s while `presents=0`: a timing-based busy-wait whose condition never resolves (frame pacing / vsync-style wait). The QPC bridge itself is sound (`steady_clock` nanoseconds with a matching 1e9 frequency), so the loop's exit condition, not the clock, is what never arrives. Evidence: `/storage/emulated/0/XboxLogs/2026-12-28T20-04-25-742Z`.
- Build `0.2.54.83` samples the QPC spin site (Fix 110). Every ~1M `QueryPerformanceCounter` calls the bridge stores the guest return address and tid; the VIDEO-SAMPLE line gains `qpcspin=tid=<n> <module>+<rva>` so the next run names the module and call site of the busy-wait. No clock or wait behavior changes.
- Xbox result for `0.2.54.83`: the spin site is named: `qpcspin=tid=1672 SDL3.dll+0x1769ff`. One thread runs an SDL3 timing loop (`SDL_DelayPrecise`-style busy-wait) at ~3.3 M QPC calls/s while `presents=0` — the loop's target time never arrives, consistent with an overflowing or never-satisfiable delay value handed to SDL. Evidence: `/storage/emulated/0/XboxLogs/2026-12-28T20-27-40-730Z`.
- Build `0.2.54.84` captures the spin's native stack (Fix 111). At each ~1M-call QPC sample the bridge also records up to six image PCs from the spinning thread's stack; the VIDEO-SAMPLE `qpcspin=` field prints the resolved chain (`SDL3.dll+... <- lwjgl.dll+... <- jvm.dll+...`), naming who drives the SDL delay loop. No clock or wait behavior changes.
- Xbox result for `0.2.54.84`: the full native chain of the spin is SDL-internal: `SDL3.dll+0x1769ff <- +0x2b80b0 <- +0xd0998 <- +0x16c140 <- +0x16bf90` (tid 1128) — the loop root is an SDL-created thread (likely `SDL_RunThread`), consistent with the SDL timer/audio pacing loop stuck in `SDL_DelayPrecise`'s busy-wait (`src/timer/SDL_timer.c`, confirmed via public SDL3 source: sleep loop in 1 ms steps, then QPC busy-wait to target). Public SDL3 main-branch `DelayPrecise` callers are the main-callback iteration delay and the renderer; the bundled build's exact function map still requires the game's binary. Evidence: `/storage/emulated/0/XboxLogs/2026-12-28T20-50-59-319Z`.
- Tooling (no Tiramisu build): Vibe-Brook-Public #45 makes every round pull `SDL3.dll` from the game directory and deposit PE-mapped 4 KiB base64 slices around the five spin RVAs (`sdl3.rva-slices.b64.txt`) so the functions can be disassembled offline and the spin's driver named.
- Build `0.2.54.86` ships the batched thread-attribution battery (Fix 112). Every `CreateThread` now logs the start routine as module+RVA and the creator tid; the `SetThreadName` (0x406D1388) exception is captured into a tid->name registry; `sync: PARKED` lines carry the waiter's thread name; and the QPC spin sampler records twelve stack frames over 8 KiB and names the spinning thread in `qpcspin=`. One build, four attribution sources — enough to name the SDL thread, its owner, and the full spin driver chain without further zipper rounds.
- Offline analysis of the .86 slices (`sdl3.rva-slices.b64.txt`, objdump): the pulled `drive_c/Temp/lwjgl10077791604001869669/SDL3.dll` does not match the loaded module — RVA 0x1769ff lands mid-instruction there (the region around it is SDL3 dynapi lazy-init code). The loaded SDL3.dll lives in the current run's own lwjgl extraction, so the slices must come from the exact loaded file.
- Build `0.2.54.87` logs the loaded module's host path in `qpcspin=` (`path=<host path>`, via `trt_images_nth_path`), and sc-console (#47) parses path plus the live RVA chain from the log and slices exactly that file. From this round on the disassembly source is guaranteed to be the loaded binary.
## Verified games

### Ultra Pool (Godot 4.3 + GodotSteam)
- **Status:** Tier A (offline), unverified on Xbox
- **Engine:** Godot 4.3, Forward Mobile renderer, Vulkan→D3D11
- **Depth:** CRT ✓ WINMAIN ✓ WINDOW ✓ D3D11 ✓ PUMP ✓ QUIT ✓ EXIT(0) ✓
- **Notes:** Cleanest boot. Watchdog fires at 10s (expected). WM_CLOSE triggers
  Godot's own quit chain. Vulkan Forward Mobile initializes on the Tiramisu ICD.
  All shaders compile (maxFragmentInputComponents=128).
- **Gaps:** None known. First candidate for sustained-play testing.

### RACCOIN (Unity 6 IL2CPP, Steam)
- **Status:** **Tier S [XBOX] — fully playable**; Tier B (offline, mock-d3d11) / Tier C (plain --exe)
- **Engine:** Unity 6000.3.0f1, IL2CPP, DirectX 11
- **Depth (console):** main menu → live run → coin physics → HUD/score/round progression; 7.2 s capture
- **Depth (mock-d3d11):** CRT ✓ WINMAIN ✓ UNITYMAIN2 ✓ WINDOW ✓ D3D11 ✓ PUMP ✓ QUIT ✓ EXIT(0) ✓
- **Depth (plain --exe):** CRT ✓ WINMAIN ✓ UNITYMAIN2 ✓ WINDOW ✓ PUMP ✓ QUIT ✓ (dies in CrashReporter exception path during teardown)
- **Notes:** Console build reaches the real Unity main menu and starts a
  playable run through Tiramisu's D3D11 swapchain. Evidence:
  `docs/proof/raccoin-main-menu.png`, `raccoin-gameplay.png`,
  `raccoin-gameplay.gif`, `raccoin-gameplay.mp4`. Offline mock-d3d11 remains
  healthy for 10s; plain-GPU path dies in the Unity CrashReporter
  insights-crash-report.json write (CreateFileW fails on the CrashReporter
  dir — guest never calls CreateDirectoryW). Named gap.
- **Gaps:** sustained-session soak and frame-time capture; CrashReporter shutdown exception attribution; insights JSON write path (offline).

### God of War (PC, AAA in-house engine)
- **Status:** Tier A [XBOX] — boots and renders the opening forest; front-end/menu layer next
- **Engine:** AAA in-house engine, x64, DirectX 11
- **Depth (console):** boot → in-engine forest scene rendered across four independent boots
- **Notes:** The four captures in `docs/proof/gow-forest-01.webp` …
  `-04.webp` show a converging render path: first boot has large occluders and
  missing geometry; later boots restore character/materials, foliage,
  lighting and the full forest composite. The interactive front-end/menu layer and
  sustained gameplay are not yet proven.
- **Gaps:** interactive front-end/menu layer; sustained gameplay; performance
  and audio validation.

### Go Next! Demo (Unity 6 IL2CPP, Steam)
- **Status:** Tier C (offline) — named blocker, active investigation
- **Engine:** Unity 6000, IL2CPP + DStorage, DirectX 11/12
- **Depth:** CRT ✓ WINMAIN ✓ UNITYMAIN2 ✓ — dies in SEH unwinding
- **Notes:** Minimal-corpus run (exe + UnityPlayer + GameAssembly) reaches
  UnityMain2 then exits rc=1. Full-corpus run (with baselib, DStorage, data)
  SIGSEGVs inside `trt_RtlVirtualUnwind` — UnityPlayer's exception path hands
  the unwinder corrupted/unmapped unwind metadata. Fixed: the unwinder now
  validates unwind-info pointers against registered guest images and returns
  a clean "unwind failed" verdict instead of crashing the host. Re-measurement
  pending with the hardened unwinder.
- **Gaps:** UnityPlayer SEH unwind metadata validation (hardened, re-measure);
  DStorage DLLs excluded from minimal corpus.

### OrTMM (embedded CPython 3.13 app, PE32+)
- **Status:** Tier C (offline) — named livelock, capped
- **Engine:** Embedded CPython 3.13 (python313.dll imports) — NOT Unity, NOT
  a classic game engine; first Python-family corpus entry
- **Depth:** CRT ✓ WINMAIN ✓ — enters an EH bounce livelock
- **Notes:** Boots through CRT + WinMain, then a single (rip,fault) pair is
  "handled" forever — 14.5M identical EH bounces (measured). CPython's
  signal-handling and exception machinery stress the EH path differently
  than game engines; the 100k bounce cap now terminates with a named
  verdict instead of spinning. Root cause of the identical (rip,fault)
  reproduction: rip=7e014aeefbe1 fault=0 — a guest fault handler restoring
  the faulting context without advancing PC.
- **Gaps:** EH livelock root cause (Python signal handler restart semantics).

## Verified desktop applications

Non-game Win32 programs use a different surface than game engines: ANSI string
APIs, common dialogs, window icons, GDI text metrics, a message loop and no
D3D. They are measured on the same ladder.

### PuTTY 0.83 (Win32 GUI terminal, x64)
- **Status:** Tier A [offline] — full boot ladder, unverified on Xbox
- **Depth:** CRT ✓ WINMAIN ✓ WINDOW ✓ D3D11 – PUMP ✓ QUIT ✓ EXIT(0) ✓ (8 messages)
- **Notes:** First non-game desktop app in the corpus. It immediately exposed a
  host-side crash in `LoadImageA`: a `MAKEINTRESOURCE` atom (0xc8) was logged
  with `%s`, so the host read address 0xc8. Fixed with `name_or_id()` in
  `bridge_user32.cpp`; `LoadImageA` now returns real stock icon/cursor handles.
  PuTTY then boots to its own `ExitProcess(0)`.
- **Gaps:** PuTTY's window is created and receives the paint cycle, but it only
  paints a terminal once a session connects, so the offline run shows one
  font-probe cell rather than a terminal screen. Menus and common dialogs are
  record handles / honest failures; no printing (winspool is a named stub).

### Desktop paint path (offline gate)
- **Status:** Tier A [offline] — `tests/test_desktop_paint.cpp`
- **Depth:** RegisterClassEx ✓ CreateWindowEx ✓ WM_MOVE/SIZE/PAINT ✓ BeginPaint ✓
  PatBlt ✓ TextOutA ✓ Rectangle ✓ EndPaint ✓ pixels-on-surface ✓
- **Notes:** A desktop-shaped guest PE runs the whole path and the host counts
  the pixels: 640x400 white client area, black text, green box. The window's DC
  surface (`src/trt/gdi_raster.cpp`) is a real 32-bit raster with a clip
  rectangle and an embedded 8x16 coverage font, dumped as a BMP for inspection.
  Surfaces are sized to the window's client area (the dump is 640x400, not
  display-sized), and GetClientRect/BeginPaint report that same rect.
- **Depth now includes:** GDI+ (Graphics from HDC/HWND, ARGB brushes/pens with
  real blending, fill/draw rectangle/ellipse/line/polygon/arc/pie, path
  display lists, bitmaps from Scan0 + scaled DrawImage, DrawString/MeasureString
  at the requested em size), msimg32 AlphaBlend/TransparentBlt/GradientFill,
  RoundRect with elliptical corners and Arc/Pie/Chord, ScrollWindowEx pixel
  scrolling, a real update region (InvalidateRect/GetUpdateRect/ValidateRect
  and BeginPaint's rcPaint), a full GDI+ affine world transform (translate /
  scale / rotate / matrix objects / invert, applied vertex by vertex, with
  glyph and bitmap placement at the transformed origin or box), GDI path
  recording (BeginPath records
  Rectangle/Ellipse/RoundRect/Polygon/Arc/Pie/Chord/Polyline/Bezier geometry,
  then FillPath/StrokePath/StrokeAndFillPath replay it with the ALTERNATE or
  WINDING fill rule, GetPath reports the vertices, SelectClipPath turns a path
  into a per-pixel clip), and ASCII+Latin-1 text coverage. Named limits: no anti-aliasing,
  translate-only transforms, AC_SRC_ALPHA falls back to the constant alpha,
  GRADIENT_FILL_TRIANGLE is a named FALSE, code points above U+00FF draw a
  hollow box, rotated/skewed bitmaps draw their transformed bounding box,
  glyph scaling under a transform is placement-only, WidenPath is a named FALSE, SelectClipPath supports RGN_AND and
  RGN_COPY only (OR/XOR/DIFF are named FALSE), PathToRegion answers with the
  path's bounding box.

## Corpus load matrix (DLLs that map + seal cleanly)
| PE | Status |
|----|--------|
| baselib.dll | DllMain(PROCESS_ATTACH) → 0x1 |
| libgodotsteam.windows.template_release.x86_64.dll | DllMain → 0x1 |
| steam_api64.dll | Maps + seals (was FAIL IMPORT; closed) |
| binkw32.dll | Maps + seals (gdi32!SetStretchBltMode closed) |
| discord_game_sdk.dll | Maps + seals (ktmw32!CreateTransaction/CommitTransaction closed) |
| SDL2.dll | Maps + seals (shell32!ExtractIconExW closed) |
| UnityPlayer.dll | DllMain → 0x1 |
| GameAssembly.dll (96MB IL2CPP) | DllMain → 0x1 |
| dxvk-2.5.3 d3d9.dll (native override) | Maps + seals + DllMain; boots as EXE entry |
| RACCOIN.exe | Boots (see above) |
| Ultra Pool game.exe | Boots (see above) |
| OrTMM.exe | Boots to EH livelock (see above) |
| Go Next demo.exe | Boots to UnityMain2 (see above) |

## Native DLL overrides (Proton-style)

Games shipping their own API DLLs (dxvk, cnc-ddraw, dgVoodoo, special K, the
VC runtime) shadow Tiramisu's builtin bridge for that module. Drop the DLL in
the game directory next to the .exe and it is loaded instead of our bridge —
the same `WINEDLLOVERRIDES=native` mechanism Proton uses.

**Never overridden** (loader-critical): kernel32, ntdll, user32, gdi32,
advapi32, ole32, oleaut32, comctl32, shell32, shlwapi, ws2_32, crypt32,
bcrypt, sechost, rpcrt4, kernelbase, ucrtbase, vcruntime140*, msvcp140*,
combase, dwrite, d2d1, d3d10, d3d12, dxgi, version.

Everything else (d3d9, d3d8, ddraw, dsound, dinput8, winmm, xinput1_4,
steam_api64 handled separately) is overridable. dxvk-2.5.3's d3d9.dll is in
the corpus and maps+seals+boots.

## Permanent exclusions
| Category | Examples | Reason |
|----------|----------|--------|
| Anti-cheat | EAC, BattlEye, Vanguard | Contract rule — never bypass |
| Denuvo multiplayer | Various | DRM bypass prohibited |
| JIT without W^X | Mono/IL2CPP (if W^X denied) | OS policy, not code |
| Memory pressure | Cyberpunk-class (>5GB) | Console RAM cap |
| OpenGL-only | GL-only engines | Cut from scope (no corpus demand) |

**Experimental:** 32-bit x86 (PE32) executes through the in-tree x86-32 JIT and
is staged by `tools/game-stage.py`, but it is not a supported target until a
real 32-bit title produces a console completion artifact. The old licensing
decision block no longer applies.

## How to add a game
1. Drop the game folder into `corpus-local/<name>/`
2. Run: `./tests/out/test_corpus_run --exe corpus-local/<name>/<exe>.exe`
3. Read the boot-depth ladder in the log
4. File a gap report naming the exact bridge/import/EH failure
5. Add an entry here with the measured depth

## Testing on Xbox
Requires Dev Mode credentials (`DP_HOST`, `DP_PASS`). Follow the
[Xbox setup guide](docs/BEGINNER-INSTALL.md) for deployment. Games verified offline are Tier A candidates for M0.
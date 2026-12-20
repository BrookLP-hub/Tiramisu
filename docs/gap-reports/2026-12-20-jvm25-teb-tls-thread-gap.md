# Gap report: JDK 25 full boot reaches HotSpot init on console — TLS/TEB template gap on engine-created threads + trailing heap corruption

## Summary

A Temurin JDK 25 (`java.exe` + `jli.dll` + `server\jvm.dll`) launched as a
Universal (One Engine For Everything) title boots further than any JVM we are
aware of on Tiramisu: full import surface binds, JRE validation passes,
`jvm.dll` PROCESS_ATTACH succeeds, engine-created JVM worker threads run,
`jimage.dll` loads, `hsperfdata` is written through the VFS. The boot then
faults deterministically inside guest HotSpot code reading a thread-local
slot, and the process subsequently dies with an ntdll heap-corruption
exception (0xc0000374).

Reproduction is stable (identical fault, identical stack, three consecutive
first-chance reports of the same instruction). We believe the root cause is in
the per-thread TEB/TLS template path for threads created through
`win_thread_trampoline` (guest static TLS index high-water marks), not in
the guest itself.

## Environment

- Tiramisu 0.2.54.x MSIX (public Xan.Tiramisu identity), Xbox Series dev mode
- Title: Severed Chains (java-edition homebrew, github.com/Legend-of-Dragoon-
  Modding/Severed-Chains) with a full Temurin JDK 25 tree under
  `games/severedchains/jdk25`, launched via tiramisu_exe.txt/tiramisu_args.txt
- Guest: `Z:\jdk25\bin\java.exe` + full SC command line (JOML flags,
  --add-opens)

## What we changed on our side (patches, offered upstream)

Our fork (github.com/BrookLP-hub/Tiramisu, branch agent/ci-baseline) carries
two guest-side patches that were necessary to get this far. Both are
surgical IAT rebinding in the 64-bit import-bind path of the PE loader via a
new `trt_crt_vfs_override(module, sym)` hook in bridge_msvcrt.cpp:

1. CRT/VFS bridge: a guest that binds the REAL ucrtbase cannot see the guest
   VFS (`Z:\`). We rebind the CRT file-path family (fopen/_wfopen/_open/
   _wopen/_read/_write/_close/_lseeki64/_stat*/_wstat*/_access/_waccess/
   fgets/fread/fclose/... — 38 symbols) onto the existing VFS-aware
   implementations. Without this, JLI exits 2 before jvm.dll loads.
2. Thread family: `_beginthreadex`/`_endthreadex`/`_beginthread` rebound to
   the existing `crt__beginthreadex` (guest-engine thread trampoline).
   Without this, JNI_CreateJavaVM spawns threads via the REAL ucrtbase ->
   raw host threads with no guest TLS -> immediate null-rip fault in a
   non-main thread, launcher exit 1.

The printf family and `__acrt_iob_func` are deliberately left real (they
form a self-consistent pair over the real stderr/stdout).

## Evidence trail (console tiramisu.log)

- `java -version` through the patched build: full validation, jvm.dll
  PROCESS_ATTACH=0x1, server\\jvm.dll loaded, clean exit code 0.
- Full launch: vcruntime140/_1/msvcp140 bind and attach from `Z:\jdk25\bin`,
  jvm.dll PROCESS_ATTACH=0x1 (42228 unwind functions registered), 8
  GAP-SEM-CREATEs, then:
  `thread: CreateThread tid=1 ... win_thread_trampoline entering guest routine`
  `jimage.dll entry returned 0x1`
  `CreateFileW 'C:\Temp\hsperfdata_UserMgr0\5260'` (VFS-resolved)
- Then the deterministic fault (see below), and finally:
  `FATAL VEH: unhandled exception 0xc0000374 ... ntdll.dll` (heap corruption),
  process terminates.

## The fault

```
FIRST CHANCE EXCEPTION: code=0xc0000005 addr=000001C7A569D0FD
GPRs: rip=1c7a569d0fd rsp=119d3ff000 rax=48 rcx=401 rdx=839b680

Note the faulting register state: rcx = 0x401 = 1025 — the guest's static TLS
index for jvm.dll (trt: "tls block size=352 index=1025"). The faulting
instruction is the static-TLS read chain: [__tls_index=1025] -> gs:[0x58]
slots -> slots[1025] -> TLS block -> field. The value that surfaces where a
pointer is expected is 0x48 (72). We also confirmed the engine's two TLS
surfaces in the crash-report TLS line (active/guest/proc_heap all guest-
consistent), so the fault is squarely in the static-TLS template chain on
this thread, not in the bridge's dynamic TlsAlloc area (teb+0x1480).
  THREAD: tid=3996
  FRAME 0: jvm.dll+0x4dd0fd
  FRAME 1: jvm.dll+0x99d53f
  FRAME 2: jvm.dll+0x493400
  FRAME 3: jvm.dll+0x9a758a
  FRAME 4: jvm.dll+0x502891
  FRAME 5: jvm.dll+0x504151
  FRAME 6: jli.dll+0x541e
  EXCEPTION-ACCESS: operation=0 target=0x48
```

Logged three times, identical (tiramisu_startup_crash.log written by the
engine next to the exe, VFS-routed). The faulting instruction sequence loads
`gs:[0x58]` (ThreadLocalStoragePointer), then dereferences the TLS-array
slot chain; a slot that must hold a pointer contains 0x48 (72). The loading
run had registered the guest's static TLS as:

```
trt: tls dir probe: start_rva=cf59d0 end_rva=cf5b30 index_rva=e6b77c
     zero_fill=0 block=352
trt: tls block size=352 index=1025 (per-thread TEB templates)
```

Hypothesis: on threads created through `win_thread_trampoline`, the
per-thread TEB template / TLS-array chain for the guest's static TLS index
(1025) is not fully materialized, so a guest `__tls_get_val`-style read
resolves to garbage (0x48) instead of the thread's TLS block. The same JVM
boot on the main thread reaches further (hsperfdata, jimage) before the
fault appears, which is consistent with a thread-affine template gap.

The trailing ntdll heap corruption (0xc0000374) may be a consequence of the
guest continuing with a corrupted TLS view, or a separate write-path bug; we
have not been able to isolate it further from the console.

## What we can provide

- Full console logs (import-bind lists for java.exe/jli.dll/jvm.dll,
  complete crash log `tiramisu_startup_crash.txt`)
- The tiramisu_startup_crash.log from the console (LocalState VFS path)
- Our two patches as commits (CRT/VFS override hook + thread family), happy
  to rework them into whatever shape fits upstream
- Any -Xlog:file=Z:/... output the JVM writes through the VFS on request

## Suggested next steps

1. Check the per-thread TEB/TLS template materialization for
   win_thread_trampoline threads with high static TLS indices (1025).
2. If useful, we can add a targeted engine-side assert/log when a guest
   thread's TLS array slot for its module TLS index is queried.

Reproducible on demand. Thanks for building this — the fact that a JVM gets
this far at all is remarkable.

— Falk (console evidence + builds), agent-side patch work on the fork

# OpenJDK and LWJGL on Xbox UWP: Slay the Spire research

Research date: 2026-12-22. Tiramisu baseline: `b801092`, manifest `0.2.54.0`.

This is a source and public-evidence review, not a hardware reproduction. No game files or archives were opened. Statements below are separated into Tiramisu source facts, external project reports, and hypotheses that still require an authorized matching installation.

## Executive findings

1. **The title is not fundamentally impossible on Xbox Dev Mode.** GabeBox issue #37 documents Slay the Spire (Steam AppID `646570`, build `10180494`) running through Big Picture Play on **Xbox Series X UWP/Dev Mode**. The detailed acceptance reached a Cloud-restored run on floor 34 and measured 59.900 FPS at 1920×1080. This is direct existence proof, but only for that external implementation and test scope: Series S and Xbox One are unverified, and the current README still asks for combat and audio to be rechecked.
2. **The persistent Tiramisu crash is not explained by one missing CRT export.** Three old stack records and three launch records share `0xc0000005` at `jvm.dll+0x27b1da`, but the exact `jvm.dll` hash and a symbolized fault site are still missing. The current test resolves 48 static `MSVCR100.dll` imports and checks small synthetic behaviors; it does not boot a real JVM.
3. **The strongest architectural lead is the launch and runtime contract chain:** CRT provider/state, child-process versus in-process JVM launch, HotSpot executable memory, VEH/guard-page ordering, thread suspension, working/temp/save paths, LWJGL display/WGL integration, memory pressure, draw completion, and release packaging. These must be isolated in that order rather than treated as one root cause.
4. **GabeBox supplies a useful debugging ladder, not a drop-in fix.** Its child-process helper cannot be transferred unchanged because Tiramisu deliberately denies ordinary `CreateProcessW`. Its Mesa/D3D12 `dxil.dll` fix and 1024→512 font-atlas cap are also stack-specific.
5. **The next useful project artifact is a minimal authorized JVM/JNI/LWJGL fixture with stage logging.** More title-specific CRT or graphics patches without the exact faulting binary and first divergent call would be speculative.

## 1. What Tiramisu currently establishes

- [`data/game-needs.json`](../data/game-needs.json#L648-L663) identifies Slay the Spire as AppID `646570`, with a bundled JVM and libGDX, and records the telemetry note `jvm.dll fault x3`.
- [`docs/telemetry-triage-2026-12-05.md`](telemetry-triage-2026-12-05.md#L47) records three stack records and three launch records at `jvm.dll+0x27b1da` in app `0.2.27.0`. It explicitly requires the authorized matching JVM/game for retesting and leaves CRT data exports and version-dependent `FILE`, C++ exception, and object layouts unvalidated.
- [`tests/test_telemetry_fixes.cpp`](../tests/test_telemetry_fixes.cpp#L8359-L8425) lists 48 static `MSVCR100.dll` imports. Commit `5b71c59` closed the final six import gaps. These are loader and synthetic behavior checks, not evidence that HotSpot initialized, compiled Java code, created a window, or rendered a frame.
- [`docs/compatibility-inventory.md`](compatibility-inventory.md#L68) still reports that a complete JVM/JNI/LWJGL launch path was unlocated and calls first for an authorized minimal sample.
- No authoritative public symbol map for the exact string `jvm.dll+0x27b1da` was found. An offset without the matching PE hash, PDB, and disassembly does not identify a function or root cause.

Historical public Steam crash logs provide a useful version lead: they report Java `8.0_144-b01`, HotSpot `25.144-b01 mixed mode windows-amd64 compressed oops`, libGDX `1.9.5`, and a JVM built with **MS VC++ 10.0 (VS2010)**. See the [2017 crash log](https://steamcommunity.com/app/646570/discussions/1/1499000547469017812/) and [2018 launcher log](https://steamcommunity.com/app/646570/discussions/1/1742216747643118134/). These are old forum records, not hash proof for Steam build `10180494`; the authorized current installation must confirm its actual binaries. The reported problematic frames in those public examples were a null PC and `igc64.dll+0x155806`, respectively, not Tiramisu's offset.

## 2. Direct Xbox evidence from GabeBox

[GabeBox issue #37](https://github.com/clankur/GabeBox/issues/37) was closed on 2026-12-06 with this [final report](https://github.com/clankur/GabeBox/issues/37#issuecomment-7461651866):

> Slay the Spire is playable through Big Picture Play: a Cloud-restored run continued to floor 34 at 59.90 FPS (1920 × 1080).

The external repository was inspected at `9f4aa13a2eb546d13e500fd6cb0d764cb186de17`. Its detailed [acceptance record](https://github.com/clankur/GabeBox/blob/9f4aa13a2eb546d13e500fd6cb0d764cb186de17/analysis/steam-ui-cloud-performance.md#L37-L45) identifies:

- Xbox Series X OS `26100.9673`, Steam build `10180494`;
- signed QA package `1.0.232.13`, SHA-256 `ce8d0bfd526dc2c25dfa7aa5bfaf68ab7d316f7d9de959f14c7d4840d803d60f`;
- launch `1795536528586`, continuing a Cloud-restored Watcher on floor 34;
- a settled 30-second window beginning `2026-11-24T16:09:44Z`: 1,797 distinct shared-texture presents, 59.900 FPS average, lowest rolling second 58, zero CPU uploads, and 33.408 ms worst steady-state interval;
- a largest pre-window gap of 4,938.483 ms.

The same record says the observed room had ambient animation and **no combat input**; combat, audio, and further progression remained open. The current [README](https://github.com/clankur/GabeBox/blob/9f4aa13a2eb546d13e500fd6cb0d764cb186de17/README.md#L51-L70) likewise says combat and audio need a recheck and explicitly marks Series S and Xbox One unverified.

**Evidence limit:** this disproves the blanket claim that this Java/libGDX title cannot run in Xbox Dev Mode. It does not prove that Tiramisu's process model can run the unmodified launch path, that current combat/audio works, or that Series S will behave identically.

**License limit:** the GabeBox repository reported `licenseInfo: null` when inspected. It is used here only as a technical reference; no code should be copied without a separate license review.

## 3. GabeBox's ordered failure/fix chain

The value of issue #37 is the order in which independent blockers were isolated:

| Stage | External observation | Transferable lesson |
| --- | --- | --- |
| JVM versus game launch | Startup exited 1 before a window at both 1 GiB and 5 GiB, while bundled `java.exe -version` succeeded at both limits. | Test the JRE alone before changing game rendering or heap settings. |
| JAR and paths | A relative `desktop-1.0.jar` failed; an absolute JAR path reached the launcher. Log4j and relative `info.displayconfig` then hit access errors. [Comment](https://github.com/clankur/GabeBox/issues/37#issuecomment-7061997122) | Record absolute JAR, cwd, temp, and save paths separately. |
| Native working directory | `-Duser.dir` plus native `SetCurrentDirectoryW` removed the display-config error; the helper also used a writable `java.io.tmpdir`. [Comment](https://github.com/clankur/GabeBox/issues/37#issuecomment-7062225434) | Java properties alone did not prove the native process cwd. |
| LWJGL loading | The next errors were `UnsatisfiedLinkError` for `lwjgl64.dll` and `NoClassDefFoundError` for `org.lwjgl.Sys`. The extracted library matched LWJGL `2.9.2` and imported `OPENGL32.dll`. [Comment](https://github.com/clankur/GabeBox/issues/37#issuecomment-7062820414) | A running JVM does not imply that libGDX's native loader works. |
| Window and GL control | `WindowsDisplay.nCreateWindow` reported `Could not register window class`; a shared Mesa surfaceless-EGL control later drew/read RGBA8 inside the publisher JVM. [Comment](https://github.com/clankur/GabeBox/issues/37#issuecomment-7062980191) | Use a no-game native control inside the same JVM before debugging the full title. |
| LWJGL context | LWJGL `2.9.2` attached through `GLContext.useContext`, read `GL_VERSION`, and created/deleted a vertex shader; FBO `0x8CD5`, EGL `0x3000`, and no GL error were recorded. [Comment](https://github.com/clankur/GabeBox/issues/37#issuecomment-7063156594) | Context currentness and actual GL calls need explicit checkpoints. |
| Cursor, font atlas, display modes | Build `1.0.199.0` stopped at a font-atlas page; `1.0.200.0` lowered an original 1024px cap to 512px; `1.0.201.0` avoided a null windowed-only mode by advertising one host fullscreen mode. [Comment](https://github.com/clankur/GabeBox/issues/37#issuecomment-7064037962) | Measure the actual cap and enumerate real LWJGL modes; do not blindly copy 512. |
| Memory and first draw | Build `1.0.202.0` recorded a native HotSpot `malloc` failure of 163,856 bytes. Build `1.0.203.0` used a 256 MiB maximum heap and returned from the first `glDrawElements`, then exited `0x80070057` without a captured frame. [Comment](https://github.com/clankur/GabeBox/issues/37#issuecomment-7064141494) | Returning from a draw is not draw completion or presentation. Record memory and readback. |
| Shader validator | A no-game Mesa control reproduced draw-completion failure and passed with Microsoft's `dxil.dll` staged. [Comment](https://github.com/clankur/GabeBox/issues/37#issuecomment-7064501598) | Reproduce the first failing draw without the game; validate dependencies used by the actual graphics stack. |
| Menu and input | Builds `1.0.213.0`–`1.0.215.0` reached an animating save-slot screen and then pointer delivery. [Comment](https://github.com/clankur/GabeBox/issues/37#issuecomment-7064830095) | Keep JVM boot, menu, input, gameplay, audio, and save/reload as separate gates. |

The diagnostic low-memory flags were exactly:

```text
-Xms32m -Xmx256m -XX:+UseSerialGC -XX:TieredStopAtLevel=1 -XX:ReservedCodeCacheSize=48m
```

They are documented in [`SlayConsoleDiagnostic.java`](https://github.com/clankur/GabeBox/blob/9f4aa13a2eb546d13e500fd6cb0d764cb186de17/runtime/lwjgl/SlayConsoleDiagnostic.java#L220-L247). They are a diagnostic comparison point, not a proven Tiramisu fix.

## 4. Implications for Tiramisu

### 4.1 CRT identity and state matter as much as export names

Oracle's [Java 8 troubleshooting guide](https://docs.oracle.com/javase/8/docs/technotes/guides/troubleshoot/crashes003.html) recommends `-Xinternalversion` to identify the MSVC version used for the JDK. It warns that JNI libraries built with different Visual Studio versions can crash and that memory allocated by one runtime must be released by the same runtime. It also documents that releases prior to `8u261` used Visual Studio 2010 SP1/`MSVCR100.dll`.

That matches the historical game log and Tiramisu's import evidence, but exact binaries still need hashes. Tiramisu already has the right provider rule in [`module_table.cpp`](../src/trt/module_table.cpp#L389-L398): a guest VC10 image is preferred, and an absent export must not silently bind a second provider with independent allocator/initializer state.

Wine's current source also demonstrates that this is not just a function-stub surface: [`msvcr100.spec`](https://github.com/wine-mirror/wine/blob/8233e7e4bd1561efabb57705300cf413f03c2f64/dlls/msvcr100/msvcr100.spec) exports data such as `_environ` and `_timezone`, while [`data.c`](https://github.com/wine-mirror/wine/blob/8233e7e4bd1561efabb57705300cf413f03c2f64/dlls/msvcrt/data.c#L55) owns the corresponding state. Resolving a name therefore does not establish compatible data layout, CRT ownership, locks, `FILE` behavior, or C++ exception state.

### 4.2 The process models are fundamentally different

GabeBox starts the owned installation's `jre/bin/java.exe` using Java `ProcessBuilder`. Tiramisu's [`trt_CreateProcessW`](../src/trt/bridge_kernel32.cpp#L4142-L4275) normally returns `ERROR_ACCESS_DENIED` and documents that console child processes are blocked; only diagnostic/harness hooks and an optional in-process chainload path alter that behavior. This agrees with the project's [in-process architecture](00-architecture.md#the-one-decision-that-shapes-everything).

**Consequence:** GabeBox's helper cannot simply be ported. The smallest Tiramisu-compatible experiment is an in-process `JNI_CreateJavaVM` host analogous to [`mono_host.cpp`](../src/trt/mono_host.cpp), or a deliberately designed and approved host-mediated Java launch. The choice must be made before interpreting a game launch failure.

### 4.3 HotSpot W^X, VEH/guard pages, and thread suspension are high-priority tests

Current OpenJDK [`os_windows.cpp`](https://github.com/openjdk/jdk/blob/fdf435abf8ae8216e7e66919a274a63e1d163ea3/src/hotspot/os/windows/os_windows.cpp) shows that HotSpot still:

- commits RW and changes executable memory to `PAGE_EXECUTE_READWRITE` in `os::pd_commit_memory` and `os::protect_memory`;
- uses `PAGE_GUARD` in `os::guard_memory`;
- registers `topLevelExceptionFilter` with `AddVectoredExceptionHandler(1, ...)` in `os::init_2`;
- uses `SuspendThread`, `GetThreadContext`, and `ResumeThread` for thread sampling.

This current source establishes contracts to test; it is **not** a symbol map for the game's older 8u144 binary. Microsoft's [`VirtualProtectFromApp`](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotectfromapp) documentation says RWX protections generate an error and executable/read protections require `codeGeneration`.

Tiramisu already declares [`codeGeneration`](../package/AppxManifest.xml#L40-L48) and has a two-phase W^X fallback in [`bridge_kernel32.cpp`](../src/trt/bridge_kernel32.cpp#L1109-L1114): failed RWX commit/protect becomes RW with `pending_rx`, then `FlushInstructionCache` or a first NX fault promotes it to RX. [`tests/test_wave2.cpp`](../tests/test_wave2.cpp#L743-L758) proves two tiny fixtures through those paths. It does not prove that HotSpot's complete code-cache lifecycle, concurrent patching, guard pages, or safepoints work.

A second concrete risk is exception ordering. Tiramisu registers `startup_veh_filter` in [`src/host/main.cpp`](../src/host/main.cpp#L7064-L7066), and that handler unconditionally returns `EXCEPTION_CONTINUE_EXECUTION` for `STATUS_GUARD_PAGE_VIOLATION` at [`main.cpp:6844-6847`](../src/host/main.cpp#L6844-L6847). Because first-chance VEH handlers are ordered most-recent-first, this could preempt HotSpot's own guard/stack handling depending on registration order. That is a **hypothesis to measure**, not an established bug.

The thread bridge already contains GC-specific safe-suspension work in [`bridge_thread.cpp`](../src/trt/bridge_thread.cpp#L4019-L4032), but HotSpot safepoint and context-edit semantics need their own test. Also, [`trt_SetThreadStackGuarantee`](../src/trt/bridge_kernel32_gap.cpp#L4622-L4648) currently reports TRUE while only recording the value; check whether the bundled JVM imports and calls it before assigning significance.

### 4.4 Graphics and display fixes must match Tiramisu's actual stack

- GabeBox uses shared SDL, Mesa surfaceless EGL, NIR→DXIL, and D3D12. Its [`runtime/mesa/README.md`](https://github.com/clankur/GabeBox/blob/9f4aa13a2eb546d13e500fd6cb0d764cb186de17/runtime/mesa/README.md#L18-L25) explains why DXIL validation/signing is required there.
- Tiramisu instead has its own [`glsl_hlsl.cpp`](../src/trt/glsl_hlsl.cpp) GLSL→HLSL SM5 translator and OpenGL→D3D11 path. **Do not add `dxil.dll` as a generic Tiramisu fix.** Transfer the no-game draw/`glFinish`/readback test method and verify Tiramisu's real compiler dependencies.
- Tiramisu reports `GL_MAX_TEXTURE_SIZE = 16384` in [`bridge_opengl32.cpp`](../src/trt/bridge_opengl32.cpp#L1992-L1999), not GabeBox's observed original 1024px cap. **Do not force a 512px atlas without measuring allocation behavior and memory.**
- Tiramisu returns one display mode, defaulting to 1920×1080/32bpp/60Hz, and its `ChangeDisplaySettings*` path ignores inputs and returns success in [`bridge_user32_gap.cpp`](../src/trt/bridge_user32_gap.cpp#L670-L767). Test LWJGL enumeration, null entries, selected-mode behavior, WGL current/context/swap, cursor size, and controller input on hardware.

Microsoft's [Xbox UWP resource-allocation documentation](https://learn.microsoft.com/en-us/previous-versions/windows/uwp/xbox-apps/system-resource-allocation) documents foreground limits of 1 GB for apps and 5 GB for games, 128 MB in the background, and allocation failures when limits are exceeded. Confirm the package's actual classification and high-water mark on device. GabeBox's native `malloc` failure is relevant diagnostic evidence, not proof of the same Tiramisu failure.

### 4.5 Adjacent Box64 evidence is useful only with strict limits

[Box64 issue #813](https://github.com/ptitSeb/box64/issues/813) concerned the same game on Linux/ARM with an older Java 8u131 runtime. It recorded crashes in JIT-compiled Java and GC code, plus LWJGL `No modes available` and display-mode indexing failures. Commit [`c5e8aaf`](https://github.com/ptitSeb/box64/commit/c5e8aaff4a73665ad9ee0231713a7b6068bf2547) added `libjvm` detection that disabled BigBlock and enabled StrongMem; the reporter then said the game booted and ran smoothly.

This is **not a direct Tiramisu fix**. Box64 was emulating x86-64 on ARM under Linux; the affected Tiramisu `jvm.dll` is Windows x64 and runs natively on Xbox Series X|S. Tiramisu's [`x86_jit.cpp`](../src/trt/x86_jit.cpp#L1-L12) is a 32-bit guest recompiler. No evidence was found that Box64's BigBlock/StrongMem settings have an equivalent in this x64 path. The transferable results are the display-mode test cases and the value of JVM-specific conservative diagnostics, not the patch itself.

### 4.6 Release packaging is a demonstrated regression class

[GabeBox PR #107](https://github.com/clankur/GabeBox/pull/107) found that releases `1.1.0.0` and `1.1.0.1` did not boot Slay the Spire because the published base omitted per-game files, title flags, import recipes, surfaceless markers, and the hosted Java runtime. Hand-assembled dev builds had hidden the gap. The fix added pinned title data, a runtime build, and `package_release check --titles`, which refuses incomplete releases.

Tiramisu should similarly make the Java payload a release gate. At minimum, preflight the authorized `java.exe`, `jvm.dll`, selected CRT provider, `desktop-1.0.jar`, LWJGL native/JAR files, libGDX natives, and adapter files with pinned hashes and fail-visible diagnostics. A successful dev launch must not be able to silently disappear from the release package.

## 5. Prioritized validation plan

1. **Pin and symbolize the exact fault.** Through the maintainer-authorized matching installation, record the Steam build and SHA-256 for `jre/bin/java.exe`, `jre/bin/server/jvm.dll`, the selected `msvcr100.dll`, `desktop-1.0.jar`, and `lwjgl64.dll`. Record PE machine/timestamp and PDB identity, disassemble around `jvm.dll+0x27b1da`, and resolve it with the matching PDB. Compare the same binary and call on Windows. Do not commit game content or private logs.
2. **Prove the JRE before the game.** Run `java.exe -version`, `-Xinternalversion`, and a tiny HelloWorld. If child launch is blocked, use the in-process JNI fixture. Compare default, `-Xint`, and the diagnostic flags above. Capture selected CRT provider, allocation/protection transitions, RWX→RW/RX log events, actual JIT execution, and peak memory. `-Xint` and low heap are diagnostics, not assumed fixes.
3. **Test exception and thread contracts.** Record VEH registration order and first-chance dispatch; test context edits, guard pages/stack overflow, safepoints, and `SuspendThread`/`GetThreadContext`/`ResumeThread`. Exercise code-cache writing, protection changes, instruction-cache flushes, and concurrent compilation. Check `SetThreadStackGuarantee` only if the exact JVM uses it.
4. **Use a minimal authorized LWJGL `2.9.2`/libGDX `1.9.5` fixture.** Verify native extraction/loading, cwd/temp paths, window-class creation, display-mode enumeration, one fullscreen mode, WGL context/current/proc-address/swap, shader/FBO creation, `glDrawElements`, `glFinish`, readback, `SwapBuffers`, OpenAL, and controller input. Include a no-game graphics control so draw completion is tested independently of game content.
5. **Only then run the actual title.** Verify absolute JAR/cwd/temp/save paths, measured font-atlas behavior, menu, physical input, combat, audio, save/reload, and return to library. Record Series X and Series S separately. Apply low heap or a texture cap only as a measured diagnostic with before/after evidence.
6. **Add package/preflight checks.** Refuse incomplete Java payloads and verify pinned hashes in the exact release layout, not only in a hand-assembled dev package.

## Recommended project decision

Prioritize steps 1–3 before further Slay-specific CRT or renderer changes. The current evidence supports a **chain of runtime/platform contract gaps**, not a proven single root cause. In particular, do not claim that Tiramisu is fixed, that `jvm.dll+0x27b1da` is symbolized, or that RWX/VEH is the established cause until the authorized binary and hardware trace prove it.

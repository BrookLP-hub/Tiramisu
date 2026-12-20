## Update 2: correction + sharper fault math from a second capture

A second crash capture (same title, fresh boot) corrects and sharpens our
earlier hypothesis:

1. **Correction:** the identical fault also occurs on the MAIN thread (the
   faulting stack runs jli.dll+0x541e -> JLI_Launch -> JNI_CreateJavaVM on
   the launch thread, not a trampoline worker). So the gap is not
   thread-affine to win_thread_trampoline.

2. **The fault math is exact.** The faulting instruction reads
   `[gs:[0x58] + 1025*8]` (rcx = 0x401 = 1025, the static TLS index). In
   the new capture, gs:[0x58] = 0x1d29734d770 (host-heap region, same style
   as the crash report's TLS/TEB lines) and the read faults at
   rax + 0x2008 = 0x1d29734f778. Two readings, both testable with one
   breakpoint:
   - (a) the faulting thread's gs base is the SHARED process TEB, whose
     `teb+0x58` points at the inline fixed array at teb+0x1480 —
     0x1480 + 1025*8 = teb+0x3488, past the TEB+PEB allocation;
   - (b) the thread's per-thread slots array predates jvm.dll's template
     registration and the epoch re-sync did not (re)grow/materialize
     slots[1025] on this thread.

3. **The follow-up faults are EH dispatch.** After the first fault, the
   report shows repeated faults at jvm.dll+0x2bedf4 and jvm.dll+0x9ffb5c
   inside C++ exception-handling walks (VCRUNTIME140 __CxxFrameHandler4 ->
   _C_specific_handler frames), all reading the SAME unmapped TLS address —
   the handler itself walks the same stale TLS chain. So the corruption
   cascade is: one missing TLS slot -> every EH walk on that thread faults.

4. We verified by source that the only gs-base switch is trt_call_guest
   (images.cpp, per-thread TEB via trt_guest_teb_acquire(nullptr), wrgsbase
   per call), and that template raw bytes come from the relocated image —
   so whichever path leaves this thread's ThreadLocalStoragePointer without
   slot 1025, it is not the dispatch site itself.

Repro remains stable. Happy to run any instrumented build on the console
and attach logs — the Xbox log pull is now one button on our side.
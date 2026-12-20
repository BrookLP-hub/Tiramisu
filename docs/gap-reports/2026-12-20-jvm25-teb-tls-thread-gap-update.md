## Update from our side: three candidates eliminated by source inspection

We kept digging through the engine source on our fork and can narrow the
search space for you:

1. **Template raw provenance is correct.** `trt_guest_tls_register` is
   called with `img.base + raw_start_rva` (pe_loader.cpp, PE64 TLS section),
   i.e. the raw template bytes come from the already-relocated in-memory
   image, so stale unrebased pointers in copied TLS blocks are ruled out.

2. **The trampoline thread path is correct.** `win_thread_trampoline`
   calls `trt_guest_tls_sync_thread()` before entering the guest and then
   dispatches through `win_call_guest_seh` -> `trt_call_guest`, which
   installs the per-thread TEB via `wrgsbase` per call and restores the
   host gs base from the shadow-space slot. So engine-created threads do
   get the per-thread TEB with the grown slots array (cap doubles from 512,
   index 1025 fits).

3. **The fault target is an exact field offset.** The read faults at
   address 0x48 with rax=0x48, rcx=0x401 (=1025, the static TLS index). The
   most consistent reading is a NULL pointer in a struct reached through the
   static TLS chain, with 0x48 being the field offset being accessed
   (`[NULL + 0x48]`). That points at either (a) a TEB/PEB field the
   synthetic TEB does not populate that HotSpot init reads, or (b) a JVM
   init-order dependency (the field would normally be initialized by code
   that has not run yet on this thread).

If it helps, we can run the same title with `-Xlog:os+thread=info:file=Z:/jvm.log`
appended to the args and deliver the JVM-side log through the VFS — just say
the word. jvm.dll is Temurin 25 GA; we can also try matching builds with
symbols if you tell us which jvm.dll build-id string to look for in the
console log.
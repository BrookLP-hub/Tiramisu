## Update 3: diagnostic build results — a proven contradiction, all obvious suspects eliminated

We built a diagnostic variant (crash reporter now prints the TLS state for
EVERY faulting thread: the real-TEB TLS pointer, this thread's guest slots
array + capacity, and the saved native array) and captured a fresh run.
The faulting thread's line:

```
FIRST CHANCE EXCEPTION: code=0xc0000005 ... jvm.dll+0x4dd0fd
GPRs: rip=... rax=48 rcx=401 (=1025, the static TLS index)
  THREAD: tid=4856
  TLS: active=00000284697219E0 guest=0000028462F02120 cap=1024
       native_saved=0000000000000000 main_thread=0
  EXCEPTION-ACCESS: operation=0 target=0x48
```

Three proven facts from this run:

1. **jvm.dll's TLS template DID register this boot** — the log shows
   `tls block size=352 index=1025 (per-thread TEB templates)` right before
   its PROCESS_ATTACH, so `g_guest_tls_next >= 1026` since then.

2. **The faulting JVM worker thread DID go through the bridge trampoline** —
   log: `thread: CreateThread win_tid=4856 ... win_thread_trampoline started
   ... entering guest routine` (the JLI ContinueInNewThread start), which
   calls `trt_guest_tls_sync_thread()` and dispatches via
   `win_call_guest_seh -> trt_call_guest`.

3. **At fault time the thread's TLS state contradicts both**: the real TEB's
   TLS pointer (active) is neither this thread's guest slots array (guest)
   nor a saved native array — it points at a third heap object — and
   `native_saved` is NULL, meaning no outer `trt_call_guest_img` swap is
   booked on this thread. Its per-thread slots array reports cap=1024, one
   doubling short of the needed 1026 — even though the crash handler's own
   `trt_guest_tls_state()` call re-synced it first (which should have grown
   it to 2048 given `g_guest_tls_next >= 1026`).

What we eliminated by source inspection on our fork (all verified clean):
- `tp_run_guest_cb` (threadpool callbacks): does sync + trt_call_guest ✓
- `trt_guest_tls_bind_host_slots`: copies values into the guest array's
  reserved prefix, never writes the TEB slot ✓
- template registration source: raw bytes from the relocated image ✓
- the loader-side registration path ran and logged index=1025 ✓

So the remaining contradiction is inside the per-thread TLS lifecycle
itself: something between the trampoline's sync (which should have left
cap=2048, active=guest) and the fault left this thread with a stale-cap
slots array, a cleared native_saved, and a third-party pointer in the real
TEB. We can reproduce at will and deliver console logs with the diagnostic
line on every fault. Happy to run any instrumented variant you suggest —
the pull is one button on our side.
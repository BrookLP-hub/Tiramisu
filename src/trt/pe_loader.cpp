// tiramisu/src/trt/pe_loader.cpp
// Tiramisu Runtime PE32/PE64 loader core. Wine-style in-process mapping:
//   validate -> alloc -> headers+sections -> relocate -> bind imports -> TLS
// Zero RWX: everything maps RW; trt_seal_image() flips code to RX.
// Bounds-checked throughout: a malformed PE must fail with a named error,
// never crash the host process (the host IS the console app).
// M7 Phase 1: PE32 (32-bit) images map through trt_map_pe32 — same stages,
// 4-byte thunks, HIGHLOW relocations against a GUEST-VA base, trap-address
// import binding. LOAD-ONLY: nothing 32-bit executes (no x86 engine until
// Phase 2); the entry point and TLS callbacks are collected, never called.
#include "trt.h"
#include "apiset.h"
#include "thunk.h"
#include "pe32_crt_intrinsics.h"
#include "pe32_legacy.h"
#include "pe32_vc10_exception.h"
#include "dynamic_api.h"
#include "images.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(_WIN32)
#  include <windows.h>
#  include <intrin.h>
#else
#  include <pthread.h>
#endif
#include <atomic>
#include <chrono>
#include <mutex>
#include <vector>
#include <string>
#include <algorithm>
#include <fstream>

// 5 GB memory-budget governor (bridge_membudget.cpp): a mapped PE image is
// SizeOfImage bytes of real committed memory — charge it (commit + VA) at
// map time, discharge at unmap / load failure.
extern "C" int trt_mem_budget_charge_commit(u64 bytes);
extern "C" void trt_mem_budget_discharge_commit(u64 bytes);
extern "C" int trt_mem_budget_charge_va(u64 bytes);
extern "C" void trt_mem_budget_discharge_va(u64 bytes);

#if defined(__has_feature)
#  if __has_feature(address_sanitizer)
extern "C" void __asan_unpoison_memory_region(const volatile void*, size_t)
    __attribute__((weak));
static const auto asan_unpoison = __asan_unpoison_memory_region;
#  endif
#endif

namespace {

u16 rd16(const u8* p) { u16 v; memcpy(&v, p, 2); return v; }
u32 rd32(const u8* p) { u32 v; memcpy(&v, p, 4); return v; }
u64 rd64(const u8* p) { u64 v; memcpy(&v, p, 8); return v; }

void logf_be(const trt_backend* be, const char* msg) {
  if (be && be->log) be->log(msg);
}

// ---------------------------------------------------------------------------
// Per-thread guest TEB + dynamic .tls template instantiation:
// Guest code reads:
//   gs:[0x08] StackBase, gs:[0x10] StackLimit (MSVC stack checks),
//   gs:[0x30] Self pointer,
//   gs:[0x58] ThreadLocalStoragePointer -> thread's own array[index] -> block.
// Each mapped PE with a TLS directory registers a template (raw bytes +
// zero-fill size). Every OS thread materializes its own independent copy of
// every module's TLS block via epoch checking before entering guest code.
// ---------------------------------------------------------------------------
#define TRT_TEB_SIZE 0x4000u          // shared PEB/fallback storage
#define TRT_TEB_TLS_ARRAY_OFF 0x600u

#if defined(_WIN32)
// Leave the native loader's static TLS indices below the guest's range.
constexpr u32 k_guest_tls_first_index = 1024;
extern "C" unsigned long _tls_index;
#else
constexpr u32 k_guest_tls_first_index = 0;
#endif

struct tls_template {
  u32 index = 0;
  std::vector<u8> raw;
  size_t total_size = 0;
};

} // namespace

static std::timed_mutex g_teb_mu;  // FIX 73: timed for deadlock telemetry
static u8* g_guest_teb = nullptr;
static u32 g_guest_tls_next = k_guest_tls_first_index;
static std::atomic<u32> g_tls_epoch{1};
static std::vector<tls_template> g_tls_templates;
static std::vector<u32> g_revoked_tls_templates;

namespace {

constexpr size_t kDiagTableSize = 131072;
constexpr unsigned kDiagHashBits = 17;
constexpr u64 kDiagJvmPreferredBase = 0x180000000ull;
constexpr u64 kDiagJvmSize = 0xf2c000ull;
constexpr u64 kDiagJvmEntry = 0xa7f800ull;
constexpr u64 kDiagRmtFaultRva = 0x80c4a0ull;
constexpr u64 kDiagDictionaryFaultRva = 0x37e0e1ull;
constexpr u64 kDiagDictionaryFaultRva2 = 0x3c4806ull;
constexpr size_t kDiagInflightSize = 128;
constexpr size_t kDiagStackMaxBytes = 4096;
constexpr size_t kDiagStackChunkWords = 32;
constexpr size_t kDiagQuarantineSize = 16384;
constexpr u64 kDiagQuarantineMaxBytes = 96ull * 1024 * 1024;
constexpr size_t kDiagQuarantineMaxSize = 4096;
constexpr u64 kDiagQuarantineMaxReports = 64;

enum DiagAllocState {
  DIAG_ALLOC_EMPTY = 0,
  DIAG_ALLOC_ALLOCATED,
  DIAG_ALLOC_FREED,
  DIAG_ALLOC_REALLOCATING,
  DIAG_ALLOC_UNTRACKED
};

struct DiagAllocEntry {
  const void* ptr;
  u64 alloc_seq;
  u64 free_seq;
  u64 alloc_caller;
  u64 free_caller;
  u64 free_frames[4];
  u32 alloc_tid;
  u32 free_tid;
  u64 size;
  DiagAllocState state;
};

struct DiagQuarantineEntry {
  void* ptr;
  u64 canary[2];
  u64 alloc_caller;
  u64 alloc_seq;
  u64 size;
  u64 quar_seq;
  u32 alloc_tid;
  bool full_word;
  bool used;
};

struct DiagReallocGuard {
  DiagAllocEntry entry;
  u64 caller = 0;
  u64 frames[4] = {};
  u32 tid = 0;
  bool active = false;
};

struct DiagInflightEntry {
  u64 seq;
  u64 size;
  u64 caller;
  u64 frames[4];
  u64 stack_start;
  u32 stack_bytes;
  u32 stack_candidates;
  u32 tid;
  bool active;
};

struct DiagInflightGuard {
  size_t slot;
  u64 seq;
  bool active;
};

using DiagMallocFn = void* (TRT_GUEST_ABI *)(size_t);
using DiagReallocFn = void* (TRT_GUEST_ABI *)(void*, size_t);
using DiagFreeFn = void (TRT_GUEST_ABI *)(void*);

DiagAllocEntry g_diag_allocs[kDiagTableSize];
std::timed_mutex g_diag_alloc_mu;
std::mutex g_diag_bind_mu;
u64 g_diag_seq = 0;
std::atomic<u64> g_diag_overflow{0};
const trt_image* g_diag_image = nullptr;
DiagMallocFn g_diag_malloc = nullptr;
DiagReallocFn g_diag_realloc = nullptr;
DiagFreeFn g_diag_free = nullptr;
DiagInflightEntry g_diag_inflight[kDiagInflightSize];
u64 g_diag_inflight_seq = 0;
size_t g_diag_inflight_next = 0;
DiagQuarantineEntry g_diag_quarantine[kDiagQuarantineSize];
size_t g_diag_quarantine_next = 0;
u64 g_diag_quarantine_seq = 0;
u64 g_diag_quarantine_bytes = 0;
std::atomic<u64> g_diag_quarantine_reports{0};
std::atomic<bool> g_diag_quarantine_enabled{true};
std::atomic<u64> g_diag_scan_tick{0};
const void* g_diag_recent_free[8];
size_t g_diag_recent_free_next = 0;

bool diag_ieq(const char* a, const char* b) {
  if (!a || !b) return false;
  while (*a && *b) {
    char ca = *a++;
    char cb = *b++;
    if (ca >= 'A' && ca <= 'Z') ca = (char)(ca - 'A' + 'a');
    if (cb >= 'A' && cb <= 'Z') cb = (char)(cb - 'A' + 'a');
    if (ca != cb) return false;
  }
  return *a == *b;
}

bool diag_jvm_signature(const trt_image* img) {
  return img && !img->is_pe32 &&
         img->preferred_base == kDiagJvmPreferredBase &&
         img->size_of_image == kDiagJvmSize &&
         img->entry_rva == kDiagJvmEntry;
}

size_t diag_hash(const void* ptr) {
  u64 value = (u64)(uintptr_t)ptr >> 4;
  value *= 0x9e3779b97f4a7c15ull;
  return (size_t)(value >> (64 - kDiagHashBits));
}

DiagAllocEntry* diag_find_any_locked(const void* ptr) {
  const size_t start = diag_hash(ptr);
  for (size_t n = 0; n < kDiagTableSize; ++n) {
    DiagAllocEntry& entry = g_diag_allocs[(start + n) & (kDiagTableSize - 1)];
    if (!entry.ptr) return nullptr;
    if (entry.ptr == ptr) return &entry;
  }
  return nullptr;
}

DiagAllocEntry* diag_find_tracked_locked(const void* ptr) {
  DiagAllocEntry* entry = diag_find_any_locked(ptr);
  return entry && entry->state != DIAG_ALLOC_UNTRACKED &&
                 entry->state != DIAG_ALLOC_EMPTY
             ? entry
             : nullptr;
}

bool diag_read_u64(u64 address, u64* out);

bool diag_pc_in_jvm(u64 pc) {
  const trt_image* image = g_diag_image;
  if (!image || !image->base || !pc) return false;
  const u64 base = (u64)(uintptr_t)image->base;
  return pc >= base && pc - base < image->size_of_image;
}

bool diag_call_site_valid(u64 pc) {
  if (!diag_pc_in_jvm(pc)) return false;
  const u64 base = (u64)(uintptr_t)g_diag_image->base;
  if (pc - base < 8) return false;
  u64 raw = 0;
  if (!diag_read_u64(pc - 8, &raw)) return false;
  u8 bytes[8];
  memcpy(bytes, &raw, sizeof(bytes));
  for (size_t back = 2; back <= 8; ++back) {
    const size_t pos = 8 - back;
    size_t prefix = pos;
    while (prefix < 8 && bytes[prefix] >= 0x40 && bytes[prefix] <= 0x4f) ++prefix;
    if (prefix >= 8 || prefix - pos > 1 || prefix + 1 >= 8) continue;
    if (bytes[prefix] == 0xe8) {
      if (prefix - pos + 5 == back) return true;
      continue;
    }
    if (bytes[prefix] != 0xff) continue;
    const u8 modrm = bytes[prefix + 1];
    if (((modrm >> 3) & 7) != 2) continue;
    const unsigned mod = modrm >> 6;
    const unsigned rm = modrm & 7;
    size_t length = prefix - pos + 2;
    if (rm == 4) {
      if (prefix + 2 >= 8) continue;
      ++length;
    }
    if (mod == 1) ++length;
    else if (mod == 2) length += 4;
    else if (rm == 5) length += 4;
    if (rm == 4 && mod == 0 && (bytes[prefix + 2] & 7) == 5) length += 4;
    if (length == back) return true;
  }
  return false;
}

void diag_capture_frames(u64 frames[4], u64 caller) {
  trt_jvm_diag_stack_capture capture{};
  trt_jvm_diag_capture_stack((u64)(uintptr_t)__builtin_frame_address(0), 0,
                             caller, &capture);
  memcpy(frames, capture.frames, sizeof(capture.frames));
}

void diag_insert_allocated_locked(const void* ptr, u64 caller, u32 tid,
                                  u64 size) {
  const size_t start = diag_hash(ptr);
  DiagAllocEntry* reusable = nullptr;
  DiagAllocEntry* selected = nullptr;
  for (size_t n = 0; n < kDiagTableSize; ++n) {
    DiagAllocEntry& entry = g_diag_allocs[(start + n) & (kDiagTableSize - 1)];
    if (entry.ptr == ptr) {
      selected = &entry;
      break;
    }
    if (!reusable && (!entry.ptr || entry.state == DIAG_ALLOC_UNTRACKED ||
                      entry.state == DIAG_ALLOC_FREED))
      reusable = &entry;
    if (!entry.ptr) break;
  }
  if (!selected) selected = reusable;
  if (!selected) {
    g_diag_overflow.fetch_add(1, std::memory_order_relaxed);
    return;
  }
  DiagAllocEntry fresh{};
  if (selected->ptr == ptr) {
    fresh.free_seq = selected->free_seq;
    fresh.free_caller = selected->free_caller;
    fresh.free_tid = selected->free_tid;
    memcpy(fresh.free_frames, selected->free_frames, sizeof(fresh.free_frames));
  }
  fresh.ptr = ptr;
  fresh.alloc_seq = ++g_diag_seq;
  fresh.alloc_caller = caller;
  fresh.alloc_tid = tid;
  fresh.size = size;
  fresh.state = DIAG_ALLOC_ALLOCATED;
  *selected = fresh;
}

void diag_mark_allocated(const void* ptr, u64 caller, u32 tid, u64 size) {
  if (!ptr) return;
  std::lock_guard<std::timed_mutex> lock(g_diag_alloc_mu);
  diag_insert_allocated_locked(ptr, caller, tid, size);
}

void diag_mark_freed(const void* ptr, u64 caller, u32 tid) {
  if (!ptr) return;
  std::lock_guard<std::timed_mutex> lock(g_diag_alloc_mu);
  DiagAllocEntry* entry = diag_find_tracked_locked(ptr);
  if (!entry || entry->state != DIAG_ALLOC_ALLOCATED) return;
  diag_capture_frames(entry->free_frames, caller);
  entry->state = DIAG_ALLOC_FREED;
  entry->free_seq = ++g_diag_seq;
  entry->free_caller = caller;
  entry->free_tid = tid;
}

void diag_realloc_begin(const void* ptr, u64 caller, u32 tid,
                        DiagReallocGuard* guard) {
  memset(guard, 0, sizeof(*guard));
  guard->caller = caller;
  guard->tid = tid;
  if (!ptr) return;
  std::lock_guard<std::timed_mutex> lock(g_diag_alloc_mu);
  DiagAllocEntry* entry = diag_find_tracked_locked(ptr);
  if (!entry || entry->state != DIAG_ALLOC_ALLOCATED) return;
  guard->entry = *entry;
  guard->active = true;
  entry->state = DIAG_ALLOC_REALLOCATING;
  diag_capture_frames(guard->frames, caller);
}

void diag_realloc_end(const void* ptr, void* result, size_t size,
                      DiagReallocGuard* guard) {
  std::lock_guard<std::timed_mutex> lock(g_diag_alloc_mu);
  if (!guard->active) {
    if (result && size == 16)
      diag_insert_allocated_locked(result, guard->caller, guard->tid, size ? size : 1);
    return;
  }
  DiagAllocEntry* entry = diag_find_any_locked(ptr);
  if (!entry) return;
  if (size == 0) {
    if (result == ptr) {
      entry->state = DIAG_ALLOC_UNTRACKED;
      return;
    }
    entry->state = DIAG_ALLOC_FREED;
    entry->free_seq = ++g_diag_seq;
    entry->free_caller = guard->caller;
    entry->free_tid = guard->tid;
    memcpy(entry->free_frames, guard->frames, sizeof(entry->free_frames));
    return;
  }
  if (!result) {
    *entry = guard->entry;
    return;
  }
  if (result == ptr) {
    if (size != 16) {
      entry->state = DIAG_ALLOC_UNTRACKED;
      return;
    }
    DiagAllocEntry updated = guard->entry;
    updated.alloc_seq = ++g_diag_seq;
    updated.alloc_caller = guard->caller;
    updated.alloc_tid = guard->tid;
    updated.state = DIAG_ALLOC_ALLOCATED;
    *entry = updated;
    return;
  }
  entry->state = DIAG_ALLOC_FREED;
  entry->free_seq = ++g_diag_seq;
  entry->free_caller = guard->caller;
  entry->free_tid = guard->tid;
  memcpy(entry->free_frames, guard->frames, sizeof(entry->free_frames));
  diag_insert_allocated_locked(result, guard->caller, guard->tid, size ? size : 1);
}

void diag_inflight_begin(size_t size, u64 caller, u32 tid,
                         const trt_jvm_diag_stack_capture* capture,
                         DiagInflightGuard* guard) {
  memset(guard, 0, sizeof(*guard));
  guard->slot = kDiagInflightSize;
  std::lock_guard<std::timed_mutex> lock(g_diag_alloc_mu);
  for (size_t n = 0; n < kDiagInflightSize; ++n) {
    const size_t slot = (g_diag_inflight_next + n) % kDiagInflightSize;
    DiagInflightEntry& entry = g_diag_inflight[slot];
    if (entry.active) continue;
    entry.seq = ++g_diag_inflight_seq;
    entry.size = size;
    entry.caller = caller;
    memcpy(entry.frames, capture->frames, sizeof(entry.frames));
    entry.stack_start = capture->start;
    entry.stack_bytes = capture->bytes;
    entry.stack_candidates = capture->candidates;
    entry.tid = tid;
    entry.active = true;
    guard->slot = slot;
    guard->seq = entry.seq;
    guard->active = true;
    g_diag_inflight_next = (slot + 1) % kDiagInflightSize;
    return;
  }
  g_diag_overflow.fetch_add(1, std::memory_order_relaxed);
}

void diag_inflight_end(DiagInflightGuard* guard) {
  if (!guard->active) return;
  std::lock_guard<std::timed_mutex> lock(g_diag_alloc_mu);
  DiagInflightEntry& entry = g_diag_inflight[guard->slot];
  if (entry.active && entry.seq == guard->seq) memset(&entry, 0, sizeof(entry));
  guard->active = false;
}

void diag_format_pc(u64 pc, char* out, size_t cap) {
  const trt_image* image = g_diag_image;
  if (image && image->base && pc >= (u64)(uintptr_t)image->base &&
      pc < (u64)(uintptr_t)image->base + image->size_of_image) {
    snprintf(out, cap, "jvm.dll+0x%llx",
             (unsigned long long)(pc - (u64)(uintptr_t)image->base));
  } else {
    snprintf(out, cap, "0x%llx", (unsigned long long)pc);
  }
}

void diag_format_entry(const DiagAllocEntry& entry, char* out, size_t cap) {
  char alloc_pc[64];
  char free_pc[64];
  char frame0[64];
  char frame1[64];
  char frame2[64];
  char frame3[64];
  diag_format_pc(entry.alloc_caller, alloc_pc, sizeof(alloc_pc));
  diag_format_pc(entry.free_caller, free_pc, sizeof(free_pc));
  diag_format_pc(entry.free_frames[0], frame0, sizeof(frame0));
  diag_format_pc(entry.free_frames[1], frame1, sizeof(frame1));
  diag_format_pc(entry.free_frames[2], frame2, sizeof(frame2));
  diag_format_pc(entry.free_frames[3], frame3, sizeof(frame3));
  const char* state = entry.state == DIAG_ALLOC_ALLOCATED ? "allocated"
                      : entry.state == DIAG_ALLOC_FREED ? "FREED"
                      : entry.state == DIAG_ALLOC_REALLOCATING ? "reallocating"
                      : "untracked";
  snprintf(out, cap,
           "state=%s size=%llu alloc_seq=%llu alloc_tid=%u alloc_caller=%s "
           "free_seq=%llu free_tid=%u free_caller=%s frames=%s,%s,%s,%s",
           state, (unsigned long long)entry.size,
           (unsigned long long)entry.alloc_seq, entry.alloc_tid, alloc_pc,
           (unsigned long long)entry.free_seq, entry.free_tid, free_pc,
           frame0, frame1, frame2, frame3);
}

void diag_reset_internal() {
  std::lock_guard<std::timed_mutex> lock(g_diag_alloc_mu);
  memset(g_diag_allocs, 0, sizeof(g_diag_allocs));
  memset(g_diag_inflight, 0, sizeof(g_diag_inflight));
  memset(g_diag_quarantine, 0, sizeof(g_diag_quarantine));
  memset(g_diag_recent_free, 0, sizeof(g_diag_recent_free));
  g_diag_seq = 0;
  g_diag_inflight_seq = 0;
  g_diag_inflight_next = 0;
  g_diag_quarantine_next = 0;
  g_diag_quarantine_seq = 0;
  g_diag_quarantine_bytes = 0;
  g_diag_quarantine_reports.store(0, std::memory_order_relaxed);
  g_diag_scan_tick.store(0, std::memory_order_relaxed);
  g_diag_recent_free_next = 0;
  g_diag_overflow.store(0, std::memory_order_relaxed);
  g_diag_image = nullptr;
  g_diag_malloc = nullptr;
  g_diag_realloc = nullptr;
  g_diag_free = nullptr;
}

int diag_quarantine_scan();

void diag_quarantine_insert_locked(void* ptr, u64 alloc_caller, u64 alloc_seq,
                                   u32 alloc_tid, u64 size) {
  DiagQuarantineEntry& slot = g_diag_quarantine[g_diag_quarantine_next];
  if (slot.used && slot.ptr) {
    g_diag_quarantine_bytes -= slot.size;
    g_diag_free(slot.ptr);
  }
  slot.ptr = ptr;
  slot.canary[0] = *(const u64*)ptr;
  slot.canary[1] = size > 8 ? *((const u64*)ptr + 1) : 0;
  slot.alloc_caller = alloc_caller;
  slot.alloc_seq = alloc_seq;
  slot.size = size;
  slot.quar_seq = ++g_diag_quarantine_seq;
  slot.alloc_tid = alloc_tid;
  slot.full_word = size > 8;
  slot.used = true;
  g_diag_quarantine_bytes += size;
  g_diag_quarantine_next =
      (g_diag_quarantine_next + 1) % kDiagQuarantineSize;
  static std::atomic<bool> quar_noted{false};
  if (!quar_noted.exchange(true)) {
    char qline[160];
    snprintf(qline, sizeof(qline),
             "jvm-diag: quarantine armed (%llu bytes held)",
             (unsigned long long)g_diag_quarantine_bytes);
    trt_core_log(qline);
  }
}

void* TRT_GUEST_ABI diag_malloc_wrapper(size_t size) {
  const u64 caller = (u64)(uintptr_t)__builtin_return_address(0);
  const u32 tid = trt_GetCurrentThreadId();
  trt_jvm_diag_stack_capture capture{};
  trt_jvm_diag_capture_stack((u64)(uintptr_t)__builtin_frame_address(0), 0,
                             caller, &capture);
  DiagInflightGuard guard;
  diag_inflight_begin(size, caller, tid, &capture, &guard);
  void* result = g_diag_malloc(size);
  diag_inflight_end(&guard);
  if (result) diag_mark_allocated(result, caller, tid, size ? size : 1);
  if ((g_diag_scan_tick.fetch_add(1, std::memory_order_relaxed) & 63) == 0)
    diag_quarantine_scan();
  return result;
}

void TRT_GUEST_ABI diag_free_wrapper(void* ptr) {
  const u64 caller = (u64)(uintptr_t)__builtin_return_address(0);
  if (!ptr) return;
  const u32 tid = trt_GetCurrentThreadId();
  u64 size = 0;
  u64 alloc_caller = 0;
  u64 alloc_seq = 0;
  u32 alloc_tid = 0;
  {
    std::lock_guard<std::timed_mutex> lock(g_diag_alloc_mu);
    DiagAllocEntry* entry = diag_find_tracked_locked(ptr);
    const bool live_generation = entry && entry->state == DIAG_ALLOC_ALLOCATED;
    bool recent_match = false;
    for (size_t i = 0; i < 8; ++i) {
      if (g_diag_recent_free[i] == ptr) {
        recent_match = true;
        break;
      }
    }
    if (recent_match && !live_generation) {
      char caller_a[64];
      char caller_f[64];
      char caller_f1[64];
      diag_format_pc(caller, caller_a, sizeof(caller_a));
      diag_format_pc(entry ? entry->free_caller : 0, caller_f, sizeof(caller_f));
      diag_format_pc(entry ? entry->free_frames[0] : 0, caller_f1, sizeof(caller_f1));
      char dline[512];
      snprintf(dline, sizeof(dline),
               "jvm-diag: DOUBLE FREE ptr=%llx caller=%s size=%llu "
               "alloc_caller=%s alloc_seq=%llu first_free_caller=%s "
               "first_free_frame0=%s free_seq=%llu tracked=%d",
               (unsigned long long)(uintptr_t)ptr, caller_a,
               entry ? (unsigned long long)entry->size : 0ull,
               entry ? "" : "", entry ? (unsigned long long)entry->alloc_seq : 0ull,
               caller_f, caller_f1,
               entry ? (unsigned long long)entry->free_seq : 0ull,
               entry ? 1 : 0);
      if (entry) {
        char alloc_pc[64];
        diag_format_pc(entry->alloc_caller, alloc_pc, sizeof(alloc_pc));
        size_t len = strlen(dline);
        snprintf(dline + len, sizeof(dline) - len, " alloc_caller=%s",
                 alloc_pc);
      }
      trt_core_log(dline);
      if (entry) return;  // true double free of a quarantined block: hold it
      g_diag_free(ptr);   // foreign re-free: match plain-CRT behavior
      return;
    }
    g_diag_recent_free[g_diag_recent_free_next] = ptr;
    g_diag_recent_free_next = (g_diag_recent_free_next + 1) & 7;
    if (entry && entry->state == DIAG_ALLOC_ALLOCATED) {
      diag_capture_frames(entry->free_frames, caller);
      entry->state = DIAG_ALLOC_FREED;
      entry->free_seq = ++g_diag_seq;
      entry->free_caller = caller;
      entry->free_tid = tid;
      size = entry->size;
      alloc_caller = entry->alloc_caller;
      alloc_seq = entry->alloc_seq;
      alloc_tid = entry->alloc_tid;
    }
    const bool quarantine = g_diag_quarantine_enabled.load(std::memory_order_relaxed) &&
                            size && size <= kDiagQuarantineMaxSize &&
                            g_diag_quarantine_bytes + size <=
                                kDiagQuarantineMaxBytes;
    if (quarantine) {
      diag_quarantine_insert_locked(ptr, alloc_caller, alloc_seq, alloc_tid,
                                    size);
      return;
    }
  }
  g_diag_free(ptr);
}

void* TRT_GUEST_ABI diag_realloc_wrapper(void* ptr, size_t size) {
  const u64 caller = (u64)(uintptr_t)__builtin_return_address(0);
  DiagReallocGuard guard;
  diag_realloc_begin(ptr, caller, trt_GetCurrentThreadId(), &guard);
  bool emulated = false;
  void* result = nullptr;
  if (ptr && size && guard.active && guard.entry.size &&
      guard.entry.size <= kDiagQuarantineMaxSize &&
      g_diag_quarantine_enabled.load(std::memory_order_relaxed) &&
      g_diag_quarantine_bytes + guard.entry.size <=
          kDiagQuarantineMaxBytes) {
    result = g_diag_malloc(size);
    if (result) {
      const u64 copy = guard.entry.size < (u64)size ? guard.entry.size : (u64)size;
      memcpy(result, ptr, (size_t)copy);
      emulated = true;
    }
  }
  if (!emulated) result = g_diag_realloc(ptr, size);
  diag_realloc_end(ptr, result, size, &guard);
  if (emulated) {
    std::lock_guard<std::timed_mutex> lock(g_diag_alloc_mu);
    diag_quarantine_insert_locked(ptr, guard.entry.alloc_caller,
                                  guard.entry.alloc_seq, guard.entry.alloc_tid,
                                  guard.entry.size);
  }
  return result;
}

bool diag_read_u64(u64 address, u64* out) {
  if (!address || !out) return false;
#if defined(_WIN32)
  MEMORY_BASIC_INFORMATION memory{};
  if (!VirtualQuery((const void*)(uintptr_t)address, &memory, sizeof(memory)) ||
      memory.State != MEM_COMMIT ||
      (memory.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0)
    return false;
  const u64 begin = (u64)(uintptr_t)memory.BaseAddress;
  if (address < begin || address + sizeof(u64) < address ||
      address + sizeof(u64) > begin + memory.RegionSize)
    return false;
#endif
  memcpy(out, (const void*)(uintptr_t)address, sizeof(*out));
  return true;
}

int diag_quarantine_scan() {
  std::unique_lock<std::timed_mutex> lock(g_diag_alloc_mu, std::defer_lock);
  if (!lock.try_lock_for(std::chrono::milliseconds(50))) return -1;
  char line[512];
  char caller[64];
  int found = 0;
  for (size_t i = 0; i < kDiagQuarantineSize; ++i) {
    DiagQuarantineEntry& slot = g_diag_quarantine[i];
    if (!slot.used || !slot.ptr || !slot.size) continue;
    u64 now[2] = {0, 0};
    if (!diag_read_u64((u64)(uintptr_t)slot.ptr, &now[0])) continue;
    if (slot.full_word && !diag_read_u64((u64)(uintptr_t)slot.ptr + 8, &now[1]))
      continue;
    const u64 first_mask = slot.size >= 8 ? ~0ull
                          : slot.size == 0 ? 0ull
                          : ((1ull << (slot.size * 8)) - 1ull);
    bool changed = (now[0] & first_mask) != (slot.canary[0] & first_mask) ||
                   (slot.full_word && now[1] != slot.canary[1]);
    if (!changed) continue;
    ++found;
    diag_format_pc(slot.alloc_caller, caller, sizeof(caller));
    if (g_diag_quarantine_reports.fetch_add(1, std::memory_order_relaxed) <
        kDiagQuarantineMaxReports) {
      snprintf(line, sizeof(line),
               "jvm-diag: QUARANTINE WRITE ptr=%llx size=%llu quar_seq=%llu "
               "alloc_caller=%s alloc_seq=%llu alloc_tid=%u "
               "old=%016llx,%016llx new=%016llx,%016llx",
               (unsigned long long)(uintptr_t)slot.ptr,
               (unsigned long long)slot.size,
               (unsigned long long)slot.quar_seq, caller,
               (unsigned long long)slot.alloc_seq, slot.alloc_tid,
               (unsigned long long)slot.canary[0],
               (unsigned long long)slot.canary[1],
               (unsigned long long)now[0], (unsigned long long)now[1]);
      trt_core_log(line);
    }
    slot.canary[0] = now[0];
    slot.canary[1] = now[1];
  }
  return found;
}

}

extern "C" void trt_jvm_diag_set_quarantine(int enable) {
  g_diag_quarantine_enabled.store(enable != 0, std::memory_order_relaxed);
}

extern "C" int trt_jvm_diag_quarantine_scan(void) {
  return diag_quarantine_scan();
}

extern "C" int trt_jvm_diag_capture_stack(u64 stack_pointer, u64 stack_high,
                                           u64 caller,
                                           trt_jvm_diag_stack_capture* out) {
  if (!out) return 0;
  memset(out, 0, sizeof(*out));
  out->start = stack_pointer;
  if (!stack_pointer || !g_diag_image || !g_diag_image->base) return 0;
  u64 high = stack_high;
#if defined(_WIN32)
  MEMORY_BASIC_INFORMATION memory{};
  if (!VirtualQuery((const void*)(uintptr_t)stack_pointer, &memory,
                    sizeof(memory)) ||
      memory.State != MEM_COMMIT ||
      (memory.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0)
    return 0;
  const u64 begin = (u64)(uintptr_t)memory.BaseAddress;
  if (begin + memory.RegionSize < begin) return 0;
  const u64 end = begin + (u64)memory.RegionSize;
  if (stack_pointer < begin || stack_pointer >= end) return 0;
  if (!high || high > end) high = end;
  if (high < begin) return 0;
#else
  if (!high) return 0;
#endif
  if (high <= stack_pointer) return 0;
  const u64 available = high - stack_pointer;
  size_t total = (size_t)(available < kDiagStackMaxBytes
                              ? available
                              : kDiagStackMaxBytes);
  total &= ~(sizeof(u64) - 1);
  int count = 0;
  u64 words[kDiagStackChunkWords];
  for (size_t offset = 0; offset < total && count < 4;
       offset += sizeof(words)) {
    size_t chunk = total - offset;
    if (chunk > sizeof(words)) chunk = sizeof(words);
    memcpy(words, (const void*)(uintptr_t)(stack_pointer + offset), chunk);
    const size_t word_count = chunk / sizeof(u64);
    for (size_t i = 0; i < word_count && count < 4; ++i) {
      out->bytes = (u32)(offset + (i + 1) * sizeof(u64));
      const u64 pc = words[i];
      if (pc == caller || !diag_pc_in_jvm(pc)) continue;
      ++out->candidates;
      if (!diag_call_site_valid(pc)) continue;
      bool duplicate = false;
      for (int j = 0; j < count; ++j) {
        if (out->frames[j] == pc) {
          duplicate = true;
          break;
        }
      }
      if (duplicate) continue;
      out->frames[count++] = pc;
    }
  }
  return count;
}

extern "C" void* trt_jvm_diag_override(const trt_image* img, const char* module,
                                        const char* symbol, void* fn) {
  if (!fn || !diag_jvm_signature(img) || !symbol ||
      !diag_ieq(module, "api-ms-win-crt-heap-l1-1-0.dll"))
    return fn;
  const bool is_malloc = strcmp(symbol, "malloc") == 0;
  const bool is_realloc = strcmp(symbol, "realloc") == 0;
  const bool is_free = strcmp(symbol, "free") == 0;
  if (!is_malloc && !is_realloc && !is_free) return fn;
  std::lock_guard<std::mutex> bind_lock(g_diag_bind_mu);
  if (g_diag_image != img) {
    diag_reset_internal();
    g_diag_image = img;
    trt_core_log("jvm-diag: armed Corretto 25.0.0.36.2 UCRT tracker (FIX 101)");
  }
  if (is_malloc) {
    g_diag_malloc = (DiagMallocFn)fn;
    return (void*)&diag_malloc_wrapper;
  }
  if (is_realloc) {
    g_diag_realloc = (DiagReallocFn)fn;
    return (void*)&diag_realloc_wrapper;
  }
  g_diag_free = (DiagFreeFn)fn;
  return (void*)&diag_free_wrapper;
}

extern "C" void trt_jvm_diag_reset(void) {
  std::lock_guard<std::mutex> bind_lock(g_diag_bind_mu);
  diag_reset_internal();
}

extern "C" int trt_jvm_diag_format_allocation(const void* ptr, char* out,
                                               size_t cap) {
  if (!out || !cap) return 0;
  out[0] = 0;
  std::unique_lock<std::timed_mutex> lock(g_diag_alloc_mu, std::defer_lock);
  if (!lock.try_lock_for(std::chrono::milliseconds(100))) {
    snprintf(out, cap, "state=busy");
    return -1;
  }
  DiagAllocEntry* entry = ptr ? diag_find_tracked_locked(ptr) : nullptr;
  if (!entry) {
    snprintf(out, cap, "state=untracked");
    return 0;
  }
  const DiagAllocEntry copy = *entry;
  lock.unlock();
  diag_format_entry(copy, out, cap);
  return 1;
}

extern "C" u64 trt_jvm_diag_overflow_count(void) {
  return g_diag_overflow.load(std::memory_order_relaxed);
}

extern "C" int trt_jvm_diag_dump_abort(u32 tid, void (*log)(const char*)) {
  auto emit = [log](const char* line) {
    if (log) log(line); else trt_core_log(line);
  };
  DiagInflightEntry match{};
  bool found = false;
  std::unique_lock<std::timed_mutex> lock(g_diag_alloc_mu, std::defer_lock);
  char line[1024];
  if (!lock.try_lock_for(std::chrono::milliseconds(100))) {
    snprintf(line, sizeof(line),
             "jvm-diag: malloc-abort state=busy tid=%u overflow=%llu", tid,
             (unsigned long long)trt_jvm_diag_overflow_count());
    emit(line);
    return -1;
  }
  for (size_t i = 0; i < kDiagInflightSize; ++i) {
    const DiagInflightEntry& entry = g_diag_inflight[i];
    if (entry.active && entry.tid == tid && (!found || entry.seq > match.seq)) {
      match = entry;
      found = true;
    }
  }
  lock.unlock();
  const u64 overflow = trt_jvm_diag_overflow_count();
  if (!found) {
    if (!overflow) return 0;
    snprintf(line, sizeof(line),
             "jvm-diag: malloc-abort state=missing tid=%u overflow=%llu", tid,
             (unsigned long long)overflow);
    emit(line);
    return 0;
  }
  char caller[64];
  char frames[4][64];
  diag_format_pc(match.caller, caller, sizeof(caller));
  for (unsigned i = 0; i < 4; ++i)
    diag_format_pc(match.frames[i], frames[i], sizeof(frames[i]));
  snprintf(line, sizeof(line),
           "jvm-diag: malloc-abort state=inflight seq=%llu tid=%u size=%llu "
           "caller=%s frames=%s,%s,%s,%s stack=0x%llx bytes=%u candidates=%u overflow=%llu",
           (unsigned long long)match.seq, match.tid,
           (unsigned long long)match.size, caller, frames[0], frames[1],
           frames[2], frames[3], (unsigned long long)match.stack_start,
           match.stack_bytes, match.stack_candidates,
           (unsigned long long)overflow);
  emit(line);
  return 1;
}

extern "C" int trt_jvm_diag_dump_fault(u64 pc, u64 rax, u64 rbx, u64 rcx,
                                        u64 rdx, u64 rbp, u64 r14, u64 r15,
                                        void (*log)(const char*)) {
  auto emit = [log](const char* line) {
    if (log) log(line); else trt_core_log(line);
  };
  trt_image* target = nullptr;
  bool rmt_fault = false;
  bool dictionary_fault = false;
  const int image_count = trt_images_count();
  for (int i = 0; i < image_count; ++i) {
    trt_image* image = trt_images_nth(i);
    if (!diag_jvm_signature(image) || !image->base) continue;
    const u64 base = (u64)(uintptr_t)image->base;
    if (pc < base || pc >= base + image->size_of_image) continue;
    const u64 rva = pc - base;
    rmt_fault = rva == kDiagRmtFaultRva && rbx == 9;
    dictionary_fault =
        (rva == kDiagDictionaryFaultRva || rva == kDiagDictionaryFaultRva2) &&
        rax == 9;
    if (rmt_fault || dictionary_fault) {
      target = image;
      break;
    }
  }
  if (!target) return 0;
  u64 instruction = 0;
  const u64 expected_instruction = rmt_fault ? 0x084b8b48ull : 0x08488b48ull;
  if (!diag_read_u64(pc, &instruction) ||
      (instruction & 0xffffffffull) != expected_instruction)
    return 0;

  char line[1024];
  if (rmt_fault) {
    snprintf(line, sizeof(line),
             "jvm-diag: RMT fault pc=%llx rbx=%llx rcx=%llx lookup=%llx table=%llx overflow=%llu",
             (unsigned long long)pc, (unsigned long long)rbx,
             (unsigned long long)rcx, (unsigned long long)r14,
             (unsigned long long)r15,
             (unsigned long long)trt_jvm_diag_overflow_count());
  } else {
    snprintf(line, sizeof(line),
             "jvm-diag: Dictionary fault pc=%llx rax=%llx rbx=%llx rcx=%llx bucket=%llx table=%llx overflow=%llu",
             (unsigned long long)pc, (unsigned long long)rax,
             (unsigned long long)rbx, (unsigned long long)rcx,
             (unsigned long long)rdx, (unsigned long long)rbp,
             (unsigned long long)trt_jvm_diag_overflow_count());
  }
  emit(line);

  auto read_step = [&](u64 address, u64* value, const char* what) {
    if (diag_read_u64(address, value)) return true;
    snprintf(line, sizeof(line), "jvm-diag: %s read failed address=%llx", what,
             (unsigned long long)address);
    emit(line);
    return false;
  };

  u64 hash = 0, table_data = 0, mask = 0, buckets = 0, first = 0;
  u64 bucket_address = rdx;
  if (rmt_fault) {
    if (!read_step(r14 + 8, &hash, "hash") ||
        !read_step(r15 + 0x10, &table_data, "table_data") ||
        !read_step(table_data + 0x18, &mask, "mask") ||
        !read_step(table_data, &buckets, "buckets"))
      return 1;
    bucket_address = buckets + (hash & mask) * 8;
    if (!read_step(bucket_address, &first, "bucket")) return 1;
    if ((first & 2) != 0) {
      if (!read_step(r15 + 0x18, &table_data, "redirect_table_data") ||
          !read_step(table_data + 0x18, &mask, "redirect_mask") ||
          !read_step(table_data, &buckets, "redirect_buckets"))
        return 1;
      bucket_address = buckets + (hash & mask) * 8;
      if (!read_step(bucket_address, &first, "redirect_bucket")) return 1;
    }
  } else if (!read_step(bucket_address, &first, "dictionary_bucket")) {
    return 1;
  }
  snprintf(line, sizeof(line), "jvm-diag: bucket addr=%llx first=%llx",
           (unsigned long long)bucket_address, (unsigned long long)first);
  emit(line);

  const u64 bad_next = rmt_fault ? rbx : rax;
  u64 node = first & ~3ull;
  for (unsigned index = 0; index < 64 && node; ++index) {
    u64 next = 0, value = 0;
    if (!read_step(node, &next, "node_next") ||
        !read_step(node + 8, &value, "node_value"))
      break;
    char allocation[512];
    trt_jvm_diag_format_allocation((const void*)(uintptr_t)node,
                                   allocation, sizeof(allocation));
    snprintf(line, sizeof(line),
             "jvm-diag: node[%u] addr=%llx next=%llx value=%llx %s", index,
             (unsigned long long)node, (unsigned long long)next,
             (unsigned long long)value, allocation);
    emit(line);
    if (next == bad_next) {
      snprintf(line, sizeof(line), "jvm-diag: previous_node=%llx value_match=%d",
               (unsigned long long)node, value == rcx ? 1 : 0);
      emit(line);
      const u64 dump_base = node >= 16 ? node - 16 : node;
      for (unsigned part = 0; part < 4; ++part) {
        const u64 address = dump_base + part * 16;
        u64 first_word = 0, second_word = 0;
        if (!read_step(address, &first_word, "previous_dump") ||
            !read_step(address + 8, &second_word, "previous_dump"))
          break;
        snprintf(line, sizeof(line),
                 "jvm-diag: previous[%+d] addr=%llx q0=%016llx q1=%016llx",
                 (int)(part * 16) - (node >= 16 ? 16 : 0),
                 (unsigned long long)address,
                 (unsigned long long)first_word,
                 (unsigned long long)second_word);
        emit(line);
      }
    }
    if (!next || next < 0x10000) {
      snprintf(line, sizeof(line), "jvm-diag: walk_stop next=%llx",
               (unsigned long long)next);
      emit(line);
      break;
    }
    node = next;
  }
  return 1;
}

// .244 FIX 42: global, TLS-free registry thread-id -> that thread's CURRENT
// guest TLS array. The first-chance repair (images.cpp) must not read
// thread_local state: those reads go through TEB+0x58, exactly the pointer
// the repair exists to fix (.243's snapshot guard ran blind through the
// corrupted TEB - inited=0/guest=0 in the .243 crash log - and declined).
static std::timed_mutex g_tls_registry_mu;  // FIX 73
struct TlsArrayRegistryEntry { unsigned long tid; void** slots; };
static TlsArrayRegistryEntry g_tls_registry[64] = {};

extern "C" void** trt_tls_registry_slots(unsigned long tid) {
  std::lock_guard<std::timed_mutex> lk(g_tls_registry_mu);
  for (TlsArrayRegistryEntry& e : g_tls_registry) {
    if (e.tid == tid && e.slots) return e.slots;
  }
  return nullptr;
}

// .246 FIX 44: who owns this TLS array? 0 = no registered thread (OS
// allocation / retired / foreign). Lets the forensics lines decide whether
// a foreign pointer came from ANOTHER THREAD (trt bookkeeping bug) or
// from the OS loader machinery.
extern "C" unsigned long trt_tls_registry_owner(void** arr) {
  if (!arr) return 0;
  std::lock_guard<std::timed_mutex> lk(g_tls_registry_mu);
  for (TlsArrayRegistryEntry& e : g_tls_registry) {
    if (e.slots == arr) return e.tid;
  }
  return 0;
}

struct ThreadTlsState {
  struct OwnedBlock {
    u32 index;
    void* address;
  };
  size_t revoked_templates_seen = 0;
  alignas(16) u8 teb[0x2000]{};
  void** slots = nullptr;
  size_t cap = 0;
  std::vector<void**> retired_arrays;
  std::vector<OwnedBlock> owned_blocks;
  u32 epoch = 0;
  bool teb_inited = false;
  ~ThreadTlsState() {
    if (slots) {
      static std::atomic<unsigned> foreign_logged{0};
      for (size_t i = k_guest_tls_first_index; i < cap; ++i) {
        if (!slots[i]) continue;
        bool owned = false;
        for (const OwnedBlock& block : owned_blocks) {
          if (block.index == i && block.address == slots[i]) {
            owned = true;
            break;
          }
        }
        if (!owned) {
          const unsigned logged = foreign_logged.fetch_add(1, std::memory_order_relaxed);
          if (logged < 16) {
            char line[176];
            snprintf(line, sizeof(line),
                     "TLS cleanup: foreign slot index=%llu value=%p left allocated (FIX 99)",
                     (unsigned long long)i, slots[i]);
            trt_core_log(line);
          }
        }
      }
      free(slots);
      slots = nullptr;
    }
    for (const OwnedBlock& block : owned_blocks) free(block.address);
    owned_blocks.clear();
    for (void** old : retired_arrays) free(old);
    void** exp = *(void***)(teb + 0x1780);
    if (exp) free(exp);
  }
};

static thread_local ThreadTlsState t_tls_state;

static void fill_teb_stack(u8* teb) {
  // NT_TIB offsets: gs:[0x08] = StackBase (high), gs:[0x10] = StackLimit (low, 4K-aligned).
  u64 stack_lim = ((u64)(uintptr_t)teb - 0x100000) & ~0xFFFULL;
  u64 stack_base = (u64)(uintptr_t)teb & ~0xFFFULL;
#if !defined(_WIN32)
  pthread_attr_t attr;
  void* sb = nullptr;
  size_t ss = 0;
  if (pthread_getattr_np(pthread_self(), &attr) == 0) {
    if (pthread_attr_getstack(&attr, &sb, &ss) == 0 && sb && ss) {
      stack_lim = ((u64)(uintptr_t)sb + 0xFFFULL) & ~0xFFFULL;
      stack_base = (((u64)(uintptr_t)sb + (u64)ss)) & ~0xFFFULL;
    }
    pthread_attr_destroy(&attr);
  }
#endif
  *(u64*)(teb + 0x08) = stack_base;  // StackBase  (high addr)
  *(u64*)(teb + 0x10) = stack_lim;   // StackLimit (low addr)
}

extern "C" u32 TRT_STDCALL trt_GetCurrentThreadId(void);

static u8* ensure_shared_teb() {
  std::lock_guard<std::timed_mutex> lk(g_teb_mu);
  if (!g_guest_teb) {
    u8* teb = (u8*)calloc(1, TRT_TEB_SIZE);
    if (!teb) return nullptr;
    void** tls_array = (void**)(teb + TRT_TEB_TLS_ARRAY_OFF);
    fill_teb_stack(teb);
    // gs:[0x60] = PEB pointer (guest CRT reads it: gs:0x60 -> PEB+0x20
    // NumberOfProcessors etc.). Build a minimal PEB right after the TEB.
    u8* peb = teb + 0x2000;
    *(u64*)(teb + 0x60) = (u64)(uintptr_t)peb;
    static u8* s_pp;
    if (!s_pp) s_pp = (u8*)calloc(1, 0x400);
    *(u64*)(peb + 0x20) = (u64)(uintptr_t)s_pp;
    *(u64*)(peb + 0x28) = 0;
    *(u32*)(peb + 0xB8) = 8;                    // NumberOfProcessors
    *(u64*)(teb + 0x30) = (u64)(uintptr_t)teb;  // Self
    *(u64*)(teb + 0x40) = 0x1000;               // ClientId.UniqueProcess
    *(u64*)(teb + 0x48) = (u64)trt_GetCurrentThreadId();  // ClientId.UniqueThread
    *(void**)(teb + 0x58) = (void*)tls_array;
    g_guest_teb = teb;
  }
  return g_guest_teb;
}

// .248 FIX 46: idempotent arm/verify for the .247 TEB+0x58 write-watchpoint.
// The .12 round (v0.2.54.12) proved a FOREIGN, non-registry TLS array on the
// JavaMain thread at fault time (tlsdbg own=0, swapped=1) while NOT ONE Dr0
// trap fired on that thread - the watchpoint was never proven armed there,
// and the .247a code skipped silently when GetThreadContext failed. This
// helper reads the debug registers, re-arms whenever Dr0/Dr7 diverge from
// the wanted configuration, and names the outcome per tid in the log so the
// next session proves per-thread coverage (armed / RE-ARMED / unavailable).
static void tls_arm_watchpoint() {
#if defined(_WIN32)
  static thread_local bool t_wp_armed_logged = false;
  using pfn_SetThreadContext = BOOL(WINAPI*)(HANDLE, const CONTEXT*);
  HMODULE kb = ::GetModuleHandleW(L"kernelbase.dll");
  if (!kb) kb = ::GetModuleHandleW(L"kernel32.dll");
  pfn_SetThreadContext p_set =
      kb ? reinterpret_cast<pfn_SetThreadContext>(
               ::GetProcAddress(kb, "SetThreadContext"))
         : nullptr;
  CONTEXT dctx{};
  dctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
  HANDLE self = ::GetCurrentThread();
  if (!::GetThreadContext(self, &dctx)) {
    if (!t_wp_armed_logged) {
      char lbuf[96];
      snprintf(lbuf, sizeof(lbuf),
               "tlsflip: arm unavailable tid=%lu (GetThreadContext failed)",
               (unsigned long)::GetCurrentThreadId());
      trt_core_log(lbuf);
      t_wp_armed_logged = true;
    }
    return;
  }
  const u64 want_dr0 = __readgsqword(0x30) + 0x58;
  // Dr7: L0 enable, LE, RW0=01 (write), LEN0=11 (8 bytes) -> 0xD0101
  const DWORD want_dr7 = (1u << 0) | (1u << 8) | (1u << 16) | (3u << 18);
  // .249 FIX 47: Dr7 bit 10 is reserved and reads back as 1 on real
  // hardware. The .13 round read Dr7=0xD0501 (= 0xD0101|0x400) for a
  // watchpoint that had been armed all along; the unmasked compare
  // RE-ARMED on every thread/epoch change and drowned the real signal.
  // Compare only the meaningful bits (L0, LE, RW0, LEN0).
  if (dctx.Dr0 == want_dr0 && (dctx.Dr7 & 0xD0101u) == 0xD0101u) {
    if (!t_wp_armed_logged) {
      char lbuf[80];
      snprintf(lbuf, sizeof(lbuf), "tlsflip: watchpoint armed tid=%lu",
               (unsigned long)::GetCurrentThreadId());
      trt_core_log(lbuf);
      t_wp_armed_logged = true;
    }
    return;
  }
  const u64 old_dr0 = dctx.Dr0;
  const DWORD old_dr7 = dctx.Dr7;
  dctx.Dr0 = want_dr0;
  dctx.Dr7 = want_dr7;
  char lbuf[128];
  if (p_set && p_set(self, &dctx)) {
    if (t_wp_armed_logged) {
      snprintf(lbuf, sizeof(lbuf),
               "tlsflip: RE-ARMED tid=%lu (was Dr0=%llx Dr7=%llx - cleared or never armed)",
               (unsigned long)::GetCurrentThreadId(),
               (unsigned long long)old_dr0, (unsigned long long)old_dr7);
    } else {
      snprintf(lbuf, sizeof(lbuf), "tlsflip: watchpoint armed tid=%lu",
               (unsigned long)::GetCurrentThreadId());
    }
    trt_core_log(lbuf);
    t_wp_armed_logged = true;
  } else {
    trt_core_log("tlsflip: watchpoint arm FAILED (SetThreadContext denied)");
  }
#endif
}

static void sync_thread_tls_state() {
  // .261 FIX 57 (supersedes .260 FIX 56): burn the OS dynamic TLS index
  // space to EXHAUSTION, not a fixed count. The .20 round (v0.2.54.20,
  // 20:18 UTC) proved 256 held indices insufficient: the foreign flip
  // struck again mid-JIT-execution (JIT cafebabe null-read on the
  // JavaMain thread, foreign active=...BEF20, repair#1 with 0 GPRs
  // re-pointed, healthy-loop at jvm.dll+0x806cbc with rdx=0x401, vm_exit
  // via jvm+0x7a9bba) - and proved AGAIN that the flip write is invisible
  // to the victim thread's debug watchpoint (Dr0/Dr7 armed +
  // address-exact at the repair, zero traps for it: the re-point runs in
  // ANOTHER thread's context - the OS loader walk over all live threads
  // when the index high-water grows). Any index still free lets the first
  // TlsAlloc or module-TLS load that crosses the capacity boundary
  // re-grow the high-water and re-trigger that walk. Only exhausting the
  // index space pins the high-water at the OS maximum: no post-burn
  // TlsAlloc and no module TLS directory can grow it, so the loader never
  // re-points a live thread again. Guest threads created after the burn
  // start with maximum-size TEB arrays (no lazy expansion of their own);
  // pre-burn threads are host threads whose own-context lazy expansion is
  // harmless. The last 16 indices are freed again as a reserve so late
  // system-DLL module TLS (dbghelp etc.) and HotSpot's handful of
  // explicit TlsAllocs still succeed - inside the pinned capacity, so
  // they cannot trigger a walk.
  static bool s_tls_preburned = false;
  static std::vector<u32> s_tls_held;
  static int s_tls_reserved = 0;
  if (!s_tls_preburned) {
    s_tls_preburned = true;
#if defined(_WIN32)
    for (;;) {
      const DWORD idx = ::TlsAlloc();
      if (idx == TLS_OUT_OF_INDEXES) break;
      s_tls_held.push_back(idx);
    }
    size_t reserve = s_tls_held.size() >= 32 ? 16 : s_tls_held.size() / 2;
    // .261: never hand out an index the guest array cannot hold - a
    // bridged guest TlsSetValue(idx) writes TEB+0x58[idx], which in guest
    // mode is the 8192-slot guest array. Hold anything >= 8000 instead
    // (the guest then sees TlsAlloc failure instead of an OOB write).
    while (reserve > 0 && s_tls_held[s_tls_held.size() - reserve] >= 8000u)
      --reserve;
    for (size_t i = 0; i < reserve; ++i) {
      ::TlsFree(s_tls_held.back());
      s_tls_held.pop_back();
    }
    s_tls_reserved = (int)reserve;
#endif
    char pl[176];
    snprintf(pl, sizeof(pl),
             "trt: TLS pre-burn: index space exhausted, holding %d, %d reserved (mid-flight flip-proofing)",
             (int)s_tls_held.size(), s_tls_reserved);
    trt_core_log(pl);
  }
  // .261 FIX 57: the .20 round's burn line scrolled out of the 256KB log
  // window - the crash log proves the app ran TWO guest sessions in one
  // process (entry #0 mode=w is session 1's tid=4008 main-thread fault),
  // so session 2's arm lines appeared without a burn line although the
  // once-per-process burn had already run in session 1. Re-assert the
  // burn state at every epoch change (rare: one line per guest TLS
  // registration) so any 256KB window proves the burn is live.
  {
    static u32 s_burn_epoch_logged = 0xFFFFFFFFu;
    const u32 burn_epoch = g_tls_epoch.load(std::memory_order_acquire);
    if (s_burn_epoch_logged != burn_epoch) {
      s_burn_epoch_logged = burn_epoch;
      char el[160];
      snprintf(el, sizeof(el),
               "trt: TLS pre-burn state: held=%d reserved=%d (epoch=%u)",
               (int)s_tls_held.size(), s_tls_reserved, burn_epoch);
      trt_core_log(el);
    }
  }
  ThreadTlsState& ts = t_tls_state;
  const u32 cur_epoch = g_tls_epoch.load(std::memory_order_acquire);
  if (ts.teb_inited && ts.epoch == cur_epoch && ts.slots != nullptr) return;

  // .248 FIX 46: an epoch change means a guest module just registered TLS -
  // the moment the OS loader is most likely to re-point ThreadLocalStorage-
  // Pointer. The guard above only lets us through on first materialization
  // or epoch changes, so verifying/re-arming here stays cheap.
  tls_arm_watchpoint();

  u8* shared = ensure_shared_teb();
  if (!shared) return;

  if (!ts.teb_inited) {
    memset(ts.teb, 0, sizeof(ts.teb));
    fill_teb_stack(ts.teb);
    *(u64*)(ts.teb + 0x30) = (u64)(uintptr_t)ts.teb;  // Self
    *(u64*)(ts.teb + 0x40) = 0x1000;                  // ClientId.UniqueProcess
    *(u64*)(ts.teb + 0x48) = (u64)trt_GetCurrentThreadId();  // ClientId.UniqueThread
    *(u64*)(ts.teb + 0x60) = (u64)(uintptr_t)(shared + 0x2000);  // PEB
    ts.teb_inited = true;
    // .248 FIX 46: arm/verify via the shared idempotent helper above;
    // the sync head re-verifies on every TLS-epoch change.
    tls_arm_watchpoint();
  }

  // .283 FIX 73: TIMED ACQUISITION. Die .37-Vordergrund-Runde frierte
  // den GESAMTEN Boot am classlib-init LoadLibrary ein (msvcp-TLS-
  // Registration => sync => g_teb_mu), OHNE dass auch nur ein Thread
  // geparkt war ('sync: PARKED none') => std::mutex-Deadlock-Verdacht.
  // Blockiert diese Sperre, wird es JETZT benannt statt still zu
  // frieren - die naechste Runde nennt den Wartenden und (per tune-
  // mate Re-Entranz-Analyse) den Halter.
  std::unique_lock<std::timed_mutex> lk(g_teb_mu, std::defer_lock);
  for (int slow = 0; !lk.try_lock_for(std::chrono::milliseconds(250)); ) {
    if (++slow == 4) {
      static std::atomic<unsigned> s_mu_waits{0};
      if (s_mu_waits.fetch_add(1) < 8) {
        char wm[176];
        snprintf(wm, sizeof(wm),
                 "TLS sync: g_teb_mu blocked >1s tid=%lu (FIX 73)",
                 (unsigned long)trt_GetCurrentThreadId());
        trt_core_log(wm);
      }
    }
  }
  const size_t needed = (size_t)g_guest_tls_next;
  // .245 FIX 43: pre-size the per-thread array so it is NEVER retired in
  // practice. Every retirement left the old array alive while guest code
  // could still hold it cached (register/stack), and reads at high
  // indices (jvm.dll index 1025) then hit malloc metadata (.244 crash:
  // slot read returned 0x48 with the TEB already repaired - the fault
  // ran through a stale undersized cached array). 8192 slots = 64 KiB
  // per guest thread; the grow path below stays as a safety net.
  size_t target_cap = ts.cap ? ts.cap : 8192;
  while (target_cap < needed) target_cap *= 2;
  if (!ts.slots || target_cap > ts.cap) {
    void** next = (void**)calloc(target_cap, sizeof(void*));
    if (!next) return;
    void** retired = ts.slots;
    const size_t old_cap = ts.cap;  // FIX 72: capture before overwrite
    if (retired) {
      memcpy(next, retired, ts.cap * sizeof(void*));
      ts.retired_arrays.push_back(retired);
    }
    ts.slots = next;
    ts.cap = target_cap;
    // .282 FIX 72: Die .36-Runde bewies per printf-Call-Heartbeat
    // (KEIN 2. Herzschlag - gesamt < 513 Aufrufe): die JVM HOERT bei
    // ~2.54s auf, UL-Nachrichten UEBERHAUPT zu versuchen (Emission
    // stoppt JVM-intern), exakt an der VM-Thread-Erzeugungsgrenze.
    // Primaerer Verdacht: die TLS grow/retire-Maschinerie laeuft
    // genau dort (neuer Thread materialisiert) und schaedigt den
    // JavaMain-Kontext (z.B. statischer TLS-Slot von Thread::current -
    // garbage-basierte Schreibvorgaenge koennen die UL-Tagset-Level
    // nullen). JEDER grow/retire wird sichtbar (tid, alt->neu) -
    // taucht ein Grow zur Todeszeit auf, ist der Mechanismus benannt.
    static std::atomic<unsigned> s_grow_logged{0};
    if (s_grow_logged.fetch_add(1) < 16) {
      char gm[192];
      snprintf(gm, sizeof(gm),
               "TLS grow: tid=%lu cap %llu -> %llu retired=%p (FIX 72)",
               (unsigned long)trt_GetCurrentThreadId(),
               (unsigned long long)old_cap, (unsigned long long)target_cap,
               (void*)retired);
      trt_core_log(gm);
    }
#if defined(_WIN32)
    {
      // .244 FIX 42: keep the TLS-free tid->slots registry current so the
      // first-chance repair can find this thread's guest array WITHOUT
      // reading thread_local state. Updated only on materialize/grow (rare).
      const unsigned long reg_tid = (unsigned long)::GetCurrentThreadId();
      std::lock_guard<std::timed_mutex> rl(g_tls_registry_mu);
      bool placed = false;
      for (TlsArrayRegistryEntry& e : g_tls_registry) {
        if (e.tid == reg_tid) { e.slots = next; placed = true; break; }
      }
      if (!placed) {
        for (TlsArrayRegistryEntry& e : g_tls_registry) {
          if (!e.slots) { e.tid = reg_tid; e.slots = next; placed = true; break; }
        }
      }
    }
#endif
#if defined(_WIN32)
    // .240: a mid-guest sync (trt_TlsGetValue / trt_TlsSetValue bridges,
    // guest TLS registration through a bridged LoadLibrary) can retire the
    // very array this thread's REAL TEB points at. On Xbox the guest runs
    // on the OS TEB with a swapped ThreadLocalStoragePointer; the synthetic
    // ts.teb write below does not help it, and the guest would keep reading
    // the retired (possibly undersized) array -> OOB at high TLS indices.
    // Re-point the real TEB so the live pointer always tracks ts.slots.
    {
      auto* const teb_tls_slot = reinterpret_cast<void** volatile*>(
          __readgsqword(0x30) + 0x58);
      if (retired && *teb_tls_slot == retired) {
        *teb_tls_slot = next;
      }
    }
#endif
  }

  for (; ts.revoked_templates_seen < g_revoked_tls_templates.size();
       ++ts.revoked_templates_seen) {
    const u32 index = g_revoked_tls_templates[ts.revoked_templates_seen];
    void* const slot_value = index < ts.cap ? ts.slots[index] : nullptr;
    bool clear_slot = false;
    for (auto it = ts.owned_blocks.begin(); it != ts.owned_blocks.end();) {
      if (it->index != index) {
        ++it;
        continue;
      }
      if (slot_value == it->address) clear_slot = true;
      free(it->address);
      it = ts.owned_blocks.erase(it);
    }
    if (clear_slot) ts.slots[index] = nullptr;
  }

  for (const tls_template& tpl : g_tls_templates) {
    if (tpl.index < ts.cap && ts.slots[tpl.index] == nullptr) {
      const size_t alloc_sz = tpl.total_size ? tpl.total_size : 1;
      u8* block = (u8*)malloc(alloc_sz);
      if (!block) continue;
      if (!tpl.raw.empty()) memcpy(block, tpl.raw.data(), tpl.raw.size());
      if (alloc_sz > tpl.raw.size()) {
        memset(block + tpl.raw.size(), 0, alloc_sz - tpl.raw.size());
      }
      ts.slots[tpl.index] = block;
      ts.owned_blocks.push_back({tpl.index, block});
    }
  }

  *(void**)(ts.teb + 0x58) = (void*)ts.slots;
  ts.epoch = g_tls_epoch.load(std::memory_order_relaxed);
}

int trt_guest_tls_register(const u8* raw, size_t raw_size, size_t total_size,
                           u32* out_index) {
  if (!out_index) return -1;
  {
    std::lock_guard<std::timed_mutex> lk(g_teb_mu);
    const u32 idx = g_guest_tls_next++;
    tls_template tpl;
    tpl.index = idx;
    tpl.total_size = total_size ? total_size : (raw_size ? raw_size : 1);
    if (raw && raw_size > 0) {
      tpl.raw.assign(raw, raw + raw_size);
    }
    g_tls_templates.push_back(std::move(tpl));
    g_tls_epoch.fetch_add(1, std::memory_order_release);
    *out_index = idx;
  }
  sync_thread_tls_state();
  return 0;
}

static void unregister_image_tls(u32 slot) {
  if (!slot) return;
  const u32 index = slot - 1;
  {
    std::lock_guard<std::timed_mutex> lk(g_teb_mu);
    for (auto it = g_tls_templates.begin(); it != g_tls_templates.end(); ++it) {
      if (it->index != index) continue;
      g_revoked_tls_templates.push_back(index);
      g_tls_templates.erase(it);
      g_tls_epoch.fetch_add(1, std::memory_order_release);
      break;
    }
  }
  sync_thread_tls_state();
}

void trt_guest_tls_sync_thread(void) {
  sync_thread_tls_state();
}

void** trt_guest_tls_array(void) {
  sync_thread_tls_state();
  return t_tls_state.slots;
}

// .239 diagnostic: expose this thread's guest TLS state for the crash
// reporter (JVM worker faults print it too, not just the main guest thread).
void trt_guest_tls_state(void** out_slots, int* out_cap) {
  sync_thread_tls_state();
  if (out_slots) *out_slots = t_tls_state.slots;
  if (out_cap) *out_cap = (int)t_tls_state.cap;
}

// .240 diagnostic: pure observer for the crash reporter. The .239 getter
// synced (and could GROW) the very state it reported, so `active` (read
// before) and `guest`/`cap` (printed after) were different moments in time;
// a grow inside the handler could even retire the faulting array. This one
// performs no sync and no allocation.
void trt_guest_tls_state_snapshot(void** out_slots, size_t* out_cap,
                                  u32* out_epoch, int* out_teb_inited) {
  if (out_slots) *out_slots = t_tls_state.slots;
  if (out_cap) *out_cap = t_tls_state.cap;
  if (out_epoch) *out_epoch = t_tls_state.epoch;
  if (out_teb_inited) *out_teb_inited = t_tls_state.teb_inited ? 1 : 0;
}

#if defined(_WIN32)
static void bind_native_module_tls(HMODULE module, void** native, void** guest) {
  if (!module) return;
  // The platform supplies mapped module handles. A module can still unload
  // between enumeration and this read, so guard the borrowed pointers.
  __try {
    const auto* base = reinterpret_cast<const u8*>(module);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) return;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_TLS) return;
    const auto& entry = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
    if (!entry.VirtualAddress || entry.Size < sizeof(IMAGE_TLS_DIRECTORY64)) return;
    const auto* tls = reinterpret_cast<const IMAGE_TLS_DIRECTORY64*>(base + entry.VirtualAddress);
    if (!tls->AddressOfIndex) return;
    const DWORD index = *reinterpret_cast<const DWORD*>(tls->AddressOfIndex);
    if (index < k_guest_tls_first_index) guest[index] = native[index];
  } __except (EXCEPTION_EXECUTE_HANDLER) {}
}

// Walk PEB->Ldr->InMemoryOrderModuleList to find every loaded native DLL
// (including Xbox AMD UMD drivers, ucrtbase, d3d11, dxgi, combase, etc.)
// even inside UWP AppContainer where K32EnumProcessModules is unavailable.
static void bind_peb_native_tls(void** native, void** guest) {
  __try {
    const u64 peb = __readgsqword(0x60);
    if (!peb) return;
    const u64 ldr = *reinterpret_cast<const u64*>(peb + 0x18);
    if (!ldr) return;
    const u64 list_head = ldr + 0x20;  // InMemoryOrderModuleList
    u64 cur = *reinterpret_cast<const u64*>(list_head);
    for (int guard = 0; cur && cur != list_head && guard < 512; ++guard) {
      // InMemoryOrderLinks is at +0x10 inside LDR_DATA_TABLE_ENTRY;
      // DllBase is at +0x30 (so +0x20 from InMemoryOrderLinks).
      const u64 dll_base = *reinterpret_cast<const u64*>(cur + 0x20);
      if (dll_base) {
        bind_native_module_tls(reinterpret_cast<HMODULE>(dll_base), native, guest);
      }
      cur = *reinterpret_cast<const u64*>(cur);
    }
  } __except (EXCEPTION_EXECUTE_HANDLER) {}
}
#endif

void trt_guest_tls_bind_host_slots(void** native, void** guest) {
#if defined(_WIN32)
  if (!native || !guest || native == guest) return;
  const u32 index = (u32)_tls_index;
  if (index < k_guest_tls_first_index) guest[index] = native[index];

  bind_peb_native_tls(native, guest);

  using enum_modules = BOOL (WINAPI*)(HANDLE, HMODULE*, DWORD, LPDWORD);
  static const auto modules = reinterpret_cast<enum_modules>(
      GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "K32EnumProcessModules"));
  HMODULE loaded[256];
  DWORD bytes = 0;
  if (modules && modules(GetCurrentProcess(), loaded, sizeof(loaded), &bytes)) {
    const size_t count = bytes < sizeof(loaded) ? bytes / sizeof(HMODULE)
                                               : sizeof(loaded) / sizeof(HMODULE);
    for (size_t i = 0; i < count; ++i) bind_native_module_tls(loaded[i], native, guest);
  }

  // 3. Fallback explicit list of system modules
  const wchar_t* const fallback_modules[] = {
      L"newbe_xs.DLL", L"newbe.dll", L"newbe_xs_d.dll",
      L"ntdll.dll", L"kernel32.dll", L"kernelbase.dll",
      L"msvcp140.dll", L"vcruntime140.dll", L"ucrtbase.dll",
      L"d3d11.dll", L"d3d11on12.dll", L"d3d12.dll", L"D3D12Core.dll",
      L"dxgi.dll", L"d3dcompiler_47.dll", L"winrtbase.dll", L"combase.dll"};
  for (const auto* name : fallback_modules)
    bind_native_module_tls(GetModuleHandleW(name), native, guest);
#else
  (void)native;
  (void)guest;
#endif
}

void* trt_guest_teb_acquire(u32* out_index) {
  u8* shared = ensure_shared_teb();
  if (!shared) return nullptr;
  if (out_index) {
    if (trt_guest_tls_register(nullptr, 0, 0, out_index) != 0) return nullptr;
    return shared;
  }
  sync_thread_tls_state();
  return t_tls_state.teb;
}

// ---------------------------------------------------------------------------
// M7 Phase 1: 32-bit guest address space + import trap registry.
//
// A 32-bit guest lives in its own 4 GB VA space: its preferred ImageBase
// (0x400000, 0x10000000, ...) is a GUEST address, not a host address. The
// host mapping can sit anywhere (be->alloc picks); the guest base is
// tracked separately so relocations and IAT guest-VAs are computed against
// the address the EMULATOR will use (Phase 2), not the host pointer.
// Guest images live below 0x70000000 (well under the 2 GB user-space split
// and far from the 0xF0000000 trap range). The extent table also answers
// host-pointer -> guest-VA translation for sibling-DLL export binding.
// ---------------------------------------------------------------------------
struct pe32_guest_extent {
  u8* host_base;   // host mapping (nullptr = free slot)
  u64 host_size;
  u32 guest_base;  // guest-VA base
};
static pe32_guest_extent g_pe32_extents[1024];
static int g_pe32_extent_count = 0;
static std::mutex g_pe32_mu;

#define TRT_PE32_GUEST_ALIGN 0x10000u   // 64 KiB allocation granularity
#define TRT_PE32_GUEST_FLOOR 0x10000000u  // bump-alloc scan starts here
#define TRT_PE32_GUEST_CEIL  0x70000000u

static bool pe32_guest_overlaps(u32 base, u64 size) {
  const u64 end = (u64)base + size;
  for (int i = 0; i < g_pe32_extent_count; ++i) {
    if (!g_pe32_extents[i].host_base) continue;
    const u64 b = g_pe32_extents[i].guest_base;
    const u64 e = b + g_pe32_extents[i].host_size;
    if ((u64)base < e && b < end) return true;
  }
  return false;
}

extern "C" u32 trt_pe32_image_overlap_end(u32 base, u32 size) {
  if (!size) return 0;
  std::lock_guard<std::mutex> lk(g_pe32_mu);
  const u64 end = (u64)base + size;
  u32 overlap_end = 0;
  for (int i = 0; i < g_pe32_extent_count; ++i) {
    const auto& extent = g_pe32_extents[i];
    if (!extent.host_base) continue;
    const u32 extent_end = extent.guest_base + (u32)extent.host_size;
    if (base < extent_end && extent.guest_base < end && extent_end > overlap_end)
      overlap_end = extent_end;
  }
  return overlap_end;
}

// Reserve a guest-VA range for a new PE32 image: preferred base first,
// else the lowest free 64 KiB-aligned slot at/above the floor. Records the
// (host, guest) pair for host->guest translation. Returns 0 on success.
static int pe32_guest_reserve(u8* host_base, u64 size, u32 preferred,
                              u32* out_guest_base) {
  std::lock_guard<std::mutex> lk(g_pe32_mu);
  const u64 span =
      (size + TRT_PE32_GUEST_ALIGN - 1) & ~(u64)(TRT_PE32_GUEST_ALIGN - 1);
  u32 chosen = 0;
  if (preferred && (u64)preferred + span <= TRT_PE32_GUEST_CEIL &&
      !pe32_guest_overlaps(preferred, span)) {
    chosen = preferred;
  } else {
    for (u64 cand = TRT_PE32_GUEST_FLOOR;
         cand + span <= TRT_PE32_GUEST_CEIL;
         cand += TRT_PE32_GUEST_ALIGN) {
      if (!pe32_guest_overlaps((u32)cand, span)) {
        chosen = (u32)cand;
        break;
      }
    }
    if (!chosen) return -1;
  }
  int slot = -1;
  for (int i = 0; i < g_pe32_extent_count; ++i)
    if (!g_pe32_extents[i].host_base) {
      slot = i;
      break;
    }
  if (slot < 0) {
    if (g_pe32_extent_count >= 1024) return -1;
    slot = g_pe32_extent_count++;
  }
  g_pe32_extents[slot].host_base = host_base;
  g_pe32_extents[slot].host_size = size;
  g_pe32_extents[slot].guest_base = chosen;
  *out_guest_base = chosen;
  return 0;
}

static void pe32_guest_release_by_host(u8* host_base) {
  std::lock_guard<std::mutex> lk(g_pe32_mu);
  for (int i = 0; i < g_pe32_extent_count; ++i)
    if (g_pe32_extents[i].host_base == host_base) {
      g_pe32_extents[i].host_base = nullptr;
      g_pe32_extents[i].host_size = 0;
      g_pe32_extents[i].guest_base = 0;
    }
}

// Translate a host pointer inside a mapped PE32 image to its guest VA.
// Returns 1 on success, 0 when the pointer is not inside any PE32 image.
static int pe32_guest_va_for_host(const void* p, u32* out_va) {
  const uintptr_t hp = (uintptr_t)p;
  std::lock_guard<std::mutex> lk(g_pe32_mu);
  for (int i = 0; i < g_pe32_extent_count; ++i) {
    if (!g_pe32_extents[i].host_base) continue;
    const uintptr_t b = (uintptr_t)g_pe32_extents[i].host_base;
    const uintptr_t e = b + g_pe32_extents[i].host_size;
    if (hp >= b && hp < e) {
      *out_va = g_pe32_extents[i].guest_base + (u32)(hp - b);
      return 1;
    }
  }
  return 0;
}

// Translate a guest VA inside a mapped PE32 image to its host pointer.
// Returns nullptr when the VA is not inside any PE32 image.
extern "C" void* trt_pe32_guest_to_host(u32 guest_va) {
  std::lock_guard<std::mutex> lk(g_pe32_mu);
  for (int i = 0; i < g_pe32_extent_count; ++i) {
    if (!g_pe32_extents[i].host_base) continue;
    const u32 b = g_pe32_extents[i].guest_base;
    const u64 e = (u64)b + g_pe32_extents[i].host_size;
    if (guest_va >= b && (u64)guest_va < e)
      return g_pe32_extents[i].host_base + (guest_va - b);
  }
  return nullptr;
}

extern "C" void trt_pe32_guest_reset(void) {
  std::lock_guard<std::mutex> lk(g_pe32_mu);
  for (int i = 0; i < g_pe32_extent_count; ++i) {
    g_pe32_extents[i].host_base = nullptr;
    g_pe32_extents[i].host_size = 0;
    g_pe32_extents[i].guest_base = 0;
  }
  g_pe32_extent_count = 0;
}

// ---------------------------------------------------------------------------
// M7 Phase 1: 32-bit import trap registry.
// One entry per unique bound module!symbol (deduped, case-insensitive
// module). Trap N lives at TRT_PE32_TRAP_BASE + 4*N. The registry is
// process-global and never reset (like the TLS templates): trap addresses
// recorded in already-mapped IATs stay valid for the process lifetime.
// A delay-import binding starts with host_fn == nullptr (unresolved at
// load); a later static bind of the same symbol upgrades it.
// ---------------------------------------------------------------------------
struct pe32_trap_binding {
  char module[64];
  char symbol[128];  // "" when by ordinal
  u16 ordinal;       // 0 when by name
  u32 trap_va;
  void* host_fn;     // the 64-bit bridge address (Phase 2 dispatcher input)
  int is_delay;      // 1 = delay-import binding (fail-visible at load)
};
// Import display name for logs and error details: the symbol name, or
// "#<ordinal>" for ordinal imports. Telemetry harvests these strings
// verbatim into missing_imports, so an ordinal import must carry its
// number - a bare "#ordinal" made the oledlg pattern undiagnosable
// (telemetry 2026-12-06).
static const char* pe_sym_display(const char* sym_name, u16 ordinal,
                                  char* buf, size_t bufsz) {
  if (sym_name) return sym_name;
  snprintf(buf, bufsz, "#%u", (unsigned)ordinal);
  return buf;
}

static bool pe_cstr_in_image(const u8* base, u64 rva, u64 image_size,
                             size_t max_len) {
  if (rva >= image_size) return false;
  const u64 avail = image_size - rva;
  const size_t limit = avail < max_len ? (size_t)avail : max_len;
  return memchr(base + rva, 0, limit) != nullptr;
}

static std::vector<pe32_trap_binding> g_pe32_traps;
// Keep this marker in data. A zero-returning function can be identical to a
// valid bridge after the linker folds identical code in an optimized build.
extern "C" {
char trt_pe32_missing_import_marker;
char trt_pe32_intrinsic_marker;
}

static bool pe32_mod_ieq(const char* a, const char* b) {
  while (*a && *b) {
    char ca = *a, cb = *b;
    if (ca >= 'A' && ca <= 'Z') ca = (char)(ca - 'A' + 'a');
    if (cb >= 'A' && cb <= 'Z') cb = (char)(cb - 'A' + 'a');
    if (ca != cb) return false;
    ++a;
    ++b;
  }
  return *a == *b;
}

// The interpreter supplies these CRT exports with a guest-specific ABI.
extern "C" void* trt_pe32_crt_intrinsic(const char* module, const char* symbol) {
  if (!module) return nullptr;
  // Do not mix an already loaded guest CRT with the interpreter heap.
  if (trt_legacy_slots(module, symbol) >= 0)
    return trt_images_find(module) ? nullptr : &trt_pe32_intrinsic_marker;
  const bool vc10 = pe32_mod_ieq(module, "msvcr100.dll") || pe32_mod_ieq(module, "msvcr100");
  if (vc10 && symbol && !strcmp(symbol,"_acmdln"))
    return trt_images_find(module) ? nullptr : &trt_pe32_intrinsic_marker;
  if (vc10 && trt_pe32_find_vc10_exception(symbol)) return &trt_pe32_intrinsic_marker;
  if ((pe32_mod_ieq(module, "msvcrt.dll") || pe32_mod_ieq(module, "msvcrt")) &&
      trt_pe32_find_msvcrt_exception(symbol))
    return &trt_pe32_intrinsic_marker;
  if (trt_pe32_find_ci(symbol) &&
      (vc10 ||
       pe32_mod_ieq(module, "msvcr70.dll") || pe32_mod_ieq(module, "msvcr70") ||
       pe32_mod_ieq(module, "msvcr71.dll") || pe32_mod_ieq(module, "msvcr71") ||
       pe32_mod_ieq(module, "msvcr80.dll") || pe32_mod_ieq(module, "msvcr80") ||
       pe32_mod_ieq(module, "msvcr90.dll") || pe32_mod_ieq(module, "msvcr90") ||
       pe32_mod_ieq(module, "msvcr110.dll") || pe32_mod_ieq(module, "msvcr110") ||
       pe32_mod_ieq(module, "msvcr120.dll") || pe32_mod_ieq(module, "msvcr120")))
    return &trt_pe32_intrinsic_marker;
  return nullptr;
}

// Allocate (or reuse) the trap address for one bound import. Returns 0 on
// success, -1 when the trap table is full.
static int pe32_trap_alloc(const char* module, const char* symbol, u16 ordinal,
                           void* host_fn, int is_delay, u32* out_trap) {
  std::lock_guard<std::mutex> lk(g_pe32_mu);
  for (auto& t : g_pe32_traps) {
    if (!pe32_mod_ieq(t.module, module)) continue;
    if (symbol && t.symbol[0] && strcmp(t.symbol, symbol) == 0) {
      if ((!t.host_fn || t.host_fn == &trt_pe32_missing_import_marker) && host_fn)
        t.host_fn = host_fn;
      *out_trap = t.trap_va;
      return 0;
    }
    if (!symbol && !t.symbol[0] && t.ordinal == ordinal) {
      if ((!t.host_fn || t.host_fn == &trt_pe32_missing_import_marker) && host_fn)
        t.host_fn = host_fn;
      *out_trap = t.trap_va;
      return 0;
    }
  }
  if (g_pe32_traps.size() >= TRT_PE32_TRAP_MAX) return -1;
  pe32_trap_binding t;
  memset(&t, 0, sizeof(t));
  snprintf(t.module, sizeof(t.module), "%s", module);
  if (symbol) snprintf(t.symbol, sizeof(t.symbol), "%s", symbol);
  t.ordinal = ordinal;
  t.trap_va = TRT_PE32_TRAP_BASE + 4u * (u32)g_pe32_traps.size();
  t.host_fn = host_fn;
  t.is_delay = is_delay;
  *out_trap = t.trap_va;
  g_pe32_traps.push_back(t);
  return 0;
}

// Bind one resolved 32-bit import to its 4-byte IAT value:
//   - a host pointer inside a mapped PE32 image (a sibling DLL export)
//     becomes the export's GUEST VA (emulated code calls emulated code);
//   - anything else (a 64-bit bridge address) becomes a trap address from
//     the reserved range (Phase 2 dispatches it to the bridge).
// Returns 0 on success, -1 when the trap table is full.
static int pe32_bind_value(void* host_fn, const char* module,
                           const char* symbol, u16 ordinal, int is_delay,
                           u32* out_slot, int* out_is_trap) {
  u32 va = 0;
  if (host_fn && pe32_guest_va_for_host(host_fn, &va)) {
    *out_slot = va;
    *out_is_trap = 0;
    return 0;
  }
  u32 trap = 0;
  if (pe32_trap_alloc(module, symbol, ordinal, host_fn, is_delay, &trap) != 0)
    return -1;
  *out_slot = trap;
  *out_is_trap = 1;
  return 0;
}

extern "C" int trt_pe32_trap_count(void) {
  std::lock_guard<std::mutex> lk(g_pe32_mu);
  return (int)g_pe32_traps.size();
}

extern "C" int trt_pe32_trap_info(int index, char* mod_out, size_t mod_cap,
                                  char* sym_out, size_t sym_cap,
                                  u16* ordinal_out, u32* trap_va_out) {
  std::lock_guard<std::mutex> lk(g_pe32_mu);
  if (index < 0 || (size_t)index >= g_pe32_traps.size()) return -1;
  const pe32_trap_binding& t = g_pe32_traps[(size_t)index];
  if (mod_out && mod_cap) snprintf(mod_out, mod_cap, "%s", t.module);
  if (sym_out && sym_cap) snprintf(sym_out, sym_cap, "%s", t.symbol);
  if (ordinal_out) *ordinal_out = t.ordinal;
  if (trap_va_out) *trap_va_out = t.trap_va;
  return 0;
}

extern "C" int trt_pe32_is_trap(u32 guest_va) {
  return guest_va >= TRT_PE32_TRAP_BASE && guest_va < TRT_PE32_TRAP_END;
}

// Bind a symbol resolved at runtime (GetProcAddress). The guest gets back a
// trap VA, never a host function address: a 64-bit pointer does not survive a
// 32-bit register, and the caller would jump into unmapped space.
extern "C" u32 trt_pe32_bind_dynamic(const char* module, const char* symbol,
                                     u32 ordinal, void* host_fn) {
  u32 trap = 0;
  if (pe32_trap_alloc(module && module[0] ? module : "?", symbol, (u16)ordinal,
                      host_fn, 0, &trap) != 0)
    return 0;
  return trap;
}

// The 64-bit bridge address bound to trap N (nullptr for a delay import that
// has not been upgraded yet). Phase 2 dispatches through this.
extern "C" void* trt_pe32_trap_host_fn(int index) {
  std::lock_guard<std::mutex> lk(g_pe32_mu);
  if (index < 0 || (size_t)index >= g_pe32_traps.size()) return nullptr;
  return g_pe32_traps[(size_t)index].host_fn;
}

bool release_image_mapping(const trt_backend* be, trt_image* img) {
  if (img->unwind_registered && be->unregister_unwind &&
      be->unregister_unwind(img->pdata) != 0) {
    logf_be(be, "trt: retaining image after unwind table removal failed");
    return false;
  }
  img->unwind_registered = 0;
  if (g_diag_image == img) trt_jvm_diag_reset();
  unregister_image_tls(img->tls_template_slot);
  img->tls_template_slot = 0;
  if (img->base) {
    if (img->is_pe32) pe32_guest_release_by_host(img->base);
    be->release(img->base, (size_t)img->size_of_image);
    trt_mem_budget_discharge_commit(img->size_of_image);
    trt_mem_budget_discharge_va(img->size_of_image);
    img->base = nullptr;
  }
  img->pdata = nullptr;
  img->pdata_count = 0;
  return true;
}

// fail: record stage detail, release mapping, return error code
int fail(trt_image* img, const trt_backend* be, int code, const char* detail) {
  if (detail && img) {
    strncpy(img->last_detail, detail, sizeof(img->last_detail) - 1);
    img->last_detail[sizeof(img->last_detail) - 1] = 0;
  }
  char line[320];
  snprintf(line, sizeof(line), "trt: FAIL %s: %s", trt_errstr(code),
           detail ? detail : "");
  logf_be(be, line);
  if (img && be) release_image_mapping(be, img);
  return code;
}

// section target protection per PE characteristics (pre-seal everything RW;
// seal flips exec to RX)
unsigned section_prot(bool exec) { return exec ? (TRT_PROT_R | TRT_PROT_X)
                                               : (TRT_PROT_R | TRT_PROT_W); }

extern "C" const char* trt_errstr(int code) {
  switch (code) {
    case TRT_OK: return "OK";
    case TRT_ERR_BAD_DOS: return "BAD_DOS (not MZ / e_lfanew out of file)";
    case TRT_ERR_BAD_PE: return "BAD_PE (no PE signature)";
    case TRT_ERR_NOT_PE64: return "NOT_PE64 (machine/magic mismatch: neither PE64 (0x8664/0x020b) nor PE32 (0x014c/0x010b))";
    case TRT_ERR_NO_SECTIONS: return "NO_SECTIONS";
    case TRT_ERR_SIZE_OVERFLOW: return "SIZE_OVERFLOW (SizeOfImage missing or over 2 GB cap)";
    case TRT_ERR_SECTION_BOUNDS: return "SECTION_BOUNDS (section points outside file/image)";
    case TRT_ERR_NO_BASE: return "NO_BASE (fixed base required but unavailable)";
    case TRT_ERR_ALLOC: return "ALLOC (backend allocation failed)";
    case TRT_ERR_RELOC_BADTYPE: return "RELOC_BADTYPE";
    case TRT_ERR_RELOC_BOUNDS: return "RELOC_BOUNDS";
    case TRT_ERR_IMPORT: return "IMPORT (unresolvable symbol)";
    case TRT_ERR_TLS_BOUNDS: return "TLS_BOUNDS";
    case TRT_ERR_SEAL: return "SEAL (final protect failed)";
    case TRT_ERR_DELAY_IMPORT: return "DELAY_IMPORT (delay-load bind failed: PE32 trap table full)";
    case TRT_ERR_MANAGED: return "MANAGED (.NET assembly: CLR header present, no .NET Framework CLR on console)";
    case TRT_ERR_MONO: return "MONO (Mono embedding failure; see trt_mono_last_error)";
    case TRT_ERR_PE32_EXECUTION: return "PE32_EXECUTION (see interpreter diagnostics)";
    case TRT_ERR_FNA3D: return "FNA3D (FNA3D host-device handoff failure; see trt_fna3d_last_error)";
    case TRT_ERR_MAP_SEH: return "MAP_SEH (host exception during PE mapping; see detail)";
    default: return "UNKNOWN";
  }
}

extern "C" const char* trt_seh_name(u32 code) {
  switch (code) {
    case 0x80000003u: return "breakpoint";
    case 0xc0000005u: return "access violation";
    case 0xc00000fdu: return "stack overflow";
    case 0xc0000094u: return "integer divide by zero";
    case 0xc0000095u: return "integer overflow";
    case 0xc0000008u: return "invalid handle";
    case 0xc000001du: return "illegal instruction";
    case 0xc000008cu: return "array bounds exceeded";
    case 0xc000008du: return "float denormal operand";
    case 0xc000008eu: return "float divide by zero";
    case 0xc000008fu: return "float inexact result";
    case 0xc0000090u: return "float invalid operation";
    case 0xc0000091u: return "float overflow";
    case 0xc0000092u: return "float stack check";
    case 0xc0000093u: return "float underflow";
    case 0xe06d7363u: return "C++ exception";
    case 0x80000001u: return "guard page violation";
    case 0x80000002u: return "datatype misalignment";
    case 0xc00002b5u: return "multiple floating point traps";
    case 0xc0000374u: return "heap corruption";
    default: return "host exception";
  }
}

// BAD_PE misreport fix (Stay Out #17/#19): a host SEH raised while mapping
// a PE is a fault in the mapping step, not a missing PE signature. Map it
// to TRT_ERR_MAP_SEH and carry the real exception code in the detail so the
// user (and the failure card) sees the breakpoint/access violation instead
// of a bogus "BAD_PE (no PE signature)".
extern "C" int trt_map_seh_error(u32 seh_code, u64 seh_addr, char* detail,
                                 size_t detail_size) {
  if (detail && detail_size > 0) {
    snprintf(detail, detail_size,
             "host exception 0x%08x (%s) at 0x%llx during PE mapping",
             seh_code, trt_seh_name(seh_code),
             (unsigned long long)seh_addr);
  }
  return TRT_ERR_MAP_SEH;
}

extern "C" int trt_map_pe(const trt_backend* be, const trt_resolver* rs,
                           const u8* file, size_t file_size, trt_image** out) {
  return trt_map_pe_for_dll(be, rs, file, file_size, out, nullptr);
}

static int map_pe_for_dll(const trt_backend* be, const trt_resolver* rs,
                          const u8* file, size_t file_size, trt_image** out,
                          const trt_image** exports, bool strict) {
  struct export_scope {
    const trt_image** target;
    ~export_scope() { if (target) *target = nullptr; }
  } scope{exports};
  if (!be || !rs || !file || !out || file_size < sizeof(trt_dos_header))
    return TRT_ERR_BAD_ARGS;
  *out = nullptr;

  trt_image img;
  memset(&img, 0, sizeof(img));

  // ---- 1. DOS header ----
  const trt_dos_header* dos = (const trt_dos_header*)file;
  if (rd16(file) != 0x5A4D) return fail(&img, be, TRT_ERR_BAD_DOS, "no MZ");
  u64 nt_off = dos->e_lfanew;
  if (nt_off < sizeof(trt_dos_header) || nt_off + sizeof(trt_nt_headers64) > file_size)
    return fail(&img, be, TRT_ERR_BAD_DOS, "e_lfanew out of file");

  // ---- 2. NT headers ----
  const trt_nt_headers64* nt = (const trt_nt_headers64*)(file + nt_off);
  if (rd32((const u8*)&nt->signature) != 0x00004550)
    return fail(&img, be, TRT_ERR_BAD_PE, "no PE\\0\\0");
  // M7 Phase 1: 32-bit images route to the PE32 path (same loader stages,
  // 4-byte thunks, guest-VA base, trap-address imports). Machine and magic
  // live at the same offsets in both optional headers, so these reads are
  // width-safe. (The nt_off + sizeof(nt_headers64) bound above is
  // conservative for PE32: a valid PE32 needs nt_off + 248 + 40*nsec bytes
  // anyway, so no valid PE32 is rejected by it.)
  const u16 machine = rd16((const u8*)&nt->file_header.machine);
  const u16 magic = rd16((const u8*)&nt->optional_header.magic);
  if (!strict && machine == TRT_PE_MACHINE_I386 && magic == TRT_PE_OPT32_MAGIC)
    return trt_map_pe32(be, rs, file, file_size, out);
  if (machine != TRT_PE_MACHINE_X64 || magic != TRT_PE_OPT64_MAGIC)
    return fail(&img, be, TRT_ERR_NOT_PE64, "neither PE64 (0x8664/0x020b) nor PE32 (0x014c/0x010b)");
  u32 nsec = rd16((const u8*)&nt->file_header.number_of_sections);
  if (nsec == 0 || nsec > 96)
    return fail(&img, be, TRT_ERR_NO_SECTIONS, "section count 0 or >96");
  u64 size_of_image = rd32((const u8*)&nt->optional_header.size_of_image);
  u64 section_alignment = rd32((const u8*)&nt->optional_header.section_alignment);
  if (size_of_image == 0 || size_of_image > TRT_PE_MAX_IMAGE_BYTES ||
      section_alignment < 4096)
    return fail(&img, be, TRT_ERR_SIZE_OVERFLOW, "SizeOfImage/alignment insane");

  const u64 preferred = rd64((const u8*)&nt->optional_header.image_base);
  const u64 entry_rva = rd32((const u8*)&nt->optional_header.address_of_entry_point);
  const u64 size_headers = rd32((const u8*)&nt->optional_header.size_of_headers);
  const trt_data_directory* dirs = nt->optional_header.directories;

  // ---- 2b. managed (.NET) assemblies ----
  // A PE with a COM descriptor (data directory 14) is a .NET assembly: its
  // entry point is a stub that jumps to mscoree.dll!_CorExeMain, and there
  // is no .NET Framework CLR on the console (no mscoree/clr.dll, no GAC,
  // no fusion, no XNA redist). Fail fast with a dedicated code instead of
  // dying later at import bind with an unexplained mscoree.dll error.
  // Deliberately NOT a STUB: binding _CorExeMain to a thunk that returns 0
  // would make the game "exit 0" silently, which is worse than failing.
  if (rd32((const u8*)&nt->optional_header.number_of_rva_and_sizes) >
          TRT_PE_DIR_COM_DESCRIPTOR &&
      dirs[TRT_PE_DIR_COM_DESCRIPTOR].virtual_address != 0)
    return fail(&img, be, TRT_ERR_MANAGED,
                "managed .NET assembly (COM descriptor present); no CLR on console");

  // section headers live right after optional header, in the file
  const u8* sec_base = (const u8*)&nt->optional_header +
                       rd16((const u8*)&nt->file_header.size_of_optional_header);
  if ((size_t)(sec_base - file) + (size_t)nsec * sizeof(trt_section_header) > file_size)
    return fail(&img, be, TRT_ERR_SECTION_BOUNDS, "section headers out of file");

  // ---- 3. allocate ----
  const u16 file_chars = rd16((const u8*)&nt->file_header.characteristics);
  const u16 dll_chars = rd16((const u8*)&nt->optional_header.dll_characteristics);
  const bool has_relocs = dirs[TRT_PE_DIR_RELOC].virtual_address != 0 &&
                          dirs[TRT_PE_DIR_RELOC].size != 0;
  // A /DYNAMICBASE image without RELOCS_STRIPPED whose .reloc directory is empty
  // contains zero absolute fixups (pure RIP-relative code) and can safely run
  // off preferred base (critical on Xbox UWP where VirtualAllocFromApp cannot
  // guarantee arbitrary ImageBase).
  const bool can_relocate =
      has_relocs ||
      ((dll_chars & 0x0040u /*IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE*/) &&
       !(file_chars & 0x0001u /*IMAGE_FILE_RELOCS_STRIPPED*/));
  void* base = be->alloc((size_t)size_of_image, preferred);
  if (!base && can_relocate) {        // retry anywhere; relocs (if any) will fix it up
    base = be->alloc((size_t)size_of_image, 0);
    if (base) logf_be(be, "trt: preferred base unavailable, relocated");
  }
  if (!base)
    return fail(&img, be, can_relocate ? TRT_ERR_ALLOC : TRT_ERR_NO_BASE,
                "VirtualAlloc/map failed");
  // the image is real committed memory: charge SizeOfImage (commit + VA)
  // to the guest budget; a refusal releases the reservation and fails the
  // load with a named budget error instead of an uncharged image
  if (trt_mem_budget_charge_va(size_of_image) != 0) {
    be->release(base, (size_t)size_of_image);
    return fail(&img, be, TRT_ERR_ALLOC, "VA budget refused image");
  }
  if (trt_mem_budget_charge_commit(size_of_image) != 0) {
    trt_mem_budget_discharge_va(size_of_image);
    be->release(base, (size_t)size_of_image);
    return fail(&img, be, TRT_ERR_ALLOC, "memory budget refused image");
  }
  memset(base, 0, (size_t)size_of_image);

  img.base = (u8*)base;
  img.preferred_base = preferred;
  img.size_of_image = size_of_image;
  img.entry_rva = entry_rva;
  img.section_count = nsec;
  // exception directory (.pdata) — an array of RUNTIME_FUNCTION sorted by
  // BeginRva; the image copies it verbatim so unwind lookups can binary
  // search it after seal.
  {
    const u64 pd_va = dirs[TRT_PE_DIR_EXCEPTION].virtual_address;
    const u64 pd_sz = dirs[TRT_PE_DIR_EXCEPTION].size;
    if (pd_va && pd_sz >= 12 && pd_va + pd_sz <= size_of_image) {
      img.pdata = img.base + pd_va;
      img.pdata_count = (u32)(pd_sz / 12);
    }
  }

  // ---- 4. headers + sections ----
  if (size_headers > size_of_image || size_headers > file_size)
    return fail(&img, be, TRT_ERR_SECTION_BOUNDS, "SizeOfHeaders out of bounds");
  memcpy(img.base, file, (size_t)size_headers);

  u64 max_end = size_headers;
  for (u32 i = 0; i < nsec; ++i) {
    const trt_section_header* sh =
        (const trt_section_header*)(sec_base + (size_t)i * sizeof(trt_section_header));
    const u64 va = rd32((const u8*)&sh->virtual_address);
    const u64 vsize = rd32((const u8*)&sh->virtual_size);
    const u64 rsize = rd32((const u8*)&sh->size_of_raw_data);
    const u64 roff = rd32((const u8*)&sh->pointer_to_raw_data);
    const u64 mem_sz = vsize ? vsize : rsize;
    if (va + mem_sz > size_of_image)
      return fail(&img, be, TRT_ERR_SECTION_BOUNDS, "section VA+VSize > SizeOfImage");
    if (rsize) {
      if (roff + rsize > file_size)
        return fail(&img, be, TRT_ERR_SECTION_BOUNDS, "section raw data out of file");
      // SizeOfRawData is FileAlignment-padded on disk and can exceed VirtualSize
      // (and SizeOfImage) on the last section; PE loaders map at most mem_sz bytes.
      u64 copy_sz = (vsize && rsize > vsize) ? vsize : rsize;
      if (copy_sz > size_of_image - va) copy_sz = size_of_image - va;
      memcpy(img.base + va, file + roff, (size_t)copy_sz);
    }
    // BSS tail already zero from memset
    if (va + mem_sz > max_end) max_end = va + mem_sz;
    char line[96];
    snprintf(line, sizeof(line), "trt: sec[%u] %.8s va=%llx sz=%llx%s",
             i, (const char*)sh->name, (unsigned long long)va,
             (unsigned long long)vsize, (rd32((const u8*)&sh->characteristics) & TRT_SCN_MEM_EXEC) ? " exec" : "");
    logf_be(be, line);
  }
  if (max_end > size_of_image)
    return fail(&img, be, TRT_ERR_SECTION_BOUNDS, "sections exceed SizeOfImage");

  const u64 delta = (u64)(uintptr_t)img.base - preferred;

  // ---- 5. relocations (only when loaded off preferred base) ----
  if (delta != 0) {
    if (!can_relocate)
      return fail(&img, be, TRT_ERR_NO_BASE, "delta != 0 and no reloc directory");
    if (!has_relocs) {
      logf_be(be, "trt: dynamic-base image has empty .reloc (0 fixups); relocated");
    } else {
      const u64 dir_va = dirs[TRT_PE_DIR_RELOC].virtual_address;
      const u64 dir_sz = dirs[TRT_PE_DIR_RELOC].size;
    if (dir_va + dir_sz > size_of_image)
      return fail(&img, be, TRT_ERR_RELOC_BOUNDS, "reloc dir out of image");
    u64 off = 0;
    u32 n_fixed = 0;
    while (off + 8 <= dir_sz) {
      const u8* blk = img.base + dir_va + off;
      const u32 page_rva = rd32(blk);
      const u32 block_size = rd32(blk + 4);
      if (block_size < 8 || off + block_size > dir_sz)
        return fail(&img, be, TRT_ERR_RELOC_BOUNDS, "reloc block size corrupt");
      const u32 n_entries = (block_size - 8) / 2;
      for (u32 e = 0; e < n_entries; ++e) {
        const u16 entry = rd16(blk + 8 + (size_t)e * 2);
        const u32 type = entry >> 12;
        const u32 fo = entry & 0x0FFF;
        if (type == TRT_RELOC_ABSOLUTE) continue;
        const u64 tgt_rva = page_rva + fo;
        if (tgt_rva >= size_of_image)
          return fail(&img, be, TRT_ERR_RELOC_BOUNDS, "reloc target out of image");
        u8* p = img.base + tgt_rva;
        if (type == TRT_RELOC_DIR64) {
          if (tgt_rva + 8 > size_of_image)
            return fail(&img, be, TRT_ERR_RELOC_BOUNDS, "reloc target out of image");
          u64 v = rd64(p); v += delta; memcpy(p, &v, 8);
        } else if (type == TRT_RELOC_HIGHLOW) {
          if (tgt_rva + 4 > size_of_image)
            return fail(&img, be, TRT_ERR_RELOC_BOUNDS, "HIGHLOW out of image");
          u32 v = rd32(p); v += (u32)delta; memcpy(p, &v, 4);
        } else {
          char d[64]; snprintf(d, sizeof(d), "reloc type %u unsupported", type);
          return fail(&img, be, TRT_ERR_RELOC_BADTYPE, d);
        }
        ++n_fixed;
      }
      off += block_size;
    }
      img.reloc_fixups = n_fixed;
      char line[96];
      snprintf(line, sizeof(line), "trt: reloc delta=%llx fixed=%u",
               (unsigned long long)delta, n_fixed);
      logf_be(be, line);
    }
  } else {
    logf_be(be, "trt: loaded at preferred base, no reloc pass");
  }

  // An import can resolve an export from this image without executing it.
  if (exports) *exports = &img;
  // ---- 6. imports ----
  const u64 imp_va = dirs[TRT_PE_DIR_IMPORT].virtual_address;
  const u64 imp_sz = dirs[TRT_PE_DIR_IMPORT].size;
  u32 n_modules = 0, n_symbols = 0;
  if (imp_va && imp_sz) {
    if (imp_va + imp_sz > size_of_image)
      return fail(&img, be, TRT_ERR_IMPORT, "import dir out of image");
    for (u64 d = 0; d + sizeof(trt_import_descriptor) <= imp_sz;
         d += sizeof(trt_import_descriptor)) {
      const trt_import_descriptor* desc =
          (const trt_import_descriptor*)(img.base + imp_va + d);
      if (!desc->first_thunk && !desc->name) break;  // terminator
      if (desc->name >= size_of_image || desc->first_thunk >= size_of_image)
        return fail(&img, be, TRT_ERR_IMPORT, "import descriptor out of image");
      if (!pe_cstr_in_image(img.base, desc->name, size_of_image, 256))
        return fail(&img, be, TRT_ERR_IMPORT, "import module name not terminated");
      const char* mod_name = (const char*)(img.base + desc->name);
      const u64 int_rva = desc->original_first_thunk ? desc->original_first_thunk
                                                     : desc->first_thunk;
      const u64 iat_rva = desc->first_thunk;
      u32 bound = 0;
      for (u64 t = iat_rva;; t += 8) {
        const u64 lt = int_rva + (t - iat_rva);
        if (t + 8 > size_of_image || lt + 8 > size_of_image)
          return fail(&img, be, TRT_ERR_IMPORT, "IAT runs off image");
        const u64 thunk = rd64(img.base + lt);
        if (thunk == 0) break;  // terminator
        const char* sym_name = nullptr;
        u16 ordinal = 0;
        if (thunk >> 63) {
          ordinal = (u16)(thunk & 0xFFFF);
        } else {
          if (thunk + 2 >= size_of_image)
            return fail(&img, be, TRT_ERR_IMPORT, "hint/name out of image");
          if (!pe_cstr_in_image(img.base, thunk + 2, size_of_image, 256))
            return fail(&img, be, TRT_ERR_IMPORT, "symbol name not terminated");
          sym_name = (const char*)(img.base + thunk + 2);
        }
        // Never synthesize engine-entrypoint imports (e.g. UnityPlayer.dll!UnityMain /
        // UnityMain2): binding them to a stub returning 0 causes Unity launcher EXEs
        // to exit 0 immediately with no error instead of reporting the missing engine DLL.
        auto is_non_synthesizable_engine_mod = [](const char* mod) -> bool {
          if (!mod) return false;
          const char* base = mod;
          for (const char* p = mod; *p; ++p) {
            if (*p == '/' || *p == '\\') base = p + 1;
          }
          auto ieq_ci = [](const char* a, const char* b) -> bool {
            while (*a && *b) {
              char ca = (*a >= 'A' && *a <= 'Z') ? (char)(*a - 'A' + 'a') : *a;
              char cb = (*b >= 'A' && *b <= 'Z') ? (char)(*b - 'A' + 'a') : *b;
              if (ca != cb) return false;
              ++a; ++b;
            }
            return *a == *b;
          };
          return ieq_ci(base, "unityplayer.dll") || ieq_ci(base, "unityplayer");
        };
        void* fn = rs->resolve(rs->user, mod_name, sym_name, ordinal);
        // .236 CRT/VFS bridge: rebind VFS-file-family CRT imports onto the
        // VFS-aware msvcrt-bridge implementations (see bridge_msvcrt.cpp),
        // so a guest binding the real ucrtbase still sees Z:\ / D:\ paths.
        if (fn && sym_name) {
          void* vfs_fn = trt_crt_vfs_override(mod_name, sym_name);
          if (vfs_fn) fn = vfs_fn;
        }
        fn = trt_jvm_diag_override(&img, mod_name, sym_name, fn);
        if (!fn && !strict && !trt_runtime_depot_has_source(mod_name) &&
            !is_non_synthesizable_engine_mod(mod_name)) {
          // Universal Dynamic API Blanket: synthesize fail-visible adaptive thunk
          fn = trt_dynamic_synthesize_api(mod_name, sym_name, ordinal);
        }
        if (!fn) {
          char det[224];
          char symbuf[16];
          snprintf(det, sizeof(det), "%s!%s", mod_name,
                   pe_sym_display(sym_name, ordinal, symbuf, sizeof(symbuf)));
          return fail(&img, be, TRT_ERR_IMPORT, det);
        }
        trt_crt_vfs_trace("STATIC", mod_name, sym_name, fn);
        memcpy(img.base + t, &fn, 8);  // bind IAT
        {  // .151 diagnostic: log EVERY bind (was first-symbol-only),
           // so a hanging DllMain's import surface is visible.
           // .152: print the ordinal value for ordinal imports.
          char sym_display[280];
          if (sym_name) {
            snprintf(sym_display, sizeof(sym_display), "%s", sym_name);
          } else {
            snprintf(sym_display, sizeof(sym_display), "#ordinal %u",
                     (unsigned)ordinal);
          }
          char line[256];
          char symbuf[16];
          snprintf(line, sizeof(line), "trt: bind %s!%s -> %p", mod_name,
                   pe_sym_display(sym_name, ordinal, symbuf, sizeof(symbuf)),
                   fn);
          logf_be(be, line);
        }
        ++bound; ++n_symbols;
      }
      char line[160];
      snprintf(line, sizeof(line), "trt: import %s bound=%u", mod_name, bound);
      logf_be(be, line);
      ++n_modules;
    }
  } else {
    logf_be(be, "trt: no import directory");
  }
  (void)n_modules; (void)n_symbols;

  // ---- 7. TLS callbacks (collected; caller runs them after seal) ----
  const u64 tls_va = dirs[TRT_PE_DIR_TLS].virtual_address;
  if (tls_va) {
    if (tls_va + sizeof(trt_tls_directory64) > size_of_image)
      return fail(&img, be, TRT_ERR_TLS_BOUNDS, "tls dir out of image");
    const trt_tls_directory64* tls = (const trt_tls_directory64*)(img.base + tls_va);
    // A TLS directory with AddressOfCallbacks == 0 is legal (TLS data, no
    // callbacks): zero callbacks, NOT a load failure. Without this guard
    // the VA math below underflows to a huge rva and dies TLS_BOUNDS.
    if (tls->address_of_callbacks == 0) {
      img.tls_callback_count = 0;
      logf_be(be, "trt: tls dir: AddressOfCallbacks==0, no callbacks");
    } else {
      // callbacks array is addressed by VA; after relocation it points at the
      // RUNTIME image (new base + rva), so translate through the actual base —
      // NOT the preferred ImageBase. Subtracting `preferred` only worked when
      // the image loaded at its preferred base (delta==0); the first relocated
      // TLS-bearing DLL (baselib.dll inside GameAssembly's run) produced a
      // huge bogus rva and died TLS_BOUNDS. STAGE 6 run-depth found it.
      const u64 arr_rva =
          (u64)tls->address_of_callbacks - (u64)(uintptr_t)img.base;
      if (arr_rva + 8 > size_of_image)
        return fail(&img, be, TRT_ERR_TLS_BOUNDS, "tls callback array out of image");
      u64 c = arr_rva;
      for (; c + 8 <= size_of_image &&
             img.tls_callback_count < TRT_MAX_TLS_CALLBACKS; c += 8) {
        const u64 cb = rd64(img.base + c);
        if (cb == 0) break;
        const u64 cb_rva = cb - (u64)(uintptr_t)img.base;
        if (cb_rva >= size_of_image)
          return fail(&img, be, TRT_ERR_TLS_BOUNDS, "tls callback out of image");
        img.tls_callback_rvas[img.tls_callback_count++] = cb_rva;
      }
      // the cap is a real limit, not a silent drop: say so when entries remain
      if (img.tls_callback_count >= TRT_MAX_TLS_CALLBACKS &&
          c + 8 <= size_of_image && rd64(img.base + c) != 0) {
        char capline[128];
        snprintf(capline, sizeof(capline),
                 "trt: tls callbacks truncated at cap=%d (more entries present)",
                 TRT_MAX_TLS_CALLBACKS);
        logf_be(be, capline);
      }
    }
    char line[96];
    snprintf(line, sizeof(line), "trt: tls callbacks=%d", img.tls_callback_count);
    logf_be(be, line);

    // ---- 7b. guest TLS array (STAGE 7): Windows stores a per-thread pointer
    // to an array of module TLS blocks at gs:[0x58] (the TEB's
    // ThreadLocalStoragePointer), and the module's TLS *index* at the
    // address_of_index slot. Guest code compiled with __declspec(thread)
    // reads its block as gs:[0x58] -> array -> array[index]. Without gs
    // pointing at a TEB, the first such access faults (measured live under
    // gdb: UnityPlayer.dll DllMain, mov %gs:0x58,%rax). We build the real
    // structure: index slot = the next free TLS slot, block = the raw TLS
    // data (copy + zero-fill) in a never-freed allocation, TEB slot = the
    // array. trt_tls_set_gs_base() installs the TEB as the guest gs base
    // before the entry runs (host gs must be preserved, so the guest gs
    // base is set per-call in trt_call_guest and restored after).
    {
      struct tls_dir_full {
        u64 start, end, index_va, callbacks_va;
        u32 zero_fill, chars;
      };
      const tls_dir_full* tf = (const tls_dir_full*)(img.base + tls_va);
      const u64 raw_start_rva = (u64)tf->start - (u64)(uintptr_t)img.base;
      const u64 raw_end_rva = (u64)tf->end - (u64)(uintptr_t)img.base;
      const u64 raw_size =
          raw_end_rva > raw_start_rva ? raw_end_rva - raw_start_rva : 0;
      const u64 block_size = raw_size + tf->zero_fill;
      const u64 index_rva = (u64)tf->index_va - (u64)(uintptr_t)img.base;
      char probe[160];
      snprintf(probe, sizeof(probe),
               "trt: tls dir probe: start_rva=%llx end_rva=%llx index_rva=%llx zero_fill=%u block=%llu",
               (unsigned long long)raw_start_rva,
               (unsigned long long)raw_end_rva,
               (unsigned long long)index_rva, tf->zero_fill,
               (unsigned long long)block_size);
      logf_be(be, probe);
      const bool raw_in_image = !raw_size ||
          (raw_start_rva < size_of_image && raw_size <= size_of_image - raw_start_rva);
      if (index_rva <= size_of_image - 4 && raw_in_image && block_size > 0) {
        u32 tls_index = 0;
        const u8* raw_ptr = raw_size ? (img.base + raw_start_rva) : nullptr;
        if (trt_guest_tls_register(raw_ptr, (size_t)raw_size,
                                   (size_t)block_size, &tls_index) == 0) {
          img.guest_teb = ensure_shared_teb();
          img.tls_template_slot = tls_index + 1;
          *(u32*)(img.base + index_rva) = tls_index;
          char tline[160];
          snprintf(tline, sizeof(tline),
                   "trt: tls block size=%llu index=%u (per-thread TEB templates)",
                   (unsigned long long)block_size, tls_index);
          logf_be(be, tline);
        }
      }
    }
  }

  // ---- 8. delay imports (delay-load directory) ----
  // Games delay-load optional DLLs (d3dcompiler_47, xaudio2_9, ...) and
  // expect LoadLibrary to fail gracefully when they are absent. We bind
  // them EAGERLY: resolvable symbols get the real address, unresolvable
  // ones get a fail-visible thunk so the game still boots and the log
  // names the gap instead of the load dying.
  if (dirs[TRT_PE_DIR_DELAY_IMPORT].virtual_address) {
    const u64 dd_va = dirs[TRT_PE_DIR_DELAY_IMPORT].virtual_address;
    const u64 dd_sz = dirs[TRT_PE_DIR_DELAY_IMPORT].size;
    u32 n_delay_mods = 0, n_delay_bound = 0, n_delay_stub = 0, n_delay_skipped = 0;
    for (u64 d = 0; d + sizeof(trt_delayload_descriptor) <= (dd_sz ? dd_sz : 4096);
         d += sizeof(trt_delayload_descriptor)) {
      if (dd_va + d + sizeof(trt_delayload_descriptor) > size_of_image) break;
      const trt_delayload_descriptor* dd =
          (const trt_delayload_descriptor*)(img.base + dd_va + d);
      if (!dd->name_rva && !dd->iat_rva) break;  // terminator
      const int rva_based = (dd->attributes & 1u) != 0;
      // attributes bit0 set: every field is an RVA. Clear (legacy VC6-era
      // linkers): fields are VAs - the guest base (post-reloc) or the
      // preferred base (no fixups cover them). Some linkers clear the bit
      // yet still emit RVAs, so a raw value that is an in-image RVA below
      // every possible VA base is accepted as one too.
      auto to_rva = [&](u32 field) -> u64 {
        if (rva_based) return field;
        const u64 rg = (u64)field - (u64)(uintptr_t)img.base;
        if (rg < size_of_image) return rg;
        const u64 rp = (u64)field - preferred;
        if (rp < size_of_image) return rp;
        if (field < size_of_image && (u64)field < preferred) return field;
        return rp;
      };
      const u64 name_rva = to_rva(dd->name_rva);
      const u64 iat_rva = to_rva(dd->iat_rva);
      const u64 int_rva = to_rva(dd->int_rva);
      const u64 mod_rva = dd->module_handle_rva ? to_rva(dd->module_handle_rva) : 0;
      if (name_rva >= size_of_image || iat_rva >= size_of_image ||
          int_rva >= size_of_image) {
        // Structurally unusable descriptor: name the fields, bind nothing,
        // leave every slot of it untouched (the guest's own lazy helper
        // still owns them) and keep loading - a delay import must never
        // be what kills the whole load.
        char bad[224];
        snprintf(bad, sizeof(bad),
                 "trt: DELAY descriptor #%u unusable (attr=%x name=%x iat=%x int=%x"
                 " -> rva name=%llx iat=%llx int=%llx image=%llx); left to the"
                 " guest's lazy delay-load helper",
                 (unsigned)(d / sizeof(trt_delayload_descriptor)), dd->attributes, dd->name_rva, dd->iat_rva,
                 dd->int_rva, (unsigned long long)name_rva,
                 (unsigned long long)iat_rva, (unsigned long long)int_rva,
                 (unsigned long long)size_of_image);
        logf_be(be, bad);
        ++n_delay_skipped;
        continue;
      }
      const char* mod_name = (const char*)(img.base + name_rva);
      const u64 name_room = size_of_image - name_rva < 256 ? size_of_image - name_rva : 256;
      if (memchr(mod_name, 0, (size_t)name_room) == nullptr) {
        char bad[160];
        snprintf(bad, sizeof(bad),
                 "trt: DELAY descriptor #%u dll name unterminated (rva=%llx);"
                 " left to the guest's lazy delay-load helper",
                 (unsigned)(d / sizeof(trt_delayload_descriptor)),
                 (unsigned long long)name_rva);
        logf_be(be, bad);
        ++n_delay_skipped;
        continue;
      }
      for (u64 t = 0;; t += 8) {
        if (int_rva + t + 8 > size_of_image || iat_rva + t + 8 > size_of_image)
          break;
        const u64 thunk = rd64(img.base + int_rva + t);
        if (thunk == 0) break;
        const char* sym_name = nullptr;
        u16 ordinal = 0;
        if (thunk >> 63) {
          ordinal = (u16)(thunk & 0xFFFF);
        } else {
          if (thunk + 2 >= size_of_image) break;
          if (!pe_cstr_in_image(img.base, thunk + 2, size_of_image, 256)) break;
          sym_name = (const char*)(img.base + thunk + 2);
        }
        void* fn = rs->resolve(rs->user, mod_name, sym_name, ordinal);
        fn = trt_jvm_diag_override(&img, mod_name, sym_name, fn);
        trt_crt_vfs_trace("DELAY", mod_name, sym_name, fn);
        if (!fn && !strict) {
          // Dynamic API Blanket: synthesize intelligent adaptive thunk with deduced return value
          fn = trt_dynamic_synthesize_api(mod_name, sym_name, ordinal);
        }
        if (fn) {
          memcpy(img.base + iat_rva + t, &fn, 8);
          ++n_delay_bound;
        } else {
          char sym[128];
          if (sym_name) snprintf(sym, sizeof(sym), "%s", sym_name);
          else snprintf(sym, sizeof(sym), "#%u", (unsigned)ordinal);
          if (strict || trt_dynamic_is_engine_entrypoint(mod_name, sym_name)) {
            char det[224];
            snprintf(det, sizeof(det), "%s!%s", mod_name, sym);
            return fail(&img, be, TRT_ERR_IMPORT, det);
          }
          void* stub = trt_thunk_make(be, "DELAY", mod_name, sym);
          if (!stub) stub = (void*)&trt_stub_thunk;
          memcpy(img.base + iat_rva + t, &stub, 8);
          ++n_delay_stub;
        }
      }
      // the guest may ask for the module handle: bind the loaded or synthetic
      // handle when known, falling back to a non-null sentinel only when absent
      if (mod_rva && mod_rva + 8 <= size_of_image) {
        u64 handle_val = 0x1000;
        if (trt_image* dimg = trt_images_find(mod_name)) {
          if (void* dh = trt_images_handle(dimg)) {
            handle_val = (u64)(uintptr_t)dh;
          }
        } else {
          const char* target = trt_apiset_target(mod_name);
          const char* resolved_mod = target ? target : mod_name;
          if (trt_module_route(resolved_mod) != TRT_ROUTE_MISSING) {
            if (void* sh = trt_images_synthetic_handle(resolved_mod)) {
              handle_val = (u64)(uintptr_t)sh;
            }
          }
        }
        memcpy(img.base + mod_rva, &handle_val, 8);
      }
      char line[160];
      snprintf(line, sizeof(line), "trt: DELAY import %s bound=%u stub=%u",
               mod_name, n_delay_bound, n_delay_stub);
      logf_be(be, line);
      ++n_delay_mods;
    }
    char line[128];
    snprintf(line, sizeof(line),
             "trt: delay imports modules=%u bound=%u stub=%u skipped=%u",
             n_delay_mods, n_delay_bound, n_delay_stub, n_delay_skipped);
    logf_be(be, line);
  }

  *out = (trt_image*)malloc(sizeof(trt_image));
  if (!*out) return fail(&img, be, TRT_ERR_ALLOC, "image struct alloc");
  memcpy(*out, &img, sizeof(img));
  {
    std::lock_guard<std::mutex> bind_lock(g_diag_bind_mu);
    if (g_diag_image == &img) g_diag_image = *out;
  }
  char line[160];
  snprintf(line, sizeof(line),
           "trt: MAPPED base=%llx preferred=%llx size=%llx entry=%llx",
           (unsigned long long)(uintptr_t)img.base,
           (unsigned long long)preferred,
           (unsigned long long)size_of_image, (unsigned long long)entry_rva);
  logf_be(be, line);
#if defined(__has_feature)
#  if __has_feature(address_sanitizer)
  // ASan cannot see mmap-backed guest memory: every legitimate guest write
  // into its own image reads as a wild "unknown-crash" (measured: the D3D
  // surface memsets at the image base). Unpoison the whole image so ASan
  // supervises guest writes as valid memory — real overflows past the image
  // are still caught.
  if (asan_unpoison) asan_unpoison(img.base, size_of_image);
#  endif
#endif
  return TRT_OK;
}

extern "C" int trt_map_pe_for_dll(const trt_backend* be, const trt_resolver* rs,
                                  const u8* file, size_t file_size, trt_image** out,
                                  const trt_image** exports) {
  return map_pe_for_dll(be, rs, file, file_size, out, exports, false);
}

extern "C" int trt_map_pe64_for_dll_strict(const trt_backend* be, const trt_resolver* rs,
                                        const u8* file, size_t file_size, trt_image** out,
                                        const trt_image** exports) {
  return map_pe_for_dll(be, rs, file, file_size, out, exports, true);
}

// ---------------------------------------------------------------------------
// M7 Phase 1: PE32 (32-bit) mapping. Same stages as trt_map_pe, with the
// 32-bit differences called out at each stage:
//   headers:  trt_nt_headers32 (ImageBase/stack/heap are u32; dirs at +96)
//   alloc:    host mapping anywhere; the GUEST base is reserved separately
//             (preferred guest base first, else the lowest free 64 KiB slot
//             at/above 0x10000000) — relocation is a guest-space concept
//   relocs:   HIGHLOW only (DIR64 in a PE32 image is malformed); the delta
//             is guest_base - preferred, NOT host_base - preferred
//   imports:  4-byte thunks, ordinal flag bit 31; a resolved import binds
//             to a sibling export's GUEST VA or to a reserved trap address
//   TLS:      32-bit TLS directory; callbacks collected as RVAs; the TLS
//             template is RECORDED (tls_*_rva fields) and the index slot
//             left unwritten — the Phase 2 emulator assigns FS-based TLS
//   seal:     trt_seal_image handles PE32 (no .pdata unwind registration)
// LOAD-ONLY: the entry point and TLS callbacks are never called here.
// ---------------------------------------------------------------------------
extern "C" int trt_map_pe32(const trt_backend* be, const trt_resolver* rs,
                            const u8* file, size_t file_size, trt_image** out) {
  if (!be || !rs || !file || !out || file_size < sizeof(trt_dos_header))
    return TRT_ERR_BAD_ARGS;
  *out = nullptr;

  trt_image img;
  memset(&img, 0, sizeof(img));
  img.is_pe32 = 1;

  // ---- 1. DOS header ----
  const trt_dos_header* dos = (const trt_dos_header*)file;
  if (rd16(file) != 0x5A4D) return fail(&img, be, TRT_ERR_BAD_DOS, "no MZ");
  u64 nt_off = dos->e_lfanew;
  if (nt_off < sizeof(trt_dos_header) || nt_off + sizeof(trt_nt_headers32) > file_size)
    return fail(&img, be, TRT_ERR_BAD_DOS, "e_lfanew out of file");

  // ---- 2. NT headers (PE32) ----
  const trt_nt_headers32* nt = (const trt_nt_headers32*)(file + nt_off);
  if (rd32((const u8*)&nt->signature) != 0x00004550)
    return fail(&img, be, TRT_ERR_BAD_PE, "no PE\\0\\0");
  if (rd16((const u8*)&nt->file_header.machine) != TRT_PE_MACHINE_I386 ||
      rd16((const u8*)&nt->optional_header.magic) != TRT_PE_OPT32_MAGIC)
    return fail(&img, be, TRT_ERR_NOT_PE64, "not PE32 (0x014c/0x010b) on this path");
  // The optional header must at least cover its fixed part (96 bytes) plus
  // the data directories it claims; otherwise the directory reads below
  // would silently consume section-header bytes as RVAs.
  const u16 opt_size = rd16((const u8*)&nt->file_header.size_of_optional_header);
  if (opt_size < 96)
    return fail(&img, be, TRT_ERR_SECTION_BOUNDS, "optional header < 96 bytes");
  const u32 num_dirs = rd32((const u8*)&nt->optional_header.number_of_rva_and_sizes);
  if (num_dirs > TRT_PE_NUM_DIRECTORIES ||
      (u32)opt_size < 96 + 8 * num_dirs)
    return fail(&img, be, TRT_ERR_SECTION_BOUNDS,
                "optional header too small for data directories");
  u32 nsec = rd16((const u8*)&nt->file_header.number_of_sections);
  if (nsec == 0 || nsec > 96)
    return fail(&img, be, TRT_ERR_NO_SECTIONS, "section count 0 or >96");
  u64 size_of_image = rd32((const u8*)&nt->optional_header.size_of_image);
  u64 section_alignment = rd32((const u8*)&nt->optional_header.section_alignment);
  if (size_of_image == 0 || size_of_image > TRT_PE_MAX_IMAGE_BYTES ||
      section_alignment < 4096)
    return fail(&img, be, TRT_ERR_SIZE_OVERFLOW, "SizeOfImage/alignment insane");

  const u32 preferred32 = rd32((const u8*)&nt->optional_header.image_base);
  const u64 preferred = preferred32;
  const u64 entry_rva = rd32((const u8*)&nt->optional_header.address_of_entry_point);
  const u64 size_headers = rd32((const u8*)&nt->optional_header.size_of_headers);
  // Directories beyond number_of_rva_and_sizes do not exist: copy the
  // claimed entries into a zeroed local array so a short directory table
  // can never be misread as section-header bytes.
  trt_data_directory dirs_buf[TRT_PE_NUM_DIRECTORIES];
  memset(dirs_buf, 0, sizeof(dirs_buf));
  memcpy(dirs_buf, nt->optional_header.directories,
         sizeof(trt_data_directory) * num_dirs);
  const trt_data_directory* dirs = dirs_buf;

  // section headers live right after optional header, in the file
  const u8* sec_base = (const u8*)&nt->optional_header + opt_size;
  if ((size_t)(sec_base - file) + (size_t)nsec * sizeof(trt_section_header) > file_size)
    return fail(&img, be, TRT_ERR_SECTION_BOUNDS, "section headers out of file");

  // ---- 3. allocate (host) + reserve (guest) ----
  const u16 file_chars = rd16((const u8*)&nt->file_header.characteristics);
  const u16 dll_chars = rd16((const u8*)&nt->optional_header.dll_characteristics);
  const bool has_relocs = dirs[TRT_PE_DIR_RELOC].virtual_address != 0 &&
                          dirs[TRT_PE_DIR_RELOC].size != 0;
  const bool can_relocate =
      has_relocs ||
      ((dll_chars & 0x0040u /*IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE*/) &&
       !(file_chars & 0x0001u /*IMAGE_FILE_RELOCS_STRIPPED*/));
  // PE32 host allocation NEVER requests a fixed address: the host mapping
  // address is arbitrary (all fixups use the guest-VA delta, and 32-bit
  // code never executes on the host). Requesting the preferred base would
  // be actively dangerous — 0x400000 is both the classic PE32 EXE base
  // AND the Linux non-PIE load address, so a MAP_FIXED there overwrites
  // the running process (segfault, found by the Celeste.exe corpus run).
  // The guest base is reserved independently below.
  void* base = be->alloc((size_t)size_of_image, 0);
  if (!base)
    return fail(&img, be, TRT_ERR_ALLOC, "VirtualAlloc/map failed");
  if (trt_mem_budget_charge_va(size_of_image) != 0) {
    be->release(base, (size_t)size_of_image);
    return fail(&img, be, TRT_ERR_ALLOC, "VA budget refused image");
  }
  if (trt_mem_budget_charge_commit(size_of_image) != 0) {
    trt_mem_budget_discharge_va(size_of_image);
    be->release(base, (size_t)size_of_image);
    return fail(&img, be, TRT_ERR_ALLOC, "memory budget refused image");
  }
  memset(base, 0, (size_t)size_of_image);

  img.base = (u8*)base;
  img.preferred_base = preferred;
  img.size_of_image = size_of_image;
  img.entry_rva = entry_rva;
  img.section_count = nsec;

  // Guest-VA reservation: independent of the host mapping. Two DLLs that
  // share a preferred base (every 0x10000000 DLL in the Celeste corpus)
  // get distinct guest bases; the loser relocates (HIGHLOW pass below).
  u32 guest_base = 0;
  if (pe32_guest_reserve((u8*)base, size_of_image, preferred32, &guest_base) != 0)
    return fail(&img, be, TRT_ERR_ALLOC, "guest VA space exhausted (PE32)");
  img.guest_base = guest_base;
  // PE32 has no .pdata unwind tables (SEH is the FS:0 chain); leave pdata
  // null so no caller tries to register unwind ranges for this image.
  img.pdata = nullptr;
  img.pdata_count = 0;

  // ---- 4. headers + sections (section headers are width-agnostic) ----
  if (size_headers > size_of_image || size_headers > file_size)
    return fail(&img, be, TRT_ERR_SECTION_BOUNDS, "SizeOfHeaders out of bounds");
  memcpy(img.base, file, (size_t)size_headers);

  u64 max_end = size_headers;
  for (u32 i = 0; i < nsec; ++i) {
    const trt_section_header* sh =
        (const trt_section_header*)(sec_base + (size_t)i * sizeof(trt_section_header));
    const u64 va = rd32((const u8*)&sh->virtual_address);
    const u64 vsize = rd32((const u8*)&sh->virtual_size);
    const u64 rsize = rd32((const u8*)&sh->size_of_raw_data);
    const u64 roff = rd32((const u8*)&sh->pointer_to_raw_data);
    const u64 mem_sz = vsize ? vsize : rsize;
    if (va + mem_sz > size_of_image)
      return fail(&img, be, TRT_ERR_SECTION_BOUNDS, "section VA+VSize > SizeOfImage");
    if (rsize) {
      if (roff + rsize > file_size)
        return fail(&img, be, TRT_ERR_SECTION_BOUNDS, "section raw data out of file");
      u64 copy_sz = (vsize && rsize > vsize) ? vsize : rsize;
      if (copy_sz > size_of_image - va) copy_sz = size_of_image - va;
      memcpy(img.base + va, file + roff, (size_t)copy_sz);
    }
    // BSS tail already zero from memset
    if (va + mem_sz > max_end) max_end = va + mem_sz;
    char line[96];
    snprintf(line, sizeof(line), "trt: PE32 sec[%u] %.8s va=%llx sz=%llx%s",
             i, (const char*)sh->name, (unsigned long long)va,
             (unsigned long long)vsize, (rd32((const u8*)&sh->characteristics) & TRT_SCN_MEM_EXEC) ? " exec" : "");
    logf_be(be, line);
  }
  if (max_end > size_of_image)
    return fail(&img, be, TRT_ERR_SECTION_BOUNDS, "sections exceed SizeOfImage");

  // The relocation delta is a GUEST-space delta: the host mapping address
  // is invisible to guest code, so a host-side relocation needs no fixups.
  const u32 delta32 = guest_base - preferred32;

  // ---- 5. relocations (only when the guest base differs from preferred) ----
  if (delta32 != 0) {
    if (!can_relocate)
      return fail(&img, be, TRT_ERR_NO_BASE, "guest delta != 0 and no reloc directory");
    if (!has_relocs) {
      logf_be(be, "trt: PE32 dynamic-base image has empty .reloc (0 fixups); relocated");
    } else {
      const u64 dir_va = dirs[TRT_PE_DIR_RELOC].virtual_address;
      const u64 dir_sz = dirs[TRT_PE_DIR_RELOC].size;
      if (dir_va + dir_sz > size_of_image)
        return fail(&img, be, TRT_ERR_RELOC_BOUNDS, "reloc dir out of image");
      u64 off = 0;
      u32 n_fixed = 0;
      while (off + 8 <= dir_sz) {
        const u8* blk = img.base + dir_va + off;
        const u32 page_rva = rd32(blk);
        const u32 block_size = rd32(blk + 4);
        if (block_size < 8 || off + block_size > dir_sz)
          return fail(&img, be, TRT_ERR_RELOC_BOUNDS, "reloc block size corrupt");
        const u32 n_entries = (block_size - 8) / 2;
        for (u32 e = 0; e < n_entries; ++e) {
          const u16 entry = rd16(blk + 8 + (size_t)e * 2);
          const u32 type = entry >> 12;
          const u32 fo = entry & 0x0FFF;
          if (type == TRT_RELOC_ABSOLUTE) continue;
          const u64 tgt_rva = page_rva + fo;
          if (tgt_rva + 4 > size_of_image)
            return fail(&img, be, TRT_ERR_RELOC_BOUNDS, "reloc target out of image");
          u8* p = img.base + tgt_rva;
          if (type == TRT_RELOC_HIGHLOW) {
            u32 v = rd32(p); v += delta32; memcpy(p, &v, 4);
          } else if (type == TRT_RELOC_DIR64) {
            return fail(&img, be, TRT_ERR_RELOC_BADTYPE,
                        "DIR64 reloc in a PE32 image (malformed)");
          } else {
            char d[64]; snprintf(d, sizeof(d), "reloc type %u unsupported", type);
            return fail(&img, be, TRT_ERR_RELOC_BADTYPE, d);
          }
          ++n_fixed;
        }
        off += block_size;
      }
      img.reloc_fixups = n_fixed;
      char line[96];
      snprintf(line, sizeof(line), "trt: PE32 reloc guest_delta=%x fixed=%u",
               delta32, n_fixed);
      logf_be(be, line);
    }
  } else {
    logf_be(be, "trt: PE32 loaded at preferred guest base, no reloc pass");
  }

  // Publish the allocated, section-mapped, relocated image to *out BEFORE
  // walking imports so circular DLL dependencies can resolve exports
  // against this in-progress image without re-entering trt_map_pe.
  *out = (trt_image*)malloc(sizeof(trt_image));
  if (!*out) return fail(&img, be, TRT_ERR_ALLOC, "image struct alloc");
  memcpy(*out, &img, sizeof(img));
  auto fail_out = [&](int code, const char* detail) -> int {
    if (*out) {
      free(*out);
      *out = nullptr;
    }
    return fail(&img, be, code, detail);
  };

  // ---- 6. imports (4-byte thunks; ordinal flag is bit 31) ----
  const u64 imp_va = dirs[TRT_PE_DIR_IMPORT].virtual_address;
  const u64 imp_sz = dirs[TRT_PE_DIR_IMPORT].size;
  u32 n_modules = 0, n_symbols = 0;
  if (imp_va && imp_sz) {
    if (imp_va + imp_sz > size_of_image)
      return fail_out(TRT_ERR_IMPORT, "import dir out of image");
    for (u64 d = 0; d + sizeof(trt_import_descriptor) <= imp_sz;
         d += sizeof(trt_import_descriptor)) {
      const trt_import_descriptor* desc =
          (const trt_import_descriptor*)(img.base + imp_va + d);
      if (!desc->first_thunk && !desc->name) break;  // terminator
      if (desc->name >= size_of_image || desc->first_thunk >= size_of_image)
        return fail_out(TRT_ERR_IMPORT, "import descriptor out of image");
      if (!pe_cstr_in_image(img.base, desc->name, size_of_image, 256))
        return fail_out(TRT_ERR_IMPORT, "import module name not terminated");
      const char* mod_name = (const char*)(img.base + desc->name);
      const u64 int_rva = desc->original_first_thunk ? desc->original_first_thunk
                                                     : desc->first_thunk;
      const u64 iat_rva = desc->first_thunk;
      u32 bound = 0;
      for (u64 t = iat_rva;; t += 4) {
        const u64 lt = int_rva + (t - iat_rva);
        if (t + 4 > size_of_image || lt + 4 > size_of_image)
          return fail_out(TRT_ERR_IMPORT, "IAT runs off image");
        const u32 thunk = rd32(img.base + lt);
        if (thunk == 0) break;  // terminator
        const char* sym_name = nullptr;
        u16 ordinal = 0;
        if (thunk & 0x80000000u) {
          ordinal = (u16)(thunk & 0xFFFF);
        } else {
          if (thunk + 2 >= size_of_image)
            return fail_out(TRT_ERR_IMPORT, "hint/name out of image");
          if (!pe_cstr_in_image(img.base, thunk + 2, size_of_image, 256))
            return fail_out(TRT_ERR_IMPORT, "symbol name not terminated");
          sym_name = (const char*)(img.base + thunk + 2);
        }
        void* fn = rs->resolve(rs->user, mod_name, sym_name, ordinal);
        if (!fn && !ordinal) fn = trt_pe32_crt_intrinsic(mod_name, sym_name);
        if (!fn) {
          // Keep unused gaps mappable. Stop in the interpreter if reached.
          char line[256];
          char symbuf[16];
          snprintf(line, sizeof(line),
                   "trt: PE32 import %s!%s is a NAMED GAP (guarded if reached)",
                   mod_name,
                   pe_sym_display(sym_name, ordinal, symbuf, sizeof(symbuf)));
          logf_be(be, line);
          fn = &trt_pe32_missing_import_marker;
        }
        u32 slot = 0;
        int is_trap = 0;
        if (pe32_bind_value(fn, mod_name, sym_name, ordinal, 0, &slot, &is_trap) != 0)
          return fail_out(TRT_ERR_IMPORT, "PE32 trap table full");
        memcpy(img.base + t, &slot, 4);  // bind IAT (4 bytes)
        if (is_trap) ++img.pe32_trap_count; else ++img.pe32_guestva_count;
        if (n_symbols == 0) {
          char line[256];
          char symbuf[16];
          snprintf(line, sizeof(line), "trt: PE32 bind %s!%s -> %08x%s",
                   mod_name,
                   pe_sym_display(sym_name, ordinal, symbuf, sizeof(symbuf)),
                   slot,
                   is_trap ? " (trap)" : " (guest VA)");
          logf_be(be, line);
        }
        ++bound; ++n_symbols;
      }
      char line[160];
      snprintf(line, sizeof(line), "trt: PE32 import %s bound=%u", mod_name, bound);
      logf_be(be, line);
      ++n_modules;
    }
  } else {
    logf_be(be, "trt: PE32 no import directory");
  }
  (void)n_modules; (void)n_symbols;

  // ---- 7. TLS (32-bit directory; callbacks collected as RVAs) ----
  const u64 tls_va = dirs[TRT_PE_DIR_TLS].virtual_address;
  if (tls_va) {
    if (tls_va + sizeof(trt_tls_directory32) > size_of_image)
      return fail_out(TRT_ERR_TLS_BOUNDS, "tls dir out of image");
    const trt_tls_directory32* tls = (const trt_tls_directory32*)(img.base + tls_va);
    // The TLS directory's VAs are GUEST VAs: the reloc pass above already
    // adjusted them by delta32 (when fixups cover them), so translate
    // through the guest base — never the host base.
    const u32 cb_va = tls->address_of_callbacks;
    if (cb_va == 0) {
      img.tls_callback_count = 0;
      logf_be(be, "trt: PE32 tls dir: AddressOfCallbacks==0, no callbacks");
    } else {
      const u64 arr_rva = (u64)cb_va - (u64)guest_base;
      if (arr_rva + 4 > size_of_image)
        return fail_out(TRT_ERR_TLS_BOUNDS, "tls callback array out of image");
      u64 c = arr_rva;
      for (; c + 4 <= size_of_image &&
             img.tls_callback_count < TRT_MAX_TLS_CALLBACKS; c += 4) {
        const u32 cb = rd32(img.base + c);
        if (cb == 0) break;
        const u64 cb_rva = (u64)cb - (u64)guest_base;
        if (cb_rva >= size_of_image)
          return fail_out(TRT_ERR_TLS_BOUNDS, "tls callback out of image");
        img.tls_callback_rvas[img.tls_callback_count++] = cb_rva;
      }
      if (img.tls_callback_count >= TRT_MAX_TLS_CALLBACKS &&
          c + 4 <= size_of_image && rd32(img.base + c) != 0) {
        logf_be(be, "trt: PE32 tls callbacks truncated at cap (more entries present)");
      }
    }
    // TLS template: RECORDED for the Phase 2 emulator's FS-based TLS
    // (32-bit code reads fs:[0x2C], not gs:[0x58]). The index slot is
    // LEFT UNWRITTEN — the 64-bit gs-based TEB machinery is the wrong
    // model here, and writing a 64-bit TLS index into a 32-bit image
    // would be a lie the emulator would have to undo.
    {
      const u64 raw_start_rva =
          (u64)tls->start_address_of_raw_data - (u64)guest_base;
      const u64 raw_end_rva =
          (u64)tls->end_address_of_raw_data - (u64)guest_base;
      const u64 index_rva = (u64)tls->address_of_index - (u64)guest_base;
      const u64 raw_size =
          raw_end_rva > raw_start_rva ? raw_end_rva - raw_start_rva : 0;
      if (raw_start_rva <= size_of_image && index_rva + 4 <= size_of_image) {
        img.tls_data_rva = (u32)raw_start_rva;
        img.tls_data_size = (u32)raw_size;
        img.tls_zero_fill = tls->size_of_zero_fill;
        img.tls_index_rva = (u32)index_rva;
      }
    }
    char line[128];
    snprintf(line, sizeof(line),
             "trt: PE32 tls callbacks=%d data_rva=%x size=%u zerofill=%u",
             img.tls_callback_count, img.tls_data_rva, img.tls_data_size,
             img.tls_zero_fill);
    logf_be(be, line);
  }

  // ---- 8. delay imports (4-byte thunks; unresolvable -> trap, not fatal) ----
  // Same eager-bind discipline as the 64-bit path: resolvable symbols get
  // their guest VA / trap, unresolvable ones get a trap address recorded
  // with a NULL host fn — the Phase 2 dispatcher logs the call
  // fail-visible instead of calling. A delay import never fails the load.
  if (dirs[TRT_PE_DIR_DELAY_IMPORT].virtual_address) {
    const u64 dd_va = dirs[TRT_PE_DIR_DELAY_IMPORT].virtual_address;
    const u64 dd_sz = dirs[TRT_PE_DIR_DELAY_IMPORT].size;
    u32 n_delay_mods = 0, n_delay_bound = 0, n_delay_stub = 0, n_delay_skipped = 0;
    for (u64 d = 0; d + sizeof(trt_delayload_descriptor) <= (dd_sz ? dd_sz : 4096);
         d += sizeof(trt_delayload_descriptor)) {
      if (dd_va + d + sizeof(trt_delayload_descriptor) > size_of_image) break;
      const trt_delayload_descriptor* dd =
          (const trt_delayload_descriptor*)(img.base + dd_va + d);
      if (!dd->name_rva && !dd->iat_rva) break;  // terminator
      const int rva_based = (dd->attributes & 1u) != 0;
      // Legacy descriptors store VAs, not RVAs. The value read from the
      // mapped image is post-reloc: a guest VA when fixups cover the
      // field, a preferred-base VA when they do not. Try the guest base
      // first, fall back to the preferred base; the bounds check below
      // rejects anything that lands outside the image either way.
      // Some linkers clear attributes bit0 yet still emit RVAs: an in-image
      // raw value below every possible VA base is accepted as an RVA.
      auto va_to_rva = [&](u32 field) -> u64 {
        if (rva_based) return field;
        const u64 rg = (u64)field - (u64)guest_base;
        if (rg < size_of_image) return rg;
        const u64 rp = (u64)field - preferred;
        if (rp < size_of_image) return rp;
        if (field < size_of_image && (u64)field < preferred &&
            (u64)field < (u64)guest_base)
          return field;
        return rp;
      };
      const u64 name_rva = va_to_rva(dd->name_rva);
      const u64 iat_rva = va_to_rva(dd->iat_rva);
      const u64 int_rva = va_to_rva(dd->int_rva);
      const u64 mod_rva = dd->module_handle_rva ? va_to_rva(dd->module_handle_rva) : 0;
      if (name_rva >= size_of_image || iat_rva >= size_of_image ||
          int_rva >= size_of_image) {
        // Structurally unusable descriptor: name the fields, bind nothing,
        // leave every slot of it untouched (the guest's own lazy helper
        // still owns them) and keep loading - a delay import must never
        // be what kills the whole load.
        char bad[224];
        snprintf(bad, sizeof(bad),
                 "trt: PE32 DELAY descriptor #%u unusable (attr=%x name=%x iat=%x"
                 " int=%x -> rva name=%llx iat=%llx int=%llx image=%llx); left to"
                 " the guest's lazy delay-load helper",
                 (unsigned)(d / sizeof(trt_delayload_descriptor)), dd->attributes,
                 dd->name_rva, dd->iat_rva, dd->int_rva,
                 (unsigned long long)name_rva, (unsigned long long)iat_rva,
                 (unsigned long long)int_rva, (unsigned long long)size_of_image);
        logf_be(be, bad);
        ++n_delay_skipped;
        continue;
      }
      const char* mod_name = (const char*)(img.base + name_rva);
      const u64 name_room = size_of_image - name_rva < 256 ? size_of_image - name_rva : 256;
      if (memchr(mod_name, 0, (size_t)name_room) == nullptr) {
        char bad[160];
        snprintf(bad, sizeof(bad),
                 "trt: PE32 DELAY descriptor #%u dll name unterminated (rva=%llx);"
                 " left to the guest's lazy delay-load helper",
                 (unsigned)(d / sizeof(trt_delayload_descriptor)),
                 (unsigned long long)name_rva);
        logf_be(be, bad);
        ++n_delay_skipped;
        continue;
      }
      for (u64 t = 0;; t += 4) {
        if (int_rva + t + 4 > size_of_image || iat_rva + t + 4 > size_of_image)
          break;
        const u32 thunk = rd32(img.base + int_rva + t);
        if (thunk == 0) break;
        const char* sym_name = nullptr;
        u16 ordinal = 0;
        if (thunk & 0x80000000u) {
          ordinal = (u16)(thunk & 0xFFFF);
        } else {
          if (thunk + 2 >= size_of_image) break;
          if (!pe_cstr_in_image(img.base, thunk + 2, size_of_image, 256)) break;
          sym_name = (const char*)(img.base + thunk + 2);
        }
        void* fn = rs->resolve(rs->user, mod_name, sym_name, ordinal);
        if (!fn && !ordinal) fn = trt_pe32_crt_intrinsic(mod_name, sym_name);
        if (!fn) {
          // Dynamic API Blanket: synthesize intelligent adaptive thunk with deduced return value
          fn = trt_dynamic_synthesize_api(mod_name, sym_name, ordinal);
        }
        u32 slot = 0;
        int is_trap = 0;
        if (fn) {
          if (pe32_bind_value(fn, mod_name, sym_name, ordinal, 1, &slot,
                              &is_trap) != 0)
            return fail_out(TRT_ERR_DELAY_IMPORT, "PE32 trap table full");
          memcpy(img.base + iat_rva + t, &slot, 4);
          if (is_trap) ++img.pe32_trap_count; else ++img.pe32_guestva_count;
          ++n_delay_bound;
        } else {
          if (pe32_trap_alloc(mod_name, sym_name, ordinal, nullptr, 1,
                              &slot) != 0)
            return fail_out(TRT_ERR_DELAY_IMPORT, "PE32 trap table full");
          {
            char gline[256];
            char symbuf[16];
            snprintf(gline, sizeof(gline),
                     "trt: PE32 DELAY import %s!%s is a NAMED GAP (stubbed)",
                     mod_name,
                     pe_sym_display(sym_name, ordinal, symbuf, sizeof(symbuf)));
            logf_be(be, gline);
          }
          memcpy(img.base + iat_rva + t, &slot, 4);
          ++img.pe32_trap_count;
          ++n_delay_stub;
        }
      }
      // the guest may ask for the module handle: bind a mapped PE32 image's
      // guest base when already loaded, else keep a non-null 32-bit sentinel
      if (mod_rva && mod_rva + 4 <= size_of_image) {
        u32 handle_val = 0x1000;
        if (trt_image* dimg = trt_images_find(mod_name)) {
          if (dimg->is_pe32 && dimg->guest_base) {
            handle_val = (u32)dimg->guest_base;
          }
        }
        memcpy(img.base + mod_rva, &handle_val, 4);
      }
      char line[160];
      snprintf(line, sizeof(line), "trt: PE32 DELAY import %s bound=%u stub=%u",
               mod_name, n_delay_bound, n_delay_stub);
      logf_be(be, line);
      ++n_delay_mods;
    }
    char line[128];
    snprintf(line, sizeof(line),
             "trt: PE32 delay imports modules=%u bound=%u stub=%u skipped=%u",
             n_delay_mods, n_delay_bound, n_delay_stub, n_delay_skipped);
    logf_be(be, line);
  }

  memcpy(*out, &img, sizeof(img));
  char line[192];
  snprintf(line, sizeof(line),
           "trt: PE32 MAPPED host=%llx guest=%08x preferred=%08x size=%llx entry=%llx traps=%u guestva=%u",
           (unsigned long long)(uintptr_t)img.base, guest_base, preferred32,
           (unsigned long long)size_of_image, (unsigned long long)entry_rva,
           img.pe32_trap_count, img.pe32_guestva_count);
  logf_be(be, line);
#if defined(__has_feature)
#  if __has_feature(address_sanitizer)
  if (asan_unpoison) asan_unpoison(img.base, size_of_image);
#  endif
#endif
  return TRT_OK;
}

// Undo the W^X seal: every section back to RW. Needed by the ONLY code path
// that writes into a sealed image -- the 32-bit legacy runner
// (trt_x86_run_cdecl), which executes on a private copy and copies the
// guest's data writes back afterwards. Writing into RX pages there is a host
// SIGSEGV, so the copy-back requires the pre-seal protection. The seal is
// re-applied immediately after, so the image is never RWX.
extern "C" int trt_unseal_image(const trt_backend* be, trt_image* img) {
  if (!be || !img || !img->base) return TRT_ERR_BAD_ARGS;
  const trt_dos_header* dos = (const trt_dos_header*)img->base;
  const trt_nt_headers64* nt =
      (const trt_nt_headers64*)(img->base + dos->e_lfanew);
  const u8* sec_base = (const u8*)&nt->optional_header +
                       rd16((const u8*)&nt->file_header.size_of_optional_header);
  for (u32 i = 0; i < img->section_count; ++i) {
    const trt_section_header* sh =
        (const trt_section_header*)(sec_base + (size_t)i * sizeof(trt_section_header));
    const u32 va = rd32((const u8*)&sh->virtual_address);
    const u32 vsize = rd32((const u8*)&sh->virtual_size);
    if (be->protect(img->base + va, (size_t)vsize ? (size_t)vsize : 4096,
                    TRT_PROT_R | TRT_PROT_W)) {
      char d[96];
      snprintf(d, sizeof(d), "unseal protect failed on section %u", i);
      return fail(img, be, TRT_ERR_SEAL, d);
    }
  }
  return TRT_OK;
}

extern "C" int trt_protect_image(const trt_backend* be, trt_image* img) {
  if (!be || !img || !img->base) return TRT_ERR_BAD_ARGS;
  // walk section table in the mapped copy of the headers (NT headers sit at
  // e_lfanew, not at offset 0 — the DOS header occupies the page start)
  const trt_dos_header* dos = (const trt_dos_header*)img->base;
  const trt_nt_headers64* nt =
      (const trt_nt_headers64*)(img->base + dos->e_lfanew);
  // The section table offset is the same calculation for PE32 and PE64.
  const u8* sec_base = (const u8*)&nt->optional_header +
                       rd16((const u8*)&nt->file_header.size_of_optional_header);
  for (u32 i = 0; i < img->section_count; ++i) {
    const trt_section_header* sh =
        (const trt_section_header*)(sec_base + (size_t)i * sizeof(trt_section_header));
    const u32 ch = rd32((const u8*)&sh->characteristics);
    const u64 va = rd32((const u8*)&sh->virtual_address);
    const u64 vsize = rd32((const u8*)&sh->virtual_size);
    const bool exec = (ch & TRT_SCN_MEM_EXEC) != 0;
    const unsigned prot = section_prot(exec);
    if (be->protect(img->base + va, (size_t)vsize ? (size_t)vsize : 4096, prot)) {
      char d[96];
      snprintf(d, sizeof(d), "protect failed on section %u (prot=%u)", i, prot);
      return fail(img, be, TRT_ERR_SEAL, d);
    }
  }
  logf_be(be, "trt: SEALED (W^X: code pages now RX, no RWX ever)");

  return TRT_OK;
}

extern "C" void trt_register_image_unwind(const trt_backend* be, trt_image* img) {
  if (img->is_pe32) {
    logf_be(be, "trt: PE32: no .pdata unwind (SEH is the FS:0 chain; Phase 2 owns it)");
    return;
  }
  if (!img->pdata || !img->pdata_count || img->unwind_registered) return;
  if (!be->register_unwind) {
    logf_be(be, "trt: NOTE .pdata present but backend cannot register unwind "
                 "(exceptions in guest code will be fatal)");
    return;
  }
  const int rc = be->register_unwind(img->base, img->pdata, img->pdata_count);
  img->unwind_registered = rc == 0;
  char line[128];
  snprintf(line, sizeof(line),
           "trt: unwind .pdata registered funcs=%u rc=%d (RtlAddFunctionTable)",
           img->pdata_count, rc);
  logf_be(be, line);
}

extern "C" int trt_seal_image(const trt_backend* be, trt_image* img) {
  const int rc = trt_protect_image(be, img);
  if (rc == TRT_OK) trt_register_image_unwind(be, img);
  return rc;
}

extern "C" void trt_unmap(const trt_backend* be, trt_image* img) {
  if (!be || !img) return;
  if (release_image_mapping(be, img)) free(img);
}

// ---------------------------------------------------------------------------
// Boot audit: parse import + delay-import tables IN FILE SPACE and push
// every module!symbol through the REAL resolver. No mapping, no execution,
// the file bytes are never modified. This is the offline gate for real
// games: it converts "should boot" into a measured, named list.
// ---------------------------------------------------------------------------
namespace {
// file-space RVA -> file offset (headers only; no allocation)
struct file_view {
  const u8* file;
  size_t size;
  u64 sec_off;   // file offset of section headers
  u32 nsec;
};

bool fv_rva2off(const file_view& fv, u64 rva, u64* out_off) {
  for (u32 s = 0; s < fv.nsec; ++s) {
    const u8* sh = fv.file + fv.sec_off + (size_t)s * 40;
    const u32 vsize = rd32(sh + 8);
    const u32 vaddr = rd32(sh + 12);
    const u32 rawsz = rd32(sh + 16);
    const u32 raw = rd32(sh + 20);
    if (vaddr <= rva && rva < vaddr + (vsize ? vsize : rawsz)) {
      if (rva - vaddr >= rawsz && rawsz) return false;  // in virtual padding
      *out_off = raw + (rva - vaddr);
      return *out_off < fv.size;
    }
  }
  return false;
}
}  // namespace

using ::trt_resolve_module;

// Width-parameterized audit core: is_pe32 selects 4-byte thunks (ordinal
// flag bit 31) and the PE32 header layout; otherwise 8-byte thunks
// (ordinal flag bit 63) and PE64. The resolver is width-independent:
// bindability of a module!symbol does not depend on the caller's width.
// The audit allocates NO trap addresses (it is side-effect-free file
// inspection; traps are allocated at map time).
static int audit_imports_impl(const u8* file, size_t file_size,
                              std::vector<std::string>* missing, int is_pe32) {
  const trt_dos_header* dos = (const trt_dos_header*)file;
  const u64 nt_off = dos->e_lfanew;
  // Machine/magic were validated by the dispatcher; the optional header
  // starts at nt_off + 24 in both widths. SizeOfImage is at optional + 56
  // in both; ImageBase is at +28 (PE32, u32) vs +24 (PE64, u64).
  const u8* opt = file + nt_off + 24;
  const u16 magic = is_pe32 ? TRT_PE_OPT32_MAGIC : TRT_PE_OPT64_MAGIC;
  const u32 nsec = rd16(file + nt_off + 6);  // number_of_sections
  if (nsec == 0 || nsec > 96) return TRT_ERR_NO_SECTIONS;
  const u64 size_of_image = rd32(opt + 56);
  const u64 preferred = is_pe32 ? rd32(opt + 28) : rd64(opt + 24);
  const trt_data_directory* dirs = trt_pe_directories(opt, magic);
  // Managed (.NET) assemblies never reach import bind: the CLR header is
  // the verdict.
  const u32 num_dirs = is_pe32 ? rd32(opt + 92) : rd32(opt + 108);
  if (num_dirs > TRT_PE_DIR_COM_DESCRIPTOR &&
      dirs[TRT_PE_DIR_COM_DESCRIPTOR].virtual_address != 0)
    return TRT_ERR_MANAGED;
  const u64 sec_off =
      nt_off + 24 + rd16(file + nt_off + 20);  // size_of_optional_header
  file_view fv{file, file_size, sec_off, nsec};

  // the real resolver — identical to trt_map_pe's import bind
  trt_resolver rs;
  trt_resolver_default(&rs);

  u64 total = 0, resolved = 0;
  char line[256];

  // ---- regular imports (these are hard: the loader fails the map) ----
  const u64 imp_va = dirs[TRT_PE_DIR_IMPORT].virtual_address;
  const u64 imp_sz = dirs[TRT_PE_DIR_IMPORT].size;
  if (imp_va && imp_sz) {
    for (u64 d = 0; d + sizeof(trt_import_descriptor) <= imp_sz;
         d += sizeof(trt_import_descriptor)) {
      u64 doff;
      if (!fv_rva2off(fv, imp_va + d, &doff)) break;
      const trt_import_descriptor desc = [&] {
        trt_import_descriptor v;
        memcpy(&v, file + doff, sizeof(v));
        return v;
      }();
      if (!desc.first_thunk && !desc.name) break;
      u64 name_off;
      if (!fv_rva2off(fv, desc.name, &name_off)) {
        missing->push_back("<bad>DLL-name-unreadable");
        continue;
      }
      if (name_off >= file_size) break;
      const char* mod_name = (const char*)(file + name_off);
      if (strnlen(mod_name, 256) == 256) break;
      const u32 ilt_rva = desc.original_first_thunk ? desc.original_first_thunk
                                                    : desc.first_thunk;
      const u64 stride = is_pe32 ? 4 : 8;
      for (u64 t = 0;; t += stride) {
        u64 toff;
        if (!fv_rva2off(fv, ilt_rva + t, &toff)) break;
        if (toff + stride > file_size) break;
        const u64 thunk = is_pe32 ? rd32(file + toff) : rd64(file + toff);
        if (thunk == 0) break;
        const char* sym_name = nullptr;
        u16 ordinal = 0;
        if (is_pe32 ? (thunk & 0x80000000u) : (thunk >> 63)) {
          ordinal = (u16)(thunk & 0xFFFF);
        } else {
          u64 hoff;
          if (!fv_rva2off(fv, thunk & 0x7fffffffULL, &hoff) ||
              hoff + 2 >= file_size)
            break;
          sym_name = (const char*)(file + hoff + 2);
          if (strnlen(sym_name, 256) == 256) break;
        }
        ++total;
        // resolve WITHOUT a system loader (the console g_system_load is
        // set at runtime; offline we audit bridges + module defaults)
        void* fn = trt_resolve_module(nullptr, mod_name, sym_name, ordinal);
        if (fn) {
          ++resolved;
        } else {
          snprintf(line, sizeof(line), "%s!%s", mod_name,
                   sym_name ? sym_name : "#ordinal");
          missing->push_back(line);
        }
      }
    }
  }

  // ---- delay imports (soft: the loader stubs these fail-visibly) ----
  const u64 dd_va = dirs[TRT_PE_DIR_DELAY_IMPORT].virtual_address;
  const u64 dd_sz = dirs[TRT_PE_DIR_DELAY_IMPORT].size;
  if (dd_va && dd_sz) {
    u64 delay_missing = 0;
    for (u64 d = 0; d + sizeof(trt_delayload_descriptor) <= (dd_sz ? dd_sz : 4096);
         d += sizeof(trt_delayload_descriptor)) {
      u64 doff;
      if (!fv_rva2off(fv, dd_va + d, &doff)) break;
      if (doff + sizeof(trt_delayload_descriptor) > file_size) break;
      trt_delayload_descriptor dd;
      memcpy(&dd, file + doff, sizeof(dd));
      if (!dd.name_rva && !dd.iat_rva) break;
      const int rva_based = (dd.attributes & 1u) != 0;
      const u64 name_rva = rva_based ? dd.name_rva
                                     : (u64)dd.name_rva - preferred;
      const u64 int_rva = rva_based ? dd.int_rva
                                    : (u64)dd.int_rva - preferred;
      u64 name_off;
      if (name_rva >= size_of_image ||
          !fv_rva2off(fv, name_rva, &name_off))
        break;
      const char* mod_name = (const char*)(file + name_off);
      if (strnlen(mod_name, 256) == 256) break;
      const u64 stride = is_pe32 ? 4 : 8;
      for (u64 t = 0;; t += stride) {
        u64 toff;
        if (!fv_rva2off(fv, int_rva + t, &toff)) break;
        if (toff + stride > file_size) break;
        const u64 thunk = is_pe32 ? rd32(file + toff) : rd64(file + toff);
        if (thunk == 0) break;
        const char* sym_name = nullptr;
        u16 ordinal = 0;
        if (is_pe32 ? (thunk & 0x80000000u) : (thunk >> 63)) {
          ordinal = (u16)(thunk & 0xFFFF);
        } else {
          u64 hoff;
          if (!fv_rva2off(fv, thunk & 0x7fffffffULL, &hoff) ||
              hoff + 2 >= file_size)
            break;
          sym_name = (const char*)(file + hoff + 2);
          if (strnlen(sym_name, 256) == 256) break;
        }
        ++total;
        // delay imports get fail-visible stubs at load: never a boot blocker
        if (trt_resolve_module(nullptr, mod_name, sym_name, ordinal))
          ++resolved;
        else
          ++delay_missing;
      }
    }
    if (delay_missing) {
      snprintf(line, sizeof(line),
               "(delay imports unresolved: %llu — stubbed fail-visible at "
               "load, not boot-blocking)",
               (unsigned long long)delay_missing);
      missing->push_back(line);
    }
  }

  snprintf(line, sizeof(line), "audit%s: %llu/%llu imports resolve",
           is_pe32 ? " (PE32)" : "",
           (unsigned long long)resolved, (unsigned long long)total);
  trt_core_log(line);
  return TRT_OK;
}

extern "C" int trt_audit_imports(const u8* file, size_t file_size,
                                  void* missing_out) {
  if (!file || file_size < sizeof(trt_dos_header) || !missing_out)
    return TRT_ERR_BAD_ARGS;
  std::vector<std::string>* missing = (std::vector<std::string>*)missing_out;
  missing->clear();

  const trt_dos_header* dos = (const trt_dos_header*)file;
  if (rd16(file) != 0x5A4D) return TRT_ERR_BAD_DOS;
  const u64 nt_off = dos->e_lfanew;
  if (nt_off + sizeof(trt_nt_headers64) > file_size) return TRT_ERR_BAD_DOS;
  const trt_nt_headers64* nt = (const trt_nt_headers64*)(file + nt_off);
  if (rd32((const u8*)&nt->signature) != 0x00004550) return TRT_ERR_BAD_PE;
  const u16 machine = rd16((const u8*)&nt->file_header.machine);
  const u16 magic = rd16((const u8*)&nt->optional_header.magic);
  if (machine == TRT_PE_MACHINE_X64 && magic == TRT_PE_OPT64_MAGIC)
    return audit_imports_impl(file, file_size, missing, 0);
  if (machine == TRT_PE_MACHINE_I386 && magic == TRT_PE_OPT32_MAGIC)
    return audit_imports_impl(file, file_size, missing, 1);
  return TRT_ERR_NOT_PE64;
}

// ---------------------------------------------------------------------------
// Universal engine: import-surface enumeration (Phase 2)
// ---------------------------------------------------------------------------
// Reads a PE file from disk and fills a bounded trt_universal_profile with
// one entry per importable symbol (direct + delay-load). Module/symbol names
// are lower-cased; entries are sorted by module, symbol, ordinal. Read-only:
// no mapping, no execution, the file bytes are never modified. This is the
// "pull APIs" feed for the universal engine / PC-to-Xbox translator.
// ---------------------------------------------------------------------------
extern "C" int trt_pe_enumerate_imports(const char* path,
                                        trt_universal_profile* up,
                                        uint32_t up_cap) {
  if (!path || !path[0] || !up || up_cap == 0) return -1;
  memset(up, 0, sizeof(*up));

  std::ifstream f(path, std::ios::binary);
  if (!f) return -1;
  std::vector<u8> buf((std::istreambuf_iterator<char>(f)),
                      std::istreambuf_iterator<char>());
  if (buf.size() < sizeof(trt_dos_header)) return -1;
  const u8* file = buf.data();
  const size_t file_size = buf.size();

  const trt_dos_header* dos = (const trt_dos_header*)file;
  if (rd16(file) != 0x5A4D) return -1;
  const size_t nt = (size_t)dos->e_lfanew;
  if (nt + 4 + sizeof(trt_file_header) > file_size) return -1;
  const trt_nt_headers64* nt64 = (const trt_nt_headers64*)(file + nt);
  if (rd32((const u8*)&nt64->signature) != 0x00004550) return -1;
  const u16 machine = rd16((const u8*)&nt64->file_header.machine);
  const u16 magic = rd16(file + nt + 24);
  if (machine != TRT_PE_MACHINE_X64 || magic != TRT_PE_OPT64_MAGIC)
    return -1;  // PE32 support joins in Phase 3
  const u32 nsec = rd16(file + nt + 6);
  if (nsec == 0 || nsec > 96) return -1;
  const u8* opt = file + nt + 24;
  const u64 preferred = rd64(opt + 24);
  const u32 size_of_image = rd32(opt + 56);
  const trt_data_directory* dirs = trt_pe_directories(opt, magic);
  const u32 num_dirs = rd32(opt + 108);

  const u64 sec_off = nt + 24 + rd16(file + nt + 20);
  file_view fv{file, file_size, sec_off, nsec};

  up->machine = machine;
  up->is_managed =
      (num_dirs > TRT_PE_DIR_COM_DESCRIPTOR &&
       dirs[TRT_PE_DIR_COM_DESCRIPTOR].virtual_address != 0);

  auto ub_lower = [](char c) -> char {
    return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
  };
  auto ub_copy = [&](char* dst, uint32_t cap, const char* src) {
    const size_t n = std::min((size_t)(cap - 1), strnlen(src, 255));
    for (size_t i = 0; i < n; ++i) dst[i] = ub_lower(src[i]);
    dst[n] = '\0';
    return n;
  };

  std::string cur_mod;
  auto add_imp = [&](const char* sym, uint16_t ord, size_t sym_off) {
    if (up->import_count >= up_cap) return;
    trt_universal_import* imp = &up->imports[up->import_count];
    memset(imp, 0, sizeof(*imp));
    if (sym) {
      const size_t sl = ub_copy(imp->symbol, sizeof(imp->symbol), sym);
      ub_copy(imp->module, sizeof(imp->module), cur_mod.c_str());
      imp->symbol_offset = (sym_off >= file_size) ? 0 : (uint32_t)sym_off;
      imp->name_len = (uint32_t)sl;
    } else {
      ub_copy(imp->module, sizeof(imp->module), cur_mod.c_str());
      imp->name_len = (uint32_t)strnlen(imp->module, sizeof(imp->module));
      imp->ordinal = ord;
    }
    up->import_count++;
  };

  // Walk an INT thunk stream at RVA `tbase`; one entry per symbol; stops at
  // the terminator (0) or on any read failure.
  auto walk_thunks = [&](u64 tbase) {
    for (u64 t = 0;; t += 8) {
      u64 toff;
      if (!fv_rva2off(fv, tbase + t, &toff)) break;
      if (toff + 8 > file_size) break;
      const u64 thunk = rd64(file + toff);
      if (thunk == 0) break;
      if (thunk & 0x8000000000000000ULL) {
        add_imp(nullptr, (uint16_t)(thunk & 0xFFFFULL), 0);
      } else {
        u64 hoff;
        if (!fv_rva2off(fv, thunk & 0x7fffffffffffULL, &hoff) ||
            hoff + 2 >= file_size)
          break;
        add_imp((const char*)(file + hoff + 2), 0, hoff + 2);
      }
    }
  };

  // ---- direct imports (IMAGE_DIRECTORY_ENTRY_IMPORT = 1) ----
  const u32 imp_rva = dirs[TRT_PE_DIR_IMPORT].virtual_address;
  const u64 imp_sz = dirs[TRT_PE_DIR_IMPORT].size;
  for (u64 d = 0; d + sizeof(trt_import_descriptor) <= imp_sz;
       d += sizeof(trt_import_descriptor)) {
    u64 doff;
    if (!fv_rva2off(fv, imp_rva + d, &doff)) break;
    const trt_import_descriptor* desc =
        (const trt_import_descriptor*)(file + doff);
    if (!desc->name && !desc->original_first_thunk && !desc->first_thunk) break;
    u64 name_off;
    if (!fv_rva2off(fv, desc->name, &name_off) || name_off >= file_size)
      continue;
    char mod[256] = {0};
    const size_t cap = std::min((size_t)255, file_size - name_off);
    size_t n = 0;
    while (n < cap && file[name_off + n] != '\0') {
      mod[n] = (char)file[name_off + n];
      ++n;
    }
    mod[n] = '\0';
    if (!mod[0]) continue;
    cur_mod = mod;
    const u32 ilt_rva =
        desc->original_first_thunk ? desc->original_first_thunk
                                   : desc->first_thunk;
    if (ilt_rva) walk_thunks(ilt_rva);
  }

  // ---- delay imports (IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT = 13) ----
  const u32 dl_rva = dirs[TRT_PE_DIR_DELAY_IMPORT].virtual_address;
  const u64 dl_sz = dirs[TRT_PE_DIR_DELAY_IMPORT].size;
  for (u64 d = 0; d + sizeof(trt_delayload_descriptor) <= dl_sz;
       d += sizeof(trt_delayload_descriptor)) {
    u64 doff;
    if (!fv_rva2off(fv, dl_rva + d, &doff)) break;
    const trt_delayload_descriptor* dd =
        (const trt_delayload_descriptor*)(file + doff);
    if (!dd->name_rva && !dd->iat_rva && !dd->int_rva) break;
    if (!(dd->attributes & 1u) || !dd->name_rva) continue;  // RVA-based only
    const bool rva_based = (dd->attributes & 1u) != 0;
    const u64 name_rva = rva_based ? dd->name_rva : dd->name_rva - preferred;
    if (name_rva >= size_of_image) break;
    u64 name_off;
    if (!fv_rva2off(fv, name_rva, &name_off) || name_off >= file_size) break;
    char mod[256] = {0};
    const size_t cap = std::min((size_t)255, file_size - name_off);
    size_t n = 0;
    while (n < cap && file[name_off + n] != '\0') {
      mod[n] = (char)file[name_off + n];
      ++n;
    }
    mod[n] = '\0';
    if (!mod[0]) continue;
    cur_mod = mod;
    const u64 int_rva = rva_based ? dd->int_rva : dd->int_rva - preferred;
    if (int_rva) walk_thunks(int_rva);
  }

  std::sort(up->imports, up->imports + up->import_count,
            [](const trt_universal_import& a, const trt_universal_import& b) {
              const int c = strcmp(a.module, b.module);
              if (c) return c < 0;
              const int cs = strcmp(a.symbol, b.symbol);
              if (cs) return cs < 0;
              return a.ordinal < b.ordinal;
            });
  return (int)up->import_count;
}

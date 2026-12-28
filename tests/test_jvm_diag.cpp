#include "../src/trt/trt.h"
#include "../src/trt/images.h"
#include "../src/trt/thunk.h"

#include <atomic>
#include <mutex>
#include <stdio.h>
#include <string.h>
#include <string>
#include <sys/mman.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

constexpr const char* kCrtHeap = "api-ms-win-crt-heap-l1-1-0.dll";
constexpr size_t kFakeSlotCount = 256;

struct FakeSlot {
  alignas(16) u8 bytes[64];
  bool used;
};

FakeSlot g_slots[kFakeSlotCount];
std::mutex g_fake_mu;
void* g_last_freed = nullptr;
std::atomic<bool> g_fail_realloc{false};
std::atomic<bool> g_same_realloc{false};
std::atomic<bool> g_free_saw_freed{false};
std::atomic<bool> g_realloc_saw_reallocating{false};
std::atomic<unsigned> g_malloc_calls{0};
std::atomic<unsigned> g_free_calls{0};
std::atomic<unsigned> g_realloc_calls{0};
std::atomic<int> g_abort_dump_result{0};

int failures = 0;
std::string g_captured_log;

void capture_log(const char* line);

#define CHECK(cond, msg)                                               \
  do {                                                                 \
    if (cond) {                                                        \
      printf("  PASS %s\n", msg);                                     \
    } else {                                                           \
      printf("  FAIL %s\n", msg);                                     \
      ++failures;                                                      \
    }                                                                  \
  } while (0)

void put64(void* ptr, u64 value) {
  memcpy(ptr, &value, sizeof(value));
}

FakeSlot* fake_slot(const void* ptr) {
  const uintptr_t value = (uintptr_t)ptr;
  for (size_t i = 0; i < kFakeSlotCount; ++i) {
    const uintptr_t begin = (uintptr_t)g_slots[i].bytes;
    if (value >= begin && value < begin + sizeof(g_slots[i].bytes))
      return &g_slots[i];
  }
  return nullptr;
}

void* fake_allocate_locked(size_t size) {
  if (size > sizeof(g_slots[0].bytes)) return nullptr;
  if (g_last_freed) {
    FakeSlot* slot = fake_slot(g_last_freed);
    if (slot && !slot->used) {
      slot->used = true;
      g_last_freed = nullptr;
      return slot->bytes;
    }
  }
  for (size_t i = 0; i < kFakeSlotCount; ++i) {
    if (g_slots[i].used) continue;
    g_slots[i].used = true;
    return g_slots[i].bytes;
  }
  return nullptr;
}

void* TRT_GUEST_ABI fake_malloc(size_t size) {
  g_malloc_calls.fetch_add(1, std::memory_order_relaxed);
  if (size == 0x5f8) {
    g_captured_log.clear();
    g_abort_dump_result.store(
        trt_jvm_diag_dump_abort(trt_GetCurrentThreadId(), capture_log),
        std::memory_order_relaxed);
  }
  std::lock_guard<std::mutex> lock(g_fake_mu);
  return fake_allocate_locked(size);
}

void TRT_GUEST_ABI fake_free(void* ptr) {
  g_free_calls.fetch_add(1, std::memory_order_relaxed);
  char state[1024];
  const int tracked = trt_jvm_diag_format_allocation(ptr, state, sizeof(state));
  if (tracked == 1 && strstr(state, "state=FREED"))
    g_free_saw_freed.store(true, std::memory_order_relaxed);
  std::lock_guard<std::mutex> lock(g_fake_mu);
  FakeSlot* slot = fake_slot(ptr);
  if (slot) slot->used = false;
  g_last_freed = ptr;
}

void* TRT_GUEST_ABI fake_realloc(void* ptr, size_t size) {
  g_realloc_calls.fetch_add(1, std::memory_order_relaxed);
  if (g_fail_realloc.load(std::memory_order_relaxed)) return nullptr;
  if (size == 0) {
    std::lock_guard<std::mutex> lock(g_fake_mu);
    FakeSlot* old = fake_slot(ptr);
    if (old) old->used = false;
    g_last_freed = ptr;
    return nullptr;
  }
  char state[1024];
  const int tracked = trt_jvm_diag_format_allocation(ptr, state, sizeof(state));
  if (tracked == 1 && strstr(state, "state=reallocating"))
    g_realloc_saw_reallocating.store(true, std::memory_order_relaxed);
  std::lock_guard<std::mutex> lock(g_fake_mu);
  if (g_same_realloc.load(std::memory_order_relaxed)) return ptr;
  void* replacement = fake_allocate_locked(size);
  if (!replacement) return nullptr;
  memcpy(replacement, ptr, size < 64 ? size : 64);
  FakeSlot* old = fake_slot(ptr);
  if (old) old->used = false;
  return replacement;
}

void fake_reset() {
  std::lock_guard<std::mutex> lock(g_fake_mu);
  memset(g_slots, 0, sizeof(g_slots));
  g_last_freed = nullptr;
  g_fail_realloc.store(false, std::memory_order_relaxed);
  g_same_realloc.store(false, std::memory_order_relaxed);
  g_free_saw_freed.store(false, std::memory_order_relaxed);
  g_realloc_saw_reallocating.store(false, std::memory_order_relaxed);
  g_malloc_calls.store(0, std::memory_order_relaxed);
  g_free_calls.store(0, std::memory_order_relaxed);
  g_realloc_calls.store(0, std::memory_order_relaxed);
  g_abort_dump_result.store(0, std::memory_order_relaxed);
}

trt_image make_image(u8* base = nullptr) {
  trt_image image;
  memset(&image, 0, sizeof(image));
  image.base = base;
  image.preferred_base = 0x180000000ull;
  image.size_of_image = 0xf2c000ull;
  image.entry_rva = 0xa7f800ull;
  return image;
}

struct Bindings {
  void* malloc_fn;
  void* realloc_fn;
  void* free_fn;
};

Bindings bind_crt(trt_image* image) {
  return {
      trt_jvm_diag_override(image, kCrtHeap, "malloc", (void*)&fake_malloc),
      trt_jvm_diag_override(image, kCrtHeap, "realloc", (void*)&fake_realloc),
      trt_jvm_diag_override(image, kCrtHeap, "free", (void*)&fake_free)};
}

using MallocFn = void* (TRT_GUEST_ABI *)(size_t);
using ReallocFn = void* (TRT_GUEST_ABI *)(void*, size_t);
using FreeFn = void (TRT_GUEST_ABI *)(void*);

void capture_log(const char* line) {
  g_captured_log += line;
  g_captured_log += '\n';
}

void test_tracker() {
  trt_jvm_diag_reset();
  trt_jvm_diag_set_quarantine(0);
  fake_reset();
  trt_image image = make_image();
  trt_image other = make_image();
  other.size_of_image ^= 0x1000;
  CHECK(trt_jvm_diag_override(&other, kCrtHeap, "malloc", (void*)&fake_malloc) ==
            (void*)&fake_malloc,
        "different JVM signature keeps original malloc");
  CHECK(trt_jvm_diag_override(&image, "other.dll", "malloc", (void*)&fake_malloc) ==
            (void*)&fake_malloc,
        "different import module keeps original malloc");
  Bindings bindings = bind_crt(&image);
  CHECK(bindings.malloc_fn != (void*)&fake_malloc &&
            bindings.realloc_fn != (void*)&fake_realloc &&
            bindings.free_fn != (void*)&fake_free,
        "signed JVM CRT imports receive diagnostic wrappers");

  MallocFn malloc_fn = (MallocFn)bindings.malloc_fn;
  ReallocFn realloc_fn = (ReallocFn)bindings.realloc_fn;
  FreeFn free_fn = (FreeFn)bindings.free_fn;
  char state[1024];
  void* tracked = malloc_fn(16);
  CHECK(tracked != nullptr, "wrapped malloc returns original allocation");
  CHECK(trt_jvm_diag_format_allocation(tracked, state, sizeof(state)) == 1 &&
            strstr(state, "state=allocated"),
        "16-byte allocation is tracked");
  void* sized = malloc_fn(32);
  CHECK(sized != nullptr &&
            trt_jvm_diag_format_allocation(sized, state, sizeof(state)) == 1 &&
            strstr(state, "size=32"),
        "allocation tracking records the requested size");

  free_fn(tracked);
  CHECK(g_free_saw_freed.load(std::memory_order_relaxed),
        "free state is recorded before entering original free");
  CHECK(trt_jvm_diag_format_allocation(tracked, state, sizeof(state)) == 1 &&
            strstr(state, "state=FREED"),
        "freed allocation retains free attribution");

  void* rollback = malloc_fn(16);
  char before[1024];
  char after[1024];
  trt_jvm_diag_format_allocation(rollback, before, sizeof(before));
  g_fail_realloc.store(true, std::memory_order_relaxed);
  CHECK(realloc_fn(rollback, 16) == nullptr,
        "failed original realloc returns null");
  trt_jvm_diag_format_allocation(rollback, after, sizeof(after));
  CHECK(strcmp(before, after) == 0,
        "failed realloc restores the complete allocation record");
  g_fail_realloc.store(false, std::memory_order_relaxed);

  void* zero = malloc_fn(16);
  CHECK(realloc_fn(zero, 0) == nullptr,
        "zero-size realloc returns null after the original free");
  CHECK(trt_jvm_diag_format_allocation(zero, state, sizeof(state)) == 1 &&
            strstr(state, "state=FREED"),
        "zero-size realloc records a free instead of rolling back");

  void* old = malloc_fn(16);
  g_realloc_saw_reallocating.store(false, std::memory_order_relaxed);
  void* moved = realloc_fn(old, 16);
  CHECK(moved != nullptr && moved != old,
        "moving realloc returns the original replacement");
  CHECK(g_realloc_saw_reallocating.load(std::memory_order_relaxed),
        "original realloc observes the transitional diagnostic state");
  CHECK(trt_jvm_diag_format_allocation(old, state, sizeof(state)) == 1 &&
            strstr(state, "state=FREED"),
        "moving realloc records the old address as freed");
  CHECK(trt_jvm_diag_format_allocation(moved, state, sizeof(state)) == 1 &&
            strstr(state, "state=allocated"),
        "moving realloc tracks the replacement address");

  g_same_realloc.store(true, std::memory_order_relaxed);
  void* same = malloc_fn(16);
  CHECK(realloc_fn(same, 32) == same,
        "same-address realloc returns the original pointer");
  CHECK(trt_jvm_diag_format_allocation(same, state, sizeof(state)) == 0,
        "same-address realloc outside 16 bytes stops tracking");
  g_same_realloc.store(false, std::memory_order_relaxed);

  free_fn(moved);
  void* reused = malloc_fn(16);
  CHECK(reused == moved,
        "fake CRT reuses the most recently freed address");
  CHECK(trt_jvm_diag_format_allocation(reused, state, sizeof(state)) == 1 &&
            strstr(state, "state=allocated") && strstr(state, "free_seq="),
        "pointer reuse starts a new allocated generation");

  trt_image concurrent_image = make_image();
  Bindings concurrent = bind_crt(&concurrent_image);
  MallocFn concurrent_malloc = (MallocFn)concurrent.malloc_fn;
  FreeFn concurrent_free = (FreeFn)concurrent.free_fn;
  std::vector<std::thread> threads;
  for (unsigned thread = 0; thread < 4; ++thread) {
    threads.emplace_back([concurrent_malloc, concurrent_free]() {
      std::vector<void*> allocations;
      for (unsigned i = 0; i < 32; ++i) {
        void* ptr = concurrent_malloc(16);
        if (ptr) allocations.push_back(ptr);
      }
      for (void* ptr : allocations) concurrent_free(ptr);
    });
  }
  for (std::thread& thread : threads) thread.join();
  CHECK(trt_jvm_diag_overflow_count() == 0,
        "concurrent tracking stays within the fixed table");
  CHECK(g_malloc_calls.load(std::memory_order_relaxed) >= 128 &&
            g_free_calls.load(std::memory_order_relaxed) >= 128,
        "concurrent wrappers preserve every original call");

  trt_image next_image = make_image();
  bind_crt(&next_image);
  CHECK(trt_jvm_diag_format_allocation(reused, state, sizeof(state)) == 0,
        "a new JVM image resets stale allocation history");
}

void test_quarantine() {
  trt_jvm_diag_reset();
  trt_jvm_diag_set_quarantine(1);
  fake_reset();
  trt_image image = make_image();
  Bindings bindings = bind_crt(&image);
  MallocFn malloc_fn = (MallocFn)bindings.malloc_fn;
  FreeFn free_fn = (FreeFn)bindings.free_fn;
  const unsigned frees_before =
      g_free_calls.load(std::memory_order_relaxed);
  char state[1024];
  void* block = malloc_fn(16);
  CHECK(block != nullptr, "quarantine test allocates through the wrapper");
  put64(block, 0x1122334455667788ull);
  free_fn(block);
  CHECK(g_free_calls.load(std::memory_order_relaxed) == frees_before,
        "quarantined free does not reach the original free");
  CHECK(trt_jvm_diag_format_allocation(block, state, sizeof(state)) == 1 &&
            strstr(state, "state=FREED"),
        "quarantined block retains free attribution");
  CHECK(trt_jvm_diag_quarantine_scan() == 0,
        "untouched quarantined block reports no write");
  put64(block, 9);
  CHECK(trt_jvm_diag_quarantine_scan() == 1,
        "quarantine scan detects the after-free write");
  CHECK(trt_jvm_diag_quarantine_scan() == 0,
        "canary update silences repeated identical writes");
  void* foreign = fake_malloc(16);
  const unsigned foreign_frees =
      g_free_calls.load(std::memory_order_relaxed);
  free_fn(foreign);
  CHECK(g_free_calls.load(std::memory_order_relaxed) == foreign_frees + 1,
        "foreign free passes through without quarantine");
  free_fn(block);
  CHECK(g_free_calls.load(std::memory_order_relaxed) == foreign_frees + 1,
        "double free of a quarantined pointer is detected and held");
  trt_jvm_diag_set_quarantine(0);
}

void test_malloc_abort() {
  trt_jvm_diag_reset();
  fake_reset();
  trt_image image = make_image();
  Bindings bindings = bind_crt(&image);
  MallocFn malloc_fn = (MallocFn)bindings.malloc_fn;
  g_captured_log.clear();
  void* result = malloc_fn(0x5f8);
  CHECK(result == nullptr && g_malloc_calls.load(std::memory_order_relaxed) == 1,
        "abort probe preserves the original null malloc result and call count");
  CHECK(g_abort_dump_result.load(std::memory_order_relaxed) == 1,
        "original malloc observes its in-flight diagnostic entry");
  CHECK(g_captured_log.find("jvm-diag: malloc-abort state=inflight") !=
            std::string::npos &&
            g_captured_log.find("seq=1") != std::string::npos &&
            g_captured_log.find("size=1528") != std::string::npos,
        "abort dump records sequence and requested size");
  char tid_field[64];
  snprintf(tid_field, sizeof(tid_field), "tid=%u", trt_GetCurrentThreadId());
  CHECK(g_captured_log.find(tid_field) != std::string::npos &&
            g_captured_log.find("caller=0x") != std::string::npos &&
            g_captured_log.find("frames=") != std::string::npos &&
            g_captured_log.find("stack=0x") != std::string::npos &&
            g_captured_log.find("bytes=") != std::string::npos &&
            g_captured_log.find("candidates=") != std::string::npos &&
            g_captured_log.find("overflow=0") != std::string::npos,
        "abort dump records tid caller frames stack metadata and overflow");
  g_captured_log.clear();
  CHECK(trt_jvm_diag_dump_abort(trt_GetCurrentThreadId(), capture_log) == 0 &&
            g_captured_log.empty(),
        "returning from original malloc deletes the in-flight entry");
  trt_jvm_diag_reset();
}

void test_stack_capture() {
  trt_jvm_diag_reset();
  const size_t image_size = 0xf2c000;
  u8* base = (u8*)mmap(nullptr, image_size, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  CHECK(base != MAP_FAILED, "stack-capture JVM mapping succeeds");
  if (base == MAP_FAILED) return;
  memset(base, 0, image_size);
  trt_image image = make_image(base);
  bind_crt(&image);

  const u64 indirect_pc = (u64)(uintptr_t)(base + 0x1006);
  const u64 direct_pc = (u64)(uintptr_t)(base + 0x2005);
  const u64 register_pc = (u64)(uintptr_t)(base + 0x3003);
  const u64 rex_pc = (u64)(uintptr_t)(base + 0x4004);
  const u64 invalid_pc = (u64)(uintptr_t)(base + 0x5000);
  const u64 caller = (u64)(uintptr_t)(base + 0x6006);
  const u8 indirect_call[6] = {0xff, 0x15, 0, 0, 0, 0};
  const u8 direct_call[5] = {0xe8, 0, 0, 0, 0};
  const u8 register_call[3] = {0xff, 0x50, 0x00};
  const u8 rex_call[4] = {0x48, 0xff, 0x50, 0x00};
  const u8 not_call[8] = {0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90};
  memcpy(base + 0x1000, indirect_call, sizeof(indirect_call));
  memcpy(base + 0x2000, direct_call, sizeof(direct_call));
  memcpy(base + 0x3000, register_call, sizeof(register_call));
  memcpy(base + 0x4000, rex_call, sizeof(rex_call));
  memcpy(base + 0x4ff8, not_call, sizeof(not_call));
  memcpy(base + 0x6000, indirect_call, sizeof(indirect_call));

  alignas(16) u64 stack[12] = {};
  stack[0] = caller;
  stack[1] = direct_pc;
  stack[2] = direct_pc;
  stack[3] = 9;
  stack[4] = invalid_pc;
  stack[5] = indirect_pc;
  stack[6] = register_pc;
  stack[7] = rex_pc;
  stack[8] = direct_pc;
  const u64 stack_begin = (u64)(uintptr_t)stack;
  const u64 stack_end = (u64)(uintptr_t)(stack + 12);
  trt_jvm_diag_stack_capture capture{};
  CHECK(trt_jvm_diag_capture_stack(stack_begin, stack_end, caller, &capture) == 4,
        "stack capture finds four validated call sites");
  CHECK(capture.frames[0] == direct_pc && capture.frames[1] == indirect_pc &&
            capture.frames[2] == register_pc && capture.frames[3] == rex_pc,
        "stack capture preserves order and removes duplicates");
  CHECK(capture.start == stack_begin && capture.bytes == 64 &&
            capture.candidates == 6,
        "stack capture records scanned bytes and image candidates");

  trt_jvm_diag_stack_capture short_capture{};
  CHECK(trt_jvm_diag_capture_stack(stack_begin, stack_begin + 16, caller,
                                   &short_capture) == 1 &&
            short_capture.frames[0] == direct_pc &&
            short_capture.bytes == 16 && short_capture.candidates == 1,
        "stack capture honors the supplied stack bound");
  trt_jvm_diag_stack_capture empty_capture{};
  CHECK(trt_jvm_diag_capture_stack(stack_begin, stack_begin, caller,
                                   &empty_capture) == 0 &&
            empty_capture.bytes == 0,
        "empty stack range captures no frames");
  alignas(16) u64 large_stack[600] = {};
  trt_jvm_diag_stack_capture bounded_capture{};
  CHECK(trt_jvm_diag_capture_stack((u64)(uintptr_t)large_stack,
                                   (u64)(uintptr_t)(large_stack + 600), caller,
                                   &bounded_capture) == 0 &&
            bounded_capture.bytes == 4096 && bounded_capture.candidates == 0,
        "stack capture enforces the absolute 4KiB scan bound");

  trt_jvm_diag_reset();
  trt_jvm_diag_stack_capture no_image{};
  CHECK(trt_jvm_diag_capture_stack(stack_begin, stack_end, caller, &no_image) == 0 &&
            no_image.candidates == 0,
        "stack capture is inert without a signed JVM image");
  munmap(base, image_size);
}

void test_bucket_dump() {
  trt_images_reset();
  trt_jvm_diag_reset();
  const size_t image_size = 0xf2c000;
  u8* base = (u8*)mmap(nullptr, image_size, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  CHECK(base != MAP_FAILED, "synthetic JVM image mapping succeeds");
  if (base == MAP_FAILED) return;
  memset(base, 0, image_size);
  trt_image image = make_image(base);
  trt_images_register_main(&image, "jvm.dll");
  const u8 instruction[4] = {0x48, 0x8b, 0x4b, 0x08};
  memcpy(base + 0x80c4a0, instruction, sizeof(instruction));

  alignas(16) u8 table[0x20] = {};
  alignas(16) u8 lookup[0x20] = {};
  alignas(16) u8 table_data[0x20] = {};
  alignas(16) u8 buckets[0x40] = {};
  struct Nodes {
    alignas(16) u8 before[16];
    alignas(16) u8 first[16];
    alignas(16) u8 previous[16];
    alignas(16) u8 after[32];
  } nodes = {};
  put64(table + 0x10, (u64)(uintptr_t)table_data);
  put64(table_data + 0x18, 7);
  put64(table_data, (u64)(uintptr_t)buckets);
  put64(lookup + 8, 3);
  put64(buckets + 3 * 8, (u64)(uintptr_t)nodes.first);
  put64(nodes.first, (u64)(uintptr_t)nodes.previous);
  put64(nodes.first + 8, 0x1111);
  put64(nodes.previous, 9);
  put64(nodes.previous + 8, 0x2222);

  const u64 pc = (u64)(uintptr_t)(base + 0x80c4a0);
  g_captured_log.clear();
  CHECK(trt_jvm_diag_dump_fault(pc + 1, 0, 9, 0x2222, 0, 0,
                                (u64)(uintptr_t)lookup,
                                (u64)(uintptr_t)table, capture_log) == 0 &&
            g_captured_log.empty(),
        "non-matching fault RVA does not walk memory");
  CHECK(trt_jvm_diag_dump_fault(pc, 0, 9, 0x2222, 0, 0,
                                (u64)(uintptr_t)lookup,
                                (u64)(uintptr_t)table, capture_log) == 1,
        "matching JVM fault triggers the bucket walk");
  CHECK(g_captured_log.find("node[0]") != std::string::npos &&
            g_captured_log.find("node[1]") != std::string::npos,
        "bucket walk records both nodes");
  CHECK(g_captured_log.find("previous_node=") != std::string::npos &&
            g_captured_log.find("next=9") != std::string::npos &&
            g_captured_log.find("value=2222") != std::string::npos,
        "bucket walk identifies the corrupted previous node");
  CHECK(g_captured_log.find("q0=0000000000000009") != std::string::npos,
        "previous-node dump includes the corrupt next pointer");

  const u8 dictionary_instruction[4] = {0x48, 0x8b, 0x48, 0x08};
  memcpy(base + 0x37e0e1, dictionary_instruction, sizeof(dictionary_instruction));
  alignas(16) u8 dictionary_bucket[8] = {};
  struct DictionaryNodes {
    alignas(16) u8 before[16];
    alignas(16) u8 first[16];
    alignas(16) u8 previous[16];
    alignas(16) u8 after[32];
  } dictionary_nodes = {};
  put64(dictionary_bucket, (u64)(uintptr_t)dictionary_nodes.first);
  put64(dictionary_nodes.first, (u64)(uintptr_t)dictionary_nodes.previous);
  put64(dictionary_nodes.first + 8, 0x1111);
  put64(dictionary_nodes.previous, 9);
  put64(dictionary_nodes.previous + 8, 0x3333);

  const u64 dictionary_pc = (u64)(uintptr_t)(base + 0x37e0e1);
  g_captured_log.clear();
  CHECK(trt_jvm_diag_dump_fault(dictionary_pc, 8, 0x4444, 0x3333,
                                (u64)(uintptr_t)dictionary_bucket,
                                (u64)(uintptr_t)table, 0, 0, capture_log) == 0 &&
            g_captured_log.empty(),
        "Dictionary fault requires the observed corrupt RAX value");
  CHECK(trt_jvm_diag_dump_fault(dictionary_pc, 9, 0x4444, 0x3333,
                                (u64)(uintptr_t)dictionary_bucket,
                                (u64)(uintptr_t)table, 0, 0, capture_log) == 1,
        "Dictionary fault walks the bucket supplied in RDX");
  CHECK(g_captured_log.find("Dictionary fault") != std::string::npos &&
            g_captured_log.find("bucket addr=") != std::string::npos &&
            g_captured_log.find("node[0]") != std::string::npos &&
            g_captured_log.find("node[1]") != std::string::npos,
        "Dictionary diagnostic records the bucket and both nodes");
  CHECK(g_captured_log.find("previous_node=") != std::string::npos &&
            g_captured_log.find("value_match=1") != std::string::npos &&
            g_captured_log.find("next=9") != std::string::npos &&
            g_captured_log.find("value=3333") != std::string::npos,
        "Dictionary diagnostic identifies the corrupted previous node");
  CHECK(g_captured_log.find("q0=0000000000000009") != std::string::npos,
        "Dictionary previous-node dump includes the corrupt next pointer");

  trt_images_reset();
  trt_jvm_diag_reset();
  munmap(base, image_size);
}

}

int main() {
  setvbuf(stdout, nullptr, _IONBF, 0);
  trt_jvm_diag_set_quarantine(0);
  test_tracker();
  test_quarantine();
  test_malloc_abort();
  test_stack_capture();
  test_bucket_dump();
  if (failures) {
    printf("RESULT: FAIL %d\n", failures);
    return 1;
  }
  printf("RESULT: ALL PASS\n");
  return 0;
}

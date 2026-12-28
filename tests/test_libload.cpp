// tiramisu/tests/test_libload.cpp
// Proof that a game can load the DLLs it ships:
//
//   1. the exe statically imports guestdll.dll - the runtime must find that
//      DLL in the game's own directory, map it, bind ITS imports, seal it
//      and run its DllMain BEFORE binding the exe's import
//   2. the exe calls the DLL's export across the image boundary
//   3. the DLL calls back into the host (its own import) - so imports
//      inside a guest DLL bind too
//   4. LoadLibraryW + GetProcAddress work at runtime
#include "../src/trt/trt.h"
#include "../src/trt/images.h"
#include "../src/trt/dynamic_api.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <mutex>
#include <string>
#include <thread>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

extern "C" {
int trt_bridge_register_kernel32(void);
int trt_bridge_register_user32(void);
int trt_bridge_register_winhttp(void);
}

// ---------------- mmap backend ----------------
namespace {

struct extent { void* base; size_t len; };
extent g_extents[32];
int g_extent_count = 0;

void* linux_alloc(size_t bytes, u64 preferred_base) {
#if defined(__SANITIZE_ADDRESS__) || (defined(__has_feature) && \
    defined(__clang__) && __has_feature(address_sanitizer))
  {  // ASan's shadow gap swallows the guests' usual preferred bases
     // (0x140000000 is INSIDE it): let the kernel pick; the loader relocates.
    const uintptr_t _b = (uintptr_t)(size_t)preferred_base;
    if (_b >= 0x00008fff7000ull && _b <= 0x02008fff6fffull) preferred_base = 0;
  }
#endif
  // Windows semantics: a fixed address that is already taken FAILS, it does
  // not overwrite what is there. Without this the loader would map the
  // guest DLL over the exe (both prefer 0x1A00000) and corrupt it.
  if (preferred_base) {
    const uintptr_t lo = (uintptr_t)preferred_base;
    const uintptr_t hi = lo + bytes;
    for (int i = 0; i < g_extent_count; ++i) {
      const uintptr_t a = (uintptr_t)g_extents[i].base;
      const uintptr_t b = a + g_extents[i].len;
      if (lo < b && a < hi) return nullptr;  // occupied
    }
  }
  void* p = mmap(preferred_base ? (void*)(uintptr_t)preferred_base : nullptr,
                 bytes, PROT_READ | PROT_WRITE,
                 preferred_base ? (MAP_FIXED_NOREPLACE | MAP_PRIVATE | MAP_ANONYMOUS)
                                : (MAP_PRIVATE | MAP_ANONYMOUS),
                 -1, 0);
  if (p == MAP_FAILED) return nullptr;
  if (g_extent_count < 32) {
    g_extents[g_extent_count].base = p;
    g_extents[g_extent_count].len = bytes;
    ++g_extent_count;
  }
  return p;
}

bool g_fail_protection = false;

int linux_protect(void* base, size_t bytes, unsigned prot) {
  if (g_fail_protection) return -1;
  int p = 0;
  if (prot & TRT_PROT_R) p |= PROT_READ;
  if (prot & TRT_PROT_W) p |= PROT_WRITE;
  if (prot & TRT_PROT_X) p |= PROT_EXEC;
  const size_t page = (size_t)sysconf(_SC_PAGESIZE);
  const uintptr_t b = (uintptr_t)base & ~(uintptr_t)(page - 1);
  const size_t len = ((uintptr_t)base + bytes - b + page - 1) & ~(uintptr_t)(page - 1);
  return mprotect((void*)b, len, p);
}

void linux_release(void* base, size_t bytes) {
  for (int i = 0; i < g_extent_count; ++i)
    if (g_extents[i].base == base) {
      munmap(base, g_extents[i].len);
      g_extents[i].base = nullptr;
      return;
    }
  (void)bytes;
}

char g_log[16384];
size_t g_log_len = 0;
std::mutex g_attach_mu;
std::condition_variable g_attach_cv;
bool g_attach_armed = false;
bool g_attach_waiting = false;
bool g_attach_release = false;

void linux_log(const char* line) {
  printf("  [trt] %s\n", line);
  if (strstr(line, "racer.dll entry call") && strstr(line, "reason=1")) {
    std::unique_lock<std::mutex> lock(g_attach_mu);
    if (g_attach_armed) {
      g_attach_waiting = true;
      g_attach_cv.notify_all();
      g_attach_cv.wait(lock, [] { return g_attach_release; });
    }
  }
  const size_t n = strlen(line);
  if (g_log_len + n + 2 < sizeof(g_log)) {
    memcpy(g_log + g_log_len, line, n);
    g_log_len += n;
    g_log[g_log_len++] = '\n';
    g_log[g_log_len] = 0;
  }
}

bool log_has(const char* needle) { return strstr(g_log, needle) != nullptr; }

// ---------------- the host, as the DLL sees it ----------------
// The DLL calls back into the host with the Win64 ABI, so the recorder is
// hand-written asm (a C function would use the host's SysV ABI).
// It records (rcx, rdx, return address) per call - the return address is
// the guest's call site, which tells us WHO called.
extern "C" u64 g_ring_n, g_ring_rcx[8], g_ring_rdx[8], g_ring_caller[8];
extern "C" u64 g_fake_calls;
extern "C" u64 fake_host_log_u32(void);
asm(
  ".text\n"
  ".globl fake_host_log_u32\n"
  "fake_host_log_u32:\n"
  "  incq g_fake_calls(%rip)\n"
  "  movq g_ring_n(%rip), %rax\n"
  "  cmpq $8, %rax\n"
  "  jae 1f\n"
  "  movq %rcx, g_ring_rcx(,%rax,8)\n"
  "  movq %rdx, g_ring_rdx(,%rax,8)\n"
  "  movq (%rsp), %rcx\n"          // return address = the guest call site
  "  movq %rcx, g_ring_caller(,%rax,8)\n"
  "  incq g_ring_n(%rip)\n"
  "1:\n"
  "  movq %rcx, %rax\n"            // return the tag like the real API would
  "  ret\n"
);
extern "C" u64 g_fake_calls = 0;
extern "C" u64 g_ring_n = 0;
extern "C" u64 g_ring_rcx[8] = {0};
extern "C" u64 g_ring_rdx[8] = {0};
extern "C" u64 g_ring_caller[8] = {0};

void* fake_system_load(const char* module, const char* symbol) {
  if (strcmp(module, "tiramisu_host.dll") == 0 &&
      strcmp(symbol, "TiramisuHostLogU32") == 0)
    return (void*)&fake_host_log_u32;
  return nullptr;
}

// ---- builtin bridges: the bridges are TRT_STDCALL = ms_abi (Win64) on the
// Linux test host, so the guest binds their addresses directly in the IAT
// (on the console both sides are Win64 and this is the exact same path) ----
extern "C" void* TRT_STDCALL trt_LoadLibraryW(const u16*);
extern "C" void* TRT_STDCALL trt_GetModuleHandleW(const u16*);
extern "C" int TRT_STDCALL trt_GetModuleHandleExW(u32, const u16*, void**);
extern "C" void* TRT_STDCALL trt_GetProcAddress(void*, const char*);
extern "C" void* TRT_STDCALL trt_GetProcessHeap(void);
extern "C" u32 TRT_STDCALL trt_GetLastError(void);
extern "C" u32 TRT_STDCALL trt_GetModuleFileNameW(void*, u16*, u32);

// NOTE: the arguments are read through MEMORY constraints and BEFORE %rsp
// is adjusted. With register constraints the compiler may pick a register
// that a later mov overwrites; and if %rsp moves first, the compiler's
// memory addresses become stale (the callee then gets garbage).
u64 win64_call(void* fn, u64 a, u64 b, u64 c) {
  u64 args[3] = {a, b, c};
  u64 ret;
  asm volatile(
    "movq %[a0], %%rcx\n"
    "movq %[a1], %%rdx\n"
    "movq %[a2], %%r8\n"
    "subq $48, %%rsp\n"
    "call *%[fn]\n"
    "addq $48, %%rsp\n"
    : "=a"(ret)
    : [a0] "m"(args[0]), [a1] "m"(args[1]), [a2] "m"(args[2]),
      [fn] "r"(fn)
    : "rcx", "rdx", "r8", "r9", "r10", "r11",
      "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "memory", "cc");
  return ret;
}

int failures = 0;
#define CHECK(cond, msg)                                             \
  do {                                                               \
    if (cond) printf("  PASS %s\n", msg);                            \
    else { printf("  FAIL %s\n", msg); ++failures; }                 \
  } while (0)

void loader_attach_detach_race(const std::string& source_dll) {
  char tmp_dir[] = "/tmp/trt_loader_race_XXXXXX";
  char* created = mkdtemp(tmp_dir);
  CHECK(created != nullptr, "created temp dir for loader attach/detach race");
  if (!created) return;
  const std::filesystem::path racer_path =
      std::filesystem::path(created) / "racer.dll";
  std::error_code ec;
  std::filesystem::copy_file(source_dll, racer_path,
                             std::filesystem::copy_options::overwrite_existing, ec);
  CHECK(!ec, "copied guest DLL for loader attach/detach race");
  if (ec) {
    rmdir(created);
    return;
  }

  g_ring_n = 0;
  g_fake_calls = 0;
  {
    std::lock_guard<std::mutex> lock(g_attach_mu);
    g_attach_armed = true;
    g_attach_waiting = false;
    g_attach_release = false;
  }
  std::atomic<trt_image*> raced{nullptr};
  std::atomic<bool> load_done{false};
  std::atomic<bool> notify_entered{false};
  std::atomic<bool> notify_done{false};
  std::thread loader([&] {
    raced.store(trt_load_pe(racer_path.c_str(), "racer.dll", 1),
                std::memory_order_release);
    load_done.store(true, std::memory_order_release);
  });

  bool attach_waiting = false;
  {
    std::unique_lock<std::mutex> lock(g_attach_mu);
    attach_waiting = g_attach_cv.wait_for(lock, std::chrono::seconds(5),
                                          [] { return g_attach_waiting; });
  }
  CHECK(attach_waiting, "loader reached the controlled PROCESS_ATTACH window");
  if (!attach_waiting) {
    {
      std::lock_guard<std::mutex> lock(g_attach_mu);
      g_attach_armed = false;
      g_attach_release = true;
    }
    g_attach_cv.notify_all();
    loader.join();
    std::filesystem::remove(racer_path, ec);
    rmdir(created);
    return;
  }

  std::thread notifier([&] {
    notify_entered.store(true, std::memory_order_release);
    trt_images_notify_thread(3);
    notify_done.store(true, std::memory_order_release);
  });
  while (!notify_entered.load(std::memory_order_acquire))
    std::this_thread::yield();
  std::this_thread::sleep_for(std::chrono::milliseconds(200));
  CHECK(!notify_done.load(std::memory_order_acquire),
        "THREAD_DETACH waits until PROCESS_ATTACH completes");
  {
    std::lock_guard<std::mutex> lock(g_attach_mu);
    g_attach_armed = false;
    g_attach_release = true;
  }
  g_attach_cv.notify_all();
  loader.join();
  notifier.join();

  trt_image* image = raced.load(std::memory_order_acquire);
  CHECK(load_done.load(std::memory_order_acquire) && image != nullptr,
        "controlled DLL load completed");
  int attach_index = -1;
  int detach_index = -1;
  if (image) {
    const u64 lo = (u64)(uintptr_t)image->base;
    const u64 hi = lo + image->size_of_image;
    for (u64 i = 0; i < g_ring_n && i < 8; ++i) {
      if (g_ring_caller[i] < lo || g_ring_caller[i] >= hi) continue;
      if (g_ring_rcx[i] == 0xD10u && g_ring_rdx[i] == 0x1111u)
        attach_index = (int)i;
      if (g_ring_rcx[i] == 0xD13u && g_ring_rdx[i] == 0x3333u)
        detach_index = (int)i;
    }
  }
  CHECK(attach_index >= 0, "racer DLL recorded PROCESS_ATTACH");
  CHECK(detach_index >= 0, "racer DLL received the waiting THREAD_DETACH");
  CHECK(attach_index >= 0 && detach_index > attach_index,
        "racer DLL notifications are ordered attach before detach");
  std::filesystem::remove(racer_path, ec);
  rmdir(created);
}

} // namespace

int main(int argc, char** argv) {
  if (argc < 3) {
    printf("usage: test_libload <guest.exe> <search_dir> [content_root]\n");
    return 2;
  }

  trt_backend be{&linux_alloc, &linux_protect, &linux_release, &linux_log,
                 nullptr};

  // the runtime knows where the game's own DLLs live
  trt_runtime_init(&be, argv[2]);
  if (argc > 3) trt_runtime_set_content_root(argv[3]);
  trt_bridge_boot(&be);
  trt_bridge_register_kernel32();
  trt_bridge_register_user32();
  trt_bridge_register_winhttp();
  trt_set_system_loader(&fake_system_load);

  // the kernel32 builtins the guest calls need Win64->SysV trampolines in
  // this harness (on the console both sides are Win64 and none are needed)
  {
    static const trt_named_fn k_test_k32[] = {
        {"GetProcessHeap", (void*)&trt_GetProcessHeap},
        {"LoadLibraryW", (void*)&trt_LoadLibraryW},
        {"GetProcAddress", (void*)&trt_GetProcAddress},
    };
    trt_module_register("kernel32.dll", TRT_ROUTE_BUILTIN, k_test_k32, 3);
  }

  printf("tiramisu guest DLL loading test\n");

  const std::string dll_path = std::string(argc > 3 ? argv[3] : argv[2]) + "/guestdll.dll";
  const u64 committed_before = trt_mem_budget_committed();
  g_fail_protection = true;
  CHECK(!trt_load_pe(dll_path.c_str(), "guestdll.dll", 1),
        "a failed code protection rejects the DLL");
  g_fail_protection = false;
  CHECK(!trt_images_find("guestdll.dll") &&
            trt_mem_budget_committed() == committed_before,
        "a failed seal leaves no loaded DLL or mapped memory charge");
  if (failures) return 1;

  // the exe goes through the same path the console host uses
  trt_image* img = trt_load_pe(argv[1], "guest_libload.exe", 0);
  CHECK(img != nullptr, "exe mapped (its DLL dependency loaded on demand)");
  if (!img) {
    printf("\nRESULT: FAILURES\n");
    return 1;
  }

  const u64 ret = win64_call(img->base + img->entry_rva, 0, 0, 0);
  printf("  guest returned 0x%llx\n", (unsigned long long)ret);
  for (unsigned i = 0; i < g_ring_n && i < 8; ++i)
    printf("  host call %u: tag=0x%llx value=0x%llx from 0x%llx\n", i,
           (unsigned long long)g_ring_rcx[i], (unsigned long long)g_ring_rdx[i],
           (unsigned long long)g_ring_caller[i]);
  // bits 0xF (static import, LoadLibrary, GetProcAddress, indirect call);
  // the raw dll_add sum (42) rides in the high byte per guest_libload.c.
  CHECK(ret == 0x6B002A0Full, "static cross-image import + LoadLibrary + GetProcAddress");

  CHECK(log_has("loading guest DLL guestdll.dll"),
        "runtime loaded the DLL the game ships");
  CHECK(log_has("guestdll.dll entry returned"),
        "the DLL's entry point (DllMain) ran");
  // the DllMain's call into the host must carry the arguments the DLL set:
  // tag 0xD10, value 0x1111 - and come from the DLL's own code
  bool dll_main_called_host = false;
  trt_image* dll = trt_images_find("guestdll.dll");
  const u64 dll_lo = dll ? (u64)(uintptr_t)dll->base : 0;
  const u64 dll_hi = dll ? dll_lo + dll->size_of_image : 0;
  for (unsigned i = 0; i < g_ring_n && i < 8; ++i)
    if (g_ring_rcx[i] == 0xD10u && g_ring_rdx[i] == 0x1111u &&
        g_ring_caller[i] >= dll_lo && g_ring_caller[i] < dll_hi)
      dll_main_called_host = true;
  CHECK(dll_main_called_host, "DllMain reached the host with the right arguments");
  CHECK(g_fake_calls >= 3, "cross-image calls landed (DllMain + 2 exports)");

  const void* kernel32 = trt_LoadLibraryW((const u16*)u"kernel32.dll");
  CHECK(kernel32, "bare system DLL name reaches the built-in provider");
  CHECK(trt_LoadLibraryW((const u16*)u"c:/WINDOWS/system32/kernel32") == kernel32,
        "explicit system directory still reaches the built-in provider");
  // KnownDLL semantics (run98, physps-win-build exit127): a qualified path
  // that resolves to no loadable guest file still reaches the built-in
  // provider for modules Tiramisu implements -- Windows loads KnownDLLs
  // (kernel32, winhttp, ...) from System32 regardless of the constructed
  // path, and UnityPlayer exits 127 when WINHTTP returns NULL. A guest
  // file that exists and maps still wins (checked below with guestdll).
  CHECK(trt_LoadLibraryW((const u16*)u"C:\\missing\\kernel32.dll") == kernel32,
        "missing explicit path reaches the KnownDLL built-in provider");
  CHECK(trt_LoadLibraryW((const u16*)u"missing\\kernel32.dll") == kernel32,
        "missing relative DLL path reaches the KnownDLL built-in provider");
  CHECK(trt_LoadLibraryW((const u16*)u"C:\\Windows\\System32\\\\kernel32.dll") ==
            kernel32,
        "double-separator System32 path normalizes to the system provider");
  {
    void* winhttp = trt_LoadLibraryW((const u16*)u"WINHTTP.dll");
    CHECK(winhttp && trt_GetProcAddress(winhttp, "WinHttpOpen"),
          "bare WINHTTP.dll reaches the winhttp bridge");
    CHECK(trt_LoadLibraryW((const u16*)u".\\WINHTTP.dll") == winhttp,
          "dot-relative WINHTTP.dll reaches the winhttp bridge");
    CHECK(trt_LoadLibraryW((const u16*)u"C:\\games\\physps\\WINHTTP.dll") ==
              winhttp,
          "qualified WINHTTP.dll path reaches the winhttp bridge");
    CHECK(trt_LoadLibraryW(
              (const u16*)u"C:\\Windows\\System32\\\\WINHTTP.dll") == winhttp,
          "double-separator System32 WINHTTP.dll reaches the bridge");
  }
  CHECK(!trt_LoadLibraryW((const u16*)u"C:\\missing\\notamodule.dll") &&
            trt_GetLastError() == 126,
        "unknown module still fails honestly with ERROR_MOD_NOT_FOUND");

  if (argc > 4) {
    trt_vfs_mount("z:", argv[3]);
    void* original = trt_images_handle(dll);
    const auto* qualified = (const u16*)u"Z:\\sub\\guestdll.dll";
    void* alternate = trt_LoadLibraryW(qualified);
    CHECK(alternate && alternate != original,
          "a qualified DLL load selects its file despite a loaded duplicate name");
    CHECK(trt_LoadLibraryW(qualified) == alternate &&
              trt_LoadLibraryW((const u16*)u"z:/SUB/guestdll") == alternate,
          "qualified aliases of the same path reuse the mapped module");
    CHECK(trt_LoadLibraryW((const u16*)u"guestdll.dll") == original,
          "a bare DLL name still selects the first loaded module");
    CHECK(trt_GetModuleHandleW(qualified) == alternate &&
              trt_GetModuleHandleW((const u16*)u"Z:\\guestdll.dll") == original,
          "path-qualified handle lookup selects the matching loaded module");
    void* queried = nullptr;
    CHECK(trt_GetModuleHandleExW(0, (const u16*)u"z:/SUB/guestdll", &queried) &&
              queried == alternate,
          "GetModuleHandleExW uses the same qualified identity");
    CHECK(!trt_GetModuleHandleW((const u16*)u"Z:\\absent\\guestdll.dll") &&
              trt_GetLastError() == 126,
          "an absent qualified DLL query fails even when its basename is loaded");
    CHECK(!trt_GetModuleHandleW((const u16*)u"Z:\\sub\\nested.dll") &&
              trt_GetLastError() == 126 && !trt_images_find("nested.dll"),
          "querying an existing unloaded DLL does not load it");
    CHECK(trt_GetModuleHandleW((const u16*)u"c:/Windows/system32/kernel32") == kernel32 &&
              !trt_GetModuleHandleW((const u16*)u"Z:\\sub\\kernel32.dll") &&
              trt_GetLastError() == 126,
          "qualified system handles are limited to the virtual system directory");
    if (alternate) {
      u16 actual[128] = {};
      const char16_t expected[] = u"Z:\\sub\\guestdll.dll";
      const u32 length = trt_GetModuleFileNameW(alternate, actual, 128);
      CHECK(length == sizeof(expected) / sizeof(expected[0]) - 1 &&
                memcmp(actual, expected, sizeof(expected)) == 0,
            "the alternate DLL handle reports its own mounted path");
    }

    trt_image* nested = trt_load_pe(argv[4], "nested.dll", 0);
    CHECK(nested != nullptr, "nested DLL mapped");
    if (nested) {
      u16 actual[128] = {};
      const char16_t expected[] = u"Z:\\sub\\nested.dll";
      const u32 length = trt_GetModuleFileNameW(trt_images_handle(nested), actual, 128);
      CHECK(length == sizeof(expected) / sizeof(expected[0]) - 1 &&
            memcmp(actual, expected, sizeof(expected)) == 0,
            "GetModuleFileNameW preserves the loaded DLL's subdirectory");
    }
    char path[128];
    trt_vfs_mount("x:", "/");
    trt_vfs_mount("y:", "/games/example/");
    CHECK(trt_vfs_host_to_guest("/games/example/sub/a.dll", path, sizeof(path)) == 0 &&
          strcmp(path, "Y:\\sub\\a.dll") == 0, "most specific mount wins");
    CHECK(trt_vfs_host_to_guest("/games/example2/a.dll", path, sizeof(path)) == 0 &&
          strcmp(path, "X:\\games\\example2\\a.dll") == 0,
          "a partial directory name does not shadow the root mount");
    CHECK(trt_vfs_host_to_guest("/games/example/sub/a.dll", path, 4) != 0,
          "short mounted-path buffer is rejected");

    // Play registers the main image separately from the DLL loader.
    trt_images_reset();
    trt_images_register_main_with_path(img, "guest_libload.exe", argv[1]);
    const void* main_handle = trt_images_handle(img);
    CHECK(trt_GetModuleHandleW(nullptr) == main_handle &&
              trt_GetModuleHandleW((const u16*)u"Z:\\bin\\guest_libload.exe") == main_handle,
          "the main executable is discoverable by null or its mounted path");
  }

  // Case-insensitive sibling DLL discovery + dynamic_api reset + invalid PE failure log
  {
    char tmp_dir[] = "/tmp/trt_unity_case_XXXXXX";
    char* created = mkdtemp(tmp_dir);
    CHECK(created != nullptr, "created temp dir for UnityPlayer case-insensitive lookup test");
    if (created) {
      char dll_path[512];
      snprintf(dll_path, sizeof(dll_path), "%s/unityplayer.dll", created);
      FILE* f = fopen(dll_path, "wb");
      if (f) {
        const char bogus[] = "NOT_A_VALID_PE_IMAGE_FOR_ARCH_CHECK";
        fwrite(bogus, 1, sizeof(bogus), f);
        fclose(f);
      }
      trt_runtime_init(&be, created);
      trt_runtime_set_depot("", TRT_PE_MACHINE_X64);
      char found[1024] = {};
      CHECK(trt_runtime_find_dll("UnityPlayer.dll", found, sizeof(found)) == 0,
            "trt_runtime_find_dll finds lowercase unityplayer.dll for UnityPlayer.dll query");
      trt_image* bad_dll = trt_load_pe(found, "UnityPlayer.dll", 0);
      CHECK(bad_dll == nullptr, "invalid UnityPlayer.dll fails to map");

      // Verify trt_images_reset clears dynamic_api synthesized symbol cache
      void* synth = trt_dynamic_synthesize_api("fake_test_mod.dll", "FakeTestSym", 0);
      CHECK(synth != nullptr && trt_dynamic_is_synthesized("fake_test_mod.dll", "FakeTestSym") == 1,
            "dynamic_api tracks synthesized symbol before reset");
      trt_images_reset();
      CHECK(trt_dynamic_is_synthesized("fake_test_mod.dll", "FakeTestSym") == 0,
            "trt_images_reset clears dynamic_api synthesized symbol cache");

      // Every synthesis caller goes through trt_dynamic_synthesize_api, so the
      // engine entry points must be refused there, not only in the PE64 import binder.
      CHECK(trt_dynamic_synthesize_api("UnityPlayer.dll", "UnityMain", 0) == nullptr,
            "synthesize refuses UnityPlayer.dll!UnityMain");
      CHECK(trt_dynamic_synthesize_api("unityplayer.dll", "UnityMain2", 0) == nullptr,
            "synthesize refuses unityplayer.dll!UnityMain2 (case-insensitive module)");
      CHECK(trt_dynamic_synthesize_api("UnityPlayer.dll", "UnityMain", 0) == nullptr &&
            trt_dynamic_is_synthesized("UnityPlayer.dll", "UnityMain") == 0,
            "refused UnityMain is not recorded as synthesized");
      CHECK(trt_dynamic_is_engine_entrypoint("bin/UnityPlayer.dll", "UnityMain") == 1,
            "engine entry point matches a path-qualified UnityPlayer module");
      CHECK(trt_dynamic_is_engine_entrypoint("UnityPlayer.dll", "UnitySetGraphicsDevice") == 0,
            "other UnityPlayer exports are not engine entry points");
      CHECK(trt_dynamic_synthesize_api("UnityPlayer.dll", "UnitySetGraphicsDevice", 0) != nullptr,
            "non-entrypoint UnityPlayer export still synthesizes");
      CHECK(trt_dynamic_synthesize_api("other.dll", "UnityMain", 0) != nullptr,
            "UnityMain from a non-Unity module still synthesizes");

      unlink(dll_path);
      rmdir(created);
    }
  }

  loader_attach_detach_race(dll_path);
  printf("\nRESULT: %s\n", failures ? "FAILURES" : "ALL PASS");
  return failures ? 1 : 0;
}

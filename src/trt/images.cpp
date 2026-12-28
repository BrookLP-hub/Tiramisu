// tiramisu/src/trt/images.cpp
// Guest image registry, on-demand DLL loading, and the Win64 call helper.
#include "images.h"
#include "apiset.h"
#include "pe_exports.h"
#include "thunk.h"
#include "x86_32.h"
#include "dynamic_api.h"
#include "bridge_crypt32.h"
#include "bridge_ntdll.h"
#include "trt_trace.h"

#include <atomic>
#include <chrono>
#include <memory>
#include <thread>
#include <deque>
#include <mutex>
#include <string>
#include <vector>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <windows.h>
#  include <intrin.h>
#else
#  include <dirent.h>
#endif

// Escaped-guest-exception landing pad (Linux harness only): the innermost
// active host→guest call boundary. trt_call_guest_img arms it before calling
// in; the terminal EH path longjmps here when a guest C++ exception escapes
// the guest images (UnityPlayer native wrapper-catch emulation).
// Per-thread: each worker thread arms its own pad around its guest call.
thread_local eh_escape_state g_eh_escape = {0, {}};
// Per-thread host→guest call nesting depth (trt_call_guest_img/trt_call_guest).
// EH resume records are tagged with it; records retire when the call that
// created them returns (a record can only be consumed by walks running inside
// that same guest call).
thread_local unsigned g_guest_call_depth = 0;

namespace {

#define TRT_MAX_GUEST_IMAGES 256
#define TRT_HANDLE_TAG 0x4D000000u

struct guest_image {
  char name[64];      // "engine.dll"
  char path[1024];    // exact resolved host path used by the loader
  trt_image* img;
  void* handle;
  bool is_dll;
  bool entry_called;
  bool thread_calls_disabled;
};

guest_image g_images[TRT_MAX_GUEST_IMAGES];
int g_image_count = 0;
// the main guest image (the exe), recorded by trt_images_register_main:
// GetModuleHandle(NULL) / FindResource(NULL) must answer with the EXE, not
// whichever image happened to register first (a DLL can register before
// the exe while the exe's own imports bind).
trt_image* g_main_image = nullptr;
std::timed_mutex g_img_mu;  // FIX 75: timed for deadlock telemetry

const trt_backend* g_be = nullptr;
trt_resolver g_rs;
char g_search_dir[512] = "";
char g_content_root[512] = "";
char g_content_image_drive = 0;
char g_content_image_rel_dir[512] = "";
char g_depot_dir[512] = "";
u16 g_guest_machine = 0;
char g_set_dll_dir[512] = "";
struct extra_dll_dir {
  char path[512];
  bool used;
};
extra_dll_dir g_extra_dll_dirs[32] = {};
thread_local char g_load_dir_stack[16][512] = {};
thread_local int g_load_dir_depth = 0;
thread_local int g_load_depth = 0;
struct staged_dll {
  std::string name;
  std::string path;
  bool run_entry;
  const trt_image* exports = nullptr;
  trt_image* image = nullptr;
};
struct dll_load_graph {
  std::deque<staged_dll> dlls;
  std::vector<size_t> load_order;
  bool failed_cycle = false;
};
std::recursive_timed_mutex g_dll_load_mu;  // FIX 75: timed for deadlock telemetry
thread_local dll_load_graph* g_load_graph = nullptr;
// Load-only mode (corpus dry-run): map + bind + seal guest DLLs but do NOT
// run their TLS callbacks or DllMain — the corpus test proves the load
// path, it does not execute game code. Default 1 = full boot semantics.
int g_run_image_code = 1;

char lower_of(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c; }

bool ieq(const char* a, const char* b) {
  while (*a && *b) {
    if (lower_of(*a) != lower_of(*b)) return false;
    ++a; ++b;
  }
  return *a == *b;
}

bool path_ieq(const char* a, const char* b) {
  while (*a && *b) {
    char ca = (*a == '\\') ? '/' : lower_of(*a);
    char cb = (*b == '\\') ? '/' : lower_of(*b);
    if (ca != cb) return false;
    ++a; ++b;
  }
  return *a == *b;
}

const char* base_name(const char* path) {
  const char* base = path;
  for (const char* p = path; *p; ++p) {
    if (*p == '\\' || *p == '/') base = p + 1;
  }
  return base;
}

FILE* open_file_utf8(const char* path) {
  if (!path || !path[0]) return nullptr;
#if defined(_WIN32)
  wchar_t wpath[1024];
  const int wlen = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1,
                                         wpath, (int)(sizeof(wpath) / sizeof(wpath[0])));
  if (wlen > 0) {
    FILE* wf = _wfopen(wpath, L"rb");
    if (wf) return wf;
  }
#endif
  return fopen(path, "rb");
}

u8* read_whole_file(const char* path, size_t* size, size_t max_size) {
  FILE* f = open_file_utf8(path);
  if (!f) return nullptr;
  fseek(f, 0, SEEK_END);
  const long n = ftell(f);
  fseek(f, 0, SEEK_SET);
  if (n <= 0 || size_t(n) > max_size) { fclose(f); return nullptr; }
  u8* buf = (u8*)malloc((size_t)n);
  if (!buf) { fclose(f); return nullptr; }
  const size_t got = fread(buf, 1, (size_t)n, f);
  fclose(f);
  if (got != size_t(n)) { free(buf); return nullptr; }
  *size = got;
  return buf;
}

bool has_dot_in_base(const char* s) {
  const char* b = base_name(s);
  return strchr(b, '.') != nullptr;
}

bool ends_with_dot(const char* s) {
  size_t n = strlen(s);
  return n > 0 && s[n - 1] == '.';
}

bool probe_file_exists(const char* path) {
  if (!path || !path[0]) return false;
  FILE* f = open_file_utf8(path);
  if (!f) return false;
  fclose(f);
  return true;
}

bool join_dir_and_name(const char* dir, const char* rel, char* out, size_t cap) {
  if (!dir || !dir[0] || !rel || !rel[0] || cap < 4) return false;
  size_t dl = strlen(dir);
  while (dl > 0 && (dir[dl - 1] == '/' || dir[dl - 1] == '\\')) --dl;
  if (dl == 0) return false;
  char clean_rel[512];
  size_t rl = 0;
  for (; rel[rl] && rl + 1 < sizeof(clean_rel); ++rl) {
    clean_rel[rl] = (rel[rl] == '\\') ? '/' : rel[rl];
  }
  clean_rel[rl] = 0;
  const int w = snprintf(out, cap, "%.*s/%s", (int)dl, dir, clean_rel);
  return w > 0 && (size_t)w < cap;
}

bool probe_dll_in_dir(const char* dir, const char* rel_or_name,
                      char* out, size_t cap) {
  if (!join_dir_and_name(dir, rel_or_name, out, cap)) return false;
  if (probe_file_exists(out)) return true;
  const bool try_ext = !has_dot_in_base(rel_or_name) && !ends_with_dot(rel_or_name);
  if (try_ext) {
    char with_ext[1030];
    const int n = snprintf(with_ext, sizeof(with_ext), "%s.dll", out);
    if (n > 0 && (size_t)n < cap && probe_file_exists(with_ext)) {
      memcpy(out, with_ext, (size_t)n + 1);
      return true;
    }
  }
#if !defined(_WIN32)
  // POSIX filesystems are case-sensitive; match Windows DLL lookup semantics
  // for bare filenames (e.g. unityplayer.dll vs UnityPlayer.dll).
  if (!strpbrk(rel_or_name, "/\\")) {
    DIR* dp = opendir(dir);
    if (dp) {
      char with_ext_name[260];
      const bool have_ext_name = try_ext &&
          snprintf(with_ext_name, sizeof(with_ext_name), "%s.dll", rel_or_name) < (int)sizeof(with_ext_name);
      struct dirent* ent = nullptr;
      while ((ent = readdir(dp)) != nullptr) {
        if (ieq(ent->d_name, rel_or_name) ||
            (have_ext_name && ieq(ent->d_name, with_ext_name))) {
          if (join_dir_and_name(dir, ent->d_name, out, cap) && probe_file_exists(out)) {
            closedir(dp);
            return true;
          }
        }
      }
      closedir(dp);
    }
  }
#endif
  return false;
}

struct depot_module {
  const char* stem;
  const char* filename;
  const char* x86_hash;
  const char* x64_hash;
};

const depot_module* lookup_depot_module(const char* module) {
  if (!module) return nullptr;
  static constexpr depot_module entries[] = {
#define TRT_DEPOT_MODULE(name, cab, x86, x64) {name, name ".dll", x86, x64},
#include "runtime_depot_modules.inc"
#undef TRT_DEPOT_MODULE
  };
  for (const auto& entry : entries) {
    if (ieq(module, entry.stem) || ieq(module, entry.filename)) return &entry;
  }
  return nullptr;
}

const char* depot_arch() {
  switch (g_guest_machine) {
    case TRT_PE_MACHINE_I386: return "x86";
    case TRT_PE_MACHINE_X64: return "x64";
    default: return nullptr;
  }
}

// Decode the fixed COFF and optional-header fields without reading past EOF.
u16 dll_machine(const u8* file, size_t size, bool require_dll) {
  if (size < 64 || file[0] != 'M' || file[1] != 'Z') return 0;
  const u32 offset = u32(file[60]) | (u32(file[61]) << 8) |
                     (u32(file[62]) << 16) | (u32(file[63]) << 24);
  if (offset < 64 || offset > size - 26 || memcmp(file + offset, "PE\0\0", 4))
    return 0;
  const auto* coff = file + offset + 4;
  if (require_dll && !(coff[19] & 0x20)) return 0;
  const u16 machine = u16(coff[0] | (coff[1] << 8));
  const u16 magic = u16(coff[20] | (coff[21] << 8));
  if ((machine == TRT_PE_MACHINE_I386 && magic == TRT_PE_OPT32_MAGIC) ||
      (machine == TRT_PE_MACHINE_X64 && magic == TRT_PE_OPT64_MAGIC)) return machine;
  return 0;
}

const depot_module* depot_image_at_path(const char* path, const char* module) {
  const auto* arch = depot_arch();
  const auto* entry = lookup_depot_module(module);
  char subdir[sizeof(g_depot_dir) + 8], expected[1024];
  if (arch && entry && join_dir_and_name(g_depot_dir, arch, subdir, sizeof(subdir)) &&
      join_dir_and_name(subdir, entry->filename, expected, sizeof(expected)) &&
      path_ieq(path, expected)) return entry;
  return nullptr;
}

bool depot_hash_matches(const depot_module& entry, const u8* file, size_t size) {
  trt_hash_ctx ctx;
  u8 hash[32];
  trt_hash_init(&ctx, TRT_HASH_SHA256);
  trt_hash_update(&ctx, file, u32(size));
  trt_hash_final(&ctx, hash);
  constexpr char hex[] = "0123456789abcdef";
  const char* expected = g_guest_machine == TRT_PE_MACHINE_I386 ? entry.x86_hash : entry.x64_hash;
  for (size_t i = 0; i < sizeof(hash); ++i) {
    if (expected[i * 2] != hex[hash[i] >> 4] || expected[i * 2 + 1] != hex[hash[i] & 15])
      return false;
  }
  return true;
}

struct LoadDirGuard {
  bool pushed = false;
  explicit LoadDirGuard(const char* host_path) {
    if (!host_path || g_load_dir_depth >= 16) return;
    const char* s1 = strrchr(host_path, '/');
    const char* s2 = strrchr(host_path, '\\');
    const char* sep = (s1 && s2) ? (s1 > s2 ? s1 : s2) : (s1 ? s1 : s2);
    if (!sep || sep == host_path) return;
    size_t len = (size_t)(sep - host_path);
    if (len >= sizeof(g_load_dir_stack[0])) return;
    memcpy(g_load_dir_stack[g_load_dir_depth], host_path, len);
    g_load_dir_stack[g_load_dir_depth][len] = 0;
    ++g_load_dir_depth;
    pushed = true;
  }
  ~LoadDirGuard() {
    if (pushed && g_load_dir_depth > 0) --g_load_dir_depth;
  }
};

} // namespace

extern "C" {

// ---------------------------------------------------------------------------
// runtime context
// ---------------------------------------------------------------------------

void trt_runtime_init(const trt_backend* be, const char* search_dir) {
  g_be = be;
  if (search_dir) snprintf(g_search_dir, sizeof(g_search_dir), "%s", search_dir);
  else g_search_dir[0] = 0;
  g_content_root[0] = 0;
  g_content_image_drive = 0;
  g_content_image_rel_dir[0] = 0;
  g_load_depth = 0;
  g_depot_dir[0] = 0;
  g_guest_machine = 0;
  g_set_dll_dir[0] = 0;
  memset(g_extra_dll_dirs, 0, sizeof(g_extra_dll_dirs));
  g_load_dir_depth = 0;
  g_rs.user = nullptr;
  g_rs.resolve = &trt_resolve_full;
}

void trt_runtime_set_depot(const char* host_dir, u16 guest_machine) {
  g_guest_machine = guest_machine;
  const int n = snprintf(g_depot_dir, sizeof(g_depot_dir), "%s", host_dir ? host_dir : "");
  if (n < 0 || size_t(n) >= sizeof(g_depot_dir)) g_depot_dir[0] = 0;
}

int trt_runtime_depot_has_source(const char* module) { return lookup_depot_module(module) != nullptr; }

bool trt_runtime_depot_paths(const char* module, std::string* relative, std::string* local) {
  const auto* entry = lookup_depot_module(module);
  const auto* arch = depot_arch();
  if (!relative || !local || !entry || !arch || !g_depot_dir[0] ||
      trt_module_catalog_route(entry->filename) == TRT_ROUTE_BUILTIN) return false;
  char subdir[sizeof(g_depot_dir) + 8], absolute[1024];
  if (!join_dir_and_name(g_depot_dir, arch, subdir, sizeof(subdir)) ||
      !join_dir_and_name(subdir, entry->filename, absolute, sizeof(absolute))) return false;
  *relative = std::string(arch) + '/' + entry->filename;
  *local = absolute;
  return true;
}

bool trt_runtime_verify_depot_bytes(const char* module, const u8* bytes, size_t size) {
  const auto* entry = lookup_depot_module(module);
  return entry && depot_arch() && bytes && size >= 64 && size <= 16 * 1024 * 1024 &&
         dll_machine(bytes, size, true) == g_guest_machine && depot_hash_matches(*entry, bytes, size);
}

bool trt_runtime_verify_depot_file(const char* module, const char* path) {
  if (!path || !path[0]) return false;
  size_t size = 0;
  std::unique_ptr<u8, decltype(&free)> bytes(read_whole_file(path, &size, 16 * 1024 * 1024), &free);
  return trt_runtime_verify_depot_bytes(module, bytes.get(), size);
}

int trt_runtime_find_depot_dll(const char* module, char* out, size_t cap) {
  const auto* entry = lookup_depot_module(module);
  const auto* arch = depot_arch();
  if (!out || !entry || !arch || trt_module_catalog_route(entry->filename) == TRT_ROUTE_BUILTIN)
    return -1;
  char subdir[sizeof(g_depot_dir) + 8];
  if (!join_dir_and_name(g_depot_dir, arch, subdir, sizeof(subdir)) ||
      !join_dir_and_name(subdir, entry->filename, out, cap)) return -1;
  return probe_file_exists(out) ? 0 : -1;
}

void trt_runtime_set_content_root(const char* host_dir) {
  const int n = snprintf(g_content_root, sizeof(g_content_root), "%s", host_dir ? host_dir : "");
  if (n < 0 || static_cast<size_t>(n) >= sizeof(g_content_root)) g_content_root[0] = 0;
}

void trt_runtime_set_content_image_drive(char drive) {
  drive = lower_of(drive);
  g_content_image_drive = (drive >= 'a' && drive <= 'z') ? drive : 0;
}

void trt_runtime_set_content_image_subdir(const char* rel_dir) {
  if (!rel_dir || !rel_dir[0]) {
    g_content_image_rel_dir[0] = 0;
    return;
  }
  size_t out_len = 0;
  for (const char* p = rel_dir; *p && out_len + 1 < sizeof(g_content_image_rel_dir); ++p) {
    char c = (*p == '/') ? '\\' : *p;
    if (out_len == 0 && c == '\\') continue;
    g_content_image_rel_dir[out_len++] = c;
  }
  while (out_len > 0 && g_content_image_rel_dir[out_len - 1] == '\\') --out_len;
  g_content_image_rel_dir[out_len] = 0;
}

void trt_runtime_set_dll_dir(const char* host_dir) {
  if (!host_dir || !host_dir[0]) {
    g_set_dll_dir[0] = 0;
    return;
  }
  snprintf(g_set_dll_dir, sizeof(g_set_dll_dir), "%s", host_dir);
}

int trt_runtime_add_dll_dir(const char* host_dir) {
  if (!host_dir || !host_dir[0]) return -1;
  for (int i = 0; i < 32; ++i) {
    if (!g_extra_dll_dirs[i].used) {
      snprintf(g_extra_dll_dirs[i].path, sizeof(g_extra_dll_dirs[i].path), "%s",
               host_dir);
      g_extra_dll_dirs[i].used = true;
      return i;
    }
  }
  return -1;
}

int trt_runtime_remove_dll_dir(int slot) {
  if (slot < 0 || slot >= 32 || !g_extra_dll_dirs[slot].used) return 0;
  g_extra_dll_dirs[slot].used = false;
  g_extra_dll_dirs[slot].path[0] = 0;
  return 1;
}

int trt_runtime_find_dll(const char* name_or_rel, char* out, size_t cap) {
  if (!name_or_rel || !name_or_rel[0] || !out || cap == 0) return -1;
  // 1. Directory of the DLL(s) currently being loaded (top down): handles
  //    plugins importing sibling plugins in Plugins/x86_64 or PySide6/.
  for (int i = g_load_dir_depth - 1; i >= 0; --i) {
    if (probe_dll_in_dir(g_load_dir_stack[i], name_or_rel, out, cap)) return 0;
  }
  // 2. Game / application root directory
  if (g_search_dir[0] && probe_dll_in_dir(g_search_dir, name_or_rel, out, cap)) {
    return 0;
  }
  // 3. SetDllDirectoryW path
  if (g_set_dll_dir[0] &&
      probe_dll_in_dir(g_set_dll_dir, name_or_rel, out, cap)) {
    return 0;
  }
  // 4. AddDllDirectory entries
  for (int i = 31; i >= 0; --i) {
    if (g_extra_dll_dirs[i].used &&
        probe_dll_in_dir(g_extra_dll_dirs[i].path, name_or_rel, out, cap)) {
      return 0;
    }
  }
  // The merged game root may supply DLLs outside the executable directory.
  if (g_content_root[0] && probe_dll_in_dir(g_content_root, name_or_rel, out, cap)) {
    return 0;
  }
  // Qualified paths are handled by the guest's normal path resolver.
  if (g_content_image_drive && !strpbrk(name_or_rel, "/\\:") &&
      strcmp(name_or_rel, ".") && strcmp(name_or_rel, "..")) {
    char guest_path[512];
    const char* suffix = has_dot_in_base(name_or_rel) ? "" : ".dll";
    int is_dir = 0;
    if (g_content_image_rel_dir[0]) {
      const int ns = snprintf(guest_path, sizeof(guest_path), "%c:\\%s\\%s%s",
                              g_content_image_drive, g_content_image_rel_dir, name_or_rel, suffix);
      if (ns > 0 && static_cast<size_t>(ns) < sizeof(guest_path) &&
          trt_vfs_image_materialize_utf8(guest_path, out, cap, &is_dir) == 0 &&
          !is_dir) return 0;
    }
    const int n = snprintf(guest_path, sizeof(guest_path), "%c:\\%s%s",
                           g_content_image_drive, name_or_rel, suffix);
    is_dir = 0;
    if (n > 0 && static_cast<size_t>(n) < sizeof(guest_path) &&
        trt_vfs_image_materialize_utf8(guest_path, out, cap, &is_dir) == 0 &&
        !is_dir) return 0;
  }
  return trt_runtime_find_depot_dll(name_or_rel, out, cap);
}

const trt_backend* trt_runtime_backend(void) { return g_be; }

const char* trt_runtime_search_dir(void) { return g_search_dir; }

trt_resolver* trt_runtime_resolver(void) { return &g_rs; }

// ---------------------------------------------------------------------------
// registry
// ---------------------------------------------------------------------------

trt_image* trt_images_find(const char* name) {
  if (!name) return nullptr;
  std::lock_guard<std::timed_mutex> lock(g_img_mu);
  const char* base = base_name(name);
  for (int i = 0; i < g_image_count; ++i)
    if (ieq(g_images[i].name, base)) return g_images[i].img;
  if (!has_dot_in_base(base) && !ends_with_dot(base)) {
    char with_ext[128];
    if (snprintf(with_ext, sizeof(with_ext), "%s.dll", base) < (int)sizeof(with_ext)) {
      for (int i = 0; i < g_image_count; ++i)
        if (ieq(g_images[i].name, with_ext)) return g_images[i].img;
    }
  }
  return nullptr;
}

trt_image* trt_images_find_path(const char* host_path) {
  if (!host_path || !host_path[0]) return nullptr;
  std::lock_guard<std::timed_mutex> lock(g_img_mu);
  for (int i = 0; i < g_image_count; ++i) {
    if (path_ieq(g_images[i].path, host_path)) return g_images[i].img;
  }
  return nullptr;
}

// Call with g_img_mu held. Prefer the registered guest handle to any
// host-pointer alias, since a PE32 image lives at a distinct guest base.
static const guest_image* find_image_handle(void* handle) {
  if (!handle) return nullptr;
  for (int i = 0; i < g_image_count; ++i) {
    if (g_images[i].handle == handle) return &g_images[i];
  }
  for (int i = 0; i < g_image_count; ++i) {
    if (g_images[i].img && g_images[i].img->base == handle) return &g_images[i];
  }
  const uintptr_t value = (uintptr_t)handle;
  if (value >= TRT_HANDLE_TAG && value - TRT_HANDLE_TAG < (uintptr_t)g_image_count)
    return &g_images[value - TRT_HANDLE_TAG];
  return nullptr;
}

static void* guest_image_handle(const trt_image& img) {
  return img.is_pe32 ? (void*)(uintptr_t)img.guest_base : img.base;
}

trt_image* trt_images_by_handle(void* handle) {
  std::lock_guard<std::timed_mutex> lock(g_img_mu);
  const guest_image* entry = find_image_handle(handle);
  return entry ? entry->img : nullptr;
}

int trt_fault_is_guest(const void* addr) {
  if (!addr) return 0;
  const uintptr_t p = (uintptr_t)addr;
  std::lock_guard<std::timed_mutex> lk(g_img_mu);
  for (int i = 0; i < g_image_count; ++i) {
    const trt_image* im = g_images[i].img;
    if (!im || !im->base || im->size_of_image == 0) continue;
    const uintptr_t b = (uintptr_t)im->base;
    if (p >= b && p < b + (uintptr_t)im->size_of_image) return 1;
  }
  return 0;
}

trt_image* trt_images_first(void) {
  // the MAIN image (the exe), not merely the first registered: a DLL can
  // register before the exe while the exe's own imports bind, so slot 0
  // is a DLL for those games. Fall back to slot 0 when no main was
  // registered (corpus loads map DLLs only).
  if (g_main_image) return g_main_image;
  return g_image_count > 0 ? g_images[0].img : nullptr;
}

void trt_images_register_main(trt_image* img, const char* guest_name) {
  trt_images_register_main_with_path(img, guest_name, nullptr);
}

void trt_images_register_main_with_path(trt_image* img, const char* guest_name,
                                         const char* host_path) {
  if (!img) return;
  std::lock_guard<std::timed_mutex> lk(g_img_mu);
  if (g_image_count >= TRT_MAX_GUEST_IMAGES) return;
  const char* base = base_name(guest_name ? guest_name : "main.exe");
  guest_image& g = g_images[g_image_count];
  memset(&g, 0, sizeof(g));
  snprintf(g.name, sizeof(g.name), "%s", base);
  const char* registered_path =
      host_path && host_path[0] && strlen(host_path) < sizeof(g.path) ? host_path : "<mapped>";
  snprintf(g.path, sizeof(g.path), "%s", registered_path);
  g.img = img;
  g_main_image = img;
  // STAGE 7: HMODULE == image base on Windows (guest code dereferences it:
  // UnityCrashHandler64's CRT does cmp $0x5a4d,(%rax) on the handle right
  // after GetModuleHandleW — a synthetic tag faults there)
  g.handle = guest_image_handle(*img);
  ++g_image_count;
}

void trt_images_register_alias(trt_image* img, const char* alias_name) {
  if (!img || !alias_name || !alias_name[0]) return;
  std::lock_guard<std::timed_mutex> lk(g_img_mu);
  if (g_image_count >= TRT_MAX_GUEST_IMAGES) return;
  const char* base = base_name(alias_name);
  for (int i = 0; i < g_image_count; ++i) {
    if (ieq(g_images[i].name, base)) return;
  }
  guest_image& g = g_images[g_image_count];
  memset(&g, 0, sizeof(g));
  snprintf(g.name, sizeof(g.name), "%s", base);
  snprintf(g.path, sizeof(g.path), "<alias>");
  g.img = img;
  g.handle = guest_image_handle(*img);
  ++g_image_count;
}

// enumeration for the psapi/dbghelp bridges (the REAL guest module list).
// Locking matches the writer (trt_images_register_main holds g_img_mu):
// unlocked readers raced register/resize and returned garbage entries — the
// unwinder then "validated" metadata against a bogus image and crashed.
int trt_images_count(void) {
  std::lock_guard<std::timed_mutex> lk(g_img_mu);
  return g_image_count;
}

trt_image* trt_images_nth(int idx) {
  std::lock_guard<std::timed_mutex> lk(g_img_mu);
  return (idx >= 0 && idx < g_image_count) ? g_images[idx].img : nullptr;
}

const char* trt_images_nth_name(int idx) {
  std::lock_guard<std::timed_mutex> lk(g_img_mu);
  return (idx >= 0 && idx < g_image_count) ? g_images[idx].name : nullptr;
}

const char* trt_images_nth_path(int idx) {
  std::lock_guard<std::timed_mutex> lk(g_img_mu);
  return (idx >= 0 && idx < g_image_count) ? g_images[idx].path : nullptr;
}

void* trt_images_handle(trt_image* img) {
  for (int i = 0; i < g_image_count; ++i)
    if (g_images[i].img == img) return g_images[i].handle;
  return nullptr;
}

const char* trt_images_name(void* handle) {
  std::lock_guard<std::timed_mutex> lock(g_img_mu);
  const guest_image* entry = find_image_handle(handle);
  return entry ? entry->name : nullptr;
}

// ---- synthetic system-module handles (STAGE 7, OrTMM) ---------------------
// LoadLibraryW("kernel32.dll") / GetModuleHandleW("api-ms-win-core-...") on
// modules the runtime implements but that exist as no host file. Each synthetic
// module carries a real minimal PE32+ header in readable memory so HMODULE
// returned to guest CRT/engine PE-header walkers (such as Godot's
// dinput8.dll import walk or Unity's MZ check) never faults.
#define TRT_MAX_SYNTH_MODULES 128
struct synth_module {
  alignas(16) u8 pe_hdr[512];
  char name[64];
};
synth_module g_synth[TRT_MAX_SYNTH_MODULES];
int g_synth_count = 0;

static void write_u16_le(u8* p, u16 v) {
  p[0] = (u8)(v & 0xFFu);
  p[1] = (u8)((v >> 8) & 0xFFu);
}

static void write_u32_le(u8* p, u32 v) {
  p[0] = (u8)(v & 0xFFu);
  p[1] = (u8)((v >> 8) & 0xFFu);
  p[2] = (u8)((v >> 16) & 0xFFu);
  p[3] = (u8)((v >> 24) & 0xFFu);
}

static void init_minimal_pe_header(u8* hdr) {
  memset(hdr, 0, 512);
  hdr[0] = 'M'; hdr[1] = 'Z';
  write_u32_le(hdr + 0x3c, 0x80u);       // e_lfanew -> 0x80
  hdr[0x80] = 'P'; hdr[0x81] = 'E';
  write_u16_le(hdr + 0x84, 0x8664u);     // IMAGE_FILE_MACHINE_AMD64
  write_u16_le(hdr + 0x86, 0);           // NumberOfSections = 0
  write_u16_le(hdr + 0x94, 0x00F0u);     // SizeOfOptionalHeader = 240
  write_u16_le(hdr + 0x96, 0x2022u);     // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE | DLL
  write_u16_le(hdr + 0x98, 0x020Bu);     // PE32+ Magic
  write_u32_le(hdr + 0xD0, 0x1000u);     // SizeOfImage
  write_u32_le(hdr + 0xD4, 0x0200u);     // SizeOfHeaders
  write_u32_le(hdr + 0x104, 16u);        // NumberOfRvaAndSizes
}

void* trt_images_synthetic_handle(const char* module_name) {
  if (!module_name || !module_name[0]) return nullptr;
  // stable: same name -> same handle for the process lifetime
  for (int i = 0; i < g_synth_count; ++i)
    if (ieq(g_synth[i].name, module_name)) return (void*)&g_synth[i].pe_hdr[0];
  if (g_synth_count >= TRT_MAX_SYNTH_MODULES) return nullptr;
  synth_module& s = g_synth[g_synth_count];
  memset(&s, 0, sizeof(s));
  init_minimal_pe_header(s.pe_hdr);
  snprintf(s.name, sizeof(s.name), "%s", module_name);
  ++g_synth_count;
  return (void*)&s.pe_hdr[0];
}

int trt_images_is_synthetic(void* handle) {
  if (!handle || g_synth_count <= 0) return 0;
  const uintptr_t p = (uintptr_t)handle;
  const uintptr_t b = (uintptr_t)&g_synth[0];
  const uintptr_t e = (uintptr_t)&g_synth[g_synth_count];
  if (p < b || p >= e) return 0;
  return ((p - b) % sizeof(synth_module)) == 0 ? 1 : 0;
}

void* trt_images_synthetic_from_pc(const void* addr) {
  if (!addr || g_synth_count <= 0) return nullptr;
  const uintptr_t p = (uintptr_t)addr;
  for (int i = 0; i < g_synth_count; ++i) {
    const uintptr_t b = (uintptr_t)&g_synth[i].pe_hdr[0];
    const uintptr_t e = b + sizeof(g_synth[i].pe_hdr);
    if (p >= b && p < e) return (void*)&g_synth[i].pe_hdr[0];
  }
  return nullptr;
}

const char* trt_images_synth_name(void* handle) {
  if (!trt_images_is_synthetic(handle)) return nullptr;
  const int idx = (int)(((uintptr_t)handle - (uintptr_t)&g_synth[0]) /
                        sizeof(synth_module));
  return g_synth[idx].name;
}

void trt_images_format_unknown_handle(void* handle, char* out, size_t cap) {
  if (!out || cap == 0) return;
  const unsigned long long hv =
      (unsigned long long)reinterpret_cast<uintptr_t>(handle);
  char mod_buf[64] = {};
  const char* mod = nullptr;

  if (handle) {
    if (void* synth = trt_images_synthetic_from_pc(handle)) {
      mod = trt_images_synth_name(synth);
    }
    if (!mod) {
      const uintptr_t pc = reinterpret_cast<uintptr_t>(handle);
      std::lock_guard<std::timed_mutex> lk(g_img_mu);
      for (int i = 0; i < g_image_count; ++i) {
        const trt_image* im = g_images[i].img;
        if (!im || im->size_of_image == 0) continue;
        bool matched = false;
        if (im->is_pe32 && im->guest_base) {
          const uintptr_t gb = (uintptr_t)im->guest_base;
          matched = (pc >= gb && pc < gb + (uintptr_t)im->size_of_image);
        }
        if (!matched && im->base) {
          const uintptr_t b = (uintptr_t)im->base;
          matched = (pc >= b && pc < b + (uintptr_t)im->size_of_image);
        }
        if (matched) {
          snprintf(mod_buf, sizeof(mod_buf), "%s", g_images[i].name);
          mod = mod_buf;
          break;
        }
      }
    }
    if (!mod) {
      mod = trt_module_find_by_fn(handle);
    }
    if (!mod && trt_thunk_copy_module_for_pc(handle, mod_buf, sizeof(mod_buf))) {
      mod = mod_buf;
    }
  }

  if (mod && mod[0]) {
    snprintf(out, cap, "%.36s@0x%llx", mod, hv);
  } else {
    snprintf(out, cap, "handle=0x%llx", hv);
  }
}

// ---------------------------------------------------------------------------
// resolver: guest images first, then the module table
// ---------------------------------------------------------------------------

static bool is_forced_builtin_module(const char* name) {
  const char* base = base_name(name);
  if (!base || !base[0]) return false;
  // Never map OS API-set contract stub DLLs from disk (they only forward to
  // kernel32/kernelbase/combase/ucrtbase, which apiset.cpp routes to bridges).
  if (trt_apiset_is_contract(base)) return true;
  static const char* const k_forced[] = {
      "steam_api64", "steam_api", "steamclient64", "amd_ags_x64", "amd_ags_x86",
      "kernel32", "kernel32legacy", "kernelbase", "ntdll", "user32", "gdi32",
      "advapi32", "ole32", "oleaut32", "comctl32", "shell32",
      "shlwapi", "ws2_32", "crypt32", "bcrypt", "sechost",
      "rpcrt4", "combase", "dxgi", "d3d11", "d3d12",
      "d3d10", "version", "winmm",
      // KnownDLLs on Windows: a shipped proxy copy is never mapped for a
      // bare-name load, the System32 implementation always wins. Unity
      // titles exit 127 when WINHTTP fails to load (physps telemetry).
      "winhttp", "wininet", "iphlpapi", "dnsapi", "secur32",
  };
  for (const char* mod : k_forced) {
    char with_ext[32];
    snprintf(with_ext, sizeof(with_ext), "%s.dll", mod);
    if (ieq(base, mod) || ieq(base, with_ext)) return true;
  }
  return false;
}

// Try to load a DLL the game ships with us (from the game's directory).
static trt_image* try_load_sibling(const char* module) {
  if (!g_be || g_load_depth > 32) return nullptr;
  if (is_forced_builtin_module(module)) return nullptr;
  const char* base = base_name(module);
  char host[1024];
  if (trt_runtime_find_dll(base, host, sizeof(host)) != 0) {
    // Silent before: an import of a game DLL that is not on disk left no
    // failed_loads entry, so "missing UnityMain" launches could not tell
    // "UnityPlayer.dll absent" from "present but failed to map".
    if (ieq(base, "unityplayer.dll") || ieq(base, "unityplayer")) {
      char miss[320];
      snprintf(miss, sizeof(miss),
               "trt: guest image %s failed to map (not found beside the executable or in the game folders)",
               base);
      trt_core_log(miss);
    }
    return nullptr;
  }
  char line[320];
  snprintf(line, sizeof(line), "trt: loading guest DLL %s", base_name(host));
  trt_core_log(line);
  return trt_load_pe(host, base_name(host), 1);
}

static bool same_dll_name(const char* name, const char* query) {
  if (ieq(name, query)) return true;
  if (has_dot_in_base(query) || ends_with_dot(query)) return false;
  char with_ext[128];
  return snprintf(with_ext, sizeof(with_ext), "%s.dll", query) < (int)sizeof(with_ext) &&
         ieq(name, with_ext);
}

static staged_dll* find_staged_dll(const char* name, const char* path = nullptr) {
  if (!g_load_graph) return nullptr;
  for (auto& pending : g_load_graph->dlls) {
    const bool match = path ? path_ieq(pending.path.c_str(), path)
                            : same_dll_name(pending.name.c_str(), name);
    if (match) return &pending;
  }
  return nullptr;
}

static void* resolve_guest_symbol(const char* module, const char* symbol,
                                  u16 ordinal, bool optional) {
  if (!module) return nullptr;
  static thread_local unsigned resolution_depth = 0;
  if (resolution_depth == 64) return nullptr;
  struct resolution_scope {
    unsigned& depth;
    ~resolution_scope() { --depth; }
  } scope{++resolution_depth};

  if (auto* pending = find_staged_dll(base_name(module))) {
    auto* image = pending->image ? pending->image : pending->exports;
    const auto* resolver = optional ? trt_runtime_export_resolver() : &g_rs;
    if (image) {
      if (void* fn = trt_pe_find_export(g_be, resolver, image, symbol, ordinal))
        return fn;
    }
    if (!pending->image) {
      // PE32 does not expose exports during its own mapping. A missing
      // export from a PE64 back edge must not turn into a synthetic import.
      char line[192];
      snprintf(line, sizeof(line), "trt: unresolved cyclic DLL import: %s!%s",
               module, symbol ? symbol : "#ordinal");
      trt_core_log(line);
      g_load_graph->failed_cycle = true;
      return nullptr;
    }
    return optional ? trt_resolve_export(module, symbol, ordinal)
                    : trt_resolve_module(nullptr, module, symbol, ordinal);
  }

  // Respect the loaded image and normal sibling DLL search in either path.
  trt_image* img = trt_images_find(module);
  if (!img) img = try_load_sibling(module);
  if (img) {
    const auto* resolver = optional ? trt_runtime_export_resolver() : &g_rs;
    void* fn = trt_pe_find_export(g_be, resolver, img, symbol, ordinal);
    if (fn || optional) return fn;
  }
  return optional || trt_runtime_depot_has_source(module)
      ? trt_resolve_export(module, symbol, ordinal)
      : trt_resolve_module(nullptr, module, symbol, ordinal);
}

void* trt_resolve_full(void*, const char* module, const char* symbol, u16 ordinal) {
  return resolve_guest_symbol(module, symbol, ordinal, false);
}

const trt_resolver* trt_runtime_export_resolver(void) {
  static const trt_resolver resolver{nullptr,
      [](void*, const char* module, const char* symbol, u16 ordinal) -> void* {
    return resolve_guest_symbol(module, symbol, ordinal, true);
  }};
  return &resolver;
}

// ---------------------------------------------------------------------------
// loading
// ---------------------------------------------------------------------------

static void discard_staged_dlls(dll_load_graph& graph, size_t first, size_t order_start) {
  while (graph.dlls.size() > first) {
    if (auto* image = graph.dlls.back().image) trt_unmap(g_be, image);
    graph.dlls.pop_back();
  }
  graph.load_order.resize(order_start);
}

static void* resolve_depot_x64(void*, const char* module, const char* symbol, u16 ordinal) {
  // These verified Microsoft DLLs import __dllonexit and other stateful
  // MSVCRT functions. Mixing the guest allocator with host MSVCRT corrupts
  // the host heap when the CRT initializes its DLL exit table.
  if (module && (ieq(module, "msvcrt.dll") || ieq(module, "msvcrt")))
    return trt_resolve_system_export("msvcrt.dll", symbol, ordinal);
  return trt_runtime_export_resolver()->resolve(nullptr, module, symbol, ordinal);
}

static trt_image* stage_dll(dll_load_graph& graph, const char* path,
                            const char* name, bool run_entry) {
  if (strlen(path) >= sizeof(g_images[0].path)) {
    char line[320];
    snprintf(line, sizeof(line), "trt: guest image %s failed to map (path exceeds registry limit)", name);
    trt_core_log(line);
    return nullptr;
  }
  if (auto* image = trt_images_find_path(path)) return image;
  if (auto* pending = find_staged_dll(name, path)) return pending->image;
  if (graph.dlls.size() + trt_images_count() >= TRT_MAX_GUEST_IMAGES) {
    char line[320];
    snprintf(line, sizeof(line), "trt: guest image %s failed to map (image registry full)", name);
    trt_core_log(line);
    return nullptr;
  }

  const auto* from_depot = depot_image_at_path(path, name);
  size_t size = 0;
  const size_t max_file_size = from_depot ? 16 * 1024 * 1024 : SIZE_MAX;
  std::unique_ptr<u8, decltype(&free)> file(read_whole_file(path, &size, max_file_size), &free);
  if (!file) {
    char line[320];
    snprintf(line, sizeof(line), "trt: cannot read %s", path);
    trt_core_log(line);
    return nullptr;
  }
  if (g_guest_machine && dll_machine(file.get(), size, from_depot != nullptr) != g_guest_machine) {
    char line[320];
    snprintf(line, sizeof(line), "trt: guest image %s failed to map (invalid PE or architecture mismatch, expected 0x%04x)",
             name, unsigned(g_guest_machine));
    trt_core_log(line);
    return nullptr;
  }
  if (from_depot && !depot_hash_matches(*from_depot, file.get(), size)) {
    char line[320];
    snprintf(line, sizeof(line), "trt: guest image %s failed to map (runtime depot checksum mismatch)", name);
    trt_core_log(line);
    return nullptr;
  }

  // Path arguments in recursive resolution often refer to stack buffers.
  // Store stable copies until the graph has been published.
  const size_t slot = graph.dlls.size();
  const size_t order_start = graph.load_order.size();
  auto& pending = graph.dlls.emplace_back(staged_dll{name, path, run_entry});
  // Each depot dependency must pass the catalog lookup independently.
  LoadDirGuard dir_guard(from_depot ? nullptr : path);
  static const trt_resolver depot_x64{nullptr, &resolve_depot_x64};
  ++g_load_depth;
  const int rc = from_depot && g_guest_machine == TRT_PE_MACHINE_X64
      ? trt_map_pe64_for_dll_strict(g_be, &depot_x64, file.get(), size, &pending.image,
                                    &pending.exports)
      : trt_map_pe_for_dll(g_be, &g_rs, file.get(), size, &pending.image, &pending.exports);
  --g_load_depth;
  file.reset();
  if (rc != TRT_OK || !pending.image || graph.failed_cycle) {
    discard_staged_dlls(graph, slot, order_start);
    char line[320];
    snprintf(line, sizeof(line), "trt: guest image %s failed to map (%s)",
             name, trt_errstr(rc == TRT_OK ? TRT_ERR_IMPORT : rc));
    trt_core_log(line);
    return nullptr;
  }
  if (from_depot) trt_core_log((std::string("trt: runtime depot supplied ") + name).c_str());
  graph.load_order.push_back(slot);
  return pending.image;
}

static void attach_dll(trt_image* img, const char* base, bool run_entry, int slot) {
  // PE32 code runs through the clean-room x86 interpreter. In load-only mode
  // (corpus dry-run) nothing executes, exactly like the PE64 path.
  if (img->is_pe32 && !g_run_image_code) {
    char line[320];
    snprintf(line, sizeof(line),
             "trt: %s is PE32: load-only (x86 engine armed, code not run)",
             base);
    trt_core_log(line);
  }
  // TLS callbacks, then the entry point (DllMain for a DLL). The legacy 32-bit
  // runner executes a private copy and copies the guest's data writes back
  // into the image, which is sealed RX at this point: unseal for that window
  // and re-seal afterwards, so no page is ever writable and executable.
  if (img->is_pe32 && g_run_image_code &&
      trt_unseal_image(g_be, img) != TRT_OK) return;
  if (img->is_pe32 && g_run_image_code) {
    const u32 hinst = img->guest_base;
    for (int i = 0; i < img->tls_callback_count; ++i) {
      const u32 args[3] = {hinst, 1, 0};
      const u32 cb_va = img->guest_base + (u32)img->tls_callback_rvas[i];
      u32 eax = 0;
      const int rc = trt_x86_run_cdecl(img, cb_va, args, 200000, &eax);
      char line[288];
      snprintf(line, sizeof(line),
               "trt: PE32 TLS callback %d on %s rc=%d eax=%u", i, base, rc, eax);
      trt_core_log(line);
    }
    if (run_entry && img->entry_rva) {
      const u32 args[3] = {hinst, 1u, 0};  // DLL_PROCESS_ATTACH
      u32 eax = 0;
      const int rc = trt_x86_run_cdecl(
          img, img->guest_base + (u32)img->entry_rva, args, 1000000, &eax);
      char line[320];
      snprintf(line, sizeof(line),
               "trt: PE32 %s entry call rc=%d eax=%u", base, rc, eax);
      trt_core_log(line);
    }
  }
  if (!img->is_pe32 && g_run_image_code)
    for (int i = 0; i < img->tls_callback_count; ++i) {
      void* cb = img->base + img->tls_callback_rvas[i];
      trt_call_guest_img(cb, img, (u64)(uintptr_t)img->base, 1, 0, 0);
    }
  // .153: steam_api64.dll's DllMain hangs (pure spin, zero API calls -
  // proven by .151/.152 diagnostics) and wedges the launch. Skip its
  // entry call; the game's SteamAPI_Init is the real init path. Logged
  // loudly so the skip is visible. If SteamAPI_Init needs DllMain init,
  // its failure mode will say so.
  const bool skip_entry = (base && ieq(base, "steam_api64.dll"));
  if (skip_entry) {
    char skipline[320];
    snprintf(skipline, sizeof(skipline),
             "trt: %s entry call SKIPPED (.153 hang workaround)", base);
    trt_core_log(skipline);
  }
  if (!img->is_pe32 && run_entry && g_run_image_code && img->entry_rva && !skip_entry) {
    void* handle = trt_images_handle(img);
    char line[320];
    snprintf(line, sizeof(line),
             "trt: %s entry call handle=%p reason=1 (DLL_PROCESS_ATTACH)",
             base, handle);
    trt_core_log(line);
    // .151 diagnostic: a DllMain that never returns wedges the launch
    // (and the server thread) with zero log output. Watchdog thread:
    // if the entry call is still running after 2/4/6s, leave a
    // (.152: was 10/30/60 — the OS kills a hung UWP app at ~5-10s,
    // so the 10s mark never fired under .151)
    // marker via the allocation-free trace writer (survives a stuck
    // g_file_mu). Detached; exits early when the call returns.
    auto entry_done = std::make_shared<std::atomic<bool>>(false);
    {
      std::string wd_name(base);
      std::thread([entry_done, wd_name]() {
        const int marks[3] = {2, 4, 6};
        int waited = 0;
        for (int i = 0; i < 3; ++i) {
          const int sleep_s = marks[i] - waited;
          std::this_thread::sleep_for(std::chrono::seconds(sleep_s));
          waited = marks[i];
          if (entry_done->load()) return;
          char wline[256];
          snprintf(wline, sizeof(wline),
                   "TRACE DLLMAIN-HANG: %s entry call still running after %ds",
                   wd_name.c_str(), marks[i]);
          trt_trace(wline);
        }
      }).detach();
    }
    const u64 rc_entry = trt_call_guest_img(img->base + img->entry_rva, img,
                                        (u64)(uintptr_t)handle, 1, 0, 0);
    entry_done->store(true);
    snprintf(line, sizeof(line), "trt: %s entry returned 0x%llx", base,
             (unsigned long long)rc_entry);
    trt_core_log(line);
    if (rc_entry != 0 && slot >= 0) {
      std::lock_guard<std::timed_mutex> lk(g_img_mu);
      if (slot < g_image_count && g_images[slot].img == img) {
        g_images[slot].entry_called = true;
      }
    }
  }
}

trt_image* trt_load_pe(const char* host_path, const char* guest_name, int run_entry) {
  if (!g_be || !host_path || !host_path[0]) return nullptr;
  const char* name = base_name(guest_name ? guest_name : host_path);
  if (g_load_graph) return stage_dll(*g_load_graph, host_path, name, run_entry != 0);

  // .285 FIX 75: TIMED ACQUISITION am Ladepfad-Kernpunkt. Die .37/.39-
  // Runden frierten den Boot MITTLERWEILE im msvcp-Import-Bind ein
  // (kein TLS-grow, keine g_teb_mu-Blockade, 'PARKED none') => Verdacht
  // fiel auf DIESE Load-Transaktionssperre: haelt ein anderer Thread
  // g_dll_load_mu (oder eine Inversions-Partner-Sperre) fuer immer,
  // steht der Loader hier still. Blockiert wird es JETZT benannt.
  std::unique_lock<std::recursive_timed_mutex> lock(g_dll_load_mu, std::defer_lock);
  for (int slow = 0; !lock.try_lock_for(std::chrono::milliseconds(250)); ) {
    if (++slow == 4) {
      static std::atomic<unsigned> s_load_waits{0};
      if (s_load_waits.fetch_add(1) < 8) {
        char wm[176];
        snprintf(wm, sizeof(wm),
                 "DLL load: g_dll_load_mu blocked >1s tid=%lu (FIX 75)",
                 (unsigned long)trt_GetCurrentThreadId());
        trt_core_log(wm);
      }
    }
  }
  dll_load_graph graph;
  trt_image* image;
  {
    struct active_graph_scope {
      ~active_graph_scope() { g_load_graph = nullptr; }
    } scope;
    g_load_graph = &graph;
    image = stage_dll(graph, host_path, name, run_entry != 0);
  }
  if (!image || graph.dlls.empty()) return image;
  for (const size_t index : graph.load_order) {
    if (trt_protect_image(g_be, graph.dlls[index].image) != TRT_OK) {
      char line[320];
      snprintf(line, sizeof(line), "trt: guest image %s failed to map (protect failed)",
               graph.dlls[index].name.c_str());
      trt_core_log(line);
      discard_staged_dlls(graph, 0, 0);
      return nullptr;
    }
  }

  int first;
  {
    std::lock_guard<std::timed_mutex> registry_lock(g_img_mu);
    if (g_image_count + graph.dlls.size() > TRT_MAX_GUEST_IMAGES) {
      char line[320];
      snprintf(line, sizeof(line), "trt: guest image %s failed to map (image registry full)", name);
      trt_core_log(line);
      discard_staged_dlls(graph, 0, 0);
      return nullptr;
    }
    first = g_image_count;
    for (const size_t index : graph.load_order) {
      auto& pending = graph.dlls[index];
      trt_register_image_unwind(g_be, pending.image);
      auto& entry = g_images[g_image_count++];
      entry = {};
      snprintf(entry.name, sizeof(entry.name), "%s", pending.name.c_str());
      snprintf(entry.path, sizeof(entry.path), "%s", pending.path.c_str());
      entry.img = pending.image;
      entry.handle = guest_image_handle(*pending.image);
      entry.is_dll = true;
    }
  }
  for (const size_t index : graph.load_order) {
    auto& pending = graph.dlls[index];
    LoadDirGuard dir_guard(pending.path.c_str());
    attach_dll(pending.image, pending.name.c_str(), pending.run_entry, first++);
  }
  return image;
}

int trt_images_disable_thread_calls(void* handle) {
  if (!handle) return 0;
  if (trt_images_is_synthetic(handle)) return 1;
  const u64 hv = (u64)(uintptr_t)handle;
  std::lock_guard<std::timed_mutex> lk(g_img_mu);
  for (int i = 0; i < g_image_count; ++i) {
    if (g_images[i].handle == handle ||
        (g_images[i].img && (u64)(uintptr_t)g_images[i].img->base == hv)) {
      g_images[i].thread_calls_disabled = true;
      return 1;
    }
  }
  return 0;
}

void trt_images_notify_thread(int reason) {
  if (!g_run_image_code) return;
  if (reason != 2 && reason != 3) return;
  std::unique_lock<std::recursive_timed_mutex> load_lock(g_dll_load_mu,
                                                          std::defer_lock);
  for (int slow = 0; !load_lock.try_lock_for(std::chrono::milliseconds(250)); ) {
    if (++slow == 4) {
      static std::atomic<unsigned> s_notify_waits{0};
      if (s_notify_waits.fetch_add(1) < 8) {
        char wm[192];
        snprintf(wm, sizeof(wm),
                 "DLL notify: g_dll_load_mu blocked >1s tid=%lu reason=%d (FIX 100)",
                 (unsigned long)trt_GetCurrentThreadId(), reason);
        trt_core_log(wm);
      }
    }
  }
  struct notify_entry {
    trt_image* img;
    void* handle;
    bool call_entry;
  };
  notify_entry snap[TRT_MAX_GUEST_IMAGES];
  int snap_count = 0;
  {
    std::lock_guard<std::timed_mutex> lk(g_img_mu);
    snap_count = g_image_count;
    for (int i = 0; i < snap_count; ++i) {
      const guest_image& g = g_images[i];
      snap[i].img = g.img;
      snap[i].handle = g.handle;
      snap[i].call_entry = g.is_dll && g.entry_called &&
                           !g.thread_calls_disabled &&
                           g.img && g.img->entry_rva != 0;
    }
  }
  if (reason == 2) {
    for (int i = 0; i < snap_count; ++i) {
      trt_image* img = snap[i].img;
      if (!img) continue;
      if (img->is_pe32) continue;  // M7 Phase 1: no 32-bit code runs natively
      for (int t = 0; t < img->tls_callback_count; ++t) {
        trt_call_guest_img(img->base + img->tls_callback_rvas[t], img,
                           (u64)(uintptr_t)img->base, 2, 0, 0);
      }
      if (snap[i].call_entry) {
        trt_call_guest_img(img->base + img->entry_rva, img,
                           (u64)(uintptr_t)snap[i].handle, 2, 0, 0);
      }
    }
  } else {
    for (int i = snap_count - 1; i >= 0; --i) {
      trt_image* img = snap[i].img;
      if (!img) continue;
      if (img->is_pe32) continue;  // M7 Phase 1: no 32-bit code runs natively
      if (snap[i].call_entry) {
        trt_call_guest_img(img->base + img->entry_rva, img,
                           (u64)(uintptr_t)snap[i].handle, 3, 0, 0);
      }
      for (int t = 0; t < img->tls_callback_count; ++t) {
        trt_call_guest_img(img->base + img->tls_callback_rvas[t], img,
                           (u64)(uintptr_t)img->base, 3, 0, 0);
      }
    }
  }
}

// Load-only mode toggle: 0 = map/bind/seal without running TLS callbacks or
// DllMain (corpus dry-run), 1 (default) = full boot semantics.
void trt_set_image_code_run(int enable) { g_run_image_code = enable ? 1 : 0; }

void trt_images_reset(void) {
  // M7 Phase 1: the guest-VA reservations belong to the registry's images;
  // a reset orphans those images, so their guest ranges become free again.
  // (The trap registry is NOT reset: trap addresses in already-mapped IATs
  // stay valid for the process lifetime.)
  trt_pe32_guest_reset();
  trt_crypto_keys_reset();
  trt_ntdll_reset_ldr_trace();
  trt_thunk_reset_launch_counts();
  trt_dynamic_reset();
  std::lock_guard<std::timed_mutex> lk(g_img_mu);
  g_image_count = 0;
  g_main_image = nullptr;
  g_set_dll_dir[0] = 0;
  g_content_image_rel_dir[0] = 0;
  memset(g_extra_dll_dirs, 0, sizeof(g_extra_dll_dirs));
  g_load_dir_depth = 0;
  g_load_depth = 0;
}

// ---------------------------------------------------------------------------
// calling guest code from host code
// ---------------------------------------------------------------------------

u64 trt_call_guest(void* fn, u64 a, u64 b, u64 c, u64 d) {
  ++g_guest_call_depth;
  const u64 r = trt_call_guest_img(fn, nullptr, a, b, c, d);
  --g_guest_call_depth;
  return r;
}

#if defined(_WIN32)
namespace {
thread_local void** g_saved_native_tls = nullptr;
}  // namespace

// .239 diagnostic: the native TLS array saved by trt_call_guest_img.
void* trt_guest_tls_native_saved(void) { return g_saved_native_tls; }

void trt_restore_native_tls(void) {
  if (!g_saved_native_tls) return;
  auto* const teb_tls_slot = reinterpret_cast<void** volatile*>(
      __readgsqword(0x30) + 0x58);
  *teb_tls_slot = g_saved_native_tls;
  g_saved_native_tls = nullptr;
}

extern "C" void** trt_enter_native_tls(void) {
  void** const native = g_saved_native_tls;
  if (!native) return nullptr;
  auto* const teb_tls_slot = reinterpret_cast<void** volatile*>(
      __readgsqword(0x30) + 0x58);
  void** const cur = *teb_tls_slot;
  if (!cur || cur == native) return nullptr;
  // .261 FIX 57: the bridge crossing is the finest-grained observation
  // point for the foreign flip. While guest code runs, TEB+0x58 must be
  // THIS thread's guest array; anything else means the OS re-pointed it
  // between two bridge crossings - the flip class invisible to the
  // victim's debug watchpoint (proven .18/.19 AND again in .20: Dr0/Dr7
  // armed + registry intact at the repair, zero trap hits for it, JIT
  // cafebabe null-read on the JavaMain thread). The .240 leave
  // re-acquires the current guest array, so the call still heals itself;
  // this line only NAMES the event (rate-limited) with the bridge
  // context so the next round proves whether the .261 exhaustion burn
  // closed the class or pinpoints what still writes TEB+0x58.
  {
    void** const guest_expected = trt_guest_tls_array();
    if (guest_expected && cur != guest_expected) {
      static unsigned s_bridge_flip = 0;
      if (s_bridge_flip < 32) {
        ++s_bridge_flip;
        char bl[240];
        snprintf(bl, sizeof(bl),
                 "tlsflip: FOREIGN array at bridge enter: cur=%p guest=%p native=%p own_cur=%lu (tid=%u)",
                 (void*)cur, (void*)guest_expected, (void*)native,
                 trt_tls_registry_owner(cur),
                 (unsigned)::GetCurrentThreadId());
        trt_core_log(bl);
      }
    }
  }
  *teb_tls_slot = native;
  return cur;
}

extern "C" void trt_leave_native_tls(void** saved_guest) {
  if (!saved_guest) return;
  auto* const teb_tls_slot = reinterpret_cast<void** volatile*>(
      __readgsqword(0x30) + 0x58);
  void** const cur_native = *teb_tls_slot;
  // .240: the array saved at enter can be retired by a grow that ran during
  // the native call (mid-guest sync). Re-acquire the thread's CURRENT guest
  // array instead of restoring a stale one.
  void** const guest_now = trt_guest_tls_array();
  if (cur_native && cur_native != guest_now) {
    g_saved_native_tls = cur_native;
    trt_guest_tls_bind_host_slots(cur_native, guest_now);
  }
  *teb_tls_slot = guest_now ? guest_now : saved_guest;
}

// .243 FIX 41: TEB+0x58 can be re-pointed at a foreign array WHILE the
// guest runs. trt itself never writes an unknown pointer there (every trt
// path writes either ts.slots or a value previously read from the TEB),
// so the OS TLS machinery (lazy dynamic-TLS expansion / loader walk) is
// the only remaining writer (.242 evidence: saved=...71445B0 with
// native_saved=...721C9C0, fault at jvm.dll+0xa7f494 with rax=the foreign
// array and rdx=0x401). The guest's high static-TLS reads (HotSpot index
// 1025) then run past the small foreign array: the .239-.242 fault
// family. Repair on first-chance AV: fold the host slot values the OS
// wrote into the foreign array back into the guest array, learn the new
// native pointer, re-point the TEB, and re-point every register that
// still holds the foreign array (the faulting sequence loaded it from
// gs:[0x58]) so the restarted instruction reads the guest array.
static int tls_read_slot_guarded(void** arr, size_t idx, void** out) {
  if (!arr) return 0;
  __try { *out = arr[idx]; return 1; }
  __except (EXCEPTION_EXECUTE_HANDLER) { return 0; }
}

static int tls_read_qword_guarded(void* addr, u64* out) {
  if (!addr) return 0;
  __try { *out = *(u64*)addr; return 1; }
  __except (EXCEPTION_EXECUTE_HANDLER) { return 0; }
}

// .245 FIX 43: forensics for the fault the repair cannot see: when the
// TEB is already healthy and the guest still faults reading a high TLS
// index, the fault ran through a CACHED stale array (register/stack).
// Dump slot 1025 of the live pointer AND of the registry array so the
// next log names which array held the garbage (0x48/-1 = heap metadata
// past an undersized allocation).
extern "C" void trt_tls_dump_slot(const char* tag, CONTEXT* ctx) {
  const unsigned long tid = (unsigned long)::GetCurrentThreadId();
  auto* const teb_tls_slot = reinterpret_cast<void** volatile*>(
      __readgsqword(0x30) + 0x58);
  void** const active = *teb_tls_slot;
  void** const reg = trt_tls_registry_slots(tid);
  void* a1025 = nullptr;
  void* r1025 = nullptr;
  const int ok_a = tls_read_slot_guarded(active, 1025, &a1025);
  const int ok_r = tls_read_slot_guarded(reg, 1025, &r1025);
  char rl[256];
  snprintf(rl, sizeof(rl),
           "tlsdiag: %s tid=%lu active=%p reg=%p own=%lu slot1025: active=%s%p reg=%s%p",
           tag ? tag : "?", tid, (void*)active, (void*)reg,
           trt_tls_registry_owner(active),
           ok_a ? "" : "UNMAPPED ", a1025, ok_r ? "" : "UNMAPPED ", r1025);
  trt_core_log(rl);
  // .246 FIX 44: hunt the STALE array the fault actually ran through. The
  // mis-loaded slot value sits in a register (e.g. rax = 0x48); the stale
  // array is the one whose slot 1025 contains EXACTLY that garbage. Scan
  // the faulting stack for such candidates and name their owner.
  static unsigned s_diag_calls = 0;
  if (ctx && s_diag_calls < 8) {
    ++s_diag_calls;
    const u64 garbage = (u64)ctx->Rax;
    if (garbage) {
      const u64 sp = ctx->Rsp;
      for (unsigned off = 0; off <= 0x100; off += 8) {
        u64 v = 0;
        if (!tls_read_qword_guarded((void*)(sp + off), &v)) continue;
        void** cand = reinterpret_cast<void**>(v);
        if (!cand || cand == active || cand == reg) continue;
        // .252 FIX 50: VirtualQuery FIRST - probing unmapped candidates
        // with guarded reads flooded the first-chance path (the .11-.
        //15 rounds' apparent 'corruption cascade' at trt_tls_dump_slot
        // was THIS scan's own probe faults, echoed by the secondary
        // VEH logger and drowning the real crash entries). Only probe
        // candidates on committed, readable pages.
        MEMORY_BASIC_INFORMATION cm{};
        if (::VirtualQuery(cand, &cm, sizeof(cm)) == 0 ||
            cm.State != MEM_COMMIT || cm.Protect == 0 ||
            (cm.Protect & (PAGE_NOACCESS | PAGE_GUARD))) continue;
        MEMORY_BASIC_INFORMATION cm2{};
        if (::VirtualQuery(reinterpret_cast<char*>(cand) + 0x2008,
                            &cm2, sizeof(cm2)) == 0 ||
            cm2.State != MEM_COMMIT || cm2.Protect == 0 ||
            (cm2.Protect & (PAGE_NOACCESS | PAGE_GUARD))) continue;
        void* s = nullptr;
        if (!tls_read_slot_guarded(cand, 1025, &s)) continue;
        if ((u64)(uintptr_t)s != garbage) continue;
        char cl[224];
        snprintf(cl, sizeof(cl),
                 "tlsdiag: STALE-ARRAY-CANDIDATE rsp+%03x=%p own=%lu slot1025=%p",
                 off, (void*)cand, trt_tls_registry_owner(cand), s);
        trt_core_log(cl);
      }
    }
  }
}

extern "C" int trt_tls_flip_trap(void* writer_pc) {
  // .247 FIX 45: runs from the first-chance VEH on the hardware write-
  // watchpoint on TEB+0x58 (armed per guest thread, pe_loader sync). The
  // trap fires ON the write: a legit trt write (host-exe writer, or a
  // write of the thread's registry array) is kept as-is; a FOREIGN
  // write (OS loader TLS expansion) is reverted IMMEDIATELY so not a
  // single guest instruction can read or write through the small OS
  // array. This closes the class the fault-triggered repairs could
  // never close: mapped OOB accesses through the foreign array corrupt
  // silently and their damage surfaces later, far from the cause.
  const unsigned long tid = (unsigned long)::GetCurrentThreadId();
  void** const guest_arr = trt_tls_registry_slots(tid);
  if (!guest_arr) {
    // .259 FIX 55 DIAG: this decline is silent today. If the trapping
    // thread is really a guest-TLS thread (registry race/loss), its
    // foreign flip survives un-reverted and the guest later reads OOB
    // through the small OS array (.18 round 19:02 UTC: tid=6972,
    // repair#1 with 0 GPRs re-pointed only AFTER the garbage had been
    // dereferenced; NO tlsflip-revert line preceded it).
    static unsigned s_noreg = 0;
    if (s_noreg < 16) {
      ++s_noreg;
      char rl[192];
      snprintf(rl, sizeof(rl),
               "tlsflip: trap on tid=%lu WITHOUT registry entry (value=%p)"
               " - flip NOT reverted",
               tid, (void*)*reinterpret_cast<void** volatile*>(
                        __readgsqword(0x30) + 0x58));
      trt_core_log(rl);
    }
    return 0;  // not a guest-TLS thread: not our trap
  }
  auto* const teb_tls_slot = reinterpret_cast<void** volatile*>(
      __readgsqword(0x30) + 0x58);
  void** const active = *teb_tls_slot;
  if (active == guest_arr) return 1;  // legit write (to the guest array)
  static u64 s_host_lo = 0, s_host_hi = 0;
  if (!s_host_lo) {
    HMODULE hm = ::GetModuleHandleW(nullptr);
    if (hm) {
      const u8* base = reinterpret_cast<const u8*>(hm);
      const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
      if (dos->e_magic == IMAGE_DOS_SIGNATURE) {
        const auto* nth = reinterpret_cast<const IMAGE_NT_HEADERS*>(
            base + dos->e_lfanew);
        s_host_lo = (u64)(uintptr_t)base;
        s_host_hi = s_host_lo + nth->OptionalHeader.SizeOfImage;
      }
    }
  }
  const u64 pc = (u64)(uintptr_t)writer_pc;
  if (s_host_lo && pc >= s_host_lo && pc < s_host_hi) {
    // trt's own restore (img exit / native swap): keep semantics.
    return 1;
  }
  *teb_tls_slot = guest_arr;  // revert the foreign flip before it bites
  static unsigned s_flips = 0;
  ++s_flips;
  if (s_flips <= 64) {
    char rl[224];
    snprintf(rl, sizeof(rl),
             "tlsflip: FOREIGN write to ThreadLocalStoragePointer reverted:"
             " writer_pc=%p value=%p -> guest=%p (tid=%lu flip#%u)",
             writer_pc, (void*)active, (void*)guest_arr, tid, s_flips);
    trt_core_log(rl);
  }
  return 1;
}

extern "C" int trt_tls_foreign_repair_if_needed(CONTEXT* ctx) {
  // .244 FIX 42: NO thread_local reads here - t_tls_state and
  // g_saved_native_tls are reached through TEB+0x58, the very pointer
  // under repair; the .243 snapshot guard ran blind through the corrupted
  // TEB (inited=0/guest=0 in the .243 crash log) and declined every repair.
  // TLS-free sources only: GetCurrentThreadId (syscall), the global
  // tid->slots registry maintained by the sync, the faulting CONTEXT, and
  // the guest image ranges. bind_host_slots is deliberately NOT called:
  // it walks the module list under the loader lock - fatal inside a
  // first-chance handler if the corruption came from the loader itself.
  const unsigned long tid = (unsigned long)::GetCurrentThreadId();
  auto* const teb_tls_slot = reinterpret_cast<void** volatile*>(
      __readgsqword(0x30) + 0x58);
  void** const active = *teb_tls_slot;
  if (!active) return 0;
  void** const guest_arr = trt_tls_registry_slots(tid);
  if (!guest_arr) return 0;            // thread never materialized guest TLS
  if (active == guest_arr) {
    // .259 FIX 55 DIAG: TEB healthy at a fault that reached the repair -
    // names the un-repairable case: the fault already dereferenced
    // garbage loaded via a stale/foreign array, no register holds the
    // array pointer, so the identical fault re-fires (the .18 loop).
    static unsigned s_healthy = 0;
    if (s_healthy < 8) {
      ++s_healthy;
      char rl[224];
      snprintf(rl, sizeof(rl),
               "tlsfix: decline (TEB healthy) at fault tid=%lu pc=%p"
               " rax=%llx rcx=%llx rdx=%llx",
               tid, ctx ? (void*)(uintptr_t)ctx->Rip : nullptr,
               ctx ? (unsigned long long)ctx->Rax : 0ULL,
               ctx ? (unsigned long long)ctx->Rcx : 0ULL,
               ctx ? (unsigned long long)ctx->Rdx : 0ULL);
      trt_core_log(rl);
    }
    return 0;   // healthy
  }
  // Only repair faults INSIDE guest images: a host-context fault with the
  // native array live must not be re-pointed at the guest array.
  const u64 pc = ctx ? (u64)ctx->Rip : 0;
  bool in_guest = false;
  const int img_count = trt_images_count();
  for (int i = 0; i < img_count; ++i) {
    const trt_image* img = trt_images_nth(i);
    if (!img || !img->base) continue;
    const u64 lo = (u64)(uintptr_t)img->base;
    if (pc >= lo && pc < lo + img->size_of_image) { in_guest = true; break; }
  }
  if (!in_guest) return 0;
  static unsigned s_repairs = 0;
  if (s_repairs >= 64) return 0;  // never loop forever on a bad case
  ++s_repairs;
  *teb_tls_slot = guest_arr;
  unsigned regs_fixed = 0;
  if (ctx) {
    const DWORD64 from = (DWORD64)(uintptr_t)active;
    const DWORD64 to = (DWORD64)(uintptr_t)guest_arr;
    DWORD64* const regs[] = {&ctx->Rax, &ctx->Rcx, &ctx->Rdx, &ctx->Rbx,
                             &ctx->Rsi, &ctx->Rdi, &ctx->Rbp, &ctx->R8,
                             &ctx->R9, &ctx->R10, &ctx->R11, &ctx->R12,
                             &ctx->R13, &ctx->R14, &ctx->R15};
    for (DWORD64* r : regs) {
      if (*r == from) { *r = to; ++regs_fixed; }
    }
  }
  MEMORY_BASIC_INFORMATION mbi{};
  unsigned long long foreign_bytes = 0;
  if (::VirtualQuery(active, &mbi, sizeof(mbi)) != 0)
    foreign_bytes = (unsigned long long)mbi.RegionSize;
  const unsigned long own_active = trt_tls_registry_owner(active);
  char rl[288];
  snprintf(rl, sizeof(rl),
           "tlsfix: FOREIGN ThreadLocalStoragePointer repaired: active=%p -> guest=%p"
           " (tid=%lu own=%lu foreign_region=%llu bytes, %u GPR(s) re-pointed, repair#%u)",
           (void*)active, (void*)guest_arr, tid, own_active, foreign_bytes,
           regs_fixed, s_repairs);
  trt_core_log(rl);
  {
    // .259 FIX 55 DIAG: was the TEB+0x58 write-watchpoint still armed
    // when the repair ran? A silent disarm (an exception path leaving
    // Dr7 cleared) would explain flips the trap never reverts.
    static unsigned s_wp = 0;
    if (s_wp < 8) {
      ++s_wp;
      CONTEXT dbg{};
      dbg.ContextFlags = CONTEXT_DEBUG_REGISTERS;
      if (::GetThreadContext(::GetCurrentThread(), &dbg)) {
        char wl[192];
        snprintf(wl, sizeof(wl),
                 "tlsfix: watchpoint at repair: Dr0=%llx Dr7=%llx"
                 " (want Dr0=%llx)",
                 (unsigned long long)dbg.Dr0,
                 (unsigned long long)dbg.Dr7,
                 (unsigned long long)(__readgsqword(0x30) + 0x58));
        trt_core_log(wl);
      }
    }
  }
  return 1;
}
#else
void trt_restore_native_tls(void) {}
extern "C" void** trt_enter_native_tls(void) { return nullptr; }
extern "C" void trt_leave_native_tls(void** saved_guest) { (void)saved_guest; }
#endif

u64 trt_call_guest_img(void* fn, trt_image* img, u64 a, u64 b, u64 c, u64 d) {
  if (!fn) return 0;
#if defined(_WIN32)
  // the host IS Win64: the guest ABI is the host ABI, except gs:[0x58]
  // (ThreadLocalStoragePointer) must point to THIS OS thread's guest .tls
  // array with native static TLS pointers preserved in the reserved prefix.
  (void)img;
  void** guest_tls = trt_guest_tls_array();
  // NT_TIB.Self points at the actual TEB, even while its TLS vector is
  // temporarily replaced. Use SEH cleanup since a guest can fault or exit
  // through the host's nonlocal exit trap.
  auto* const teb_tls_slot = reinterpret_cast<void** volatile*>(
      __readgsqword(0x30) + 0x58);
  void** const saved = *teb_tls_slot;
  const bool outer = g_saved_native_tls == nullptr;
  if (outer) g_saved_native_tls = saved;
  const bool swapped = guest_tls && saved != guest_tls;
  if (swapped) {
    trt_guest_tls_bind_host_slots(g_saved_native_tls, guest_tls);
    *teb_tls_slot = guest_tls;
  }
#if defined(_WIN32)
  // .242 DIAG: bei jedem img-Eintritt/-Austritt den echten TEB-TLS-Zeiger
  // loggen. Der .241-Lauf zeigte: der JavaMain-Thread hatte beim Trampolin-
  // Eintritt eine korrekt gesyncte Ablage, aber ZUR FAULT-ZEIT (erster
  // HotSpot-TLS-Zugriff, Index 1025) zeigte TEB+0x58 woanders hin. Diese
  // Zeilen klammern die Gast-Funktion ein, WAHREND der der Zeiger umgebogen
  // wird. Rate-Limit gegen Log-Flut.
  {
    static unsigned s_tlsdbg = 0;
    if (s_tlsdbg < 400) {
      ++s_tlsdbg;
      char dl[224];
      snprintf(dl, sizeof(dl),
               "tlsdbg: enter tid=%u fn=%p slot_now=%p guest=%p saved=%p swapped=%d own=%lu",
               (unsigned)::GetCurrentThreadId(), (void*)fn,
               (void*)*teb_tls_slot, (void*)guest_tls, (void*)saved, (int)swapped,
               trt_tls_registry_owner(reinterpret_cast<void**>(saved)));
      trt_core_log(dl);
    }
  }
#endif
  using guest_fn = u64 (*)(u64, u64, u64, u64);
  __try {
    return reinterpret_cast<guest_fn>(fn)(a, b, c, d);
  } __finally {
#if defined(_WIN32)
    {
      static unsigned s_tlsdbg2 = 0;
      if (s_tlsdbg2 < 400) {
        ++s_tlsdbg2;
        char dl[224];
        snprintf(dl, sizeof(dl),
                 "tlsdbg: exit  tid=%u fn=%p slot_now=%p saved=%p",
                 (unsigned)::GetCurrentThreadId(), (void*)fn,
                 (void*)*teb_tls_slot, (void*)saved);
        trt_core_log(dl);
      }
    }
#endif
    if (swapped) *teb_tls_slot = saved;
    if (outer) g_saved_native_tls = nullptr;
  }
#else
  // Linux test harness: the host is SysV, the guest is Win64. Marshal
  // rcx/rdx/r8/r9 and keep the stack correct for the Win64 callee:
  //   - Win64 requires rsp % 16 == 0 AT THE CALL INSTRUCTION, so the callee
  //     enters with rsp % 16 == 8. The old "subq $40" left rsp % 16 == 8 at
  //     the call (entry rsp % 16 == 0) — the guest booted "fine" until real
  //     MSVC code (dstorage.dll DllMain -> QueryPerformanceCounter) ran a
  //     movaps prologue and faulted. STAGE 6 run-depth found this; the
  //     load-only corpus never could (it never executed the entry).
  //   - 32 bytes of shadow space, exactly what Win64 guarantees.
  //   - the args are read through MEMORY constraints, because with a
  //    register constraint the compiler may allocate the base pointer to
  //    rcx and the first "mov 0(%[buf]), %rcx" would destroy the pointer
  //    before the next argument is read;
  //  - the args are read BEFORE %rsp is adjusted. The compiler computes
  //    the memory addresses relative to the current %rsp, so touching %rsp
  //    first makes every address stale (the guest then gets garbage).
  u64 args[4] = {a, b, c, d};
  u64 ret = 0;
  ++g_guest_call_depth;
  // Linux EH boundary: a C++ exception escaping the guest must not unwind
  // host ELF frames (the host personality cannot walk Win64 frames and a
  // forced-unwind would run guest destructors twice). setjmp BEFORE the call;
  // when an escaped exception longjmps here, the call reports a synthetic
  // error return instead of unwinding into the host. The pad must be armed
  // with a setjmp-local copy of the jmp_buf: setjmp may leave the buffer
  // incomplete until it returns (measured raccoin-ehfix14: arming with the
  // buffer itself and longjmping before setjmp filled it = SIGSEGV).
  jmp_buf eh_jb;
  const unsigned char eh_prev_active = g_eh_escape.active;
  jmp_buf eh_prev_jb;
  if (eh_prev_active) memcpy(eh_prev_jb, g_eh_escape.jb, sizeof(jmp_buf));
  if (setjmp(eh_jb) == 0) {
    g_eh_escape.active = 1;
    memcpy(g_eh_escape.jb, eh_jb, sizeof(jmp_buf));
  } else {
    // Escaped C++ exception (UnityPlayer native wrapper-catch emulation):
    // the guest caller sees a synthetic error return instead of a host
    // unwind. Every swallow is logged by the terminal path before jumping.
    g_eh_escape.active = eh_prev_active;
    if (eh_prev_active) memcpy(g_eh_escape.jb, eh_prev_jb, sizeof(jmp_buf));
    extern void trt_eh_retire_resume_records(unsigned depth);
    trt_eh_retire_resume_records(g_guest_call_depth);
    --g_guest_call_depth;
    return 0;
  }
  // STAGE 7: if the image has a guest TEB (TLS directory), point the guest
  // gs base at it for the duration of the call and restore the host gs
  // base after (the host is libc/glibc: its gs base is the thread pointer
  // and MUST come back). r11 is caller-saved in Win64, so it also carries
  // the saved host gs base across the guest call.
  //
  // STAGE 7 (third, onefile-child measured): that r11 carrier was WRONG.
  // r11 is VOLATILE in Win64: guest code legally clobbers it (OrTMM.exe
  // __chkstk even does `xor %r11,%r11` at 0x14000c8dd), so the restore
  // `wrgsbase %r11` wrote 0 back into gs. The guest kept running on gs
  // base 0 until the next TEB read, `mov %gs:0x10,%r11` in the SAME
  // __chkstk, faulted at address 0x10 inside the onefile child right
  // after python313.dll's DllMain returned (gdb-measured live: gs == 0 at
  // RIP 0x14000c8ec). The host gs base now travels in a stack slot at
  // rsp+40 relative to the call rsp: 8 bytes ABOVE the 32-byte shadow
  // space, memory that no Win64-conforming callee writes.
  //
  // STAGE 7 (second): the harness rsp is NOT guaranteed 16-aligned at this
  // asm. Win64 requires rsp % 16 == 0 AT the call instruction; a skewed
  // caller makes the ENTIRE guest stack skewed and the first movaps in any
  // bridge function faults (measured live under gdb: UnityCrashHandler64
  // CRT startup -> QueryPerformanceCounter -> movaps %xmm15,0xa0(%rsp)
  // SIGSEGV). Align rsp, save the original on the guest stack, restore
  // with popq %rsp (pop into rsp: the +8 is overridden by the popped value).
  (void)img;
  const u64 teb = (u64)(uintptr_t)trt_guest_teb_acquire(nullptr);
  asm volatile(
      "movq %[a0], %%rcx\n"
      "movq %[a1], %%rdx\n"
      "movq %[a2], %%r8\n"
      "movq %[a3], %%r9\n"
      "movq %%rsp, %%r10\n"
      "andq $-16, %%rsp\n"
      "subq $8, %%rsp\n"
      "pushq %%r10\n"             // original rsp, recovered with popq %%rsp
      "subq $32, %%rsp\n"
      "testq %[teb], %[teb]\n"
      "jnz 7f\n"
      "call *%[fn]\n"
      "jmp 8f\n"
      "7:\n"
      "rdgsbase %%r11\n"          // save the host thread pointer...
      "movq %%r11, 40(%%rsp)\n"   // ...into the slot above the shadow space
      "wrgsbase %[teb]\n"         // guest gs -> the TEB
      "call *%[fn]\n"
      "movq 40(%%rsp), %%r11\n"   // host gs back (stack, not a volatile reg)
      "wrgsbase %%r11\n"
      "8:\n"
      "addq $32, %%rsp\n"
      "popq %%rsp\n"              // exact original rsp back
      : "=a"(ret)
      : [a0] "m"(args[0]), [a1] "m"(args[1]), [a2] "m"(args[2]),
        [a3] "m"(args[3]), [fn] "r"(fn), [teb] "r"(teb)
      : "rcx", "rdx", "r8", "r9", "r10", "r11", "memory", "cc");
  g_eh_escape.active = eh_prev_active;
  if (eh_prev_active) memcpy(g_eh_escape.jb, eh_prev_jb, sizeof(jmp_buf));
  // Retire this call's EH resume records (and any deeper-nested leftovers):
  // walks can only consume records inside the guest call that created them.
  extern void trt_eh_retire_resume_records(unsigned depth);
  trt_eh_retire_resume_records(g_guest_call_depth);
  --g_guest_call_depth;
  return ret;
#endif
}

} // extern "C"

extern "C" int trt_telemetry_loaded_modules(char* buf, int cap) {
  if (!buf || cap <= 0) return 0;
  int n = 0;
  size_t used = 0;
  const int count = trt_images_count();
  for (int i = 0; i < count && n < 64; ++i) {
    const char* name = trt_images_nth_name(i);
    if (!name) continue;
    const size_t len = strlen(name);
    if (used + len + 2 > static_cast<size_t>(cap)) break;
    memcpy(buf + used, name, len);
    used += len;
    buf[used++] = '\n';
    ++n;
  }
  if (used) buf[used - 1] = '\0';
  else buf[0] = '\0';
  return n;
}

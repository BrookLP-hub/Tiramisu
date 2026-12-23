// tiramisu/src/trt/bridge_ole.cpp
// Minimal COM boot + OLEAUT. See bridge_ole.h.
//
// CoCreateInstance dispatches to registered CLSID personalities; an
// unregistered CLSID fails REGDB_E_CLASSNOTREG with the GUID in the log —
// the fail-visible rule. That log line is how we discover which COM
// classes a game actually needs on console.
#include "bridge_ole.h"
#include "bridge_wasapi.h"
#include "images.h"
#include "thunk.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <mutex>
#include <vector>

#ifdef _WIN32
// GetCurrentThreadId arrives with the Windows surface trt.h pulls in.
#else
#include <sys/syscall.h>
#include <unistd.h>
#endif

// unique name, file scope, OUTSIDE extern "C" (the log_line collision rule)
namespace olelog {
static void line(const char* s) { trt_core_log(s); }
}
#define log_line(s_) olelog::line(s_)

// sync primitive shared with the kernel32 bridge (bridge_thread.cpp)
extern "C" u32 TRT_STDCALL trt_WaitForMultipleObjects(u32 count,
                                                      const u64* handles,
                                                      bool wait_all, u32 ms);

extern "C" {

namespace {

// ---- HRESULTs ----
constexpr int S_OK_ = 0;
constexpr int S_FALSE_ = 1;
constexpr int E_NOINTERFACE_ = (int)0x80004002;
constexpr int E_OUTOFMEMORY_ = (int)0x8007000E;
constexpr int E_INVALIDARG_ = (int)0x80070057;
constexpr int E_HANDLE_ = (int)0x80070006;
constexpr int RPC_S_CALLPENDING_ = (int)0x80010127;
constexpr int REGDB_E_CLASSNOTREG_ = (int)0x80040154;
constexpr int CO_E_CLASSSTRING_ = (int)0x800401F3;

// apartment model: a game passes COINIT_APARTMENTTHREADED (0x2) or
// COINIT_MULTITHREADED (0x0); either is fine single-threaded
constexpr u32 COINIT_APARTMENTTHREADED = 0x2;

// Apartment state is PER THREAD. CoInitializeEx initializes the calling
// thread and CoGetApartmentType reports that thread's model, so one global
// was a lie the moment a game touched COM from a worker: a worker's STA init
// rewrote what the main thread reported (and its nesting count blocked the
// main thread's own S_FALSE). Every guest thread now carries its own.
thread_local int t_init_count = 0;  // CoInitialize nesting on this thread
thread_local int t_init_mta = 0;    // this thread's model (0=STA 1=MTA)
thread_local int t_init_model = -1;  // model of first init (-1 = never)

// Thread id for the apartment log lines, so a guest's two apartments are
// distinguishable in the log instead of looking like one thread re-initing.
uintptr_t ole_thread_id() {
#ifdef _WIN32
  return (uintptr_t)GetCurrentThreadId();
#else
  return (uintptr_t)syscall(SYS_gettid);
#endif
}

// ---- CLSID personality registry (uncapped, thread-safe) ----
struct com_class {
  u8 clsid[16];
  trt_com_factory factory;
  void* user;
};
std::mutex g_classes_mu;
std::vector<com_class> g_classes;

void clsid_to_str(const u8* g, char* out) {
  // {XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}
  static const char hex[] = "0123456789ABCDEF";
  int o = 0;
  out[o++] = '{';
  // fields: u32 LE, u16 LE, u16 LE, 8 bytes BE
  const int order[16] = {3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15};
  for (int i = 0; i < 16; ++i) {
    if (i == 4 || i == 6 || i == 8 || i == 10) out[o++] = '-';
    out[o++] = hex[g[order[i]] >> 4];
    out[o++] = hex[g[order[i]] & 0xF];
  }
  out[o++] = '}';
  out[o] = 0;
}

int hex_nibble(u16 c) {
  if (c >= '0' && c <= '9') return (int)(c - '0');
  if (c >= 'a' && c <= 'f') return (int)(c - 'a' + 10);
  if (c >= 'A' && c <= 'F') return (int)(c - 'A' + 10);
  return -1;
}

bool str_to_clsid(const u16* s, u8* out) {
  if (!s || !out) return false;
  int p = 0;
  if (s[p] == '{') ++p;
  const int order[16] = {3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15};
  for (int i = 0; i < 16; ++i) {
    if (i == 4 || i == 6 || i == 8 || i == 10) {
      if (s[p] != '-') return false;
      ++p;
    }
    int hi = hex_nibble(s[p++]);
    int lo = hex_nibble(s[p++]);
    if (hi < 0 || lo < 0) return false;
    out[order[i]] = (u8)((hi << 4) | lo);
  }
  return true;
}

}  // namespace

void trt_ole_register_class(const void* clsid, trt_com_factory factory,
                            void* user) {
  if (!clsid || !factory) return;
  std::lock_guard<std::mutex> lk(g_classes_mu);
  for (com_class& c : g_classes) {
    if (memcmp(c.clsid, clsid, 16) == 0) {
      c.factory = factory;
      c.user = user;
      return;
    }
  }
  com_class c = {};
  memcpy(c.clsid, clsid, 16);
  c.factory = factory;
  c.user = user;
  g_classes.push_back(c);
}

// ---- CoInitializeEx / CoInitialize / CoUninitialize ----
int TRT_GUEST_ABI ole_CoInitializeEx(void* reserved, u32 model) {
  gap_trace_record("CoInitializeEx");
  (void)reserved;
  // M-53: a thread that initialized STA cannot re-init MTA (and vice
  // versa) — real COM returns RPC_E_CHANGED_MODE (0x80010106), not
  // S_FALSE. Only the COINIT_APARTMENTTHREADED bit selects the model;
  // other flags (SPEED_OVER_MEMORY etc.) do not change the apartment.
  const int want_mta = (model & COINIT_APARTMENTTHREADED) ? 0 : 1;
  if (t_init_count > 0 && t_init_model != want_mta)
    return (int)0x80010106;  // RPC_E_CHANGED_MODE
  ++t_init_count;
  t_init_model = want_mta;
  t_init_mta = want_mta;
  char line[128];
  snprintf(line, sizeof(line),
           "ole: CoInitializeEx(model=%s) count=%d tid=%llu",
           (model & COINIT_APARTMENTTHREADED) ? "STA" : "MTA", t_init_count,
           (unsigned long long)ole_thread_id());
  log_line(line);
  // S_FALSE (1) when this thread was already initialized — games accept both
  return t_init_count > 1 ? S_FALSE_ : S_OK_;
}
int TRT_GUEST_ABI ole_CoInitialize(void* reserved) {
  return ole_CoInitializeEx(reserved, COINIT_APARTMENTTHREADED);
}
void TRT_GUEST_ABI ole_CoUninitialize(void) {
  if (t_init_count) --t_init_count;
  if (!t_init_count) t_init_model = -1;  // apartment gone: either model may init next
}
void TRT_GUEST_ABI ole_CoFreeUnusedLibraries(void) {}
void TRT_GUEST_ABI ole_CoFreeUnusedLibrariesEx(u32 delay, u32 reserved) {
  (void)delay; (void)reserved;
}

// ---- CoCreateInstance: dispatch to personalities, else fail VISIBLY ----
int TRT_GUEST_ABI ole_CoCreateInstance(const void* clsid, void* outer,
                                       u32 context, const void* iid,
                                       void** out) {
  static thread_local u32 direct_calls = 0;
  const u32 direct_seq = ++direct_calls;
  const bool direct_enabled = gap_trace_direct_enabled(direct_seq);
  const u64 direct_value = reinterpret_cast<u64>(clsid);
  if (direct_enabled) gap_trace_direct_log("CoCreateInstance.entry", direct_value, direct_seq);
  struct co_create_return_probe {
    bool enabled;
    u64 value;
    u32 sequence;
    ~co_create_return_probe() {
      if (enabled) gap_trace_direct_log("CoCreateInstance.return", value, sequence);
    }
  } return_probe{direct_enabled, direct_value, direct_seq};
  if (!clsid || !iid || !out) return E_INVALIDARG_;
  *out = nullptr;
  if (outer) return E_NOINTERFACE_;  // no aggregation
  const u8* g = (const u8*)clsid;
  trt_com_factory fn = nullptr;
  void* user = nullptr;
  u32 idx = 0;
  {
    std::lock_guard<std::mutex> lk(g_classes_mu);
    for (u32 i = 0; i < (u32)g_classes.size(); ++i) {
      if (memcmp(g_classes[i].clsid, g, 16) == 0) {
        fn = g_classes[i].factory;
        user = g_classes[i].user;
        idx = i;
        break;
      }
    }
  }
  if (fn) {
    char line[96];
    snprintf(line, sizeof(line), "ole: CoCreateInstance -> personality %u",
             idx);
    log_line(line);
    return fn(iid, out, user);
  }
  char guid[40];
  clsid_to_str(g, guid);
  char line[160];
  snprintf(line, sizeof(line),
           "ole: CoCreateInstance(%s ctx=%u) -> REGDB_E_CLASSNOTREG "
           "(no personality registered)", guid, context);
  log_line(line);
  return REGDB_E_CLASSNOTREG_;
}
// ---- IClassFactory for CoGetClassObject (M-52) ----
// CoGetClassObject must return an IClassFactory, not the created object.
// The factory is a tiny host object with a real vtable (IUnknown 3 slots
// + IClassFactory CreateInstance/LockServer). CreateInstance delegates to
// the registered CLSID personality; LockServer is an S_OK no-op. The guest
// calls the vtable through the translator exactly like the WASAPI objects.
struct ole_class_factory {
  void** vtbl;
  u32 ref;
  u8 clsid[16];
};
int TRT_GUEST_ABI ole_factory_QueryInterface(void* self, const void* iid,
                                            void** out);
u32 TRT_GUEST_ABI ole_factory_AddRef(void* self);
u32 TRT_GUEST_ABI ole_factory_Release(void* self);
int TRT_GUEST_ABI ole_factory_CreateInstance(void* self, void* outer,
                                            const void* iid, void** out);
int TRT_GUEST_ABI ole_factory_LockServer(void* self, int lock);
void* ole_factory_vtbl_[5] = {
    (void*)&ole_factory_QueryInterface, (void*)&ole_factory_AddRef,
    (void*)&ole_factory_Release, (void*)&ole_factory_CreateInstance,
    (void*)&ole_factory_LockServer,
};
// GUIDs in memory order (Data1 LE u32, Data2/3 LE u16, Data4 bytes).
const u8 k_iid_iunknown[16] = {0, 0, 0, 0, 0, 0, 0, 0,
                               0xC0, 0, 0, 0, 0, 0, 0, 0x46};
const u8 k_iid_iclassfactory[16] = {1, 0, 0, 0, 0, 0, 0, 0,
                                    0xC0, 0, 0, 0, 0, 0, 0, 0x46};
bool ole_iid_is(const void* iid, const u8* bytes) {
  return iid && memcmp(iid, bytes, 16) == 0;
}
int TRT_GUEST_ABI ole_factory_QueryInterface(void* self, const void* iid,
                                            void** out) {
  if (!self || !iid || !out) return E_INVALIDARG_;
  *out = nullptr;
  if (ole_iid_is(iid, k_iid_iunknown) ||
      ole_iid_is(iid, k_iid_iclassfactory)) {
    ole_factory_AddRef(self);
    *out = self;
    return S_OK_;
  }
  return E_NOINTERFACE_;
}
u32 TRT_GUEST_ABI ole_factory_AddRef(void* self) {
  if (!self) return 0;
  return ++((ole_class_factory*)self)->ref;
}
u32 TRT_GUEST_ABI ole_factory_Release(void* self) {
  if (!self) return 0;
  ole_class_factory* f = (ole_class_factory*)self;
  if (!f->ref) return 0;
  if (--f->ref == 0) {
    free(f);
    return 0;
  }
  return f->ref;
}
int TRT_GUEST_ABI ole_factory_CreateInstance(void* self, void* outer,
                                            const void* iid, void** out) {
  if (!self || !iid || !out) return E_INVALIDARG_;
  *out = nullptr;
  if (outer) return (int)0x80040110;  // CLASS_E_NOAGGREGATION
  ole_class_factory* f = (ole_class_factory*)self;
  return ole_CoCreateInstance(f->clsid, nullptr, 1 /* CLSCTX_INPROC_SERVER */,
                              iid, out);
}
int TRT_GUEST_ABI ole_factory_LockServer(void* self, int lock) {
  (void)self;
  (void)lock;
  return S_OK_;
}
int TRT_GUEST_ABI ole_CoGetClassObject(const void* clsid, u32 context,
                                       void* reserved, const void* iid,
                                       void** out) {
  (void)reserved;
  (void)context;
  if (!clsid || !iid || !out) return E_INVALIDARG_;
  *out = nullptr;
  // No personality registered for the CLSID: fail exactly like
  // CoCreateInstance does (REGDB_E_CLASSNOTREG, GUID in the log).
  {
    std::lock_guard<std::mutex> lk(g_classes_mu);
    bool known = false;
    for (const auto& c : g_classes)
      if (memcmp(c.clsid, clsid, 16) == 0) {
        known = true;
        break;
      }
    if (!known) {
      char guid[40];
      clsid_to_str((const u8*)clsid, guid);
      char line[160];
      snprintf(line, sizeof(line),
               "ole: CoGetClassObject(%s) -> REGDB_E_CLASSNOTREG "
               "(no personality registered)",
               guid);
      log_line(line);
      return REGDB_E_CLASSNOTREG_;
    }
  }
  ole_class_factory* f =
      (ole_class_factory*)malloc(sizeof(ole_class_factory));
  if (!f) return E_OUTOFMEMORY_;
  f->vtbl = ole_factory_vtbl_;
  f->ref = 1;
  memcpy(f->clsid, clsid, 16);
  // The caller asked for an interface on the factory itself (usually
  // IClassFactory); QI through it so the refcount is right. QI AddRefs on
  // success, so drop that ref afterwards: the factory starts at 1 for the
  // caller. On failure QI did not AddRef, so free the factory.
  int hr = ole_factory_QueryInterface(f, iid, out);
  if (hr == S_OK_) ole_factory_Release(f);
  else free(f);
  return hr;
}

// ---- task memory (CoTaskMem*) ----
// M-51: CoTaskMemSize always returned 0. The size lives in an 8-byte
// header before the returned pointer (the same shape Wine's heap
// allocator uses), so Size answers the alloc size and Realloc keeps it.
// All CoTaskMemAlloc results in-tree go to the guest, freed by the
// guest's CoTaskMemFree — no host code plain-free()s one.
void* TRT_GUEST_ABI ole_CoTaskMemAlloc(u32 bytes) {
  if (!bytes) return nullptr;
  u64* raw = (u64*)malloc((size_t)bytes + 8);
  if (!raw) return nullptr;
  raw[0] = bytes;
  return raw + 1;
}
void* TRT_GUEST_ABI ole_CoTaskMemRealloc(void* p, u32 bytes) {
  if (!p) return ole_CoTaskMemAlloc(bytes);
  if (!bytes) {
    ole_CoTaskMemFree(p);
    return nullptr;
  }
  u64* raw = (u64*)realloc((u64*)p - 1, (size_t)bytes + 8);
  if (!raw) return nullptr;
  raw[0] = bytes;
  return raw + 1;
}
void TRT_GUEST_ABI ole_CoTaskMemFree(void* p) {
  if (p) free((u64*)p - 1);
}
u32 TRT_GUEST_ABI ole_CoTaskMemSize(void* p) {
  if (!p) return 0;
  return (u32)*((u64*)p - 1);
}

// ---- CoGetMalloc: the task IMalloc (UnleashedRecomp telemetry, run 87) ----
// Was an "os fallback": the real console ole32 handed the guest an IMalloc
// whose Alloc/Free are the OS heap, while every other COM allocation in
// the guest is CoTaskMem* with our size header. This IMalloc IS the
// CoTaskMem heap, so Alloc/Realloc/Free/GetSize are exact and blocks are
// interchangeable with CoTaskMemAlloc/Free.
namespace {
const u8 k_iid_imalloc[16] = {2, 0, 0, 0, 0, 0, 0, 0,
                              0xC0, 0, 0, 0, 0, 0, 0, 0x46};
u32 g_imalloc_ref = 1;
int TRT_GUEST_ABI imalloc_QueryInterface(void* self, const void* iid,
                                         void** out);
u32 TRT_GUEST_ABI imalloc_AddRef(void*) { return ++g_imalloc_ref; }
u32 TRT_GUEST_ABI imalloc_Release(void*) {
  if (g_imalloc_ref > 1) --g_imalloc_ref;
  return g_imalloc_ref;
}
void* TRT_GUEST_ABI imalloc_Alloc(void*, u32 bytes) {
  return ole_CoTaskMemAlloc(bytes ? bytes : 1);
}
void* TRT_GUEST_ABI imalloc_Realloc(void*, void* p, u32 bytes) {
  return ole_CoTaskMemRealloc(p, bytes);
}
void TRT_GUEST_ABI imalloc_Free(void*, void* p) { ole_CoTaskMemFree(p); }
u32 TRT_GUEST_ABI imalloc_GetSize(void*, void* p) {
  return p ? ole_CoTaskMemSize(p) : (u32)-1;
}
i32 TRT_GUEST_ABI imalloc_DidAlloc(void*, void*) {
  return -1;  // documented "cannot determine"
}
void TRT_GUEST_ABI imalloc_HeapMinimize(void*) {}
struct imalloc_vt { void* fns[9]; };
imalloc_vt g_imalloc_vt = {
    (void*)&imalloc_QueryInterface, (void*)&imalloc_AddRef,
    (void*)&imalloc_Release,        (void*)&imalloc_Alloc,
    (void*)&imalloc_Realloc,        (void*)&imalloc_Free,
    (void*)&imalloc_GetSize,        (void*)&imalloc_DidAlloc,
    (void*)&imalloc_HeapMinimize};
void* g_imalloc_obj = &g_imalloc_vt;
int TRT_GUEST_ABI imalloc_QueryInterface(void* self, const void* iid,
                                         void** out) {
  if (!iid || !out) return E_INVALIDARG_;
  *out = nullptr;
  if (ole_iid_is(iid, k_iid_iunknown) || ole_iid_is(iid, k_iid_imalloc)) {
    imalloc_AddRef(self);
    *out = self;
    return S_OK_;
  }
  return E_NOINTERFACE_;
}
}  // namespace
int TRT_GUEST_ABI ole_CoGetMalloc(u32 mem_context, void** out) {
  if (!out) return E_INVALIDARG_;
  *out = nullptr;
  if (mem_context != 1) return E_INVALIDARG_;  // MEMCTX_TASK only
  imalloc_AddRef(&g_imalloc_obj);
  *out = &g_imalloc_obj;
  return S_OK_;
}

namespace {

// ---- OLEAUT: BSTR ----
// BSTR = [u32 length-in-bytes][string bytes][\0\0], ptr points at the chars
u16* TRT_GUEST_ABI ole_SysAllocString(const u16* s) {
  if (!s) return nullptr;
  u32 chars = 0;
  while (s[chars]) ++chars;
  u8* raw = (u8*)malloc((chars + 1) * 2 + 4);
  if (!raw) return nullptr;
  *(u32*)raw = chars * 2;
  u16* str = (u16*)(raw + 4);
  memcpy(str, s, chars * 2);
  str[chars] = 0;
  return str;
}
u16* TRT_GUEST_ABI ole_SysAllocStringLen(const u16* s, u32 chars) {
  u8* raw = (u8*)malloc((chars + 1) * 2 + 4);
  if (!raw) return nullptr;
  *(u32*)raw = chars * 2;
  u16* str = (u16*)(raw + 4);
  if (s && chars) memcpy(str, s, chars * 2);
  str[chars] = 0;
  return str;
}
void TRT_GUEST_ABI ole_SysFreeString(u16* s) {
  if (!s) return;
  free((u8*)s - 4);
}
u32 TRT_GUEST_ABI ole_SysStringLen(const u16* s) {
  if (!s) return 0;
  const u8* raw = (const u8*)s - 4;
  return *(const u32*)raw / 2;
}
u32 TRT_GUEST_ABI ole_SysStringByteLen(const u16* s) {
  if (!s) return 0;
  return *(const u32*)((const u8*)s - 4);
}
// SysAllocStringByteLen: BSTR from ANSI bytes (no conversion — byte copy;
// the embedded NULs an ANSI string may carry are preserved, matching ole32)
u16* TRT_GUEST_ABI ole_SysAllocStringByteLen(const char* s, u32 len) {
  u8* raw = (u8*)malloc((size_t)len + 2 + 4);
  if (!raw) return nullptr;
  *(u32*)raw = len;
  u8* str = raw + 4;
  if (s && len) memcpy(str, s, len);
  str[len] = 0;
  str[len + 1] = 0;
  return (u16*)str;
}
int TRT_GUEST_ABI ole_SysReAllocString(u16** p, const u16* s) {
  if (!p) return 0;
  u16* n = ole_SysAllocString(s);
  if (!n) return 0;
  ole_SysFreeString(*p);
  *p = n;
  return 1;
}
int TRT_GUEST_ABI ole_SysReAllocStringLen(u16** p, const u16* s, u32 chars) {
  if (!p) return 0;
  u16* n = ole_SysAllocStringLen(s, chars);
  if (!n) return 0;
  ole_SysFreeString(*p);
  *p = n;
  return 1;
}

// ---- OLEAUT: variants (Wine dlls/oleaut32/variant.c semantics) ----
// VARIANT is 24 bytes on x64 (verified against the Wine 10.0 oaidl.idl
// definition and by compiling the struct on the VM: vt u16 @0, reserved
// u16 x3 @2/4/6, value union @8 — the union is 16 bytes because it holds
// __tagBRECORD { pvRecord @8, pRecInfo @16 }). The audit's D-11 claim
// that VARIANT is 16 bytes is WRONG: the old memcpy(dst, src, 24) had
// the right size. The real D-11 bug is the SHALLOW copy: BSTR/interface/
// array/record pointers were copied without AddRef/deep-copy, so a later
// VariantClear double-freed them. VariantInit's memset(v, 0, 16) was
// also wrong — it left bytes 16-23 (pRecInfo) uninitialized. PROPVARIANT
// is 24 bytes too (verified the same way from propidl.idl).
i32 TRT_GUEST_ABI ole_SafeArrayDestroy(u16* h);
i32 TRT_GUEST_ABI ole_SafeArrayCopy(u16* src, u16** out);

constexpr u16 kVtEmpty = 0;
constexpr u16 kVtI2 = 2;
constexpr u16 kVtI4 = 3;
constexpr u16 kVtR4 = 4;
constexpr u16 kVtR8 = 5;
constexpr u16 kVtBstr = 8;
constexpr u16 kVtDispatch = 9;
constexpr u16 kVtBool = 11;
constexpr u16 kVtVariant = 12;
constexpr u16 kVtUnknown = 13;
constexpr u16 kVtI1 = 16;
constexpr u16 kVtUi1 = 17;
constexpr u16 kVtUi2 = 18;
constexpr u16 kVtUi4 = 19;
constexpr u16 kVtI8 = 20;
constexpr u16 kVtUi8 = 21;
constexpr u16 kVtInt = 22;
constexpr u16 kVtUint = 23;
constexpr u16 kVtRecord = 36;
constexpr u16 kVtVector = 0x1000;
constexpr u16 kVtArray = 0x2000;
constexpr u16 kVtByref = 0x4000;
constexpr i32 kDispEBadVartype = (i32)0x80020008u;
constexpr i32 kOleDispETypeMismatch = (i32)0x80020005u;
constexpr i32 kEOutOfMemory = (i32)0x8007000Eu;

// IUnknown AddRef/Release through a guest or host vtable: slot 1 AddRef,
// slot 2 Release. trt_call_guest is a plain call on the console (so host
// vtables work too) and marshals to Win64 in the Linux harness.
u32 ole_iunknown_addref(void* punk) {
  if (!punk) return 0;
  void** vtbl = *(void***)punk;
  if (!vtbl || !vtbl[1]) return 0;
  return (u32)trt_call_guest(vtbl[1], (u64)(uintptr_t)punk, 0, 0, 0);
}
u32 ole_iunknown_release(void* punk) {
  if (!punk) return 0;
  void** vtbl = *(void***)punk;
  if (!vtbl || !vtbl[2]) return 0;
  return (u32)trt_call_guest(vtbl[2], (u64)(uintptr_t)punk, 0, 0, 0);
}

// Byte size of a VARIANT's by-value data (Wine VARIANT_DataSize).
u32 ole_variant_data_size(u16 vt) {
  switch (vt) {
    case kVtI1: case kVtUi1: return 1;
    case kVtI2: case kVtUi2: case kVtBool: return 2;
    case kVtI4: case kVtUi4: case kVtR4: case 10 /* VT_ERROR */:
    case kVtInt: case kVtUint: return 4;
    case kVtI8: case kVtUi8: case kVtR8: case 6 /* VT_CY */:
    case 7 /* VT_DATE */: return 8;
    case kVtDispatch: case kVtUnknown: case kVtBstr: return 8;
    case kVtVariant: return 24;  // sizeof(VARIANT)
    default: return 0;
  }
}

// Wine VARIANT_ValidateType: the base type (flags stripped) must be one
// the VARIANT type system knows. An unknown vt is DISP_E_BADVARTYPE.
bool ole_variant_type_valid(u16 vt) {
  const u16 base = vt & 0x0FFF;
  if (base <= 14) return true;            // EMPTY..DECIMAL
  if (base >= 16 && base <= 31) return true;  // I1..LPWSTR
  if (base >= 36 && base <= 38) return true;  // RECORD, INT_PTR, UINT_PTR
  if (base >= 64 && base <= 72) return true;  // FILETIME..CLSID
  if (base == 4095) return true;          // BSTR_BLOB
  return false;
}

void TRT_GUEST_ABI ole_VariantInit(void* v) {
  if (v) memset(v, 0, 24);
}

// Wine VariantClear: validate, free what the value owns (array, BSTR,
// record via IRecordInfo::RecordClear + Release, interface via Release),
// byref values own nothing, then the whole VARIANT is zeroed. M-54: the
// old code only zeroed the 2-byte vt and leaked every BSTR/interface/
// array the variant held. Returns HRESULT now (was void).
i32 TRT_GUEST_ABI ole_VariantClear(void* v) {
  if (!v) return S_OK_;
  const u16 vt = *(u16*)v;
  if (!ole_variant_type_valid(vt)) return kDispEBadVartype;
  i32 hr = S_OK_;
  if (!(vt & kVtByref)) {
    void* data = *(void**)((u8*)v + 8);
    if ((vt & kVtArray) || vt == 27 /* VT_SAFEARRAY */) {
      hr = ole_SafeArrayDestroy((u16*)data);
    } else if (vt == kVtBstr) {
      ole_SysFreeString((u16*)data);
    } else if (vt == kVtRecord) {
      // IRecordInfo vtable (Wine recinfo.c): RecordClear slot 4, Release
      // slot 2. pvRecord @8, pRecInfo @16 (verified struct layout).
      // Wine does NOT free V_RECORD here — the record buffer is owned by
      // whoever allocated it; RecordClear + Release is the contract.
      void* info = *(void**)((u8*)v + 16);
      if (info) {
        void** vtbl = *(void***)info;
        if (vtbl && vtbl[4])
          hr = (i32)trt_call_guest(vtbl[4], (u64)(uintptr_t)info,
                                   (u64)(uintptr_t)data, 0, 0);
        ole_iunknown_release(info);
      }
    } else if (vt == kVtDispatch || vt == kVtUnknown) {
      if (data) ole_iunknown_release(data);
    }
  }
  memset(v, 0, 24);
  return hr;
}

// Wine VariantCopy: validate, clear the destination, copy the 24 bytes,
// then deep-copy what the value owns — BSTR is re-allocated, interfaces
// are AddRef'd, arrays are SafeArrayCopy'd, records go through
// IRecordInfo::GetSize (slot 8) + CoTaskMemAlloc + RecordCopy (slot 5)
// with the info AddRef'd. Returns HRESULT now (was void).
i32 TRT_GUEST_ABI ole_VariantCopy(void* dst, const void* src) {
  if (!dst || !src) return E_INVALIDARG_;
  const u16 svt = *(const u16*)src;
  if (svt == 0x48 /* VT_CLSID */ || !ole_variant_type_valid(svt))
    return kDispEBadVartype;
  if (dst == src) return S_OK_;
  i32 hr = ole_VariantClear(dst);
  if (hr != S_OK_) return hr;
  memcpy(dst, src, 24);
  if (svt & kVtByref) return S_OK_;
  switch (svt) {
    case kVtBstr: {
      const u16* b = *(const u16* const*)((const u8*)src + 8);
      u16* nb = ole_SysAllocStringByteLen((const char*)b,
                                          ole_SysStringByteLen(b));
      *(void**)((u8*)dst + 8) = nb;
      if (!nb) return kEOutOfMemory;
      return S_OK_;
    }
    case kVtRecord: {
      void* info = *(void**)((const u8*)src + 16);
      void* rec = *(void**)((const u8*)src + 8);
      if (!info) {
        if (rec) return E_INVALIDARG_;
        return S_OK_;
      }
      void** vtbl = *(void***)info;
      if (!vtbl || !vtbl[8] || !vtbl[5]) return E_INVALIDARG_;
      u32 size = 0;
      hr = (i32)trt_call_guest(vtbl[8], (u64)(uintptr_t)info,
                               (u64)(uintptr_t)&size, 0, 0);
      if (hr != S_OK_) return hr;
      void* nrec = ole_CoTaskMemAlloc(size);
      if (!nrec) return kEOutOfMemory;
      if (size) memset(nrec, 0, size);
      *(void**)((u8*)dst + 8) = nrec;
      *(void**)((u8*)dst + 16) = info;
      ole_iunknown_addref(info);
      return (i32)trt_call_guest(vtbl[5], (u64)(uintptr_t)info,
                                 (u64)(uintptr_t)rec, (u64)(uintptr_t)nrec,
                                 0);
    }
    case kVtDispatch:
    case kVtUnknown: {
      void* punk = *(void**)((const u8*)src + 8);
      if (punk) ole_iunknown_addref(punk);
      return S_OK_;
    }
    default:
      if (svt & kVtArray) {
        u16* sa = *(u16**)((const u8*)src + 8);
        u16* nsa = nullptr;
        hr = ole_SafeArrayCopy(sa, &nsa);
        *(void**)((u8*)dst + 8) = nsa;
        return hr;
      }
      return S_OK_;
  }
}

// Wine VariantCopyInd (oleaut32 ordinal 11): like VariantCopy, but a
// byref source is dereferenced into a plain value first.
i32 TRT_GUEST_ABI ole_VariantCopyInd(void* dst, const void* src) {
  if (!dst || !src) return E_INVALIDARG_;
  const u16 svt = *(const u16*)src;
  if (!(svt & kVtByref)) return ole_VariantCopy(dst, src);
  const u16 base = svt & ~kVtByref;
  const void* p = *(const void* const*)((const u8*)src + 8);
  if (!p) return kOleDispETypeMismatch;
  if (base == kVtVariant) return ole_VariantCopyInd(dst, p);
  u8 tmp[24];
  memset(tmp, 0, sizeof(tmp));
  *(u16*)tmp = base;
  if (base & kVtArray) {
    // Byref to a SAFEARRAY*: the pointer itself is the value.
    *(void**)(tmp + 8) = *(void* const*)p;
  } else {
    const u32 sz = ole_variant_data_size(base & 0x0FFF);
    if (!sz) return kDispEBadVartype;
    memcpy(tmp + 8, p, sz);
  }
  return ole_VariantCopy(dst, tmp);
}

// ---- OLEAUT: VariantChangeType (oleaut32 ordinal 12) ----
// The ordinal table used to point 12 at VariantInit, so a title converting a
// value got its destination zeroed and no conversion. This implements the
// conversions automation actually performs: VT_EMPTY, VT_I2/I4/I8, VT_R4/R8,
// VT_BOOL and VT_BSTR in either direction. An unsupported pair returns
// DISP_E_TYPEMISMATCH instead of quietly producing garbage.
#define OLE_DISP_E_TYPEMISMATCH_ ((i32)0x80020005u)

static void ole_wide_from_chars(const char* s, u16* out, u32 cap) {
  u32 i = 0;
  for (; s && s[i] && i + 1 < cap; ++i) out[i] = (u16)(u8)s[i];
  out[i] = 0;
}

// Narrow text of a VARIANT that holds a BSTR (no conversion, byte-for-byte),
// or the empty string when the variant is VT_EMPTY.
i32 TRT_GUEST_ABI ole_VariantChangeType(void* dst, const void* src, u16 flags,
                                        u16 vt) {
  (void)flags;
  if (!dst || !src) return E_INVALIDARG_;
  const u16 svt = *(const u16*)src;
  const u8* sdata = (const u8*)src + 8;
  u8* ddata = (u8*)dst + 8;
  if (svt == vt) return ole_VariantCopy(dst, src);

  // A textual view of the source, used by every numeric target.
  char text[64];
  text[0] = 0;
  if (svt == 8 /* VT_BSTR */) {
    const u16* b = *(const u16* const*)sdata;
    if (!b) return OLE_DISP_E_TYPEMISMATCH_;
    u32 i = 0;
    for (; b[i] && i + 1 < sizeof(text); ++i) text[i] = (char)(b[i] & 0x7f);
    text[i] = 0;
  }

  if (vt == 8 /* VT_BSTR */) {
    if (svt == 8) {
      ole_VariantCopy(dst, src);
      return S_OK_;
    }
    if (svt == 3) snprintf(text, sizeof(text), "%d", *(const i32*)sdata);
    else if (svt == 2) snprintf(text, sizeof(text), "%d", (int)*(const i16*)sdata);
    else if (svt == 5) snprintf(text, sizeof(text), "%g", *(const double*)sdata);
    else if (svt == 4) snprintf(text, sizeof(text), "%g", (double)*(const float*)sdata);
    else if (svt == 20) snprintf(text, sizeof(text), "%lld", (long long)*(const i64*)sdata);
    else if (svt == 11) snprintf(text, sizeof(text), "%d", *(const i16*)sdata ? -1 : 0);
    else if (svt == 0) text[0] = 0;  // VT_EMPTY -> empty BSTR
    else return OLE_DISP_E_TYPEMISMATCH_;
    u16 wide[64];
    ole_wide_from_chars(text, wide, 64);
    u16* b = ole_SysAllocString(wide);
    if (!b) return (i32)0x8007000Eu;  // E_OUTOFMEMORY
    ole_VariantClear(dst);
    *(u16*)dst = 8;
    *(void**)((u8*)dst + 8) = b;
    return S_OK_;
  }

  if (vt == 3 || vt == 2 || vt == 20 || vt == 5 || vt == 4) {
    double num = 0.0;
    if (svt == 8) {
      char* end = nullptr;
      num = strtod(text, &end);
      if (end == text) return OLE_DISP_E_TYPEMISMATCH_;  // not a number
    } else if (svt == 3) {
      num = (double)*(const i32*)sdata;
    } else if (svt == 2) {
      num = (double)*(const i16*)sdata;
    } else if (svt == 20) {
      num = (double)*(const i64*)sdata;
    } else if (svt == 5) {
      num = *(const double*)sdata;
    } else if (svt == 4) {
      num = (double)*(const float*)sdata;
    } else if (svt == 11) {
      num = *(const i16*)sdata ? -1.0 : 0.0;
    } else if (svt != 0) {
      return OLE_DISP_E_TYPEMISMATCH_;
    }
    ole_VariantClear(dst);
    *(u16*)dst = vt;
    if (vt == 3) *(i32*)ddata = (i32)num;
    else if (vt == 2) *(i16*)ddata = (i16)num;
    else if (vt == 20) *(i64*)ddata = (i64)num;
    else if (vt == 5) *(double*)ddata = num;
    else *(float*)ddata = (float)num;
    return S_OK_;
  }
  return OLE_DISP_E_TYPEMISMATCH_;
}

// ---- OLEAUT: safe arrays (1D, no lock tracking; Wine dlls/oleaut32/safearray.c) ----
struct safearray {
  u32 dims;
  u32 features;
  u32 element_bytes;
  u32 locks;
  void* data;
  u32 elements;
  u32 lower;
  u16 vt;  // element vartype (the old GetVartype always answered VT_VARIANT)
};

// Wine SAFEARRAY_GetVTSize: byte size of one element of type vt, 0 for a
// type that cannot be an array element. The old table was wrong in eight
// places (I4/R4 2->4, BOOL 1->2, UI1 2->1, UI2 4->2, UI4 8->4, BSTR 4->8,
// and DISPATCH/VARIANT/UNKNOWN/DECIMAL/ERROR/UI8 were missing entirely),
// so every array of those types read and wrote at the wrong stride.
u32 ole_safearray_elem_size(u16 vt) {
  switch (vt) {
    case kVtI1: case kVtUi1: return 1;
    case kVtI2: case kVtUi2: case kVtBool: return 2;
    case kVtI4: case kVtUi4: case kVtR4: case 10 /* VT_ERROR */:
    case kVtInt: case kVtUint: return 4;
    case kVtI8: case kVtUi8: case kVtR8: case 6 /* VT_CY */:
    case 7 /* VT_DATE */: return 8;
    case kVtBstr: case kVtDispatch: case kVtUnknown: return 8;
    case kVtVariant: return 24;  // sizeof(VARIANT), per Wine GetVTSize
    case 14 /* VT_DECIMAL */: return 16;
    case 37 /* VT_INT_PTR */: case 38 /* VT_UINT_PTR */: return 8;
    default: return 0;
  }
}
u16* TRT_GUEST_ABI ole_SafeArrayCreateVector(u32 vt, u32 lower, u32 elements) {
  // VT_RECORD: Wine uses a 32-byte placeholder element size here, but the
  // real size comes from IRecordInfo, which CreateVector does not take —
  // returning NULL is the honest answer instead of a wrong stride. Any
  // vt GetVTSize does not know also returns NULL.
  const u32 eb = ole_safearray_elem_size((u16)vt);
  if (!eb) return nullptr;
  safearray* sa = (safearray*)malloc(sizeof(safearray));
  if (!sa) return nullptr;
  sa->dims = 1;
  sa->features = 0;
  sa->element_bytes = eb;
  sa->locks = 0;
  sa->elements = elements;
  sa->lower = lower;
  sa->vt = (u16)vt;
  sa->data = elements ? calloc(elements, eb) : nullptr;
  return (u16*)sa;
}

// Free one element's owned data (BSTR / VARIANT contents / interface),
// then zero the element slot. Scalars own nothing.
void ole_safearray_clear_element(safearray* sa, u32 i) {
  u8* el = (u8*)sa->data + (size_t)i * sa->element_bytes;
  switch (sa->vt) {
    case kVtBstr:
      ole_SysFreeString(*(u16**)el);
      break;
    case kVtVariant:
      ole_VariantClear(el);
      break;
    case kVtDispatch:
    case kVtUnknown: {
      void* punk = *(void**)el;
      if (punk) ole_iunknown_release(punk);
      break;
    }
    default:
      break;
  }
  memset(el, 0, sa->element_bytes);
}

// Deep-copy one element from src to dst (dst already cleared): BSTR is
// re-allocated, VARIANT goes through VariantCopy, interfaces AddRef.
i32 ole_safearray_copy_element(safearray* sa, u32 i, const void* from) {
  u8* el = (u8*)sa->data + (size_t)i * sa->element_bytes;
  switch (sa->vt) {
    case kVtBstr: {
      const u16* b = *(const u16* const*)from;
      u16* nb = ole_SysAllocStringByteLen((const char*)b,
                                          ole_SysStringByteLen(b));
      if (!nb) return kEOutOfMemory;
      *(u16**)el = nb;
      return S_OK_;
    }
    case kVtVariant:
      return ole_VariantCopy(el, from);
    case kVtDispatch:
    case kVtUnknown: {
      void* punk = *(void* const*)from;
      if (punk) ole_iunknown_addref(punk);
      *(void**)el = punk;
      return S_OK_;
    }
    default:
      memcpy(el, from, sa->element_bytes);
      return S_OK_;
  }
}
// SafeArrayCreate (oleaut32 ordinal 15): the descriptor form of the call.
// SAFEARRAYBOUND is { ULONG cElements; LONG lLbound; }. This bridge models one
// dimension, so a multi-dimensional request fails visibly (NULL) exactly as the
// real API does when it cannot satisfy the descriptor.
u16* TRT_GUEST_ABI ole_SafeArrayCreate(u32 vt, u32 dims, const void* bounds) {
  if (dims != 1 || !bounds) {
    if (dims > 1)
      trt_core_log("oleaut32: SafeArrayCreate(dims>1) -> NULL (1-D only)");
    return nullptr;
  }
  const u32 elements = *(const u32*)bounds;
  const i32 lower = *(const i32*)((const u8*)bounds + 4);
  return ole_SafeArrayCreateVector(vt, (u32)lower, elements);
}

i32 TRT_GUEST_ABI ole_SafeArrayDestroy(u16* h) {
  safearray* sa = (safearray*)h;
  if (!sa) return S_OK_;
  if (sa->data) {
    // The old Destroy leaked every element's BSTR/VARIANT/interface.
    for (u32 i = 0; i < sa->elements; ++i)
      ole_safearray_clear_element(sa, i);
    free(sa->data);
  }
  free(sa);
  return S_OK_;
}

// Wine SafeArrayDestroyData (oleaut32 ordinal 39): destroy the elements
// and free the data, but keep the descriptor alive (data NULL, 0 elems).
i32 TRT_GUEST_ABI ole_SafeArrayDestroyData(u16* h) {
  safearray* sa = (safearray*)h;
  if (!sa) return E_INVALIDARG_;
  if (sa->data) {
    for (u32 i = 0; i < sa->elements; ++i)
      ole_safearray_clear_element(sa, i);
    free(sa->data);
    sa->data = nullptr;
  }
  sa->elements = 0;
  return S_OK_;
}

// Wine SafeArrayRedim (oleaut32 ordinal 40): change the 1-D bounds.
// SAFEARRAYBOUND is { ULONG cElements; LONG lLbound; }. Truncated
// elements are destroyed; new elements are zero-filled.
i32 TRT_GUEST_ABI ole_SafeArrayRedim(u16* h, const void* bound) {
  safearray* sa = (safearray*)h;
  if (!sa || !bound) return E_INVALIDARG_;
  const u32 new_elems = *(const u32*)bound;
  const i32 new_lower = *(const i32*)((const u8*)bound + 4);
  if (new_elems < sa->elements) {
    for (u32 i = new_elems; i < sa->elements; ++i)
      ole_safearray_clear_element(sa, i);
  }
  void* nd = nullptr;
  if (new_elems) {
    nd = realloc(sa->data, (size_t)new_elems * sa->element_bytes);
    if (!nd) return kEOutOfMemory;
    if (new_elems > sa->elements)
      memset((u8*)nd + (size_t)sa->elements * sa->element_bytes, 0,
             (size_t)(new_elems - sa->elements) * sa->element_bytes);
  } else {
    free(sa->data);
  }
  sa->data = nd;
  sa->elements = new_elems;
  sa->lower = (u32)new_lower;
  return S_OK_;
}

// Wine SafeArrayCopy (oleaut32 ordinal 27): deep copy of the whole array.
i32 TRT_GUEST_ABI ole_SafeArrayCopy(u16* src, u16** out) {
  if (!out) return E_INVALIDARG_;
  *out = nullptr;
  if (!src) return S_OK_;  // Wine: copying NULL yields NULL, S_OK
  safearray* s = (safearray*)src;
  u16* n = ole_SafeArrayCreateVector(s->vt, s->lower, s->elements);
  if (!n) return kEOutOfMemory;
  safearray* d = (safearray*)n;
  for (u32 i = 0; i < s->elements; ++i) {
    i32 hr = ole_safearray_copy_element(
        d, i, (const u8*)s->data + (size_t)i * s->element_bytes);
    if (hr != S_OK_) {
      ole_SafeArrayDestroy(n);
      return hr;
    }
  }
  *out = n;
  return S_OK_;
}

// Wine SafeArrayCopyData (oleaut32 ordinal 412): copy data into an
// existing array of the same type and element count.
i32 TRT_GUEST_ABI ole_SafeArrayCopyData(u16* src, u16* dst) {
  if (!src || !dst) return E_INVALIDARG_;
  safearray* s = (safearray*)src;
  safearray* d = (safearray*)dst;
  if (s->vt != d->vt || s->elements != d->elements) return E_INVALIDARG_;
  for (u32 i = 0; i < s->elements; ++i) {
    ole_safearray_clear_element(d, i);
    i32 hr = ole_safearray_copy_element(
        d, i, (const u8*)s->data + (size_t)i * s->element_bytes);
    if (hr != S_OK_) return hr;
  }
  return S_OK_;
}
int TRT_GUEST_ABI ole_SafeArrayLock(u16* h) {
  safearray* sa = (safearray*)h;
  if (!sa) return E_INVALIDARG_;
  ++sa->locks;
  return S_OK_;
}
int TRT_GUEST_ABI ole_SafeArrayUnlock(u16* h) {
  safearray* sa = (safearray*)h;
  if (!sa) return E_INVALIDARG_;
  if (sa->locks) --sa->locks;
  return S_OK_;
}
int TRT_GUEST_ABI ole_SafeArrayAccessData(u16* h, void** data) {
  safearray* sa = (safearray*)h;
  if (!sa || !data) return E_INVALIDARG_;
  *data = sa->data;
  ++sa->locks;
  return S_OK_;
}
int TRT_GUEST_ABI ole_SafeArrayUnaccessData(u16* h) {
  return ole_SafeArrayUnlock(h);
}
u32 TRT_GUEST_ABI ole_SafeArrayGetDim(u16* h) {
  return h ? 1 : 0;
}
int TRT_GUEST_ABI ole_SafeArrayGetVartype(u16* h, u16* out) {
  safearray* sa = (safearray*)h;
  if (!sa || !out) return E_INVALIDARG_;
  *out = sa->vt;
  return S_OK_;
}
int TRT_GUEST_ABI ole_SafeArrayGetUBound(u16* h, u32 dim, i32* out) {
  safearray* sa = (safearray*)h;
  if (!sa || !out || dim != 1) return E_INVALIDARG_;
  *out = (i32)(sa->lower + sa->elements - 1);
  return S_OK_;
}
int TRT_GUEST_ABI ole_SafeArrayGetLBound(u16* h, u32 dim, i32* out) {
  safearray* sa = (safearray*)h;
  if (!sa || !out || dim != 1) return E_INVALIDARG_;
  *out = (i32)sa->lower;
  return S_OK_;
}
int TRT_GUEST_ABI ole_SafeArrayGetElement(u16* h, const i32* idx,
                                          void* out) {
  safearray* sa = (safearray*)h;
  if (!sa || !idx || !out) return E_INVALIDARG_;
  const u32 i = (u32)(*idx - (i32)sa->lower);
  if (i >= sa->elements) return E_INVALIDARG_;
  // A raw memcpy hands the caller a second owner of a BSTR/interface/
  // VARIANT — the old code did that, so freeing either side corrupted
  // the other. Deep-copy on the way out instead.
  const void* from = (const u8*)sa->data + (size_t)i * sa->element_bytes;
  switch (sa->vt) {
    case kVtBstr: {
      const u16* b = *(const u16* const*)from;
      u16* nb = ole_SysAllocStringByteLen((const char*)b,
                                          ole_SysStringByteLen(b));
      if (!nb) return kEOutOfMemory;
      *(u16**)out = nb;
      return S_OK_;
    }
    case kVtVariant:
      return ole_VariantCopy(out, from);
    case kVtDispatch:
    case kVtUnknown: {
      void* punk = *(void* const*)from;
      if (punk) ole_iunknown_addref(punk);
      *(void**)out = punk;
      return S_OK_;
    }
    default:
      memcpy(out, from, sa->element_bytes);
      return S_OK_;
  }
}
int TRT_GUEST_ABI ole_SafeArrayPutElement(u16* h, const i32* idx,
                                          const void* v) {
  safearray* sa = (safearray*)h;
  if (!sa || !idx || !v) return E_INVALIDARG_;
  const u32 i = (u32)(*idx - (i32)sa->lower);
  if (i >= sa->elements) return E_INVALIDARG_;
  // The old code memcpy'd over the slot and leaked whatever it held.
  ole_safearray_clear_element(sa, i);
  return ole_safearray_copy_element(sa, i, v);
}
int TRT_GUEST_ABI ole_SafeArrayPtrOfIndex(u16* h, const i32* idx,
                                         void** ppvData) {
  safearray* sa = (safearray*)h;
  if (!sa || !idx || !ppvData) return E_INVALIDARG_;
  const u32 i = (u32)(*idx - (i32)sa->lower);
  if (i >= sa->elements) return E_INVALIDARG_;
  *ppvData = (u8*)sa->data + i * sa->element_bytes;
  return S_OK_;
}

// ---- PropVariant (PROPVARIANT is 24 bytes on x64, like VARIANT:
// vt u16 @0, reserved @2/4/6, value union @8; vector/blob members are
// { ULONG cElems @8; ptr @16 } = 16 bytes, so the union is 16 bytes.
// The old PropVariantInit memset 8 was wrong (24 is the size) and the
// old PropVariantCopy memcpy 24 was shallow — BSTR/LPSTR/LPWSTR/BLOB/
// interface/vector pointers were shared, so clearing one side freed
// the other's data. This mirrors Wine's propsys behaviour: deep copy,
// per-type clear.)
void TRT_GUEST_ABI ole_PropVariantInit(void* p) {
  if (p) memset(p, 0, 24);
}

// Byte size of one element of a PROPVARIANT vector of base type `base`.
// Pointer-element vectors are 8; value-element vectors use the scalar
// size (CLSID 16, BSTRBLOB 16, FILETIME 8, DECIMAL 16, VARIANT 24).
u32 ole_propvariant_vector_elem_size(u16 base) {
  switch (base) {
    case kVtI1: case kVtUi1: return 1;
    case kVtI2: case kVtUi2: case kVtBool: return 2;
    case kVtI4: case kVtUi4: case kVtR4: case 10: case kVtInt: case kVtUint:
      return 4;
    case kVtI8: case kVtUi8: case kVtR8: case 6: case 7: return 8;
    case 64 /* VT_FILETIME */: return 8;
    case 72 /* VT_CLSID */: return 16;
    case 14 /* VT_DECIMAL */: return 16;
    case 4095 /* VT_BSTR_BLOB */: return 16;
    case kVtVariant: return 24;
    default: return 8;  // BSTR/LPSTR/LPWSTR/UNKNOWN/DISPATCH/STREAM/... ptrs
  }
}

int TRT_GUEST_ABI ole_PropVariantCopy(void* dst, const void* src) {
  if (!dst || !src) return E_INVALIDARG_;
  const u16 svt = *(const u16*)src;
  i32 hr = ole_PropVariantClear(dst);
  if (hr != S_OK_) return hr;
  memcpy(dst, src, 24);
  const u16 base = svt & 0x0FFF;
  if (svt & kVtVector) {
    const u32 n = *(const u32*)((const u8*)src + 8);
    const void* arr = *(const void* const*)((const u8*)src + 16);
    if (!arr || !n) return S_OK_;
    const u32 esz = ole_propvariant_vector_elem_size(base);
    void* narr = ole_CoTaskMemAlloc(n * esz);
    if (!narr) {
      memset(dst, 0, 24);
      return kEOutOfMemory;
    }
    // Pointer-element vectors are zeroed first, then deep-copied per
    // element: memcpy'ing them would leave the recursive copy clearing
    // shallow copies of the source's own pointers.
    const bool ptr_elems =
        (base == kVtBstr || base == 30 || base == 31 ||
         base == kVtVariant || base == kVtUnknown || base == kVtDispatch ||
         base == 4095);
    if (ptr_elems) memset(narr, 0, (size_t)n * esz);
    else memcpy(narr, arr, (size_t)n * esz);
    *(void**)((u8*)dst + 16) = narr;
    if (base == kVtBstr) {
      for (u32 i = 0; i < n; ++i) {
        const u16* b = ((const u16* const*)arr)[i];
        u16* nb = ole_SysAllocStringByteLen((const char*)b,
                                            ole_SysStringByteLen(b));
        if (!nb) {
          ole_PropVariantClear(dst);
          return kEOutOfMemory;
        }
        ((u16**)narr)[i] = nb;
      }
    } else if (base == 30 /* VT_LPSTR */) {
      for (u32 i = 0; i < n; ++i) {
        const char* str = ((const char* const*)arr)[i];
        char* ns = nullptr;
        if (str) {
          size_t len = 0;
          while (str[len]) ++len;
          ns = (char*)ole_CoTaskMemAlloc((u32)(len + 1));
          if (!ns) {
            ole_PropVariantClear(dst);
            return kEOutOfMemory;
          }
          memcpy(ns, str, len + 1);
        }
        ((char**)narr)[i] = ns;
      }
    } else if (base == 31 /* VT_LPWSTR */) {
      for (u32 i = 0; i < n; ++i) {
        const u16* str = ((const u16* const*)arr)[i];
        u16* ns = nullptr;
        if (str) {
          u32 chars = 0;
          while (str[chars]) ++chars;
          ns = (u16*)ole_CoTaskMemAlloc((chars + 1) * 2);
          if (!ns) {
            ole_PropVariantClear(dst);
            return kEOutOfMemory;
          }
          memcpy(ns, str, (chars + 1) * 2);
        }
        ((u16**)narr)[i] = ns;
      }
    } else if (base == kVtVariant) {
      for (u32 i = 0; i < n; ++i) {
        hr = ole_PropVariantCopy((u8*)narr + (size_t)i * 24,
                                 (const u8*)arr + (size_t)i * 24);
        if (hr != S_OK_) {
          ole_PropVariantClear(dst);
          return hr;
        }
      }
    } else if (base == kVtUnknown || base == kVtDispatch) {
      for (u32 i = 0; i < n; ++i) {
        void* punk = ((void* const*)arr)[i];
        if (punk) ole_iunknown_addref(punk);
        ((void**)narr)[i] = punk;
      }
    } else if (base == 4095 /* VT_BSTR_BLOB */) {
      for (u32 i = 0; i < n; ++i) {
        const u8* src_el = (const u8*)arr + (size_t)i * 16;
        u8* dst_el = (u8*)narr + (size_t)i * 16;
        const u32 cb = *(const u32*)src_el;
        const void* blob = *(const void* const*)(src_el + 8);
        void* nblob = nullptr;
        if (blob && cb) {
          nblob = ole_CoTaskMemAlloc(cb);
          if (!nblob) {
            ole_PropVariantClear(dst);
            return kEOutOfMemory;
          }
          memcpy(nblob, blob, cb);
        }
        *(void**)(dst_el + 8) = nblob;
      }
    }
    return S_OK_;
  }
  if (svt & kVtArray) {
    u16* sa = *(u16**)((const u8*)src + 8);
    u16* nsa = nullptr;
    hr = ole_SafeArrayCopy(sa, &nsa);
    *(void**)((u8*)dst + 8) = nsa;
    return hr;
  }
  switch (base) {
    case kVtBstr: {
      const u16* b = *(const u16* const*)((const u8*)src + 8);
      u16* nb = ole_SysAllocStringByteLen((const char*)b,
                                          ole_SysStringByteLen(b));
      *(void**)((u8*)dst + 8) = nb;
      if (!nb) return kEOutOfMemory;
      return S_OK_;
    }
    case 30: {  // VT_LPSTR: CoTaskMemAlloc'd copy
      const char* str = *(const char* const*)((const u8*)src + 8);
      char* ns = nullptr;
      if (str) {
        size_t len = 0;
        while (str[len]) ++len;
        ns = (char*)ole_CoTaskMemAlloc((u32)(len + 1));
        if (!ns) return kEOutOfMemory;
        memcpy(ns, str, len + 1);
      }
      *(void**)((u8*)dst + 8) = ns;
      return S_OK_;
    }
    case 31: {  // VT_LPWSTR
      const u16* str = *(const u16* const*)((const u8*)src + 8);
      u16* ns = nullptr;
      if (str) {
        u32 chars = 0;
        while (str[chars]) ++chars;
        ns = (u16*)ole_CoTaskMemAlloc((chars + 1) * 2);
        if (!ns) return kEOutOfMemory;
        memcpy(ns, str, (chars + 1) * 2);
      }
      *(void**)((u8*)dst + 8) = ns;
      return S_OK_;
    }
    case 65: case 4095: {  // VT_BLOB / VT_BSTR_BLOB: pBlobData @16
      const u32 cb = *(const u32*)((const u8*)src + 8);
      const void* blob = *(const void* const*)((const u8*)src + 16);
      void* nblob = nullptr;
      if (blob && cb) {
        nblob = ole_CoTaskMemAlloc(cb);
        if (!nblob) return kEOutOfMemory;
        memcpy(nblob, blob, cb);
      }
      *(void**)((u8*)dst + 16) = nblob;
      return S_OK_;
    }
    case 71: {  // VT_CF: copy the CLIPDATA struct + its data
      const void* clip = *(const void* const*)((const u8*)src + 8);
      void* nclip = nullptr;
      if (clip) {
        const u32 cb = *(const u32*)clip;
        nclip = ole_CoTaskMemAlloc(16);
        if (!nclip) return kEOutOfMemory;
        memcpy(nclip, clip, 16);
        const void* data = *(const void* const*)((const u8*)clip + 8);
        void* ndata = nullptr;
        if (data && cb) {
          ndata = ole_CoTaskMemAlloc(cb);
          if (!ndata) {
            ole_CoTaskMemFree(nclip);
            return kEOutOfMemory;
          }
          memcpy(ndata, data, cb);
        }
        *(void**)((u8*)nclip + 8) = ndata;
      }
      *(void**)((u8*)dst + 8) = nclip;
      return S_OK_;
    }
    case 72: {  // VT_CLSID: copy the 16-byte GUID
      const void* guid = *(const void* const*)((const u8*)src + 8);
      void* nguid = nullptr;
      if (guid) {
        nguid = ole_CoTaskMemAlloc(16);
        if (!nguid) return kEOutOfMemory;
        memcpy(nguid, guid, 16);
      }
      *(void**)((u8*)dst + 8) = nguid;
      return S_OK_;
    }
    case kVtDispatch: case kVtUnknown:
    case 66: case 67: case 68: case 69: {  // STREAM/STORAGE/STREAMED/STORED
      void* punk = *(void**)((const u8*)src + 8);
      if (punk) ole_iunknown_addref(punk);
      return S_OK_;
    }
    case kVtRecord: {
      // Same shape as VariantCopy's record branch.
      void* info = *(void**)((const u8*)src + 16);
      void* rec = *(void**)((const u8*)src + 8);
      if (!info) {
        if (rec) return E_INVALIDARG_;
        return S_OK_;
      }
      void** vtbl = *(void***)info;
      if (!vtbl || !vtbl[8] || !vtbl[5]) return E_INVALIDARG_;
      u32 size = 0;
      hr = (i32)trt_call_guest(vtbl[8], (u64)(uintptr_t)info,
                               (u64)(uintptr_t)&size, 0, 0);
      if (hr != S_OK_) return hr;
      void* nrec = ole_CoTaskMemAlloc(size);
      if (!nrec) return kEOutOfMemory;
      if (size) memset(nrec, 0, size);
      *(void**)((u8*)dst + 8) = nrec;
      *(void**)((u8*)dst + 16) = info;
      ole_iunknown_addref(info);
      return (i32)trt_call_guest(vtbl[5], (u64)(uintptr_t)info,
                                 (u64)(uintptr_t)rec, (u64)(uintptr_t)nrec,
                                 0);
    }
    default:
      return S_OK_;  // scalars already memcpy'd
  }
}

// ---- msvbvm60: __vbaLenBstr / __vbaLenBstrB ----
// VB6 runtime helpers the telemetry saw MSVBVM60 call: length of a BSTR
// in characters (__vbaLenBstr) and in bytes (__vbaLenBstrB). NULL -> 0.
u32 TRT_GUEST_ABI ole_vbaLenBstr(const u16* b) {
  return ole_SysStringLen(b);
}
u32 TRT_GUEST_ABI ole_vbaLenBstrB(const u16* b) {
  return ole_SysStringByteLen(b);
}

}  // namespace

// The old PropVariantClear delegated to VariantClear, which only zeroed
// the vt — every BSTR/LPSTR/BLOB/interface/vector a PROPVARIANT held
// leaked. This frees per type, mirroring Wine's PropVariantClear.
int TRT_GUEST_ABI ole_PropVariantClear(void* p) {
  if (!p) return S_OK_;
  const u16 vt = *(u16*)p;
  const u16 base = vt & 0x0FFF;
  if (vt & kVtVector) {
    const u32 n = *(u32*)((u8*)p + 8);
    void* arr = *(void**)((u8*)p + 16);
    if (arr) {
      if (base == kVtBstr) {
        for (u32 i = 0; i < n; ++i) ole_SysFreeString(((u16**)arr)[i]);
      } else if (base == 30 /* VT_LPSTR */) {
        for (u32 i = 0; i < n; ++i) ole_CoTaskMemFree(((char**)arr)[i]);
      } else if (base == 31 /* VT_LPWSTR */) {
        for (u32 i = 0; i < n; ++i) ole_CoTaskMemFree(((u16**)arr)[i]);
      } else if (base == kVtVariant) {
        for (u32 i = 0; i < n; ++i)
          ole_PropVariantClear((u8*)arr + (size_t)i * 24);
      } else if (base == kVtUnknown || base == kVtDispatch) {
        for (u32 i = 0; i < n; ++i)
          ole_iunknown_release(((void**)arr)[i]);
      } else if (base == 4095 /* VT_BSTR_BLOB */) {
        for (u32 i = 0; i < n; ++i)
          ole_CoTaskMemFree(*(void**)((u8*)arr + (size_t)i * 16 + 8));
      }
      ole_CoTaskMemFree(arr);
    }
  } else if (vt & kVtArray) {
    ole_SafeArrayDestroy((u16*)*(void**)((u8*)p + 8));
  } else {
    switch (base) {
      case kVtBstr:
        ole_SysFreeString(*(u16**)((u8*)p + 8));
        break;
      case 30: case 31: case 72:  // LPSTR / LPWSTR / CLSID*
        ole_CoTaskMemFree(*(void**)((u8*)p + 8));
        break;
      case 65: case 4095:  // BLOB / BSTRBLOB: pBlobData @16
        ole_CoTaskMemFree(*(void**)((u8*)p + 16));
        break;
      case 71: {  // VT_CF: CLIPDATA* @8 {cbSize, ulClipFmt, pClipData}
        void* clip = *(void**)((u8*)p + 8);
        if (clip) {
          ole_CoTaskMemFree(*(void**)((u8*)clip + 8));
          ole_CoTaskMemFree(clip);
        }
        break;
      }
      case kVtDispatch: case kVtUnknown:
      case 66: case 67: case 68: case 69:  // STREAM/STORAGE/STREAMED/STORED
        if (*(void**)((u8*)p + 8))
          ole_iunknown_release(*(void**)((u8*)p + 8));
        break;
      case kVtRecord: {
        void* info = *(void**)((u8*)p + 16);
        void* rec = *(void**)((u8*)p + 8);
        if (info) {
          void** vtbl = *(void***)info;
          if (vtbl && vtbl[4])
            trt_call_guest(vtbl[4], (u64)(uintptr_t)info,
                           (u64)(uintptr_t)rec, 0, 0);
          ole_iunknown_release(info);
        }
        break;
      }
      default:
        break;  // scalars, FILETIME, etc. own nothing
    }
  }
  memset(p, 0, 24);
  return S_OK_;
}

// ---- PropVariantTo* (Wine propsys/propvar.c semantics) ----
// Read-only converters. These live outside the anonymous namespace (like
// PropVariantClear) so bridge_sys_extras.cpp can register them for
// propsys.dll; they are declared in bridge_ole.h.
bool ole_pv_number(const void* pv, double* out);
bool ole_pv_text(const void* pv, char* buf, u32 cap) {
  if (!pv || !buf || !cap) return false;
  const u16 vt = *(const u16*)pv;
  const u16 base = vt & 0x0FFF;
  if (vt & (kVtVector | kVtArray | kVtByref)) return false;
  const u8* d = (const u8*)pv + 8;
  buf[0] = 0;
  if (base == 31 /* VT_LPWSTR */ || base == kVtBstr) {
    const u16* str = *(const u16* const*)d;
    if (!str) return true;
    u32 i = 0;
    for (; str[i] && i + 1 < cap; ++i) buf[i] = (char)(str[i] & 0x7f);
    buf[i] = 0;
    return true;
  }
  if (base == 30 /* VT_LPSTR */) {
    const char* str = *(const char* const*)d;
    if (!str) return true;
    snprintf(buf, cap, "%s", str);
    return true;
  }
  if (base == kVtBool) {
    snprintf(buf, cap, "%s", *(const i16*)d ? "true" : "false");
    return true;
  }
  if (base == kVtEmpty) return true;
  double num = 0;
  if (!ole_pv_number(pv, &num)) return false;
  snprintf(buf, cap, "%g", num);
  return true;
}
bool ole_pv_number(const void* pv, double* out) {
  const u16 vt = *(const u16*)pv;
  const u16 base = vt & 0x0FFF;
  if (vt & (kVtVector | kVtArray | kVtByref)) return false;
  const u8* d = (const u8*)pv + 8;
  switch (base) {
    case kVtI1: *out = (double)*(const signed char*)d; return true;
    case kVtUi1: *out = (double)*(const u8*)d; return true;
    case kVtI2: *out = (double)*(const i16*)d; return true;
    case kVtUi2: *out = (double)*(const u16*)d; return true;
    case kVtI4: case kVtInt: *out = (double)*(const i32*)d; return true;
    case kVtUi4: case kVtUint: *out = (double)*(const u32*)d; return true;
    case kVtI8: *out = (double)*(const i64*)d; return true;
    case kVtUi8: *out = (double)*(const u64*)d; return true;
    case kVtR4: *out = (double)*(const float*)d; return true;
    case kVtR8: *out = *(const double*)d; return true;
    case kVtBool: *out = *(const i16*)d ? -1.0 : 0.0; return true;
    case 10 /* VT_ERROR */: *out = (double)*(const i32*)d; return true;
    case 6 /* VT_CY */: *out = (double)*(const i64*)d / 10000.0; return true;
    case 7 /* VT_DATE */: *out = *(const double*)d; return true;
    case kVtBstr: case 30: case 31: {
      char text[64];
      if (!ole_pv_text(pv, text, sizeof(text))) return false;
      char* end = nullptr;
      double v = strtod(text, &end);
      if (end == text) return false;
      *out = v;
      return true;
    }
    default: return false;
  }
}
i32 TRT_GUEST_ABI ole_PropVariantToUInt32(const void* pv, u32* out) {
  if (!pv || !out) return E_INVALIDARG_;
  double v = 0;
  if (!ole_pv_number(pv, &v)) return kOleDispETypeMismatch;
  if (v < 0.0 || v > 4294967295.0) return kOleDispETypeMismatch;
  *out = (u32)v;
  return S_OK_;
}
i32 TRT_GUEST_ABI ole_PropVariantToInt32(const void* pv, i32* out) {
  if (!pv || !out) return E_INVALIDARG_;
  double v = 0;
  if (!ole_pv_number(pv, &v)) return kOleDispETypeMismatch;
  if (v < -2147483648.0 || v > 2147483647.0) return kOleDispETypeMismatch;
  *out = (i32)v;
  return S_OK_;
}
i32 TRT_GUEST_ABI ole_PropVariantToUInt64(const void* pv, u64* out) {
  if (!pv || !out) return E_INVALIDARG_;
  // exact 64-bit: a double round-trip would lose the low bits
  if (*(const u16*)pv == kVtUi8) { memcpy(out, (const u8*)pv + 8, 8); return S_OK_; }
  if (*(const u16*)pv == kVtI8) { i64 v; memcpy(&v, (const u8*)pv + 8, 8);
    if (v < 0) return kOleDispETypeMismatch; *out = (u64)v; return S_OK_; }
  double v = 0;
  if (!ole_pv_number(pv, &v)) return kOleDispETypeMismatch;
  if (v < 0.0 || v > 18446744073709551615.0) return kOleDispETypeMismatch;
  *out = (u64)v;
  return S_OK_;
}
i32 TRT_GUEST_ABI ole_PropVariantToInt64(const void* pv, i64* out) {
  if (!pv || !out) return E_INVALIDARG_;
  // exact 64-bit: a double round-trip would lose the low bits
  if (*(const u16*)pv == kVtI8) { memcpy(out, (const u8*)pv + 8, 8); return S_OK_; }
  if (*(const u16*)pv == kVtUi8) { u64 v; memcpy(&v, (const u8*)pv + 8, 8);
    if (v > 0x7fffffffffffffffULL) return kOleDispETypeMismatch; *out = (i64)v; return S_OK_; }
  double v = 0;
  if (!ole_pv_number(pv, &v)) return kOleDispETypeMismatch;
  if (v < -9223372036854775808.0 || v > 9223372036854775807.0)
    return kOleDispETypeMismatch;
  *out = (i64)v;
  return S_OK_;
}
i32 TRT_GUEST_ABI ole_PropVariantToDouble(const void* pv, double* out) {
  if (!pv || !out) return E_INVALIDARG_;
  if (!ole_pv_number(pv, out)) return kOleDispETypeMismatch;
  return S_OK_;
}
i32 TRT_GUEST_ABI ole_PropVariantToBoolean(const void* pv, i32* out) {
  if (!pv || !out) return E_INVALIDARG_;
  const u16 base = *(const u16*)pv & 0x0FFF;
  if (base == kVtBstr || base == 30 || base == 31) {
    char text[16];
    if (!ole_pv_text(pv, text, sizeof(text))) return kOleDispETypeMismatch;
    if (!strcmp(text, "true") || !strcmp(text, "TRUE") ||
        !strcmp(text, "1")) {
      *out = 1;
      return S_OK_;
    }
    if (!strcmp(text, "false") || !strcmp(text, "FALSE") ||
        !strcmp(text, "0")) {
      *out = 0;
      return S_OK_;
    }
    return kOleDispETypeMismatch;
  }
  double v = 0;
  if (!ole_pv_number(pv, &v)) return kOleDispETypeMismatch;
  *out = v != 0.0 ? 1 : 0;
  return S_OK_;
}
i32 TRT_GUEST_ABI ole_PropVariantToString(const void* pv, u16* out, u32 cap) {
  if (!pv || !out || !cap) return E_INVALIDARG_;
  const u16 vt = *(const u16*)pv;
  const u16 base = vt & 0x0FFF;
  if (vt & (kVtVector | kVtArray | kVtByref)) return kOleDispETypeMismatch;
  const u8* d = (const u8*)pv + 8;
  if (base == 31 /* VT_LPWSTR */ || base == kVtBstr) {
    const u16* str = *(const u16* const*)d;
    u32 i = 0;
    if (str)
      for (; str[i] && i + 1 < cap; ++i) out[i] = str[i];
    out[i] = 0;
    return S_OK_;
  }
  char text[128];
  if (!ole_pv_text(pv, text, sizeof(text))) return kOleDispETypeMismatch;
  u32 i = 0;
  for (; text[i] && i + 1 < cap; ++i) out[i] = (u16)(u8)text[i];
  out[i] = 0;
  return S_OK_;
}
i32 TRT_GUEST_ABI ole_PropVariantToStringAlloc(const void* pv, u16** out) {
  if (!pv || !out) return E_INVALIDARG_;
  *out = nullptr;
  u16 scratch[256];
  i32 hr = ole_PropVariantToString(pv, scratch, 256);
  if (hr != S_OK_) return hr;
  u32 chars = 0;
  while (scratch[chars]) ++chars;
  u16* str = ole_SysAllocStringLen(scratch, chars);
  if (!str) return kEOutOfMemory;
  *out = str;
  return S_OK_;
}
i32 TRT_GUEST_ABI ole_PropVariantToBSTR(const void* pv, u16** out) {
  return ole_PropVariantToStringAlloc(pv, out);
}

// ---- GUID helpers ----
// Real v4 UUID (xorshift seeded from the wall clock), not the old
// TIRA-shaped stub — a GUID has to be unique per call. Same generator
// shape as sysx_UuidCreate in bridge_sys_extras.cpp.
int TRT_GUEST_ABI ole_CoCreateGuid(void* out) {
  if (!out) return E_INVALIDARG_;
  static u32 guid_seed = 0;
  if (!guid_seed) {
    guid_seed = (u32)(time(nullptr) ^ (uintptr_t)&guid_seed);
    if (!guid_seed) guid_seed = 0x9E3779B9u;
  }
  u8* g = (u8*)out;
  for (int i = 0; i < 16; i += 4) {
    u32 x = guid_seed;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    guid_seed = x;
    g[i] = (u8)(x & 0xFF);
    g[i + 1] = (u8)((x >> 8) & 0xFF);
    g[i + 2] = (u8)((x >> 16) & 0xFF);
    g[i + 3] = (u8)((x >> 24) & 0xFF);
  }
  g[7] = (u8)((g[7] & 0x0F) | 0x40);  // version 4 (high nibble of Data3)
  g[8] = (u8)((g[8] & 0x3F) | 0x80);  // variant 10xx (Data4[0])
  return S_OK_;
}
i32 TRT_GUEST_ABI ole_StringFromGUID2(const void* guid, u16* out, i32 cap) {
  if (!guid || !out || cap < 39) return 0;
  char ascii[40];
  clsid_to_str((const u8*)guid, ascii);
  for (int i = 0; i < 39; ++i) out[i] = (u16)ascii[i];
  out[39] = 0;
  return 39;
}

namespace {

int TRT_GUEST_ABI ole_StringFromCLSID(const void* rclsid, u16** lplpsz) {
  if (!rclsid || !lplpsz) return E_INVALIDARG_;
  u16* buf = (u16*)ole_CoTaskMemAlloc(40 * sizeof(u16));
  if (!buf) return E_OUTOFMEMORY_;
  ole_StringFromGUID2(rclsid, buf, 40);
  *lplpsz = buf;
  return S_OK_;
}
int TRT_GUEST_ABI ole_CLSIDFromString(const u16* lpsz, void* pclsid) {
  if (!pclsid) return E_INVALIDARG_;
  if (!lpsz) {
    memset(pclsid, 0, 16);
    return S_OK_;
  }
  if (!str_to_clsid(lpsz, (u8*)pclsid)) return CO_E_CLASSSTRING_;
  return S_OK_;
}
int TRT_GUEST_ABI ole_IIDFromString(const u16* lpsz, void* lpiid) {
  if (!lpsz) return E_INVALIDARG_;
  return ole_CLSIDFromString(lpsz, lpiid);
}
int TRT_GUEST_ABI ole_ProgIDFromCLSID(const void* clsid, u16** lplpszProgID) {
  (void)clsid;
  if (lplpszProgID) *lplpszProgID = nullptr;
  return REGDB_E_CLASSNOTREG_;
}
int TRT_GUEST_ABI ole_CLSIDFromProgID(const u16* progId, void* clsid) {
  (void)progId;
  if (clsid) memset(clsid, 0, 16);
  return CO_E_CLASSSTRING_;
}
int TRT_GUEST_ABI ole_CoSetProxyBlanket(void* proxy, u32 a, u32 b,
                                        void* c, u32 d, u32 e, void* f,
                                        u32 g) {
  (void)proxy; (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g;
  log_line("ole: CoSetProxyBlanket -> S_OK (no-op, single-process COM)");
  return S_OK_;
}
int TRT_GUEST_ABI ole_CoInitializeSecurity(void* pSecDesc, i32 cAuthSvc,
                                           void* asAuthSvc, void* pReserved1,
                                           u32 dwAuthnLevel, u32 dwImpLevel,
                                           void* pAuthList, u32 dwCapabilities,
                                           void* pReserved3) {
  (void)pSecDesc; (void)cAuthSvc; (void)asAuthSvc; (void)pReserved1;
  (void)dwAuthnLevel; (void)dwImpLevel; (void)pAuthList;
  (void)dwCapabilities; (void)pReserved3;
  return S_OK_;
}

}  // namespace

int TRT_GUEST_ABI ole_RoGetAgileReference(u32 opts, const void* iid,
                                          void* unk, void** out) {
  (void)opts; (void)iid;
  if (!out) return E_INVALIDARG_;
  *out = unk;
  log_line("ole: RoGetAgileReference -> pass-through (single-threaded)");
  return S_OK_;
}

namespace {

// ---- CoCreateFreeThreadedMarshaler ----
struct ftm_stub {
  void** vtbl;   // IUnknown vtable: QI, AddRef, Release
  i32 refs;
};

i32 TRT_GUEST_ABI ftm_QueryInterface(void* self, const void* iid,
                                     void** out) {
  if (!out) return E_INVALIDARG_;
  *out = nullptr;
  static const u8 k_iid_unknown[16] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                       0x00, 0x00, 0xC0, 0x00, 0x00, 0x00,
                                       0x00, 0x00, 0x00, 0x46};
  if (iid && memcmp(iid, k_iid_unknown, 16) == 0) {
    ftm_stub* s = (ftm_stub*)self;
    ++s->refs;
    *out = self;
    return S_OK_;
  }
  return E_NOINTERFACE_;
}
u32 TRT_GUEST_ABI ftm_AddRef(void* self) {
  ftm_stub* s = (ftm_stub*)self;
  return (u32)++s->refs;
}
u32 TRT_GUEST_ABI ftm_Release(void* self) {
  ftm_stub* s = (ftm_stub*)self;
  const i32 left = --s->refs;
  if (left == 0) free(s);
  return (u32)(left > 0 ? left : 0);
}

}  // namespace

int TRT_GUEST_ABI ole_CoCreateFreeThreadedMarshaler(void* outer,
                                                    void** out) {
  if (!out) return E_INVALIDARG_;
  *out = nullptr;
  if (outer) return E_NOINTERFACE_;
  static void* k_vtbl[3] = {
      (void*)&ftm_QueryInterface, (void*)&ftm_AddRef, (void*)&ftm_Release};
  ftm_stub* s = (ftm_stub*)malloc(sizeof(ftm_stub));
  if (!s) return E_OUTOFMEMORY_;
  s->vtbl = k_vtbl;
  s->refs = 1;
  *out = s;
  char line[96];
  snprintf(line, sizeof(line),
           "ole: CoCreateFreeThreadedMarshaler -> refcounted IUnknown stub %p",
           (void*)s);
  log_line(line);
  return S_OK_;
}

// ---- CoGetApartmentType ----
int TRT_GUEST_ABI ole_CoGetApartmentType(u32* apt_type, u32* qualifier) {
  if (!apt_type || !qualifier) return E_INVALIDARG_;
  *apt_type = 0;
  *qualifier = 0;
  // The caller's own thread, not whichever thread initialized last.
  if (t_init_count <= 0) {
    log_line("ole: CoGetApartmentType -> CO_E_NOTINITIALIZED "
             "(this thread never called CoInitialize)");
    return (int)0x800401F0;  // CO_E_NOTINITIALIZED
  }
  *apt_type = t_init_mta ? 1u /*APT_MTA*/ : 2u /*APT_STA*/;
  *qualifier = 0u /*APTQUALIFIER_CURRENT*/;
  char line[128];
  snprintf(line, sizeof(line), "ole: CoGetApartmentType -> %s tid=%llu",
           t_init_mta ? "MTA" : "STA", (unsigned long long)ole_thread_id());
  log_line(line);
  return S_OK_;
}

// ---- CoWaitForMultipleHandles: the STA wait modern engines use instead of
// MsgWaitForMultipleObjectsEx. On the console there is no real message pump
// to drain inside the wait — the wait rides on the SAME sync primitives the
// kernel32 bridge hands out (trt_WaitForMultipleObjects), so events created
// via kernel32 or NtCreateEvent are all waitable here. COWAIT_WAITALL (0x1)
// is honored; COWAIT_ALERTABLE needs no special handling (no APC pump). ----
int TRT_GUEST_ABI ole_CoWaitForMultipleHandles(u32 flags, u32 timeout_ms,
                                                u32 count,
                                                const void* handles,
                                                u32* index_out) {
  if (!handles || count == 0 || !index_out) return E_INVALIDARG_;
  *index_out = 0;
  char line[96];
  snprintf(line, sizeof(line),
           "ole: CoWaitForMultipleHandles(n=%u flags=%u timeout=%ums)",
           count, flags, timeout_ms);
  log_line(line);
  const u32 r = trt_WaitForMultipleObjects(count, (const u64*)handles,
                                           (flags & 0x1u) != 0, timeout_ms);
  if (r == 0xFFFFFFFFu) return E_HANDLE_;        // wait failed / bad handle
  if (r == 0x102u) return RPC_S_CALLPENDING_;    // timed out
  *index_out = r;                                // signaled index (0 if WAITALL)
  return S_OK_;
}

namespace {

// ---- OleInitialize / DragDrop / ErrorInfo / Marshaling ----
int TRT_GUEST_ABI ole_OleInitialize(void* reserved) {
  return ole_CoInitializeEx(reserved, COINIT_APARTMENTTHREADED);
}
void TRT_GUEST_ABI ole_OleUninitialize(void) { ole_CoUninitialize(); }

int TRT_GUEST_ABI ole_RegisterDragDrop(void* hwnd, void* dropTarget) {
  (void)hwnd; (void)dropTarget;
  log_line("ole: RegisterDragDrop -> S_OK (no desktop drag-drop on console)");
  return S_OK_;
}
int TRT_GUEST_ABI ole_RevokeDragDrop(void* hwnd) {
  (void)hwnd;
  return S_OK_;
}
void TRT_GUEST_ABI ole_ReleaseStgMedium(void* pmedium) {
  (void)pmedium;
}
int TRT_GUEST_ABI ole_OleGetClipboard(void** ppDataObj) {
  if (ppDataObj) *ppDataObj = nullptr;
  return E_NOINTERFACE_;
}
int TRT_GUEST_ABI ole_OleSetClipboard(void* pDataObj) {
  (void)pDataObj;
  return S_OK_;
}
int TRT_GUEST_ABI ole_OleFlushClipboard(void) { return S_OK_; }

static void* g_error_info = nullptr;
int TRT_GUEST_ABI ole_SetErrorInfo(u32 dwReserved, void* perrinfo) {
  (void)dwReserved;
  g_error_info = perrinfo;
  return S_OK_;
}
int TRT_GUEST_ABI ole_GetErrorInfo(u32 dwReserved, void** pperrinfo) {
  (void)dwReserved;
  if (!pperrinfo) return E_INVALIDARG_;
  *pperrinfo = g_error_info;
  g_error_info = nullptr;
  return *pperrinfo ? S_OK_ : S_FALSE_;
}

int TRT_GUEST_ABI ole_CoMarshalInterThreadInterfaceInStream(const void* riid,
                                                            void* pUnk,
                                                            void** ppStm) {
  (void)riid;
  if (!ppStm) return E_INVALIDARG_;
  // Single-process COM: pass the interface pointer as the stream token
  *ppStm = pUnk;
  return S_OK_;
}
int TRT_GUEST_ABI ole_CoGetInterfaceAndReleaseStream(void* pStm,
                                                     const void* riid,
                                                     void** ppv) {
  (void)riid;
  if (!ppv) return E_INVALIDARG_;
  *ppv = pStm;
  return S_OK_;
}
u32 TRT_GUEST_ABI ole_CoGetCurrentProcess(void) { return 1; }
int TRT_GUEST_ABI ole_CoGetObjectContext(const void* riid, void** ppv) {
  (void)riid;
  if (ppv) *ppv = nullptr;
  return E_NOINTERFACE_;
}
int TRT_GUEST_ABI ole_CoGetContextToken(u64* pToken) {
  if (!pToken) return E_INVALIDARG_;
  *pToken = 1;
  return S_OK_;
}
int TRT_GUEST_ABI ole_CoRegisterInitializeSpy(void* pSpy, u64* puliCookie) {
  (void)pSpy;
  if (puliCookie) *puliCookie = 1;
  return S_OK_;
}
int TRT_GUEST_ABI ole_CoRevokeInitializeSpy(u64 uliCookie) {
  (void)uliCookie;
  return S_OK_;
}
int TRT_GUEST_ABI ole_CreateStreamOnHGlobal(void* hGlobal, int fDeleteOnRelease,
                                            void** ppstm) {
  (void)hGlobal; (void)fDeleteOnRelease;
  if (ppstm) *ppstm = nullptr;
  log_line("ole: CreateStreamOnHGlobal -> E_NOINTERFACE (named gap)");
  return E_NOINTERFACE_;
}
int TRT_GUEST_ABI ole_GetHGlobalFromStream(void* pstm, void** phglobal) {
  (void)pstm;
  if (phglobal) *phglobal = nullptr;
  return E_INVALIDARG_;
}

}  // namespace


// ---- run113: OLEAUT32 ordinal surface (Portal/Source tools) --------------
// #114 VarBstrFromDate, #161 LoadTypeLib, #184 SystemTimeToVariantTime,
// #185 VariantTimeToSystemTime, #420 OleCreateFontIndirect. DATE math is
// real (epoch 1899-12-30); LoadTypeLib fails named (no typelib parser);
// OleCreateFontIndirect returns a real IFont object.
namespace {
// Days since civil 1970-01-01 (Howard Hinnant's algorithm).
i64 ole_days_from_civil(i64 y, u32 m, u32 d) {
  y -= m <= 2;
  const i64 era = (y >= 0 ? y : y - 399) / 400;
  const u32 yoe = (u32)(y - era * 400);
  const u32 doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
  const u32 doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  return era * 146097 + (i64)doe - 719468;
}
void ole_civil_from_days(i64 z, i64* y, u32* m, u32* d) {
  z += 719468;
  const i64 era = (z >= 0 ? z : z - 146096) / 146097;
  const u32 doe = (u32)(z - era * 146097);
  const u32 yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
  const i64 yy = (i64)yoe + era * 400;
  const u32 doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  const u32 mp = (5 * doy + 2) / 153;
  *d = doy - (153 * mp + 2) / 5 + 1;
  *m = mp + (mp < 10 ? 3 : -9);
  *y = yy + (*m <= 2);
}
const i64 kOleEpochDays = -25569;  // 1899-12-30 relative to 1970-01-01
}  // namespace

struct ole_systemtime {
  u16 year, month, dow, day, hour, minute, second, ms;
};
int TRT_GUEST_ABI ole_SystemTimeToVariantTime(const void* lp_st, double* out) {
  if (!lp_st || !out) return 0;
  const ole_systemtime* st = (const ole_systemtime*)lp_st;
  if (st->month < 1 || st->month > 12 || st->day < 1 || st->day > 31 ||
      st->hour > 23 || st->minute > 59 || st->second > 59 || st->ms > 999)
    return 0;
  const i64 days = ole_days_from_civil(st->year, st->month, st->day);
  double v = (double)(days - kOleEpochDays);
  const double frac =
      ((st->hour * 3600.0 + st->minute * 60.0 + st->second) +
       st->ms / 1000.0) /
      86400.0;
  v += v < 0 ? -frac : frac;  // OLE DATE: fraction sign follows the day
  *out = v;
  return 1;
}
int TRT_GUEST_ABI ole_VariantTimeToSystemTime(double v, void* lp_st) {
  if (!lp_st) return 0;
  ole_systemtime* st = (ole_systemtime*)lp_st;
  const i64 day_part = (i64)v;  // truncates toward zero, as OLE does
  double frac = v - (double)day_part;
  if (frac < 0) frac = -frac;
  i64 y;
  u32 m, d;
  const i64 days = day_part + kOleEpochDays;
  ole_civil_from_days(days, &y, &m, &d);
  if (y < 0 || y > 9999) return 0;
  double secs = frac * 86400.0;
  i64 total_ms = (i64)(secs * 1000.0 + 0.5);
  if (total_ms >= 86400000) total_ms = 86399999;
  st->year = (u16)y;
  st->month = (u16)m;
  st->day = (u16)d;
  // 1970-01-01 was a Thursday (4).
  i64 dow = (days + 4) % 7;
  if (dow < 0) dow += 7;
  st->dow = (u16)dow;
  st->hour = (u16)(total_ms / 3600000);
  st->minute = (u16)((total_ms / 60000) % 60);
  st->second = (u16)((total_ms / 1000) % 60);
  st->ms = (u16)(total_ms % 1000);
  return 1;
}
int TRT_GUEST_ABI ole_VarBstrFromDate(double v, u32 lcid, u32 flags,
                                      void** out) {
  (void)lcid;
  if (!out) return (int)0x80070057;  // E_INVALIDARG
  *out = nullptr;
  ole_systemtime st;
  if (!ole_VariantTimeToSystemTime(v, &st)) return (int)0x80020005;
  char buf[64];
  const bool date_only = (flags & 0x1u) != 0;  // VAR_DATEVALUEONLY
  const bool time_only = (flags & 0x2u) != 0;  // VAR_TIMEVALUEONLY
  const bool has_time = st.hour || st.minute || st.second || st.ms;
  if (time_only || (!date_only && (i64)v == 0 && has_time)) {
    snprintf(buf, sizeof(buf), "%u:%02u:%02u", st.hour, st.minute, st.second);
  } else if (date_only || !has_time) {
    snprintf(buf, sizeof(buf), "%u/%u/%u", st.month, st.day, st.year);
  } else {
    snprintf(buf, sizeof(buf), "%u/%u/%u %u:%02u:%02u", st.month, st.day,
             st.year, st.hour, st.minute, st.second);
  }
  u16 wide[64];
  u32 i = 0;
  for (; buf[i] && i < 63; ++i) wide[i] = (u16)(u8)buf[i];
  wide[i] = 0;
  *out = ole_SysAllocString(wide);
  return *out ? 0 : (int)0x8007000E;  // E_OUTOFMEMORY
}
int TRT_GUEST_ABI ole_LoadTypeLib(const u16* path, void** out) {
  if (out) *out = nullptr;
  char line[160];
  snprintf(line, sizeof(line),
           "oleaut32: LoadTypeLib(%s) -> TYPE_E_CANTLOADLIBRARY "
           "(no typelib parser)",
           path ? "path" : "null");
  log_line(line);
  return (int)0x80029C4A;  // TYPE_E_CANTLOADLIBRARY
}

// IFont (OleCreateFontIndirect): real property object over FONTDESC.
namespace {
struct ole_font {
  void** vtbl;
  volatile i32 refs;
  u16 name[64];
  i64 size_cy;  // CY: points * 10000
  i32 weight;
  i32 charset;
  int italic, underline, strike;
  void* hfont;  // cached GDI font, invalidated on property change
};
const u8 kIidIUnknown[16] = {0, 0, 0, 0, 0, 0, 0, 0,
                             0xC0, 0, 0, 0, 0, 0, 0, 0x46};
const u8 kIidIDispatch[16] = {0, 0x04, 0x02, 0, 0, 0, 0, 0,
                              0xC0, 0, 0, 0, 0, 0, 0, 0x46};
// {B196B286-BAB4-101A-B69C-00AA00341D07}
const u8 kIidIFont[16] = {0x86, 0xB2, 0x96, 0xB1, 0xB4, 0xBA, 0x1A, 0x10,
                          0xB6, 0x9C, 0x00, 0xAA, 0x00, 0x34, 0x1D, 0x07};
// {B196B283-BAB4-101A-B69C-00AA00341D07}
const u8 kIidIFontDisp[16] = {0x83, 0xB2, 0x96, 0xB1, 0xB4, 0xBA, 0x1A, 0x10,
                              0xB6, 0x9C, 0x00, 0xAA, 0x00, 0x34, 0x1D, 0x07};
bool ole_iid_eq(const void* a, const u8* b) {
  return a && memcmp(a, b, 16) == 0;
}
extern "C" void* TRT_GUEST_ABI trt_CreateFontW(int, int, int, int, int, u32,
                                               u32, u32, u32, u32, u32, u32,
                                               u32, const u16*);
void ole_font_invalidate(ole_font* f) { f->hfont = nullptr; }
}  // namespace
static int TRT_GUEST_ABI ole_font_qi(void* self, const void* iid, void** out) {
  ole_font* f = (ole_font*)self;
  if (!out) return (int)0x80070057;
  *out = nullptr;
  if (ole_iid_eq(iid, kIidIUnknown) || ole_iid_eq(iid, kIidIDispatch) ||
      ole_iid_eq(iid, kIidIFont) || ole_iid_eq(iid, kIidIFontDisp)) {
    __sync_add_and_fetch(&f->refs, 1);
    *out = self;
    return 0;
  }
  return (int)0x80004002;  // E_NOINTERFACE
}
static u32 TRT_GUEST_ABI ole_font_addref(void* self) {
  return (u32)__sync_add_and_fetch(&((ole_font*)self)->refs, 1);
}
static u32 TRT_GUEST_ABI ole_font_release(void* self) {
  ole_font* f = (ole_font*)self;
  const i32 r = __sync_sub_and_fetch(&f->refs, 1);
  if (r == 0) free(f);
  return (u32)(r < 0 ? 0 : r);
}
static int TRT_GUEST_ABI ole_font_notimpl(void* self) {
  (void)self;
  log_line("oleaut32: IFont IDispatch method -> E_NOTIMPL (no typeinfo)");
  return (int)0x80004001;
}
static int TRT_GUEST_ABI ole_font_get_name(void* self, void** out) {
  if (!out) return (int)0x80070057;
  *out = ole_SysAllocString(((ole_font*)self)->name);
  return *out ? 0 : (int)0x8007000E;
}
static int TRT_GUEST_ABI ole_font_put_name(void* self, const u16* name) {
  ole_font* f = (ole_font*)self;
  u32 i = 0;
  if (name)
    for (; i < 63 && name[i]; ++i) f->name[i] = name[i];
  f->name[i] = 0;
  ole_font_invalidate(f);
  return 0;
}
static int TRT_GUEST_ABI ole_font_get_size(void* self, i64* out) {
  if (!out) return (int)0x80070057;
  *out = ((ole_font*)self)->size_cy;
  return 0;
}
static int TRT_GUEST_ABI ole_font_put_size(void* self, i64 cy) {
  ole_font* f = (ole_font*)self;
  f->size_cy = cy;
  ole_font_invalidate(f);
  return 0;
}
static int TRT_GUEST_ABI ole_font_get_bold(void* self, i16* out) {
  if (!out) return (int)0x80070057;
  *out = ((ole_font*)self)->weight >= 700 ? (i16)-1 : (i16)0;
  return 0;
}
static int TRT_GUEST_ABI ole_font_put_bold(void* self, i16 bold) {
  ole_font* f = (ole_font*)self;
  f->weight = bold ? 700 : 400;
  ole_font_invalidate(f);
  return 0;
}
static int TRT_GUEST_ABI ole_font_get_italic(void* self, i16* out) {
  if (!out) return (int)0x80070057;
  *out = ((ole_font*)self)->italic ? (i16)-1 : (i16)0;
  return 0;
}
static int TRT_GUEST_ABI ole_font_put_italic(void* self, i16 v) {
  ole_font* f = (ole_font*)self;
  f->italic = v != 0;
  ole_font_invalidate(f);
  return 0;
}
static int TRT_GUEST_ABI ole_font_get_underline(void* self, i16* out) {
  if (!out) return (int)0x80070057;
  *out = ((ole_font*)self)->underline ? (i16)-1 : (i16)0;
  return 0;
}
static int TRT_GUEST_ABI ole_font_put_underline(void* self, i16 v) {
  ole_font* f = (ole_font*)self;
  f->underline = v != 0;
  ole_font_invalidate(f);
  return 0;
}
static int TRT_GUEST_ABI ole_font_get_strike(void* self, i16* out) {
  if (!out) return (int)0x80070057;
  *out = ((ole_font*)self)->strike ? (i16)-1 : (i16)0;
  return 0;
}
static int TRT_GUEST_ABI ole_font_put_strike(void* self, i16 v) {
  ole_font* f = (ole_font*)self;
  f->strike = v != 0;
  ole_font_invalidate(f);
  return 0;
}
static int TRT_GUEST_ABI ole_font_get_weight(void* self, i16* out) {
  if (!out) return (int)0x80070057;
  *out = (i16)((ole_font*)self)->weight;
  return 0;
}
static int TRT_GUEST_ABI ole_font_put_weight(void* self, i16 v) {
  ole_font* f = (ole_font*)self;
  f->weight = v;
  ole_font_invalidate(f);
  return 0;
}
static int TRT_GUEST_ABI ole_font_get_charset(void* self, i16* out) {
  if (!out) return (int)0x80070057;
  *out = (i16)((ole_font*)self)->charset;
  return 0;
}
static int TRT_GUEST_ABI ole_font_put_charset(void* self, i16 v) {
  ole_font* f = (ole_font*)self;
  f->charset = v;
  ole_font_invalidate(f);
  return 0;
}
static int TRT_GUEST_ABI ole_font_get_hfont(void* self, void** out) {
  ole_font* f = (ole_font*)self;
  if (!out) return (int)0x80070057;
  if (!f->hfont) {
    const int px = (int)(f->size_cy / 10000);
    f->hfont = trt_CreateFontW(-(px > 0 ? px : 12), 0, 0, 0, f->weight,
                               f->italic ? 1u : 0u, f->underline ? 1u : 0u,
                               f->strike ? 1u : 0u, (u32)f->charset, 0, 0, 0,
                               0, f->name[0] ? f->name : nullptr);
  }
  *out = f->hfont;
  return f->hfont ? 0 : (int)0x80004005;
}
static int TRT_GUEST_ABI ole_font_clone(void* self, void** out);
static int TRT_GUEST_ABI ole_font_isequal(void* self, void* other) {
  ole_font* a = (ole_font*)self;
  ole_font* b = (ole_font*)other;
  if (!b) return (int)0x80070057;
  const bool eq = a->size_cy == b->size_cy && a->weight == b->weight &&
                  a->charset == b->charset && a->italic == b->italic &&
                  a->underline == b->underline && a->strike == b->strike &&
                  memcmp(a->name, b->name, sizeof(a->name)) == 0;
  return eq ? 0 : 1;  // S_OK equal, S_FALSE different
}
static int TRT_GUEST_ABI ole_font_setratio(void* self, i32 logical, i32 himetric) {
  (void)self; (void)logical; (void)himetric;
  log_line("oleaut32: IFont::SetRatio -> E_NOTIMPL (1:1 ratio kept)");
  return (int)0x80004001;
}
static int TRT_GUEST_ABI ole_font_querytm(void* self, void* tm) {
  (void)self; (void)tm;
  log_line("oleaut32: IFont::QueryTextMetrics -> E_NOTIMPL");
  return (int)0x80004001;
}
static int TRT_GUEST_ABI ole_font_addrefhfont(void* self, void* hfont) {
  (void)self; (void)hfont;
  return 0;  // GDI objects here are table-owned; nothing to refcount
}
static int TRT_GUEST_ABI ole_font_releasehfont(void* self, void* hfont) {
  (void)self; (void)hfont;
  return 0;
}
static int TRT_GUEST_ABI ole_font_sethdc(void* self, void* hdc) {
  (void)self; (void)hdc;
  return 0;  // font realization is DC-independent in this bridge
}
static void* g_ole_font_vtbl[] = {
    (void*)&ole_font_qi,          (void*)&ole_font_addref,
    (void*)&ole_font_release,     (void*)&ole_font_notimpl,  // GetTypeInfoCount
    (void*)&ole_font_notimpl,     (void*)&ole_font_notimpl,  // GetTypeInfo
    (void*)&ole_font_notimpl,     // GetIDsOfNames
    (void*)&ole_font_notimpl,     // Invoke
    (void*)&ole_font_get_name,    (void*)&ole_font_put_name,
    (void*)&ole_font_get_size,    (void*)&ole_font_put_size,
    (void*)&ole_font_get_bold,    (void*)&ole_font_put_bold,
    (void*)&ole_font_get_italic,  (void*)&ole_font_put_italic,
    (void*)&ole_font_get_underline, (void*)&ole_font_put_underline,
    (void*)&ole_font_get_strike,  (void*)&ole_font_put_strike,
    (void*)&ole_font_get_weight,  (void*)&ole_font_put_weight,
    (void*)&ole_font_get_charset, (void*)&ole_font_put_charset,
    (void*)&ole_font_get_hfont,   (void*)&ole_font_clone,
    (void*)&ole_font_isequal,     (void*)&ole_font_setratio,
    (void*)&ole_font_querytm,     (void*)&ole_font_addrefhfont,
    (void*)&ole_font_releasehfont, (void*)&ole_font_sethdc,
};
static ole_font* ole_font_new() {
  ole_font* f = (ole_font*)calloc(1, sizeof(ole_font));
  if (!f) return nullptr;
  f->vtbl = g_ole_font_vtbl;
  f->refs = 1;
  f->size_cy = 12 * 10000;
  f->weight = 400;
  return f;
}
static int TRT_GUEST_ABI ole_font_clone(void* self, void** out) {
  if (!out) return (int)0x80070057;
  ole_font* src = (ole_font*)self;
  ole_font* f = ole_font_new();
  if (!f) return (int)0x8007000E;
  memcpy(f->name, src->name, sizeof(f->name));
  f->size_cy = src->size_cy;
  f->weight = src->weight;
  f->charset = src->charset;
  f->italic = src->italic;
  f->underline = src->underline;
  f->strike = src->strike;
  *out = f;
  return 0;
}
int TRT_GUEST_ABI ole_OleCreateFontIndirect(const void* font_desc,
                                            const void* riid, void** out) {
  if (!out) return (int)0x80070057;
  *out = nullptr;
  ole_font* f = ole_font_new();
  if (!f) return (int)0x8007000E;
  if (font_desc) {
    // FONTDESC: cbSizeofstruct, lpstrName, cySize, sWeight, sCharset,
    // fItalic, fUnderline, fStrikethrough (guest 64-bit layout).
    const u8* d = (const u8*)font_desc;
    const u16* name = *(const u16* const*)(d + 8);
    if (name) ole_font_put_name(f, name);
    f->size_cy = *(const i64*)(d + 16);
    if (f->size_cy <= 0) f->size_cy = 12 * 10000;
    f->weight = *(const i16*)(d + 24);
    f->charset = *(const i16*)(d + 26);
    f->italic = *(const i16*)(d + 28) != 0;
    f->underline = *(const i16*)(d + 30) != 0;
    f->strike = *(const i16*)(d + 32) != 0;
  }
  if (riid && !ole_iid_eq(riid, kIidIUnknown) &&
      !ole_iid_eq(riid, kIidIDispatch) && !ole_iid_eq(riid, kIidIFont) &&
      !ole_iid_eq(riid, kIidIFontDisp)) {
    ole_font_release(f);
    return (int)0x80004002;  // E_NOINTERFACE
  }
  *out = f;
  return 0;
}

int trt_bridge_register_ole(void) {
  // Ensure WASAPI CLSID_MMDeviceEnumerator is registered into g_classes.
  trt_bridge_register_wasapi();

  static const trt_named_fn k_ole32[] = {
      {"CoInitialize", (void*)&ole_CoInitialize},
      {"CoInitializeEx", (void*)&ole_CoInitializeEx},
      {"CoUninitialize", (void*)&ole_CoUninitialize},
      {"CoCreateInstance", (void*)&ole_CoCreateInstance},
      {"CoGetClassObject", (void*)&ole_CoGetClassObject},
      {"CoGetApartmentType", (void*)&ole_CoGetApartmentType},
      {"CoTaskMemAlloc", (void*)&ole_CoTaskMemAlloc},
      {"CoTaskMemRealloc", (void*)&ole_CoTaskMemRealloc},
      {"CoTaskMemFree", (void*)&ole_CoTaskMemFree},
      {"CoTaskMemSize", (void*)&ole_CoTaskMemSize},
      {"CoGetMalloc", (void*)&ole_CoGetMalloc},
      {"CoFreeUnusedLibraries", (void*)&ole_CoFreeUnusedLibraries},
      {"CoFreeUnusedLibrariesEx", (void*)&ole_CoFreeUnusedLibrariesEx},
      {"OleInitialize", (void*)&ole_OleInitialize},
      {"OleUninitialize", (void*)&ole_OleUninitialize},
      {"CoCreateFreeThreadedMarshaler",
       (void*)&ole_CoCreateFreeThreadedMarshaler},
      {"PropVariantInit", (void*)&ole_PropVariantInit},
      {"PropVariantClear", (void*)&ole_PropVariantClear},
      {"PropVariantCopy", (void*)&ole_PropVariantCopy},
      {"CoCreateGuid", (void*)&ole_CoCreateGuid},
      {"StringFromGUID2", (void*)&ole_StringFromGUID2},
      {"StringFromCLSID", (void*)&ole_StringFromCLSID},
      {"CLSIDFromString", (void*)&ole_CLSIDFromString},
      {"IIDFromString", (void*)&ole_IIDFromString},
      {"ProgIDFromCLSID", (void*)&ole_ProgIDFromCLSID},
      {"CLSIDFromProgID", (void*)&ole_CLSIDFromProgID},
      {"CoSetProxyBlanket", (void*)&ole_CoSetProxyBlanket},
      {"CoInitializeSecurity", (void*)&ole_CoInitializeSecurity},
      {"RoGetAgileReference", (void*)&ole_RoGetAgileReference},
      {"RegisterDragDrop", (void*)&ole_RegisterDragDrop},
      {"RevokeDragDrop", (void*)&ole_RevokeDragDrop},
      {"ReleaseStgMedium", (void*)&ole_ReleaseStgMedium},
      {"OleGetClipboard", (void*)&ole_OleGetClipboard},
      {"OleSetClipboard", (void*)&ole_OleSetClipboard},
      {"OleFlushClipboard", (void*)&ole_OleFlushClipboard},
      {"SetErrorInfo", (void*)&ole_SetErrorInfo},
      {"GetErrorInfo", (void*)&ole_GetErrorInfo},
      {"CoMarshalInterThreadInterfaceInStream",
       (void*)&ole_CoMarshalInterThreadInterfaceInStream},
      {"CoGetInterfaceAndReleaseStream",
       (void*)&ole_CoGetInterfaceAndReleaseStream},
      {"CoGetCurrentProcess", (void*)&ole_CoGetCurrentProcess},
      {"CoGetObjectContext", (void*)&ole_CoGetObjectContext},
      {"CoGetContextToken", (void*)&ole_CoGetContextToken},
      {"CoRegisterInitializeSpy", (void*)&ole_CoRegisterInitializeSpy},
      {"CoRevokeInitializeSpy", (void*)&ole_CoRevokeInitializeSpy},
      {"CreateStreamOnHGlobal", (void*)&ole_CreateStreamOnHGlobal},
      {"GetHGlobalFromStream", (void*)&ole_GetHGlobalFromStream},
      {"CoWaitForMultipleHandles", (void*)&ole_CoWaitForMultipleHandles},
  };
  static const trt_named_fn k_oleaut[] = {
      {"SysAllocString", (void*)&ole_SysAllocString},
      {"SysAllocStringLen", (void*)&ole_SysAllocStringLen},
      {"SysFreeString", (void*)&ole_SysFreeString},
      {"SysStringLen", (void*)&ole_SysStringLen},
      {"SysStringByteLen", (void*)&ole_SysStringByteLen},
      {"SysAllocStringByteLen", (void*)&ole_SysAllocStringByteLen},
      {"SysReAllocString", (void*)&ole_SysReAllocString},
      {"SysReAllocStringLen", (void*)&ole_SysReAllocStringLen},
      {"#2", (void*)&ole_SysAllocString},
      {"#3", (void*)&ole_SysReAllocString},
      {"#4", (void*)&ole_SysAllocStringLen},
      {"#5", (void*)&ole_SysReAllocStringLen},
      {"#6", (void*)&ole_SysFreeString},
      {"#7", (void*)&ole_SysStringLen},
      {"#8", (void*)&ole_VariantInit},
      {"#9", (void*)&ole_VariantClear},
      {"#10", (void*)&ole_VariantCopy},
      {"#11", (void*)&ole_VariantCopyInd},
      // Ordinal 12 is VariantChangeType and ordinal 15 is SafeArrayCreate (the
      // descriptor form). Both were mapped onto the wrong function: 12 cleared
      // the caller's destination instead of converting, and 15 read three
      // scalars where the caller passed one bounds pointer.
      {"#12", (void*)&ole_VariantChangeType},
      {"#15", (void*)&ole_SafeArrayCreate},
      {"#16", (void*)&ole_SafeArrayDestroy},
      {"#17", (void*)&ole_SafeArrayGetDim},
      {"#19", (void*)&ole_SafeArrayGetUBound},
      {"#20", (void*)&ole_SafeArrayGetLBound},
      {"#21", (void*)&ole_SafeArrayLock},
      {"#22", (void*)&ole_SafeArrayUnlock},
      {"#23", (void*)&ole_SafeArrayAccessData},
      {"#24", (void*)&ole_SafeArrayUnaccessData},
      {"#25", (void*)&ole_SafeArrayGetElement},
      {"#26", (void*)&ole_SafeArrayPutElement},
      {"#27", (void*)&ole_SafeArrayCopy},
      {"#39", (void*)&ole_SafeArrayDestroyData},
      {"#40", (void*)&ole_SafeArrayRedim},
      {"#77", (void*)&ole_SafeArrayGetVartype},
      {"#148", (void*)&ole_SafeArrayPtrOfIndex},
      {"#149", (void*)&ole_SysStringByteLen},
      {"#150", (void*)&ole_SysAllocStringByteLen},
      {"#411", (void*)&ole_SafeArrayCreateVector},
      {"#412", (void*)&ole_SafeArrayCopyData},
      {"#200", (void*)&ole_GetErrorInfo},
      {"#201", (void*)&ole_SetErrorInfo},
      {"VariantInit", (void*)&ole_VariantInit},
      {"VariantClear", (void*)&ole_VariantClear},
      {"VariantCopy", (void*)&ole_VariantCopy},
      {"VariantCopyInd", (void*)&ole_VariantCopyInd},
      {"VariantChangeType", (void*)&ole_VariantChangeType},
      {"SafeArrayCreate", (void*)&ole_SafeArrayCreate},
      {"SafeArrayCopy", (void*)&ole_SafeArrayCopy},
      {"SafeArrayDestroyData", (void*)&ole_SafeArrayDestroyData},
      {"SafeArrayRedim", (void*)&ole_SafeArrayRedim},
      {"SafeArrayCopyData", (void*)&ole_SafeArrayCopyData},
      {"SafeArrayCreateVector", (void*)&ole_SafeArrayCreateVector},
      {"SafeArrayDestroy", (void*)&ole_SafeArrayDestroy},
      {"SafeArrayLock", (void*)&ole_SafeArrayLock},
      {"SafeArrayUnlock", (void*)&ole_SafeArrayUnlock},
      {"SafeArrayAccessData", (void*)&ole_SafeArrayAccessData},
      {"SafeArrayUnaccessData", (void*)&ole_SafeArrayUnaccessData},
      {"SafeArrayGetDim", (void*)&ole_SafeArrayGetDim},
      {"SafeArrayGetVartype", (void*)&ole_SafeArrayGetVartype},
      {"SafeArrayGetUBound", (void*)&ole_SafeArrayGetUBound},
      {"SafeArrayGetLBound", (void*)&ole_SafeArrayGetLBound},
      {"SafeArrayGetElement", (void*)&ole_SafeArrayGetElement},
      {"SafeArrayPutElement", (void*)&ole_SafeArrayPutElement},
      {"SafeArrayPtrOfIndex", (void*)&ole_SafeArrayPtrOfIndex},
      {"SetErrorInfo", (void*)&ole_SetErrorInfo},
      {"GetErrorInfo", (void*)&ole_GetErrorInfo},
      {"VarBstrFromDate", (void*)&ole_VarBstrFromDate},
      {"#114", (void*)&ole_VarBstrFromDate},
      {"LoadTypeLib", (void*)&ole_LoadTypeLib},
      {"#161", (void*)&ole_LoadTypeLib},
      {"SystemTimeToVariantTime", (void*)&ole_SystemTimeToVariantTime},
      {"#184", (void*)&ole_SystemTimeToVariantTime},
      {"VariantTimeToSystemTime", (void*)&ole_VariantTimeToSystemTime},
      {"#185", (void*)&ole_VariantTimeToSystemTime},
      {"OleCreateFontIndirect", (void*)&ole_OleCreateFontIndirect},
        {"#420", (void*)&ole_OleCreateFontIndirect},
  };
  trt_module_register("ole32.dll", TRT_ROUTE_BUILTIN, k_ole32,
                      (int)(sizeof(k_ole32) / sizeof(k_ole32[0])));
  trt_module_register("oleaut32.dll", TRT_ROUTE_BUILTIN, k_oleaut,
                      (int)(sizeof(k_oleaut) / sizeof(k_oleaut[0])));
  static const trt_named_fn k_msvbvm60[] = {
      {"__vbaLenBstr", (void*)&ole_vbaLenBstr},
      {"__vbaLenBstrB", (void*)&ole_vbaLenBstrB},
  };
  trt_module_register("msvbvm60.dll", TRT_ROUTE_BUILTIN, k_msvbvm60,
                      (int)(sizeof(k_msvbvm60) / sizeof(k_msvbvm60[0])));
  unsigned cls_count = 0;
  {
    std::lock_guard<std::mutex> lk(g_classes_mu);
    cls_count = (unsigned)g_classes.size();
  }
  char line[96];
  snprintf(line, sizeof(line),
           "ole: ole32 + oleaut32 BUILTIN (%u CLSID personalities)",
           cls_count);
  log_line(line);
  return 0;
}

}  // extern "C"

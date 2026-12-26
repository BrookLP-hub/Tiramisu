// tests/test_user32_wineport.cpp
// Regression tests for the Wine user32/GDI port — Batch 1 (audit Slice B HIGHs).
// Host-side test linking libtrt.a; declares the bridge entry points directly
// (same pattern as tests/test_input.cpp). Every CHECK here must FAIL on the
// pre-Batch-1 tree and PASS on the Batch-1 tree.
//   H1 TranslateMessage generates WM_CHAR from WM_KEYDOWN/WM_SYSKEYDOWN
//   H2 GetMessage/PeekMessage synthesise WM_PAINT from an owed update region
//   H3 CreateWindowExW fails (NULL + ERROR_CLASS_DOES_NOT_EXIST) on unknown class
//   H4 wsprintf/wvsprintf format for real (narrow via the CRT core, wide local)
//   H5 GetUpdateRect returns 0 and leaves lpRect untouched when nothing is owed
//   H6 SelectObject classifies stock objects by the handles GetStockObject returns
//   H7 WM_ERASEBKGND arrives with wParam=window DC, lParam=0
//   H8 GetClientRect/GetWindowRect return 0 without writing for invalid handles
//   M15 DCs start with DEFAULT_PALETTE selected (H6 palette check covers it)
#include "../src/trt/trt.h"
#include "../src/trt/pe.h"  // TRT_STDCALL: these are guest-ABI bridge fns

#include <stdio.h>
#include <string.h>
#include <stdint.h>

extern "C" {
int trt_bridge_register_kernel32(void);
int trt_bridge_register_user32(void);
int trt_bridge_register_gdi(void);
}

extern "C" {
u16 TRT_STDCALL trt_RegisterClassExW(const void*);
void* TRT_STDCALL trt_CreateWindowExW(u32, const u16*, const u16*, u32,
                                      i32, i32, i32, i32, void*, void*, void*,
                                      const void*);
u32 TRT_STDCALL trt_GetLastError(void);
int TRT_STDCALL trt_PostMessageW(void*, u32, u64, i64);
void TRT_STDCALL trt_PostQuitMessage(i32);
int TRT_STDCALL trt_PeekMessageW(void*, void*, u32, u32, u32);
i64 TRT_STDCALL trt_DispatchMessageW(const void*);
int TRT_STDCALL trt_TranslateMessage(const void*);
void* TRT_STDCALL trt_LoadLibraryW(const u16*);
void* TRT_STDCALL trt_GetProcAddress(void*, const char*);
i64 TRT_STDCALL trt_CallWindowProcW(void*, void*, u32, u64, i64);
i64 TRT_STDCALL trt_DefWindowProcW(void*, u32, u64, i64);
int TRT_STDCALL trt_InvalidateRect(u64, const void*, int);
int TRT_STDCALL trt_RedrawWindow(void*, const void*, void*, u32);
void* TRT_STDCALL trt_BeginPaint(void*, void*);
int TRT_STDCALL trt_EndPaint(void*, const void*);
int TRT_STDCALL trt_GetUpdateRect(void*, void*, int);
int TRT_STDCALL trt_GetClientRect(void*, void*);
int TRT_STDCALL trt_GetWindowRect(void*, void*);
void* TRT_STDCALL trt_GetDC(void*);
int TRT_STDCALL trt_ReleaseDC(void*, void*);
void* TRT_STDCALL trt_GetStockObject(int);
void* TRT_STDCALL trt_SelectObject(void*, void*);
int TRT_STDCALL trt_wsprintfA(char*, const char*, ...);
int TRT_STDCALL trt_wsprintfW(u16*, const u16*, ...);
int TRT_STDCALL trt_wvsprintfA(char*, const char*, void*);
int TRT_STDCALL trt_wvsprintfW(u16*, const u16*, void*);
}

namespace {

int failures = 0;
#define CHECK(cond, msg)                                             \
  do {                                                               \
    if (cond) printf("  PASS %s\n", msg);                            \
    else { printf("  FAIL %s\n", msg); ++failures; }                 \
  } while (0)

// Win64 MSG: hwnd u64, message u32, _pad u32, wParam u64, lParam i64,
// time u32, pt {x,y} = 48 bytes (matches guest_msg in bridge_user32.cpp).
struct guest_msg {
  u64 hwnd;
  u32 message;
  u32 _pad;
  u64 wParam;
  i64 lParam;
  u32 time;
  i32 pt[2];
};
static_assert(sizeof(guest_msg) == 48, "MSG layout drift");

struct rect {
  i32 left, top, right, bottom;
};

constexpr u32 kWmEraseBkgnd = 0x0014u;
constexpr u32 kWmPaint = 0x000Fu;
constexpr u32 kWmKeyDown = 0x0100u;
constexpr u32 kWmChar = 0x0102u;
constexpr u32 kWmSysKeyDown = 0x0104u;
constexpr u32 kWmSysChar = 0x0106u;
constexpr u32 kWmNcCreate = 0x0081u;
constexpr u32 kWmCreate = 0x0001u;
constexpr u32 kPmRemove = 1u;
constexpr u32 kRdwInvalidate = 0x0001u;
constexpr u32 kRdwValidate = 0x0008u;  // RDW_VALIDATE (0x0002 is RDW_INTERNALPAINT)
constexpr u32 kRdwUpdateNow = 0x0100u;

int g_nccreate = 0;
int g_create = 0;
int g_paint = 0;
u64 g_erase_wparam = 0;
i64 g_erase_lparam = -1;
bool g_erase_seen = false;
int g_char_count = 0;
u64 g_char_wparam = 0;

i64 TRT_STDCALL sdl_dummy_window_proc(u64 window, u32 message, u64 other,
                                      i64 reserved) {
  return trt_CallWindowProcW(reinterpret_cast<void*>(&trt_DefWindowProcW),
                             reinterpret_cast<void*>(window), message, other,
                             reserved);
}

i64 TRT_STDCALL record_window_proc(u64 window, u32 message, u64 other,
                                   i64 reserved) {
  (void)window;
  if (message == kWmNcCreate) {
    ++g_nccreate;
    return 1;  // WM_NCCREATE: TRUE continues creation
  }
  if (message == kWmCreate) ++g_create;
  if (message == kWmPaint) {
    ++g_paint;
    // Real apps BeginPaint/EndPaint inside WM_PAINT, which validates the
    // update region. Do the same so RedrawWindow(UPDATENOW) clears it.
    u8 ps[64] = {};
    void* hdc = trt_BeginPaint((void*)window, ps);
    (void)hdc;
    trt_EndPaint((void*)window, ps);
    return 0;
  }
  if (message == kWmEraseBkgnd) {
    g_erase_seen = true;
    g_erase_wparam = other;
    g_erase_lparam = reserved;
    return 1;  // erased
  }
  if (message == kWmChar || message == kWmSysChar) {
    ++g_char_count;
    g_char_wparam = other;
    return 0;
  }
  return 0;
}

// Drain the message queue (bounded), dispatching everything found.
void drain_queue(void* hwnd) {
  for (int i = 0; i < 64; ++i) {
    guest_msg m{};
    if (!trt_PeekMessageW(&m, hwnd, 0, 0, kPmRemove)) break;
    trt_DispatchMessageW(&m);
  }
}

// Convert a u16 (ASCII) string to narrow for comparison.
void widen_to_narrow(const u16* s, char* out, size_t cap) {
  size_t i = 0;
  for (; s && s[i] && i + 1 < cap; ++i) out[i] = (char)(s[i] & 0xFF);
  out[i] = 0;
}

const u16* W(const char16_t* s) {
  return reinterpret_cast<const u16*>(s);
}

}  // namespace

int main() {
  setvbuf(stdout, NULL, _IONBF, 0);
  printf("tiramisu user32 wineport regression test (Batch 1)\n");
  trt_bridge_boot(nullptr);
  trt_bridge_register_kernel32();
  trt_bridge_register_user32();
  trt_bridge_register_gdi();

  {
    const u16 module_name[] = {'O','P','E','N','G','L','3','2','.','D','L','L',0};
    void* module = trt_LoadLibraryW(module_name);
    CHECK(module != nullptr, "H10 LoadLibraryW resolves OPENGL32.DLL");
    CHECK(module && trt_GetProcAddress(module, "glGetString") != nullptr,
          "H10 GetProcAddress resolves glGetString");
    CHECK(module && trt_GetProcAddress(module, "glGetStringi") != nullptr,
          "H10 GetProcAddress resolves glGetStringi");
    CHECK(module && trt_GetProcAddress(module, "glGetIntegerv") != nullptr,
          "H10 GetProcAddress resolves glGetIntegerv");
    CHECK(module && trt_GetProcAddress(module, "wglCreateContext") != nullptr,
          "H10 GetProcAddress resolves wglCreateContext");
  }

  // ---- H4: wsprintf formats for real -----------------------------------
  {
    char buf[1025];
    const int n = trt_wsprintfA(buf, "%d|%u|%x|%X|%s|%c|%%", -42, 42u, 255,
                                255, "hi", 'Z');
    CHECK(n == (int)strlen("-42|42|ff|FF|hi|Z|%") &&
              strcmp(buf, "-42|42|ff|FF|hi|Z|%") == 0,
          "H4 wsprintfA formats %d %u %x %X %s %c %% and returns the length");
    const int n2 = trt_wsprintfA(buf, "%5d|%04d|%-6s|%.3s", 42, 42, "hi", "hello");
    CHECK(n2 == (int)strlen("   42|0042|hi    |hel") &&
              strcmp(buf, "   42|0042|hi    |hel") == 0,
          "H4 wsprintfA honours width, zero-pad, left-justify, precision");
    const int n3 = trt_wsprintfA(buf, "%lld|%I64d", (long long)0x1122334455667788LL,
                                 (long long)-7);
    CHECK(strcmp(buf, "1234605616436508552|-7") == 0 && n3 == (int)strlen(buf),
          "H4 wsprintfA handles %lld / %I64d 64-bit integers");
    // wvsprintfA reads stacked 64-bit slots.
    u64 slots[] = {(u64)(i64)-42, 42u, 255u, 255u,
                   (u64)(uintptr_t) "hi", (u64)'Z'};
    const int n4 = trt_wvsprintfA(buf, "%d|%u|%x|%X|%s|%c|%%", slots);
    CHECK(n4 == (int)strlen("-42|42|ff|FF|hi|Z|%") &&
              strcmp(buf, "-42|42|ff|FF|hi|Z|%") == 0,
          "H4 wvsprintfA formats from a va_list slot array");
    // Wide path.
    u16 wbuf[1025];
    char narrow[1025];
    const int wn = trt_wsprintfW(wbuf, W(u"%d|%u|%x|%X|%s|%c|%%"), -42, 42u,
                                 255, 255, W(u"hi"), (u16)'Z');
    widen_to_narrow(wbuf, narrow, sizeof(narrow));
    CHECK(wn == (int)strlen("-42|42|ff|FF|hi|Z|%") &&
              strcmp(narrow, "-42|42|ff|FF|hi|Z|%") == 0,
          "H4 wsprintfW formats %d %u %x %X %s %c %% (wide)");
    const int wn2 = trt_wsprintfW(wbuf, W(u"%5d|%04d|%-6s|%.3s"), 42, 42,
                                  W(u"hi"), W(u"hello"));
    widen_to_narrow(wbuf, narrow, sizeof(narrow));
    CHECK(strcmp(narrow, "   42|0042|hi    |hel") == 0 &&
              wn2 == (int)strlen(narrow),
          "H4 wsprintfW honours width, zero-pad, left-justify, precision");
    u64 wslots[] = {(u64)(i64)-42, 42u, 255u, 255u,
                    (u64)(uintptr_t)W(u"hi"), (u64)(u16)'Z'};
    const int wn3 = trt_wvsprintfW(wbuf, W(u"%d|%u|%x|%X|%s|%c|%%"), wslots);
    widen_to_narrow(wbuf, narrow, sizeof(narrow));
    CHECK(wn3 == (int)strlen(narrow) &&
              strcmp(narrow, "-42|42|ff|FF|hi|Z|%") == 0,
          "H4 wvsprintfW formats from a va_list slot array");
  }

  // ---- Window setup ------------------------------------------------------
  struct wndclassexw {
    u32 size, style;
    void* proc;
    int class_extra, window_extra;
    void* instance;
    void* icon;
    void* cursor;
    void* background;
    const u16* menu;
    const u16* name;
    void* small_icon;
  } cls{};
  cls.size = sizeof(cls);
  cls.name = reinterpret_cast<const u16*>(u"WinePortTest");
  cls.proc = reinterpret_cast<void*>(&record_window_proc);
  CHECK(trt_RegisterClassExW(&cls) != 0, "registered WinePortTest class");

  // ---- H3: unknown class fails visibly ------------------------------------
  {
    void* bad = trt_CreateWindowExW(0, reinterpret_cast<const u16*>(u"NoSuchClassXYZ"), nullptr, 0x10000000u,
                                    0, 0, 100, 100, nullptr, nullptr, nullptr,
                                    nullptr);
    CHECK(bad == nullptr && trt_GetLastError() == 1407u,
          "H3 CreateWindowExW with an unknown class returns NULL + "
          "ERROR_CLASS_DOES_NOT_EXIST (1407)");
  }

  constexpr u32 kVisible = 0x10000000u;
  void* hwnd = trt_CreateWindowExW(0, cls.name, nullptr, kVisible, 0, 0, 640,
                                   480, nullptr, nullptr, nullptr, nullptr);
  CHECK(hwnd != nullptr, "created a visible WinePortTest window");
  if (!hwnd) {
    printf("  %d checks failed\n", failures);
    return failures ? 1 : 0;
  }
  CHECK(g_nccreate >= 1, "H3 WM_NCCREATE sent on the sync creation path");
  CHECK(g_create >= 1, "WM_CREATE sent on the sync creation path");

  drain_queue(hwnd);
  // ---- H7: WM_ERASEBKGND params -------------------------------------------
  CHECK(g_erase_seen, "H7 WM_ERASEBKGND was delivered during creation/pump");
  CHECK(g_erase_wparam != 0, "H7 WM_ERASEBKGND wParam is a DC, not 0");
  CHECK(g_erase_lparam == 0, "H7 WM_ERASEBKGND lParam is 0, not the hwnd");
  {
    // The erase DC must be usable: selecting into it works.
    void* dc = trt_GetDC(hwnd);
    CHECK(dc != nullptr && (void*)(uintptr_t)g_erase_wparam == dc,
          "H7 WM_ERASEBKGND wParam is the window's own DC");
    if (dc) trt_ReleaseDC(hwnd, dc);
  }

  // ---- H1: TranslateMessage generates WM_CHAR ------------------------------
  {
    g_char_count = 0;
    const i64 keydown_lparam = 0x001E0001LL;  // scan 0x1E, repeat 1
    CHECK(trt_PostMessageW(hwnd, kWmKeyDown, 0x41u /*'A'*/, keydown_lparam) != 0,
          "H1 posted WM_KEYDOWN for 'A'");
    guest_msg m{};
    CHECK(trt_PeekMessageW(&m, hwnd, kWmKeyDown, kWmKeyDown, kPmRemove) != 0 &&
              m.message == kWmKeyDown && m.wParam == 0x41u,
          "H1 retrieved the WM_KEYDOWN from the queue");
    const int translated = trt_TranslateMessage(&m);
    CHECK(translated == 1, "H1 TranslateMessage returns 1 for WM_KEYDOWN");
    guest_msg c{};
    CHECK(trt_PeekMessageW(&c, hwnd, kWmChar, kWmChar, kPmRemove) != 0 &&
              c.message == kWmChar && c.wParam == (u64)'a' &&
              c.lParam == keydown_lparam,
          "H1 WM_CHAR 'a' queued with the keydown lParam");
    // WM_SYSKEYDOWN -> WM_SYSCHAR.
    CHECK(trt_PostMessageW(hwnd, kWmSysKeyDown, 0x41u, keydown_lparam) != 0,
          "H1 posted WM_SYSKEYDOWN for 'A'");
    guest_msg s{};
    CHECK(trt_PeekMessageW(&s, hwnd, kWmSysKeyDown, kWmSysKeyDown,
                           kPmRemove) != 0 &&
              s.message == kWmSysKeyDown,
          "H1 retrieved the WM_SYSKEYDOWN from the queue");
    CHECK(trt_TranslateMessage(&s) == 1,
          "H1 TranslateMessage returns 1 for WM_SYSKEYDOWN");
    guest_msg sc{};
    CHECK(trt_PeekMessageW(&sc, hwnd, kWmSysChar, kWmSysChar, kPmRemove) != 0 &&
              sc.message == kWmSysChar && sc.wParam == (u64)'a',
          "H1 WM_SYSCHAR 'a' queued for WM_SYSKEYDOWN");
  }

  // ---- H5/H2: GetUpdateRect + WM_PAINT synthesis ---------------------------
  {
    rect rc{111, 222, 333, 444};
    CHECK(trt_GetUpdateRect(hwnd, &rc, 0) == 0 && rc.left == 111 &&
              rc.top == 222 && rc.right == 333 && rc.bottom == 444,
          "H5 GetUpdateRect returns 0 and leaves lpRect untouched when "
          "nothing is owed");
    rect inv{10, 20, 30, 40};
    CHECK(trt_InvalidateRect((u64)(uintptr_t)hwnd, &inv, 1) != 0,
          "H2 InvalidateRect accepted the update rect");
    rect got{0, 0, 0, 0};
    CHECK(trt_GetUpdateRect(hwnd, &got, 0) == 1 && got.left == 10 &&
              got.top == 20 && got.right == 30 && got.bottom == 40,
          "H5 GetUpdateRect returns 1 with the invalidated rect");
    guest_msg pm{};
    CHECK(trt_PeekMessageW(&pm, hwnd, kWmPaint, kWmPaint, kPmRemove) != 0 &&
              pm.message == kWmPaint && pm.hwnd == (u64)(uintptr_t)hwnd,
          "H2 PeekMessage synthesises WM_PAINT for the owed region");
    CHECK(trt_GetUpdateRect(hwnd, &got, 0) == 1,
          "H2 the region stays owed until BeginPaint validates it");
    u8 ps[64] = {};
    void* hdc = trt_BeginPaint(hwnd, ps);
    CHECK(hdc != nullptr, "BeginPaint returns a paint DC");
    CHECK(trt_EndPaint(hwnd, ps) != 0, "EndPaint succeeds");
    CHECK(trt_GetUpdateRect(hwnd, &got, 0) == 0,
          "H2 BeginPaint/EndPaint clears the owed region");
    // RedrawWindow: UPDATENOW dispatches WM_PAINT synchronously.
    const int paint_before = g_paint;
    CHECK(trt_InvalidateRect((u64)(uintptr_t)hwnd, &inv, 1) != 0,
          "H2 InvalidateRect again before RedrawWindow");
    CHECK(trt_RedrawWindow(hwnd, nullptr, nullptr,
                           kRdwInvalidate | kRdwUpdateNow) != 0,
          "H2 RedrawWindow(INVALIDATE|UPDATENOW) succeeds");
    CHECK(g_paint > paint_before,
          "H2 RedrawWindow(UPDATENOW) dispatched WM_PAINT synchronously");
    CHECK(trt_GetUpdateRect(hwnd, &got, 0) == 0,
          "H2 RedrawWindow(UPDATENOW) cleared the region via BeginPaint");
    // RedrawWindow: VALIDATE clears without dispatching.
    CHECK(trt_InvalidateRect((u64)(uintptr_t)hwnd, &inv, 1) != 0,
          "H2 InvalidateRect before RedrawWindow(VALIDATE)");
    const int paint_before2 = g_paint;
    CHECK(trt_RedrawWindow(hwnd, nullptr, nullptr, kRdwValidate) != 0,
          "H2 RedrawWindow(VALIDATE) succeeds");
    CHECK(g_paint == paint_before2,
          "H2 RedrawWindow(VALIDATE) dispatches no WM_PAINT");
    CHECK(trt_GetUpdateRect(hwnd, &got, 0) == 0,
          "H2 RedrawWindow(VALIDATE) clears the owed region");
  }

  // ---- H6/M15: SelectObject stock classification ---------------------------
  {
    void* dc = trt_GetDC(hwnd);
    CHECK(dc != nullptr, "H6 GetDC returns a DC for stock tests");
    if (dc) {
      void* null_brush = trt_GetStockObject(5);   // NULL_BRUSH
      void* white_brush = trt_GetStockObject(0);  // WHITE_BRUSH
      void* dc_brush = trt_GetStockObject(18);    // DC_BRUSH
      void* dc_pen = trt_GetStockObject(19);      // DC_PEN
      void* def_pal = trt_GetStockObject(15);     // DEFAULT_PALETTE
      CHECK(null_brush && white_brush && dc_brush && dc_pen && def_pal,
            "H6 GetStockObject returns handles for brush/pen/palette ordinals");
      void* prev = trt_SelectObject(dc, null_brush);
      CHECK(prev != nullptr,
            "H6 SelectObject(NULL_BRUSH) returns the previous brush");
      prev = trt_SelectObject(dc, dc_brush);
      CHECK(prev == null_brush,
            "H6 SelectObject(DC_BRUSH) returns the previous brush");
      prev = trt_SelectObject(dc, white_brush);
      CHECK(prev == dc_brush,
            "H6 SelectObject(WHITE_BRUSH) returns the previous brush");
      prev = trt_SelectObject(dc, dc_pen);
      CHECK(prev != nullptr,
            "H6 SelectObject(DC_PEN) returns the previous pen");
      prev = trt_SelectObject(dc, def_pal);
      CHECK(prev != nullptr,
            "H6/M15 SelectObject(DEFAULT_PALETTE) returns the previous "
            "palette (DC starts with one selected)");
      void* oem_font = trt_GetStockObject(10);  // OEM_FIXED_FONT
      CHECK(oem_font != nullptr,
            "H6 GetStockObject returns a handle for OEM_FIXED_FONT (10)");
      prev = trt_SelectObject(dc, oem_font);
      CHECK(prev != nullptr,
            "H6 SelectObject(OEM_FIXED_FONT) returns the previous font");
      CHECK(trt_SelectObject(dc, trt_GetStockObject(9)) == nullptr,
            "H6 SelectObject with stock ordinal 9 (no such object) "
            "returns NULL");
      CHECK(trt_SelectObject(dc, trt_GetStockObject(999)) == nullptr,
            "H6 SelectObject with an invalid stock ordinal returns NULL");
      CHECK(trt_SelectObject(dc, (void*)(uintptr_t)0x1234) == nullptr,
            "H6 SelectObject with a bogus handle returns NULL");
      trt_ReleaseDC(hwnd, dc);
    }
  }

  // ---- H8: invalid handles fail without writing ----------------------------
  {
    rect rc{111, 222, 333, 444};
    CHECK(trt_GetClientRect((void*)(uintptr_t)0xDEADBEEF, &rc) == 0 &&
              rc.left == 111 && rc.top == 222 && rc.right == 333 &&
              rc.bottom == 444,
          "H8 GetClientRect returns 0 without writing for an invalid hwnd");
    CHECK(trt_GetWindowRect((void*)(uintptr_t)0xDEADBEEF, &rc) == 0 &&
              rc.left == 111 && rc.top == 222 && rc.right == 333 &&
              rc.bottom == 444,
          "H8 GetWindowRect returns 0 without writing for an invalid hwnd");
    CHECK(trt_GetClientRect(nullptr, &rc) == 0 && rc.left == 111,
          "H8 GetClientRect returns 0 for a NULL hwnd");
    // Sanity: the real window still answers.
    rect real{0, 0, 0, 0};
    CHECK(trt_GetClientRect(hwnd, &real) != 0 && real.right == 640 &&
              real.bottom == 480,
          "H8 GetClientRect still works for the real window (640x480)");
  }

  // WM_QUIT outranks a synthesised WM_PAINT: an app that invalidates in
  // its paint handler and then quits must still be able to exit.
  {
    drain_queue(hwnd);
    rect dirty{10, 10, 50, 40};
    CHECK(trt_InvalidateRect((u64)(uintptr_t)hwnd, &dirty, 0) != 0,
          "H2 invalidate before quit-priority check");
    trt_PostQuitMessage(7);
    guest_msg q{};
    CHECK(trt_PeekMessageW(&q, nullptr, 0, 0, kPmRemove) != 0 &&
              q.message == 0x0012u && q.wParam == 7u,
          "H2 WM_QUIT is delivered before synthesised WM_PAINT");
  }

  {
    wndclassexw dummy_cls{};
    dummy_cls.size = sizeof(dummy_cls);
    dummy_cls.name = reinterpret_cast<const u16*>(u"SdlDummyTest");
    dummy_cls.proc = reinterpret_cast<void*>(&sdl_dummy_window_proc);
    CHECK(trt_RegisterClassExW(&dummy_cls) != 0,
          "H9 registered the SDL dummy-window class");
    void* dummy = trt_CreateWindowExW(
        0, dummy_cls.name, dummy_cls.name, 0x88000000u, 0, 0, 10, 10,
        nullptr, nullptr, nullptr, nullptr);
    rect rc{0, 0, 0, 0};
    CHECK(dummy != nullptr && trt_GetClientRect(dummy, &rc) != 0 &&
              rc.right == 10 && rc.bottom == 10,
          "H9 created SDL's 10x10 WS_POPUP|WS_DISABLED dummy window");
    if (dummy) {
      int iterations = 0;
      int paints = 0;
      for (; iterations < 64; ++iterations) {
        guest_msg m{};
        if (!trt_PeekMessageW(&m, dummy, 0, 0, kPmRemove)) break;
        if (m.message == kWmPaint) ++paints;
        trt_TranslateMessage(&m);
        trt_DispatchMessageW(&m);
      }
      rect owed{0, 0, 0, 0};
      CHECK(iterations < 64 && paints > 0,
            "H9 SDL dummy-window pump terminates after dispatching WM_PAINT");
      CHECK(trt_GetUpdateRect(dummy, &owed, 0) == 0,
            "H9 DefWindowProcW validates the dummy window's owed paint region");
    }
  }

  // Predefined classes need no registration (the guest-engine STATIC case).
  {
    void* st = trt_CreateWindowExW(0, reinterpret_cast<const u16*>(u"STATIC"), nullptr, 0, 0, 0, 320, 240,
                                   nullptr, nullptr, nullptr, nullptr);
    rect rc{0, 0, 0, 0};
    CHECK(st != nullptr && trt_GetClientRect(st, &rc) != 0 &&
              rc.right == 320 && rc.bottom == 240,
          "H3 predefined STATIC class creates without registration");
  }

  drain_queue(hwnd);
  printf("  %d checks failed\n", failures);
  return failures ? 1 : 0;
}

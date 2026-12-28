// tiramisu/src/host/main.cpp
// Tiramisu host — the UWP "Game" app for Xbox Series Dev Mode that:
//   * boots the trt runtime and executes Windows PE64s in-process
//   * serves the phone transfer page (QR on TV -> upload game zips -> launch)
//   * feeds guests keyboard/mouse (CoreWindow events) + controller (XInput),
//     including gamepad-as-mouse for KBM-only games
//   * optional Steam QR login (own account; depot pipeline is M6)
#include "host_log.h"
#include "audio.h"
#include "boot_anim.h"
#include "cursor_policy.h"
#include "input_policy.h"
#include "swapchain.h"
#include "ui.h"
#include "dashboard_controller_battery.h"
#include "dashboard_motion_editor.h"
#include "dashboard_presentation.h"
#include "dashboard_shelf.h"
#include "ui_sfx.h"
#include "cover_art.h"
#include "game_library.h"
#include "mod_manager.h"
#include "usb_storage.h"
#include "portal_drop.h"
#include "webxfer.h"
#include "host_autopilot.h"
#include "dev_drive.h"
#include "settings.h"
#include "tfx_hotkey.h"
#include "crash_report.h"
#include "launch_failure.h"
#include "launch_verdict.h"
#include "launch_stage.h"
#include "telemetry.h"
#include "runtime_depot_source.h"
#include "update_check.h"
#include "../trt/trt.h"
#include "../trt/x86_cpu.h"
#include "../trt/mono_host.h"
#include "../trt/fna_platform.h"
#include "../trt/fna3d_host.h"
#include "../trt/trt_trace.h"
#include "FNA3D.h"
#include "../trt/bridge_res.h"
#include "../trt/bridge_nvapi.h"
#include "../trt/iso.h"
#include "../trt/vfs_remote.h"
#include "../trt/input.h"
#include "../trt/images.h"
#include "../trt/bridge_mem.h"
#include "../trt/bridge_d3d.h"
#include "../trt/bridge_openal.h"
#include "../trt/bridge_reg.h"
#include "../trt/engine_synthesizer.h"
#include "../trt/needs_live.h"
#include "../trt/bridge_opengl32.h"
#include "../trt/steam_library.h"
#include "../trt/pc2xb_translator.h"
#include "../trt/dynamic_api.h"
#include "../trt/bridge_fmod_studio.h"
#include "../trt/bridge_steam.h"
#include "steam_client.h"
#include "steam_dashboard.h"
#include "steam_install.h"
#include "../trt/spirv_hlsl.h"
#include "console_detect.h"
#include "../trt/bridge_esram.h"
#include "../trt/bridge_actctx.h"

#include <winrt/base.h>
#include <winrt/Windows.ApplicationModel.Core.h>
#include <winrt/Windows.ApplicationModel.h>
#include <winrt/Windows.Data.Json.h>
#include <winrt/Windows.Devices.Enumeration.h>
#include <winrt/Windows.Devices.Input.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Gaming.Input.h>
#include <winrt/Windows.Networking.h>
#include <winrt/Windows.Networking.Connectivity.h>
#include <winrt/Windows.Storage.h>
#include <winrt/Windows.Storage.Pickers.h>
#include <winrt/Windows.Storage.Streams.h>
#include <winrt/Windows.System.h>
#include <winrt/Windows.UI.Core.h>
#include <winrt/Windows.UI.Input.h>
#include <winrt/Windows.UI.ViewManagement.h>
#include <winrt/Windows.Web.Http.h>

#include <d2d1_1.h>
#include <dwrite.h>
#include <d3d11.h>
#include <xinput.h>
#include "native_gameinput.h"

// timeBeginPeriod is desktop-partition in the SDK headers (not declared
// under WINAPI_FAMILY_APP), but callable from the AppContainer at runtime —
// declared directly. winmm.lib is pulled in by the #pragma comment(lib) in
// src/trt/bridge_winmm.cpp.
extern "C" unsigned int __stdcall timeBeginPeriod(unsigned int uPeriod);
// TerminateThread is desktop-partition like timeBeginPeriod — declared
// directly (item 5: the force-kill watchdog's last resort).
extern "C" int __stdcall TerminateThread(void* hThread,
                                         unsigned long dwExitCode);
extern "C" void trt_gap_env_set(const char* name, const char* value);
extern "C" const char* trt_gap_env_get(const char* name);
// Presents this launch (bridge_d3d.cpp): a clean end needs a real frame.
extern "C" uint64_t trt_telemetry_presents(void);
// AddVectoredExceptionHandler is desktop-partition in the SDK headers, but
// present in kernel32.dll and callable from the AppContainer at runtime.
extern "C" void* __stdcall AddVectoredExceptionHandler(
    unsigned long First,
    LONG (WINAPI *Handler)(EXCEPTION_POINTERS*));

#include <algorithm>
#include <cmath>
#include <atomic>
#include <memory>
#include <chrono>
#include <cctype>
#include <csetjmp>
#include <csignal>
#include <exception>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <map>
#include <mutex>
#include <new>
#include <set>
#include <string>
#include <thread>
#include <vector>

#pragma comment(lib, "xinput.lib")
#pragma comment(lib, "d2d1.lib")
#pragma comment(lib, "dwrite.lib")

using namespace winrt;
using namespace winrt::Windows::ApplicationModel::Core;
using namespace winrt::Windows::UI::Core;

namespace {

std::string g_local_state;
std::string g_games_dir;
std::string g_local_games_dir;  // LocalState\games (U:, always scanned)
std::string g_dev_games_dir;    // D:\DevelopmentFiles\TiramisuGames
                              // (issue #21; empty when D: unavailable)
std::string g_portal_games_dir;
std::string g_package_games_dir;
std::string g_network_games_dir;
std::mutex g_status_mu;
std::string g_guest_status = "idle";
std::string g_update_latest;  // version shown by the update modal, if any
longan::release_info g_update_rel;  // release behind the update modal
std::atomic<bool> g_steam_needs_rescan{false};
std::atomic<bool> g_shutdown{false};
std::atomic<bool> g_guest_running{false};
DWORD g_ui_tid = 0;
std::thread g_guest_thread;
std::string g_running_game_name;  // guest currently running ("" when idle) — heartbeat + logs
ULONGLONG g_boot_ms = 0;          // GetTickCount64 at Run() start — heartbeat uptime
ULONGLONG g_last_rescan_ms = 0;   // GetTickCount64 of the last shelf rescan — debounce clock

void update_system_motion_setting() {
  try {
    longan::motion::system_reduced =
        !winrt::Windows::UI::ViewManagement::UISettings{}.AnimationsEnabled();
  } catch (...) {
    // Keep the last known value if the host does not expose UISettings.
  }
}

struct pending_launch_request {
  std::string name;
  std::string directory;  // Steam launches match the validated install path.
  std::string executable;
};
pending_launch_request g_pending_launch;

// In-console autopilot state owned by the host loop (see host_autopilot.h).
// webxfer arms it on transfer; the launch handoff and its result drive the
// transitions; the repair/retry itself is applied by webxfer's state machine.
static longan::host_autopilot_state& g_host_ap = longan::host_ap_state();
bool g_mouse_mode = false;
bool g_kbd_mouse_mode = false;
longan::guest_input_mode g_guest_input_mode = longan::guest_input_mode::automatic;
bool g_quick_menu_open = false;
bool g_overlay_open = false;
std::string g_control_code_cached;
std::atomic<bool> g_f8_down{false};
std::atomic<bool> g_f8_pressed{false};
std::atomic<ULONGLONG> g_f8_edge_ms{0};
std::atomic<bool> g_f9_down{false};
std::atomic<bool> g_f9_pressed{false};
std::atomic<ULONGLONG> g_f9_edge_ms{0};
// F6 / Shift+F6 / F7 — the TFX hotkeys. Same shape as F8/F9: a down latch,
// an edge timestamp and the 120 ms debounce, latched in
// handle_host_cursor_key (which runs with or without a guest) and acted on
// in the host loop. g_f6_shift_pressed remembers whether Shift was held at
// the instant of the F6 press, because the loop may run after it is up.
std::atomic<bool> g_f6_down{false};
std::atomic<bool> g_f6_pressed{false};
std::atomic<bool> g_f6_shift_pressed{false};
std::atomic<ULONGLONG> g_f6_edge_ms{0};
std::atomic<bool> g_f7_down{false};
std::atomic<bool> g_f7_pressed{false};
std::atomic<ULONGLONG> g_f7_edge_ms{0};
std::atomic<bool> g_km_keys[256]{};
bool g_booted = false;
bool g_setup_done = false;      // first-run setup screen flag
bool g_setup_active = false;    // currently showing the setup screen
// Adaptive Controller-vs-KBM mode: starts true on Xbox; switches false on any
// keyboard/mouse input and hides controller button prompts until gamepad input
// resumes.
std::atomic<bool> g_controller_active{true};
std::atomic<bool> g_host_keyboard_seen{false};
std::atomic<ULONGLONG> g_last_mouse_move_ms{0};
std::atomic<ULONGLONG> g_last_raw_mouse_ms{0};
std::atomic<bool> g_physical_pointer_seen{false};
// Last CoreWindow-derived pointer event (motion/press/wheel). The Win32
// GetCursorPos fallback yields while this is fresh so the two absolute
// sources never fight over the same frame.
std::atomic<ULONGLONG> g_last_core_pointer_ms{0};
// Whether the OS presents a hardware pointer to this package. Xbox withholds
// mouse input from titles that do not carry the publisher's opt-in, and the
// shell does not expose a way for an app to request it; the launcher needs to
// know this before it decides how a mouse-driven title will get a pointer.
std::atomic<bool> g_host_mouse_present{true};
std::wstring g_tool_result;
std::atomic<bool> g_mod_badge_dirty{false};
int g_del_confirm_idx = -1;
ULONGLONG g_del_confirm_ms = 0;

inline bool delete_dir_recursive_host(const std::string& path) {
  return longan::host_delete_dir_recursive(path);
}

// dashboard settings screen state (rows mirror longan::host_settings;
// the string/int buffers are edited here, applied via settings_store)
longan::ui_setting g_set_rows[longan::k_feedback_setting_row + 1];
int g_set_count = 0;
int g_set_selected = 0;
longan::ui_screen g_screen = longan::UI_SHELF;

void set_guest_status(std::string s) {
  std::lock_guard<std::mutex> lk(g_status_mu);
  g_guest_status = std::move(s);
}

std::string get_guest_status() {
  std::lock_guard<std::mutex> lk(g_status_mu);
  return g_guest_status;
}

// ---------------- helpers ----------------
inline std::string ws2u8(winrt::hstring const& h) { return longan::host_ws2u8(h.c_str()); }
inline std::wstring u82ws(const std::string& s) { return longan::host_u82ws(s); }

std::string package_install_path() {
  try {
    return ws2u8(winrt::Windows::ApplicationModel::Package::Current()
                     .InstalledLocation()
                     .Path());
  } catch (...) {
    return {};
  }
}


// ---------------- UWP memory backend (W^X: no RWX, ever) ----------------
static std::atomic<uintptr_t> s_guest_va_hint{0x0000030000000000ULL};

void* uwp_alloc(size_t bytes, u64 preferred_base) {
  // Fixed-base guests (GameMaker, etc. — issue #22) MUST load at their
  // preferred base (usually 0x140000000); VirtualAllocFromApp can honor a
  // free address, so try it first and fall back to anywhere if occupied.
  // Ignoring it here used to force every fixed-base image to NO_BASE.
  if (preferred_base) {
    // Honor exact address requests (e.g. LuaJIT low-2GB probing and fixed-base
    // PE images). Callers that allow relocation (pe_loader can_relocate,
    // VirtualAlloc high hints) explicitly retry with preferred_base == 0.
    return VirtualAllocFromApp((void*)(uintptr_t)preferred_base, bytes,
                               MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
  }
  return VirtualAllocFromApp(nullptr, bytes, MEM_COMMIT | MEM_RESERVE,
                             PAGE_READWRITE);
}
void* uwp_reserve(size_t bytes, u64 preferred_base) {
  if (preferred_base) {
    return VirtualAllocFromApp((void*)(uintptr_t)preferred_base, bytes,
                               MEM_RESERVE, PAGE_NOACCESS);
  }
  return VirtualAllocFromApp(nullptr, bytes, MEM_RESERVE, PAGE_NOACCESS);
}
int uwp_commit(void* base, size_t bytes, unsigned prot) {
  DWORD fl = PAGE_READONLY;
  if ((prot & (TRT_PROT_W | TRT_PROT_X)) == (TRT_PROT_W | TRT_PROT_X))
    fl = PAGE_EXECUTE_READWRITE;
  else if (prot & TRT_PROT_X)
    fl = PAGE_EXECUTE_READ;
  else if (prot & TRT_PROT_W)
    fl = PAGE_READWRITE;
  return VirtualAllocFromApp(base, bytes, MEM_COMMIT, fl) ? 0 : 1;
}
int uwp_decommit(void* base, size_t bytes) {
#if defined(_MSC_VER)
#  pragma warning(push)
#  pragma warning(disable: 6250)
#endif
  return VirtualFree(base, bytes, MEM_DECOMMIT) ? 0 : 1;
#if defined(_MSC_VER)
#  pragma warning(pop)
#endif
}
int uwp_protect(void* base, size_t bytes, unsigned prot) {
  DWORD fl = PAGE_READONLY;
  if ((prot & (TRT_PROT_W | TRT_PROT_X)) == (TRT_PROT_W | TRT_PROT_X))
    fl = PAGE_EXECUTE_READWRITE;
  else if (prot & TRT_PROT_X)
    fl = PAGE_EXECUTE_READ;
  else if (prot & TRT_PROT_W)
    fl = PAGE_READWRITE;
  DWORD old = 0;
  return VirtualProtectFromApp(base, bytes, fl, &old) ? 0 : 1;
}
void uwp_release(void* base, size_t) { VirtualFree(base, 0, MEM_RELEASE); }

// guest C++ exceptions must unwind: register the .pdata ranges with the OS
int uwp_register_unwind(void* image_base, const void* pdata, u32 count) {
  return RtlAddFunctionTable((PIMAGE_RUNTIME_FUNCTION_ENTRY)pdata, count,
                             (DWORD64)(uintptr_t)image_base)
             ? 0
             : 1;
}

int uwp_unregister_unwind(const void* pdata) {
  return RtlDeleteFunctionTable(
             reinterpret_cast<PIMAGE_RUNTIME_FUNCTION_ENTRY>(const_cast<void*>(pdata)))
             ? 0 : 1;
}

void uwp_log(const char* line) {
  longan::telemetry_observe_log(line);
  longan::log_line(line);
}

std::atomic<bool> g_uwp_raw_mouse{false};
std::atomic<bool> g_interceptor_kbd_active{false};
longan::native_gameinput g_native_input;
bool g_input_focused = false;

extern "C" u32 TRT_STDCALL trt_MapVirtualKeyW(u32 code, u32 type);
extern "C" u32 trt_vk_to_char_ex(u32 vk, const u8* ks);

bool launcher_key(u16 vk) {
  return trt_key_down(vk);
}

inline u16 normalize_numpad_vk(u16 vk, u16 scan, bool ext) {
  switch (vk) {
    case 0x60: case 0x61: case 0x62: case 0x63: case 0x64:
    case 0x65: case 0x66: case 0x67: case 0x68: case 0x69:
    case 0x6B: case 0x6D: case 0x6E:
      return vk;
    default:
      break;
  }
  if (scan && !ext) {
    switch (scan & 0xFFu) {
      case 0x47: return 0x67;  // Numpad 7
      case 0x48: return 0x68;  // Numpad 8
      case 0x49: return 0x69;  // Numpad 9
      case 0x4A: return 0x6D;  // Numpad -
      case 0x4B: return 0x64;  // Numpad 4
      case 0x4C: return 0x65;  // Numpad 5
      case 0x4D: return 0x66;  // Numpad 6
      case 0x4E: return 0x6B;  // Numpad +
      case 0x4F: return 0x61;  // Numpad 1
      case 0x50: return 0x62;  // Numpad 2
      case 0x51: return 0x63;  // Numpad 3
      case 0x52: return 0x60;  // Numpad 0
      case 0x53: return 0x6E;  // Numpad .
      default: break;
    }
  }
  return vk;
}

inline bool is_numpad_cursor_vk(u16 nvk) {
  switch (nvk) {
    case 0x60: case 0x61: case 0x62: case 0x63: case 0x64:  // Numpad 0-4
    case 0x65: case 0x66: case 0x67: case 0x68: case 0x69:  // Numpad 5-9
    case 0x6B: case 0x6D: case 0x6E:                       // Numpad + / - / .
      return true;
    default:
      return false;
  }
}

inline bool is_f8_cursor_vk(u16 nvk) {
  switch (nvk) {
    case 0x25: case 0x26: case 0x27: case 0x28:  // Arrows
    case 0x0D: case 0x20:                        // Enter / Space (LMB)
    case 0xA3: case 0x5D:                        // RCtrl / Apps (RMB)
    case 0x21: case 0x22:                        // PageUp / PageDown (Wheel)
      return true;
    default:
      return false;
  }
}

void request_guest_stop();

inline bool handle_host_cursor_key(u16 raw_vk, u16 scan, bool ext, bool down) {
  // F5 is the host's emergency exit. Handle it here rather than in the guest
  // key stream so it works identically through CoreWindow, the foreground
  // keyboard interceptor, and native GameInput, and so a guest cannot swallow
  // it. request_guest_stop() is the same clean WM_CLOSE/WM_QUIT path as Alt+F4.
  if (raw_vk == 0x74 /*VK_F5*/ && g_guest_running.load()) {
    if (down) request_guest_stop();
    return true;
  }
  if (raw_vk == 0x77 /*VK_F8*/) {
    if (down) {
      if (!g_f8_down.exchange(true)) {
        const ULONGLONG now = GetTickCount64();
        if (now - g_f8_edge_ms.load() >= 120) {
          g_f8_edge_ms.store(now);
          g_f8_pressed.store(true);
        }
      }
    } else {
      g_f8_down.store(false);
    }
    return true;
  }
  // F9 toggles the in-game overlay. Same host-interceptor path as F8, so a
  // guest cannot swallow it; only meaningful while a guest is running.
  if (raw_vk == 0x78 /*VK_F9*/ && g_guest_running.load()) {
    if (down) {
      if (!g_f9_down.exchange(true)) {
        const ULONGLONG now = GetTickCount64();
        if (now - g_f9_edge_ms.load() >= 120) {
          g_f9_edge_ms.store(now);
          g_f9_pressed.store(true);
        }
      }
    } else {
      g_f9_down.store(false);
    }
    return true;
  }
  // F6 toggles TFX upscaling, Shift+F6 cycles the upscale mode, F7 cycles
  // frame generation. Unlike F5 and F9 these are NOT gated on a guest: the
  // toggle has to work from the dashboard as well as mid-game. The decision
  // code (latch, 120 ms debounce, Shift sampled at the press) is
  // tfx_hotkey_decide(); the press edge is latched here and acted on in the
  // host loop, where ui_toast and the settings write belong.
  if (raw_vk == longan::k_tfx_hotkey_f6_vk) {
    const longan::tfx_hotkey_action act = longan::tfx_hotkey_decide(
        g_f6_down, g_f6_edge_ms,
        {raw_vk, down, GetTickCount64(), trt_key_down(0xA0) || trt_key_down(0xA1),
         g_guest_running.load()});
    if (act == longan::tfx_hotkey_action::toggle ||
        act == longan::tfx_hotkey_action::cycle_mode) {
      g_f6_shift_pressed.store(act == longan::tfx_hotkey_action::cycle_mode);
      g_f6_pressed.store(true);  // consumed by the host loop
    }
    return true;
  }
  if (raw_vk == longan::k_tfx_hotkey_f7_vk) {
    if (longan::tfx_hotkey_decide(g_f7_down, g_f7_edge_ms,
                                  {raw_vk, down, GetTickCount64(), false,
                                   g_guest_running.load()}) ==
        longan::tfx_hotkey_action::cycle_frame_gen) {
      g_f7_pressed.store(true);  // consumed by the host loop
    }
    return true;
  }
  const u16 nvk = normalize_numpad_vk(raw_vk, scan, ext);
  if (is_numpad_cursor_vk(nvk)) {
    if (nvk < 256) g_km_keys[nvk].store(down);
    return down || !trt_key_down(raw_vk);
  }
  if (!down && nvk < 256) g_km_keys[nvk].store(false);
  if (g_kbd_mouse_mode && is_f8_cursor_vk(nvk)) {
    if (down && nvk < 256) g_km_keys[nvk].store(true);
    return down || !trt_key_down(raw_vk);
  }
  return false;
}

inline bool km_key_held(u16 vk) {
  return (vk < 256 && g_km_keys[vk].load()) || trt_key_down(vk);
}

void refresh_control_hint() {
  const std::string code_part = g_control_code_cached.empty()
      ? std::string()
      : ("  |  /controls " + g_control_code_cached);
  const std::string text = g_kbd_mouse_mode
      ? ("CURSOR ON (Cyan | F8: off | Arrows+Space | Numpad | F6: TFX)" + code_part)
      : ("F8: Cursor Mode | Numpad: Mouse | F6: TFX" + code_part);
  longan::ui_set_control_hint(u82ws(text));
}

inline u16 disambiguate_modifier_vk(u16 vk, u16 scan, bool ext) {
  if (vk == 0x10 /*VK_SHIFT*/) return (scan == 0x36u || ext) ? 0xA1u : 0xA0u;
  if (vk == 0x11 /*VK_CONTROL*/) return ext ? 0xA3u : 0xA2u;
  if (vk == 0x12 /*VK_MENU*/) return ext ? 0xA5u : 0xA4u;
  return vk;
}

bool relative_pointer_active(ULONGLONG now) {
  return g_native_input.mouse_active_recent(300) ||
         longan::pointer_event_recent(now, g_last_raw_mouse_ms.load(), 300);
}

void record_physical_pointer(ULONGLONG now) {
  g_physical_pointer_seen.store(true);
  g_controller_active.store(false);
  g_last_mouse_move_ms.store(now);
}

void feed_core_pointer(CoreWindow const& window,
                       winrt::Windows::Foundation::Point point) {
  const auto now = GetTickCount64();
  g_last_core_pointer_ms.store(now);
  record_physical_pointer(now);
  if (relative_pointer_active(now)) return;
  const auto bounds = window.Bounds();
  if (!(bounds.Width > 0) || !(bounds.Height > 0) ||
      !std::isfinite(point.X) || !std::isfinite(point.Y)) return;
  int w, h;
  trt_display_size(&w, &h);
  const int x = static_cast<int>(std::clamp(point.X / bounds.Width, 0.f, 1.f) * (w - 1));
  const int y = static_cast<int>(std::clamp(point.Y / bounds.Height, 0.f, 1.f) * (h - 1));
  trt_input_pointer_move(x, y, false);
}

inline int host_mouse_btn_for_press(winrt::Windows::UI::Input::PointerUpdateKind k) {
  using PUK = winrt::Windows::UI::Input::PointerUpdateKind;
  if (k == PUK::LeftButtonPressed) return 0;
  if (k == PUK::RightButtonPressed) return 1;
  if (k == PUK::MiddleButtonPressed) return 2;
  if (k == PUK::XButton1Pressed) return 3;
  if (k == PUK::XButton2Pressed) return 4;
  return -1;
}

inline int host_mouse_btn_for_release(winrt::Windows::UI::Input::PointerUpdateKind k) {
  using PUK = winrt::Windows::UI::Input::PointerUpdateKind;
  if (k == PUK::LeftButtonReleased) return 0;
  if (k == PUK::RightButtonReleased) return 1;
  if (k == PUK::MiddleButtonReleased) return 2;
  if (k == PUK::XButton1Released) return 3;
  if (k == PUK::XButton2Released) return 4;
  return -1;
}

XINPUT_GAMEPAD keyboard_as_controller() {
  XINPUT_GAMEPAD pad{};
  const auto key = [](int vk) { return trt_key_down(vk); };
  if (key(VK_UP)) pad.wButtons |= XINPUT_GAMEPAD_DPAD_UP;
  if (key(VK_DOWN)) pad.wButtons |= XINPUT_GAMEPAD_DPAD_DOWN;
  if (key(VK_LEFT)) pad.wButtons |= XINPUT_GAMEPAD_DPAD_LEFT;
  if (key(VK_RIGHT)) pad.wButtons |= XINPUT_GAMEPAD_DPAD_RIGHT;
  if (key(VK_RETURN) || key(VK_SPACE) || key('Z')) pad.wButtons |= XINPUT_GAMEPAD_A;
  if (key(VK_ESCAPE) || key('C')) pad.wButtons |= XINPUT_GAMEPAD_B;
  if (key('X')) pad.wButtons |= XINPUT_GAMEPAD_X;
  if (key(VK_SHIFT) || key('V')) pad.bLeftTrigger = 255;
  const auto axis = [&](int positive, int negative) -> SHORT {
    const bool p = key(positive), n = key(negative);
    return p == n ? 0 : p ? 32767 : -32768;
  };
  pad.sThumbLX = axis('D', 'A');
  pad.sThumbLY = axis('W', 'S');
  return pad;
}

struct dashboard_pad_selection {
  int slot = -1;
  unsigned count = 0;
};

void poll_host_gamepads(XINPUT_STATE* pad0_out, bool* pad0_ok_out,
                        bool starting_guest = false, bool* activity_out = nullptr,
                        dashboard_pad_selection* selection = nullptr) {
  XINPUT_STATE states[4]{};
  bool available[4]{};
  int first = -1;
  unsigned count = 0;
  for (DWORD idx = 0; idx < 4; ++idx) {
    available[idx] = XInputGetState(idx, &states[idx]) == ERROR_SUCCESS;
    if (!available[idx]) continue;
    ++count;
    if (first < 0) first = static_cast<int>(idx);
  }
  if (selection) *selection = {first, count};
  if (pad0_out) *pad0_out = first >= 0 ? states[first] : XINPUT_STATE{};
  if (pad0_ok_out) *pad0_ok_out = first >= 0;
  if (activity_out) {
    static u32 previous[4]{};
    *activity_out = false;
    for (DWORD idx = 0; idx < 4; ++idx) {
      const auto& pad = states[idx].Gamepad;
      const u32 active = available[idx] ? longan::gamepad_activity_mask(
          pad.wButtons, pad.sThumbLX, pad.sThumbLY, pad.sThumbRX, pad.sThumbRY,
          pad.bLeftTrigger, pad.bRightTrigger) : 0;
      *activity_out |= longan::new_gamepad_activity(previous[idx], active);
      previous[idx] = active;
    }
  }

  // The launcher uses the first available physical controller. The guest
  // retains Windows slot numbers and has one translation route at a time.
  const bool guest = starting_guest || g_guest_running.load();
  const auto route = guest ? longan::route_gamepads(g_guest_input_mode, first >= 0, g_mouse_mode)
                           : longan::guest_pad_route::physical;
  for (DWORD idx = 0; idx < 4; ++idx) {
    const bool physical = route == longan::guest_pad_route::physical && available[idx];
    const bool virtual_pad = route == longan::guest_pad_route::keyboard && idx == 0;
    const XINPUT_GAMEPAD pad = physical ? states[idx].Gamepad
        : virtual_pad ? keyboard_as_controller() : XINPUT_GAMEPAD{};
    trt_input_pad_state_n(idx, physical || virtual_pad, pad.sThumbLX, pad.sThumbLY,
                          pad.sThumbRX, pad.sThumbRY, pad.wButtons,
                          pad.bLeftTrigger, pad.bRightTrigger);
    if (available[idx]) {
      u16 l = 0, r = 0;
      if (trt_pad_get_vibration(idx, &l, &r)) {
        XINPUT_VIBRATION xv{l, r};
        ::XInputSetState(idx, &xv);
      }
    }
  }
}

// host pump the guest's GetMessageW calls: dispatcher + pad, nothing else
void check_guest_stop_trap();

void host_pump() {
  // CoreWindow/Dispatcher lives strictly on g_ui_tid; background guest threads
  // yield so the UI loop processes messages, XInput, and audio cleanly.
  if (GetCurrentThreadId() != g_ui_tid) {
    check_guest_stop_trap();
    SwitchToThread();
    Sleep(1);
    return;
  }
  CoreWindow::GetForCurrentThread()
      .Dispatcher()
      .ProcessEvents(CoreProcessEventsOption::ProcessAllIfPresent);
  trt_input_frame_begin();
  poll_host_gamepads(nullptr, nullptr);
  trt_openal_pump(8);
}

// ---------------- system-route binder (console real DLLs) ----------------
std::mutex g_sys_mu;

void* system_bind_impl(const char* module, const char* symbol, bool allow_load) {
  if (!module) return nullptr;
  std::lock_guard<std::mutex> lk(g_sys_mu);
  static wchar_t last_mod[260] = L"";
  static HMODULE h = nullptr;
  wchar_t wmod[260];
  size_t n = 0;
  while (module[n] && n < 258) { wmod[n] = (wchar_t)(unsigned char)module[n]; ++n; }
  wmod[n] = 0;
  if (!h || _wcsicmp(last_mod, wmod) != 0) {
    h = GetModuleHandleW(wmod);
    if (!h && allow_load) h = LoadLibraryW(wmod);
    wcscpy(last_mod, wmod);
  }
  if (!h) return nullptr;
  if (!symbol) return h;
  LPCSTR sym = symbol;
  if (symbol[0] == '#') {
    char* endp = nullptr;
    const unsigned long ord = strtoul(symbol + 1, &endp, 10);
    if (endp != symbol + 1 && ord > 0 && ord <= 0xFFFFul) {
      sym = (LPCSTR)(uintptr_t)ord;
    }
  }
  return (void*)GetProcAddress(h, sym);
}

void* system_bind(const char* module, const char* symbol) {
  return system_bind_impl(module, symbol, true);
}

// ---------------- smoke probes ----------------
void run_probes() {
  char line[192];
  MEMORYSTATUSEX ms{sizeof(MEMORYSTATUSEX)};
  if (GlobalMemoryStatusEx(&ms)) {
    snprintf(line, sizeof(line), "probe: memory avail=%llu MB / %llu MB",
             (unsigned long long)(ms.ullAvailPhys / (1024 * 1024)),
             (unsigned long long)(ms.ullTotalPhys / (1024 * 1024)));
    longan::log_line(line);
  }
  // G3 JIT capability probes: direct RWX vs W->RX codeGeneration contract
  void* rwx = VirtualAllocFromApp(nullptr, 4096, MEM_COMMIT | MEM_RESERVE,
                                  PAGE_EXECUTE_READWRITE);
  if (rwx) {
    longan::log_line("probe: jit RWX alloc -> ALLOWED");
    VirtualFree(rwx, 0, MEM_RELEASE);
  } else {
    snprintf(line, sizeof(line), "probe: jit RWX alloc -> DENIED (err=%lu)",
             (unsigned long)GetLastError());
    longan::log_line(line);
  }
  void* wx = VirtualAllocFromApp(nullptr, 4096, MEM_COMMIT | MEM_RESERVE,
                                 PAGE_READWRITE);
  if (wx) {
    DWORD oldp = 0;
    const BOOL rx_ok = VirtualProtectFromApp(wx, 4096, PAGE_EXECUTE_READ, &oldp);
    snprintf(line, sizeof(line), "probe: jit W->RX transition -> %s (err=%lu)",
             rx_ok ? "ALLOWED" : "DENIED",
             (unsigned long)(rx_ok ? 0 : GetLastError()));
    longan::log_line(line);
    VirtualFree(wx, 0, MEM_RELEASE);
  }
  const wchar_t* const k_probe_dlls[] = {
      L"d3d11.dll", L"d3dcompiler_47.dll", L"dstorage.dll",
      L"gdi32.dll", L"shlwapi.dll",        L"ws2_32.dll",
      L"bcrypt.dll", L"winmm.dll",
  };
  for (const wchar_t* dn : k_probe_dlls) {
    HMODULE hm = GetModuleHandleW(dn);
    if (!hm) hm = LoadLibraryW(dn);
    snprintf(line, sizeof(line), "probe: dll %ls -> %s", dn,
             hm ? "PRESENT" : "MISSING");
    longan::log_line(line);
  }
  HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
  auto create_proc =
      (decltype(&CreateProcessW))GetProcAddress(k32, "CreateProcessW");
  if (create_proc) {
    STARTUPINFOW si{};
    PROCESS_INFORMATION pi{};
    const BOOL ok = create_proc(L"notepad.exe", nullptr, nullptr, nullptr,
                                FALSE, 0, nullptr, nullptr, &si, &pi);
    snprintf(line, sizeof(line), "probe: CreateProcessW -> %s",
             ok ? "ALLOWED (unexpected!)" : "BLOCKED (expected)");
    longan::log_line(line);
  }
  DWORD pads = 0;
  for (DWORD i = 0; i < XUSER_MAX_COUNT; ++i) {
    XINPUT_STATE st{};
    if (XInputGetState(i, &st) == ERROR_SUCCESS) ++pads;
  }
  snprintf(line, sizeof(line), "probe: gamepads=%lu", (unsigned long)pads);
  longan::log_line(line);
}

// ---------------- game shelf (core scanning in game_library.cpp) ----------------
using longan::game_entry;
using longan::lower_ascii;
using longan::scan_compat;
using longan::scan_compat_iso;
std::vector<game_entry> g_games;
int g_selected = 0;
uint64_t g_games_revision = 0;

void refresh_storage_stats() {
  // Dev Mode D: drive (issue #21): the games live on D: when it is the
  // install root, so report that volume -- U: free space would hide a
  // full D: (or vice versa). Falls back to LocalState when unset.
  const std::string& vol =
      !g_games_dir.empty() ? g_games_dir : g_local_state;
  if (vol.empty()) return;
  ULARGE_INTEGER avail{}, total{}, free_b{};
  if (GetDiskFreeSpaceExA(vol.c_str(), &avail, &total, &free_b) &&
      total.QuadPart > 0) {
    const double total_gb = static_cast<double>(total.QuadPart) / 1e9;
    const double used_gb =
        static_cast<double>(total.QuadPart - free_b.QuadPart) / 1e9;
    longan::ui_set_storage(used_gb, total_gb);
  }
}


void cycle_selected_exe(int idx, int delta) {
  if (idx < 0 || idx >= static_cast<int>(g_games.size())) return;
  auto& ge = g_games[idx];
  const int n = static_cast<int>(ge.exes.size());
  if (n <= 1) {
    longan::ui_toast(L"Only one executable in " + u82ws(ge.name), 2.2f);
    return;
  }
  ge.exe_idx = (ge.exe_idx + n + delta) % n;
  ge.exe = ge.exes[ge.exe_idx];
  if (ge.image.empty() && !ge.dir.empty()) {
    std::ofstream ef(ge.dir + "\\tiramisu_exe.txt", std::ios::binary);
    if (ef) ef << ge.exe << "\n";
  }
  char compat[280];
  if (!ge.image.empty()) {
    trt_iso* iso = trt_iso_open(ge.image.c_str());
    scan_compat_iso(iso, ge.exe, compat, (unsigned)sizeof(compat));
    trt_iso_close(iso);
  } else {
    scan_compat(ge.dir + "\\" + ge.exe, compat, (unsigned)sizeof(compat));
  }
  ge.compat = compat;
  ++g_games_revision;
  longan::ui_toast(L"Switched exe: " + u82ws(ge.exe), 2.5f);
}

void cycle_selected_input(int idx) {
  if (idx < 0 || idx >= static_cast<int>(g_games.size())) return;
  auto& ge = g_games[idx];
  static const char* kModes[4] = {"auto", "controller", "kbm", "pad2kbm"};
  int cur = 0;
  for (int i = 0; i < 4; ++i) {
    if (ge.input_mode == kModes[i]) cur = i;
  }
  ge.input_mode = kModes[(cur + 1) % 4];
  ++g_games_revision;
  if (ge.image.empty() && !ge.dir.empty()) {
    std::ofstream inf(ge.dir + "\\tiramisu_input.txt", std::ios::binary);
    if (inf) inf << ge.input_mode << "\n";
  }
  longan::ui_toast(u82ws(ge.name + " input -> " + ge.input_mode), 2.5f);
}

void cycle_selected_mods(int idx) {
  if (idx < 0 || idx >= static_cast<int>(g_games.size())) return;
  const auto& ge = g_games[idx];
  longan::mod_game_state st;
  longan::mod_mgr_load_state(g_local_state, ge.dir, ge.name, &st);
  if (st.profiles.empty()) st.profiles = {"default", "vanilla"};
  int cur = 0;
  for (int i = 0; i < static_cast<int>(st.profiles.size()); ++i) {
    if (_stricmp(st.profiles[i].c_str(), st.active_profile.c_str()) == 0) {
      cur = i;
      break;
    }
  }
  const std::string& next_prof = st.profiles[(cur + 1) % static_cast<int>(st.profiles.size())];
  longan::mod_mgr_set_profile(g_local_state, ge.dir, ge.name, next_prof);
  g_mod_badge_dirty.store(true);
  longan::mod_mgr_load_state(g_local_state, ge.dir, ge.name, &st);
  std::string msg = ge.name + " mods -> " + st.active_profile;
  if (_stricmp(st.active_profile.c_str(), "vanilla") == 0) {
    msg += " (all disabled)";
  } else {
    msg += " (" + std::to_string(st.enabled_count()) + "/" +
           std::to_string(st.mods.size()) + " active)";
  }
  longan::ui_toast(u82ws(msg), 2.8f);
}

static void log_rescan_reason(const char* reason) {
  char line[128];
  snprintf(line, sizeof(line), "rescan: %s",
           (reason && reason[0]) ? reason : "unknown");
  longan::log_line(line);
}

void rescan_games(const char* reason) {
  log_rescan_reason(reason);
  g_network_games_dir = longan::settings_get().network_games_root;
  std::vector<std::pair<std::string, std::string>> prev_choice =
      longan::snapshot_prev_choice(g_games);
  g_games.clear();
  longan::scan_games_root(g_games, g_games_dir, 0, prev_choice);
  longan::scan_games_root(g_games, g_portal_games_dir, 0, prev_choice);
  // Dev Mode D: drive (issue #21): the install root may be D:, but games
  // already on U: stay visible -- scan the local root as well. D: games
  // get a "D: - Dev" label so the user can tell where a game lives.
  if (!g_local_games_dir.empty() && g_local_games_dir != g_games_dir) {
    const size_t before = g_games.size();
    longan::scan_games_root(g_games, g_local_games_dir, 0, prev_choice);
    for (size_t i = before; i < g_games.size(); ++i)
      g_games[i].source_label = "U: - Local";
  }
  if (!g_dev_games_dir.empty() && g_dev_games_dir != g_games_dir) {
    const size_t before = g_games.size();
    longan::scan_games_root(g_games, g_dev_games_dir, 0, prev_choice);
    for (size_t i = before; i < g_games.size(); ++i)
      g_games[i].source_label = "D: - Dev";
  }
  if (!g_dev_games_dir.empty() && g_games_dir == g_dev_games_dir) {
    for (auto& ge : g_games)
      if (longan::under_dev_drive(ge.dir)) ge.source_label = "D: - Dev";
  }
  if (!g_package_games_dir.empty() && g_package_games_dir != g_games_dir)
    longan::scan_games_root(g_games, g_package_games_dir, 0, prev_choice);
  if (!g_network_games_dir.empty() && g_network_games_dir != g_games_dir &&
      g_network_games_dir != g_package_games_dir &&
      g_network_games_dir != g_portal_games_dir)
    longan::scan_games_root(g_games, g_network_games_dir, 0, prev_choice);

  auto tag_external_since = [&](size_t start_idx, char drive_tag, const std::string& fs,
                                bool w32, const std::string& usb_id) {
    for (size_t i = start_idx; i < g_games.size(); ++i) {
      g_games[i].is_external = true;
      g_games[i].win32_readable = w32;
      g_games[i].usb_id = usb_id;
      std::string lbl = "USB";
      if (drive_tag) lbl += std::string(" ") + std::string(1, drive_tag) + ":";
      if (!fs.empty()) lbl += " · " + fs;
      g_games[i].source_label = lbl;
    }
  };

  for (const auto& volume : longan::usb_storage::volumes()) {
    const char drive_tag = volume.path.size() > 1 && volume.path[1] == ':'
                               ? volume.path[0] : 0;
    for (const auto& root : volume.game_roots) {
      const size_t before = g_games.size();
      longan::scan_games_root(g_games, root, drive_tag, prev_choice);
      tag_external_since(before, drive_tag, volume.fs, true, "");
    }
    for (const auto& item : volume.items) {
      if (item.kind != "folder" && item.kind != "iso") continue;
      // Direct root game folders (e.g. E:\Celeste) or matching USB folder entries
      bool matched = false;
      for (auto& ge : g_games) {
        const std::string& path = item.kind == "iso" ? ge.image : ge.dir;
        if (!item.path.empty() && !_stricmp(path.c_str(), item.path.c_str())) {
          ge.is_external = true;
          ge.usb_id = item.id;
          ge.win32_readable = item.win32_readable;
          matched = true;
          break;
        }
      }
      if (matched) continue;
      if (item.win32_readable && !item.path.empty()) {
        const size_t bs = item.path.find_last_of("\\/");
        if (bs != std::string::npos) {
          const std::string parent = item.path.substr(0, bs);
          const std::string leaf = item.path.substr(bs + 1);
          const size_t before = g_games.size();
          longan::scan_game_entry(g_games, parent, leaf, item.kind == "folder",
                                  drive_tag, prev_choice);
          tag_external_since(before, drive_tag, volume.fs, true, item.id);
        }
      } else if (!item.installed_internal) {
        // Broker-only NTFS USB game: still surface it cleanly in Dashboard & Library
        // so the user can choose to Download & Install it onto Xbox SSD!
        game_entry ge;
        ge.name = drive_tag ? (item.name + " [" + std::string(1, drive_tag) + ":]") : item.name;
        ge.dir = item.path;
        ge.exe = item.exe;
        if (!item.exe.empty()) ge.exes = {item.exe};
        ge.input_mode = "auto";
        ge.compat = "USB import available";
        ge.is_external = true;
        ge.win32_readable = false;
        ge.usb_id = item.id;
        ge.source_label = std::string("USB") + (drive_tag ? (" " + std::string(1, drive_tag) + ":") : "") +
                          (volume.fs.empty() ? " · Broker" : (" · " + volume.fs));
        g_games.push_back(std::move(ge));
      }
    }
  }
  longan::sort_games_shelf(g_games);
  ++g_games_revision;
  if (g_selected >= (int)g_games.size()) g_selected = 0;
  g_last_rescan_ms = (ULONGLONG)GetTickCount64();
  refresh_storage_stats();
}

// Full rescan of the games root only (no D:-Y: drive sweep). Drive sweeps are
// expensive (22 GetDriveType probes + walks) and removable drives are handled
// by usb_storage::poll(); the full sweep runs at boot, on USB transitions,
// and on explicit rescans.
void rescan_games_root_only(const char* reason) {
  log_rescan_reason(reason);
  std::vector<std::pair<std::string, std::string>> prev_choice =
      longan::snapshot_prev_choice(g_games);
  // Preserve removable-drive entries while refreshing all configured roots.
  const auto under_root = [](const std::string& path, const std::string& root) {
    if (root.empty() || path.size() < root.size() ||
        _strnicmp(path.c_str(), root.c_str(), root.size()) != 0) return false;
    if (path.size() == root.size() || root.back() == '\\' || root.back() == '/') return true;
    return path[root.size()] == '\\' || path[root.size()] == '/';
  };
  std::vector<game_entry> external_games;
  for (auto& ge : g_games) {
    if (!under_root(ge.dir, g_games_dir) &&
        !under_root(ge.dir, g_portal_games_dir) &&
        !under_root(ge.dir, g_local_games_dir) &&
        !under_root(ge.dir, g_dev_games_dir) &&
        !under_root(ge.dir, g_package_games_dir) &&
        !under_root(ge.dir, g_network_games_dir)) {
      external_games.push_back(std::move(ge));
    }
  }
  g_games.clear();
  longan::scan_games_root(g_games, g_games_dir, 0, prev_choice);
  longan::scan_games_root(g_games, g_portal_games_dir, 0, prev_choice);
  if (!g_local_games_dir.empty() && g_local_games_dir != g_games_dir)
    longan::scan_games_root(g_games, g_local_games_dir, 0, prev_choice);
  if (!g_dev_games_dir.empty() && g_dev_games_dir != g_games_dir)
    longan::scan_games_root(g_games, g_dev_games_dir, 0, prev_choice);
  if (!g_package_games_dir.empty() && g_package_games_dir != g_games_dir)
    longan::scan_games_root(g_games, g_package_games_dir, 0, prev_choice);
  if (!g_network_games_dir.empty() && g_network_games_dir != g_games_dir &&
      g_network_games_dir != g_package_games_dir &&
      g_network_games_dir != g_portal_games_dir)
    longan::scan_games_root(g_games, g_network_games_dir, 0, prev_choice);
  for (auto& eg : external_games) g_games.push_back(std::move(eg));
  longan::sort_games_shelf(g_games);
  ++g_games_revision;
  if (g_selected >= (int)g_games.size()) g_selected = 0;
  g_last_rescan_ms = (ULONGLONG)GetTickCount64();
  refresh_storage_stats();
}

// Scoped rescan (item 4): rebuild only the entries for one game dir.
// Drops that game's current entries first, then re-scans just its dir
// (plus a same-stem disc image in the games root, if one exists). A
// missing dir (deleted game) means the removal stands — the entries
// were already dropped and nothing is re-added.
void rescan_one_game(const std::string& name, const char* reason = "install") {
  log_rescan_reason(reason);
  const std::string gdir = g_games_dir + "\\" + name;
  std::vector<std::pair<std::string, std::string>> prev_choice =
      longan::snapshot_prev_choice(g_games);
  g_games.erase(std::remove_if(g_games.begin(), g_games.end(),
                               [&](const game_entry& ge) {
                                 if (!_stricmp(ge.dir.c_str(), gdir.c_str()))
                                   return true;
                                 // a same-stem disc image in the games root
                                 if (!ge.image.empty() &&
                                     _strnicmp(ge.image.c_str(), gdir.c_str(),
                                               gdir.size()) == 0) {
                                   const std::string tail =
                                       lower_ascii(ge.image.substr(gdir.size()));
                                   return tail == ".iso" || tail == ".bin" ||
                                          tail == ".img";
                                 }
                                 return false;
                               }),
                g_games.end());
  DWORD attrs = GetFileAttributesA(gdir.c_str());
  if (attrs != INVALID_FILE_ATTRIBUTES)
    longan::scan_game_entry(g_games, g_games_dir, name,
                            (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0, 0, prev_choice);
  for (const char* ext : {".iso", ".bin", ".img", ".cue"}) {
    const std::string img = gdir + ext;
    DWORD ia = GetFileAttributesA(img.c_str());
    if (ia != INVALID_FILE_ATTRIBUTES &&
        !(ia & FILE_ATTRIBUTE_DIRECTORY))
      longan::scan_game_entry(g_games, g_games_dir, name + ext, false, 0, prev_choice);
  }
  longan::sort_games_shelf(g_games);
  ++g_games_revision;
  if (g_selected >= (int)g_games.size()) g_selected = 0;
  g_last_rescan_ms = (ULONGLONG)GetTickCount64();
  refresh_storage_stats();
}

extern "C" int trt_mem_budget_charge_va(u64 bytes);
extern "C" void trt_mem_budget_discharge_va(u64 bytes);
extern "C" void trt_mem_budget_reset(void);


extern "C" void trt_mem_budget_report(char* line, unsigned cap);
// .223 DIAG (snapshot-only): appmem feed for VIDEO-SAMPLE.
extern "C" void trt_video_set_app_mem_mb(u64 mb);

// Brown-line diagnostics: report guest/app memory at boot stages.
void log_guest_memory(const char* stage) {
  constexpr u64 mib = 1024ULL * 1024ULL;
  char budget[192];
  char line[320];
  trt_mem_budget_report(budget, sizeof(budget));
  try {
    using winrt::Windows::System::MemoryManager;
    const u64 usage = MemoryManager::AppMemoryUsage();
    const u64 limit = MemoryManager::AppMemoryUsageLimit();
    // .223 DIAG (snapshot-only): publish the app working set
    // for the VIDEO-SAMPLE appmem field (one WinRT call
    // shared with this line, not a second ~1s call inside
    // the sample).
    trt_video_set_app_mem_mb(usage / mib);
    snprintf(line, sizeof(line), "guest memory (%s): app %llu/%llu MiB, %s",
             stage, (unsigned long long)(usage / mib),
             (unsigned long long)(limit / mib), budget);
  } catch (const winrt::hresult_error& ex) {
    snprintf(line, sizeof(line), "guest memory (%s): app usage query 0x%08lx, %s",
             stage, (unsigned long)ex.code().value, budget);
  }
  longan::log_line(line);
}

// ---------------- guest launch ----------------
#ifdef _WIN32
static int capture_fault_stack(const CONTEXT* initial, DWORD64* frames, int cap);
// Frames from the most recent launch_seh_call fault, noted into telemetry
// last_events by the caller before checkpoint_outcome ships the record.
static DWORD64 g_launch_fault_frames[16] = {};
static int g_launch_fault_frame_count = 0;
static int launch_seh_filter(EXCEPTION_POINTERS* ep, u32* code_out, uintptr_t* addr_out) {
  if (ep && ep->ExceptionRecord) {
    if (code_out) *code_out = static_cast<u32>(ep->ExceptionRecord->ExceptionCode);
    if (addr_out) *addr_out = reinterpret_cast<uintptr_t>(ep->ExceptionRecord->ExceptionAddress);
    g_launch_fault_frame_count = 0;
    if (ep->ContextRecord &&
        ep->ExceptionRecord->ExceptionCode != EXCEPTION_STACK_OVERFLOW) {
      g_launch_fault_frame_count =
          capture_fault_stack(ep->ContextRecord, g_launch_fault_frames, 16);
    }
  }
  return EXCEPTION_EXECUTE_HANDLER;
}

static bool launch_seh_call(void (*fn)(void*), void* ctx, u32* code_out, uintptr_t* addr_out) {
  __try {
    fn(ctx);
    return true;
  } __except (launch_seh_filter(GetExceptionInformation(), code_out, addr_out)) {
    return false;
  }
}
#endif

struct guest_run_result {
  int map_rc;
  char detail[256];
};

std::jmp_buf g_exit_jmp;
int g_exit_code = 0;
u32 g_raise_code = 0;
DWORD g_guest_tid = 0;
std::atomic<longan::launch_phase> g_launch_phase{longan::launch_phase::none};
std::atomic<longan::launch_outcome> g_launch_outcome{longan::launch_outcome::none};
std::atomic<int64_t> g_launch_issue_code{-1};

std::atomic<bool> g_worker_fault_recorded{false};

static bool describe_fault_pc_parts(uintptr_t pc, char* mod_out, size_t mod_cap,
                                    char* off_out, size_t off_cap,
                                    char* out, size_t cap,
                                    char* leaf_mod_out, size_t leaf_mod_cap,
                                    bool resolve_guest);

void checkpoint_worker_fault(u32 code, u64 addr, u32 tid) {
  const auto phase = g_launch_phase.load();
  if (phase == longan::launch_phase::none || g_worker_fault_recorded.exchange(true)) return;
  longan::launch_worker_fault_write(g_local_state, {phase, longan::launch_outcome::guest_fault, code});
  longan::launch_fault_detail detail{};
  detail.code = code;
  detail.addr = addr;
  detail.tid = tid;
  if (addr) {
    describe_fault_pc_parts(static_cast<uintptr_t>(addr),
                            detail.fault_module, sizeof(detail.fault_module),
                            detail.fault_offset, sizeof(detail.fault_offset),
                            nullptr, 0, nullptr, 0, true);
  }
#ifdef _WIN32
  void* raw_frames[8]{};
  const USHORT captured = RtlCaptureStackBackTrace(1, 6, raw_frames, nullptr);
  for (USHORT i = 0; i < captured && detail.frame_count < 6u; ++i) {
    char fmod[64]{};
    char foff[24]{};
    if (describe_fault_pc_parts(reinterpret_cast<uintptr_t>(raw_frames[i]),
                                nullptr, 0, foff, sizeof(foff),
                                nullptr, 0, fmod, sizeof(fmod), true)) {
      snprintf(detail.frames[detail.frame_count++], sizeof(detail.frames[0]),
               "%s+%s", fmod, foff);
    }
  }
#endif
  longan::launch_fault_detail_write(g_local_state, detail);
}

void checkpoint_phase(longan::launch_phase phase) {
  g_launch_phase.store(phase);
  g_launch_outcome.store(longan::launch_outcome::running);
  longan::launch_checkpoint_write(g_local_state, {phase, longan::launch_outcome::running, 0});
}

static bool describe_fault_pc_parts(uintptr_t pc, char* mod_out, size_t mod_cap,
                                    char* off_out, size_t off_cap,
                                    char* out, size_t cap,
                                    char* leaf_mod_out, size_t leaf_mod_cap,
                                    bool resolve_guest);

std::string g_exit_caller_pending;


// A previous session whose checkpoint never concluded means the host died
// mid-launch (the 43 detail-free host faults). Report it now, with the
// fault detail the dying thread managed to write, then mark the
// checkpoint concluded so it is only ever reported once.
static void report_orphaned_session() {
  longan::launch_checkpoint ckpt;
  if (!longan::launch_checkpoint_read(g_local_state, &ckpt)) return;
  if (ckpt.outcome != longan::launch_outcome::running) return;
  if (!longan::trt_settings_crash_report()) return;
  longan::launch_fault_detail detail;
  const bool have_detail = longan::launch_fault_detail_read(g_local_state, &detail) &&
                           (detail.code != 0 || detail.addr != 0);
  longan::telemetry_launch_input tin;
  tin.phase = ckpt.phase;
  tin.outcome = longan::launch_outcome::host_fault;
  tin.code = have_detail ? detail.code : ckpt.code;
  if (have_detail) {
    if (detail.addr) {
      char abuf[24];
      snprintf(abuf, sizeof(abuf), "0x%llx", static_cast<unsigned long long>(detail.addr));
      tin.fault_addr = abuf;
      tin.thread_id = detail.tid;
      tin.fault_thread = "worker";
    }
    if (detail.fault_module[0]) tin.fault_module = detail.fault_module;
    if (detail.fault_offset[0]) tin.fault_offset = detail.fault_offset;
    for (uint32_t i = 0; i < detail.frame_count && i < 6u; ++i) {
      if (detail.frames[i][0]) tin.backtrace.emplace_back(detail.frames[i]);
    }
  }
  longan::telemetry_record_launch(g_local_state, true, tin);
  longan::launch_checkpoint_write(
      g_local_state, {ckpt.phase, longan::launch_outcome::host_fault, tin.code});
  longan::launch_fault_detail_write(g_local_state, {});
}

void checkpoint_outcome(longan::launch_outcome outcome, uint32_t code, uintptr_t pc = 0,
                        uint32_t tid = 0, const char* thread_role = "",
                        const uint64_t* frames = nullptr, int frame_count = 0) {
  const auto phase = g_launch_phase.load();
  auto expected = longan::launch_outcome::running;
  if (phase != longan::launch_phase::none &&
      g_launch_outcome.compare_exchange_strong(expected, outcome)) {
    if (outcome == longan::launch_outcome::guest_fault ||
        outcome == longan::launch_outcome::host_fault ||
        (outcome == longan::launch_outcome::guest_exit && code != 0)) {
      g_launch_issue_code.store(code);
    }
    longan::launch_checkpoint_write(g_local_state, {phase, outcome, code});
    if (longan::trt_settings_crash_report()) {
      longan::telemetry_launch_input tin;
      tin.game = longan::telemetry_session_game();
      tin.exe = longan::telemetry_session_exe();
      tin.phase = phase;
      tin.outcome = outcome;
      tin.code = code;
      if (pc) {
        char module[160] = {};
        char offset[32] = {};
        if (describe_fault_pc_parts(pc, module, sizeof(module), offset, sizeof(offset),
                                    nullptr, 0, nullptr, 0, false)) {
          tin.fault_module = module;
          tin.fault_offset = offset;
        }
        if (outcome == longan::launch_outcome::host_fault ||
            outcome == longan::launch_outcome::guest_fault) {
          char abuf[24];
          snprintf(abuf, sizeof(abuf), "0x%llx",
                   static_cast<unsigned long long>(pc));
          tin.fault_addr = abuf;
        }
      }
      tin.thread_id = tid;
      tin.fault_thread = thread_role;
      tin.exit_caller = g_exit_caller_pending;
      g_exit_caller_pending.clear();
      if (frames && frame_count > 0) {
        const int limit = frame_count < static_cast<int>(longan::k_telemetry_max_backtrace)
                              ? frame_count
                              : static_cast<int>(longan::k_telemetry_max_backtrace);
        for (int i = 0; i < limit; ++i) {
          char f_mod[160] = {};
          char f_off[32] = {};
          if (describe_fault_pc_parts(static_cast<uintptr_t>(frames[i]), nullptr, 0,
                                      f_off, sizeof(f_off), nullptr, 0,
                                      f_mod, sizeof(f_mod), true)) {
            tin.backtrace.push_back(std::string(f_mod) + "+" + f_off);
          }
        }
      }
      longan::telemetry_record_launch(g_local_state, true, tin);
    } else {
      longan::telemetry_purge_queue(g_local_state);
    }
  }
}
std::atomic<bool> g_guest_stop_req{false};
std::atomic<u64> g_guest_stop_since{0};

extern "C" {
void trt_bridge_post_quit(int code);
u32 TRT_STDCALL trt_ExitThread(u32 code);
void trt_real_exit_hook_install(void);
void trt_syscall_trap_install(void);
void trt_video_sample_log(void);
}

void request_guest_stop() {
  if (!g_guest_stop_req.exchange(true)) {
    g_guest_stop_since.store((u64)GetTickCount64());
    trt_msg_post(0x0010 /*WM_CLOSE*/, 0, 0);
    trt_bridge_post_quit(0);
    longan::log_line("host: stop requested -> posting WM_CLOSE/WM_QUIT");
  }
}

void check_guest_stop_trap() {
  if (g_guest_stop_req.load() && g_guest_tid &&
      GetCurrentThreadId() == g_guest_tid) {
    u64 elapsed = (u64)GetTickCount64() - g_guest_stop_since.load();
    if (elapsed >= 1200ull) {
      g_guest_stop_req.store(false);
      longan::log_line("host: guest did not quit cleanly -> unwinding to shelf");
      if (trt_boot_exit_trap) trt_boot_exit_trap(0);
    }
  }
}

// Force-kill watchdog (item 5): last resort for a guest thread that ignores
// a stop request (wedged in a syscall the WM_CLOSE/WM_QUIT trap never
// reaches — the trap only fires when the guest pumps via host_pump) or that
// never returns from run_game. TerminateThread is a blunt instrument: the
// killed thread may have held a trt mutex (leaving it locked — the next
// launch may hit it) and its guest allocations leak. What it must NOT do is
// corrupt HOST state, so the teardown is explicit and ordered:
//   1. terminate the thread, then join it (the handle is ours until join;
//      the lambda's tail never runs for a killed thread, so the steps
//      below do the cleanup the tail would have done)
//   2. clear the running flag + running-game name (the UI must not think a
//      guest is still running)
//   3. clear the stop request (it was for the dead run)
//   4. reset the memory budget (the dead guest's charges are unrecoverable
//      any other way — the ledger would otherwise refuse the next launch)
static void apply_bridge_launch_settings();

void force_kill_guest(const char* reason) {
  if (!g_guest_thread.joinable()) return;
  char line[192];
  snprintf(line, sizeof(line),
           "host: FORCE-KILL guest thread (%s) — TerminateThread, budget reset",
           reason ? reason : "?");
  longan::log_line(line);
  ::TerminateThread(g_guest_thread.native_handle(), 1);
  g_guest_thread.join();
  trt_vfs_clear_mod_overlays();
  longan::settings_clear_profile();
  apply_bridge_launch_settings();
  g_guest_running.store(false);
  longan::webxfer_set_running_game("");
  longan::ui_set_running_game(false, {});
  g_running_game_name.clear();
  g_guest_stop_req.store(false);
  trt_mem_budget_reset();
  longan::log_line("host: guest force-killed; budget reset, shelf live");
}

extern "C" uint64_t trt_telemetry_exit_caller(void);

void host_exit_trap(int code) {
  const uintptr_t caller = static_cast<uintptr_t>(trt_telemetry_exit_caller());
  if (caller) {
    char mod[160] = {};
    char off[32] = {};
    if (describe_fault_pc_parts(caller, mod, sizeof(mod), off, sizeof(off),
                                nullptr, 0, nullptr, 0, true)) {
      g_exit_caller_pending = std::string(mod) + "+" + off;
    }
  }
  uint64_t exit_frames[8]{};
  int exit_frame_count = 0;
#ifdef _WIN32
  if (code != 0) {
    // Capture caller frames once for both the structured launch backtrace
    // (up to 8 raw PCs) and up to 4 guest caller frames above UCRT common_exit
    // in last_events so exit-127 / code-1 records identify the engine caller.
    void* raw_frames[16] = {};
    const USHORT nframes = RtlCaptureStackBackTrace(1, 16, raw_frames, nullptr);
    for (USHORT i = 0; i < nframes && exit_frame_count < 8; ++i) {
      exit_frames[exit_frame_count++] = reinterpret_cast<uintptr_t>(raw_frames[i]);
    }
    std::string frames[4];
    int emitted = 0;
    for (USHORT i = 0; i < nframes && emitted < 4; ++i) {
      const uintptr_t pc = reinterpret_cast<uintptr_t>(raw_frames[i]);
      if (!pc || pc == caller) continue;
      char tag_mod[160] = {};
      char leaf_mod[160] = {};
      char off[32] = {};
      if (!describe_fault_pc_parts(pc, tag_mod, sizeof(tag_mod), off, sizeof(off),
                                   nullptr, 0, leaf_mod, sizeof(leaf_mod), true))
        continue;
      if (strncmp(tag_mod, "[GUEST] ", 8) != 0) continue;
      char ev[96];
      snprintf(ev, sizeof(ev), "exit:frame%d:%.40s+%s", emitted + 1, leaf_mod, off);
      frames[emitted++] = ev;
    }
    // Emit deepest frame first so exit:frame1 (direct caller above common_exit)
    // is the newest exit:frame event and always kept in Pass 1 of last_events.
    for (int i = emitted - 1; i >= 0; --i) {
      longan::telemetry_note_event(frames[i]);
    }
  }
#endif
  checkpoint_outcome(longan::launch_outcome::guest_exit, static_cast<u32>(code), caller,
                     static_cast<uint32_t>(GetCurrentThreadId()), "guest",
                     exit_frames, exit_frame_count);
  if (GetCurrentThreadId() == g_guest_tid) {
    g_exit_code = code;
    std::longjmp(g_exit_jmp, 1);
  }

  // A guest worker may terminate its process. Request shutdown of the guest
  // main thread and retire the worker through the Win32 bridge so its
  // waiters and synchronization objects are released.
  request_guest_stop();
  trt_ExitThread(static_cast<u32>(code));
}

static bool describe_fault_pc_parts(uintptr_t pc, char* mod_out, size_t mod_cap,
                                    char* off_out, size_t off_cap,
                                    char* out, size_t cap,
                                    char* leaf_mod_out = nullptr,
                                    size_t leaf_mod_cap = 0,
                                    bool resolve_guest = true) {
  const char* domain = "HOST";
  const char* module = "unknown";
  uintptr_t offset = pc;
  bool resolved = false;
  char native_name[MAX_PATH]{};
  MEMORY_BASIC_INFORMATION memory{};
  if (VirtualQuery(reinterpret_cast<void*>(pc), &memory, sizeof(memory)) &&
      memory.AllocationBase) {
    resolved = true;
    offset = pc - reinterpret_cast<uintptr_t>(memory.AllocationBase);
    const char* guest = resolve_guest ? trt_images_name(memory.AllocationBase) : nullptr;
    if (guest) {
      domain = "GUEST";
      const char* sl_b = strrchr(guest, '\\');
      const char* sl_f = strrchr(guest, '/');
      const char* leaf = (sl_b && (!sl_f || sl_b > sl_f)) ? sl_b + 1
                         : (sl_f ? sl_f + 1 : guest);
      module = leaf;
    } else if (GetModuleFileNameA(static_cast<HMODULE>(memory.AllocationBase),
                                  native_name, sizeof(native_name))) {
      domain = "HOST";
      const char* sl_b = strrchr(native_name, '\\');
      const char* sl_f = strrchr(native_name, '/');
      const char* leaf = (sl_b && (!sl_f || sl_b > sl_f)) ? sl_b + 1
                         : (sl_f ? sl_f + 1 : native_name);
      module = leaf;
    } else {
      const DWORD prot = memory.Protect & 0xFF;
      if (prot == PAGE_EXECUTE || prot == PAGE_EXECUTE_READ ||
          prot == PAGE_EXECUTE_READWRITE || prot == PAGE_EXECUTE_WRITECOPY) {
        domain = "JIT";
        module = "dynamic_jit";
      } else {
        domain = "HOST";
        module = "anon_mem";
      }
    }
  }

  if (mod_out && mod_cap) snprintf(mod_out, mod_cap, "[%s] %s", domain, module);
  if (leaf_mod_out && leaf_mod_cap) {
    snprintf(leaf_mod_out, leaf_mod_cap, "%s", module);
  }
  if (off_out && off_cap) {
    snprintf(off_out, off_cap, "0x%llx",
             resolved ? static_cast<unsigned long long>(offset) : 0ULL);
  }
  if (out && cap) {
    snprintf(out, cap, "[%s] %s+0x%llx (pc=%p)", domain, module,
             static_cast<unsigned long long>(offset), reinterpret_cast<void*>(pc));
  }
  return resolved;
}

static void describe_fault_pc(uintptr_t pc, char* out, size_t cap) {
  describe_fault_pc_parts(pc, nullptr, 0, nullptr, 0, out, cap);
}

// Note up to 6 fault frames as priority telemetry events
// (fault:<code>:<mod>+<off>, fault:frameN:<mod>+<off>) so the LAUNCH
// record names the caller chain. Previously only the separate crash
// record carried a backtrace, so the invalid-handle (0xc0000008),
// Mono (0xe0000001) and x86 host-fault clusters aggregated as
// detail-free launch records with no caller. Must run BEFORE
// checkpoint_outcome() ships the launch record.
static void note_fault_frames(u32 code, const DWORD64* frames, int count) {
  const int n = count < 6 ? count : 6;
  for (int i = 0; i < n; ++i) {
    char mod[160] = {};
    char off[32] = {};
    if (!describe_fault_pc_parts(static_cast<uintptr_t>(frames[i]), nullptr, 0,
                                 off, sizeof(off), nullptr, 0, mod,
                                 sizeof(mod)))
      continue;
    char ev[96];
    if (i == 0)
      snprintf(ev, sizeof(ev), "fault:0x%08x:%.40s+%s", code, mod, off);
    else
      snprintf(ev, sizeof(ev), "fault:frame%d:%.40s+%s", i, mod, off);
    longan::telemetry_note_event(ev);
  }
}

// Keep unwind faults in this frame, separate from the primary guest filter.
__declspec(noinline) static int capture_fault_stack(const CONTEXT* initial, DWORD64* frames, int cap) {
  ULONG_PTR stack_low = 0, stack_high = 0;
  GetCurrentThreadStackLimits(&stack_low, &stack_high);
  int count = 0;
  CONTEXT ctx = *initial;
  __try {
    while (ctx.Rip && count < cap) {
      frames[count++] = ctx.Rip;
      if (ctx.Rsp < stack_low || ctx.Rsp > stack_high ||
          stack_high - ctx.Rsp < sizeof(DWORD64)) break;
      const DWORD64 previous_rsp = ctx.Rsp;
      DWORD64 base = 0;
      if (const auto fn = RtlLookupFunctionEntry(ctx.Rip, &base, nullptr)) {
        PVOID handler_data = nullptr;
        DWORD64 establisher = 0;
        RtlVirtualUnwind(UNW_FLAG_NHANDLER, base, ctx.Rip, fn, &ctx, &handler_data,
                         &establisher, nullptr);
      } else {
        ctx.Rip = *reinterpret_cast<const DWORD64*>(ctx.Rsp);
        ctx.Rsp += sizeof(DWORD64);
      }
      if (ctx.Rsp <= previous_rsp) break;
    }
  } __except (EXCEPTION_EXECUTE_HANDLER) {}
  return count;
}

struct guest_fault_snapshot {
  EXCEPTION_RECORD record;
  CONTEXT context;
  DWORD64 frames[32];
  int frame_count;
  bool has_record;
  bool has_context;
  uint32_t tid = 0;
};

static int guest_seh_filter(EXCEPTION_POINTERS* ep, guest_fault_snapshot* fault) {
  if (!ep || !ep->ExceptionRecord) return EXCEPTION_EXECUTE_HANDLER;
  if (trt_dispatch_win32_exception(ep) == -1) {
    longan::telemetry_record_exception(ep->ExceptionRecord->ExceptionCode);
    return EXCEPTION_CONTINUE_EXECUTION;
  }
  fault->record = *ep->ExceptionRecord;
  fault->tid = static_cast<uint32_t>(GetCurrentThreadId());
  fault->has_record = true;
  if (ep->ContextRecord && fault->record.ExceptionCode != EXCEPTION_STACK_OVERFLOW) {
    fault->context = *ep->ContextRecord;
    fault->has_context = true;
    fault->frame_count = capture_fault_stack(ep->ContextRecord, fault->frames, 32);
  }
  return EXCEPTION_EXECUTE_HANDLER;
}

static void report_guest_fault(const guest_fault_snapshot& fault) {
  if (!fault.has_record) return;
  const EXCEPTION_RECORD& record = fault.record;
  char where[192];
  describe_fault_pc(reinterpret_cast<uintptr_t>(record.ExceptionAddress),
                    where, sizeof(where));
  char line[320];
  if (record.ExceptionCode == EXCEPTION_ACCESS_VIOLATION &&
      record.NumberParameters >= 2) {
    const ULONG_PTR kind = record.ExceptionInformation[0];
    snprintf(line, sizeof(line),
             "guest fault: 0x%08lx at %s, %s address %p",
             (unsigned long)record.ExceptionCode, where,
             kind == 0 ? "read" : kind == 1 ? "write" : "execute",
             reinterpret_cast<void*>(record.ExceptionInformation[1]));
  } else {
    snprintf(line, sizeof(line), "guest fault: 0x%08lx at %s",
             (unsigned long)record.ExceptionCode, where);
  }
  longan::log_line(line);
  // The exception PC is an address label. An execute fault can leave the PC
  // on a freed or inaccessible page, so never dereference it for logging.
  if (fault.has_context) {
    const CONTEXT& c = fault.context;
    char g[512];
    snprintf(g, sizeof(g),
             "  GPRs: rip=%llx rsp=%llx rbp=%llx rax=%llx rbx=%llx rcx=%llx rdx=%llx rsi=%llx rdi=%llx",
             (unsigned long long)c.Rip, (unsigned long long)c.Rsp, (unsigned long long)c.Rbp,
             (unsigned long long)c.Rax, (unsigned long long)c.Rbx, (unsigned long long)c.Rcx,
             (unsigned long long)c.Rdx, (unsigned long long)c.Rsi, (unsigned long long)c.Rdi);
    longan::log_line(g);
    snprintf(g, sizeof(g),
             "  GPRs2: r8=%llx r9=%llx r10=%llx r11=%llx r12=%llx r13=%llx r14=%llx r15=%llx",
             (unsigned long long)c.R8, (unsigned long long)c.R9, (unsigned long long)c.R10,
             (unsigned long long)c.R11, (unsigned long long)c.R12, (unsigned long long)c.R13,
             (unsigned long long)c.R14, (unsigned long long)c.R15);
    longan::log_line(g);
  }
  // Crash bundle. On the console there is no debugger to attach and the log
  // tail is the only thing that survives a reboot, so the settings toggle
  // writes one file containing everything a post-mortem needs: the fault, the
  // registers, the settings that were in force, what shaders the title had
  // translated, and the log tail. The snapshot belongs to this launch.
  if (longan::trt_settings_crash_report()) {
    longan::crash_report_input rep;
    char why[352];
    snprintf(why, sizeof(why), "guest fault: 0x%08lx at %s",
             (unsigned long)record.ExceptionCode, where);
    rep.reason = why;
    if (fault.has_context) {
      const CONTEXT& c = fault.context;
      char d[512];
      snprintf(d, sizeof(d),
               "rip=%llx rsp=%llx rbp=%llx rax=%llx\n"
               "rbx=%llx rcx=%llx rdx=%llx rsi=%llx\n"
               "rdi=%llx r8=%llx r9=%llx r10=%llx\n"
               "r11=%llx r12=%llx r13=%llx r14=%llx r15=%llx",
               (unsigned long long)c.Rip, (unsigned long long)c.Rsp,
               (unsigned long long)c.Rbp, (unsigned long long)c.Rax,
               (unsigned long long)c.Rbx, (unsigned long long)c.Rcx,
               (unsigned long long)c.Rdx, (unsigned long long)c.Rsi,
               (unsigned long long)c.Rdi, (unsigned long long)c.R8,
               (unsigned long long)c.R9, (unsigned long long)c.R10,
               (unsigned long long)c.R11, (unsigned long long)c.R12,
               (unsigned long long)c.R13, (unsigned long long)c.R14,
               (unsigned long long)c.R15);
      rep.detail = d;
    }
    rep.settings_ini = longan::settings_get().to_ini();
    rep.census_json = spirv_census_json();
    char tail[8192];
    tail[0] = 0;
    longan::log_get_recent(tail, sizeof(tail));
    rep.log_tail = tail;
    const std::string rep_path =
        longan::crash_report_write(g_local_state, rep);
    if (!rep_path.empty()) {
      char note[320];
      snprintf(note, sizeof(note), "crash report: %s", rep_path.c_str());
      longan::log_line(note);
    } else {
      longan::log_line("crash report: write failed (see LocalState\\crash)");
    }
    char t_mod[160] = "unknown";
    char t_off[32] = "0x0";
    describe_fault_pc_parts(reinterpret_cast<uintptr_t>(record.ExceptionAddress),
                            t_mod, sizeof(t_mod), t_off, sizeof(t_off),
                            nullptr, 0);
    longan::telemetry_crash_input tci;
    tci.game = longan::telemetry_session_game();
    tci.exe = longan::telemetry_session_exe();
    tci.fault_code = static_cast<uint32_t>(record.ExceptionCode);
    tci.phase = g_launch_phase.load();
    tci.fault_module = t_mod;
    tci.fault_offset = t_off;
    {
      char t_addr[24];
      snprintf(t_addr, sizeof(t_addr), "0x%llx",
               static_cast<unsigned long long>(
                   reinterpret_cast<uintptr_t>(record.ExceptionAddress)));
      tci.fault_addr = t_addr;
    }
    tci.thread_id = fault.tid;
    tci.fault_thread = "guest";
    for (int i = 0; i < fault.frame_count && tci.backtrace.size() < longan::k_telemetry_max_backtrace; ++i) {
      char f_mod[160] = {};
      char f_off[32] = {};
      if (describe_fault_pc_parts(static_cast<uintptr_t>(fault.frames[i]),
                                  nullptr, 0, f_off, sizeof(f_off),
                                  nullptr, 0, f_mod, sizeof(f_mod))) {
        tci.backtrace.push_back(std::string(f_mod) + "+" + f_off);
      }
    }
    longan::telemetry_record_crash(g_local_state, true, tci);
  }
  for (int i = 1; i < fault.frame_count; ++i) {
    describe_fault_pc(static_cast<uintptr_t>(fault.frames[i]), where, sizeof(where));
    snprintf(line, sizeof(line), "guest fault caller %d: %s", i, where);
    longan::log_line(line);
  }
}

// Pure-POD SEH wrapper: allows C++ try/catch inside guest PE images to unwind
// natively via Windows .pdata while still catching truly unhandled faults.
int call_guest_seh(trt_image* img, u64* out_rc, DWORD* out_ex) {
  guest_fault_snapshot fault{};
  longan::launch_stage_set(longan::launch_stage::starting);
  __try {
    if (img->tls_callback_count) {
      checkpoint_phase(longan::launch_phase::native_tls);
      for (int i = 0; i < img->tls_callback_count; ++i) {
        trt_call_guest_img((void*)(img->base + img->tls_callback_rvas[i]), img,
                           (u64)(uintptr_t)img->base, 1, 0, 0);
      }
    }
    checkpoint_phase(longan::launch_phase::native_entry);
    *out_rc = trt_call_guest_img(
        (void*)(img->base + img->entry_rva), img,
        (u64)(uintptr_t)img->base, 0, 0, 0);
    return 0;
  } __except (guest_seh_filter(GetExceptionInformation(), &fault)) {
    *out_ex = GetExceptionCode();
  }
  if (fault.has_record)
    note_fault_frames(static_cast<u32>(fault.record.ExceptionCode),
                      fault.frames, fault.frame_count);
  checkpoint_outcome(longan::launch_outcome::guest_fault, *out_ex,
                     fault.has_record
                         ? reinterpret_cast<uintptr_t>(fault.record.ExceptionAddress)
                         : 0,
                     fault.tid, "guest",
                     reinterpret_cast<const uint64_t*>(fault.frames), fault.frame_count);
  report_guest_fault(fault);
  return 1;
}

void run_guest_trapped(trt_image* img, char* detail, size_t cap) {
  // .216 DIAG (snapshot-only): arm the real-exit INT3 hook before any
  // guest code runs, so a PEB-walked / direct real ExitProcess is caught.
  trt_real_exit_hook_install();
  // .220 DIAG (snapshot-only): arm the syscall trap AT LAUNCH, not
  // from the gap final dump -- the .219 trap never armed because
  // the final dump needs 2s of wall-time quiet and the guest dies
  // first. The trap re-arms silently on the watchdog tick after
  // host trips; guest fires re-arm up to 3 times per target.
  trt_syscall_trap_install();
  g_exit_code = 0;
  g_raise_code = 0;
  trt_telemetry_reset_guest_dbg();
  g_guest_tid = GetCurrentThreadId();
  trt_boot_exit_trap = &host_exit_trap;
  trt_boot_raise_trap = nullptr;  // let caught C++ EH unwind via OS .pdata
  // .212 DIAG: host watchdog -- log total app memory + guest ledger every 1s
  // while a guest runs. If the platform kills the app (Game-package memory
  // ceiling), the last watchdog lines show the trajectory right up to death
  // (log_line flushes, so they survive). log_guest_memory reports both the
  // platform AppMemoryUsage and the bridge ledger commit.
  // Cuphead 0x39541 (telemetry run 38): the watchdog/heartbeat threads
  // captured the stack-local wd_stop BY REFERENCE. After a 32-minute
  // session the host faulted at tiramisu.exe+0x39541 in the watchdog's
  // wd_stop.load() -- the captured pointer was dangling, i.e. the launch
  // frame had been destroyed while the watchdog still ticked. Heap-own the
  // flag (shared_ptr, captured by value) so it stays alive as long as any
  // thread holds it, whatever exit path the launch frame takes.
  auto wd_stop = std::make_shared<std::atomic<bool>>(false);
  std::thread wd_thread([wd_stop] {
    try {
      winrt::init_apartment(winrt::apartment_type::multi_threaded);
    } catch (...) {
    }
    // .213 DIAG: watchdog starting -- proves the thread launched.
    longan::log_line("watchdog starting");
    // .220 DIAG (snapshot-only): watchdog-block instrumentation --
    // the watchdog ticks at ~1Hz, not 10ms, while the process is
    // idle (guest 843ms CPU total in .219), so something BLOCKS
    // it. Time each step (mem query / CPU feed / gap dump) and
    // the inter-tick gap; a step >50ms or a gap >100ms logs with
    // the breakdown, naming the blocker (prime suspect: the
    // MemoryManager::AppMemoryUsage() WinRT call inside
    // log_guest_memory, ~1s per call).
    auto wd_tick_prev = std::chrono::steady_clock::now();
    int wd_tick_n = 0;
    while (!wd_stop->load()) {
      const auto wd_tick_start = std::chrono::steady_clock::now();
      const long long wd_tick_gap_ms =
          std::chrono::duration_cast<std::chrono::milliseconds>(
              wd_tick_start - wd_tick_prev)
              .count();
      wd_tick_prev = wd_tick_start;
      ++wd_tick_n;
      try {
        const auto wd_t0 = std::chrono::steady_clock::now();
        log_guest_memory("watchdog");
        const auto wd_t1 = std::chrono::steady_clock::now();
        // .219 DIAG (snapshot-only): guest-CPU proof -- feed the guest
        // main-thread CPU time + whole-process CPU time into the gap
        // trace each tick; the dump prints them, so advancing CPU with
        // zero new bridged calls proves the guest is SPINNING (vs
        // dead/blocked). g_guest_thread is the guest main thread.
        if (g_guest_thread.joinable()) {
          FILETIME c, e, k, u;
          if (::GetThreadTimes(g_guest_thread.native_handle(), &c, &e, &k,
                               &u)) {
            const u64 guest_ms =
                ((((u64)k.dwHighDateTime << 32) | (u64)k.dwLowDateTime) +
                 (((u64)u.dwHighDateTime << 32) | (u64)u.dwLowDateTime)) /
                10000ull;
            FILETIME pc, pe, pk, pu;
            u64 proc_ms = 0;
            if (::GetProcessTimes(::GetCurrentProcess(), &pc, &pe, &pk,
                                  &pu)) {
              proc_ms = ((((u64)pk.dwHighDateTime << 32) |
                          (u64)pk.dwLowDateTime) +
                         (((u64)pu.dwHighDateTime << 32) |
                          (u64)pu.dwLowDateTime)) /
                        10000ull;
            }
            gap_trace_set_guest_cpu_ms(guest_ms, proc_ms);
          }
        }
        const auto wd_t2 = std::chrono::steady_clock::now();
        // .218 DIAG (snapshot-only): dump the gap API-call trace when it
        // changed (at most once per second wall-clock + a final dump
        // 2s of wall time after the last call, so the final calls
        // before a silent death are logged).
        gap_trace_dump_if_changed();
        const auto wd_t3 = std::chrono::steady_clock::now();
        const long long wd_mem_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(wd_t1 -
                                                                  wd_t0)
                .count();
        const long long wd_cpu_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(wd_t2 -
                                                                  wd_t1)
                .count();
        const long long wd_gap_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(wd_t3 -
                                                                  wd_t2)
                .count();
        // .220 DIAG (snapshot-only): the blocker verdict -- a slow
        // step names the blocking call; a big gap with fast steps
        // means the sleep/scheduler never woke the thread.
        if (wd_mem_ms > 50 || wd_cpu_ms > 50 || wd_gap_ms > 50 ||
            wd_tick_gap_ms > 100) {
          char wl[256];
          snprintf(wl, sizeof(wl),
                   "watchdog: tick #%d gap=%llums steps mem=%llums cpu=%llums gapdump=%llums",
                   wd_tick_n, wd_tick_gap_ms, wd_mem_ms, wd_cpu_ms, wd_gap_ms);
          longan::log_line(wl);
        }
        // .221 DIAG (snapshot-only): periodic step-time sample
        // -- the .220 verdict only logs SLOW ticks, so the
        // steady ~100-150ms per-tick cost is invisible.
        // Sample every 10th tick.
        if ((wd_tick_n % 10) == 0) {
          char sl[256];
          snprintf(sl, sizeof(sl),
                   "watchdog: step-sample tick #%d gap=%llums steps mem=%llums cpu=%llums gapdump=%llums",
                   wd_tick_n, wd_tick_gap_ms, wd_mem_ms, wd_cpu_ms, wd_gap_ms);
          longan::log_line(sl);
        }
        // .220 DIAG (snapshot-only): VIDEO-SAMPLE every ~5s wall
        // time -- growth vs baseline for the 3809MB video usage.
        static auto wd_last_video = std::chrono::steady_clock::now();
        if (wd_tick_start - wd_last_video >= std::chrono::seconds(5)) {
          wd_last_video = wd_tick_start;
          trt_video_sample_log();
        }
      } catch (...) {
        // .213 DIAG: tick exception -- watchdog survived a bad tick.
        longan::log_line("watchdog: tick exception");
      }
      // .214 DIAG: 10ms cadence -- the .213 250ms cadence was slower than
      // the final death phase, so a missing tick could not prove the
      // watchdog died. At 10ms a missing tick during death is decisive.
      std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
  });
  // .221 DIAG (snapshot-only): second-thread heartbeat -- a
  // separate lightweight thread logging every second. If the
  // heartbeat stops but the watchdog ticks, the watchdog is
  // suspended; if both stop, the process is suspended/dying.
  // This separates watchdog-suspension from process-suspension
  // at death (the .220 blocker question).
  std::thread hb_thread([wd_stop] {
    int hb_n = 0;
    while (!wd_stop->load()) {
      std::this_thread::sleep_for(std::chrono::seconds(1));
      if (wd_stop->load()) break;
      ++hb_n;
      char hl[64];
      snprintf(hl, sizeof(hl), "watchdog: heartbeat #%d", hb_n);
      longan::log_line(hl);
    }
  });
  // Join guard: the watchdog/heartbeat threads are always stopped and joined
  // on every exit path. Without it a joinable std::thread destroyed by an
  // unwinding exception calls std::terminate, and the threads would keep
  // reading the launch frame. Declared before setjmp so it exists for the
  // whole guarded region; the manual joins at the end are replaced by it.
  struct watchdog_join_guard {
    std::shared_ptr<std::atomic<bool>> stop;
    std::thread* wd;
    std::thread* hb;
    ~watchdog_join_guard() {
      stop->store(true);
      if (wd->joinable()) wd->join();
      if (hb->joinable()) hb->join();
    }
  } join_guard{wd_stop, &wd_thread, &hb_thread};
  const int trapped = setjmp(g_exit_jmp);
  if (trapped == 0) {
    u64 rc = 0;
    DWORD ex_code = 0;
    if (call_guest_seh(img, &rc, &ex_code) == 0) {
      checkpoint_outcome(longan::launch_outcome::returned, static_cast<uint32_t>(rc));
      snprintf(detail, cap, "guest returned %llu", (unsigned long long)rc);
    } else {
      snprintf(detail, cap, "guest unhandled exception 0x%08lx",
               (unsigned long)ex_code);
    }
  } else if (trapped == 1) {
    checkpoint_outcome(longan::launch_outcome::guest_exit, static_cast<uint32_t>(g_exit_code));
    snprintf(detail, cap, "guest ExitProcess(%d)", g_exit_code);
  } else {
    checkpoint_outcome(longan::launch_outcome::guest_fault, g_raise_code);
    snprintf(detail, cap, "guest raised exception 0x%08x", g_raise_code);
  }
  trt_boot_exit_trap = nullptr;
  trt_boot_raise_trap = nullptr;
  g_guest_tid = 0;
  // Watchdog/heartbeat shutdown is owned by join_guard above (declared
  // before setjmp): it stores wd_stop and joins both threads at scope exit
  // on every path, including exception unwind.
}

// Settings the bridge layers read once per launch. Pushed rather than pulled
// so the runtime keeps its weak-symbol contract with offline test binaries.
static void apply_bridge_launch_settings() {
  // FSB5 console decode gate: off unless the user (or a per-title profile)
  // opts in, because the unhardened decode corrupted the heap on a Series S.
  // Before this call existed the gate documented "the host calls this with the
  // fsb_decode setting" and nothing ever did.
  trt_fsb5_set_console_decode(longan::trt_settings_fsb_decode() ? 1 : 0);

  const int configured_mb = longan::trt_settings_memory_budget_mb();
  if (configured_mb > 0) {
    auto budget_mb = static_cast<unsigned>(configured_mb);
    try {
      using winrt::Windows::System::MemoryManager;
      const auto usage = MemoryManager::AppMemoryUsage();
      const auto limit = MemoryManager::AppMemoryUsageLimit();
      budget_mb = longan::console_guest_memory_budget_mb(budget_mb, usage, limit);
    } catch (const winrt::hresult_error&) {
      // A console OS that cannot query the cap still uses its configured budget.
    }
    trt_mem_budget_set_mb(budget_mb);
  }
}

#ifdef _WIN32
static const wchar_t* const s_disable_dlls[] = {
    L"newbe_xs.DLL",
    L"newbe.dll",
    L"newbe_xs_d.dll"
};
#endif

guest_run_result run_game(const std::string& name, const std::string& exe,
                          const std::string& game_dir,
                          const std::string& image = std::string()) {
  struct launch_profile_scope {
    ~launch_profile_scope() {
      longan::settings_clear_profile();
      apply_bridge_launch_settings();
    }
  } profile_scope;
  guest_run_result r{};
  struct checkpoint_scope {
    const guest_run_result& result;
    ~checkpoint_scope() {
      trt_set_guest_worker_fault_reporter(nullptr);
      checkpoint_outcome(longan::launch_outcome::returned, static_cast<uint32_t>(result.map_rc));
      g_launch_phase.store(longan::launch_phase::none);
    }
  } checkpoint{r};
  gap_trace_begin_launch();
  longan::telemetry_begin_session(name, exe);
  checkpoint_phase(longan::launch_phase::preparing);
  // Real launch-stage reporting for the loader: this call is a no-op unless a
  // clicked launch (launch_stage_begin) is in flight, so the selftest and any
  // non-shelf caller never puts a loader on screen.
  longan::launch_stage_set(longan::launch_stage::pulling);
  g_worker_fault_recorded.store(false);
  longan::launch_worker_fault_write(g_local_state, {});
  longan::launch_fault_detail_write(g_local_state, {});
  trt_set_guest_worker_fault_reporter(&checkpoint_worker_fault);
  char line[256];

  trt_gpu_reset_render_stats();
  trt_sync_reset_launch_stats();
  longan::swapchain_reset_guest_draw_probe();
  trt_images_reset();
  trt_actctx_reset();
  trt_esram_reset();
  trt_backend be{&uwp_alloc,     &uwp_protect,        &uwp_release,
                 &uwp_log,       &uwp_register_unwind, &uwp_unregister_unwind};
  trt_set_vmem_hooks(&uwp_reserve, &uwp_commit, &uwp_decommit);
  trt_va_enable_deferred_data(1);
  const int def_thresh = longan::trt_settings_deferred_vmem_threshold_mb();
  trt_va_set_deferred_threshold((def_thresh > 0 ? (size_t)def_thresh : 16ULL) * 1024 * 1024);
  trt_bridge_boot(&be);
  trt_bridge_register_kernel32();
  trt_bridge_register_nvapi();  // nvapi/nvml/atiadl honest not-supported stubs
  trt_bridge_register_user32();
  // PE resources: FindResource/LoadResource/LockResource/LoadStringW walk
  // the game's own .rsrc directory (kernel32 surface, bridge_res.cpp)
  trt_bridge_register_res();
  // BUILTIN graphics/media/GDI/D3D11/DXGI bridges remain registered from
  // trt_bridge_boot; only bind ws2_32 and bcrypt to real SYSTEM UWP DLLs.
  trt_module_register("ws2_32.dll", TRT_ROUTE_SYSTEM, nullptr, 0);
  trt_module_register("bcrypt.dll", TRT_ROUTE_SYSTEM, nullptr, 0);
  trt_set_system_loader(&system_bind);
  trt_set_system_module_loader([](const char* module, bool allow_load) {
    return system_bind_impl(module, nullptr, allow_load) != nullptr;
  });
  trt_set_pump(&host_pump);  // guests that pump keep CoreWindow/XInput alive
  longan::swapchain_bind_d3d9();

  const std::string drive_c = g_local_state + "\\drive_c";
  const char* c_dirs[] = {
      "",
      "\\Temp",
      "\\Users",
      "\\Users\\Player",
      "\\Users\\Player\\AppData",
      "\\Users\\Player\\AppData\\Local",
      "\\Users\\Player\\AppData\\LocalLow",
      "\\Users\\Player\\AppData\\Roaming",
      "\\Users\\Player\\Documents",
      "\\Users\\Player\\Documents\\My Games",
      "\\Users\\Player\\Saved Games",
      "\\Users\\Player\\Desktop",
      "\\Users\\Player\\Pictures",
      "\\Users\\Player\\Music",
      "\\Users\\Player\\Videos",
      "\\ProgramData",
      "\\Windows",
      "\\Windows\\System32",
      "\\Windows\\Temp",
  };
  for (const char* sub : c_dirs)
    trt_vfs_mkdir_p((drive_c + sub).c_str());
  // Universal save directories: provision AppData\LocalLow, AppData\Local,
  // AppData\Roaming, Saved Games, and Documents\My Games for the title.
  if (!name.empty()) {
    std::string safe_name = name;
    for (char& c : safe_name) {
      if (c == '/' || c == '\\' || c == ':' || c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|') {
        c = '_';
      }
    }
    trt_vfs_mkdir_p((drive_c + "\\Users\\Player\\AppData\\LocalLow\\" + safe_name).c_str());
    trt_vfs_mkdir_p((drive_c + "\\Users\\Player\\AppData\\Local\\" + safe_name).c_str());
    trt_vfs_mkdir_p((drive_c + "\\Users\\Player\\AppData\\Roaming\\" + safe_name).c_str());
    trt_vfs_mkdir_p((drive_c + "\\Users\\Player\\Saved Games\\" + safe_name).c_str());
    trt_vfs_mkdir_p((drive_c + "\\Users\\Player\\Documents\\My Games\\" + safe_name).c_str());
  }
  if (_stricmp(name.c_str(), "raccoin") == 0) {
    // The game's offline Steam profile is the default guest account.
    const auto save = drive_c +
        "\\Users\\Player\\AppData\\LocalLow\\DoraccoonGames\\RACCOIN\\SaveData"
        "\\76561197960265729";
    if (trt_vfs_mkdir_p(save.c_str()) != 0)
      longan::log_line("profile: RACCOIN save directory could not be created");
  }
  trt_vfs_mount("c:", drive_c.c_str());
  static const u16 k_def_hive_path[] = {'c', ':', '\\', 'r', 'e', 'g', 'i', 's', 't', 'r', 'y', '.', 'h', 'i', 'v', 'e', 0};
  trt_registry_set_hive_path(k_def_hive_path);
  trt_vfs_mount("z:", game_dir.c_str());
  trt_vfs_remote_init(game_dir.c_str());
  // Clear the prior launch's disc before resolving this title's dependencies.
  trt_vfs_unmount_image("d:");
  // A game can ship its own defaults. The writable profile for this source
  // layers user overrides on top, including for read-only games and discs.
  const auto titles_dir = longan::settings_title_profile_dir(
      g_local_state, image.empty() ? game_dir : image);
  std::string fallback_mod_profile;
  std::string fallback_mod_path;
  {
    const int stub = longan::settings_write_profile_stub(titles_dir, name);
    const int prof = longan::settings_load_profile(game_dir, titles_dir);
    // A per-title profile may flip fsb_decode or the quality tier, so the
    // bridge knobs are re-pushed after the profile lands.
    apply_bridge_launch_settings();
    char pline[600];
    snprintf(pline, sizeof(pline),
             "profile: %d keys applied for %s (starter %s)", prof,
             name.c_str(),
             stub == 1 ? "written to LocalState\\profiles"
                       : (stub == 0 ? "already present" : "not writable"));
    longan::log_line(pline);
    // A profile that names a service we cannot provide should say so here,
    // not surface later as a game that mysteriously fails to initialise.
    const std::string& need = longan::settings_get().required_services;
    if (!need.empty()) {
      std::string unknown;
      const int bad = longan::settings_unknown_services(need, &unknown);
      if (bad) {
        snprintf(pline, sizeof(pline),
                 "profile: %d unrecognised required service(s): %s", bad,
                 unknown.c_str());
      } else {
        snprintf(pline, sizeof(pline), "profile: requires %s (all known)",
                 need.c_str());
      }
      longan::log_line(pline);
    }

    // Legacy per-title mod folder discovery (fallback if no managed mods armed).
    fallback_mod_profile = longan::trt_settings_mod_profile();
    fallback_mod_path = longan::trt_settings_mod_path();
    if (fallback_mod_profile.empty()) {
      const std::string pfiles[] = {
        titles_dir + "\\mod_profile.txt",
        g_local_state + "\\mod_profile.txt"
      };
      for (const auto& pf : pfiles) {
        FILE* fp = fopen(pf.c_str(), "rb");
        if (fp) {
          char pbuf[256] = {};
          if (fgets(pbuf, sizeof(pbuf), fp)) {
            size_t plen = strlen(pbuf);
            while (plen > 0 && (pbuf[plen-1] == '\r' || pbuf[plen-1] == '\n' || pbuf[plen-1] == ' '))
              pbuf[--plen] = 0;
            fallback_mod_profile = pbuf;
          }
          fclose(fp);
          if (!fallback_mod_profile.empty()) break;
        }
      }
    }
    if (fallback_mod_path.empty()) {
      int is_dir = 0;
      const std::string p_name = fallback_mod_profile.empty() ? "default" : fallback_mod_profile;
      const std::string checks[] = {
        titles_dir + "\\mods\\" + p_name,
        titles_dir + "\\mods",
        game_dir + "\\mods\\" + p_name,
        game_dir + "\\mods"
      };
      for (const auto& c : checks) {
        if (trt_vfs_stat(c.c_str(), &is_dir, nullptr) == 0 && is_dir) {
          fallback_mod_path = c;
          break;
        }
      }
    }
  }
  // A game that ships on a disc image: mount it as D: (read-only, lazily
  // extracted) and run the exe out of the image, so every one of its path
  // requests - assets, music, movies - is answered by the disc itself.
  std::string guest_exe = "Z:\\" + exe;
  std::string guest_cwd_root = "Z:\\";
  bool image_mounted = false;
  if (!image.empty()) {
    WIN32_FILE_ATTRIBUTE_DATA info{};
    if (!GetFileAttributesExA(image.c_str(), GetFileExInfoStandard, &info)) {
      r.map_rc = TRT_ERR_BAD_ARGS;
      snprintf(r.detail, sizeof(r.detail), "Could not read the selected disc image");
      return r;
    }
    const auto write_time = (uint64_t{info.ftLastWriteTime.dwHighDateTime} << 32) |
                            info.ftLastWriteTime.dwLowDateTime;
    const auto bytes = (uint64_t{info.nFileSizeHigh} << 32) | info.nFileSizeLow;
    const std::string cache_root = titles_dir + "\\disc-" + std::to_string(write_time) +
                                   '-' + std::to_string(bytes);
    trt_vfs_set_iso_cache_root(cache_root.c_str());
    if (trt_vfs_mount_image("d:", image.c_str())) {
      image_mounted = true;
      guest_exe = "D:\\" + exe;
      guest_cwd_root = "D:\\";
      char iline[600];
      snprintf(iline, sizeof(iline), "trt: disc image mounted as D: %s",
               image.c_str());
      longan::log_line(iline);
    } else {
      r.map_rc = TRT_ERR_BAD_ARGS;
      snprintf(r.detail, sizeof(r.detail), "Could not mount the selected disc image");
      return r;
    }
  }
  struct mod_overlay_scope {
    ~mod_overlay_scope() { trt_vfs_clear_mod_overlays(); }
  } mod_scope;
  int armed_mods = 0;
  {
    std::string mod_summary;
    armed_mods = longan::mod_mgr_arm_vfs(
        g_local_state, game_dir, name, image_mounted,
        longan::trt_settings_mods_enabled(),
        fallback_mod_profile, fallback_mod_path,
        &mod_summary);
    longan::log_line(("mods: " + mod_summary).c_str());
  }
  checkpoint_phase(longan::launch_phase::mounted);
  trt_bridge_set_exe_path(guest_exe.c_str());
  {
    const size_t rel_sl = exe.find_last_of("/\\");
    const std::string guest_cwd =
        (rel_sl == std::string::npos) ? guest_cwd_root
                                      : (guest_cwd_root + exe.substr(0, rel_sl));
    trt_bridge_set_cwd(guest_cwd.c_str());
  }
  // A game-shipped tiramisu_args.txt, or launch_args from the per-title
  // profile, both win over the synthesized arguments.
  bool has_user_args = false;
  {
    std::ifstream af(game_dir + "\\tiramisu_args.txt");
    if (af) {
      has_user_args = true;
      std::string args, ln;
      while (std::getline(af, ln)) {
        if (!ln.empty() && ln.back() == '\r') ln.pop_back();
        if (ln.empty() || ln[0] == '#') continue;
        if (!args.empty()) args += ' ';
        args += ln;
      }
      trt_bridge_set_cmd_args(args.c_str());
    } else {
      const std::string prof_args = longan::settings_get().launch_args;
      if (!prof_args.empty()) {
        trt_bridge_set_cmd_args(prof_args.c_str());
        has_user_args = true;  // tuned for this title, keep the synthesizer out
        longan::log_line(
            ("host: args from per-title profile: " + prof_args).c_str());
      } else {
        trt_bridge_set_cmd_args("");
      }
    }
  }
  const u32 app_id = trt_steam_read_appid(game_dir.c_str());
  trt_steam_set_appid(app_id);
  g_guest_stop_req.store(false);
  // the registry hive lives on the guest's C: drive (next to its saves).
  // Windows wchar_t is UTF-16, which is what the bridge expects.
  static_assert(sizeof(wchar_t) == 2, "wchar_t must be UTF-16");
  trt_registry_set_hive_path((const u16*)L"C:\\registry.hiv");

  trt_resolver rs;
  trt_resolver_default(&rs);
  std::string exe_path = game_dir + "\\" + exe;
  std::string disc_exe_dir;
  if (image_mounted) {
    // The loader reads the PE from the host, so the exe and the DLLs beside it
    // are materialized once from the image into the cache. Every other file the
    // game asks for is extracted on demand through D:.
    const size_t exe_dirs = exe.find_last_of("/\\");
    const std::string rel_dir =
        (exe_dirs == std::string::npos) ? std::string() : exe.substr(0, exe_dirs);
    const std::wstring wdir = u82ws("D:\\" + rel_dir);
    char hdir[1200] = {};
    int ddir = 0;
    if (trt_vfs_image_materialize((const u16*)wdir.c_str(), hdir, sizeof(hdir),
                                  &ddir) == 0 &&
        ddir) {
      struct trt_iso* iso =
          trt_vfs_image_for_guest_utf16((const u16*)wdir.c_str(), nullptr, 0);
      if (iso) trt_iso_extract_dir(iso, rel_dir.c_str(), hdir);
    }
    char hexe[1400] = {};
    const std::wstring wexe = u82ws(guest_exe);
    if (trt_vfs_image_materialize((const u16*)wexe.c_str(), hexe,
                                  sizeof(hexe), nullptr) != 0) {
      r.map_rc = TRT_ERR_BAD_PE;
      snprintf(r.detail, sizeof(r.detail),
               "Could not extract %s from the mounted disc", exe.c_str());
      return r;
    }
    exe_path = hexe;
    const auto sep = exe_path.find_last_of("/\\");
    if (sep != std::string::npos) disc_exe_dir = exe_path.substr(0, sep);
  }
  trt_engine_profile synth_prof;
  const std::string synth_override_exe =
      armed_mods > 0
          ? longan::mod_mgr_resolve_guest_path(guest_exe, exe_path)
          : exe_path;
  trt_mounted_launch mounted{
      name.c_str(), game_dir.c_str(), exe.c_str(),
      image_mounted || synth_override_exe != exe_path ? synth_override_exe.c_str() : nullptr,
      titles_dir.c_str(), app_id, image_mounted, disc_exe_dir.c_str(),
  };
  bool synth_ok = trt_synthesize_mounted_launch(&mounted, &synth_prof);
  if (synth_ok && !image_mounted && armed_mods > 0 &&
      synth_prof.main_exe_rel != exe) {
    const std::string selected = synth_prof.main_exe_rel;
    const std::string replacement = longan::mod_mgr_resolve_guest_path(
        guest_cwd_root + selected, synth_prof.main_exe_abs);
    if (replacement != synth_prof.main_exe_abs) {
      mounted.relative_exe = selected.c_str();
      mounted.mounted_exe = replacement.c_str();
      synth_ok = trt_synthesize_mounted_launch(&mounted, &synth_prof);
    }
  }
  if (!synth_ok) {
    r.map_rc = TRT_ERR_BAD_PE;
    snprintf(r.detail, sizeof(r.detail),
             "No supported Windows executable found for %s", exe.c_str());
    return r;
  }
  longan::settings_set_game_needs_tfx(
      synth_prof.needs_tfx_upscale, synth_prof.needs_tfx_mode,
      synth_prof.needs_tfx_internal_width, synth_prof.needs_tfx_internal_height,
      synth_prof.needs_tfx_fg_enabled, synth_prof.needs_tfx_fg_depth,
      synth_prof.needs_tfx_fg_reason);
  apply_bridge_launch_settings();

  struct launch_environment {
    struct entry {
      std::string name;
      std::string previous;
      bool existed;
    };
    std::vector<entry> guest;
    void set(const std::string& name, const char* value) {
      const char* prior = trt_gap_env_get(name.c_str());
      guest.push_back({name, prior ? prior : "", prior != nullptr});
      trt_gap_env_set(name.c_str(), value);
    }
    ~launch_environment() {
      for (auto it = guest.rbegin(); it != guest.rend(); ++it)
        trt_gap_env_set(it->name.c_str(), it->existed ? it->previous.c_str() : nullptr);
    }
  } env;

  // Unity's native launcher loads the game's embedded Mono runtime after the
  // profile is synthesized. mono_host.cpp configures the separate managed-EXE
  // path; expose the same supported SGen settings through the guest environment
  // bridge before UnityPlayer/mono.dll can read them.
  if (synth_prof.engine_type == TRT_ENGINE_UNITY_MONO) {
    constexpr const char* gc_params = "nursery-size=64m,major=marksweep";
    env.set("MONO_GC_PARAMS", gc_params);
    env.set("MONO_LOG_MASK", "gc");
    env.set("MONO_LOG_LEVEL", "debug");
    SetEnvironmentVariableW(L"MONO_GC_PARAMS", L"nursery-size=64m,major=marksweep");
    SetEnvironmentVariableW(L"MONO_LOG_MASK", L"gc");
    SetEnvironmentVariableW(L"MONO_LOG_LEVEL", L"debug");
    longan::log_line("host: Unity Mono guest env MONO_GC_PARAMS=nursery-size=64m,major=marksweep");
  }

  // Database flags apply to the guest only and are restored on every exit.
  for (const auto& flag : synth_prof.needs_env_flags) {
    const size_t eq = flag.find('=');
    if (eq == std::string::npos || eq == 0) continue;
    const std::string key = flag.substr(0, eq);
    if (key.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_") !=
        std::string::npos) continue;
    env.set(key, flag.c_str() + eq + 1);
    longan::log_line(("host: needs-db guest env " + key).c_str());
  }

  const std::string& effective_exe = synth_prof.main_exe_rel;
  if (synth_prof.main_exe_abs != exe_path) {
    longan::log_line(("host: [ENGINE SYNTHESIZER] redirected executable: " +
                      exe_path + " -> " + synth_prof.main_exe_abs).c_str());
    exe_path = synth_prof.main_exe_abs;
  }
  if (effective_exe != exe) {
    longan::telemetry_set_session_exe(effective_exe);
    guest_exe = guest_cwd_root + effective_exe;
    trt_bridge_set_exe_path(guest_exe.c_str());
    const size_t rel_sl = effective_exe.find_last_of("/\\");
    const std::string guest_cwd =
        (rel_sl == std::string::npos) ? guest_cwd_root
                                      : (guest_cwd_root + effective_exe.substr(0, rel_sl));
    trt_bridge_set_cwd(guest_cwd.c_str());
  }

  std::string steam_args;
  if (!image_mounted) {
    std::ifstream launch_file(game_dir + longan::kSteamLaunchExe);
    std::string launch_exe;
    std::string working_dir;
    if (std::getline(launch_file, launch_exe) &&
        _stricmp(launch_exe.c_str(), effective_exe.c_str()) == 0) {
      std::getline(launch_file, working_dir);
      std::getline(launch_file, steam_args);
      std::string normalized;
      if (working_dir == ".") {
        trt_bridge_set_cwd(guest_cwd_root.c_str());
      } else if (trt_steam_normalize_content_path(working_dir, &normalized)) {
        const DWORD attrs = GetFileAttributesA((game_dir + "\\" + normalized).c_str());
        if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY))
          trt_bridge_set_cwd((guest_cwd_root + normalized).c_str());
      }
    }
  }

  longan::telemetry_set_session_engine(trt_engine_type_name(synth_prof.engine_type));
  char synth_msg[512];
  snprintf(synth_msg, sizeof(synth_msg),
           "host: [ENGINE SYNTHESIZER] %s engine=%s arch=%s gfx=%s audio=%s universal_flags=%u",
           synth_prof.game_name.c_str(),
           trt_engine_type_name(synth_prof.engine_type),
           synth_prof.is_managed ? "Managed (.NET)" : (synth_prof.is_pe32 ? "PE32" : "PE64"),
           trt_graphics_api_name(synth_prof.preferred_gfx),
           trt_audio_middleware_name(synth_prof.preferred_audio),
           synth_prof.universal_flags);
  longan::log_line(synth_msg);
  if (synth_prof.engine_type == TRT_ENGINE_UNIVERSAL) {
    longan::log_line("host: universal engine uses the shared native guest path");
  }
  // Keep explicit title settings first, then the Steam launch command,
  // and use the generated engine defaults when neither specifies arguments.
  if (!has_user_args) {
    std::string launch_args = std::move(steam_args);
    if (launch_args.empty()) {
      for (const auto& arg : synth_prof.cmdline_args) {
        if (!launch_args.empty()) launch_args += ' ';
        launch_args += arg;
      }
    }
    if (!launch_args.empty()) {
      trt_bridge_set_cmd_args(launch_args.c_str());
      longan::log_line(("host: launch arguments: " + launch_args).c_str());
    }
  }
  // Engine-owned screen settings: a title that ignores -ResX/-screen-width still
  // reads its own settings file, and its shipped default is usually the PC
  // 4K/12 GB one that cannot fit the Dev-Mode budget.
  {
    char up[1200] = {};
    if (trt_engine_write_user_settings(&synth_prof, drive_c.c_str(), up, sizeof(up))) {
      std::string ul = std::string("host: [ENGINE SYNTHESIZER] user settings: ") + up;
      longan::log_line(ul.c_str());
    }
  }
  // This is the click-to-play provisioning point: the profile above is
  // translated into registered graphics/audio/middleware bridges. Runtime
  // search paths are installed before preflight and the first import bind.
  char status_synth[256];
  snprintf(status_synth, sizeof(status_synth), "Provisioning: %s (%s / %s)",
           name.c_str(), trt_graphics_api_name(synth_prof.preferred_gfx),
           trt_audio_middleware_name(synth_prof.preferred_audio));
  set_guest_status(status_synth);
  longan::launch_stage_set(longan::launch_stage::building);
  trt_autonomous_provision_runtime(&be, &synth_prof);

  const size_t exe_sl = exe_path.find_last_of("/\\");
  const std::string exe_dir =
      (exe_sl == std::string::npos) ? game_dir : exe_path.substr(0, exe_sl);
  trt_runtime_init(&be, exe_dir.c_str());
  if (image_mounted) {
    trt_runtime_set_content_image_drive(guest_exe.front());
    const size_t img_rel_sl = effective_exe.find_last_of("/\\");
    if (img_rel_sl != std::string::npos)
      trt_runtime_set_content_image_subdir(effective_exe.substr(0, img_rel_sl).c_str());
    if (!disc_exe_dir.empty() && _stricmp(exe_dir.c_str(), disc_exe_dir.c_str()) != 0)
      trt_runtime_set_content_root(disc_exe_dir.c_str());
  } else if (_stricmp(exe_dir.c_str(), game_dir.c_str()) != 0) {
    trt_runtime_set_content_root(game_dir.c_str());
  }
  trt_runtime_set_depot((g_local_state + "\\runtime-depot").c_str(),
      synth_prof.is_pe32 ? TRT_PE_MACHINE_I386 : (synth_prof.is_pe64 ? TRT_PE_MACHINE_X64 : 0));
  longan::prepare_launch_depot(g_local_state, synth_prof);
  trt_resolver* runtime_rs = trt_runtime_resolver();

  // This diagnostic uses the selected image and the registered providers.
  const std::string tdir = titles_dir + "\\.tiramisu";
  CreateDirectoryA(tdir.c_str(), nullptr);
  const int xlated = trt_pc2xb_translate_file(exe_path.c_str(), (tdir + "\\xb").c_str());
  if (xlated >= 0) {
    longan::log_line(("host: [PC->XBOX] inspected " + std::to_string(xlated) +
                      " imports -> " + tdir + "\\xb_imports.json").c_str());
  }

  // Launch preflight: resolve the profile just provisioned against what this
  // host can actually do, so the wall is named once here instead of surfacing
  // 400 log lines later inside the engine. The verdict is written back into
  // .tiramisu/profile.json ("preflight") and summarised in one log line.
  longan::launch_stage_set(longan::launch_stage::wrapping);
  {
    trt_host_caps caps{};
    caps.d3d11_device = trt_gpu_host_device_present();
    caps.d3d12_device = trt_gpu_host_d3d12_present();
    caps.compositor = trt_gpu_host_swapchain_present();
    caps.opengl_renderer = trt_gl_render_hooks_present();
    caps.mono_host = trt_mono_host_present();
    // The console host always has an audio endpoint (WASAPI/XAudio2 are
    // registered before this point); the offline harness passes 0.
    caps.audio_device = 1;
    trt_preflight_report pre{};
    const int blockers = trt_engine_launch_preflight(&synth_prof, &caps, &pre);
    char pl[640];
    if (blockers > 0) {
      snprintf(pl, sizeof(pl), "Preflight: %d blocker(s) - %s", blockers,
               pre.lines.empty() ? "see log" : pre.lines[0].c_str());
    } else {
      snprintf(pl, sizeof(pl), "Preflight: no known blocker (%s / %s)",
               trt_graphics_api_name(synth_prof.preferred_gfx),
               trt_audio_middleware_name(synth_prof.preferred_audio));
    }
    set_guest_status(pl);
  }

  if (!synth_prof.needs_engine_detail.empty() ||
      !synth_prof.needs_runtimes.empty()) {
    std::string rt;
    for (const auto& r : synth_prof.needs_runtimes)
      rt += (rt.empty() ? "" : ", ") + r;
    char nl[768];
    snprintf(nl, sizeof(nl), "Needs-db: %s | runtimes: %s%s",
             synth_prof.needs_engine_detail.empty()
                 ? "(no engine detail)"
                 : synth_prof.needs_engine_detail.c_str(),
             rt.empty() ? "(none)" : rt.c_str(),
             synth_prof.needs_anticheat ? " | anti-cheat: yes" : "");
    longan::log_line(nl);
  }

  bool is_managed = synth_prof.is_managed;
  if (!is_managed) {
    // Fast header-only probe: read the first 64KB to check for CLR COM descriptor
    std::ifstream f(exe_path, std::ios::binary);
    if (f) {
      u8 hdr_buf[65536] = {};
      f.read(reinterpret_cast<char*>(hdr_buf), sizeof(hdr_buf));
      const size_t got = static_cast<size_t>(f.gcount());
      if (got >= 64 && trt_pe_is_managed(hdr_buf, got)) {
        is_managed = true;
        longan::telemetry_set_session_engine("Managed (.NET / Mono Host)");
      }
    }
  }

  if (is_managed) {
    longan::log_line("trt: managed exe detected, routing to Mono");
    std::vector<std::string> mono_mod_dirs;
    std::string mono_preloader;
    std::string mono_exe = exe_path;
    if (armed_mods > 0) {
      longan::mod_mgr_collect_mono_config(g_local_state, game_dir, name,
                                          guest_exe, exe_path, &mono_mod_dirs,
                                          &mono_preloader, &mono_exe);
    }
    std::vector<const char*> mono_mod_ptrs;
    mono_mod_ptrs.reserve(mono_mod_dirs.size());
    for (const auto& md : mono_mod_dirs) mono_mod_ptrs.push_back(md.c_str());

    trt_mono_config mcfg = {};
    mcfg.exe_path = mono_exe.c_str();
    mcfg.mod_dirs = mono_mod_ptrs.empty() ? nullptr : mono_mod_ptrs.data();
    mcfg.mod_dir_count = static_cast<int>(mono_mod_ptrs.size());
    mcfg.preloader_assembly = mono_preloader.empty() ? nullptr : mono_preloader.c_str();
    mcfg.log = [](const char* l) { longan::log_line(l); };
    // Console managed games use the Tiramisu FNA backend (host
    // CoreWindow + host input), never SDL.
    mcfg.fna_platform = "tiramisu";
    // FNA3D device handoff (Celeste hang fix): the Tiramisu backend
    // never calls FNA3D_PrepareWindowAttributes, so selectedDriver
    // stays -1 and FNA3D_CreateDevice returns NULL (silent no-render
    // spin). Attach the host D3D device + install FNA3D log hooks,
    // THEN select the driver. Both TOGETHER: PrepareWindowAttributes
    // without the attach takes the stock D3D11 path (garbage-HWND
    // swapchain -> AV).
    trt_trace("TRACE fna3d attach enter");
    {
      int arc = trt_fna3d_attach_from_hooks(
          [](const char* l) { longan::log_line(l); });
      char ab[128];
      snprintf(ab, sizeof(ab), "TRACE fna3d attach rc=%d attached=%d",
               arc, trt_fna3d_is_attached());
      trt_trace(ab);
      if (!trt_fna3d_is_attached()) {
        // FATAL guard: a failed attach must stop the launch here. Without
        // it, PrepareWindowAttributes takes the stock D3D11 probe path
        // (which succeeds on UWP) and CreateDevice builds a swapchain
        // against a garbage window handle -> NULL deref AV.
        longan::log_line("trt: FATAL fna3d attach failed - refusing stock D3D11 path");
        r.map_rc = TRT_ERR_FNA3D;
        strncpy(r.detail, trt_fna3d_last_error(), sizeof(r.detail) - 1);
        return r;
      }
    }
    trt_trace("TRACE PrepareWindowAttributes enter");
    FNA3D_PrepareWindowAttributes();
    trt_trace("TRACE PrepareWindowAttributes ok");
    checkpoint_phase(longan::launch_phase::managed_runtime);
    longan::launch_stage_set(longan::launch_stage::starting);
    r.map_rc = trt_mono_run(&mcfg, nullptr, 0, nullptr);
    if (r.map_rc != TRT_OK) {
      strncpy(r.detail, trt_mono_last_error(), sizeof(r.detail) - 1);
    }
    return r;
  }

  trt_image* img = nullptr;
  checkpoint_phase(longan::launch_phase::native_mapping);
  snprintf(line, sizeof(line), "trt: opening executable %s", exe_path.c_str());
  longan::log_line(line);
  {
    std::ifstream f(exe_path, std::ios::binary | std::ios::ate);
    if (!f) {
      r.map_rc = TRT_ERR_BAD_ARGS;
      snprintf(r.detail, sizeof(r.detail), "cannot open %s", exe_path.c_str());
      return r;
    }
    const std::streamoff size = f.tellg();
    if (size <= 0 || !f.seekg(0)) {
      r.map_rc = TRT_ERR_BAD_ARGS;
      snprintf(r.detail, sizeof(r.detail), "cannot size guest executable");
      return r;
    }

    std::vector<u8> buf;
    try {
      buf.resize(static_cast<size_t>(size));
    } catch (const std::bad_alloc&) {
      r.map_rc = TRT_ERR_ALLOC;
      snprintf(r.detail, sizeof(r.detail), "insufficient memory to load guest executable");
      return r;
    }
    if (!f.read(reinterpret_cast<char*>(buf.data()), size)) {
      r.map_rc = TRT_ERR_BAD_ARGS;
      snprintf(r.detail, sizeof(r.detail), "cannot read guest executable");
      return r;
    }

    snprintf(line, sizeof(line), "trt: launching %s (%zu bytes)", exe_path.c_str(),
             buf.size());
    longan::log_line(line);
#ifdef _WIN32
    struct map_args_t {
      decltype(&be) be;
      decltype(runtime_rs) rs;
      const u8* data;
      size_t size;
      decltype(&img) out;
      int rc;
    } ma{&be, runtime_rs, buf.data(), buf.size(), &img, TRT_ERR_BAD_PE};
    u32 map_seh_code = 0;
    uintptr_t map_seh_addr = 0;
    if (!launch_seh_call(
            [](void* p) {
              auto* m = static_cast<map_args_t*>(p);
              m->rc = trt_map_pe(m->be, m->rs, m->data, m->size, m->out);
            },
            &ma, &map_seh_code, &map_seh_addr)) {
      char errline[192];
      snprintf(errline, sizeof(errline),
               "host: trt_map_pe raised host SEH 0x%08x at 0x%llx",
               map_seh_code, (unsigned long long)map_seh_addr);
      longan::log_line(errline);
      note_fault_frames(map_seh_code, g_launch_fault_frames,
                        g_launch_fault_frame_count);
      char map_fault_mod[128]{};
      describe_fault_pc_parts(map_seh_addr, map_fault_mod, sizeof(map_fault_mod),
                              nullptr, 0, nullptr, 0);
      const bool map_is_guest =
          strncmp(map_fault_mod, "[GUEST]", 7) == 0 ||
          strncmp(map_fault_mod, "[JIT]", 5) == 0;
      checkpoint_outcome(map_is_guest ? longan::launch_outcome::guest_fault
                                      : longan::launch_outcome::host_fault,
                         map_seh_code, map_seh_addr,
                         static_cast<uint32_t>(GetCurrentThreadId()), "worker",
                         reinterpret_cast<const uint64_t*>(g_launch_fault_frames),
                         g_launch_fault_frame_count);
      // A host SEH during mapping is a fault, not a PE-signature failure.
      // Report it as MAP_SEH with the real code so the user sees the
      // breakpoint/access violation instead of a bogus BAD_PE.
      r.map_rc = trt_map_seh_error(map_seh_code, map_seh_addr, r.detail,
                                   sizeof(r.detail));
    } else {
      r.map_rc = ma.rc;
    }
#else
    r.map_rc = trt_map_pe(&be, runtime_rs, buf.data(), buf.size(), &img);
#endif
  }
  log_guest_memory("after image load");
  if (r.map_rc != TRT_OK) {
    // Preserve a detail already set by the failing stage (e.g. the SEH
    // branch above); only fall back to the generic error string when the
    // stage did not explain itself.
    if (r.detail[0] == '\0') {
      strncpy(r.detail, trt_errstr(r.map_rc), sizeof(r.detail) - 1);
    }
    return r;
  }
  checkpoint_phase(longan::launch_phase::native_sealing);
  r.map_rc = trt_seal_image(&be, img);
  if (r.map_rc != TRT_OK) {
    snprintf(r.detail, sizeof(r.detail), "seal failed: %s", img->last_detail);
    trt_unmap(&be, img);
    return r;
  }
  trt_images_register_main_with_path(img, effective_exe.c_str(), exe_path.c_str());
  if (effective_exe != exe) {
    trt_images_register_alias(img, exe.c_str());
  }
  if (armed_mods > 0) {
    const auto preload_plugins = longan::mod_mgr_collect_preload_dlls(
        g_local_state, game_dir, name, img->is_pe32 != 0);
    for (const auto& plug_path : preload_plugins) {
      const size_t sl = plug_path.find_last_of("/\\");
      const std::string bname =
          (sl == std::string::npos) ? plug_path : plug_path.substr(sl + 1);
      trt_image* plug_img = trt_load_pe(plug_path.c_str(), bname.c_str(), 1);
      char alog[512];
      snprintf(alog, sizeof(alog), "mods: preload %s plugin '%s' -> %s",
               img->is_pe32 ? "PE32" : "PE64", bname.c_str(),
               plug_img ? "LOADED" : "FAILED");
      longan::log_line(alog);
    }
  }
  if (img->is_pe32) {
    // 32-bit PE: run through x86 interpreter instead of native call
    snprintf(line, sizeof(line), "trt: 32-bit PE detected, running via x86 interpreter");
    longan::log_line(line);
    x86_context xctx = {};
    x86_cpu_init(&xctx);
    xctx.log = &uwp_log;
    checkpoint_phase(longan::launch_phase::x86_execution);
#ifdef _WIN32
    struct run_args_t {
      decltype(&xctx) ctx;
      decltype(img->base) base;
      decltype(img->size_of_image) size;
      decltype(img->guest_base) guest_base;
      decltype(img->entry_rva) entry_rva;
      decltype(img) image;
      int rc;
    } ra{&xctx, img->base, img->size_of_image,
         img->guest_base, img->entry_rva, img, X86_EXEC_GUEST_ERROR};
    u32 run_seh_code = 0;
    uintptr_t run_seh_addr = 0;
    int rc = X86_EXEC_GUEST_ERROR;
    if (!launch_seh_call(
            [](void* p) {
              auto* x = static_cast<run_args_t*>(p);
              x->rc = x86_run_pe32(x->ctx, x->base, x->size,
                                   x->guest_base, x->entry_rva,
                                   0x00100000, 0x00100000, x->image);
            },
            &ra, &run_seh_code, &run_seh_addr)) {
      char errline[300];
      const char* last_import = x86_last_import_name();
      snprintf(errline, sizeof(errline),
               "host: x86_run_pe32 raised host SEH 0x%08x at 0x%llx (eip=0x%08x last bridge=%.112s)",
               run_seh_code, (unsigned long long)run_seh_addr, xctx.regs.eip,
               last_import[0] ? last_import : "(none)");
      longan::log_line(errline);
      {
        char ev[96];
        snprintf(ev, sizeof(ev), "fault:x86:eip=0x%08x:bridge=%.40s",
                 xctx.regs.eip, last_import[0] ? last_import : "(none)");
        longan::telemetry_note_event(ev);
      }
      note_fault_frames(run_seh_code, g_launch_fault_frames,
                        g_launch_fault_frame_count);
      char run_fault_mod[128]{};
      describe_fault_pc_parts(run_seh_addr, run_fault_mod, sizeof(run_fault_mod),
                              nullptr, 0, nullptr, 0);
      const bool run_is_guest =
          strncmp(run_fault_mod, "[GUEST]", 7) == 0 ||
          strncmp(run_fault_mod, "[JIT]", 5) == 0;
      checkpoint_outcome(run_is_guest ? longan::launch_outcome::guest_fault
                                      : longan::launch_outcome::host_fault,
                         run_seh_code, run_seh_addr,
                         static_cast<uint32_t>(GetCurrentThreadId()), "worker",
                         reinterpret_cast<const uint64_t*>(g_launch_fault_frames),
                         g_launch_fault_frame_count);
      longan::launch_fault_detail_write(
          g_local_state,
          {run_seh_code, static_cast<uint64_t>(run_seh_addr),
           static_cast<uint32_t>(GetCurrentThreadId())});
      rc = X86_EXEC_GUEST_ERROR;
    } else {
      rc = ra.rc;
    }
#else
    int rc = x86_run_pe32(&xctx, img->base, img->size_of_image,
                          img->guest_base, img->entry_rva, 0x00100000, 0x00100000, img);
#endif
    if (rc != X86_EXEC_OK) {
      r.map_rc = TRT_ERR_PE32_EXECUTION;
      longan::telemetry_note_x86_stop(rc, xctx.regs.eip);
      const char* import = x86_last_import_name();
      if (rc == X86_EXEC_UNHANDLED_TRAP && import[0])
        snprintf(r.detail, sizeof(r.detail), "x86 could not call %.112s (EIP %08X)",
                 import, xctx.regs.eip);
      else
        snprintf(r.detail, sizeof(r.detail), "x86 stopped with status %d at EIP %08X",
                 rc, xctx.regs.eip);
    } else {
      snprintf(r.detail, sizeof(r.detail), "x86 entry finished");
    }
    x86_mem_free(&xctx);
    return r;
  }
#ifdef _WIN32
  for (const auto* d : s_disable_dlls) {
    HMODULE hm = ::GetModuleHandleW(d);
    if (hm) {
      BOOL dis = ::DisableThreadLibraryCalls(hm);
      char dbuf[128];
      snprintf(dbuf, sizeof(dbuf), "host: pre-launch DisableThreadLibraryCalls(%ls) -> %d", d, (int)dis);
      longan::log_line(dbuf);
    }
  }
#endif
  run_guest_trapped(img, r.detail, sizeof(r.detail));
  return r;
}

// ---------------- Steam actions ----------------
void steam_begin() {
  longan::steam_client_begin_qr([]() { g_steam_needs_rescan.store(true); });
}

// ---------------- dashboard: settings rows + screen nav ----------------
// Rows mirror the live host_settings; edited in place, applied+persisted on
// change. Value buffers are the ui_setting value[] arrays themselves (UTF-16,
// what the renderer draws).
const wchar_t* k_input_choices[4] = {L"auto", L"controller", L"kbm",
                                     L"pad2kbm"};
const wchar_t* k_cap_choices[4] = {L"0", L"30", L"60", L"120"};
const wchar_t* k_theme_choices[8] = {
    L"Champagne", L"Azure", L"Crimson", L"Emerald",
    L"Ultraviolet", L"Sunset", L"Sakura", L"Ghost"};
const wchar_t* k_bg_style_choices[8] = {
    L"Waves", L"Gradient", L"Solid", L"Aurora",
    L"Starfield", L"Particles", L"Plasma", L"Neon Grid"};
const wchar_t* k_tfx_mode_choices[4] = {L"auto", L"fsr1", L"integer", L"rcas"};
const wchar_t* k_tfx_fg_choices[3] = {L"off", L"auto", L"on"};
const wchar_t* k_tfx_res_choices[4] = {
    L"720p (1280x720)", L"900p (1600x900)", L"540p (960x540)", L"Native (0x0)"};
const wchar_t* k_record_res_choices[4] = {
    L"Native (0x0)", L"1080p (1920x1080)", L"720p (1280x720)", L"480p (854x480)"};
const wchar_t* k_record_fps_choices[3] = {L"Present", L"30", L"60"};

void sync_settings_rows() {
  const auto s = longan::settings_get_global();
  auto set_bool = [](longan::ui_setting& r, bool v) {
    r.is_bool = true; r.is_choice = false; r.is_int = false;
    r.value[0] = v ? L'1' : L'0'; r.value[1] = 0;
  };
  auto set_cap = [](longan::ui_setting& r, int v) {
    r.is_bool = false; r.is_choice = true; r.is_int = false;
    const wchar_t* best = k_cap_choices[0];
    for (int k = 0; k < 4; ++k)
      if (_wtoi(k_cap_choices[k]) == v) best = k_cap_choices[k];
    wcscpy(r.value, best);
  };
  int i = 0;
  // 0 default input
  wcscpy(g_set_rows[i].label, L"Default input mode");
  g_set_rows[i].is_bool = false; g_set_rows[i].is_choice = true;
  g_set_rows[i].is_int = false;
  int ci = 0;
  for (int k = 0; k < 4; ++k)
    if (wcscmp(k_input_choices[k], u82ws(s.default_input).c_str()) == 0) ci = k;
  wcscpy(g_set_rows[i].value, k_input_choices[ci]);
  g_set_rows[i].value[63] = 0;
  ++i;
  // 1 mouse speed
  wcscpy(g_set_rows[i].label, L"Pad-as-mouse speed (1-100)");
  g_set_rows[i].is_bool = false; g_set_rows[i].is_choice = false;
  g_set_rows[i].is_int = true;
  swprintf(g_set_rows[i].value, 64, L"%d", s.mouse_speed);
  ++i;
  // 2 wheel speed
  wcscpy(g_set_rows[i].label, L"Pad wheel speed (1-100)");
  g_set_rows[i].is_int = true;
  swprintf(g_set_rows[i].value, 64, L"%d", s.wheel_speed);
  ++i;
  // 3 vibration
  wcscpy(g_set_rows[i].label, L"Pad vibration (guest rumble)");
  set_bool(g_set_rows[i], s.pad_vibration);
  ++i;
  // 4 OS personality
  wcscpy(g_set_rows[i].label, L"OS reported to games (major.minor.build)");
  g_set_rows[i].is_bool = false; g_set_rows[i].is_choice = false;
  g_set_rows[i].is_int = false;
  swprintf(g_set_rows[i].value, 64, L"%d.%d.%d", s.os_major, s.os_minor,
           s.os_build);
  ++i;
  // 5 Win11 personality
  wcscpy(g_set_rows[i].label, L"Win11 personality (build 22000+)");
  set_bool(g_set_rows[i], s.win11_personality);
  ++i;
  // 6 write watch
  wcscpy(g_set_rows[i].label, L"Write-watch GC (GetWriteWatch)");
  set_bool(g_set_rows[i], s.write_watch);
  ++i;
  // 7 steam auth
  wcscpy(g_set_rows[i].label, L"Steam QR link (own account)");
  set_bool(g_set_rows[i], s.steam_auth);
  ++i;
  // 8 show QR
  wcscpy(g_set_rows[i].label, L"Show QR / LAN link on TV");
  set_bool(g_set_rows[i], s.show_qr);
  ++i;
  // 9 FPS overlay
  wcscpy(g_set_rows[i].label, L"Show FPS counter");
  set_bool(g_set_rows[i], s.show_fps);
  ++i;
  // 10 sysinfo overlay
  wcscpy(g_set_rows[i].label, L"Show system specs overlay");
  set_bool(g_set_rows[i], s.show_sysinfo);
  ++i;
  // 11 quick menu
  wcscpy(g_set_rows[i].label, L"Shift+Tab quick menu");
  set_bool(g_set_rows[i], s.quick_menu_enabled);
  ++i;
  // 12 vsync
  wcscpy(g_set_rows[i].label, L"VSync");
  set_bool(g_set_rows[i], s.vsync);
  ++i;
  // 13 frame rate cap
  wcscpy(g_set_rows[i].label, L"Frame rate cap (0=off)");
  set_cap(g_set_rows[i], s.frame_rate_cap);
  ++i;
  // 14 memory budget
  wcscpy(g_set_rows[i].label, L"Memory budget MB (guest heap)");
  g_set_rows[i].is_int = true;
  swprintf(g_set_rows[i].value, 64, L"%d", s.memory_budget_mb);
  ++i;
  // 15 input deadzone
  wcscpy(g_set_rows[i].label, L"Controller deadzone % (0-50)");
  g_set_rows[i].is_bool = false; g_set_rows[i].is_choice = false;
  g_set_rows[i].is_int = true;
  swprintf(g_set_rows[i].value, 64, L"%d", s.input_deadzone);
  ++i;
  // 16 audio buffer
  wcscpy(g_set_rows[i].label, L"Audio buffer ms (10-50)");
  g_set_rows[i].is_bool = false; g_set_rows[i].is_choice = false;
  g_set_rows[i].is_int = true;
  swprintf(g_set_rows[i].value, 64, L"%d", s.audio_buffer_ms);
  ++i;
  // 17 shader cache
  wcscpy(g_set_rows[i].label, L"Shader compile cache");
  set_bool(g_set_rows[i], s.shader_cache);
  ++i;
  // 18 resolution scale
  wcscpy(g_set_rows[i].label, L"Resolution scale % (50-200)");
  g_set_rows[i].is_bool = false; g_set_rows[i].is_choice = false;
  g_set_rows[i].is_int = true;
  swprintf(g_set_rows[i].value, 64, L"%d", s.resolution_scale);
  ++i;
  // 19 texture quality
  static const wchar_t* k_tex_choices[4] = {L"Low", L"Medium", L"High", L"Ultra"};
  wcscpy(g_set_rows[i].label, L"Texture quality");
  g_set_rows[i].is_bool = false; g_set_rows[i].is_choice = true;
  g_set_rows[i].is_int = false;
  wcscpy(g_set_rows[i].value, k_tex_choices[std::clamp(s.texture_quality, 0, 3)]);
  ++i;
  // 20 FMOD FSB5 decode
  wcscpy(g_set_rows[i].label, L"FMOD FSB5 audio decode");
  set_bool(g_set_rows[i], s.fsb_decode);
  ++i;
  // 21 Anonymous crash & launch telemetry
  wcscpy(g_set_rows[i].label, L"Anonymous crash & launch reports");
  set_bool(g_set_rows[i], s.crash_report);
  ++i;
  // 22 Color theme
  wcscpy(g_set_rows[i].label, L"Color theme");
  g_set_rows[i].is_bool = false; g_set_rows[i].is_choice = true;
  g_set_rows[i].is_int = false;
  wcscpy(g_set_rows[i].value, k_theme_choices[std::clamp(s.theme_preset, 0, 7)]);
  ++i;
  // 23 Background style
  wcscpy(g_set_rows[i].label, L"Background");
  g_set_rows[i].is_bool = false; g_set_rows[i].is_choice = true;
  g_set_rows[i].is_int = false;
  wcscpy(g_set_rows[i].value, k_bg_style_choices[std::clamp(s.bg_style, 0, 7)]);
  ++i;
  // 24 Background brightness
  wcscpy(g_set_rows[i].label, L"Background brightness (50-100)");
  g_set_rows[i].is_bool = false; g_set_rows[i].is_choice = false;
  g_set_rows[i].is_int = true;
  swprintf(g_set_rows[i].value, 64, L"%d", s.bg_brightness);
  ++i;
  // 25 Background animation
  wcscpy(g_set_rows[i].label, L"Background animation");
  set_bool(g_set_rows[i], s.bg_motion);
  ++i;
  wcscpy(g_set_rows[i].label, L"Animations");
  wcscpy(g_set_rows[i].value, L"Open");
  g_set_rows[i].is_choice = true;
  ++i;
  // 27 Check for updates
  wcscpy(g_set_rows[i].label, L"Check for updates");
  set_bool(g_set_rows[i], s.check_for_updates);
  ++i;
  wcscpy(g_set_rows[i].label, L"Play startup animation");
  set_bool(g_set_rows[i], s.startup_animation);
  ++i;
  // 29 TFX upscaling toggle
  wcscpy(g_set_rows[i].label, L"TFX Upscaling (FSR 1)");
  set_bool(g_set_rows[i], s.tfx_upscale);
  ++i;
  // 30 TFX mode
  wcscpy(g_set_rows[i].label, L"TFX Upscale mode");
  g_set_rows[i].is_bool = false; g_set_rows[i].is_choice = true;
  g_set_rows[i].is_int = false;
  {
    int mi = 0;
    for (int k = 0; k < 4; ++k)
      if (wcscmp(k_tfx_mode_choices[k], u82ws(s.tfx_mode).c_str()) == 0) mi = k;
    wcscpy(g_set_rows[i].value, k_tfx_mode_choices[mi]);
  }
  ++i;
  // 31 TFX internal resolution
  wcscpy(g_set_rows[i].label, L"TFX internal resolution");
  g_set_rows[i].is_bool = false; g_set_rows[i].is_choice = true;
  g_set_rows[i].is_int = false;
  if (s.tfx_internal_width == 0 || s.tfx_internal_height == 0) {
    wcscpy(g_set_rows[i].value, k_tfx_res_choices[3]);
  } else if (s.tfx_internal_width == 1600 && s.tfx_internal_height == 900) {
    wcscpy(g_set_rows[i].value, k_tfx_res_choices[1]);
  } else if (s.tfx_internal_width == 960 && s.tfx_internal_height == 540) {
    wcscpy(g_set_rows[i].value, k_tfx_res_choices[2]);
  } else if (s.tfx_internal_width == 1280 && s.tfx_internal_height == 720) {
    wcscpy(g_set_rows[i].value, k_tfx_res_choices[0]);
  } else {
    swprintf(g_set_rows[i].value, 64, L"%dx%d", s.tfx_internal_width, s.tfx_internal_height);
  }
  ++i;
  // 32 TFX RCAS sharpness
  wcscpy(g_set_rows[i].label, L"TFX RCAS sharpness (0-100)");
  g_set_rows[i].is_bool = false; g_set_rows[i].is_choice = false;
  g_set_rows[i].is_int = true;
  swprintf(g_set_rows[i].value, 64, L"%d", s.tfx_sharpness);
  ++i;
  // 33 TFX Frame Generation
  wcscpy(g_set_rows[i].label, L"TFX Frame Generation");
  g_set_rows[i].is_bool = false; g_set_rows[i].is_choice = true;
  g_set_rows[i].is_int = false;
  {
    int fi = 0;
    for (int k = 0; k < 3; ++k)
      if (wcscmp(k_tfx_fg_choices[k], u82ws(s.tfx_frame_gen).c_str()) == 0) fi = k;
    wcscpy(g_set_rows[i].value, k_tfx_fg_choices[fi]);
  }
  ++i;
  // 34 Live stream (issue #16, video only)
  wcscpy(g_set_rows[i].label, L"Live stream (LAN video)");
  set_bool(g_set_rows[i], s.record_enabled);
  ++i;
  // 35 Stream resolution
  wcscpy(g_set_rows[i].label, L"Stream resolution");
  g_set_rows[i].is_bool = false; g_set_rows[i].is_choice = true;
  g_set_rows[i].is_int = false;
  if (s.record_width == 0 || s.record_height == 0) {
    wcscpy(g_set_rows[i].value, k_record_res_choices[0]);
  } else if (s.record_width == 1920 && s.record_height == 1080) {
    wcscpy(g_set_rows[i].value, k_record_res_choices[1]);
  } else if (s.record_width == 1280 && s.record_height == 720) {
    wcscpy(g_set_rows[i].value, k_record_res_choices[2]);
  } else if (s.record_width == 854 && s.record_height == 480) {
    wcscpy(g_set_rows[i].value, k_record_res_choices[3]);
  } else {
    swprintf(g_set_rows[i].value, 64, L"%dx%d", s.record_width, s.record_height);
  }
  ++i;
  // 36 Stream bitrate, shown in Mbps (settings store bps)
  wcscpy(g_set_rows[i].label, L"Stream bitrate Mbps (1-50)");
  g_set_rows[i].is_bool = false; g_set_rows[i].is_choice = false;
  g_set_rows[i].is_int = true;
  swprintf(g_set_rows[i].value, 64, L"%d",
           (s.record_bitrate_bps + 500000) / 1000000);
  ++i;
  // 37 Stream frame rate
  wcscpy(g_set_rows[i].label, L"Stream frame rate");
  g_set_rows[i].is_bool = false; g_set_rows[i].is_choice = true;
  g_set_rows[i].is_int = false;
  {
    const wchar_t* label = k_record_fps_choices[0];
    if (s.record_fps == 30) label = k_record_fps_choices[1];
    else if (s.record_fps == 60) label = k_record_fps_choices[2];
    wcscpy(g_set_rows[i].value, label);
  }
  ++i;
  g_set_rows[longan::k_feedback_setting_row] = {};
  wcscpy(g_set_rows[i].label, L"Send feedback");
  wcscpy(g_set_rows[i].value, L"Open");
  ++i;
  g_set_count = i;
}

// Apply the current row buffers back into host_settings and persist.
void apply_settings_rows() {
  longan::host_settings s = longan::settings_get_global();
  for (int i = 0; i < g_set_count; ++i) {
    const longan::ui_setting& r = g_set_rows[i];
    if (i == 0) {
      for (int k = 0; k < 4; ++k)
        if (wcscmp(r.value, k_input_choices[k]) == 0) {
          char buf[16];
          size_t n = 0;
          for (const wchar_t* p = k_input_choices[k]; *p && n < 15; ++p)
            buf[n++] = (char)*p;
          buf[n] = 0;
          s.default_input = buf;
        }
    } else if (i == 1) s.mouse_speed = _wtoi(r.value);
    else if (i == 2) s.wheel_speed = _wtoi(r.value);
    else if (i == 3) s.pad_vibration = (wcscmp(r.value, L"1") == 0);
    else if (i == 4) swscanf(r.value, L"%d.%d.%d", &s.os_major, &s.os_minor,
                             &s.os_build);
    else if (i == 5) s.win11_personality = (wcscmp(r.value, L"1") == 0);
    else if (i == 6) s.write_watch = (wcscmp(r.value, L"1") == 0);
    else if (i == 7) s.steam_auth = (wcscmp(r.value, L"1") == 0);
    else if (i == 8) s.show_qr = (wcscmp(r.value, L"1") == 0);
    else if (i == 9) s.show_fps = (wcscmp(r.value, L"1") == 0);
    else if (i == 10) s.show_sysinfo = (wcscmp(r.value, L"1") == 0);
    else if (i == 11) s.quick_menu_enabled = (wcscmp(r.value, L"1") == 0);
    else if (i == 12) s.vsync = (wcscmp(r.value, L"1") == 0);
    else if (i == 13) s.frame_rate_cap = _wtoi(r.value);
    else if (i == 14) s.memory_budget_mb = _wtoi(r.value);
    else if (i == 15) s.input_deadzone = _wtoi(r.value);
    else if (i == 16) s.audio_buffer_ms = _wtoi(r.value);
    else if (i == 17) s.shader_cache = (wcscmp(r.value, L"1") == 0);
    else if (i == 18) s.resolution_scale = _wtoi(r.value);
    else if (i == 19) {
      if (wcscmp(r.value, L"Low") == 0) s.texture_quality = 0;
      else if (wcscmp(r.value, L"Medium") == 0) s.texture_quality = 1;
      else if (wcscmp(r.value, L"Ultra") == 0) s.texture_quality = 3;
      else s.texture_quality = 2;
    } else if (i == 20) s.fsb_decode = (wcscmp(r.value, L"1") == 0);
    else if (i == 21) s.crash_report = (wcscmp(r.value, L"1") == 0);
    else if (i == 22) {
      for (int k = 0; k < 8; ++k)
        if (wcscmp(r.value, k_theme_choices[k]) == 0) { s.theme_preset = k; break; }
    } else if (i == 23) {
      for (int k = 0; k < 8; ++k)
        if (wcscmp(r.value, k_bg_style_choices[k]) == 0) { s.bg_style = k; break; }
    } else if (i == 24) {
      s.bg_brightness = _wtoi(r.value);
    } else if (i == 25) {
      s.bg_motion = (wcscmp(r.value, L"1") == 0);
    } else if (i == 27) {
      s.check_for_updates = (wcscmp(r.value, L"1") == 0);
    } else if (i == 28) {
      s.startup_animation = (wcscmp(r.value, L"1") == 0);
    } else if (i == 29) {
      s.tfx_upscale = (wcscmp(r.value, L"1") == 0);
    } else if (i == 30) {
      if (wcscmp(r.value, L"fsr1") == 0) s.tfx_mode = "fsr1";
      else if (wcscmp(r.value, L"integer") == 0) s.tfx_mode = "integer";
      else if (wcscmp(r.value, L"rcas") == 0) s.tfx_mode = "rcas";
      else s.tfx_mode = "auto";
    } else if (i == 31) {
      if (wcscmp(r.value, k_tfx_res_choices[0]) == 0) { s.tfx_internal_width = 1280; s.tfx_internal_height = 720; }
      else if (wcscmp(r.value, k_tfx_res_choices[1]) == 0) { s.tfx_internal_width = 1600; s.tfx_internal_height = 900; }
      else if (wcscmp(r.value, k_tfx_res_choices[2]) == 0) { s.tfx_internal_width = 960; s.tfx_internal_height = 540; }
      else if (wcscmp(r.value, k_tfx_res_choices[3]) == 0) { s.tfx_internal_width = 0; s.tfx_internal_height = 0; }
    } else if (i == 32) {
      s.tfx_sharpness = _wtoi(r.value);
    } else if (i == 33) {
      if (wcscmp(r.value, L"auto") == 0) s.tfx_frame_gen = "auto";
      else if (wcscmp(r.value, L"on") == 0) s.tfx_frame_gen = "on";
      else s.tfx_frame_gen = "off";
    } else if (i == 34) {
      s.record_enabled = (wcscmp(r.value, L"1") == 0);
    } else if (i == 35) {
      if (wcscmp(r.value, k_record_res_choices[1]) == 0) { s.record_width = 1920; s.record_height = 1080; }
      else if (wcscmp(r.value, k_record_res_choices[2]) == 0) { s.record_width = 1280; s.record_height = 720; }
      else if (wcscmp(r.value, k_record_res_choices[3]) == 0) { s.record_width = 854; s.record_height = 480; }
      else { s.record_width = 0; s.record_height = 0; }
    } else if (i == 36) {
      s.record_bitrate_bps = _wtoi(r.value) * 1000000;
    } else if (i == 37) {
      if (wcscmp(r.value, k_record_fps_choices[1]) == 0) s.record_fps = 30;
      else if (wcscmp(r.value, k_record_fps_choices[2]) == 0) s.record_fps = 60;
      else s.record_fps = 0;
    }
  }
  if (!s.crash_report) longan::telemetry_purge_queue(g_local_state);
  if (!longan::settings_store(s, g_local_state)) {
    sync_settings_rows();
    longan::ui_set_settings(g_set_rows, g_set_count, g_set_selected);
    longan::ui_toast(L"Could not save settings. Check free storage.", 4.0f);
    return;
  }
  apply_bridge_launch_settings();
  sync_settings_rows();
  longan::ui_set_settings(g_set_rows, g_set_count, g_set_selected);
  longan::ui_toast(L"Settings saved", 2.0f);
  longan::log_line("settings: saved from the TV dashboard");
}

void reset_all_settings() {
  longan::host_settings def{};
  def.telemetry_prompt_done = longan::settings_get_global().telemetry_prompt_done;
  if (!longan::settings_store(def, g_local_state)) {
    sync_settings_rows();
    longan::ui_set_settings(g_set_rows, g_set_count, g_set_selected);
    longan::ui_toast(L"Could not save settings. Check free storage.", 4.0f);
    return;
  }
  longan::telemetry_purge_queue(g_local_state);
  apply_bridge_launch_settings();
  sync_settings_rows();
  longan::ui_set_settings(g_set_rows, g_set_count, g_set_selected);
  longan::ui_toast(L"All settings reset to defaults", 2.8f);
  longan::log_line("settings: reset to defaults");
}

void request_settings_reset() {
  static ULONGLONG confirm_until = 0;
  const ULONGLONG now = GetTickCount64();
  if (confirm_until && now <= confirm_until) {
    confirm_until = 0;
    reset_all_settings();
    return;
  }
  confirm_until = now + 5000;
  longan::ui_toast(L"Select Reset Defaults again to confirm", 4.0f);
}


// Cycle/edit the selected row: dir = -1/+1 for LR cycles and int edit,
// toggle for bools. Returns true when something changed.
bool edit_setting_row(int dir) {
  if (g_set_selected < 0 || g_set_selected >= g_set_count) return false;
  if (g_set_selected == 26) {
    longan::motion::editor.open();
    return false;
  }
  longan::ui_setting& r = g_set_rows[g_set_selected];
  if (r.is_bool) {
    r.value[0] = (wcscmp(r.value, L"1") == 0) ? L'0' : L'1';
    r.value[1] = 0;
    return true;
  }
  if (r.is_choice) {
    static const wchar_t* k_tex_choices[4] = {L"Low", L"Medium", L"High", L"Ultra"};
    const wchar_t** list = k_input_choices;
    int count = 4;
    if (g_set_selected == 13) { list = k_cap_choices; count = 4; }
    else if (g_set_selected == 19) { list = k_tex_choices; count = 4; }
    else if (g_set_selected == 22) { list = k_theme_choices; count = 8; }
    else if (g_set_selected == 23) { list = k_bg_style_choices; count = 8; }
    else if (g_set_selected == 30) { list = k_tfx_mode_choices; count = 4; }
    else if (g_set_selected == 31) { list = k_tfx_res_choices; count = 4; }
    else if (g_set_selected == 33) { list = k_tfx_fg_choices; count = 3; }
    else if (g_set_selected == 35) { list = k_record_res_choices; count = 4; }
    else if (g_set_selected == 37) { list = k_record_fps_choices; count = 3; }
    int cur = 0;
    for (int k = 0; k < count; ++k)
      if (wcscmp(r.value, list[k]) == 0) cur = k;
    cur = (cur + dir + count) % count;
    wcscpy(r.value, list[cur]);
    return true;
  }
  if (r.is_int) {
    int step = 2, lo = 1, hi = 100;
    if (g_set_selected == 2) { step = 5; }
    else if (g_set_selected == 14) { step = 128; lo = 1024; hi = 8192; }
    else if (g_set_selected == 15) { step = 5; lo = 0; hi = 50; }
    else if (g_set_selected == 16) { step = 5; lo = 10; hi = 50; }
    else if (g_set_selected == 18) { step = 10; lo = 50; hi = 200; }
    else if (g_set_selected == 24) { step = 5; lo = 50; hi = 100; }
    else if (g_set_selected == 32) { step = 5; lo = 0; hi = 100; }
    else if (g_set_selected == 36) { step = 1; lo = 1; hi = 50; }
    int v = _wtoi(r.value) + dir * step;
    if (v < lo) v = lo;
    if (v > hi) v = hi;
    swprintf(r.value, 64, L"%d", v);
    return true;
  }
  return false;
}

// ---------------- the app ----------------
// BUILTIN provider for tiramisu_host.dll (guest-importable host surface).
// BOTH exports must be here: guest_hello imports LogU32 AND QueryBuild —
// a missing one fails the whole import bind (rc=IMPORT on the console).
static void TRT_GUEST_ABI host_builtin_log_u32(unsigned tag, unsigned value) {
  char line[64];
  snprintf(line, sizeof(line), "guest marker: tag=%u value=%u", tag, value);
  longan::log_line(line);
}
static unsigned TRT_GUEST_ABI host_builtin_query_build(void) {
  return 0x00020000u;  // runtime ABI 0.2 (package manifest 0.2.54.0)
}

#ifdef _WIN32
extern "C" int TRT_STDCALL trt_InitOnceBeginInitialize(u64* init_once, u32 flags,
                                                       int* pending, void** context);
extern "C" int TRT_STDCALL trt_InitOnceComplete(u64* init_once, u32 flags, void* context);
extern "C" int TRT_STDCALL trt_InitOnceExecuteOnce(u64* init_once, void* cb, void* param,
                                                   void** context);
extern "C" void TRT_STDCALL trt_InitOnceInitialize(u64* init_once);

static char s_early_sync_buf[512] = {0};

static bool patch_host_iat(const char* target_dll, const char* func_name, void* hook_fn, void** orig_out = nullptr, bool* vp_res = nullptr) {
  uintptr_t base = (uintptr_t)::GetModuleHandleW(nullptr);
  if (!base) return false;
  auto* dos = (const IMAGE_DOS_HEADER*)base;
  if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
  auto* nt = (const IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
  if (nt->Signature != IMAGE_NT_SIGNATURE) return false;

  const auto& import_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
  if (!import_dir.VirtualAddress || !import_dir.Size) return false;

  auto* desc = (const IMAGE_IMPORT_DESCRIPTOR*)(base + import_dir.VirtualAddress);
  bool patched = false;
  for (; desc->Name; ++desc) {
    const char* dll = (const char*)(base + desc->Name);
    if (target_dll && _stricmp(dll, target_dll) != 0) continue;

    auto* thunk_orig = (const IMAGE_THUNK_DATA*)(base + (desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk));
    auto* thunk_iat = (IMAGE_THUNK_DATA*)(base + desc->FirstThunk);

    for (; thunk_orig->u1.AddressOfData; ++thunk_orig, ++thunk_iat) {
      if (IMAGE_SNAP_BY_ORDINAL(thunk_orig->u1.Ordinal)) continue;
      auto* import_by_name = (const IMAGE_IMPORT_BY_NAME*)(base + thunk_orig->u1.AddressOfData);
      if (strcmp((const char*)import_by_name->Name, func_name) == 0) {
        DWORD old_prot = 0;
        bool vp_ok = (::VirtualProtectFromApp(&thunk_iat->u1.Function, sizeof(void*), PAGE_READWRITE, &old_prot) != 0);
        if (vp_res) *vp_res = vp_ok;
        if (orig_out) *orig_out = (void*)thunk_iat->u1.Function;
        thunk_iat->u1.Function = (uintptr_t)hook_fn;
        if (vp_ok) {
          DWORD dummy = 0;
          ::VirtualProtectFromApp(&thunk_iat->u1.Function, sizeof(void*), old_prot, &dummy);
        }
        patched = true;
      }
    }
  }
  return patched;
}

static void host_apply_early_sync_hardening() {
  static std::atomic<bool> s_done{false};
  if (s_done.exchange(true)) {
    if (s_early_sync_buf[0]) {
      longan::log_line(s_early_sync_buf);
      s_early_sync_buf[0] = '\0';
    }
    return;
  }

  bool vp1 = false, vp2 = false;
  bool b1 = patch_host_iat(nullptr, "InitOnceBeginInitialize", (void*)&trt_InitOnceBeginInitialize, nullptr, &vp1);
  bool b2 = patch_host_iat(nullptr, "InitOnceComplete", (void*)&trt_InitOnceComplete, nullptr, &vp2);
  bool b3 = patch_host_iat(nullptr, "InitOnceExecuteOnce", (void*)&trt_InitOnceExecuteOnce);
  bool b4 = patch_host_iat(nullptr, "InitOnceInitialize", (void*)&trt_InitOnceInitialize);
  snprintf(s_early_sync_buf, sizeof(s_early_sync_buf),
           "host: early synch hardening (InitOnceBegin=%d[vp=%d] Complete=%d[vp=%d] Exec=%d Init=%d)",
           (int)b1, (int)vp1, (int)b2, (int)vp2, (int)b3, (int)b4);
  longan::log_line(s_early_sync_buf);

  // Pre-initialize MSVC STL atomics / condition variable WaitOnAddress subsystem
  std::atomic<uint32_t> dummy_sync{0};
  dummy_sync.notify_all();
  longan::log_line("host: MSVC STL atomic/condition_variable sync primed and completed");

  for (const auto* d : s_disable_dlls) {
    HMODULE hm = ::GetModuleHandleW(d);
    if (hm) {
      BOOL dis = ::DisableThreadLibraryCalls(hm);
      char dbuf[128];
      snprintf(dbuf, sizeof(dbuf), "host: DisableThreadLibraryCalls(%ls) -> %d", d, (int)dis);
      longan::log_line(dbuf);
    }
  }
}
#endif

struct tiramisu_host
    : implements<tiramisu_host, IFrameworkViewSource, IFrameworkView> {
  CoreWindow m_window{nullptr};
  bool m_window_visible = true;
  longan::dashboard_shelf m_dashboard_shelf;
  longan::steam_dashboard m_steam_dashboard;
  // Rescan debounce (item 4): upload-driven rescans arrive in bursts (one
  // per file); the pending rescan fires at most once per 2 s, scoped to
  // the changed game when every pending change is for the same game.
  bool m_rescan_pending = false;
  bool m_rescan_pending_full = false;
  std::string m_rescan_pending_game;

  IFrameworkView CreateView() { return *this; }
  void Initialize(CoreApplicationView const&) {
    longan::log_line("host view: Initialize called");
  }
  void Load(hstring const&) {}
  void Uninitialize() {
    g_shutdown.store(true);
    if (g_guest_thread.joinable()) {
      if (g_guest_running.load()) g_guest_thread.detach();
      else g_guest_thread.join();
    }
    longan::audio_shutdown();
  }

  HRESULT m_graphics_status = E_FAIL;

  HRESULT init_launcher_ui(const longan::swapchain_result& swapchain) {
    if (FAILED(swapchain.device_hr)) return swapchain.device_hr;
    if (FAILED(swapchain.sc_hr)) return swapchain.sc_hr;

    winrt::com_ptr<ID2D1Factory1> d2d_factory;
    const D2D1_FACTORY_OPTIONS options{};
    HRESULT hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED,
                                   __uuidof(ID2D1Factory1), &options, d2d_factory.put_void());
    if (FAILED(hr)) return hr;
    winrt::com_ptr<IDWriteFactory> write_factory;
    hr = DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, __uuidof(IDWriteFactory),
                              reinterpret_cast<IUnknown**>(write_factory.put()));
    if (FAILED(hr)) return hr;

    auto* d3d = static_cast<ID3D11Device1*>(longan::swapchain_d3d());
    if (!d3d) return E_POINTER;
    winrt::com_ptr<IDXGIDevice> dxgi_device;
    hr = d3d->QueryInterface(__uuidof(IDXGIDevice), dxgi_device.put_void());
    if (FAILED(hr)) return hr;
    winrt::com_ptr<ID2D1Device> d2d_device;
    hr = d2d_factory->CreateDevice(dxgi_device.get(), d2d_device.put());
    if (FAILED(hr)) return hr;
    return longan::ui_init(swapchain.width, swapchain.height, d2d_factory.get(),
                           write_factory.get(), d2d_device.get(), longan::swapchain_dxgi());
  }

  void SetWindow(CoreWindow const& window) {
    m_window = window;
    // The FNA backend renders into this CoreWindow: hand its ABI
    // pointer to the native FNA layer (FNA's CreateWindow returns it;
    // the FNA3D D3D11 driver consumes it later).
    trt_fna_set_window_handle((void*)winrt::get_abi(window));
    longan::swapchain_result sc{E_FAIL, E_FAIL, 1280, 720, 0};
    try {
      sc = longan::swapchain_create(window);
      m_graphics_status = init_launcher_ui(sc);
    } catch (const winrt::hresult_error& error) {
      m_graphics_status = error.code();
    }
    char line[256];
    snprintf(line, sizeof(line),
             "graphics startup: device=0x%08lx level=0x%x swapchain=0x%08lx ui=0x%08lx %ux%u",
             (unsigned long)sc.device_hr, sc.feature_level,
             (unsigned long)sc.sc_hr, (unsigned long)m_graphics_status,
             sc.width, sc.height);
    longan::log_line(line);
    if (FAILED(m_graphics_status))
      longan::log_line("graphics startup failed; continuing to the LAN dashboard");

    // Opt into full-screen CoreWindow bounds. Keep the standard Arrow
    // available whenever the launcher is not drawing its own pointer.
    try {
      using namespace winrt::Windows::UI::ViewManagement;
      ApplicationViewScaling::TrySetDisableLayoutScaling(true);
      ApplicationView::GetForCurrentView().SetDesiredBoundsMode(
          ApplicationViewBoundsMode::UseCoreWindow);
    } catch (...) {
    }
    trt_input_display_size(static_cast<int>(sc.width),
                           static_cast<int>(sc.height));
    if (SUCCEEDED(sc.sc_hr)) longan::swapchain_bind_d3d9();
    trt_input_set_cursor_pos(static_cast<int>(sc.width / 2),
                             static_cast<int>(sc.height / 2));

    m_kd = window.KeyDown([](CoreWindow const&, KeyEventArgs const& a) {
      if (g_native_input.keyboard_active() && g_guest_running.load()) return;
      static bool logged = false;
      if (!logged) {
        logged = true;
        longan::log_line("input: physical keyboard event received");
      }
      const auto s = a.KeyStatus();
      g_host_keyboard_seen.store(true);
      if (!s.WasKeyDown) g_controller_active.store(false);
      const u16 vk = disambiguate_modifier_vk((u16)a.VirtualKey(),
                                              (u16)s.ScanCode,
                                              s.IsExtendedKey);
      if (handle_host_cursor_key(vk, (u16)s.ScanCode, s.IsExtendedKey, true)) return;
      trt_input_key_event2(vk, true, (u16)s.ScanCode,
                           s.IsExtendedKey ? 1 : 0, s.WasKeyDown ? 1 : 0);
    });
    m_ku = window.KeyUp([](CoreWindow const&, KeyEventArgs const& a) {
      if (g_native_input.keyboard_active()) return;
      const auto s = a.KeyStatus();
      const u16 vk = disambiguate_modifier_vk((u16)a.VirtualKey(),
                                              (u16)s.ScanCode,
                                              s.IsExtendedKey);
      if (handle_host_cursor_key(vk, (u16)s.ScanCode, s.IsExtendedKey, false)) return;
      trt_input_key_event2(vk, false, (u16)s.ScanCode,
                           s.IsExtendedKey ? 1 : 0, 0);
    });
    m_cr = window.CharacterReceived(
        [](CoreWindow const&, CharacterReceivedEventArgs const& a) {
          if (g_native_input.keyboard_active() || g_interceptor_kbd_active.load()) return;
          trt_input_char_event((u32)a.KeyCode());
        });
    m_pe = window.PointerEntered([](CoreWindow const&, PointerEventArgs const& a) {
      // A pointer event with no backing device (PointerDevices count=0)
      // must be a no-op, never an unhandled WinRT throw: PointerDevice()
      // is null for a device-less point, and calling PointerDeviceType()
      // on it terminates the app.
      try {
        const auto point = a.CurrentPoint();
        const auto device = point.PointerDevice();
        static bool logged = false;
        if (!logged && device) {
          logged = true;
          char line[96];
          std::snprintf(line, sizeof(line), "input: CoreWindow PointerEntered type=%u",
                        static_cast<unsigned>(device.PointerDeviceType()));
          longan::log_line(line);
        }
      } catch (...) {
      }
    });
    m_aka = window.Dispatcher().AcceleratorKeyActivated(
        [](CoreDispatcher const&, AcceleratorKeyEventArgs const& a) {
          const auto t = a.EventType();
          const u16 vk = static_cast<u16>(a.VirtualKey());
          if (vk >= 195 && vk <= 218) return;
          static bool logged = false;
          if (!logged) {
            logged = true;
            char line[96];
            std::snprintf(line, sizeof(line),
                          "input: AcceleratorKeyActivated type=%u vk=0x%x",
                          static_cast<unsigned>(t), vk);
            longan::log_line(line);
          }
        });
    m_pp = window.PointerPressed([](CoreWindow const& sender,
                                    PointerEventArgs const& a) {
      // Device-less pointer press (no hardware pointer): ignore instead
      // of letting a WinRT throw escape the event handler and kill the app.
      try {
        const auto point = a.CurrentPoint();
        feed_core_pointer(sender, point.Position());
        const int btn = host_mouse_btn_for_press(point.Properties().PointerUpdateKind());
        if (btn >= 0) {
          static bool logged = false;
          if (!logged) {
            logged = true;
            longan::log_line("input: physical mouse button received");
          }
          trt_input_mouse_button(btn, true);
        }
      } catch (...) {
      }
    });
    m_pr = window.PointerReleased([this](CoreWindow const& sender,
                                         PointerEventArgs const& a) {
      // Device-less pointer release (no hardware pointer): ignore instead
      // of letting a WinRT throw escape the event handler and kill the app.
      try {
        const auto point = a.CurrentPoint();
        feed_core_pointer(sender, point.Position());
        const int btn = host_mouse_btn_for_release(point.Properties().PointerUpdateKind());
        if (btn >= 0 && trt_input_mouse_button(btn, false) && btn == 0) launcher_click();
      } catch (...) {
      }
    });
    m_pm = window.PointerMoved([](CoreWindow const& sender,
                                  PointerEventArgs const& a) {
      // Device-less pointer motion (no hardware pointer): ignore instead
      // of letting a WinRT throw escape the event handler and kill the app.
      try {
        static bool logged = false;
        if (!logged) {
          logged = true;
          longan::log_line("input: physical pointer motion received");
        }
        const auto point = a.CurrentPoint();
        feed_core_pointer(sender, point.Position());
        if (g_native_input.mouse_active_recent(300)) return;
        const auto properties = point.Properties();
        const bool held[5] = {properties.IsLeftButtonPressed(),
                              properties.IsRightButtonPressed(),
                              properties.IsMiddleButtonPressed(),
                              properties.IsXButton1Pressed(),
                              properties.IsXButton2Pressed()};
        for (unsigned button = 0; button < 5; ++button) {
          if (trt_mouse_button(button) != held[button])
            trt_input_mouse_button(button, held[button]);
        }
        static bool type_logged = false;
        if (!type_logged) {
          type_logged = true;
          const auto device = point.PointerDevice();
          if (device) {
            const auto type = device.PointerDeviceType();
            char line[96];
            std::snprintf(line, sizeof(line),
                          "input: physical pointer motion type=%u",
                          static_cast<unsigned>(type));
            longan::log_line(line);
          }
        }
      } catch (...) {
      }
    });
    m_pw = window.PointerWheelChanged([](CoreWindow const& sender,
                                         PointerEventArgs const& a) {
      // Device-less pointer wheel event (no hardware pointer): ignore
      // instead of letting a WinRT throw escape the event handler.
      try {
        if (g_native_input.wheel_active_recent()) return;
        const auto point = a.CurrentPoint();
        feed_core_pointer(sender, point.Position());
        trt_input_wheel(static_cast<i32>(point.Properties().MouseWheelDelta()));
      } catch (...) {
      }
    });
    m_input_enabled = window.InputEnabled([](CoreWindow const&, InputEnabledEventArgs const& a) {
      longan::log_line(a.InputEnabled() ? "input: CoreWindow input enabled"
                                       : "input: CoreWindow input disabled");
    });
    try {
      m_visibility = window.VisibilityChanged(
          [this](CoreWindow const&, VisibilityChangedEventArgs const& args) {
            m_window_visible = args.Visible();
          });
      m_window_visible = window.Visible();
    } catch (...) {
      longan::log_line("dashboard: CoreWindow visibility unavailable");
    }
    m_focus = window.Activated([](CoreWindow const&, WindowActivatedEventArgs const& a) {
      const bool focused = a.WindowActivationState() != CoreWindowActivationState::Deactivated;
      longan::log_line(focused ? "input: CoreWindow activated" : "input: CoreWindow deactivated");
      g_input_focused = focused;
      if (focused) {
        g_native_input.resume();
      } else {
        g_native_input.suspend();
        trt_input_release_all();
      }
      if (g_guest_running.load()) {
        trt_msg_post(0x001Cu /*WM_ACTIVATEAPP*/, focused ? 1 : 0, 0);
        trt_msg_post(0x0006u /*WM_ACTIVATE*/, focused ? 1 : 0, 0);
        trt_msg_post(focused ? 0x0007u /*WM_SETFOCUS*/ : 0x0008u /*WM_KILLFOCUS*/, 0, 0);
      }
    });

  }

  ULONGLONG m_last_web_pointer_ms = 0;
  ULONGLONG m_last_web_input_ms = 0;
  longan::dashboard_controller_battery m_dashboard_battery;

  void apply_web_controls() {
    const auto events = longan::webxfer_control_events();
    if (!events.empty()) g_controller_active.store(false);
    for (const auto& event : events) {
      if (event.kind != 'r') m_last_web_input_ms = GetTickCount64();
      if (event.kind == 'a' || event.kind == 'm' || event.kind == 'b')
        m_last_web_pointer_ms = GetTickCount64();
      const bool down = event.second != 0;
      switch (event.kind) {
        case 'a': {
          int w, h, x, y;
          trt_display_size(&w, &h);
          trt_mouse_pos(&x, &y);
          trt_input_mouse_delta_raw(event.first * (w - 1) / 1000 - x,
                                    event.second * (h - 1) / 1000 - y);
          break;
        }
        case 'm':
          trt_input_mouse_delta_raw(event.first, event.second);
          break;
        case 'b':
          m_web_buttons[event.first] = down;
          trt_input_mouse_button(event.first, down);
          if (event.first == 0 && !down) launcher_click();
          break;
        case 'k': {
          const auto vk = static_cast<u16>(event.first);
          const u32 scan = trt_MapVirtualKeyW(vk, 4 /*MAPVK_VK_TO_VSC_EX*/);
          const bool repeat = down && m_web_keys[vk];
          m_web_keys[vk] = down;
          static unsigned web_key_trace = 0;
          if (web_key_trace++ < 32) {
            char line[128];
            snprintf(line, sizeof(line), "input: web key vk=%u down=%u scan=%u",
                     (unsigned)vk, down ? 1u : 0u, (unsigned)(scan & 0xff));
            longan::log_line(line);
          }
          if (handle_host_cursor_key(vk, static_cast<u16>(scan & 0xff),
                                     (scan >> 8) != 0, down)) {
            break;
          }
          trt_input_key_event2(vk, down, static_cast<u16>(scan & 0xff),
                               (scan >> 8) != 0, repeat);
          break;
        }
        case 'w':
          trt_input_wheel(event.first);
          break;
        case 't':
          trt_input_char_event(static_cast<u32>(event.first));
          break;
        case 'r':
          g_f8_down.store(false);
          for (auto& k : g_km_keys) k.store(false);
          for (unsigned i = 0; i < 5; ++i) {
            if (m_web_buttons[i]) trt_input_mouse_button(i, false);
            m_web_buttons[i] = false;
          }
          for (u16 vk = 8; vk < 255; ++vk) {
            if (!m_web_keys[vk]) continue;
            const u32 scan = trt_MapVirtualKeyW(vk, 4);
            trt_input_key_event2(vk, false, static_cast<u16>(scan & 0xff),
                                 (scan >> 8) != 0, false);
            m_web_keys[vk] = false;
          }
          break;
      }
    }
  }

  void trigger_steam_item_action(unsigned app_id) {
    if (!app_id) {
      longan::ui_toast(L"Select a Steam title first", 2.5f);
      return;
    }
    const auto items = longan::steam_client_items();
    const auto found = std::find_if(items.begin(), items.end(),
        [app_id](const auto& item) { return item.app_id == app_id; });
    if (found == items.end()) {
      longan::ui_toast(L"Selected Steam title is no longer in the list", 2.5f);
      return;
    }
    const auto& it = *found;
    if (it.downloading || it.queued) {
      if (longan::steam_client_cancel_download(app_id))
        longan::ui_toast(L"Steam download cancellation requested", 2.5f);
      return;
    }
    if (it.installed) {
      const auto install = longan::inspect_steam_install(it.install_dir);
      if (install.app_id != app_id || install.state != longan::steam_install_state::ready) {
        longan::steam_client_rescan_local();
        rescan_games_root_only("steam");
        longan::ui_toast(L"Steam install is incomplete or its executable is missing", 4.0f);
        return;
      }
      const auto matches_install = [&](const game_entry& game) {
        return _stricmp(game.dir.c_str(), it.install_dir.c_str()) == 0;
      };
      auto game = std::find_if(g_games.begin(), g_games.end(), matches_install);
      if (game == g_games.end()) {
        rescan_games_root_only("steam");
        game = std::find_if(g_games.begin(), g_games.end(), matches_install);
      }
      if (game == g_games.end()) {
        rescan_games("steam");
        game = std::find_if(g_games.begin(), g_games.end(), matches_install);
      }
      std::string launch_name = it.title;
      if (game != g_games.end()) {
        launch_name = game->name;
      } else {
        game_entry direct;
        const size_t sl = it.install_dir.find_last_of("\\/");
        direct.name = !it.title.empty() ? it.title
                      : (sl == std::string::npos ? it.install_dir : it.install_dir.substr(sl + 1));
        direct.dir = it.install_dir;
        direct.exe = install.executable;
        direct.exes.push_back(install.executable);
        direct.input_mode = "auto";
        g_games.push_back(std::move(direct));
        ++g_games_revision;
        launch_name = g_games.back().name;
      }
      g_pending_launch = {launch_name, it.install_dir, install.executable};
      // The launch chime is the loader's opening cue (launch_stage.h), fired
      // once when the loader actually opens, so every entry point sounds the same.
      longan::ui_toast(L"Launching " + u82ws(launch_name) + L"…", 3.0f);
    } else if (!it.downloading) {
      if (!longan::steam_client_account().signed_in) {
        longan::ui_toast(L"Sign in with Steam to install this game", 3.0f);
        return;
      }
      if (!longan::steam_client_download_app(
              it.app_id, []() { g_steam_needs_rescan.store(true); }))
        longan::ui_toast(L"Could not queue Steam install", 3.0f);
    }
  }

  void dispatch_steam_click(const longan::ui_click& hit) {
    switch (hit.type) {
      case longan::ui_click_type::steam_action:
        trigger_steam_item_action(
            hit.index > 0 ? static_cast<unsigned>(hit.index)
                          : longan::ui_steam_selected_app());
        break;
      case longan::ui_click_type::steam_qr:
        steam_begin();
        longan::ui_toast(L"Generating Steam Mobile QR code…", 2.5f);
        break;
      case longan::ui_click_type::steam_sign_out:
        longan::steam_client_sign_out();
        longan::ui_toast(L"Signed out of Steam", 2.5f);
        break;
      case longan::ui_click_type::steam_refresh:
        longan::steam_client_refresh_remote(
            []() { g_steam_needs_rescan.store(true); });
        longan::ui_toast(L"Refreshing Steam library…", 2.4f);
        break;
      default:
        break;
    }
  }

  enum class tools_view { root, mods_games, mods_detail };
  tools_view g_tools_view = tools_view::root;
  std::string g_tools_mods_game;

  const game_entry* find_tools_mods_game() const {
    for (const auto& ge : g_games) {
      if (_stricmp(ge.name.c_str(), g_tools_mods_game.c_str()) == 0) return &ge;
    }
    return nullptr;
  }

  void sync_tools_list() {
    if (g_tools_view == tools_view::mods_games) {
      longan::ui_set_tools_title(L"Mods — Select Game");
      std::vector<longan::ui_tool_item> items;
      items.push_back({L"← Back to Tools", L"Return to Console Tools", L"BACK"});
      for (const auto& ge : g_games) {
        longan::mod_game_state mst;
        longan::mod_mgr_load_state(g_local_state, ge.dir, ge.name, &mst);
        std::wstring desc;
        std::wstring badge;
        if (mst.mods.empty()) {
          desc = L"No mods installed";
          badge = L"NONE";
        } else if (!longan::trt_settings_mods_enabled()) {
          desc = L"Global mods disabled in Settings · " +
                 std::to_wstring(mst.mods.size()) + L" installed";
          badge = L"OFF";
        } else if (!mst.mods_enabled ||
                   _stricmp(mst.active_profile.c_str(), "vanilla") == 0) {
          desc = L"Profile: " + u82ws(mst.active_profile) + L" · " +
                 std::to_wstring(mst.mods.size()) + L" installed (paused)";
          badge = L"OFF";
        } else {
          const int en = mst.enabled_count();
          desc = L"Profile: " + u82ws(mst.active_profile) + L" · " +
                 std::to_wstring(en) + L"/" + std::to_wstring(mst.mods.size()) +
                 L" active";
          badge = en > 0 ? L"ON" : L"OFF";
        }
        items.push_back({u82ws(ge.name), desc, badge});
      }
      longan::ui_set_tools(items, longan::ui_tools_selected(), g_tool_result);
      return;
    }
    if (g_tools_view == tools_view::mods_detail) {
      const game_entry* ge = find_tools_mods_game();
      if (!ge) {
        g_tools_view = tools_view::mods_games;
        sync_tools_list();
        return;
      }
      longan::ui_set_tools_title(L"Mods — " + u82ws(ge->name));
      longan::mod_game_state mst;
      longan::mod_mgr_load_state(g_local_state, ge->dir, ge->name, &mst);
      std::vector<longan::ui_tool_item> items;
      items.push_back({L"← Back to Games", L"Choose another game", L"BACK"});
      items.push_back({L"Master Mods Toggle",
                       longan::trt_settings_mods_enabled()
                           ? L"Enable or disable all mods for this game"
                           : L"Global mods_enabled=0 in Settings",
                       mst.mods_enabled ? L"ON" : L"OFF"});
      items.push_back({L"Active Profile",
                       L"Press A to cycle profile (" +
                           std::to_wstring(mst.profiles.size()) + L" available)",
                       u82ws(mst.active_profile)});
      if (mst.mods.empty()) {
        items.push_back({L"No mods installed",
                         L"Drop a .zip or mod folder on the LAN dashboard",
                         L"NONE"});
      } else {
        for (size_t i = 0; i < mst.mods.size(); ++i) {
          const auto& m = mst.mods[i];
          std::wstring desc = u82ws(m.loader_kind) + L" · " +
                              std::to_wstring(m.file_count) + L" files";
          if (m.conflict_count > 0) {
            desc += L" · " + std::to_wstring(m.conflict_count) + L" overlap";
          }
          items.push_back({L"#" + std::to_wstring(i + 1) + L" " + u82ws(m.name),
                           desc, m.enabled ? L"ON" : L"OFF"});
        }
      }
      longan::ui_set_tools(items, longan::ui_tools_selected(), g_tool_result);
      return;
    }

    longan::ui_set_tools_title(L"Console Tools");
    std::vector<longan::ui_tool_item> items = {
        {L"Mods", L"Toggle per-game mods, profiles & master switch", L"OPEN"},
        {L"Rescan Game Library", L"Internal and accessible USB game folders", L"RUN"},
        {L"Refresh Game Cover Art", L"Refresh available cover art", L"RUN"},
        {L"Run Runtime Self-Test", L"Verify PE64 loader & syscall hooks", L"RUN"},
        {L"Gamepad-as-Mouse Mode", L"Right stick moves cursor (R3 / F1)",
         g_mouse_mode ? L"ON" : L"OFF"},
        {L"Keyboard Cursor Mode", L"Arrows/Numpad move cursor (F8)",
         g_kbd_mouse_mode ? L"ON" : L"OFF"},
        {L"Open On-Screen Keyboard", L"Show Xbox virtual keyboard", L"OPEN"},
        {L"Refresh Storage & Health", L"Update disk space & system diagnostics", L"RUN"},
    };
    longan::ui_set_tools(items, longan::ui_tools_selected(), g_tool_result);
  }

  void run_console_tool(int idx) {
    if (g_tools_view == tools_view::mods_games) {
      if (idx == 0) {
        g_tools_view = tools_view::root;
        g_tool_result.clear();
        longan::ui_set_tools({}, 0, g_tool_result);
        sync_tools_list();
        longan::ui_sfx_back();
        return;
      }
      const int gi = idx - 1;
      if (gi >= 0 && gi < static_cast<int>(g_games.size())) {
        g_tools_mods_game = g_games[gi].name;
        g_tools_view = tools_view::mods_detail;
        g_tool_result.clear();
        longan::ui_set_tools({}, 0, g_tool_result);
        sync_tools_list();
        longan::ui_sfx_confirm();
      }
      return;
    }
    if (g_tools_view == tools_view::mods_detail) {
      const game_entry* ge = find_tools_mods_game();
      if (!ge || idx == 0) {
        g_tools_view = tools_view::mods_games;
        g_tool_result.clear();
        longan::ui_set_tools({}, 0, g_tool_result);
        sync_tools_list();
        longan::ui_sfx_back();
        return;
      }
      longan::mod_game_state mst;
      longan::mod_mgr_load_state(g_local_state, ge->dir, ge->name, &mst);
      if (idx == 1) {
        const bool next_en = !mst.mods_enabled;
        if (longan::mod_mgr_toggle_master(g_local_state, ge->dir, ge->name, next_en)) {
          g_mod_badge_dirty.store(true);
          g_tool_result = next_en ? L"Mods enabled" : L"Mods disabled (vanilla)";
        }
      } else if (idx == 2) {
        if (mst.profiles.empty()) mst.profiles = {"default", "vanilla"};
        int cur = 0;
        for (int i = 0; i < static_cast<int>(mst.profiles.size()); ++i) {
          if (_stricmp(mst.profiles[i].c_str(), mst.active_profile.c_str()) == 0) {
            cur = i;
            break;
          }
        }
        const std::string& next_prof =
            mst.profiles[(cur + 1) % static_cast<int>(mst.profiles.size())];
        if (longan::mod_mgr_set_profile(g_local_state, ge->dir, ge->name, next_prof)) {
          g_mod_badge_dirty.store(true);
          g_tool_result = L"Profile: " + u82ws(next_prof);
        }
      } else {
        const int mi = idx - 3;
        if (mi >= 0 && mi < static_cast<int>(mst.mods.size())) {
          const auto& mod = mst.mods[static_cast<size_t>(mi)];
          const bool next_en = !mod.enabled;
          if (longan::mod_mgr_toggle_mod(g_local_state, ge->dir, ge->name,
                                         mod.name, next_en)) {
            g_mod_badge_dirty.store(true);
            g_tool_result = u82ws(mod.name) + (next_en ? L" -> ON" : L" -> OFF");
          }
        }
      }
      sync_tools_list();
      longan::ui_sfx_confirm();
      if (!g_tool_result.empty()) longan::ui_toast(g_tool_result, 2.5f);
      return;
    }

    switch (idx) {
      case 0:
        g_tools_view = tools_view::mods_games;
        g_tool_result = g_games.empty() ? L"No games installed yet"
                                        : L"Pick a game to manage mods";
        longan::ui_set_tools({}, 0, g_tool_result);
        sync_tools_list();
        longan::ui_sfx_confirm();
        return;
      case 1:
        longan::usb_storage::poll(true);
        rescan_games("manual");
        g_tool_result = L"Rescanned: " + std::to_wstring(g_games.size()) + L" games";
        break;
      case 2:
        longan::cover_art_reset_queue();
        rescan_games("manual");
        g_tool_result = L"Cover art refresh queued for " +
                        std::to_wstring(g_games.size()) + L" games";
        break;
      case 3: {
        const auto gr = run_game("selftest", "guest_hello.exe", package_install_path());
        g_tool_result = L"Self-test: " + u82ws(trt_errstr(gr.map_rc));
        break;
      }
      case 4:
        g_mouse_mode = !g_mouse_mode;
        g_tool_result = g_mouse_mode ? L"Gamepad-as-Mouse ON" : L"Gamepad-as-Mouse OFF";
        break;
      case 5:
        g_kbd_mouse_mode = !g_kbd_mouse_mode;
        refresh_control_hint();
        g_tool_result = g_kbd_mouse_mode ? L"KBM Cursor ON (F8)" : L"KBM Cursor OFF";
        break;
      case 6:
        try {
          winrt::Windows::UI::ViewManagement::InputPane::GetForCurrentView().TryShow();
          g_tool_result = L"On-Screen Keyboard requested";
        } catch (...) {
          g_tool_result = L"On-Screen Keyboard unavailable";
        }
        break;
      case 7:
        refresh_storage_stats();
        run_probes();
        g_tool_result = L"Storage & hardware probes refreshed";
        break;
      default:
        break;
    }
    sync_tools_list();
    longan::ui_sfx_confirm();
    if (!g_tool_result.empty()) longan::ui_toast(g_tool_result, 2.8f);
  }

  void handle_delete_game(int idx) {
    if (idx < 0 || idx >= static_cast<int>(g_games.size())) return;
    if (g_games[idx].is_external) {
      longan::ui_toast(L"USB games are read-only here — use Save to Xbox to install", 2.8f);
      return;
    }
    const ULONGLONG now = GetTickCount64();
    if (g_del_confirm_idx == idx && (now - g_del_confirm_ms) < 5500ull) {
      const std::string name = g_games[idx].name;
      const std::string dir = g_games[idx].dir;
      const std::string img = g_games[idx].image;
      g_del_confirm_idx = -1;
      g_del_confirm_ms = 0;
      longan::ui_set_delete_confirm(-1);
      bool ok = false;
      const auto can_delete = [&](const std::string& path) {
        for (const auto* root : {&g_games_dir, &g_portal_games_dir}) {
          if (root->empty()) continue;
          const std::string prefix = *root + "\\";
          if (path.size() > prefix.size() &&
              !_strnicmp(path.c_str(), prefix.c_str(), prefix.size())) return true;
        }
        return false;
      };
      if (can_delete(img)) {
        ok = DeleteFileA(img.c_str()) != 0;
      } else if (can_delete(dir)) {
        ok = delete_dir_recursive_host(dir);
      }
      longan::ui_sfx_delete();
      rescan_games("uninstall");
      refresh_storage_stats();
      longan::ui_toast(
          ok ? (L"Uninstalled " + u82ws(name))
             : (L"Could not uninstall " + u82ws(name)),
          3.2f);
    } else {
      g_del_confirm_idx = idx;
      g_del_confirm_ms = now;
      longan::ui_set_delete_confirm(idx);
      longan::ui_sfx_confirm();
      longan::ui_toast(
          L"Click Uninstall again within 5s to delete " + u82ws(g_games[idx].name),
          3.2f);
    }
  }

  void execute_quick_menu_action(int qsel) {
    if (qsel == 0) {
      g_quick_menu_open = false;
      longan::ui_set_quick_menu(false);
    } else if (qsel == 1) {
      longan::steam_client_refresh_remote(
          []() { g_steam_needs_rescan.store(true); });
      longan::ui_toast(L"Refreshing Steam profile & friends…", 2.5f);
    } else if (qsel == 3) {
      g_mouse_mode = !g_mouse_mode;
      longan::ui_toast(g_mouse_mode ? L"Pad-as-Mouse ON" : L"Pad-as-Mouse OFF", 2.2f);
    } else if (qsel == 5) {
      g_quick_menu_open = false;
      longan::ui_set_quick_menu(false);
      request_guest_stop();
    }
  }

  // In-game overlay (F9 / View+Menu / POST /api/overlay). Opening starves
  // the guest's input (trt input.cpp) after releasing anything held, so
  // menu navigation can never leak into the game; closing hands input
  // back. The guest keeps running throughout -- nothing is suspended.
  void overlay_set_open(bool open) {
    if (open) {
      if (!g_guest_running.load() || g_overlay_open) return;
      if (g_quick_menu_open) {
        g_quick_menu_open = false;
        longan::ui_set_quick_menu(false);
      }
      trt_input_release_all();
      trt_input_set_guest_starved(true);
      longan::ui_overlay_set_open(true);
      if (!longan::ui_overlay_is_open()) {
        trt_input_set_guest_starved(false);
        return;
      }
      g_overlay_open = true;
      longan::webxfer_set_overlay_open(true);
      longan::log_line("host: overlay opened");
    } else {
      if (!g_overlay_open) return;
      g_overlay_open = false;
      longan::ui_overlay_set_open(false);
      longan::webxfer_set_overlay_open(false);
      trt_input_set_guest_starved(false);
      longan::log_line("host: overlay closed");
    }
  }

  // A TFX row was activated or adjusted inside the overlay: apply it
  // through the settings API the F6/Shift+F6/F7 hotkeys already use (the
  // live flip and the settings.ini write happen there — no second
  // persistence path) and confirm it with the same toasts.
  //
  // settings.h has no dedicated setter for the internal render size or the
  // RCAS sharpness (verified: only the trt_settings_tfx_* getters and the
  // three cycle/toggle functions exist). Those two rows therefore go
  // through the exact get -> mutate -> settings_store sequence the TV
  // dashboard's apply_settings_rows() uses — the same single writer of
  // settings.ini, not a new API invented here. Nothing is faked: if the
  // store fails, the failure toast shows and the live value stays put
  // (settings_store only commits g_base/g_live after the write succeeds).
  void apply_overlay_tfx_change() {
    const int row = longan::ui_overlay_tfx_row();
    switch (row) {
      case 0: {  // Upscale: the F6 hotkey's path and toast, verbatim
        const bool on = longan::trt_settings_toggle_tfx_upscale();
        if (on) {
          const std::string mode = longan::trt_settings_tfx_mode();
          int w = longan::trt_settings_tfx_internal_width();
          int h = longan::trt_settings_tfx_internal_height();
          if (w <= 0 || h <= 0) trt_display_size(&w, &h);  // 0x0 = native
          longan::ui_toast(L"TFX ON — " + u82ws(mode) + L", " +
                               std::to_wstring(w) + L"x" + std::to_wstring(h),
                           3.0f);
          longan::log_line(("tfx: overlay -> ON (" + mode + ")").c_str());
        } else {
          longan::ui_toast(L"TFX OFF", 3.0f);
          longan::log_line("tfx: overlay -> OFF");
        }
        break;
      }
      case 1: {  // Frame Gen: the F7 hotkey's path and toast, verbatim
        const std::string frame_gen = longan::trt_settings_cycle_tfx_frame_gen();
        longan::ui_toast(L"TFX frame gen: " + u82ws(frame_gen), 3.0f);
        longan::log_line(("tfx: overlay -> frame gen " + frame_gen).c_str());
        break;
      }
      case 2: {  // Mode: the Shift+F6 hotkey's path and toast, verbatim
        const std::string mode = longan::trt_settings_cycle_tfx_mode();
        longan::ui_toast(L"TFX mode: " + u82ws(mode), 3.0f);
        longan::log_line(("tfx: overlay -> mode " + mode).c_str());
        break;
      }
      case 3: {  // Internal Res: get -> mutate -> settings_store (see above)
        const longan::overlay_tfx_values v = longan::ui_overlay_tfx_values();
        longan::host_settings s = longan::settings_get_global();
        s.tfx_internal_width = v.internal_w;
        s.tfx_internal_height = v.internal_h;
        // Same empty-dir guard the hotkey path has (persist_global_settings):
        // an unset LocalState must never turn the write into "\settings.ini".
        if (g_local_state.empty() ||
            !longan::settings_store(s, g_local_state)) {
          longan::ui_toast(L"Could not save settings. Check free storage.", 4.0f);
          longan::log_line("tfx: overlay could not persist the internal res");
          break;
        }
        longan::ui_toast(L"TFX internal res: " + std::to_wstring(v.internal_w) +
                             L"x" + std::to_wstring(v.internal_h),
                         3.0f);
        longan::log_line(("tfx: overlay -> internal res " +
                          std::to_string(v.internal_w) + "x" +
                          std::to_string(v.internal_h))
                             .c_str());
        break;
      }
      case 4: {  // Sharpness: same path as internal res
        const longan::overlay_tfx_values v = longan::ui_overlay_tfx_values();
        longan::host_settings s = longan::settings_get_global();
        s.tfx_sharpness = v.sharpness;
        if (g_local_state.empty() ||
            !longan::settings_store(s, g_local_state)) {
          longan::ui_toast(L"Could not save settings. Check free storage.", 4.0f);
          longan::log_line("tfx: overlay could not persist the sharpness");
          break;
        }
        longan::ui_toast(L"TFX sharpness: " +
                             std::to_wstring(v.sharpness),
                         3.0f);
        longan::log_line(
            ("tfx: overlay -> sharpness " + std::to_string(v.sharpness))
                .c_str());
        break;
      }
      default:
        break;
    }
  }

  void execute_overlay_action(longan::overlay_action act) {
    using longan::overlay_action;
    switch (act) {
      case overlay_action::resume:
        overlay_set_open(false);
        break;
      case overlay_action::go_home:
        overlay_set_open(false);
        longan::ui_set_screen(longan::UI_SHELF);
        request_guest_stop();
        break;
      case overlay_action::launch_game: {
        const std::string name = longan::ui_overlay_selected_game_key();
        overlay_set_open(false);
        if (!name.empty()) {
          // The existing launch funnel: the dispatch below consumes
          // g_pending_launch once the current guest has exited.
          g_pending_launch = {name, {}, {}};
          // Feedback now, not when the pending request is consumed: with a
          // guest still up the handoff waits for it to stop.
          longan::launch_stage_begin();
          longan::ui_launch_loader_show(u82ws(name), name);
          request_guest_stop();
        }
        break;
      }
      case overlay_action::tfx_changed:
        // The overlay stays open: the player is mid-configuration and the
        // guest stays input-starved, so nothing here can reach the game.
        apply_overlay_tfx_change();
        break;
      default:
        break;
    }
  }

  // ---- persistent failed-launch card -------------------------------------
  // The toast reports a failure for 3.6 s; this record is what the card on
  // Home/Library shows afterwards, and the file on disk is what lets a
  // launch that took the whole app down explain itself on the next boot.
  longan::launch_failure g_last_failure;
  // The failed record on disk when the current launch started. Starting a
  // launch overwrites that record with "running", so the support decision
  // needs the previous failure saved aside first (see note_launch_started).
  longan::launch_failure g_prev_failure;
  // The clean record on disk when the current launch started, same
  // save-aside as g_prev_failure: starting a launch overwrites it with
  // "running", so the support decision needs the previous clean run
  // saved aside first (see note_launch_started).
  longan::launch_failure g_prev_clean_failure;

  // Evidence for the crash support status, from real data only. The
  // preflight (may_not_boot / should_boot) and the missing-import blockers
  // come from the game's own profile.json; same-fault-before comes from
  // the failure record that was on disk when this launch started
  // (g_prev_failure). ran_clean_before comes from the clean record that
  // was on disk when this launch started (g_prev_clean_failure), or
  // from a direct load when the record was never overwritten (below).
  longan::launch_support_evidence support_evidence_for(const std::string& game,
                                                       uint32_t code) {
    longan::launch_support_evidence ev;
    for (const auto& gm : g_games) {
      if (_stricmp(gm.name.c_str(), game.c_str()) != 0) continue;
      longan::launch_verdict verdict;
      if (longan::launch_verdict_read(gm.dir, &verdict)) {
        ev.preflight = verdict.state;
        if (verdict.blockers &
            (TRT_PRE_UNMET_NEEDS | TRT_PRE_STUB_MODULES | TRT_PRE_PAYLOAD_MISSING))
          ev.missing_import = true;
      }
      break;
    }
    // Exit codes are application-defined. Only preflight can establish a missing dependency here.
    ev.same_fault_before =
        !g_prev_failure.game.empty() &&
        _stricmp(g_prev_failure.game.c_str(), game.c_str()) == 0 &&
        g_prev_failure.code == code;
    // A previous launch of this same game that reached the screen counts
    // as a clean run. The record on disk is usually this launch's
    // "running" by now (note_launch_started overwrote it), so check the
    // clean record saved aside at launch start too; the direct load
    // covers the crash-report opt-out path, where note_launch_started
    // never overwrites the record.
    ev.ran_clean_before = longan::launch_has_clean_record(g_local_state, game);
    if (!g_prev_clean_failure.game.empty() &&
        _stricmp(g_prev_clean_failure.game.c_str(), game.c_str()) == 0)
      ev.ran_clean_before = true;
    return ev;
  }

  void remember_launch_failure(const std::string& game, const std::string& detail,
                               uint32_t code, bool host_fault) {
    g_last_failure = {};
    g_last_failure.game = game;
    g_last_failure.detail = detail;
    g_last_failure.code = code;
    g_last_failure.host_fault = host_fault;
    // The support status, decided from real evidence and stored with the
    // record so the card shows it after a reboot too.
    const longan::launch_support_evidence ev = support_evidence_for(game, code);
    g_last_failure.support = longan::launch_support_decide(ev);
    g_last_failure.support_why = longan::launch_support_line(g_last_failure.support, ev);
    if (!longan::trt_settings_crash_report()) {
      // No privacy opt-in means nothing about this launch goes to disk; the
      // card still explains the session that is still in memory.
      longan::ui_launch_failure_show(game, detail, code, host_fault,
                                     g_last_failure.support_why);
      return;
    }
    longan::launch_failure_store(g_local_state, longan::launch_failure_state::failed,
                                 g_last_failure);
    longan::ui_launch_failure_show(game, detail, code, host_fault,
                                   g_last_failure.support_why);
  }

  void note_launch_started(const std::string& game) {
    longan::ui_launch_failure_clear();  // the next launch replaces the card
    // Save the failure this launch replaces before the "running" store
    // below overwrites it; the support decision reads it back.
    {
      longan::launch_failure_state prev_state = longan::launch_failure_state::none;
      longan::launch_failure prev;
      if (longan::launch_failure_load(g_local_state, &prev_state, &prev) &&
          prev_state == longan::launch_failure_state::failed)
        g_prev_failure = prev;
      else
        g_prev_failure = {};
      // Same save-aside for a clean end: the "running" store below would
      // otherwise erase the only proof this game booted clean before.
      if (prev_state == longan::launch_failure_state::clean)
        g_prev_clean_failure = prev;
      else
        g_prev_clean_failure = {};
    }
    g_last_failure = {};
    g_last_failure.game = game;
    if (!longan::trt_settings_crash_report()) return;
    longan::launch_failure_store(g_local_state, longan::launch_failure_state::running,
                                 g_last_failure);
  }

  // A launch that never concluded took the host down with it: the record on
  // disk still says "running" and that is a host fault by definition.
  void restore_launch_failure_card() {
    longan::launch_failure_state state = longan::launch_failure_state::none;
    longan::launch_failure failure;
    if (!longan::launch_failure_load(g_local_state, &state, &failure)) return;
    if (state == longan::launch_failure_state::running) {
      failure.host_fault = true;
      // The host died with the game: decide the support status now, from
      // the same evidence remember_launch_failure would have used.
      const longan::launch_support_evidence ev =
          support_evidence_for(failure.game, failure.code);
      failure.support = longan::launch_support_decide(ev);
      failure.support_why = longan::launch_support_line(failure.support, ev);
      if (longan::trt_settings_crash_report())
        longan::launch_failure_store(g_local_state, longan::launch_failure_state::failed,
                                     failure);
      g_last_failure = failure;
      longan::ui_launch_failure_show(failure.game, failure.detail, failure.code, true,
                                     failure.support_why);
      longan::log_line("launch: previous session ended with the host (failure card restored)");
    } else if (state == longan::launch_failure_state::failed) {
      g_last_failure = failure;
      std::string support_why = failure.support_why;
      if (support_why.empty()) {
        // A record written before the support status landed: re-derive
        // it from the evidence we can still gather.
        const longan::launch_support_evidence ev =
            support_evidence_for(failure.game, failure.code);
        const longan::launch_support_status status =
            longan::launch_support_decide(ev);
        support_why = longan::launch_support_line(status, ev);
      }
      longan::ui_launch_failure_show(failure.game, failure.detail, failure.code,
                                     failure.host_fault, support_why);
    }
  }

  // Retry from the card: the same funnel the shelf's Play pill uses.
  void retry_failed_launch() {
    const std::string name = g_last_failure.game;
    if (name.empty()) return;
    // The loader is holding the failed stage; the retry restarts it from the
    // first stage on the next handoff.
    longan::ui_launch_loader_hide();
    longan::launch_stage_reset();
    for (const auto& gm : g_games) {
      if (_stricmp(gm.name.c_str(), name.c_str()) != 0) continue;
      if (gm.is_external && !gm.win32_readable && !gm.usb_id.empty()) {
        longan::usb_storage::start_install_by_id(gm.usb_id, gm.name);
        return;
      }
      break;
    }
    g_pending_launch = {name, {}, {}};
    longan::ui_toast(L"Launching " + u82ws(name) + L"…", 3.0f);
    longan::ui_launch_failure_clear();
  }

  // View log: the newest crash bundle, wrapped for the report reader. With no
  // report on disk the reader still names the code this session produced.
  void open_failure_log() {
    std::vector<std::wstring> lines;
    const std::string path = longan::crash_report_newest(g_local_state);
    std::wstring title = L"Crash report";
    if (path.empty()) {
      title = L"Launch log";
      lines.push_back(L"No crash report has been written on this console yet.");
      lines.push_back(L"");
      lines.push_back(L"Crash reports land in LocalState\\crash when a launch fails");
      lines.push_back(L"with \"Anonymous crash & launch reports\" enabled in Settings.");
      lines.push_back(L"");
      lines.push_back(L"This launch reported:");
      lines.push_back(u82ws(longan::launch_failure_code_line(g_last_failure)));
    } else {
      const size_t sep = path.find_last_of("\\/");
      const std::string leaf = sep == std::string::npos ? path : path.substr(sep + 1);
      title = L"Crash report · " + u82ws(leaf);
      std::string text;
      if (FILE* f = fopen(path.c_str(), "rb")) {
        char buf[4096];
        size_t n;
        while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
          text.append(buf, n);
          if (text.size() >= 256 * 1024) break;  // one report, bounded
        }
        fclose(f);
      }
      // Wrap: the reader draws one monospace line per row.
      constexpr size_t k_cols = 150;
      std::wstring current;
      for (char c : text) {
        if (c == '\r') continue;
        if (c == '\n') {
          lines.push_back(current);
          current.clear();
          continue;
        }
        current.push_back(static_cast<wchar_t>(static_cast<unsigned char>(c)));
        if (current.size() >= k_cols) {
          lines.push_back(current);
          current.clear();
        }
      }
      if (!current.empty()) lines.push_back(current);
      if (lines.empty()) lines.push_back(L"(the report is empty)");
    }
    longan::ui_crash_log_show(std::move(title), std::move(lines));
  }

  void launcher_click() {
    if (longan::boot_anim_is_active()) {
      longan::boot_anim_skip();
      return;
    }
    if (g_guest_running.load() && !g_quick_menu_open) return;
    g_controller_active.store(false);
    int x, y;
    trt_mouse_pos(&x, &y);
    if (longan::motion::session.editing) {
      longan::ui_motion_click(x, y);
      return;
    }
    longan::ui_motion_confirm(x, y);
    const auto hit = longan::ui_hit_test(x, y);
    switch (hit.type) {
      case longan::ui_click_type::quick_menu_item:
        execute_quick_menu_action(hit.index);
        break;
      case longan::ui_click_type::open_home:
        if (g_setup_active && g_setup_done) {
          g_setup_active = false;
          longan::ui_dismiss_first_run();
        }
        g_screen = longan::UI_SHELF;
        longan::ui_set_screen(g_screen);
        break;
      case longan::ui_click_type::tab:
        if (g_setup_active) break;
        g_screen = static_cast<longan::ui_screen>(hit.index);
        longan::ui_set_screen(g_screen);
        if (g_screen == longan::UI_SETTINGS) {
          sync_settings_rows();
          longan::ui_set_settings(g_set_rows, g_set_count, g_set_selected);
        } else if (g_screen == longan::UI_TOOLS) {
          sync_tools_list();
        } else if (g_screen == longan::UI_STEAM) {
          const auto acct = longan::steam_client_account();
          if (!acct.signed_in && !acct.busy && acct.qr_url.empty()) {
            steam_begin();
          }
        }
        break;
      case longan::ui_click_type::open_transfer:
        g_setup_active = false;
        longan::ui_dismiss_first_run();
        g_screen = longan::UI_TOOLS;
        longan::ui_set_screen(g_screen);
        sync_tools_list();
        break;
      case longan::ui_click_type::select_game:
        if (hit.index >= 0 && hit.index < static_cast<int>(g_games.size()))
          g_selected = hit.index;
        break;
      case longan::ui_click_type::play:
        if (hit.index >= 0 && hit.index < static_cast<int>(g_games.size())) {
          const auto& gm = g_games[hit.index];
          if (gm.is_external && !gm.win32_readable && !gm.usb_id.empty()) {
            longan::usb_storage::start_install_by_id(gm.usb_id, gm.name);
          } else {
            g_pending_launch = {gm.name, {}, {}};
            longan::ui_toast(L"Launching " + u82ws(gm.name) + L"…", 3.0f);
          }
        }
        break;
      case longan::ui_click_type::library_filter:
        longan::ui_sfx_move();
        if (hit.index == 1) longan::usb_storage::poll(true);
        break;
      case longan::ui_click_type::rescan_usb:
        longan::usb_storage::poll(true);
        rescan_games("manual");
        longan::ui_sfx_confirm();
        longan::ui_toast(L"Rescanned USB & Library: " + std::to_wstring(g_games.size()) + L" games", 2.5f);
        break;
      case longan::ui_click_type::pick_usb_folder:
        longan::ui_sfx_confirm();
        longan::usb_storage::begin_folder_picker();
        break;
      case longan::ui_click_type::install_usb_game:
        if (hit.index >= 0 && hit.index < static_cast<int>(g_games.size()) &&
            !g_games[hit.index].usb_id.empty()) {
          longan::usb_storage::start_install_by_id(g_games[hit.index].usb_id, g_games[hit.index].name);
        } else {
          longan::ui_library_set_filter(1);
          longan::usb_storage::poll(true);
        }
        break;
      case longan::ui_click_type::select_usb_item:
        longan::ui_sfx_move();
        break;
      case longan::ui_click_type::install_usb_item: {
        int sel = hit.index >= 0 ? hit.index : longan::ui_usb_selected();
        int idx = 0;
        std::string found_id, found_name;
        for (const auto& vol : longan::usb_storage::volumes()) {
          for (const auto& it : vol.items) {
            if (idx++ == sel) { found_id = it.id; found_name = it.name; break; }
          }
          if (!found_id.empty()) break;
        }
        if (!found_id.empty()) {
          longan::usb_storage::start_install_by_id(found_id, found_name);
        } else {
          longan::ui_toast(L"Select a USB game or archive to download", 2.5f);
        }
        break;
      }
      case longan::ui_click_type::cycle_exe:
        longan::ui_sfx_confirm();
        cycle_selected_exe(hit.index, 1);
        break;
      case longan::ui_click_type::cycle_input:
        longan::ui_sfx_confirm();
        cycle_selected_input(hit.index);
        break;
      case longan::ui_click_type::cycle_mods:
        longan::ui_sfx_confirm();
        cycle_selected_mods(hit.index);
        break;
      case longan::ui_click_type::delete_game:
        handle_delete_game(hit.index);
        break;
      case longan::ui_click_type::select_setting:
        if (hit.index >= 0 && hit.index < g_set_count) {
          const bool same = (g_set_selected == hit.index);
          g_set_selected = hit.index;
          if (hit.index == longan::k_feedback_setting_row) {
            longan::ui_feedback_open();
          } else if ((g_set_rows[hit.index].is_bool || same || hit.index == 26) && edit_setting_row(1))
            apply_settings_rows();
          longan::ui_set_settings(g_set_rows, g_set_count, g_set_selected);
        }
        break;
      case longan::ui_click_type::select_settings_section:
        if (hit.index >= 0 && hit.index < g_set_count) {
          g_set_selected = hit.index;
          longan::ui_set_settings(g_set_rows, g_set_count, g_set_selected);
        }
        break;
      case longan::ui_click_type::reset_settings:
        request_settings_reset();
        break;
      case longan::ui_click_type::select_steam:
        break;
      case longan::ui_click_type::steam_action:
      case longan::ui_click_type::steam_qr:
      case longan::ui_click_type::steam_sign_out:
      case longan::ui_click_type::steam_refresh:
        dispatch_steam_click(hit);
        break;
      case longan::ui_click_type::run_tool:
        run_console_tool(hit.index);
        break;
      case longan::ui_click_type::telemetry_opt_in:
        finish_telemetry_prompt(true);
        break;
      case longan::ui_click_type::telemetry_opt_out:
        finish_telemetry_prompt(false);
        break;
      case longan::ui_click_type::update_later:
        finish_update_prompt();
        break;
      case longan::ui_click_type::update_download:
        handle_update_download_click();
        break;
      case longan::ui_click_type::launch_retry:
        retry_failed_launch();
        break;
      case longan::ui_click_type::launch_view_log:
        open_failure_log();
        break;
      case longan::ui_click_type::launch_dismiss:
        longan::ui_launch_failure_dismiss();
        longan::ui_launch_loader_hide();
        longan::launch_stage_reset();
        break;
      case longan::ui_click_type::crash_log_close:
        longan::ui_crash_log_hide();
        break;
      case longan::ui_click_type::none:
        break;
    }
  }

  void boot_all() {
    const std::string install = package_install_path();
    g_package_games_dir = install.empty()
        ? std::string()
        : install + std::string(1, static_cast<char>(92)) + "network-games";
    g_local_state =
        ws2u8(winrt::Windows::Storage::ApplicationData::Current()
                  .LocalFolder()
                  .Path());
    // .320 FIX 108: a UWP app has no console, so the process CRT stdout/
    // stderr handles are invalid and every guest (JVM) log write fails
    // with EBADF(9) ("Could not flush log: stdout"). Point both streams
    // at files inside the pull bucket so the guest's own logging is
    // captured per session and reads succeed.
    {
      const std::string z_write = g_local_state + "\\drive_c\\_z_write";
      CreateDirectoryA((g_local_state + "\\drive_c").c_str(), nullptr);
      CreateDirectoryA(z_write.c_str(), nullptr);
      if (freopen((z_write + "\\host-stdout.log").c_str(), "w", stdout))
        longan::log_line("stdio: host stdout -> drive_c/_z_write/host-stdout.log");
      if (freopen((z_write + "\\host-stderr.log").c_str(), "w", stderr))
        longan::log_line("stdio: host stderr -> drive_c/_z_write/host-stderr.log");
      setvbuf(stdout, nullptr, _IOLBF, 8192);
      setvbuf(stderr, nullptr, _IONBF, 0);
    }
    // Managed (FNA) games save under LocalState.
    trt_fna_set_storage_root(g_local_state.c_str());
    g_local_games_dir = g_local_state + "\\games";
    CreateDirectoryA(g_local_games_dir.c_str(), nullptr);
    // Dev Mode D: drive (issue #21): probe now (settings are not loaded
    // yet, so the install root starts on U: and is resolved to D: after
    // settings_load below when the user has not opted out).
    g_dev_games_dir.clear();
    if (longan::dev_drive_available())
      g_dev_games_dir = longan::dev_drive_games_dir();
    g_games_dir = g_local_games_dir;
    g_portal_games_dir = g_local_state + "\\" + longan::kPortalGamesFolder;
    CreateDirectoryW(u82ws(g_portal_games_dir).c_str(), nullptr);
    CreateDirectoryA((g_local_state + "\\incoming").c_str(), nullptr);
    longan::cover_art_init(g_local_state);
    longan::update_download_init(g_local_state);
    try {
      const std::string pfn =
          ws2u8(winrt::Windows::ApplicationModel::Package::Current()
                    .Id()
                    .FamilyName());
      longan::update_set_edge_edition(pfn.find("MicrosoftEdge") !=
                                      std::string::npos);
    } catch (...) {
    }
    longan::usb_storage::init(g_local_state, g_games_dir, install);
    refresh_storage_stats();
    longan::log_open(install);
    // Settings-side failures (a hotkey change that could not reach
    // settings.ini) land in the session log rather than being dropped: the
    // offline tests link settings.cpp without this logger.
    longan::settings_set_log_sink(&longan::log_line);
    char line[256];
    snprintf(line, sizeof(line), "tiramisu boot: pkg=%s state=%s",
             install.c_str(), g_local_state.c_str());
    longan::log_line(line);

    // 1ms host timer resolution for the session: guest Sleep(1) and frame
    // pacing need it (the Windows default is ~15.6ms).
    ::timeBeginPeriod(1);
    longan::log_line("tiramisu boot: host timer resolution 1ms (timeBeginPeriod)");

#ifdef _WIN32
    host_apply_early_sync_hardening();
#endif

#ifdef _WIN32
    static auto s_host_veh = [](PEXCEPTION_POINTERS ep) -> LONG {
      if (!ep || !ep->ExceptionRecord) return EXCEPTION_CONTINUE_SEARCH;
      const DWORD code = ep->ExceptionRecord->ExceptionCode;

      const int res = trt_dispatch_win32_exception((void*)ep);
      if (res == -1) {
        return EXCEPTION_CONTINUE_EXECUTION;
      }

      if (code == 0x406d1388u) {
        // MS_VC_EXCEPTION: debugger thread naming, not an actual fault
        return EXCEPTION_CONTINUE_SEARCH;
      }

      char buf[384];
      const ULONG_PTR p0 = (ep->ExceptionRecord->NumberParameters > 0) ? ep->ExceptionRecord->ExceptionInformation[0] : 0;
      const ULONG_PTR p1 = (ep->ExceptionRecord->NumberParameters > 1) ? ep->ExceptionRecord->ExceptionInformation[1] : 0;
      const u64 rip = ep->ContextRecord ? ep->ContextRecord->Rip : 0ULL;
      const u64 rsp = ep->ContextRecord ? ep->ContextRecord->Rsp : 0ULL;
      const u64 rax = ep->ContextRecord ? ep->ContextRecord->Rax : 0ULL;
      const u64 rcx = ep->ContextRecord ? ep->ContextRecord->Rcx : 0ULL;
      const u64 rdx = ep->ContextRecord ? ep->ContextRecord->Rdx : 0ULL;
      const u64 rbx = ep->ContextRecord ? ep->ContextRecord->Rbx : 0ULL;
      const u64 rsi = ep->ContextRecord ? ep->ContextRecord->Rsi : 0ULL;
      const u64 rdi = ep->ContextRecord ? ep->ContextRecord->Rdi : 0ULL;
      const u64 r8 = ep->ContextRecord ? ep->ContextRecord->R8 : 0ULL;
      const u64 r9 = ep->ContextRecord ? ep->ContextRecord->R9 : 0ULL;

      const DWORD cur_tid = ::GetCurrentThreadId();
      const u64 r10 = ep->ContextRecord ? ep->ContextRecord->R10 : 0ULL;
      const u64 r11 = ep->ContextRecord ? ep->ContextRecord->R11 : 0ULL;
      const u64 r12 = ep->ContextRecord ? ep->ContextRecord->R12 : 0ULL;
      const u64 r13 = ep->ContextRecord ? ep->ContextRecord->R13 : 0ULL;
      const u64 r14 = ep->ContextRecord ? ep->ContextRecord->R14 : 0ULL;
      const u64 r15 = ep->ContextRecord ? ep->ContextRecord->R15 : 0ULL;
      const u64 rbp = ep->ContextRecord ? ep->ContextRecord->Rbp : 0ULL;

      MEMORY_BASIC_INFORMATION mbi{};
      wchar_t modname[MAX_PATH] = L"(unknown)";
      if (VirtualQuery(ep->ExceptionRecord->ExceptionAddress, &mbi, sizeof(mbi))) {
        GetModuleFileNameW((HMODULE)mbi.AllocationBase, modname, MAX_PATH);
      }
      char mod_u8[MAX_PATH * 2] = "(unknown)";
      WideCharToMultiByte(CP_UTF8, 0, modname, -1, mod_u8, sizeof(mod_u8), nullptr, nullptr);

      char hex_bytes[64] = "";
      const u8* pc_bytes = (const u8*)ep->ExceptionRecord->ExceptionAddress;
      MEMORY_BASIC_INFORMATION rmbi{};
      if (VirtualQuery(pc_bytes, &rmbi, sizeof(rmbi)) && rmbi.State == MEM_COMMIT) {
        snprintf(hex_bytes, sizeof(hex_bytes), "%02x %02x %02x %02x %02x %02x %02x %02x",
                 pc_bytes[0], pc_bytes[1], pc_bytes[2], pc_bytes[3],
                 pc_bytes[4], pc_bytes[5], pc_bytes[6], pc_bytes[7]);
      }

      snprintf(buf, sizeof(buf),
               "FATAL VEH: unhandled exception 0x%08lx in tid=%lu at %p [%s] (%s) (p0=%llx p1=%llx)",
               (unsigned long)code, (unsigned long)cur_tid, ep->ExceptionRecord->ExceptionAddress,
               mod_u8, hex_bytes, (unsigned long long)p0, (unsigned long long)p1);
      longan::log_line(buf);

      snprintf(buf, sizeof(buf),
               "  GPRs: rip=%llx rsp=%llx rbp=%llx rax=%llx rbx=%llx rcx=%llx rdx=%llx rsi=%llx rdi=%llx",
               (unsigned long long)rip, (unsigned long long)rsp, (unsigned long long)rbp,
               (unsigned long long)rax, (unsigned long long)rbx,
               (unsigned long long)rcx, (unsigned long long)rdx,
               (unsigned long long)rsi, (unsigned long long)rdi);
      longan::log_line(buf);

      snprintf(buf, sizeof(buf),
               "  GPRs2: r8=%llx r9=%llx r10=%llx r11=%llx r12=%llx r13=%llx r14=%llx r15=%llx",
               (unsigned long long)r8, (unsigned long long)r9,
               (unsigned long long)r10, (unsigned long long)r11,
               (unsigned long long)r12, (unsigned long long)r13,
               (unsigned long long)r14, (unsigned long long)r15);
      longan::log_line(buf);

      if (code == 0xc0000005u)
        trt_jvm_diag_dump_fault(rip, rax, rbx, rcx, rdx, rbp, r14, r15, nullptr);
      if (code == 0xc0000374u)
        trt_jvm_diag_dump_abort(cur_tid, nullptr);

      if (pc_bytes) {
        char pre_hex[384] = "";
        const u8* pre_pc = pc_bytes - 96;
        MEMORY_BASIC_INFORMATION mbi_pre{};
        if (VirtualQuery(pre_pc, &mbi_pre, sizeof(mbi_pre)) && mbi_pre.State == MEM_COMMIT) {
          for (int b = 0; b < 96; ++b) {
            snprintf(pre_hex + b * 3, sizeof(pre_hex) - b * 3, "%02x ", pre_pc[b]);
          }
          snprintf(buf, sizeof(buf), "  code [pc-96..pc]: %s", pre_hex);
          longan::log_line(buf);
        }
        char post_hex[128] = "";
        if (VirtualQuery(pc_bytes, &mbi_pre, sizeof(mbi_pre)) && mbi_pre.State == MEM_COMMIT) {
          for (int b = 0; b < 32; ++b) {
            snprintf(post_hex + b * 3, sizeof(post_hex) - b * 3, "%02x ", pc_bytes[b]);
          }
          snprintf(buf, sizeof(buf), "  code [pc..pc+32]: %s", post_hex);
          longan::log_line(buf);
        }
      }

      if (rsp) {
        const u64* sp = (const u64*)(uintptr_t)rsp;
        char s_raw[512] = "";
        for (int k = 0; k < 16; ++k) {
          MEMORY_BASIC_INFORMATION smbi{};
          if (!VirtualQuery(&sp[k], &smbi, sizeof(smbi)) || smbi.State != MEM_COMMIT) break;
          snprintf(s_raw + strlen(s_raw), sizeof(s_raw) - strlen(s_raw), "sp[%d]=%016llx ", k, (unsigned long long)sp[k]);
        }
        snprintf(buf, sizeof(buf), "  raw stack: %s", s_raw);
        longan::log_line(buf);

        // Disassemble the immediate caller in driver / external DLL
        for (int k = 0; k < 8; ++k) {
          MEMORY_BASIC_INFORMATION cmbi{};
          if (VirtualQuery((LPCVOID)(uintptr_t)sp[k], &cmbi, sizeof(cmbi)) &&
              cmbi.State == MEM_COMMIT && (cmbi.Protect & 0xF0)) {
            const u8* ret_bytes = (const u8*)(uintptr_t)sp[k];
            const u8* ret_pre = ret_bytes - 48;
            MEMORY_BASIC_INFORMATION rmbi{};
            if (VirtualQuery(ret_pre, &rmbi, sizeof(rmbi)) && rmbi.State == MEM_COMMIT) {
              char caller_hex[192] = "";
              for (int b = 0; b < 48; ++b) {
                snprintf(caller_hex + b * 3, sizeof(caller_hex) - b * 3, "%02x ", ret_pre[b]);
              }
              snprintf(buf, sizeof(buf), "  caller sp[%d]=%p [ret-48..ret]: %s", k, (void*)sp[k], caller_hex);
              longan::log_line(buf);
            }
          }
        }
      }

      if (rsp) {
        const u64* sp = (const u64*)(uintptr_t)rsp;
        for (int i = 0; i < 48; ++i) {
          MEMORY_BASIC_INFORMATION sp_mbi{};
          if (!VirtualQuery(&sp[i], &sp_mbi, sizeof(sp_mbi)) || sp_mbi.State != MEM_COMMIT) break;
          const u64 val = sp[i];
          MEMORY_BASIC_INFORMATION val_mbi{};
          if (VirtualQuery((LPCVOID)(uintptr_t)val, &val_mbi, sizeof(val_mbi))) {
            if (val_mbi.State == MEM_COMMIT && (val_mbi.Protect & 0xF0 /* PAGE_EXECUTE_* */)) {
              wchar_t smod[MAX_PATH] = L"";
              GetModuleFileNameW((HMODULE)val_mbi.AllocationBase, smod, MAX_PATH);
              char smod_u8[MAX_PATH * 2] = "";
              WideCharToMultiByte(CP_UTF8, 0, smod, -1, smod_u8, sizeof(smod_u8), nullptr, nullptr);
              char sline[384];
              snprintf(sline, sizeof(sline), "  frame[%d] rsp+%d: %016llx (%s + 0x%llx)",
                       i, i * 8, (unsigned long long)val, smod_u8,
                       (unsigned long long)(val - (uintptr_t)val_mbi.AllocationBase));
              longan::log_line(sline);
            }
          }
        }
      }

      return EXCEPTION_CONTINUE_SEARCH;
    };
    using pfn_add_veh = PVOID(WINAPI*)(ULONG, PVECTORED_EXCEPTION_HANDLER);
    HMODULE h_kb = ::GetModuleHandleW(L"kernelbase.dll");
    if (!h_kb) h_kb = ::GetModuleHandleW(L"kernel32.dll");
    if (h_kb) {
      auto p_add_veh = (pfn_add_veh)::GetProcAddress(h_kb, "AddVectoredExceptionHandler");
      if (p_add_veh) {
        p_add_veh(1u, +s_host_veh);
        longan::log_line("tiramisu boot: registered global VEH exception handler");
      }
    }
#endif

    // ---- persisted settings (dashboard-editable; consumed by bridges) ----
    // Load first: apply_console_hardware_profile starts from the stored
    // settings and must not overwrite them with defaults on every boot.
    longan::motion::store_root = g_local_state;
    longan::motion::read_config(0, longan::motion::session.applied);
    update_system_motion_setting();
    const int applied = longan::settings_load(g_local_state);
    // Dev Mode D: drive (issue #21): new installs go to D: when the
    // user has not opted out and the probe above found it writable.
    // usb_storage captured g_games_dir before settings loaded, so
    // re-init it with the resolved root (plain global assignment).
    g_games_dir = longan::pick_games_root(
        longan::settings_get().dev_drive_games, !g_dev_games_dir.empty(),
        g_dev_games_dir, g_local_games_dir);
    CreateDirectoryA(g_games_dir.c_str(), nullptr);
    longan::usb_storage::init(g_local_state, g_games_dir, install);
    if (!g_dev_games_dir.empty() && g_games_dir == g_dev_games_dir)
      longan::log_line("games: install root is D:\\DevelopmentFiles\\TiramisuGames");
    // Live needs feed: the synthesizer reads the cached feed (if any)
    // before the baked table; the update-check thread refreshes it.
    trt_needs_live_set_cache_path((g_local_state + "\\needs-feed.json").c_str());
    g_network_games_dir = longan::settings_get().network_games_root;
    longan::webxfer_set_network_games_dir(g_network_games_dir);
    if (!g_network_games_dir.empty()) {
      const std::string root_line =
          "games: external network root=" + g_network_games_dir;
      longan::log_line(root_line.c_str());
    }
    // Auto-apply detected console hardware profile (memory budget, ESRAM
    // budget ledger, and resolution/texture scaling) on top of those settings.
    const auto cons_info = longan::get_detected_console_info();
    longan::apply_console_hardware_profile(cons_info, g_local_state);
    apply_bridge_launch_settings();
    snprintf(line, sizeof(line), "settings: %d keys applied from settings.ini",
             applied);
    longan::log_line(line);

    // System specs for overlay (read once at boot)
    {
      wchar_t esram_tag[64] = L"";
      if (cons_info.has_esram) {
        swprintf(esram_tag, 64, L" + %dMB ESRAM", cons_info.esram_size_mb);
      }
      wchar_t info[256];
      swprintf(info, 256, L"%hs (%hs) | %hs @ %.2f GHz | %.0f GB RAM%ls",
               cons_info.generation_name, cons_info.codename,
               cons_info.cpu_arch, cons_info.cpu_clock_ghz,
               (double)cons_info.total_ram_mb / 1024.0, esram_tag);
      longan::ui_set_sysinfo(info);
    }

    // ---- setup screen: steps update live as boot proceeds ----
    g_setup_active = true;
    auto setup_steps = [](std::initializer_list<std::wstring> done,
                          const wchar_t* current, bool finished) {
      std::vector<std::wstring> steps;
      for (const auto& d : done) steps.push_back(d);
      if (current) steps.push_back(current);
      longan::ui_set_setup(steps, (int)done.size(), finished);
    };
    const wchar_t* graphics_step = SUCCEEDED(m_graphics_status)
        ? L"Direct3D 11 ready" : L"Display unavailable; check LAN dashboard logs";
    longan::webxfer_set_package_games_dir(g_package_games_dir);
    const std::string url = longan::webxfer_start(g_local_state, 1920);
    snprintf(line, sizeof(line), "transfer: %s (QR on TV)", url.c_str());
    longan::log_line(line);
    longan::ui_set_qr(url);
    const auto code = longan::webxfer_control_code();
    if (!url.empty() && !code.empty()) g_control_code_cached = code;
    refresh_control_hint();
    setup_steps({L"Storage ready", graphics_step}, L"Probing gamepads…", false);
    run_probes();
    setup_steps({L"Storage ready", graphics_step, L"Gamepads probed"},
                L"Starting audio output…", false);
    longan::audio_init();
    longan::audio_status(line, sizeof(line));
    longan::log_line(line);
    setup_steps({L"Storage ready", graphics_step, L"Gamepads probed",
                 std::wstring(L"Audio: ") + u82ws(line)},
                L"Starting the transfer server…", false);
    namespace wdi = winrt::Windows::Devices::Input;
    int keyboard = -1, mouse = -1;
    try { keyboard = wdi::KeyboardCapabilities().KeyboardPresent(); } catch (...) {}
    try { mouse = wdi::MouseCapabilities().MousePresent(); } catch (...) {}
    snprintf(line, sizeof(line), "input: Xbox device query keyboard=%d mouse=%d (-1 unavailable)",
             keyboard, mouse);
    longan::log_line(line);
    // -1 means the query itself is unavailable; keep the optimistic default.
    if (mouse >= 0) g_host_mouse_present.store(mouse != 0);
    if (mouse == 0) {
      longan::log_line(
          "input: no hardware pointer presented to this package -> pad-driven "
          "pointer will be used for mouse-driven titles");
    }
    try {
      const auto pdevs = wdi::PointerDevice::GetPointerDevices();
      snprintf(line, sizeof(line), "input: PointerDevices count=%u",
               static_cast<unsigned>(pdevs.Size()));
      longan::log_line(line);
      for (const auto& pd : pdevs) {
        const auto rc = pd.ScreenRect();
        snprintf(line, sizeof(line), "input: PointerDevice type=%u integrated=%u rect=%.0fx%.0f",
                 static_cast<unsigned>(pd.PointerDeviceType()),
                 pd.IsIntegrated() ? 1u : 0u, rc.Width, rc.Height);
        longan::log_line(line);
      }
    } catch (...) {
      longan::log_line("input: PointerDevice::GetPointerDevices failed");
    }
    try {
      const auto rgc = winrt::Windows::Gaming::Input::RawGameController::RawGameControllers();
      snprintf(line, sizeof(line), "input: RawGameControllers count=%u",
               static_cast<unsigned>(rgc.Size()));
      longan::log_line(line);
    } catch (...) {
      longan::log_line("input: RawGameControllers failed");
    }
    try {
      const auto hids = winrt::Windows::Devices::Enumeration::DeviceInformation::FindAllAsync(
          L"System.Devices.InterfaceClassGuid:=\"{4D1E55B2-F16F-11CF-88CB-001111000030}\"").get();
      snprintf(line, sizeof(line), "input: WinRT HID interfaces count=%u",
               static_cast<unsigned>(hids.Size()));
      longan::log_line(line);
    } catch (...) {
      longan::log_line("input: WinRT HID enum unavailable");
    }
    const std::wstring url_step = url.empty() ? L"Transfer unavailable"
                                              : L"Transfer server ready";
    setup_steps({L"Storage ready", graphics_step, L"Gamepads probed",
                 L"Audio ready", url_step},
                L"Scanning for games…", false);
    longan::usb_storage::poll(true);
    rescan_games("boot");
    longan::steam_client_init(g_local_state, g_games_dir);
    setup_steps({L"Storage ready", graphics_step, L"Gamepads probed",
                 L"Audio ready", url_step, L"Game shelf scanned"},
                L"Running the built-in self-test…", false);

    // builtin self-test: proves the whole pipeline on hardware.
    // guest_hello imports tiramisu_host.dll!TiramisuHostLogU32 — the BUILTIN
    // provider must be registered or the selftest fails rc=IMPORT on console
    // (the offline tests register their own; the host app never did).
    static const trt_named_fn k_host_builtin_fns[] = {
        {"TiramisuHostLogU32", (void*)&host_builtin_log_u32},
        {"TiramisuHostQueryBuild", (void*)&host_builtin_query_build},
    };
    trt_module_register("tiramisu_host.dll", TRT_ROUTE_BUILTIN,
                        k_host_builtin_fns, 2);
    std::wstring selftest_step = L"Self-test skipped after display startup failure";
    if (SUCCEEDED(m_graphics_status)) {
      const auto gr = run_game("selftest", "guest_hello.exe", package_install_path());
      snprintf(line, sizeof(line), "selftest: rc=%s (%s)", trt_errstr(gr.map_rc), gr.detail);
      longan::log_line(line);
      set_guest_status(std::string("selftest ") + trt_errstr(gr.map_rc));
      selftest_step = L"Self-test: " + u82ws(trt_errstr(gr.map_rc));
    } else {
      snprintf(line, sizeof(line), "Display startup failed (0x%08lx); see startup logs",
               (unsigned long)m_graphics_status);
      set_guest_status(line);
    }
    setup_steps({L"Storage ready", graphics_step, L"Gamepads probed",
                 L"Audio ready", url_step, L"Game shelf scanned", selftest_step},
                nullptr, true);
    g_setup_done = true;
    sync_settings_rows();
    longan::ui_set_settings(g_set_rows, g_set_count, g_set_selected);
    sync_tools_list();
    // Land straight on the Home dashboard beneath the HD startup boot animation
    g_setup_active = false;
    longan::ui_dismiss_first_run();
    g_screen = longan::UI_SHELF;
    longan::ui_set_screen(g_screen);
    {
      // settings.ini auto_launch=<game>: queue that title once startup lands on the shelf.
      const auto st_auto = longan::settings_get();
      if (!st_auto.auto_launch.empty() && g_pending_launch.name.empty()) {
        g_pending_launch = {st_auto.auto_launch, {}, {}};
        char alb[320];
        snprintf(alb, sizeof(alb), "auto_launch: queued game %s from settings.ini",
                 st_auto.auto_launch.c_str());
        longan::log_line(alb);
      }
    }
    bool answered = longan::settings_get_global().telemetry_prompt_done;
    if (!answered && !g_local_state.empty()) {
      const std::string marker = g_local_state + "\\telemetry_prompt_done.flag";
      if (FILE* f = fopen(marker.c_str(), "rb")) {
        char ch = '0';
        (void)fread(&ch, 1, 1, f);
        fclose(f);
        answered = true;
        auto s = longan::settings_get_global();
        s.telemetry_prompt_done = true;
        s.crash_report = (ch == '1');
        if (!longan::settings_store(s, g_local_state)) {
          longan::log_line("telemetry: failed to self-heal settings.ini from telemetry_prompt_done.flag");
        }
        sync_settings_rows();
        longan::ui_set_settings(g_set_rows, g_set_count, g_set_selected);
      }
    }
    if (!answered) {
      longan::ui_set_telemetry_modal(true);
    }
    if (longan::trt_settings_crash_report()) {
      report_orphaned_session();
      longan::telemetry_start_upload_async(g_local_state);
    } else {
      longan::telemetry_purge_queue(g_local_state);
    }
    restore_launch_failure_card();
    longan::update_check_start_async();
    if (!install.empty() && longan::settings_get_global().startup_animation &&
        !longan::motion::reduced()) {
      longan::boot_anim_start(install + "\\boot_anim.tanim");
    }
  }

  void finish_telemetry_prompt(bool opt_in) {
    longan::ui_set_telemetry_modal(false);
    if (!g_local_state.empty()) {
      const std::string marker = g_local_state + "\\telemetry_prompt_done.flag";
      if (FILE* f = fopen(marker.c_str(), "wb")) {
        const char ch = opt_in ? '1' : '0';
        fwrite(&ch, 1, 1, f);
        fclose(f);
      }
    }
    auto s = longan::settings_get_global();
    s.telemetry_prompt_done = true;
    if (opt_in) s.crash_report = true;
    if (!longan::settings_store(s, g_local_state)) {
      longan::log_line("telemetry: settings_store failed in finish_telemetry_prompt");
    }
    sync_settings_rows();
    longan::ui_set_settings(g_set_rows, g_set_count, g_set_selected);
    longan::ui_sfx_confirm();
    if (opt_in) {
      longan::ui_toast(L"Anonymous crash & launch reports enabled", 2.8f);
      report_orphaned_session();
      longan::telemetry_start_upload_async(g_local_state);
    } else {
      longan::telemetry_purge_queue(g_local_state);
    }
  }

  void finish_update_prompt() {
    longan::ui_update_modal_hide();
    auto s = longan::settings_get_global();
    s.update_seen_version = g_update_latest;
    if (!longan::settings_store(s, g_local_state)) {
      longan::log_line("update: settings_store failed in finish_update_prompt");
    }
    sync_settings_rows();
    longan::ui_set_settings(g_set_rows, g_set_count, g_set_selected);
    longan::ui_sfx_confirm();
  }

  void handle_update_download_click() {
    const auto st = longan::update_download_get_status();
    if (st.state == longan::update_download_state::ready &&
        st.version == g_update_latest) {
      finish_update_prompt();  // the button reads "Done" once downloaded
      return;
    }
    if (st.state == longan::update_download_state::downloading) return;
    longan::update_download_start(g_update_rel);
  }

  void enable_keyboard_interceptor() {
    // Xbox can reserve system keyboard processing even while this app has focus.
    // The foreground interceptor routes raw physical key events here instead of
    // CoreWindow.KeyDown/Up and lets the Win32 guest receive the same key stream.
    namespace wui = winrt::Windows::UI::Input;
    try {
      m_keyboard_interceptor = wui::KeyboardDeliveryInterceptor::GetForCurrentView();
      if (m_keyboard_interceptor) {
        m_keyboard_interceptor.IsInterceptionEnabledWhenInForeground(true);
        m_ikd = m_keyboard_interceptor.KeyDown(
            [](wui::KeyboardDeliveryInterceptor const&, KeyEventArgs const& a) {
          const auto status = a.KeyStatus();
          u16 scan = static_cast<u16>(status.ScanCode);
          bool ext = status.IsExtendedKey;
          const u16 raw_vk = static_cast<u16>(a.VirtualKey());
          if (!scan) {
            const u32 mv = trt_MapVirtualKeyW(raw_vk, 4 /*MAPVK_VK_TO_VSC_EX*/);
            if (mv) {
              scan = static_cast<u16>(mv & 0xFFu);
              if ((mv & 0xFF00u) == 0xE000u) ext = true;
            }
          }
          const u16 vk = disambiguate_modifier_vk(raw_vk, scan, ext);
          if (!status.WasKeyDown) g_controller_active.store(false);
          g_interceptor_kbd_active.store(true);
          g_native_input.notify_interceptor_key(vk);
          g_native_input.notify_interceptor_key(raw_vk);
          if (handle_host_cursor_key(vk, scan, ext, true)) {
            a.Handled(true);
            return;
          }
          trt_input_key_event2(vk, true, scan, ext ? 1 : 0, status.WasKeyDown ? 1 : 0);
          // WM_CHAR comes from the guest's TranslateMessage now;
          // synthesising one here as well would double every character.
          a.Handled(true);
          static bool logged = false;
          if (!logged) {
            logged = true;
            longan::log_line("input: foreground keyboard event received");
          }
        });
        m_iku = m_keyboard_interceptor.KeyUp(
            [](wui::KeyboardDeliveryInterceptor const&, KeyEventArgs const& a) {
          const auto status = a.KeyStatus();
          u16 scan = static_cast<u16>(status.ScanCode);
          bool ext = status.IsExtendedKey;
          const u16 raw_vk = static_cast<u16>(a.VirtualKey());
          if (!scan) {
            const u32 mv = trt_MapVirtualKeyW(raw_vk, 4 /*MAPVK_VK_TO_VSC_EX*/);
            if (mv) {
              scan = static_cast<u16>(mv & 0xFFu);
              if ((mv & 0xFF00u) == 0xE000u) ext = true;
            }
          }
          const u16 vk = disambiguate_modifier_vk(raw_vk, scan, ext);
          g_interceptor_kbd_active.store(true);
          g_native_input.notify_interceptor_key(vk);
          g_native_input.notify_interceptor_key(raw_vk);
          if (handle_host_cursor_key(vk, scan, ext, false)) {
            a.Handled(true);
            return;
          }
          trt_input_key_event2(vk, false, scan, ext ? 1 : 0, 0);
          a.Handled(true);
        });
        longan::log_line(m_keyboard_interceptor.IsInterceptionEnabledWhenInForeground()
                             ? "input: foreground keyboard interception enabled"
                             : "input: foreground keyboard interception unavailable");
      } else {
        longan::log_line("input: foreground keyboard interceptor unavailable");
      }
    } catch (...) {
      longan::log_line("input: foreground keyboard interception denied");
    }
  }

  void setup_mouse_device() {
    namespace wdi = winrt::Windows::Devices::Input;
    try {
      m_mouse_device = wdi::MouseDevice::GetForCurrentView();
      if (m_mouse_device) {
        m_mm = m_mouse_device.MouseMoved(
            [](wdi::MouseDevice const&, wdi::MouseEventArgs const& a) {
          if (g_native_input.mouse_active_recent(300)) return;
          const auto d = a.MouseDelta();
          if (d.X == 0 && d.Y == 0) return;
          const ULONGLONG now = GetTickCount64();
          record_physical_pointer(now);
          g_last_raw_mouse_ms.store(now);
          if (!g_uwp_raw_mouse.exchange(true))
            longan::log_line("input: physical relative mouse motion received");
          trt_input_mouse_delta_raw(static_cast<i32>(d.X), static_cast<i32>(d.Y));
        });
        m_mouse_device_available = true;
        longan::log_line("input: MouseDevice relative listener registered");
      } else {
        m_mouse_device_available = false;
        longan::log_line("input: MouseDevice unavailable; CoreWindow pointer listener active");
      }
    } catch (...) {
      m_mouse_device_available = false;
      longan::log_line("input: MouseDevice registration failed; CoreWindow pointer listener active");
    }
  }

  void Run() {
    g_ui_tid = GetCurrentThreadId();
    auto active_window = CoreWindow::GetForCurrentThread();
    active_window.Activate();
    CoreCursor system_arrow{nullptr};
    try {
      system_arrow = CoreCursor(CoreCursorType::Arrow, 0);
      active_window.PointerCursor(system_arrow);
    } catch (...) {}
    bool system_cursor_hidden = false;
    ULONGLONG next_cursor_update_ms = 0;
    bool cursor_error_logged = false;
    if (!g_booted) {
      g_booted = true;
      boot_all();
      g_native_input.set_host_key_handler(&handle_host_cursor_key);
      g_native_input.open();
    }
    setup_mouse_device();
    longan::log_line(active_window.IsInputEnabled()
                         ? "input: CoreWindow initially enabled"
                         : "input: CoreWindow initially disabled");
    longan::log_line(m_mouse_device_available
                         ? "input: MouseDevice relative listener registered"
                         : "input: MouseDevice unavailable; CoreWindow pointer listener active");
    enable_keyboard_interceptor();

    const auto launcher_start = std::chrono::steady_clock::now();
    auto next_heartbeat = launcher_start;
    longan::dashboard_present_meter dashboard_presents;
    ULONGLONG next_dashboard_report = 0;
    bool dashboard_drawing = true;
    g_boot_ms = (ULONGLONG)GetTickCount64();
    std::string reportable_game;
    while (!g_shutdown.load()) {
      // Heartbeat (item 10): a line every 60 s so a wedged app is
      // distinguishable from a quiet one in tiramisu.log. Wall clock, not
      // frame count, so it continues while a guest owns presentation.
      {
        const auto now = std::chrono::steady_clock::now();
        if (now >= next_heartbeat) {
          next_heartbeat = now + std::chrono::seconds(60);
          char hb[256];
          snprintf(hb, sizeof(hb), "heartbeat: up %llus guest=%s shelf=%zu games",
                   (unsigned long long)((GetTickCount64() - g_boot_ms) / 1000),
                   g_running_game_name.empty() ? "(none)"
                                               : g_running_game_name.c_str(),
                   g_games.size());
          longan::log_line(hb);
        }
      }
      CoreWindow::GetForCurrentThread()
          .Dispatcher()
          .ProcessEvents(CoreProcessEventsOption::ProcessAllIfPresent);
      if (g_input_focused && g_native_input.poll()) launcher_click();
      apply_web_controls();

      // ---- controller & keyboard launcher navigation ----
      XINPUT_STATE xs{};
      bool pad_ok = false;
      bool pad_activity = false;
      dashboard_pad_selection pad;
      poll_host_gamepads(&xs, &pad_ok, false, &pad_activity, &pad);
      {
        static bool d_up = false, d_dn = false, d_lt = false, d_rt = false,
                    a_btn = false, b_btn = false, x_btn = false, y_btn = false,
                    rs_btn = false, vkbd_btn = false;
        static bool lb_btn = false, rb_btn = false;
        static bool tab_held = false;
        static int prev_mx = -1, prev_my = -1;
        static bool mm_was_active = false, mm_was_rt = false, mm_was_lt = false,
                    mm_was_rb = false, mm_was_lb = false, mm_was_ls = false,
                    mm_was_a = false, mm_was_b = false, mm_was_x = false,
                    mm_was_y = false, mm_was_dl = false, mm_was_dr = false,
                    mm_was_w = false, mm_was_s = false, mm_was_ak = false,
                    mm_was_d = false, guest_was_running = false;
        static ULONGLONG mm_next_wheel_ms = 0;
        static int mm_wheel_direction = 0;
        static ULONGLONG mm_last_motion_ms = 0;
        static float mm_px = 0.f, mm_py = 0.f;
        static bool back_start_was = false;
        const u16 b = pad_ok ? xs.Gamepad.wButtons : 0;

        // Adaptive Controller vs KBM detection + CoreWindow::PointerPosition + Win32 GetCursorPos fallback:
        const ULONGLONG now_input_ms = GetTickCount64();
        if (g_input_focused) {
          static ULONGLONG last_native_mouse = 0, last_native_key = 0;
          const auto native_mouse = g_native_input.last_mouse_activity();
          const auto native_key = g_native_input.last_keyboard_activity();
          if (native_mouse && native_mouse != last_native_mouse)
            record_physical_pointer(now_input_ms);
          if (native_key && native_key != last_native_key)
            g_controller_active.store(false);
          last_native_mouse = native_mouse;
          last_native_key = native_key;
          const bool relative_active = relative_pointer_active(now_input_ms);
          const bool native_buttons = g_native_input.mouse_active_recent(300);
          bool core_pointer_recent = longan::pointer_event_recent(
              now_input_ms, g_last_core_pointer_ms.load(), 500);
          // 1) WinRT CoreWindow::PointerPosition() poll
          if (m_window) {
            try {
              static float last_cw_x = -9999.0f, last_cw_y = -9999.0f;
              const auto pos = m_window.PointerPosition();
              const auto bnd = m_window.Bounds();
              if (bnd.Width > 0 && bnd.Height > 0) {
                const float rx = pos.X - bnd.X;
                const float ry = pos.Y - bnd.Y;
                if (!relative_active && !core_pointer_recent && last_cw_x > -9000.0f &&
                    (fabsf(rx - last_cw_x) > (pad_ok ? 3.0f : 0.5f) ||
                     fabsf(ry - last_cw_y) > (pad_ok ? 3.0f : 0.5f))) {
                  int dw = 1920, dh = 1080;
                  trt_display_size(&dw, &dh);
                  const int cx = std::clamp((int)(rx * dw / bnd.Width), 0, dw - 1);
                  const int cy = std::clamp((int)(ry * dh / bnd.Height), 0, dh - 1);
                  trt_input_pointer_move(cx, cy, false);
                  record_physical_pointer(now_input_ms);
                  core_pointer_recent = true;
                }
                last_cw_x = rx;
                last_cw_y = ry;
              }
            } catch (...) {
            }
          }
          // 2) Direct user32 GetCursorPos + GetAsyncKeyState probe (catches the
          //    desktop/Xbox pointer even when WinRT PointerMoved never fires).
          //    This runs in-game too: a title that polls the cursor must not be
          //    left with a frozen pointer just because CoreWindow is silent. It
          //    yields whenever CoreWindow pointer events are live.
          {
            using get_cp_fn = BOOL(WINAPI*)(POINT*);
            using get_aks_fn = SHORT(WINAPI*)(int);
            static get_cp_fn p_get_cp = nullptr;
            static get_aks_fn p_get_aks = nullptr;
            static bool u32_probed = false;
            static POINT last_pt{-99999, -99999};
            static bool was_btn[3] = {false, false, false};
            if (!u32_probed) {
              u32_probed = true;
              HMODULE u32 = GetModuleHandleW(L"user32.dll");
              if (!u32) u32 = LoadLibraryW(L"user32.dll");
              if (u32) {
                p_get_cp = reinterpret_cast<get_cp_fn>(GetProcAddress(u32, "GetCursorPos"));
                p_get_aks = reinterpret_cast<get_aks_fn>(GetProcAddress(u32, "GetAsyncKeyState"));
              }
            }
            if (p_get_cp) {
              POINT pt{};
              if (p_get_cp(&pt)) {
                if (!relative_active && !core_pointer_recent && last_pt.x != -99999 &&
                    (pt.x != last_pt.x || pt.y != last_pt.y)) {
                  int dw = 1920, dh = 1080;
                  trt_display_size(&dw, &dh);
                  const int cx = std::clamp((int)pt.x, 0, dw - 1);
                  const int cy = std::clamp((int)pt.y, 0, dh - 1);
                  trt_input_pointer_move(cx, cy, false);
                  record_physical_pointer(now_input_ms);
                }
                last_pt = pt;
              }
            }
            if (p_get_aks) {
              static const u16 k_probe_vk[3] = {0x01 /*VK_LBUTTON*/,
                                                0x02 /*VK_RBUTTON*/,
                                                0x04 /*VK_MBUTTON*/};
              for (int i = 0; i < 3; ++i) {
                const bool down = (p_get_aks(k_probe_vk[i]) & 0x8000) != 0;
                if (down == was_btn[i]) continue;
                was_btn[i] = down;
                if (core_pointer_recent || native_buttons) continue;
                // No pointer device exists on this package (PointerDevices
                // count=0 and no physical pointer ever seen): the OS button
                // state cannot belong to a real device, so a phantom edge
                // must not feed the bridge or fire a launcher click. The
                // pad-driven virtual cursor already feeds its own button
                // state through the pad-as-mouse block below.
                if (!longan::probe_click_allowed(g_host_mouse_present.load(),
                                                 g_physical_pointer_seen.load()))
                  continue;
                record_physical_pointer(now_input_ms);
                const bool transitioned = trt_input_mouse_button(i, down);
                if (i == 0 && transitioned && !down) launcher_click();
              }
            }
          }
        }
        if (!g_mouse_mode) {
          int cur_mx = 0, cur_my = 0;
          trt_mouse_pos(&cur_mx, &cur_my);
          if (prev_mx >= 0 && (cur_mx != prev_mx || cur_my != prev_my)) {
            g_controller_active.store(false);
            g_last_mouse_move_ms.store(now_input_ms);
          }
          prev_mx = cur_mx;
          prev_my = cur_my;
        }
        // Allow a physical mouse to appear after launch without changing
        // any selected mapping or controller slot.
        if (!g_host_mouse_present.load() &&
            (g_native_input.mouse_connected() || g_physical_pointer_seen.load())) {
          g_host_mouse_present.store(true);
          longan::log_line("input: mouse connected -> hardware pointer active");
        }
        if (!pad_ok) g_controller_active.store(false);
        else if (pad_activity) g_controller_active.store(true);
        const bool controller_active = g_controller_active.load();
        const bool keyboard_mouse = g_native_input.keyboard_connected() ||
            g_native_input.mouse_connected() || g_native_input.keyboard_active() ||
            g_host_keyboard_seen.load() || g_interceptor_kbd_active.load() ||
            g_physical_pointer_seen.load() ||
            longan::pointer_event_recent(now_input_ms, m_last_web_input_ms, 12000);
        const auto active_input = longan::dashboard_active_input(pad_ok, controller_active, keyboard_mouse);
        const auto battery = !g_guest_running.load()
            ? m_dashboard_battery.update(pad.slot, pad.count, now_input_ms)
            : m_dashboard_battery.update(-1, 0, now_input_ms);
        longan::ui_set_input_mode(controller_active, active_input, battery);
        {
          int pmx = -1000, pmy = -1000;
          trt_mouse_pos(&pmx, &pmy);
          longan::ui_set_pointer_pos(pmx, pmy);
        }
        const bool guest_running = g_guest_running.load();
        const bool virtual_pointer = g_mouse_mode || g_kbd_mouse_mode ||
            longan::pointer_event_recent(now_input_ms, m_last_web_pointer_ms, 12000);
        const bool launcher_drawing =
            !guest_running || g_quick_menu_open || g_overlay_open;
        const auto cursor = longan::choose_cursor({
            g_input_focused, longan::boot_anim_is_active(), guest_running,
            g_quick_menu_open, launcher_drawing && longan::ui_can_draw_cursor(),
            longan::guest_cursor_overlay_ready(now_input_ms), g_physical_pointer_seen.load(),
            virtual_pointer, g_controller_active.load(),
        });
        const bool hide_system = cursor != longan::cursor_owner::system;
        if (system_arrow && hide_system != system_cursor_hidden &&
            now_input_ms >= next_cursor_update_ms) {
          try {
            active_window.PointerCursor(hide_system ? CoreCursor{nullptr} : system_arrow);
            system_cursor_hidden = hide_system;
            longan::log_line(hide_system ? "input: Tiramisu owns the pointer"
                                        : "input: shell owns the pointer");
          } catch (...) {
            next_cursor_update_ms = now_input_ms + 2000;
            if (!cursor_error_logged) {
              longan::log_line("input: shell declined cursor visibility change; will retry");
              cursor_error_logged = true;
            }
          }
        }
        const bool draw_pointer = system_cursor_hidden ||
            (virtual_pointer && !g_host_mouse_present.load());
        longan::ui_set_cursor_visible(draw_pointer && cursor == longan::cursor_owner::launcher);
        longan::set_guest_cursor_visible(draw_pointer && cursor == longan::cursor_owner::guest);

        // Launcher mouse wheel scrolling across all screens
        if (!g_guest_running.load() && !g_setup_active &&
            !longan::ui_telemetry_modal_visible() &&
            !longan::ui_feedback_visible() &&
            !longan::ui_update_modal_visible()) {
          const i32 wh = trt_mouse_wheel();
          if (wh != 0) {
            const int dir = (wh > 0) ? -1 : 1;
            if (longan::ui_crash_log_visible())
              longan::ui_crash_log_scroll(dir * 3);
            else if (longan::motion::session.editing)
              longan::motion::editor.move(dir);
            else if (g_screen == longan::UI_SETTINGS && g_set_count > 0) {
              g_set_selected = longan::ui_settings_step(dir);
              longan::ui_set_settings(g_set_rows, g_set_count, g_set_selected);
            } else if (g_screen == longan::UI_STEAM) {
              if (dir < 0) longan::ui_steam_nav_up();
              else longan::ui_steam_nav_down();
            } else if (g_screen == longan::UI_TOOLS) {
              longan::ui_log_scroll(dir < 0 ? 4 : -4);
            } else if ((g_screen == longan::UI_SHELF || g_screen == longan::UI_LIBRARY) &&
                       !g_games.empty()) {
              g_selected = std::clamp(g_selected + dir, 0, (int)g_games.size() - 1);
            }
          }
        }

        // RB/LB cycle dashboard screens (Home -> Library -> Steam -> Tools -> Settings)
        // on the launcher; keyboard: Tab / Shift+Tab.
        auto on_screen_enter = [&](longan::ui_screen s) {
          g_screen = s;
          longan::ui_set_screen(g_screen);
          if (g_screen == longan::UI_SETTINGS) {
            sync_settings_rows();
            longan::ui_set_settings(g_set_rows, g_set_count, g_set_selected);
          } else if (g_screen == longan::UI_TOOLS) {
            sync_tools_list();
          } else if (g_screen == longan::UI_STEAM) {
            const auto acct = longan::steam_client_account();
            if (!acct.signed_in && !acct.busy && acct.qr_url.empty()) {
              steam_begin();
            }
          }
        };
        const bool want_rb = (b & XINPUT_GAMEPAD_RIGHT_SHOULDER) != 0;
        const bool want_lb = (b & XINPUT_GAMEPAD_LEFT_SHOULDER) != 0;
        // Host navigation tracks Tab separately from each shoulder button.
        // A paired keyboard keeps its own state when the guest queue is reset.
        const bool tab = trt_key_down_host(VK_TAB) || m_web_keys[VK_TAB];
        const bool shift = trt_key_down_host(VK_SHIFT) || m_web_keys[VK_SHIFT];
        const bool tab_pressed = tab && !tab_held;
        const int step_tab = ((want_rb && !rb_btn) || (tab_pressed && !shift)) -
                             ((want_lb && !lb_btn) || (tab_pressed && shift));
        tab_held = tab;
        rb_btn = want_rb;
        lb_btn = want_lb;
        if (step_tab && !g_guest_running.load() && !g_setup_active &&
            !longan::ui_telemetry_modal_visible() &&
            !longan::ui_feedback_visible() &&
            !longan::ui_update_modal_visible()) {
          on_screen_enter(static_cast<longan::ui_screen>(
              (g_screen + longan::UI_TAB_COUNT + step_tab) % longan::UI_TAB_COUNT));
        }
        static bool km_was_lmb = false, km_was_rmb = false,
                    km_was_mmb = false, alt_f4_was = false;
        static int km_wheel_tick = 0;
        static ULONGLONG km_last_ms = 0;
        static float km_rem_x = 0.0f, km_rem_y = 0.0f;
        const ULONGLONG km_now_ms = GetTickCount64();
        const float km_dt = km_last_ms
            ? std::min(0.05f, static_cast<float>(km_now_ms - km_last_ms) / 1000.0f)
            : (1.0f / 60.0f);
        km_last_ms = km_now_ms;
        if (g_f8_pressed.exchange(false)) {
          g_kbd_mouse_mode = !g_kbd_mouse_mode;
          for (auto& k : g_km_keys) k.store(false);
          km_rem_x = km_rem_y = 0.0f;
          refresh_control_hint();
          longan::log_line(g_kbd_mouse_mode ? "input: keyboard-mouse cursor mode ON (F8)"
                                            : "input: keyboard-mouse cursor mode OFF (F8)");
        }
        // F6 / Shift+F6 / F7 — TFX upscaling and the two settings players
        // reach for mid-game. The press edge was latched in
        // handle_host_cursor_key, so this runs whether or not a guest is up
        // (unlike F9, which is consumed inside the guest-running branch
        // below), and it runs here where ui_toast and the settings write
        // have always run.
        if (g_f6_pressed.exchange(false)) {
          if (g_f6_shift_pressed.exchange(false)) {
            const std::string mode = longan::trt_settings_cycle_tfx_mode();
            longan::ui_toast(L"TFX mode: " + u82ws(mode), 3.0f);
            longan::log_line(("tfx: hotkey Shift+F6 -> " + mode).c_str());
          } else {
            const bool on = longan::trt_settings_toggle_tfx_upscale();
            if (on) {
              const std::string mode = longan::trt_settings_tfx_mode();
              int w = longan::trt_settings_tfx_internal_width();
              int h = longan::trt_settings_tfx_internal_height();
              if (w <= 0 || h <= 0) trt_display_size(&w, &h);  // 0x0 = native
              longan::ui_toast(L"TFX ON — " + u82ws(mode) + L", " +
                                   std::to_wstring(w) + L"x" + std::to_wstring(h),
                               3.0f);
              longan::log_line(("tfx: hotkey F6 -> ON (" + mode + ")").c_str());
            } else {
              longan::ui_toast(L"TFX OFF", 3.0f);
              longan::log_line("tfx: hotkey F6 -> OFF");
            }
          }
        }
        if (g_f7_pressed.exchange(false)) {
          const std::string frame_gen = longan::trt_settings_cycle_tfx_frame_gen();
          longan::ui_toast(L"TFX frame gen: " + u82ws(frame_gen), 3.0f);
          longan::log_line(("tfx: hotkey F7 -> " + frame_gen).c_str());
        }
        {
          const bool shift_held = trt_key_down(0x10 /*VK_SHIFT*/) ||
                                  trt_key_down(0xA0) || trt_key_down(0xA1);
          const bool ctrl_held = trt_key_down(0xA2 /*VK_LCONTROL*/) ||
                                 (!g_kbd_mouse_mode && trt_key_down(0x11));
          const float speed = shift_held ? 1100.0f : (ctrl_held ? 180.0f : 560.0f);
          float sx = 0.0f, sy = 0.0f;
          if (km_key_held(0x64 /*VK_NUMPAD4*/) || km_key_held(0x67 /*VK_NUMPAD7*/) ||
              km_key_held(0x61 /*VK_NUMPAD1*/) ||
              (g_kbd_mouse_mode && km_key_held(0x25 /*VK_LEFT*/)))
            sx -= 1.0f;
          if (km_key_held(0x66 /*VK_NUMPAD6*/) || km_key_held(0x69 /*VK_NUMPAD9*/) ||
              km_key_held(0x63 /*VK_NUMPAD3*/) ||
              (g_kbd_mouse_mode && km_key_held(0x27 /*VK_RIGHT*/)))
            sx += 1.0f;
          if (km_key_held(0x68 /*VK_NUMPAD8*/) || km_key_held(0x67 /*VK_NUMPAD7*/) ||
              km_key_held(0x69 /*VK_NUMPAD9*/) ||
              (g_kbd_mouse_mode && km_key_held(0x26 /*VK_UP*/)))
            sy -= 1.0f;
          if (km_key_held(0x62 /*VK_NUMPAD2*/) || km_key_held(0x61 /*VK_NUMPAD1*/) ||
              km_key_held(0x63 /*VK_NUMPAD3*/) ||
              (g_kbd_mouse_mode && km_key_held(0x28 /*VK_DOWN*/)))
            sy += 1.0f;
          if (sx != 0.0f || sy != 0.0f) {
            const float diag = (sx != 0.0f && sy != 0.0f) ? 0.7071f : 1.0f;
            km_rem_x += sx * diag * speed * km_dt;
            km_rem_y += sy * diag * speed * km_dt;
            const int dx = static_cast<int>(km_rem_x);
            const int dy = static_cast<int>(km_rem_y);
            km_rem_x -= static_cast<float>(dx);
            km_rem_y -= static_cast<float>(dy);
            if (dx || dy) trt_input_mouse_delta_raw(dx, dy);
          } else {
            km_rem_x = km_rem_y = 0.0f;
          }

          const bool lmb = km_key_held(0x60 /*VK_NUMPAD0*/) ||
                           (g_kbd_mouse_mode &&
                            (km_key_held(0x0D /*VK_RETURN*/) || km_key_held(0x20 /*VK_SPACE*/)));
          const bool rmb = km_key_held(0x6E /*VK_DECIMAL*/) ||
                           (g_kbd_mouse_mode &&
                            (km_key_held(0xA3 /*VK_RCONTROL*/) || km_key_held(0x5D /*VK_APPS*/)));
          const bool mmb = km_key_held(0x65 /*VK_NUMPAD5*/);
          if (lmb != km_was_lmb) {
            trt_input_mouse_button(0, lmb);
            if (!lmb && !g_guest_running.load()) launcher_click();
            km_was_lmb = lmb;
          }
          if (rmb != km_was_rmb) {
            trt_input_mouse_button(1, rmb);
            km_was_rmb = rmb;
          }
          if (mmb != km_was_mmb) {
            trt_input_mouse_button(2, mmb);
            km_was_mmb = mmb;
          }
          const bool wheel_up = km_key_held(0x6B /*VK_ADD*/) ||
                                (g_kbd_mouse_mode && km_key_held(0x21 /*VK_PRIOR*/));
          const bool wheel_dn = km_key_held(0x6D /*VK_SUBTRACT*/) ||
                                (g_kbd_mouse_mode && km_key_held(0x22 /*VK_NEXT*/));
          if (wheel_up) {
            if (km_wheel_tick <= 0) { trt_input_wheel(120); km_wheel_tick = 10; }
            else --km_wheel_tick;
          } else if (wheel_dn) {
            if (km_wheel_tick <= 0) { trt_input_wheel(-120); km_wheel_tick = 10; }
            else --km_wheel_tick;
          } else {
            km_wheel_tick = 0;
          }
        }
        const bool alt_f4 = g_guest_running.load() &&
                            trt_key_down_host(0x12 /*VK_MENU*/) &&
                            trt_key_down_host(0x73 /*VK_F4*/);
        if (alt_f4 && !alt_f4_was) {
          alt_f4_was = true;
          request_guest_stop();
        } else if (!alt_f4) {
          alt_f4_was = false;
        }

        const bool km_lock = g_kbd_mouse_mode;
        const bool ls_up = pad_ok && !g_mouse_mode && xs.Gamepad.sThumbLY > 15000;
        const bool ls_dn = pad_ok && !g_mouse_mode && xs.Gamepad.sThumbLY < -15000;
        const bool ls_lt = pad_ok && !g_mouse_mode && xs.Gamepad.sThumbLX < -15000;
        const bool ls_rt = pad_ok && !g_mouse_mode && xs.Gamepad.sThumbLX > 15000;
        const bool search_typing = !g_guest_running.load() && longan::ui_steam_search_typing();
        const bool feedback_typing = !g_guest_running.load() && longan::ui_feedback_typing();
        const bool text_typing = search_typing || feedback_typing;
        if (!g_guest_running.load()) {
          u32 chars[64];
          int count=trt_input_take_chars(chars,64);
          if (feedback_typing) {
            for (int i = 0; i < count; ++i) longan::ui_feedback_append(chars[i]);
          } else if (search_typing) {
            for (int i=0; i<count; ++i) longan::ui_steam_search_append(chars[i]);
          }
        }
        const bool want_up = (b & XINPUT_GAMEPAD_DPAD_UP) || ls_up ||
                             (!km_lock && (launcher_key(0x26 /*VK_UP*/) || (!text_typing && launcher_key('W'))));
        const bool want_dn = (b & XINPUT_GAMEPAD_DPAD_DOWN) || ls_dn ||
                             (!km_lock && (launcher_key(0x28 /*VK_DOWN*/) || (!text_typing && launcher_key('S'))));
        const bool want_lt = (b & XINPUT_GAMEPAD_DPAD_LEFT) || ls_lt ||
                             (!km_lock && (launcher_key(0x25 /*VK_LEFT*/) || (!text_typing && launcher_key('A'))));
        const bool want_rt = (b & XINPUT_GAMEPAD_DPAD_RIGHT) || ls_rt ||
                             (!km_lock && (launcher_key(0x27 /*VK_RIGHT*/) || (!text_typing && launcher_key('D'))));
        const bool want_go = (b & XINPUT_GAMEPAD_A) ||
                             (!km_lock && !text_typing && (launcher_key(0x0D /*VK_RETURN*/) ||
                                           launcher_key(0x20 /*VK_SPACE*/)));
        const bool want_back = (b & XINPUT_GAMEPAD_B) ||
                               (!km_lock && launcher_key(0x1B /*VK_ESCAPE*/));
        const bool want_x = ((b & XINPUT_GAMEPAD_X) && !(b & XINPUT_GAMEPAD_BACK)) ||
                            (!km_lock && !text_typing && launcher_key('X'));
        const bool want_st = (b & XINPUT_GAMEPAD_Y) || (!km_lock && !text_typing && launcher_key('Y'));
        const bool pad_vm = (b & XINPUT_GAMEPAD_BACK) && (b & XINPUT_GAMEPAD_START);
        if (g_guest_running.load()) {
          if (longan::webxfer_poll_stop()) request_guest_stop();
          // Force-kill watchdog (item 5): a stop request a hung guest
          // ignores for >10 s escalates to TerminateThread. The stop trap
          // clears the flag when the guest unwinds, and run_game clears it
          // per launch, so a stale flag can never trigger this.
          if (g_guest_stop_req.load() &&
              (u64)GetTickCount64() - g_guest_stop_since.load() > 10000ull) {
            force_kill_guest("stop ignored 10s");
          }
          // View+Menu (Back+Start) toggles the in-game overlay. It used
          // to exit the game immediately; exiting now lives in the
          // overlay's Tiramisu Home row (and on F5 / Alt+F4), so the chord
          // opens the menu the player asked for instead of killing the
          // session. The quick menu remains on Shift+Tab / Steam overlay.
          if (pad_vm && !back_start_was) {
            back_start_was = true;
            overlay_set_open(!g_overlay_open);
          } else if (!pad_vm) {
            back_start_was = false;
          }
          if (g_f9_pressed.exchange(false)) overlay_set_open(!g_overlay_open);
          if (longan::webxfer_poll_overlay_toggle())
            overlay_set_open(!g_overlay_open);
          static bool qm_was = false;
          const bool shift_tab =
              trt_key_down(0x10 /*VK_SHIFT*/) && trt_key_down(0x09 /*VK_TAB*/);
          if (longan::trt_settings_quick_menu_enabled() &&
              (shift_tab || trt_steam_overlay_check_and_reset())) {
            // Shift+Tab or the Steam API toggles the quick menu. Back+Start is
            // reserved for exiting the game (above).
            if (!qm_was) {
              qm_was = true;
              if (g_overlay_open) overlay_set_open(false);
              g_quick_menu_open = !g_quick_menu_open;
              longan::ui_set_quick_menu(g_quick_menu_open);
            }
          } else {
            qm_was = false;
          }
        } else {
          back_start_was = false;
          longan::webxfer_poll_stop();
          if (guest_was_running) {
            if (g_overlay_open) overlay_set_open(false);
            g_f9_pressed.store(false);
            trt_input_release_all();
            trt_input_reset_cursor_mode(false);
            g_mouse_mode = false;
            g_guest_input_mode = longan::guest_input_mode::automatic;
            longan::webxfer_set_running_game("");
            longan::ui_set_running_game(false, {});
            const std::string gs = get_guest_status();
            if (!gs.empty() && gs != "idle") longan::ui_toast(u82ws(gs), 3.6f);
          }
        }
        guest_was_running = g_guest_running.load();
        if (!guest_was_running && !reportable_game.empty()) {
          const auto issue = g_launch_issue_code.exchange(-1);
          if (issue != -1) {
            // The loader holds the failed stage (and stays up) so the user can
            // see it was launching and exactly where it stopped.
            longan::launch_stage_fail(static_cast<uint32_t>(issue));
            longan::ui_launch_loader_show(u82ws(reportable_game), reportable_game);
            // The toast above showed the raw line for 3.6 s; leave the card
            // behind so the failure is still readable once it fades.
            std::string detail = get_guest_status();
            const std::string prefix = reportable_game + ": ";
            if (detail.compare(0, prefix.size(), prefix) == 0)
              detail = detail.substr(prefix.size());
            remember_launch_failure(reportable_game, detail,
                                    static_cast<uint32_t>(issue), false);
            char result[32];
            snprintf(result, sizeof(result), "Code 0x%08x", static_cast<unsigned>(issue));
            longan::ui_feedback_show_failure(reportable_game, result,
                                             longan::telemetry_session_report_id());
            reportable_game.clear();
          } else {
            // A clean end: the loader did its job and must not come back over
            // the dashboard when the player leaves the game.
            longan::ui_launch_loader_hide();
            longan::launch_stage_reset();
            // Resolve the running marker even for a zero-frame return.
            if (longan::trt_settings_crash_report())
              longan::launch_record_return(g_local_state, reportable_game, trt_telemetry_presents());
            reportable_game.clear();
          }
        }
        if (longan::ui_launch_failure_take_dismissed())
          longan::launch_failure_store(g_local_state,
                                       longan::launch_failure_state::dismissed, {});
        longan::ui_feedback_poll();
        // Surface a pending update notification once the launcher is idle
        // and no other modal owns the screen.
        if (!g_guest_running.load() && !g_setup_active &&
            !longan::boot_anim_is_active() &&
            !longan::ui_telemetry_modal_visible() &&
            !longan::ui_feedback_visible() &&
            !longan::ui_update_modal_visible()) {
          longan::release_info rel;
          if (longan::update_check_take_available(rel)) {
            g_update_latest = rel.version;
            g_update_rel = rel;
            longan::ui_update_modal_show(rel);
          }
        }
        const bool want_mm = (b & XINPUT_GAMEPAD_RIGHT_THUMB) ||
                             (!g_guest_running.load() && pad_vm) ||
                             trt_key_down(0x70 /*VK_F1*/);
        const bool want_vkbd = (b & XINPUT_GAMEPAD_BACK) && (b & XINPUT_GAMEPAD_X);
        if (want_vkbd && !vkbd_btn) {
          vkbd_btn = true;
          try {
            winrt::Windows::UI::ViewManagement::InputPane::GetForCurrentView().TryShow();
          } catch (...) {}
        } else if (!want_vkbd) {
          vkbd_btn = false;
        }
        // Console-standard directional auto-repeat (340ms initial, 95ms repeat)
        static ULONGLONG rep_up = 0, rep_dn = 0, rep_lt = 0, rep_rt = 0;
        auto nav_pulse = [&](bool held, bool& latched, ULONGLONG& next_ms) -> bool {
          if (!held) { latched = false; next_ms = 0; return false; }
          if (!latched) { latched = true; next_ms = now_input_ms + 340ull; return true; }
          if (now_input_ms >= next_ms) { next_ms = now_input_ms + 95ull; return true; }
          return false;
        };
        const bool step_up = nav_pulse(want_up, d_up, rep_up);
        const bool step_dn = nav_pulse(want_dn, d_dn, rep_dn);
        const bool step_lt = nav_pulse(want_lt, d_lt, rep_lt);
        const bool step_rt = nav_pulse(want_rt, d_rt, rep_rt);

        if (want_go && !a_btn && !g_guest_running.load() && !longan::ui_feedback_visible())
          longan::ui_motion_confirm(-1, -1);
        if (longan::boot_anim_is_active()) {
          // Allow skipping the startup boot animation cleanly with any face button / key
          const bool skip_btn =
              (b & (XINPUT_GAMEPAD_A | XINPUT_GAMEPAD_B | XINPUT_GAMEPAD_START)) != 0 ||
              launcher_key(0x0D /*VK_RETURN*/) || launcher_key(0x20 /*VK_SPACE*/) ||
              launcher_key(0x1B /*VK_ESCAPE*/);
          if (skip_btn) {
            longan::boot_anim_skip();
            a_btn = b_btn = true;  // latch so skip press never launches a game
          }
        } else if (!g_guest_running.load() && longan::ui_crash_log_visible()) {
          if (step_up) longan::ui_crash_log_scroll(-3);
          if (step_dn) longan::ui_crash_log_scroll(3);
          if ((want_back && !b_btn) || (want_go && !a_btn))
            longan::ui_crash_log_hide();
          a_btn = want_go;
          b_btn = want_back;
          x_btn = want_x;
          y_btn = want_st;
        } else if (!g_guest_running.load() && longan::ui_feedback_visible()) {
          static bool feedback_erase_held = false;
          static bool feedback_enter_held = false;
          const bool erase = launcher_key(VK_BACK);
          const bool enter = launcher_key(VK_RETURN);
          if (step_lt || step_rt || step_up || step_dn)
            longan::ui_feedback_move(static_cast<int>(step_rt) - static_cast<int>(step_lt),
                                      static_cast<int>(step_dn) - static_cast<int>(step_up));
          if (want_back && !b_btn) longan::ui_feedback_back();
          else if (feedback_typing && ((want_x && !x_btn) || (enter && !feedback_enter_held)))
            longan::ui_feedback_review();
          else if (feedback_typing && erase && !feedback_erase_held)
            longan::ui_feedback_erase();
          else if (want_go && !a_btn) longan::ui_feedback_activate();
          feedback_erase_held = erase;
          feedback_enter_held = enter;
          a_btn = want_go || enter;
          b_btn = want_back;
          x_btn = want_x;
          y_btn = want_st;
        } else if (!g_guest_running.load() && longan::ui_telemetry_modal_visible()) {
          if (step_lt || step_up) longan::ui_telemetry_modal_select(0);
          if (step_rt || step_dn) longan::ui_telemetry_modal_select(1);
          if (want_go && !a_btn) {
            a_btn = true;
            finish_telemetry_prompt(longan::ui_telemetry_modal_selected() == 0);
          } else if (!want_go) {
            a_btn = false;
          }
          b_btn = want_back;
          x_btn = want_x;
          y_btn = want_st;
        } else if (!g_guest_running.load() && longan::ui_update_modal_visible()) {
          if (step_lt || step_up) longan::ui_update_modal_select(0);
          if (step_rt || step_dn) longan::ui_update_modal_select(1);
          if (want_go && !a_btn) {
            a_btn = true;
            if (longan::ui_update_modal_selected() == 0) {
              handle_update_download_click();
            } else {
              finish_update_prompt();
            }
          } else if (!want_go) {
            a_btn = false;
          }
          if (want_back && !b_btn) {
            b_btn = true;
            finish_update_prompt();
          } else if (!want_back) {
            b_btn = false;
          }
          x_btn = want_x;
          y_btn = want_st;
        } else if (!g_guest_running.load() && longan::ui_launch_loader_visible()) {
          // The launch loader owns the screen. A stopped loader offers the same
          // actions as the failure card; a running one swallows input so the
          // shelf underneath cannot act behind it.
          if (longan::ui_launch_loader_failed()) {
            if (want_go && !a_btn) {
              a_btn = true;
              retry_failed_launch();
            } else if (!want_go) {
              a_btn = false;
            }
            if (want_x && !x_btn) {
              x_btn = true;
              open_failure_log();
            } else if (!want_x) {
              x_btn = false;
            }
            if (want_back && !b_btn) {
              b_btn = true;
              longan::ui_launch_failure_dismiss();
              longan::ui_launch_loader_hide();
              longan::launch_stage_reset();
            } else if (!want_back) {
              b_btn = false;
            }
          } else {
            a_btn = want_go;
            b_btn = want_back;
            x_btn = want_x;
          }
          y_btn = want_st;
        } else if (!g_guest_running.load() && g_screen == longan::UI_SHELF) {
          // Home screen: Left/Right (or Up/Down) moves across Continue Playing cards,
          // A launches (or opens Tools if empty), X cycles exe, Y jumps to Tools/Transfer.
          if ((step_lt || step_up) && !g_games.empty() && g_selected > 0) --g_selected;
          if ((step_rt || step_dn) && !g_games.empty() && g_selected + 1 < (int)g_games.size()) ++g_selected;
          if (want_go && !a_btn) {
            a_btn = true;
            if (longan::ui_launch_failure_visible()) {
              // The failure card is the focused thing on Home: A retries it.
              retry_failed_launch();
            } else if (g_setup_active && g_setup_done) {
              g_setup_active = false;
              longan::ui_dismiss_first_run();
            } else if (!g_setup_active && !g_games.empty()) {
              const auto& gm = g_games[g_selected];
              if (gm.is_external && !gm.win32_readable && !gm.usb_id.empty()) {
                longan::usb_storage::start_install_by_id(gm.usb_id, gm.name);
              } else {
                g_pending_launch = {gm.name, {}, {}};
                longan::ui_toast(L"Launching " + u82ws(gm.name) + L"…", 3.0f);
              }
            } else if (!g_setup_active && g_games.empty()) {
              on_screen_enter(longan::UI_TOOLS);
            }
          } else if (!want_go) a_btn = false;
          if (want_x && !x_btn) {
            x_btn = true;
            if (longan::ui_launch_failure_visible()) {
              open_failure_log();
            } else {
              longan::ui_sfx_confirm();
              cycle_selected_exe(g_selected, 1);
            }
          } else if (!want_x) x_btn = false;
          if (want_st && !y_btn) {
            y_btn = true;
            on_screen_enter(longan::UI_TOOLS);
          } else if (!want_st) y_btn = false;
          if (longan::ui_launch_failure_visible() && want_back && !b_btn)
            longan::ui_launch_failure_dismiss();
          b_btn = want_back;
        } else if (!g_guest_running.load() && g_screen == longan::UI_LIBRARY) {
          // Clear expired 2-step delete confirmation automatically
          if (g_del_confirm_idx >= 0 &&
              (g_del_confirm_idx != g_selected ||
               (now_input_ms - g_del_confirm_ms) >= 5500ull)) {
            g_del_confirm_idx = -1;
            longan::ui_set_delete_confirm(-1);
          }
          if (longan::ui_library_filter() == 1) {
            if (step_up) longan::ui_usb_nav_up();
            if (step_dn) longan::ui_usb_nav_down();
            if (want_go && !a_btn) {
              a_btn = true;
              const int sel = longan::ui_usb_selected();
              int idx = 0;
              std::string found_id, found_name;
              for (const auto& vol : longan::usb_storage::volumes()) {
                for (const auto& it : vol.items) {
                  if (idx++ == sel) { found_id = it.id; found_name = it.name; break; }
                }
                if (!found_id.empty()) break;
              }
              if (!found_id.empty()) longan::usb_storage::start_install_by_id(found_id, found_name);
            } else if (!want_go) a_btn = false;
            if (want_st && !y_btn) {
              y_btn = true;
              longan::usb_storage::poll(true);
              rescan_games("manual");
              longan::ui_sfx_confirm();
              longan::ui_toast(L"Rescanned USB drives (NTFS / exFAT)", 2.5f);
            } else if (!want_st) y_btn = false;
            if (want_back && !b_btn) {
              b_btn = true;
              longan::ui_sfx_back();
              longan::ui_library_set_filter(0);
            } else if (!want_back) b_btn = false;
            x_btn = want_x;
          } else {
            // Library screen: 4-column grid nav (L/R ±1, U/D ±4), A Play, X Exe, Y Rescan, Del Uninstall, B Home
            if (step_lt && !g_games.empty() && g_selected > 0) --g_selected;
            if (step_rt && !g_games.empty() && g_selected + 1 < (int)g_games.size()) ++g_selected;
            if (step_up && !g_games.empty()) g_selected = std::max(0, g_selected - 4);
            if (step_dn && !g_games.empty())
              g_selected = std::min((int)g_games.size() - 1, g_selected + 4);
            static bool del_k_was = false;
            const bool want_del = !km_lock && launcher_key(0x2E /*VK_DELETE*/);
            if (want_del && !del_k_was) {
              del_k_was = true;
              handle_delete_game(g_selected);
            } else if (!want_del) {
              del_k_was = false;
            }
            static bool mods_btn_was = false;
            const bool want_mods =
                (((b & XINPUT_GAMEPAD_BACK) && !(b & (XINPUT_GAMEPAD_START | XINPUT_GAMEPAD_X))) ||
                 (!km_lock && launcher_key(0x4D /*VK_M*/)));
            if (want_mods && !mods_btn_was) {
              mods_btn_was = true;
              longan::ui_sfx_confirm();
              cycle_selected_mods(g_selected);
            } else if (!want_mods) {
              mods_btn_was = false;
            }
            if (want_go && !a_btn) {
              a_btn = true;
              if (!g_games.empty()) {
                const auto& gm = g_games[g_selected];
                if (gm.is_external && !gm.win32_readable && !gm.usb_id.empty()) {
                  longan::usb_storage::start_install_by_id(gm.usb_id, gm.name);
                } else {
                  g_pending_launch = {gm.name, {}, {}};
                  longan::ui_toast(L"Launching " + u82ws(gm.name) + L"…", 3.0f);
                }
              }
            } else if (!want_go) a_btn = false;
            if (want_x && !x_btn) {
              x_btn = true;
              longan::ui_sfx_confirm();
              cycle_selected_exe(g_selected, 1);
            } else if (!want_x) x_btn = false;
            if (want_st && !y_btn) {
              y_btn = true;
              longan::usb_storage::poll(true);
              rescan_games("manual");
              longan::ui_sfx_confirm();
              longan::ui_toast(L"Library rescanned: " + std::to_wstring(g_games.size()) + L" games", 2.5f);
            } else if (!want_st) y_btn = false;
            if (want_back && !b_btn) {
              b_btn = true;
              longan::ui_sfx_back();
              on_screen_enter(longan::UI_SHELF);
            } else if (!want_back) b_btn = false;
          }
        } else if (!g_guest_running.load() && g_screen == longan::UI_TOOLS) {
          // Tools / Transfer / Logs screen: U/D select tool, A run tool,
          // X/Y scroll log up/down, B Home
          if (step_up) longan::ui_tools_nav_up();
          if (step_dn) longan::ui_tools_nav_down();
          if (want_go && !a_btn) {
            a_btn = true;
            run_console_tool(longan::ui_tools_selected());
          } else if (!want_go) a_btn = false;
          if (want_x && !x_btn) {
            x_btn = true;
            longan::ui_log_scroll(4);
          } else if (!want_x) x_btn = false;
          if (want_st && !y_btn) {
            y_btn = true;
            longan::ui_log_scroll(-4);
          } else if (!want_st) y_btn = false;
          if (want_back && !b_btn) {
            b_btn = true;
            if (g_tools_view == tools_view::mods_detail) {
              g_tools_view = tools_view::mods_games;
              g_tool_result.clear();
              longan::ui_set_tools({}, 0, g_tool_result);
              sync_tools_list();
              longan::ui_sfx_back();
            } else if (g_tools_view == tools_view::mods_games) {
              g_tools_view = tools_view::root;
              g_tool_result.clear();
              longan::ui_set_tools({}, 0, g_tool_result);
              sync_tools_list();
              longan::ui_sfx_back();
            } else {
              on_screen_enter(longan::UI_SHELF);
            }
          } else if (!want_back) b_btn = false;
        } else if (!g_guest_running.load() && g_screen == longan::UI_SETTINGS) {
          if (longan::motion::session.editing) {
            auto& editor = longan::motion::editor;
            if (step_up || step_dn)
              editor.move(step_up ? -1 : 1);
            if (step_lt || step_rt)
              editor.activate(step_lt ? -1 : 1, false);
            if (want_x && !x_btn)
              editor.select_tab(editor.tab + 1);
            if (want_go && !a_btn)
              editor.activate(1, true);
            if (want_back && !b_btn)
              longan::motion::session.cancel();
            x_btn = want_x;
            a_btn = want_go;
            b_btn = want_back;
          } else {
            // settings screen nav: up/down select (auto-repeat), LR edit + persist,
            // A toggle, Y reset defaults, B Home
            if (step_up || step_dn) {
              g_set_selected = longan::ui_settings_step(step_up ? -1 : 1);
              longan::ui_set_settings(g_set_rows, g_set_count, g_set_selected);
            }
            if (want_x && !x_btn) {
              g_set_selected = longan::ui_settings_next_section();
              longan::ui_set_settings(g_set_rows, g_set_count, g_set_selected);
            }
            x_btn = want_x;
            if (step_lt && edit_setting_row(-1))
              apply_settings_rows();
            if (step_rt && edit_setting_row(1))
              apply_settings_rows();
            if (want_go && !a_btn) {
              a_btn = true;
              if (g_set_selected == longan::k_feedback_setting_row)
                longan::ui_feedback_open();
              else if (edit_setting_row(1))
                apply_settings_rows();
            } else if (!want_go)
              a_btn = false;
            if (want_st && !y_btn) {
              y_btn = true;
              request_settings_reset();
            } else if (!want_st)
              y_btn = false;
            if (want_back && !b_btn) {
              b_btn = true;
              on_screen_enter(longan::UI_SHELF);
            } else if (!want_back)
              b_btn = false;
          }
        } else if (!g_guest_running.load() && g_screen == longan::UI_STEAM) {
          // Steam's Room: D-pad/arrows navigate focus zones (sidebar/content/overlay),
          // A/Enter opens detail or activates, X/R refreshes library, Y generates QR,
          // Esc/B closes detail overlay or buy QR (stays on screen if no overlay).
          if (step_up) longan::ui_steam_nav_up();
          if (step_dn) longan::ui_steam_nav_down();
          if (step_lt) longan::ui_steam_nav_left();
          if (step_rt) longan::ui_steam_nav_right();
          static bool search_enter_was = false, search_erase_was = false;
          const bool search_enter = search_typing && launcher_key(0x0d);
          const bool search_erase = search_typing && launcher_key(0x08);
          const bool submit = search_enter && !search_enter_was;
          if (search_erase && !search_erase_was) longan::ui_steam_search_erase();
          search_enter_was = search_enter;
          search_erase_was = search_erase;
          const bool want_ref = !search_typing && (want_x || (!km_lock && launcher_key('R')));
          if (want_ref && !x_btn) {
            x_btn = true;
            longan::steam_client_refresh_remote(
                []() { g_steam_needs_rescan.store(true); });
            longan::ui_toast(L"Refreshing Steam library…", 2.4f);
          } else if (!want_ref) {
            x_btn = false;
          }
          if (want_go && !a_btn) {
            a_btn = true;
            dispatch_steam_click(longan::ui_steam_activate());
          } else if (!want_go && !launcher_key(0x0d)) a_btn = false;
          if (submit) {
            a_btn = true;
            longan::ui_steam_search_submit();
          }
          if (!search_typing && want_st && !y_btn) {
            y_btn = true;
            steam_begin();
            longan::ui_toast(L"Generating Steam Mobile QR code…", 2.5f);
          } else if (!want_st) y_btn = false;
          if (want_back && !b_btn) {
            b_btn = true;
            longan::ui_steam_back();
          } else if (!want_back) b_btn = false;
        } else {
          a_btn = b_btn = x_btn = y_btn = false;
        }
        if (want_mm && !rs_btn) {
          rs_btn = true;
          g_mouse_mode = !g_mouse_mode;
        } else if (!want_mm) rs_btn = false;

        // gamepad-as-mouse + virtual KBM (KBM games without a real mouse/KB)
        if (pad_ok && g_mouse_mode) {
          mm_was_active = true;
          const auto pointer_settings = longan::settings_get();
          const int deadzone = 32767 * pointer_settings.input_deadzone / 100;
          const float dt = mm_last_motion_ms
              ? std::min<ULONGLONG>(now_input_ms - mm_last_motion_ms, 50) * 0.001f
              : 1.0f / 60.0f;
          mm_last_motion_ms = now_input_ms;
          const float speed = (0.25f + 0.015f * pointer_settings.mouse_speed) * 1400.0f;
          const auto pointer_delta = [&](int stick, float& fraction) {
            const int magnitude = std::max(0, std::abs(stick) - deadzone);
            const float motion = speed * dt * magnitude / (32767 - deadzone);
            fraction += stick < 0 ? -motion : motion;
            const int pixels = static_cast<int>(fraction);
            fraction -= pixels;
            return pixels;
          };
          const int dx = pointer_delta(xs.Gamepad.sThumbRX, mm_px);
          const int dy = pointer_delta(-static_cast<int>(xs.Gamepad.sThumbRY), mm_py);
          if (dx || dy) trt_input_mouse_delta_raw(dx, dy);

          const bool rt = xs.Gamepad.bRightTrigger >
                          XINPUT_GAMEPAD_TRIGGER_THRESHOLD;
          const bool lt = xs.Gamepad.bLeftTrigger >
                          XINPUT_GAMEPAD_TRIGGER_THRESHOLD;
          const bool rb = (b & XINPUT_GAMEPAD_RIGHT_SHOULDER) != 0;
          if (rt != mm_was_rt) {
            const bool transitioned = trt_input_mouse_button(0, rt);
            mm_was_rt = rt;
            // Pad-driven virtual pointer click in the launcher: dispatch
            // the release as a launcher click, like the physical-mouse
            // PointerReleased path and the KBM path do. The virtual click
            // used to stop here (only a guest message was posted), so a
            // pad click never activated the UI element under the cursor.
            if (!rt && transitioned && !g_guest_running.load()) launcher_click();
          }
          if (lt != mm_was_lt) { trt_input_mouse_button(1, lt); mm_was_lt = lt; }
          if (rb != mm_was_rb) { trt_input_mouse_button(2, rb); mm_was_rb = rb; }

          if (g_guest_running.load()) {
            const bool k_w = xs.Gamepad.sThumbLY > 14000;
            const bool k_s = xs.Gamepad.sThumbLY < -14000;
            const bool k_d = xs.Gamepad.sThumbLX > 14000;
            const bool k_a = xs.Gamepad.sThumbLX < -14000;
            const bool k_ent = (b & XINPUT_GAMEPAD_A) != 0;
            const bool k_esc = (b & XINPUT_GAMEPAD_B) != 0;
            const bool k_spc = (b & XINPUT_GAMEPAD_X) != 0;
            const bool k_e = (b & XINPUT_GAMEPAD_Y) != 0;
            const bool k_tab = (b & XINPUT_GAMEPAD_LEFT_SHOULDER) != 0;
            const bool k_shf = (b & XINPUT_GAMEPAD_LEFT_THUMB) != 0;
            const bool k_r = (b & XINPUT_GAMEPAD_DPAD_LEFT) != 0;
            const bool k_f = (b & XINPUT_GAMEPAD_DPAD_RIGHT) != 0;
            if (k_w != mm_was_w) { trt_input_key_event('W', k_w); mm_was_w = k_w; }
            if (k_s != mm_was_s) { trt_input_key_event('S', k_s); mm_was_s = k_s; }
            if (k_a != mm_was_ak) { trt_input_key_event('A', k_a); mm_was_ak = k_a; }
            if (k_d != mm_was_d) { trt_input_key_event('D', k_d); mm_was_d = k_d; }
            if (k_ent != mm_was_a) { trt_input_key_event(0x0D, k_ent); mm_was_a = k_ent; }
            if (k_esc != mm_was_b) { trt_input_key_event(0x1B, k_esc); mm_was_b = k_esc; }
            if (k_spc != mm_was_x) { trt_input_key_event(0x20, k_spc); mm_was_x = k_spc; }
            if (k_e != mm_was_y) { trt_input_key_event('E', k_e); mm_was_y = k_e; }
            if (k_tab != mm_was_lb) { trt_input_key_event(0x09, k_tab); mm_was_lb = k_tab; }
            if (k_shf != mm_was_ls) { trt_input_key_event(0xA0, k_shf); mm_was_ls = k_shf; }
            if (k_r != mm_was_dl) { trt_input_key_event('R', k_r); mm_was_dl = k_r; }
            if (k_f != mm_was_dr) { trt_input_key_event('F', k_f); mm_was_dr = k_f; }
            const int wheel_direction = ((b & XINPUT_GAMEPAD_DPAD_UP) != 0) -
                                        ((b & XINPUT_GAMEPAD_DPAD_DOWN) != 0);
            if (wheel_direction &&
                (wheel_direction != mm_wheel_direction || now_input_ms >= mm_next_wheel_ms)) {
              trt_input_wheel(120 * wheel_direction);
              mm_next_wheel_ms = now_input_ms +
                  static_cast<ULONGLONG>(std::clamp(280 - 2 * pointer_settings.wheel_speed, 80, 278));
            }
            mm_wheel_direction = wheel_direction;
          }
        } else if (mm_was_active) {
          mm_was_active = false;
          mm_wheel_direction = 0;
          mm_next_wheel_ms = 0;
          mm_last_motion_ms = 0;
          mm_px = mm_py = 0.f;
          if (mm_was_rt) { trt_input_mouse_button(0, false); mm_was_rt = false; }
          if (mm_was_lt) { trt_input_mouse_button(1, false); mm_was_lt = false; }
          if (mm_was_rb) { trt_input_mouse_button(2, false); mm_was_rb = false; }
          if (mm_was_w) { trt_input_key_event('W', false); mm_was_w = false; }
          if (mm_was_s) { trt_input_key_event('S', false); mm_was_s = false; }
          if (mm_was_ak) { trt_input_key_event('A', false); mm_was_ak = false; }
          if (mm_was_d) { trt_input_key_event('D', false); mm_was_d = false; }
          if (mm_was_a) { trt_input_key_event(0x0D, false); mm_was_a = false; }
          if (mm_was_b) { trt_input_key_event(0x1B, false); mm_was_b = false; }
          if (mm_was_x) { trt_input_key_event(0x20, false); mm_was_x = false; }
          if (mm_was_y) { trt_input_key_event('E', false); mm_was_y = false; }
          if (mm_was_lb) { trt_input_key_event(0x09, false); mm_was_lb = false; }
          if (mm_was_ls) { trt_input_key_event(0xA0, false); mm_was_ls = false; }
          if (mm_was_dl) { trt_input_key_event('R', false); mm_was_dl = false; }
          if (mm_was_dr) { trt_input_key_event('F', false); mm_was_dr = false; }
        }
      }

      // ---- launch handoff (web + pad) ----
      if (!g_guest_running.load()) {
        longan::portal_drop_poll(g_local_state, g_portal_games_dir);
        longan::usb_storage::poll_folder_picker();
        if (longan::usb_storage::poll()) rescan_games("usb-poll");
        {
          std::string u_id, u_name;
          if (longan::webxfer_poll_usb_install(&u_id, &u_name)) {
            longan::usb_storage::start_install_by_id(u_id, u_name);
          }
        }
        {
          std::string tmsg;
          if (longan::usb_storage::poll_install_finished(&tmsg)) {
            longan::usb_storage::poll(true);
            rescan_games("install");
            if (!tmsg.empty()) longan::ui_toast(u82ws(tmsg), 3.4f);
          }
        }
        // Rescan debounce + scope (item 4): uploads request a rescan per
        // file, and a full rescan re-walks every root + drive on the UI
        // thread — the prime wedge suspect. Pending rescans coalesce and
        // fire at most once per 2 s; when every pending change is for the
        // same game, only that game's dir is re-scanned.
        {
          std::string rescan_game;
          if (longan::webxfer_poll_rescan(&rescan_game)) {
            m_rescan_pending = true;
            if (rescan_game.empty()) {
              m_rescan_pending_full = true;
            } else if (m_rescan_pending_game.empty()) {
              m_rescan_pending_game = rescan_game;
            } else if (m_rescan_pending_game != rescan_game) {
              // two different games changed: scope is lost, rescan the root
              m_rescan_pending_full = true;
              m_rescan_pending_game.clear();
            }
          }
          const ULONGLONG now_ms = (ULONGLONG)GetTickCount64();
          if (m_rescan_pending && now_ms - g_last_rescan_ms >= 2000ull) {
            m_rescan_pending = false;
            if (m_rescan_pending_full) {
              m_rescan_pending_full = false;
              m_rescan_pending_game.clear();
              longan::usb_storage::poll(true);
              rescan_games("webxfer");
            } else if (!m_rescan_pending_game.empty()) {
              const std::string game = m_rescan_pending_game;
              m_rescan_pending_game.clear();
              // A transfer just landed: arm the in-console autopilot for it.
              longan::host_ap_arm(game);
              longan::log_line(("host: autopilot armed for " + game).c_str());
              rescan_one_game(game, "install");
              longan::ui_toast(L"Transfer ready: " + u82ws(game), 3.5f);
            }
          }
        }
        std::string webname;
        if (longan::webxfer_poll_launch(&webname)) {
          g_pending_launch = {webname, {}, {}};
          longan::host_ap_on_launch(webname);
          if (g_setup_active && g_setup_done) {
            g_setup_active = false;
            longan::ui_dismiss_first_run();
          }
          bool found = false;
          for (const auto& ge : g_games)
            if (_stricmp(ge.name.c_str(), webname.c_str()) == 0) { found = true; break; }
          if (!found) rescan_games("launch-miss");
        }
        if (!g_pending_launch.name.empty()) {
          const auto request = std::move(g_pending_launch);
          g_pending_launch = {};
          const auto& want = request.name;
          const auto matches_request = [&](const game_entry& game) {
            if (!request.directory.empty())
              return !game.dir.empty() && _stricmp(game.dir.c_str(), request.directory.c_str()) == 0;
            return _stricmp(game.name.c_str(), want.c_str()) == 0;
          };
          const bool shelf_hit = std::any_of(g_games.begin(), g_games.end(), matches_request);
          if (!shelf_hit && request.directory.empty()) {
            // console reality: the shelf's FindFirstFileA scan can come up
            // empty while the web dashboard's enumeration lists the game —
            // fall back to the webxfer's own list so a web launch NEVER
            // drops silently
            char wexe[1024] = {};
            std::string wdir;
            if (longan::webxfer_find_game(want.c_str(), wexe, sizeof(wexe), &wdir)) {
              std::string dir_rel = want;
              for (char& c : dir_rel) if (c == '/') c = '\\';
              game_entry fge;
              fge.name = want;
              fge.exe = wexe;
              fge.exes.push_back(wexe);
              fge.dir = wdir.empty()
                  ? g_games_dir + std::string(1, static_cast<char>(92)) + dir_rel
                  : wdir;
              fge.input_mode = "auto";
              char found_line[192];
              snprintf(found_line, sizeof(found_line),
                       "shelf: %s -> %s (web list fallback)", want.c_str(), wexe);
              longan::log_line(found_line);
              g_games.push_back(std::move(fge));
              ++g_games_revision;
            } else {
              char drop[160];
              snprintf(drop, sizeof(drop),
                       "launch %s: game not found on shelf or web list", want.c_str());
              longan::log_line(drop);
              longan::webxfer_set_launch_result(want, "not found");
              longan::host_ap_on_result(want, "not found");
            }
          }
          if (!shelf_hit && !request.directory.empty()) {
            longan::ui_toast(L"Steam install is no longer in the game library", 4.0f);
            longan::webxfer_set_launch_result(want, "install no longer available");
          }
          for (const auto& ge : g_games) {
            if (matches_request(ge)) {
              // The one funnel every launch goes through (shelf Play pill, pad
              // A, overlay switch, Steam install, web dashboard, retry): the
              // loader opens here, on the real launch stage machine.
              longan::launch_stage_begin();
              longan::ui_launch_loader_show(u82ws(want), want);
              // The previous guest thread may still be unwinding after
              // run_game returned (the running flag clears in the lambda's
              // tail, so this join normally returns at once) — but never
              // block the UI thread forever on it: 5 s, then force-kill.
              if (g_guest_thread.joinable()) {
                if (::WaitForSingleObject(g_guest_thread.native_handle(),
                                          5000) == WAIT_OBJECT_0) {
                  g_guest_thread.join();
                } else {
                  force_kill_guest("join timeout");
                }
              }
              set_guest_status("running " + ge.name + "…");
              g_guest_input_mode = longan::resolve_input_mode(
                  longan::settings_get_global().default_input, ge.input_mode);
              g_mouse_mode = g_guest_input_mode == longan::guest_input_mode::pad_as_mouse;
              trt_input_release_all();
              poll_host_gamepads(nullptr, nullptr, true);
              // Start visible. A guest can hide or lock its pointer for mouselook.
              trt_input_reset_cursor_mode(false);
              longan::webxfer_set_running_game(want);
              longan::webxfer_set_launch_result(want, "started");
              longan::host_ap_on_result(want, "started");
              // The webxfer machine matched the log and may have applied a
              // repair; mirror its verdict into the host-side state.
              {
                std::string ap_game, ap_result;
                int ap_attempt = 0;
                longan::webxfer_autopilot_state(&ap_game, &ap_attempt,
                                                &ap_result);
                if (ap_game == want && ap_result == "fix")
                  longan::host_ap_on_fix(ap_attempt);
                else if (ap_game == want &&
                         (ap_result == "no-fix" ||
                          ap_result == "attempt-limit"))
                  longan::host_ap_on_no_fix();
              }
              {
                char ap_msg[192];
                snprintf(ap_msg, sizeof(ap_msg),
                         "host: autopilot status=%s attempt=%d game=%s",
                         g_host_ap.status.c_str(), g_host_ap.attempt,
                         g_host_ap.game.c_str());
                longan::log_line(ap_msg);
              }
              g_running_game_name = want;
              reportable_game = want;
              g_launch_issue_code.store(-1);
              note_launch_started(want);
              g_guest_running.store(true);
              longan::ui_set_running_game(true, u82ws(want));
              const std::string exe = request.executable.empty() ? ge.exe : request.executable;
              const std::string gdir = ge.dir;
              const std::string img = ge.image;
              g_guest_thread = std::thread([want, exe, gdir, img]() {
                // the guest main thread's stack reserve is VA for its
                // lifetime (1 MB Windows default) — charge it here, where
                // the thread is created, and discharge it in the tail
                // (a force-killed thread never runs the tail, but the
                // force-kill path resets the whole budget instead)
                const bool stack_charged =
                    trt_mem_budget_charge_va(1024ull * 1024ull) == 0;
                const auto gr = run_game(want, exe, gdir, img);
                char line[192];
                snprintf(line, sizeof(line), "launch %s: rc=%s (%s)",
                         want.c_str(), trt_errstr(gr.map_rc), gr.detail);
                longan::log_line(line);
                if (gr.map_rc == TRT_OK) {
                  if (gr.detail[0]) {
                    set_guest_status(want + ": " + std::string(gr.detail));
                  } else {
                    set_guest_status(want + ": Finished");
                  }
                } else {
                  set_guest_status(want + ": " +
                                   (gr.detail[0] ? gr.detail : trt_errstr(gr.map_rc)));
                  int64_t no_issue = -1;
                  g_launch_issue_code.compare_exchange_strong(no_issue, static_cast<uint32_t>(gr.map_rc));
                }
                if (stack_charged)
                  trt_mem_budget_discharge_va(1024ull * 1024ull);
                g_running_game_name.clear();
                g_guest_running.store(false);
              });
              break;
            }
          }
        }
      }

      trt_openal_pump(8);
      m_steam_dashboard.tick_connection(GetTickCount64());

      // While a guest owns the host swapchain, do not touch D3D11/DXGI from the UI
      // loop; keep pumping CoreWindow events, XInput, virtual mouse, and OpenAL.
      // EXCEPTION: if the quick menu is open, render it on top of the game.
      if (g_guest_running.load()) {
        dashboard_presents.pause();
        longan::swapchain_suspend_motion();
      }
      if (g_guest_running.load() && g_overlay_open) {
        // Overlay navigation: D-Pad + left stick + keyboard (host-side
        // reads -- the guest is input-starved) + kbm cursor click. The
        // menu itself is composited by the guest's Present hook; this
        // branch only feeds it input and keeps a parked guest's menu
        // alive via the throttled fallback composite.
        static bool ov_up = false, ov_dn = false, ov_go = false,
                    ov_back = false, ov_click = false, ov_lf = false,
                    ov_rt = false;
        XINPUT_STATE ov_xs{};
        ZeroMemory(&ov_xs, sizeof(ov_xs));
        const bool ov_pad = (XInputGetState(0, &ov_xs) == ERROR_SUCCESS);
        const u16 ov_b = ov_pad ? ov_xs.Gamepad.wButtons : 0;
        const bool want_up = (ov_b & XINPUT_GAMEPAD_DPAD_UP) != 0 ||
                             (ov_pad && ov_xs.Gamepad.sThumbLY > 16000) ||
                             trt_key_down_host(0x26 /*VK_UP*/) ||
                             trt_key_down_host('W');
        const bool want_dn = (ov_b & XINPUT_GAMEPAD_DPAD_DOWN) != 0 ||
                             (ov_pad && ov_xs.Gamepad.sThumbLY < -16000) ||
                             trt_key_down_host(0x28 /*VK_DOWN*/) ||
                             trt_key_down_host('S');
        // Left/Right: value adjustment on the TFX page (internal res,
        // sharpness); a no-op on every other page (ui_overlay_adjust answers
        // none there), so the wiring is unconditional like Up/Down.
        const bool want_lf = (ov_b & XINPUT_GAMEPAD_DPAD_LEFT) != 0 ||
                             (ov_pad && ov_xs.Gamepad.sThumbLX < -16000) ||
                             trt_key_down_host(0x25 /*VK_LEFT*/) ||
                             trt_key_down_host('A');
        const bool want_rt = (ov_b & XINPUT_GAMEPAD_DPAD_RIGHT) != 0 ||
                             (ov_pad && ov_xs.Gamepad.sThumbLX > 16000) ||
                             trt_key_down_host(0x27 /*VK_RIGHT*/) ||
                             trt_key_down_host('D');
        const bool want_go = (ov_b & XINPUT_GAMEPAD_A) != 0 ||
                             trt_key_down_host(0x0D /*VK_RETURN*/) ||
                             trt_key_down_host(0x20 /*VK_SPACE*/);
        const bool want_bk = (ov_b & XINPUT_GAMEPAD_B) != 0 ||
                             trt_key_down_host(0x1B /*VK_ESCAPE*/);
        if (want_up && !ov_up) {
          ov_up = true;
          longan::ui_overlay_nav(-1);
        } else if (!want_up) ov_up = false;
        if (want_dn && !ov_dn) {
          ov_dn = true;
          longan::ui_overlay_nav(1);
        } else if (!want_dn) ov_dn = false;
        if (want_lf && !ov_lf) {
          ov_lf = true;
          execute_overlay_action(longan::ui_overlay_adjust(-1));
        } else if (!want_lf) ov_lf = false;
        if (want_rt && !ov_rt) {
          ov_rt = true;
          execute_overlay_action(longan::ui_overlay_adjust(1));
        } else if (!want_rt) ov_rt = false;
        if (want_go && !ov_go) {
          ov_go = true;
          execute_overlay_action(longan::ui_overlay_activate());
        } else if (!want_go) ov_go = false;
        if (want_bk && !ov_back) {
          ov_back = true;
          if (longan::ui_overlay_back()) overlay_set_open(false);
        } else if (!want_bk) ov_back = false;
        // kbm cursor click: NUMPAD0 is the host click in kbm mode (fed by
        // handle_host_cursor_key into g_km_keys, unaffected by the
        // starve); the physical mouse button is read host-side likewise.
        // launcher_click() fires on release, so the overlay does too.
        const bool click_held = km_key_held(0x60 /*VK_NUMPAD0*/) ||
                                trt_mouse_button_host(0);
        if (!click_held && ov_click) {
          int cx, cy;
          trt_mouse_pos(&cx, &cy);
          execute_overlay_action(longan::ui_overlay_click(cx, cy));
        }
        ov_click = click_held;
        longan::ui_overlay_composite_fallback();
        Sleep(4);
        continue;
      }
      // A launch that has not reached the guest's own code yet is still
      // host-only work (synthesize/depot/mapping): keep the dashboard loop
      // drawing the launch loader with the real stage instead of freezing one
      // frame for the whole launch. From "starting" on, the guest owns the
      // swapchain and this loop stays out of it, exactly as before.
      if (g_guest_running.load() && !g_quick_menu_open &&
          !longan::launch_stage_loader_active()) {
        Sleep(4);
        continue;
      }
      if (g_guest_running.load() && g_quick_menu_open) {
        // Quick menu navigation: D-Pad + Left Stick + Keyboard (Up/Down/Enter/Esc) + Mouse clicks
        static bool qm_up = false, qm_dn = false, qm_go = false, qm_back = false;
        XINPUT_STATE qm_xs{};
        ZeroMemory(&qm_xs, sizeof(qm_xs));
        const bool qm_pad = (XInputGetState(0, &qm_xs) == ERROR_SUCCESS);
        const u16 qm_b = qm_pad ? qm_xs.Gamepad.wButtons : 0;
        const bool want_up = (qm_b & XINPUT_GAMEPAD_DPAD_UP) != 0 ||
                             (qm_pad && qm_xs.Gamepad.sThumbLY > 16000) ||
                             launcher_key(0x26 /*VK_UP*/) || launcher_key('W');
        const bool want_dn = (qm_b & XINPUT_GAMEPAD_DPAD_DOWN) != 0 ||
                             (qm_pad && qm_xs.Gamepad.sThumbLY < -16000) ||
                             launcher_key(0x28 /*VK_DOWN*/) || launcher_key('S');
        const bool want_go = (qm_b & XINPUT_GAMEPAD_A) != 0 ||
                             launcher_key(0x0D /*VK_RETURN*/) ||
                             launcher_key(0x20 /*VK_SPACE*/);
        const bool want_bk = (qm_b & XINPUT_GAMEPAD_B) != 0 ||
                             launcher_key(0x1B /*VK_ESCAPE*/);
        const bool pad_vm =
            (qm_b & XINPUT_GAMEPAD_BACK) && (qm_b & XINPUT_GAMEPAD_START);
        if (want_up && !qm_up) {
          qm_up = true;
          longan::ui_quick_menu_nav_up();
        } else if (!want_up) qm_up = false;
        if (want_dn && !qm_dn) {
          qm_dn = true;
          longan::ui_quick_menu_nav_down();
        } else if (!want_dn) qm_dn = false;
        if (want_go && !qm_go) {
          qm_go = true;
          execute_quick_menu_action(longan::ui_quick_menu_selected());
        } else if (!want_go) qm_go = false;
        if (want_bk && !qm_back) {
          qm_back = true;
          g_quick_menu_open = false;
          longan::ui_set_quick_menu(false);
        } else if (!want_bk) qm_back = false;
        static bool qm_toggle = false;
        if (pad_vm) {
          if (!qm_toggle) {
            qm_toggle = true;
            g_quick_menu_open = false;
            longan::ui_set_quick_menu(false);
          }
        } else {
          qm_toggle = false;
        }
        // sync live Steam persona, friends & unlocked achievements + render overlay
        m_steam_dashboard.update(GetTickCount64(), true);
      if (!g_guest_running.load()) longan::ui_set_running_game(false, {});
        longan::swapchain_restore_d3d11();
        longan::ui_set_screen(longan::UI_QUICKMENU);
        longan::ui_render();
        longan::swapchain_present();  // present paces the menu (see
                                      // swapchain_present: no extra sleep)
        continue;
      }
      // A hidden CoreWindow cannot display launcher frames. Keep servicing LAN
      // controls and CoreWindow events without waiting on the compositor.
      if (!m_window_visible || FAILED(m_graphics_status)) {
        if (dashboard_drawing) {
          dashboard_presents.pause();
          longan::swapchain_suspend_motion();
          if (!m_window_visible) longan::log_line("dashboard: hidden, presentation paused");
          dashboard_drawing = false;
        }
        Sleep(32);
        continue;
      }
      if (!dashboard_drawing) {
        dashboard_drawing = true;
        longan::log_line("dashboard: visible, resuming presentation");
      }
      longan::swapchain_restore_d3d11();
      longan::swapchain_restore_launcher_format();

      if (g_steam_needs_rescan.exchange(false)) {
        rescan_games("steam");
        longan::steam_client_rescan_local();
      }
      m_steam_dashboard.update(GetTickCount64(), false);
      if (!g_guest_running.load()) longan::ui_set_running_game(false, {});

      // ---- UI ----
      const auto now = std::chrono::steady_clock::now();
      static ULONGLONG next_transfer_update = 0;
      static auto last_dashboard_tab = longan::UI_QUICKMENU;
      const ULONGLONG dashboard_now_ms = GetTickCount64();
      const bool tab_changed = g_screen != last_dashboard_tab;
      last_dashboard_tab = g_screen;
      if (tab_changed || dashboard_now_ms >= next_transfer_update) {
        next_transfer_update = dashboard_now_ms + 100;
        const std::string transfer_url = longan::webxfer_url();
        longan::ui_set_transfer(u82ws(transfer_url),
                                 u82ws(longan::webxfer_status_line()));
        uint64_t up_done = 0, up_total = 0;
        std::string up_label;
        longan::webxfer_upload_progress(&up_done, &up_total, &up_label);
        longan::ui_set_upload_progress(up_done, up_total, u82ws(up_label));
        const auto& steam_qr = m_steam_dashboard.sign_in_qr();
        longan::ui_set_qr(g_screen == longan::UI_STEAM && !steam_qr.empty()
                              ? steam_qr : transfer_url);
        if (!g_setup_active) {
          bool copying = false;
          uint64_t copied = 0, total = 0;
          std::string label;
          longan::usb_storage::get_copy_progress(&copying, &copied, &total, &label);
          const float fraction = total ? float(copied) / float(total) : (copying ? .1f : 0.f);
          longan::ui_set_usb_progress(copying, fraction, u82ws(label));
        }
      }
      if (!g_setup_active) {
        const bool inspect = g_screen == longan::UI_LIBRARY && longan::ui_library_filter() == 0;
        m_dashboard_shelf.update(g_games, g_games_revision, g_selected, g_local_state,
                                 inspect, inspect && g_mod_badge_dirty.exchange(false),
                                 dashboard_now_ms);
      }
      if (g_screen == longan::UI_TOOLS && !g_setup_active) {
        if (g_tools_view != tools_view::root) {
          static ULONGLONG s_tools_mods_sync_ms = 0;
          const ULONGLONG now_tm = GetTickCount64();
          if (now_tm - s_tools_mods_sync_ms > 750ull) {
            s_tools_mods_sync_ms = now_tm;
            sync_tools_list();
          }
        }
        static ULONGLONG next_tools_log_update = 0;
        if (tab_changed || dashboard_now_ms >= next_tools_log_update) {
          next_tools_log_update = dashboard_now_ms + 250;
          char logbuf[16384];
          longan::log_get_recent(logbuf, sizeof(logbuf), 60);
          std::vector<std::wstring> tail;
          const char* entry = logbuf;
          while (*entry) {
            const char* end = strchr(entry, '\n');
            std::string one = end ? std::string(entry, end - entry) : std::string(entry);
            if (!one.empty()) tail.push_back(u82ws(one));
            if (!end) break;
            entry = end + 1;
          }
          longan::ui_set_log_tail(tail);
        }
      }
      const double t_sec = std::chrono::duration<double>(now - launcher_start).count();
      static ULONGLONG accessibility_poll = 0;
      if (GetTickCount64() >= accessibility_poll) {
        accessibility_poll = GetTickCount64() + 3000;
        update_system_motion_setting();
      }
      longan::motion::gallery_page =
          longan::motion::session.editing && longan::motion::editor.tab == 0
              ? longan::motion::gallery_start(longan::motion::session.draft.effect)
              : -1;
      longan::motion::focused = g_input_focused;
      longan::swapchain_render_frame(t_sec, g_screen != longan::UI_STEAM);
      longan::ui_render();
      if (longan::swapchain_present()) {
        const auto sample = dashboard_presents.record(std::chrono::steady_clock::now());
        if (sample) {
          longan::ui_set_fps(static_cast<float>(sample->fps));
          if (dashboard_now_ms >= next_dashboard_report && longan::trt_settings_show_sysinfo()) {
            next_dashboard_report = dashboard_now_ms + 10000;
            char line[160];
            snprintf(line, sizeof(line),
                     "dashboard: present calls/s=%.1f p95=%ums worst=%.1fms over_50ms=%u",
                     sample->fps, sample->p95_ms, sample->worst_ms, sample->over_50ms);
            longan::log_line(line);
          }
        }
      }
    }
  }

  bool m_web_keys[256]{};
  bool m_web_buttons[5]{};
  bool m_mouse_device_available = false;
  winrt::Windows::Devices::Input::MouseDevice m_mouse_device{nullptr};
  winrt::Windows::UI::Input::KeyboardDeliveryInterceptor m_keyboard_interceptor{nullptr};
  winrt::event_token m_kd{}, m_ku{}, m_cr{}, m_pp{}, m_pr{}, m_pm{}, m_pw{},
      m_pe{}, m_mm{}, m_focus{}, m_input_enabled{}, m_visibility{}, m_ikd{}, m_iku{}, m_aka{};
};

} // namespace

// .243 FIX 41: see src/trt/images.cpp trt_tls_foreign_repair_if_needed.
extern "C" int trt_tls_foreign_repair_if_needed(CONTEXT* ctx);
// .245 FIX 43: TLS-array forensics for faults the repair cannot see.
extern "C" void trt_tls_dump_slot(const char* tag, CONTEXT* ctx);
// .247 FIX 45: hardware write-watchpoint trap on TEB+0x58.
extern "C" int trt_tls_flip_trap(void* writer_pc);

// Startup crash guard: top-level Vectored Exception Handler that captures any
// fault before or during window/Direct3D initialization and writes a post-mortem
// log into tiramisu_startup_crash.log in LocalState (or working dir).
static LONG WINAPI startup_veh_filter(EXCEPTION_POINTERS* ep) {
  if (!ep || !ep->ExceptionRecord) return EXCEPTION_CONTINUE_SEARCH;
  const DWORD code = ep->ExceptionRecord->ExceptionCode;
  // .247 FIX 45: the TEB+0x58 write-watchpoint (pe_loader arms Dr0 per
  // guest thread) traps the OS flipping the TLS array ON the write.
  // Handle it first: revert foreign flips before a single guest
  // instruction can run through the small foreign array.
  if (code == STATUS_SINGLE_STEP) {
    // .280 FIX 70: Die .34-Runde bewies einen LIVE-LOCK am VM-Thread:
    // seine erste Gast-Betreuung (Trampoline-Swap) triegger den TEB+0x58-
    // Watchpoint, und das Loggen/Dispatch INNERHALB der Trap-Behandlung
    // re-triggert ihn REKURSIV (Trap -> tlsdbg/Gast-Dispatch -> Swap-
    // Schreibvorgang -> Trap ...) - der Thread drehte ab ~2.55s endlos
    // (exakt der deterministische Logging-Todespunkt), waehrend die JVM
    // weiterlief. Idiom: L0 im CONTEXT clearen, BEVOR der Handler laeuft
    // (das OS wendet es beim Continue an) - der re-ausgefuehrte Swap-
    // Schreibvorgang UND jede verschachtelte Dispatch waehrend der
    // Behandlung koennen nicht erneut triggern. Der Fix-46-Epoch-Sync
    // re-armiert den Watchpoint beim naechsten TLS-Epoch-Wechsel; bis
    // dahin faellt dieser Thread auf die Fault-Reparatur (Fix 41)
    // zurueck. Ein Schuss, keine Schleife.
    if (ep->ContextRecord) ep->ContextRecord->Dr7 &= ~1u;
    if (trt_tls_flip_trap((void*)(ep->ContextRecord ? ep->ContextRecord->Rip : 0))) {
      if (ep->ContextRecord) ep->ContextRecord->Dr6 = 0;
      return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (ep->ContextRecord) ep->ContextRecord->Dr7 |= 1u;  // not our trap: keep armed
  }
  // .243 FIX 41: the OS TLS machinery can re-point TEB+0x58 at a small
  // foreign array mid-guest-run; the guest's next high static-TLS read
  // then faults. Repair FIRST - before any crash logging - so the
  // idempotent instruction can restart on the restored pointer (and
  // re-pointed array registers) instead of tearing the session down.
  if (code == STATUS_ACCESS_VIOLATION && ep->ContextRecord &&
      trt_tls_foreign_repair_if_needed(ep->ContextRecord)) {
    return EXCEPTION_CONTINUE_EXECUTION;
  }
  if (code == STATUS_ACCESS_VIOLATION && ep->ExceptionRecord->NumberParameters >= 2) {
    const DWORD prior_error = ::GetLastError();
    const bool resumed = trt_va_handle_deferred_data_fault(
        ep->ExceptionRecord->ExceptionInformation[1],
        static_cast<u32>(ep->ExceptionRecord->ExceptionInformation[0])) != 0;
    ::SetLastError(prior_error);
    if (resumed) return EXCEPTION_CONTINUE_EXECUTION;
  }
  if (code == 0x80000001 /* STATUS_GUARD_PAGE_VIOLATION */) {
    // PAGE_GUARD: raise once, strip the guard bit, continue execution.
    trt_core_log("veh: STATUS_GUARD_PAGE_VIOLATION -> continuing (guard page hit)");
    return EXCEPTION_CONTINUE_EXECUTION;
  }
  if (code == STATUS_ACCESS_VIOLATION && ep->ContextRecord) {
    const CONTEXT* ctx = ep->ContextRecord;
    static std::atomic<bool> s_jvm_fault_dumped{false};
    if (!s_jvm_fault_dumped.load(std::memory_order_relaxed) &&
        (ctx->Rax == 9ull || ctx->Rbx == 9ull) &&
        trt_jvm_diag_dump_fault(ctx->Rip, ctx->Rax, ctx->Rbx, ctx->Rcx,
                                ctx->Rdx, ctx->Rbp, ctx->R14, ctx->R15,
                                nullptr) == 1) {
      s_jvm_fault_dumped.store(true, std::memory_order_relaxed);
    }
  }
  if (code == 0x406D1388 /* SetThreadName */ &&
      ep->ExceptionRecord && ep->ExceptionRecord->NumberParameters >= 2) {
    // .325 DIAG: capture the thread name so PARKED/spin lines can name
    // the waiter; the exception is raised on the thread being named.
    const char* name =
        (const char*)(uintptr_t)ep->ExceptionRecord->ExceptionInformation[1];
    if (name && name[0]) {
      MEMORY_BASIC_INFORMATION nmbi{};
      if (VirtualQuery(name, &nmbi, sizeof(nmbi)) &&
          nmbi.State == MEM_COMMIT &&
          (nmbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) == 0) {
        char buf[40];
        size_t n = 0;
        for (; n < sizeof(buf) - 1 && name[n]; ++n) {
          if ((u8)name[n] < 0x20 || (u8)name[n] > 0x7e) break;
          buf[n] = name[n];
        }
        buf[n] = 0;
        if (n) trt_thread_note_name(trt_GetCurrentThreadId(), buf);
      }
    }
    return EXCEPTION_CONTINUE_SEARCH;
  }
  if (code == 0x000006BA /* RPC_S_SERVER_UNAVAILABLE */ ||
      code == 0x000006BE /* RPC_S_CALL_FAILED */ ||
      code == 0x80000003 /* STATUS_BREAKPOINT */) {
    return EXCEPTION_CONTINUE_SEARCH;
  }
  if (code != STATUS_ACCESS_VIOLATION &&
      code != STATUS_ILLEGAL_INSTRUCTION &&
      code != STATUS_DATATYPE_MISALIGNMENT &&
      code != STATUS_IN_PAGE_ERROR &&
      code != STATUS_STACK_OVERFLOW) {
    return EXCEPTION_CONTINUE_SEARCH;
  }

  // The unwind itself can fault if the stack is damaged. Avoid
  // recursively entering the crash logger in that case.
  static std::atomic_flag recording = ATOMIC_FLAG_INIT;
  if (recording.test_and_set(std::memory_order_acquire))
    return EXCEPTION_CONTINUE_SEARCH;

  char buf[512];
  if (code == 0xC000001Dul) {
    snprintf(buf, sizeof(buf),
             "FIRST CHANCE EXCEPTION: STATUS_ILLEGAL_INSTRUCTION (0xC000001D) at addr=%p\n",
             ep->ExceptionRecord->ExceptionAddress);
  } else {
    snprintf(buf, sizeof(buf),
             "FIRST CHANCE EXCEPTION: code=0x%08lx addr=%p\n",
             (unsigned long)code, ep->ExceptionRecord->ExceptionAddress);
  }

  // Cap per-session startup crash log entries so an exception storm cannot
  // fill LocalState or stall the process on synchronous fopen/fflush.
  static std::atomic<unsigned> veh_log_count{0};
  const unsigned logged_n = veh_log_count.fetch_add(1, std::memory_order_relaxed);
  if (logged_n >= 64) {
    recording.clear(std::memory_order_release);
    return EXCEPTION_CONTINUE_SEARCH;
  }
  std::string crash_path = g_local_state.empty() ? "tiramisu_startup_crash.log"
                                                 : (g_local_state + "\\tiramisu_startup_crash.log");
  FILE* fp = fopen(crash_path.c_str(), logged_n == 0 ? "w" : "a");
  if (fp) {
    // .249 FIX 47: header FIRST and flushed immediately - the .12/.13
    // sessions proved whole entries silently vanish when the fault's
    // host-copy AV lands inside this writer (a nested exception preempts
    // the fclose and the buffered entry dies with it: tlsdiag ran, yet
    // neither the file entry nor the crashlog line appeared).
    fputs(buf, fp);
    fflush(fp);
  }
  // .245 FIX 43: the repair above declined (TEB already healthy) - dump the
  // TLS arrays' slot 1025 so the log names the stale cached array's content.
  trt_tls_dump_slot("guest-av", ep->ContextRecord);
  if (fp) {
    if (ep->ContextRecord) {
      char gprs[256];
      snprintf(gprs, sizeof(gprs),
               "GPRs: rip=%llx rsp=%llx rax=%llx rcx=%llx rdx=%llx\n",
               (unsigned long long)ep->ContextRecord->Rip,
               (unsigned long long)ep->ContextRecord->Rsp,
               (unsigned long long)ep->ContextRecord->Rax,
               (unsigned long long)ep->ContextRecord->Rcx,
               (unsigned long long)ep->ContextRecord->Rdx);
      fputs(gprs, fp);
      fprintf(fp, "  THREAD: tid=%lu\n", (unsigned long)::GetCurrentThreadId());
      {
        // .240: print the TLS state for EVERY faulting thread as ONE
        // consistent snapshot. The .239 getter synced (and could grow) the
        // state between reading `active` and printing `guest`/`cap`, so the
        // line mixed pre- and post-mutation values. Pure observer now:
        // active == guest => the per-thread slots array was installed;
        // active == native_saved => a native-TLS swap leaked and the guest
        // ran on the OS array; anything else => the live pointer diverged
        // from ts.slots (retired array / foreign allocation). epoch is the
        // epoch this thread last fully synced at; epoch != current global
        // epoch => a sync was pending at fault time.
        void* const active_tls = reinterpret_cast<void*>(__readgsqword(0x58));
        void* guest_tls = nullptr;
        size_t guest_cap = 0;
        u32 guest_epoch = 0;
        int guest_inited = 0;
        trt_guest_tls_state_snapshot(&guest_tls, &guest_cap, &guest_epoch,
                                     &guest_inited);
        void* const native_saved = trt_guest_tls_native_saved();
        fprintf(fp, "  TLS: active=%p guest=%p cap=%llu epoch=%u inited=%d native_saved=%p main_thread=%d proc_heap=%p\n",
                active_tls, guest_tls, (unsigned long long)guest_cap,
                guest_epoch, guest_inited, native_saved,
                (int)(::GetCurrentThreadId() == g_guest_tid), ::GetProcessHeap());
      }

      DWORD64 frames[20]{};
      const int count = capture_fault_stack(ep->ContextRecord, frames, 20);
      for (int i = 0; i < count; ++i) {
        const auto pc = static_cast<uintptr_t>(frames[i]);
        char where[256]{};
        describe_fault_pc(pc, where, sizeof(where));
        fprintf(fp, "  FRAME %d: %s\n", i, where);
      }

      if (ep->ExceptionRecord->NumberParameters >= 2) {
        char access[192];
        snprintf(access, sizeof(access),
                 "  EXCEPTION-ACCESS: operation=%llu target=0x%llx\n",
                 (unsigned long long)ep->ExceptionRecord->ExceptionInformation[0],
                 (unsigned long long)ep->ExceptionRecord->ExceptionInformation[1]);
        fputs(access, fp);
      }
      // The exception callback runs on the faulting thread. Record its
      // readable stack words so a post-mortem identifies the native caller,
      // rather than only the ntdll faulting instruction and registers.
      const uintptr_t sp = (uintptr_t)ep->ContextRecord->Rsp;
      MEMORY_BASIC_INFORMATION mbi{};
      if (::VirtualQuery((const void*)sp, &mbi, sizeof(mbi)) != 0 &&
          mbi.State == MEM_COMMIT &&
          !(mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD))) {
        const uintptr_t base = (uintptr_t)mbi.BaseAddress;
        const uintptr_t end = base + mbi.RegionSize;
        uintptr_t words[12]{};
        if (sp >= base && sp <= end && sizeof(words) <= end - sp) {
          memcpy(words, (const void*)sp, sizeof(words));
          char stack[512];
          snprintf(stack, sizeof(stack),
                   "  STACK: rsp+00=%llx rsp+08=%llx rsp+10=%llx rsp+18=%llx rsp+20=%llx rsp+28=%llx rsp+30=%llx rsp+38=%llx rsp+40=%llx rsp+48=%llx rsp+50=%llx rsp+58=%llx\n",
                   (unsigned long long)words[0], (unsigned long long)words[1],
                   (unsigned long long)words[2], (unsigned long long)words[3],
                   (unsigned long long)words[4], (unsigned long long)words[5],
                   (unsigned long long)words[6], (unsigned long long)words[7],
                   (unsigned long long)words[8], (unsigned long long)words[9],
                   (unsigned long long)words[10], (unsigned long long)words[11]);
          fputs(stack, fp);
        }
      }
    }
    fflush(fp);
    fclose(fp);
    // .248 FIX 46: the .12 session proved the crash file can end up with
    // fewer entries than faults the writer handled (tlsdiag ran for the
    // JavaMain faults, yet the pulled file held only the boot-noise entry).
    // Name every written entry and every fopen failure so the next round
    // can distinguish truncated-by-new-session, failed append, lost buffer.
    {
      char wbuf[160];
      snprintf(wbuf, sizeof(wbuf), "crashlog: wrote entry #%u tid=%lu mode=%c",
               logged_n, (unsigned long)::GetCurrentThreadId(),
               logged_n == 0 ? 'w' : 'a');
      longan::log_line(wbuf);
    }
  } else {
    char ebuf[384];
    snprintf(ebuf, sizeof(ebuf),
             "crashlog: fopen FAILED path=%s mode=%c gle=%lu",
             crash_path.c_str(), logged_n == 0 ? 'w' : 'a',
             (unsigned long)::GetLastError());
    longan::log_line(ebuf);
  }
  if (!g_local_state.empty()) {
    longan::crash_report_input rep;
    char why[352];
    char top_where[256] = "unknown";
    if (ep->ExceptionRecord) {
      describe_fault_pc(reinterpret_cast<uintptr_t>(ep->ExceptionRecord->ExceptionAddress),
                        top_where, sizeof(top_where));
    }
    snprintf(why, sizeof(why), "startup veh fault: 0x%08lx at %s",
             (unsigned long)code, top_where);
    rep.reason = why;
    if (ep->ContextRecord) {
      const CONTEXT& c = *ep->ContextRecord;
      char d[512];
      snprintf(d, sizeof(d),
               "rip=%llx rsp=%llx rbp=%llx rax=%llx\n"
               "rbx=%llx rcx=%llx rdx=%llx rsi=%llx\n"
               "rdi=%llx r8=%llx r9=%llx r10=%llx\n"
               "r11=%llx r12=%llx r13=%llx r14=%llx r15=%llx",
               (unsigned long long)c.Rip, (unsigned long long)c.Rsp,
               (unsigned long long)c.Rbp, (unsigned long long)c.Rax,
               (unsigned long long)c.Rbx, (unsigned long long)c.Rcx,
               (unsigned long long)c.Rdx, (unsigned long long)c.Rsi,
               (unsigned long long)c.Rdi, (unsigned long long)c.R8,
               (unsigned long long)c.R9, (unsigned long long)c.R10,
               (unsigned long long)c.R11, (unsigned long long)c.R12,
               (unsigned long long)c.R13, (unsigned long long)c.R14,
               (unsigned long long)c.R15);
      rep.detail = d;
    }
    rep.settings_ini = longan::settings_get().to_ini();
    char tail[8192] = {};
    longan::log_get_recent(tail, sizeof(tail));
    rep.log_tail = tail;
    longan::crash_report_write(g_local_state, rep);
  }
  longan::log_line(buf);
  recording.clear(std::memory_order_release);
  return EXCEPTION_CONTINUE_SEARCH;
}

// .211 DIAG: host-side unhandled-exception filter. The guest faults
// are caught by guest_seh_filter (call_guest_seh), so anything
// reaching here is a HOST crash (host thread, D3D/GameInput callback,
// COM) -- previously silent (process dies, no fault line, no dump).
// log_line flushes, so the line survives the kill. Returns
// CONTINUE_SEARCH so the OS terminates normally after logging.
static LONG WINAPI host_unhandled_filter(EXCEPTION_POINTERS* ep) {
  if (!ep || !ep->ExceptionRecord) return EXCEPTION_CONTINUE_SEARCH;
  if (ep->ContextRecord &&
      ep->ExceptionRecord->ExceptionCode != EXCEPTION_STACK_OVERFLOW) {
    DWORD64 frames[16] = {};
    const int count = capture_fault_stack(ep->ContextRecord, frames, 16);
    note_fault_frames(static_cast<u32>(ep->ExceptionRecord->ExceptionCode),
                      frames, count);
  }
  checkpoint_outcome(longan::launch_outcome::host_fault, ep->ExceptionRecord->ExceptionCode,
                     reinterpret_cast<uintptr_t>(ep->ExceptionRecord->ExceptionAddress),
                     static_cast<uint32_t>(GetCurrentThreadId()), "host");
  longan::launch_fault_detail_write(
      g_local_state,
      {static_cast<uint32_t>(ep->ExceptionRecord->ExceptionCode),
       static_cast<uint64_t>(reinterpret_cast<uintptr_t>(ep->ExceptionRecord->ExceptionAddress)),
       static_cast<uint32_t>(GetCurrentThreadId())});
  char line[256];
  if (ep->ExceptionRecord && ep->ExceptionRecord->ExceptionCode == 0xC000001Dul) {
    snprintf(line, sizeof(line), "HOST UNHANDLED: STATUS_ILLEGAL_INSTRUCTION (0xC000001D) at addr=%p (unsupported opcode/AVX2 on Jaguar)",
             ep->ExceptionRecord->ExceptionAddress);
  } else {
    snprintf(line, sizeof(line), "HOST UNHANDLED: code=0x%08lx addr=%p",
             (unsigned long)ep->ExceptionRecord->ExceptionCode,
             ep->ExceptionRecord->ExceptionAddress);
  }
  longan::log_line(line);
  if (ep->ContextRecord) {
    const CONTEXT& c = *ep->ContextRecord;
    char g[256];
    snprintf(g, sizeof(g),
             "  HOST GPRs: rip=%llx rsp=%llx rax=%llx rcx=%llx rdx=%llx",
             (unsigned long long)c.Rip, (unsigned long long)c.Rsp,
             (unsigned long long)c.Rax, (unsigned long long)c.Rcx,
             (unsigned long long)c.Rdx);
    longan::log_line(g);
  }
  return EXCEPTION_CONTINUE_SEARCH;
}

// .212 DIAG: host-side exit-path handlers. The guest real CRT (ucrtbase is
// TRT_ROUTE_SYSTEM) shares the process CRT with the host, so a guest exit()
// via the real CRT runs the host atexit list, a guest abort() raises the
// process SIGABRT, and an unhandled C++ exception calls terminate(). These
// log (flushed) so a silent death via any of those paths becomes visible.
static void host_atexit_handler() {
  checkpoint_outcome(longan::launch_outcome::host_exit, 0);
  longan::log_line("host: atexit (clean process exit via real CRT exit())");
}
static void host_terminate_handler() {
  longan::log_line("host: terminate() called (unhandled C++ exception)");
  std::abort();
}
static void host_sigabrt_handler(int) {
  checkpoint_outcome(longan::launch_outcome::host_abort, 3);
  longan::log_line("host: SIGABRT (abort() called via real CRT)");
  std::_Exit(3);
}

int __stdcall wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
  AddVectoredExceptionHandler(1, startup_veh_filter);
  SetUnhandledExceptionFilter(host_unhandled_filter);
  std::atexit(host_atexit_handler);
  std::set_terminate(host_terminate_handler);
  std::signal(SIGABRT, host_sigabrt_handler);
  init_apartment(apartment_type::multi_threaded);

  // Early disk logging: open log immediately on entry before COM/DirectX initialization
  const std::string install_early = package_install_path();
  longan::log_open(install_early);

  // Auto-detect Xbox console hardware generation early
  const auto cons_info = longan::get_detected_console_info();
  {
    char cmsg[512];
    snprintf(cmsg, sizeof(cmsg),
             "console_detect: detected %s (%s, family=%s) | CPU: %s %d cores @ %.2f GHz (AVX2=%d) | GPU: %s (%.2f TF) | RAM: %d MB (Dev Mode budget %d MB) | ESRAM: %d MB",
             cons_info.generation_name, cons_info.codename, cons_info.family_id,
             cons_info.cpu_arch, cons_info.cpu_cores, cons_info.cpu_clock_ghz,
             cons_info.has_avx2 ? 1 : 0, cons_info.gpu_arch, cons_info.gpu_tflops,
             cons_info.total_ram_mb, cons_info.dev_mode_game_budget_mb,
             cons_info.esram_size_mb);
    longan::log_line(cmsg);
  }

  // Console lifetime: the app is suspended when the player leaves it and
  // resumed when they come back. Release held inputs on both edges so a game
  // never resumes with a phantom held button, and log each edge so a freeze
  // after resume has a timestamp to line up with. CoreApplication raises
  // these statically; Current() belongs to Application, not to it.
  try {
    winrt::Windows::ApplicationModel::Core::CoreApplication::Suspending(
        [](const winrt::Windows::Foundation::IInspectable&,
           const winrt::Windows::ApplicationModel::SuspendingEventArgs& e) {
          auto deferral = e.SuspendingOperation().GetDeferral();
          trt_input_release_all();
          {
            char lc[256];
            snprintf(lc, sizeof(lc), "lifecycle: suspending - inputs released game=%s",
                     g_running_game_name.empty() ? "(none)" : g_running_game_name.c_str());
            longan::log_line(lc);
          }
          deferral.Complete();
        });
    winrt::Windows::ApplicationModel::Core::CoreApplication::Resuming(
        [](auto&&, auto&&) {
          trt_input_release_all();  // devices are re-polled on the way back
          {
            char lc[256];
            snprintf(lc, sizeof(lc), "lifecycle: resumed - inputs re-polled game=%s",
                     g_running_game_name.empty() ? "(none)" : g_running_game_name.c_str());
            longan::log_line(lc);
          }
        });
    winrt::Windows::ApplicationModel::Core::CoreApplication::EnteredBackground(
        [](auto&&, auto&&) {
          trt_input_release_all();
          {
            char lc[256];
            snprintf(lc, sizeof(lc), "lifecycle: entered background - inputs released game=%s",
                     g_running_game_name.empty() ? "(none)" : g_running_game_name.c_str());
            longan::log_line(lc);
          }
        });
    winrt::Windows::ApplicationModel::Core::CoreApplication::LeavingBackground(
        [](auto&&, auto&&) {
          {
            char lc[256];
            snprintf(lc, sizeof(lc), "lifecycle: leaving background game=%s",
                     g_running_game_name.empty() ? "(none)" : g_running_game_name.c_str());
            longan::log_line(lc);
          }
        });
  } catch (...) {
    longan::log_line("lifecycle: no CoreApplication suspend hook on this host");
  }
  CoreApplication::Run(make<tiramisu_host>());
  return 0;
}

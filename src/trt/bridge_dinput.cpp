// tiramisu/src/trt/bridge_dinput.cpp
// DirectInput 8 for the guest.
//
// Most PC games read the mouse and keyboard through DirectInput 8, not
// through Win32 messages. Without it a game boots and gets NO input at
// all - so this bridge is what makes the mouse actually move on screen.
//
// Two COM objects with the SDK's exact vtables:
//   IDirectInput8W          3 + 8  slots
//   IDirectInputDevice8W    3 + 31 slots
//   IDirectInputEffect      3 + 10 slots (force feedback -> Xbox rumble)
// The device hands out the classic states: DIMOUSESTATE (dx/dy/buttons)
// and the 256-byte keyboard state (indexed by DIK scan code).
//
// Ported from Wine 12.0-rc1 (commit 42c95e676ec8d00245af5839d39ba330dc6576d0):
//   dlls/dinput/device.c      -- GetDeviceData / queue_event / SetProperty
//                                semantics, DIERR_* values
//   dlls/dinput/data_formats.c -- c_dfDIKeyboard / c_dfDIMouse /
//                                c_dfDIMouse2 / c_dfDIJoystick /
//                                c_dfDIJoystick2 object tables
//   dlls/dinput/effect.c      -- IDirectInputEffect behaviour
//   include/dinput.h          -- DI_* / DIEFT_* / DIGFFS_* / DIPH_* /
//                                DIPROP_* constants and struct layouts
//
// What is real here:
//  - Buffered input: Poll() diffs the live state against the previous
//    snapshot and queues DIDEVICEOBJECTDATA events into a ring sized by
//    DIPROP_BUFFERSIZE (default 0 = not buffered, DIERR_NOTBUFFERED).
//    GetDeviceData follows Wine: Poll first, copy min(queued, *count),
//    DI_BUFFEROVERFLOW (S_FALSE) when the ring wrapped, DIGDD_PEEK keeps
//    the events, otherwise the tail advances.
//  - Data formats: SetDataFormat validates DIDATAFORMAT (dwSize, dwObjSize
//    == 24, dwDataSize, dwNumObjs) and stores the rgodf table; event
//    offsets come from that table, falling back to the standard offsets
//    for the five known formats. Unknown formats -> DIERR_INVALIDPARAM.
//  - Properties: DIPROP_BUFFERSIZE / AXISMODE / DEADZONE / SATURATION /
//    RANGE / FFGAIN are stored per device (and per axis where the DIPROP
//    header selects one) and honoured by GetDeviceState / rumble.
//    Unknown property GUIDs -> DIERR_UNSUPPORTED (never a fake DI_OK).
//  - Force feedback: CreateEffect builds a real IDirectInputEffect for the
//    seven rumble-mappable types (ConstantForce, RampForce, Sine, Square,
//    Triangle, SawtoothUp, SawtoothDown); Start() drives the Xbox motors
//    from the effect magnitude (scaled by FFGAIN), Stop() clears them.
//    Condition effects (Spring/Damper/Inertia/Friction) and CustomForce
//    have no rumble equivalent: CreateEffect returns DIERR_UNSUPPORTED
//    for them, honestly, instead of a silent no-op effect.
//  - Four gamepads: pads 0-3 each get their own device object + GUID;
//    EnumDevices emits one entry per connected pad; CreateDevice resolves
//    the pad from the GUID. Keyboard/mouse are singletons as before.
//  - GetObjectInfo answers BYOFFSET/BYID for every object of every kind.
//  - FindDevice resolves by name or GUID; EnumDevicesBySemantics walks
//    the devices through the game's callback. ConfigureDevices and
//    RunControlPanel have no UI on a console -> DIERR_UNSUPPORTED.
#include "bridge_dinput.h"
#include "bridge_ole.h"
#include "thunk.h"
#include "input.h"

#include <stdio.h>
#include <atomic>
#include <stdlib.h>
#include <string.h>

// user32 vk<->scan source of truth (defined in input.cpp/bridge_user32.cpp)
extern "C" u32 TRT_STDCALL trt_MapVirtualKeyW(u32 code, u32 type);
extern "C" u64 TRT_STDCALL trt_GetTickCount64(void);

namespace {
// named-line logging (fail-visible surface, same shape as the other bridges)
void di_log(const char* s) { trt_core_log(s); }
#define log_line(s_) di_log(s_)

namespace {

constexpr int E_NOTIMPL_ = 0x80004001;
constexpr int DI_OK_ = 0;
constexpr int DI_BUFFEROVERFLOW_ = 1;  // S_FALSE
constexpr int DIERR_NOTFOUND_ = 0x80070002;
constexpr int DIERR_INVALIDPARAM_ = 0x80070057;
constexpr int DIERR_UNSUPPORTED_ = 0x80004001;
constexpr int DIERR_NOTBUFFERED_ = 0x80040207;
constexpr int DIERR_NOTACQUIRED_ = 0x80070005;
constexpr int DIERR_INPUTLOST_ = 0x8007006F;
constexpr int DIERR_ACQUIRED_ = 0x800700AA;  // ERROR_BUSY
constexpr int E_POINTER_ = 0x80004003;
constexpr int DIERR_OBJECTNOTFOUND_ = 0x80070002;
constexpr u32 kInfinite = 0xFFFFFFFFu;
constexpr u32 kDigddPeek = 0x00000001u;

// the keyboard and mouse GUIDs (dinput.h)
// GUID_SysKeyboard {6F1D2B61-D5A0-11CF-BFC7-444553540000} (in-memory GUID)
const u8 k_guid_keyboard[16] = {0x61, 0x2B, 0x1D, 0x6F, 0xA0, 0xD5, 0xCF,
                                0x11, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54,
                                0x00, 0x00};
// GUID_SysMouse {6F1D2B60-D5A0-11CF-BFC7-444553540000} (in-memory GUID)
const u8 k_guid_mouse[16] = {0x60, 0x2B, 0x1D, 0x6F, 0xA0, 0xD5, 0xCF, 0x11,
                             0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00};
// Tiramisu Virtual Xbox Controller GUIDs, one per pad (last byte = pad+1)
const u8 k_guid_gamepad_base[16] = {0x54, 0x49, 0x52, 0x41, 0x4D, 0x49, 0x53, 0x55,
                                    0x50, 0x41, 0x44, 0x30, 0x00, 0x00, 0x00, 0x01};
// Effect GUIDs (dinput.h): GUID_ConstantForce .. GUID_CustomForce.
// In-memory form: Data1/Data2/Data3 little-endian, Data4 as written.
const u8 k_guid_effects[7][16] = {
  {0x20,0x1C,0x54,0x13, 0x33,0x8E, 0xD0,0x11, 0x9A,0xD0,0x00,0xA0,0xC9,0xA0,0x6E,0x35},  // ConstantForce
  {0x21,0x1C,0x54,0x13, 0x33,0x8E, 0xD0,0x11, 0x9A,0xD0,0x00,0xA0,0xC9,0xA0,0x6E,0x35},  // RampForce
  {0x22,0x1C,0x54,0x13, 0x33,0x8E, 0xD0,0x11, 0x9A,0xD0,0x00,0xA0,0xC9,0xA0,0x6E,0x35},  // Square
  {0x23,0x1C,0x54,0x13, 0x33,0x8E, 0xD0,0x11, 0x9A,0xD0,0x00,0xA0,0xC9,0xA0,0x6E,0x35},  // Sine
  {0x24,0x1C,0x54,0x13, 0x33,0x8E, 0xD0,0x11, 0x9A,0xD0,0x00,0xA0,0xC9,0xA0,0x6E,0x35},  // Triangle
  {0x25,0x1C,0x54,0x13, 0x33,0x8E, 0xD0,0x11, 0x9A,0xD0,0x00,0xA0,0xC9,0xA0,0x6E,0x35},  // SawtoothUp
  {0x26,0x1C,0x54,0x13, 0x33,0x8E, 0xD0,0x11, 0x9A,0xD0,0x00,0xA0,0xC9,0xA0,0x6E,0x35},  // SawtoothDown
};
const char* k_effect_names[7] = {
  "Constant Force", "Ramp Force", "Square", "Sine", "Triangle",
  "Sawtooth Up", "Sawtooth Down",
};
// DIEFT_* classes for the seven effects above.
const u32 k_effect_types[7] = { 1, 2, 3, 3, 3, 3, 3 };  // const, ramp, periodic x5
// Object GUIDs (dinput.h GUID_XAxis .. GUID_POV).
const u8 k_guid_xaxis[16] = {0xE0,0x02,0x6D,0xA3, 0xF3,0xC9, 0xCF,0x11, 0xBF,0xC7,0x44,0x45,0x53,0x54,0x00,0x00};
const u8 k_guid_yaxis[16] = {0xE1,0x02,0x6D,0xA3, 0xF3,0xC9, 0xCF,0x11, 0xBF,0xC7,0x44,0x45,0x53,0x54,0x00,0x00};
const u8 k_guid_zaxis[16] = {0xE2,0x02,0x6D,0xA3, 0xF3,0xC9, 0xCF,0x11, 0xBF,0xC7,0x44,0x45,0x53,0x54,0x00,0x00};
const u8 k_guid_rxaxis[16] = {0xE3,0x02,0x6D,0xA3, 0xF3,0xC9, 0xCF,0x11, 0xBF,0xC7,0x44,0x45,0x53,0x54,0x00,0x00};
const u8 k_guid_ryaxis[16] = {0xE4,0x02,0x6D,0xA3, 0xF3,0xC9, 0xCF,0x11, 0xBF,0xC7,0x44,0x45,0x53,0x54,0x00,0x00};
const u8 k_guid_rzaxis[16] = {0xE5,0x02,0x6D,0xA3, 0xF3,0xC9, 0xCF,0x11, 0xBF,0xC7,0x44,0x45,0x53,0x54,0x00,0x00};
const u8 k_guid_button[16] = {0xE7,0x02,0x6D,0xA3, 0xF3,0xC9, 0xCF,0x11, 0xBF,0xC7,0x44,0x45,0x53,0x54,0x00,0x00};
const u8 k_guid_key[16] = {0xE8,0x02,0x6D,0xA3, 0xF3,0xC9, 0xCF,0x11, 0xBF,0xC7,0x44,0x45,0x53,0x54,0x00,0x00};
const u8 k_guid_pov[16] = {0xE9,0x02,0x6D,0xA3, 0xF3,0xC9, 0xCF,0x11, 0xBF,0xC7,0x44,0x45,0x53,0x54,0x00,0x00};

enum device_kind { DEV_KEYBOARD = 1, DEV_MOUSE = 2, DEV_GAMEPAD = 3 };

// DIDEVICEOBJECTDATA (24 bytes on 64-bit): dwOfs, dwData, dwTimeStamp,
// dwSequence, uAppData.
struct di_obj_data {
  u32 ofs, data, timestamp, sequence;
  void* app_data;
};
// One stored data-format object: DIOBJECTDATAFORMAT (24 bytes).
struct di_obj_fmt {
  const void* pguid;
  u32 ofs, type, flags;
};

constexpr int kMaxRing = 1024;
constexpr int kMaxFmtObjs = 256;  // c_dfDIKeyboard is the largest SDK table
constexpr int kMaxEffects = 16;
constexpr int kMaxAxes = 8;

struct dinput_effect;

struct dinput_device {
  const void** vtbl;
  u32 refcount;
  u32 kind;         // device_kind
  u32 acquired;
  u32 coop_level;
  u32 pad_index;    // gamepad only: 0..3
  // -- buffered input --
  u32 buffer_size;  // DIPROP_BUFFERSIZE (0 = not buffered)
  di_obj_data* ring;
  u32 ring_head, ring_tail;
  bool ring_overflow;
  u32 sequence;
  // -- previous snapshot for Poll() diffing --
  u8 prev_keys[256];
  i32 pending_mx, pending_my, pending_mz;  // polled relative motion awaiting state
  u8 prev_mbuttons[8];
  i32 prev_axes[kMaxAxes];
  u32 prev_pov;
  u8 prev_buttons[32];
  bool have_prev;
  // -- data format --
  u32 fmt_data_size;   // dwDataSize of the active format (0 = default)
  u32 fmt_num_objs;
  di_obj_fmt fmt_objs[kMaxFmtObjs];
  // -- properties --
  u32 axis_mode;       // DIPROP_AXISMODE: 0 absolute, 1 relative
  u32 deadzone[kMaxAxes];    // DIPROP_DEADZONE, 0..10000 (default 0)
  u32 saturation[kMaxAxes];  // DIPROP_SATURATION, 0..10000 (default 10000)
  i32 range_min[kMaxAxes], range_max[kMaxAxes];  // DIPROP_RANGE (default 0..65535)
  u32 ff_gain;         // DIPROP_FFGAIN, 0..10000 (default 10000)
  // -- force feedback --
  dinput_effect* effects[kMaxEffects];
  u32 effect_count;
};

struct dinput_object {
  const void** vtbl;
  u32 refcount;
};

// IDirectInputEffect (13 slots: IUnknown + 10).
struct dinput_effect {
  const void** vtbl;
  u32 refcount;
  dinput_device* device;
  u8 guid[16];
  u32 eff_type;       // DIEFT_* class
  int eff_index;      // index into k_guid_effects, -1 if unknown
  bool playing;
  // Stored DIEFFECT (80 bytes on 64-bit) + type-specific params.
  u32 duration, sample_period, gain;
  u32 trigger_button, trigger_repeat;
  u32 start_delay;
  i32 magnitude;      // constant: lMagnitude; periodic: dwMagnitude
  i32 magnitude2;     // ramp: lEnd; periodic: lOffset
  u32 phase, period;  // periodic
};

// DIMOUSESTATE: LONG lX, lY, lZ + BYTE rgbButtons[8] (0x80 = down)
struct mouse_state {
  i32 lX;
  i32 lY;
  i32 lZ;
  u8 rgbButtons[8];
};

// DIJOYSTATE (80 bytes) / DIJOYSTATE2 prefix (matches standard Win32 dinput.h layout)
struct joy_state {
  i32 lX;
  i32 lY;
  i32 lZ;
  i32 lRx;
  i32 lRy;
  i32 lRz;
  i32 rglSlider[2];
  u32 rgdwPOV[4];
  u8 rgbButtons[128];
  // DIJOYSTATE2 extra fields ignored unless buffer >= 272
  i32 lVX, lVY, lVZ, lVRx, lVRy, lVRz, rglVSlider[2];
  i32 lAX, lAY, lAZ, lARx, lARy, lARz, rglASlider[2];
  i32 lFX, lFY, lFZ, lFRx, lFRy, lFRz, rglFSlider[2];
};

// the objects and vtables are defined further down
extern dinput_device g_dev_keyboard;
extern dinput_device g_dev_mouse;
extern dinput_device g_dev_gamepad[4];
extern const void* g_di8_vtbl[11];
extern const void* g_didev_vtbl[34];
extern const void* g_dieffect_vtbl[13];

// ---- helpers ----
void di_init_device(dinput_device* d, u32 kind, u32 pad) {
  d->vtbl = g_didev_vtbl;
  d->refcount = 1;
  d->kind = kind;
  d->pad_index = pad;
  d->axis_mode = (kind == DEV_MOUSE) ? 1u : 0u;  // mouse relative by default
  d->ff_gain = 10000u;
  for (int i = 0; i < kMaxAxes; ++i) {
    d->deadzone[i] = 0;
    d->saturation[i] = 10000u;
    d->range_min[i] = 0;
    d->range_max[i] = 65535;
  }
}

// Queue one buffered event (Wine queue_event semantics: drop silently when
// not buffered or already overflowed; set the overflow flag when full).
void di_queue_event(dinput_device* d, u32 ofs, u32 data) {
  if (!d->buffer_size || !d->ring || d->ring_overflow) return;
  u32 next = (d->ring_head + 1) % d->buffer_size;
  if (next == d->ring_tail) { d->ring_overflow = true; return; }
  di_obj_data& e = d->ring[d->ring_head];
  e.ofs = ofs;
  e.data = data;
  e.timestamp = (u32)trt_GetTickCount64();
  e.sequence = d->sequence++;
  e.app_data = nullptr;
  d->ring_head = next;
}

// Find the dwOfs for an object in the stored data format: match by
// (type, instance). type is the DIDFT_* low byte; instance is bits 8..23.
// Returns -1 when the format has no such object.
i32 di_format_offset(dinput_device* d, u32 type, u32 instance) {
  for (u32 i = 0; i < d->fmt_num_objs; ++i) {
    u32 t = d->fmt_objs[i].type;
    if ((t & 0xFFu) == type && ((t >> 8) & 0xFFFFu) == instance)
      return (i32)d->fmt_objs[i].ofs;
  }
  u32 seen = 0;
  for (u32 i = 0; i < d->fmt_num_objs; ++i) {
    u32 t = d->fmt_objs[i].type;
    if ((t & 0xFFu) == type && ((t >> 8) & 0xFFFFu) == 0xFFFFu) {
      if (seen++ == instance) return (i32)d->fmt_objs[i].ofs;  // DIDFT_ANYINSTANCE object
    }
  }
  return -1;
}
// Standard offsets (c_dfDIKeyboard / c_dfDIMouse / c_dfDIJoystick) used
// when no format is set or the format lacks the object.
i32 di_default_offset(dinput_device* d, u32 type, u32 instance) {
  if (d->kind == DEV_KEYBOARD) {
    if (type == 0x0Cu) return (i32)instance;  // DIDFT_BUTTON: ofs = DIK
  } else if (d->kind == DEV_MOUSE) {
    if (type == 0x03u) {  // DIDFT_AXIS
      if (instance == 0) return 0;   // X
      if (instance == 1) return 4;   // Y
      if (instance == 2) return 8;   // Z
    }
    if (type == 0x0Cu && instance < 8) return (i32)(12 + instance);
  } else {
    if (type == 0x03u && instance < 6) return (i32)(instance * 4);  // X Y Z Rx Ry Rz
    if (type == 0x10u && instance == 0) return 32;  // DIDFT_POV
    if (type == 0x0Cu && instance < 32) return (i32)(48 + instance);
  }
  return -1;
}
i32 di_object_offset(dinput_device* d, u32 type, u32 instance) {
  i32 ofs = di_format_offset(d, type, instance);
  if (ofs >= 0) return ofs;
  return di_default_offset(d, type, instance);
}

// Apply DIPROP_DEADZONE / SATURATION / RANGE to a gamepad axis value that
// is already in [0, 65535] with centre 32767.
i32 di_apply_axis_props(dinput_device* d, int axis, i32 v) {
  i32 dz = (i32)d->deadzone[axis];
  i32 sat = (i32)d->saturation[axis];
  i32 centred = v - 32767;
  i32 abs_c = centred < 0 ? -centred : centred;
  i32 dz_abs = dz * 32767 / 10000;
  i32 sat_abs = sat * 32767 / 10000;
  if (abs_c <= dz_abs) return 32767;
  if (sat_abs > dz_abs && abs_c >= sat_abs) return centred < 0 ? 0 : 65535;
  i32 scaled = (abs_c - dz_abs) * 32767 / (sat_abs > dz_abs ? (sat_abs - dz_abs) : 32767);
  if (scaled > 32767) scaled = 32767;
  i32 out = 32767 + (centred < 0 ? -scaled : scaled);
  // DIPROP_RANGE remap.
  i32 lo = d->range_min[axis], hi = d->range_max[axis];
  // 64-bit intermediate: out * (hi - lo) overflows i32 for wide DIPROP_RANGE.
  if (hi > lo) out = lo + (i32)(((long long)out * (hi - lo)) / 65535);
  if (out < lo) out = lo;
  if (out > hi) out = hi;
  return out;
}

static i32 norm_di_axis(i16 v, bool invert) {
  i32 s = invert ? -(i32)v : (i32)v;
  i32 out = s + 32768;
  if (out < 0) out = 0;
  if (out > 65535) out = 65535;
  return out;
}

// ---- IUnknown (shared by all objects) ----
int TRT_GUEST_ABI di_QueryInterface(void* self, const u8* riid, void** out) {
  (void)riid;
  if (out) *out = self;
  return DI_OK_;
}
u32 TRT_GUEST_ABI di_AddRef(void* self) {
  u32* r = (u32*)self;   // refcount is the second field of all objects
  return ++r[1];
}
u32 TRT_GUEST_ABI di_Release(void* self) {
  u32* r = (u32*)self;
  return r[1] ? --r[1] : 0;
}

// ---- IDirectInput8 ----
int TRT_GUEST_ABI di_CreateDevice(void* self, const u8* guid, void** out_device,
                                  void* unk) {
  (void)self; (void)unk;
  if (!out_device) return DIERR_INVALIDPARAM_;
  if (guid && memcmp(guid, k_guid_mouse, 16) == 0) {
    *out_device = &g_dev_mouse;
  } else if (guid && memcmp(guid, k_guid_keyboard, 16) == 0) {
    *out_device = &g_dev_keyboard;
  } else if (guid && memcmp(guid, k_guid_gamepad_base, 15) == 0 &&
             guid[15] >= 1 && guid[15] <= 4) {
    *out_device = &g_dev_gamepad[guid[15] - 1];
  } else {
    *out_device = &g_dev_mouse;
  }
  return DI_OK_;
}

static void fill_di_dev_inst(void* dst_raw, const u8* guid, u32 dev_type,
                             const char* name) {
  // DIDEVICEINSTANCEW (1080 bytes) or DIDEVICEINSTANCEA (580 bytes)
  u8* d = (u8*)dst_raw;
  u32 sz = *(u32*)d;
  if (sz < 40u) return;
  memset(d + 4, 0, sz - 4);
  memcpy(d + 4, guid, 16);
  memcpy(d + 20, guid, 16);
  memcpy(d + 36, &dev_type, 4);
  if (sz >= 1080u) {
    u16* inst = (u16*)(d + 40);
    u16* prod = (u16*)(d + 560);
    for (int i = 0; name[i] && i < 259; ++i) {
      inst[i] = (u16)(u8)name[i];
      prod[i] = (u16)(u8)name[i];
    }
  } else if (sz >= 580u) {
    char* inst = (char*)(d + 40);
    char* prod = (char*)(d + 300);
    for (int i = 0; name[i] && i < 259; ++i) {
      inst[i] = name[i];
      prod[i] = name[i];
    }
  }
}

bool di_guid_for_pad(u32 pad, u8 out[16]) {
  memcpy(out, k_guid_gamepad_base, 16);
  out[15] = (u8)(pad + 1);
  return true;
}

int TRT_GUEST_ABI di_EnumDevices(void* self, u32 type, void* callback,
                                 void* context, u32 flags) {
  (void)self; (void)flags;
  if (!callback) return DIERR_INVALIDPARAM_;
  using cb_t = int (TRT_GUEST_ABI*)(const void*, void*);
  u8 buf[1120];
  auto emit = [&](const u8* guid, u32 dev_type, const char* name) -> int {
    memset(buf, 0, sizeof(buf));
    u32 sz = 1080u;
    memcpy(buf, &sz, 4);
    fill_di_dev_inst(buf, guid, dev_type, name);
    return ((cb_t)callback)(buf, context);
  };
  // DI8DEVCLASS_ALL (0), DI8DEVCLASS_DEVICE (1), DI8DEVCLASS_POINTER (2),
  // DI8DEVCLASS_KEYBOARD (3), DI8DEVCLASS_GAMECTRL (4)
  if (type == 0 || type == 2) {
    if (emit(k_guid_mouse, 0x00000212u, "Tiramisu Mouse") == 0) return DI_OK_;
  }
  if (type == 0 || type == 3) {
    if (emit(k_guid_keyboard, 0x00000413u, "Tiramisu Keyboard") == 0) return DI_OK_;
  }
  if (type == 0 || type == 4) {
    for (u32 pad = 0; pad < 4; ++pad) {
      if (!trt_pad_connected(pad)) continue;
      u8 guid[16];
      di_guid_for_pad(pad, guid);
      char name[48];
      if (pad == 0) snprintf(name, sizeof(name), "Xbox Controller (Tiramisu)");
      else snprintf(name, sizeof(name), "Xbox Controller (Tiramisu) #%u", pad + 1);
      if (emit(guid, 0x00010215u, name) == 0) return DI_OK_;
    }
  }
  return DI_OK_;
}

int TRT_GUEST_ABI di_GetDeviceStatus(void* self, const u8* guid) {
  (void)self;
  if (guid && memcmp(guid, k_guid_gamepad_base, 15) == 0 &&
      guid[15] >= 1 && guid[15] <= 4) {
    return trt_pad_connected(guid[15] - 1) ? DI_OK_ : 1;  // 1 = DISCONNECTED
  }
  return DI_OK_;  // keyboard/mouse always attached
}
int TRT_GUEST_ABI di_RunControlPanel(void*, void*, u32) { return DIERR_UNSUPPORTED_; }
int TRT_GUEST_ABI di_Initialize(void*, void*, u32) { return DI_OK_; }

bool di_name_matches(const u16* name, const char* want) {
  if (!name) return false;
  for (int i = 0; ; ++i) {
    u16 c = name[i];
    char w = want[i];
    if (c >= 'a' && c <= 'z') c -= 32;
    if (w >= 'a' && w <= 'z') w -= 32;
    if (c != (u16)(u8)w) return false;
    if (!w) return true;
  }
}
int TRT_GUEST_ABI di_FindDevice(void*, const u8* guid, const u16* name, u8* out) {
  if (out) {
    if (guid && memcmp(guid, k_guid_mouse, 16) == 0) { memcpy(out, guid, 16); return DI_OK_; }
    if (guid && memcmp(guid, k_guid_keyboard, 16) == 0) { memcpy(out, guid, 16); return DI_OK_; }
    if (guid && memcmp(guid, k_guid_gamepad_base, 15) == 0 && guid[15] >= 1 && guid[15] <= 4) {
      memcpy(out, guid, 16); return DI_OK_;
    }
    if (di_name_matches(name, "Tiramisu Mouse")) { memcpy(out, k_guid_mouse, 16); return DI_OK_; }
    if (di_name_matches(name, "Tiramisu Keyboard")) { memcpy(out, k_guid_keyboard, 16); return DI_OK_; }
    if (di_name_matches(name, "Xbox Controller (Tiramisu)")) {
      memcpy(out, k_guid_gamepad_base, 16); return DI_OK_;
    }
    for (u32 pad = 1; pad < 4; ++pad) {
      char want[48];
      snprintf(want, sizeof(want), "Xbox Controller (Tiramisu) #%u", pad + 1);
      if (di_name_matches(name, want)) {
        u8 g[16]; di_guid_for_pad(pad, g); memcpy(out, g, 16); return DI_OK_;
      }
    }
  }
  return DIERR_NOTFOUND_;
}
int TRT_GUEST_ABI di_EnumDevicesBySemantics(void*, const u16*, void*,
                                            void* callback, void* context, u32) {
  if (!callback) return DIERR_INVALIDPARAM_;
  // Callback: (instance, device, dwFlags, dwRemaining, context).
  using cb_t = int (TRT_GUEST_ABI*)(const void*, void*, u32, u32, void*);
  u8 buf[1120];
  u32 remaining = 2;  // mouse, keyboard, then pads
  for (u32 pad = 0; pad < 4; ++pad) if (trt_pad_connected(pad)) ++remaining;
  auto emit = [&](const u8* guid, u32 dev_type, const char* name, void* dev) -> int {
    memset(buf, 0, sizeof(buf));
    u32 sz = 1080u;
    memcpy(buf, &sz, 4);
    fill_di_dev_inst(buf, guid, dev_type, name);
    --remaining;
    return ((cb_t)callback)(buf, dev, 0, remaining, context);
  };
  if (emit(k_guid_mouse, 0x00000212u, "Tiramisu Mouse", &g_dev_mouse) == 0) return DI_OK_;
  if (emit(k_guid_keyboard, 0x00000413u, "Tiramisu Keyboard", &g_dev_keyboard) == 0) return DI_OK_;
  for (u32 pad = 0; pad < 4; ++pad) {
    if (!trt_pad_connected(pad)) continue;
    u8 guid[16];
    di_guid_for_pad(pad, guid);
    char name[48];
    if (pad == 0) snprintf(name, sizeof(name), "Xbox Controller (Tiramisu)");
    else snprintf(name, sizeof(name), "Xbox Controller (Tiramisu) #%u", pad + 1);
    if (emit(guid, 0x00010215u, name, &g_dev_gamepad[pad]) == 0) return DI_OK_;
  }
  return DI_OK_;
}
int TRT_GUEST_ABI di_ConfigureDevices(void*, void*, void*, u32, void*) {
  return DIERR_UNSUPPORTED_;  // no configuration UI on the console
}

// ---- IDirectInputDevice8 ----
int TRT_GUEST_ABI dd_GetCapabilities(void* self, void* caps) {
  dinput_device* d = (dinput_device*)self;
  if (!caps) return DIERR_INVALIDPARAM_;
  memset(caps, 0, 44);
  u32* c = (u32*)caps;
  c[0] = 44u;  // dwSize = sizeof(DIDEVCAPS)
  c[1] = 0x00000001u;  // DIDC_ATTACHED
  if (d->kind == DEV_KEYBOARD) {
    c[2] = 0x00000413u;
    c[4] = 256u;  // dwButtons
  } else if (d->kind == DEV_MOUSE) {
    c[2] = 0x00000212u;
    c[3] = 3u;    // dwAxes
    c[4] = 5u;    // dwButtons
  } else {
    c[2] = 0x00010215u;  // DI8DEVTYPE_GAMEPAD
    c[3] = 6u;    // dwAxes
    c[4] = 14u;   // dwButtons
    c[5] = 1u;    // dwPOVs
    c[1] |= 0x00000400u;  // DIDC_FORCEFEEDBACK (rumble via XInput motors)
  }
  return DI_OK_;
}

int TRT_GUEST_ABI dd_EnumObjects(void* self, void* cb, void* ctx, u32 flags) {
  (void)flags;
  if (!cb) return DIERR_INVALIDPARAM_;
  dinput_device* d = (dinput_device*)self;
  using enum_obj_cb = int (TRT_GUEST_ABI*)(const void*, void*);
  u8 doi[580];
  auto emit_obj = [&](u32 type_ofs, u32 flags_obj, const u8* guid, const char* name,
                      u16 usage_page, u16 usage) -> int {
    memset(doi, 0, sizeof(doi));
    u32 sz = 580u;  // sizeof(DIDEVICEOBJECTINSTANCEW)
    memcpy(doi + 0, &sz, 4);
    if (guid) memcpy(doi + 4, guid, 16);
    memcpy(doi + 20, &type_ofs, 4);  // dwOfs
    memcpy(doi + 24, &flags_obj, 4); // dwType
    u16* wn = (u16*)(doi + 32);
    for (int i = 0; name[i] && i < 259; ++i) wn[i] = (u16)(u8)name[i];
    u16* up = (u16*)(doi + 564);
    up[0] = usage_page; up[1] = usage;
    return ((enum_obj_cb)cb)(doi, ctx);
  };
  if (d->kind == DEV_KEYBOARD) {
    for (int i = 0; i < 256; ++i) {
      char name[24];
      snprintf(name, sizeof(name), "Key 0x%02X", i);
      if (emit_obj((u32)i, 0x0000000Cu | ((u32)i << 8), k_guid_key, name, 0x0007, 0) == 0)
        return DI_OK_;
    }
    return DI_OK_;
  }
  if (d->kind == DEV_MOUSE) {
    if (emit_obj(0, 0x00000003u, k_guid_xaxis, "X Axis", 0x0001, 0x30) == 0) return DI_OK_;
    if (emit_obj(4, 0x00000103u, k_guid_yaxis, "Y Axis", 0x0001, 0x31) == 0) return DI_OK_;
    if (emit_obj(8, 0x00000203u, k_guid_zaxis, "Z Axis", 0x0001, 0x38) == 0) return DI_OK_;
    for (int i = 0; i < 5; ++i) {
      char name[24];
      snprintf(name, sizeof(name), "Button %d", i);
      if (emit_obj(12u + (u32)i, 0x0000000Cu | ((u32)i << 8), k_guid_button, name, 0x0009, (u16)(i + 1)) == 0)
        return DI_OK_;
    }
    return DI_OK_;
  }
  // Gamepad: 6 axes, 1 POV, 14 buttons.
  if (emit_obj(0, 0x00000003u, k_guid_xaxis, "X Axis", 0x0001, 0x30) == 0) return DI_OK_;
  if (emit_obj(4, 0x00000103u, k_guid_yaxis, "Y Axis", 0x0001, 0x31) == 0) return DI_OK_;
  if (emit_obj(8, 0x00000203u, k_guid_zaxis, "Z Axis", 0x0001, 0x32) == 0) return DI_OK_;
  if (emit_obj(12, 0x00000303u, k_guid_rxaxis, "Rx Axis", 0x0001, 0x33) == 0) return DI_OK_;
  if (emit_obj(16, 0x00000403u, k_guid_ryaxis, "Ry Axis", 0x0001, 0x34) == 0) return DI_OK_;
  if (emit_obj(20, 0x00000503u, k_guid_rzaxis, "Rz Axis", 0x0001, 0x35) == 0) return DI_OK_;
  if (emit_obj(32, 0x00000010u, k_guid_pov, "POV Hat", 0x0001, 0x39) == 0) return DI_OK_;
  for (int i = 0; i < 14; ++i) {
    char name[24];
    snprintf(name, sizeof(name), "Button %d", i);
    if (emit_obj(48u + (u32)i, 0x0000000Cu | ((u32)i << 8), k_guid_button, name, 0x0009, (u16)(i + 1)) == 0)
      return DI_OK_;
  }
  return DI_OK_;
}

// DIPROP header (16 bytes): dwSize, dwHeaderSize, dwObj, dwHow.
// DIPROPDWORD adds dwData (20 bytes total); DIPROPRANGE adds lMin/lMax.
struct diprop_header { u32 size, header_size, obj, how; };
enum : u32 { kDiphDevice = 0, kDiphByoffset = 1, kDiphByid = 2, kDiphByusage = 3 };
// DIPROP ids are small integers passed as the GUID pointer (MAKEDIPROP).
enum : uintptr_t { kPropBuffersize = 1, kPropAxismode = 2, kPropRange = 4, kPropDeadzone = 5, kPropSaturation = 6, kPropFfgain = 7 };

// Resolve a DIPROP header to an axis index (0..5 gamepad, 0..2 mouse), or
// -1 for device-wide / unresolvable. Returns -2 when the header is invalid.
int di_prop_axis(dinput_device* d, const diprop_header* h) {
  if (!h) return -2;
  if (h->how == kDiphDevice) return -1;
  if (h->how == kDiphByoffset) {
    u32 ofs = h->obj;
    if (d->kind == DEV_GAMEPAD) {
      if (ofs < 24 && (ofs % 4) == 0) return (int)(ofs / 4);
      return -2;
    }
    if (d->kind == DEV_MOUSE) {
      if (ofs == 0) return 0; if (ofs == 4) return 1; if (ofs == 8) return 2;
      return -2;
    }
    return -2;
  }
  if (h->how == kDiphByid) {
    u32 type = h->obj & 0xFFu;
    u32 inst = (h->obj >> 8) & 0xFFFFu;
    if (type == 0x03u) return (int)inst;  // DIDFT_AXIS
    return -2;
  }
  return -2;  // BYUSAGE not supported for properties
}

int TRT_GUEST_ABI dd_GetProperty(void* self, const u8* guid, void* prop) {
  dinput_device* d = (dinput_device*)self;
  if (!prop) return DIERR_INVALIDPARAM_;
  uintptr_t id = (uintptr_t)guid;
  u32 sz = *(u32*)prop;
  diprop_header* h = (diprop_header*)prop;
  if (id == kPropBuffersize) {
    if (sz < 20u) return DIERR_INVALIDPARAM_;
    *(u32*)((u8*)prop + 16) = d->buffer_size;
    return DI_OK_;
  }
  if (id == kPropAxismode) {
    if (sz < 20u) return DIERR_INVALIDPARAM_;
    *(u32*)((u8*)prop + 16) = d->axis_mode;
    return DI_OK_;
  }
  if (id == kPropFfgain) {
    if (sz < 20u) return DIERR_INVALIDPARAM_;
    *(u32*)((u8*)prop + 16) = d->ff_gain;
    return DI_OK_;
  }
  if (id == kPropDeadzone || id == kPropSaturation) {
    if (sz < 20u) return DIERR_INVALIDPARAM_;
    int axis = di_prop_axis(d, h);
    if (axis == -2) return DIERR_INVALIDPARAM_;
    u32 v = (axis < 0) ? 0u : (id == kPropDeadzone ? d->deadzone[axis] : d->saturation[axis]);
    *(u32*)((u8*)prop + 16) = v;
    return DI_OK_;
  }
  if (id == kPropRange) {
    if (sz < 24u) return DIERR_INVALIDPARAM_;
    int axis = di_prop_axis(d, h);
    if (axis == -2) return DIERR_INVALIDPARAM_;
    i32 lo = 0, hi = 65535;
    if (axis >= 0) { lo = d->range_min[axis]; hi = d->range_max[axis]; }
    *(i32*)((u8*)prop + 16) = lo;
    *(i32*)((u8*)prop + 20) = hi;
    return DI_OK_;
  }
  return DIERR_UNSUPPORTED_;
}
int TRT_GUEST_ABI dd_SetProperty(void* self, const u8* guid, const void* prop) {
  dinput_device* d = (dinput_device*)self;
  if (!prop) return DIERR_INVALIDPARAM_;
  uintptr_t id = (uintptr_t)guid;
  u32 sz = *(u32*)prop;
  const diprop_header* h = (const diprop_header*)prop;
  if (id == kPropBuffersize) {
    if (sz < 20u) return DIERR_INVALIDPARAM_;
    u32 want = *(const u32*)((const u8*)prop + 16);
    if (want > (u32)kMaxRing) want = (u32)kMaxRing;
    if (want == d->buffer_size) return DI_OK_;
    delete[] d->ring;
    d->ring = nullptr;
    d->ring_head = d->ring_tail = 0;
    d->ring_overflow = false;
    d->buffer_size = want;
    if (want > 0) {
      d->ring = new (std::nothrow) di_obj_data[want];
      if (!d->ring) { d->buffer_size = 0; return (int)0x8007000E; }  // E_OUTOFMEMORY
    }
    return DI_OK_;
  }
  if (id == kPropAxismode) {
    if (sz < 20u) return DIERR_INVALIDPARAM_;
    u32 v = *(const u32*)((const u8*)prop + 16);
    if (v > 1u) return DIERR_INVALIDPARAM_;
    d->axis_mode = v;
    return DI_OK_;
  }
  if (id == kPropFfgain) {
    if (sz < 20u) return DIERR_INVALIDPARAM_;
    u32 v = *(const u32*)((const u8*)prop + 16);
    d->ff_gain = v > 10000u ? 10000u : v;
    return DI_OK_;
  }
  if (id == kPropDeadzone || id == kPropSaturation) {
    if (sz < 20u) return DIERR_INVALIDPARAM_;
    u32 v = *(const u32*)((const u8*)prop + 16);
    if (v > 10000u) return DIERR_INVALIDPARAM_;
    int axis = di_prop_axis(d, h);
    if (axis == -2) return DIERR_INVALIDPARAM_;
    if (axis < 0) {
      for (int i = 0; i < kMaxAxes; ++i) {
        if (id == kPropDeadzone) d->deadzone[i] = v; else d->saturation[i] = v;
      }
    } else {
      if (id == kPropDeadzone) d->deadzone[axis] = v; else d->saturation[axis] = v;
    }
    return DI_OK_;
  }
  if (id == kPropRange) {
    if (sz < 24u) return DIERR_INVALIDPARAM_;
    i32 lo = *(const i32*)((const u8*)prop + 16);
    i32 hi = *(const i32*)((const u8*)prop + 20);
    if (hi <= lo) return DIERR_INVALIDPARAM_;
    int axis = di_prop_axis(d, h);
    if (axis == -2) return DIERR_INVALIDPARAM_;
    if (axis < 0) {
      for (int i = 0; i < kMaxAxes; ++i) { d->range_min[i] = lo; d->range_max[i] = hi; }
    } else {
      d->range_min[axis] = lo; d->range_max[axis] = hi;
    }
    return DI_OK_;
  }
  return DIERR_UNSUPPORTED_;
}
int TRT_GUEST_ABI dd_Poll(void* self);
int TRT_GUEST_ABI dd_Acquire(void* self) {
  dinput_device* d = (dinput_device*)self;
  d->acquired = 1;
  d->have_prev = false;
  d->pending_mx = d->pending_my = d->pending_mz = 0;
  d->ring_head = d->ring_tail = 0;
  d->ring_overflow = false;
  (void)dd_Poll(self);  // baseline now; motion after acquire is not lost
  return DI_OK_;
}
int TRT_GUEST_ABI dd_Unacquire(void* self) {
  ((dinput_device*)self)->acquired = 0;
  return DI_OK_;
}

// GetDeviceState: the state a game actually polls
int TRT_GUEST_ABI dd_GetDeviceState(void* self, u32 size, void* buf) {
  dinput_device* d = (dinput_device*)self;
  if (!buf) return DIERR_INVALIDPARAM_;
  if (d->kind == DEV_MOUSE) {
    if (size < 16u) return DIERR_INVALIDPARAM_;  // sizeof(DIMOUSESTATE)
    mouse_state st{};
    if (d->acquired) {
      (void)dd_Poll(self);
    } else {
      int dx = 0, dy = 0;
      trt_mouse_delta(&dx, &dy);
      d->pending_mx += dx;
      d->pending_my += dy;
      d->pending_mz += trt_mouse_wheel();
    }
    st.lX = d->pending_mx;
    st.lY = d->pending_my;
    st.lZ = d->pending_mz;
    d->pending_mx = d->pending_my = d->pending_mz = 0;
    memset(st.rgbButtons, 0, sizeof(st.rgbButtons));
    if (trt_mouse_button(0)) st.rgbButtons[0] = 0x80;
    if (trt_mouse_button(1)) st.rgbButtons[1] = 0x80;
    if (trt_mouse_button(2)) st.rgbButtons[2] = 0x80;
    if (trt_mouse_button(3)) st.rgbButtons[3] = 0x80;
    if (trt_mouse_button(4)) st.rgbButtons[4] = 0x80;
    memcpy(buf, &st, size < sizeof(st) ? (size_t)size : sizeof(st));
    return DI_OK_;
  }
  if (d->kind == DEV_GAMEPAD) {
    if (size < 80u) return DIERR_INVALIDPARAM_;  // sizeof(DIJOYSTATE) == 80
    u32 pad = d->pad_index;
    joy_state j{};
    j.lX = di_apply_axis_props(d, 0, norm_di_axis(trt_pad_thumb_n(pad, 0), false));
    j.lY = di_apply_axis_props(d, 1, norm_di_axis(trt_pad_thumb_n(pad, 1), true));
    j.lZ = 32768 + ((i32)trt_pad_trigger_n(pad, 0) - (i32)trt_pad_trigger_n(pad, 1)) * 128;
    if (j.lZ < 0) j.lZ = 0;
    if (j.lZ > 65535) j.lZ = 65535;
    j.lZ = di_apply_axis_props(d, 2, j.lZ);
    j.lRx = di_apply_axis_props(d, 3, norm_di_axis(trt_pad_thumb_n(pad, 2), false));
    j.lRy = di_apply_axis_props(d, 4, norm_di_axis(trt_pad_thumb_n(pad, 3), true));
    j.lRz = (i32)trt_pad_trigger_n(pad, 1) * 257;
    j.lRz = di_apply_axis_props(d, 5, j.lRz);
    const bool du = trt_pad_down_n(pad, 0x0001u);
    const bool dd = trt_pad_down_n(pad, 0x0002u);
    const bool dl = trt_pad_down_n(pad, 0x0004u);
    const bool dr = trt_pad_down_n(pad, 0x0008u);
    u32 pov = 0xFFFFFFFFu;
    if (du && dr) pov = 4500u; else if (dr && dd) pov = 13500u;
    else if (dd && dl) pov = 22500u; else if (dl && du) pov = 31500u;
    else if (du) pov = 0u; else if (dr) pov = 9000u;
    else if (dd) pov = 18000u; else if (dl) pov = 27000u;
    j.rgdwPOV[0] = pov;
    j.rgdwPOV[1] = j.rgdwPOV[2] = j.rgdwPOV[3] = 0xFFFFFFFFu;
    static const u16 k_xi_btns[10] = {
        0x1000u, 0x2000u, 0x4000u, 0x8000u, 0x0100u,
        0x0200u, 0x0020u, 0x0010u, 0x0040u, 0x0080u};
    for (int i = 0; i < 10; ++i) {
      if (trt_pad_down_n(pad, k_xi_btns[i])) j.rgbButtons[i] = 0x80u;
    }
    if (trt_pad_trigger_n(pad, 0) > 64) j.rgbButtons[10] = 0x80u;
    if (trt_pad_trigger_n(pad, 1) > 64) j.rgbButtons[11] = 0x80u;
    const size_t copy_sz = size < sizeof(j) ? (size_t)size : sizeof(j);
    memcpy(buf, &j, copy_sz);
    return DI_OK_;
  }
  // Keyboard state is indexed by DirectInput scan code. Keep a small,
  // rate-limited trace so remote keyboard failures can be distinguished from
  // Unity/game-state stalls without flooding the console log.
  if (size < 256) return DIERR_INVALIDPARAM_;
  u8 state[256]{};
  trt_input_copy_dik_state(state);
  static std::atomic<unsigned> keyboard_state_reads{0};
  const unsigned read_no = keyboard_state_reads.fetch_add(1, std::memory_order_relaxed);
  if (read_no < 4 || state[0x1c] || state[0x39] || state[0x2c]) {
    char line[160];
    snprintf(line, sizeof(line),
                  "dinput: keyboard GetDeviceState #%u return=%02x space=%02x z=%02x",
                  read_no + 1, state[0x1c], state[0x39], state[0x2c]);
    log_line(line);
  }
  memcpy(buf, state, sizeof(state));
  return DI_OK_;
}

// Poll: diff the live state against the previous snapshot and queue one
// DIDEVICEOBJECTDATA event per change (Wine's per-device poll, minus the
// hardware read -- the live state IS the hardware here).
int TRT_GUEST_ABI dd_Poll(void* self) {
  dinput_device* d = (dinput_device*)self;
  if (!d->acquired) return DIERR_NOTACQUIRED_;
  if (d->kind == DEV_KEYBOARD) {
    u8 state[256]{};
    trt_input_copy_dik_state(state);
    if (d->have_prev) {
      for (int i = 0; i < 256; ++i) {
        if (state[i] != d->prev_keys[i])
          di_queue_event(d, (u32)di_object_offset(d, 0x0Cu, (u32)i), state[i] ? 0x80u : 0u);
      }
    }
    memcpy(d->prev_keys, state, sizeof(state));
    d->have_prev = true;
    return DI_OK_;
  }
  if (d->kind == DEV_MOUSE) {
    int dx = 0, dy = 0;
    trt_mouse_delta(&dx, &dy);  // consumes host accumulation; pending relative motion is accumulated above
    i32 wheel = trt_mouse_wheel();
    u8 buttons[8] = {};
    for (int i = 0; i < 5; ++i) buttons[i] = trt_mouse_button(i) ? 0x80u : 0u;
    if (d->have_prev) {
      d->pending_mx += dx;
      d->pending_my += dy;
      d->pending_mz += wheel;
      if (dx) di_queue_event(d, (u32)di_object_offset(d, 0x03u, 0), (u32)dx);
      if (dy) di_queue_event(d, (u32)di_object_offset(d, 0x03u, 1), (u32)dy);
      if (wheel) di_queue_event(d, (u32)di_object_offset(d, 0x03u, 2), (u32)wheel);
      for (int i = 0; i < 5; ++i)
        if (buttons[i] != d->prev_mbuttons[i])
          di_queue_event(d, (u32)di_object_offset(d, 0x0Cu, (u32)i), buttons[i]);
    }
    memcpy(d->prev_mbuttons, buttons, sizeof(buttons));
    d->have_prev = true;
    return DI_OK_;
  }
  // Gamepad.
  u32 pad = d->pad_index;
  if (!trt_pad_connected(pad)) return DIERR_INPUTLOST_;
  i32 axes[kMaxAxes];
  axes[0] = di_apply_axis_props(d, 0, norm_di_axis(trt_pad_thumb_n(pad, 0), false));
  axes[1] = di_apply_axis_props(d, 1, norm_di_axis(trt_pad_thumb_n(pad, 1), true));
  axes[2] = 32768 + ((i32)trt_pad_trigger_n(pad, 0) - (i32)trt_pad_trigger_n(pad, 1)) * 128;
  if (axes[2] < 0) axes[2] = 0;
  if (axes[2] > 65535) axes[2] = 65535;
  axes[2] = di_apply_axis_props(d, 2, axes[2]);
  axes[3] = di_apply_axis_props(d, 3, norm_di_axis(trt_pad_thumb_n(pad, 2), false));
  axes[4] = di_apply_axis_props(d, 4, norm_di_axis(trt_pad_thumb_n(pad, 3), true));
  axes[5] = di_apply_axis_props(d, 5, (i32)trt_pad_trigger_n(pad, 1) * 257);
  const bool du = trt_pad_down_n(pad, 0x0001u);
  const bool dd = trt_pad_down_n(pad, 0x0002u);
  const bool dl = trt_pad_down_n(pad, 0x0004u);
  const bool dr = trt_pad_down_n(pad, 0x0008u);
  u32 pov = 0xFFFFFFFFu;
  if (du && dr) pov = 4500u; else if (dr && dd) pov = 13500u;
  else if (dd && dl) pov = 22500u; else if (dl && du) pov = 31500u;
  else if (du) pov = 0u; else if (dr) pov = 9000u;
  else if (dd) pov = 18000u; else if (dl) pov = 27000u;
  u8 buttons[32] = {};
  static const u16 k_xi_btns[10] = {
      0x1000u, 0x2000u, 0x4000u, 0x8000u, 0x0100u,
      0x0200u, 0x0020u, 0x0010u, 0x0040u, 0x0080u};
  for (int i = 0; i < 10; ++i)
    if (trt_pad_down_n(pad, k_xi_btns[i])) buttons[i] = 0x80u;
  if (trt_pad_trigger_n(pad, 0) > 64) buttons[10] = 0x80u;
  if (trt_pad_trigger_n(pad, 1) > 64) buttons[11] = 0x80u;
  if (d->have_prev) {
    for (int i = 0; i < 6; ++i)
      if (axes[i] != d->prev_axes[i])
        di_queue_event(d, (u32)di_object_offset(d, 0x03u, (u32)i), (u32)axes[i]);
    if (pov != d->prev_pov)
      di_queue_event(d, (u32)di_object_offset(d, 0x10u, 0), pov);
    for (int i = 0; i < 14; ++i)
      if (buttons[i] != d->prev_buttons[i])
        di_queue_event(d, (u32)di_object_offset(d, 0x0Cu, (u32)i), buttons[i]);
  }
  memcpy(d->prev_axes, axes, sizeof(axes));
  d->prev_pov = pov;
  memcpy(d->prev_buttons, buttons, sizeof(buttons));
  d->have_prev = true;
  return DI_OK_;
}

int TRT_GUEST_ABI dd_GetDeviceData(void* self, u32 size, void* data, u32* count, u32 flags) {
  dinput_device* d = (dinput_device*)self;
  if (!count) return DIERR_INVALIDPARAM_;
  if (!d->buffer_size) return DIERR_NOTBUFFERED_;
  if (!d->acquired) return DIERR_NOTACQUIRED_;
  if (size < 16u) return DIERR_INVALIDPARAM_;  // sizeof(DIDEVICEOBJECTDATA_DX3)
  dd_Poll(self);
  int len = (int)d->ring_head - (int)d->ring_tail;
  if (len < 0) len += (int)d->buffer_size;
  if (*count != kInfinite && len > (int)*count) len = (int)*count;
  if (data) {
    for (int i = 0; i < len; ++i) {
      u32 n = (d->ring_tail + (u32)i) % d->buffer_size;
      di_obj_data& e = d->ring[n];
      u8* dst = (u8*)data + (size_t)size * (size_t)i;
      memcpy(dst + 0, &e.ofs, 4);
      memcpy(dst + 4, &e.data, 4);
      memcpy(dst + 8, &e.timestamp, 4);
      memcpy(dst + 12, &e.sequence, 4);
      if (size >= 24u) memcpy(dst + 16, &e.app_data, 8);
    }
  }
  int ret = DI_OK_;
  if (d->ring_overflow) ret = DI_BUFFEROVERFLOW_;
  *count = (u32)len;
  if (!(flags & kDigddPeek)) {
    d->ring_tail = (d->ring_tail + (u32)len) % d->buffer_size;
    d->ring_overflow = false;
  }
  return ret;
}
int TRT_GUEST_ABI dd_SetDataFormat(void* self, const void* format) {
  dinput_device* d = (dinput_device*)self;
  if (!format) return E_POINTER_;
  const u8* f = (const u8*)format;
  u32 dw_size = *(const u32*)(f + 0);
  u32 dw_obj_size = *(const u32*)(f + 4);
  u32 dw_data_size = *(const u32*)(f + 12);
  u32 dw_num_objs = *(const u32*)(f + 16);
  // 64-bit DIDATAFORMAT: five DWORDs, padding, then rgodf at offset 24.
  const void* rgodf = *(const void* const*)(f + 24);
  if (dw_size != 32u || dw_obj_size != 24u || dw_data_size == 0 || dw_num_objs == 0)
    return DIERR_INVALIDPARAM_;
  if (d->acquired) return DIERR_ACQUIRED_;
  if (!rgodf) return DIERR_INVALIDPARAM_;
  if (dw_num_objs > (u32)kMaxFmtObjs) return DIERR_INVALIDPARAM_;
  // Known formats only by shape: the five SDK formats are the only ones
  // whose object tables this bridge can map onto live hardware. Anything
  // else is a real format the game supplied but we cannot honour -- say so.
  bool known =
      (d->kind == DEV_KEYBOARD && dw_data_size == 256u && dw_num_objs == 256u) ||
      (d->kind == DEV_MOUSE &&
       ((dw_data_size == 16u && dw_num_objs == 7u) ||       // c_dfDIMouse
        (dw_data_size == 20u && dw_num_objs == 11u))) ||    // c_dfDIMouse2
      (d->kind == DEV_GAMEPAD &&
       ((dw_data_size == 80u && dw_num_objs == 44u) ||      // c_dfDIJoystick
        (dw_data_size == 272u && dw_num_objs == 164u)));    // c_dfDIJoystick2
  if (!known) return DIERR_INVALIDPARAM_;
  d->fmt_data_size = dw_data_size;
  d->fmt_num_objs = dw_num_objs;
  for (u32 i = 0; i < dw_num_objs; ++i) {
    const u8* o = (const u8*)rgodf + (size_t)i * 24;
    d->fmt_objs[i].pguid = *(const void* const*)(o + 0);
    d->fmt_objs[i].ofs = *(const u32*)(o + 8);
    d->fmt_objs[i].type = *(const u32*)(o + 12);
    d->fmt_objs[i].flags = *(const u32*)(o + 16);
  }
  return DI_OK_;
}
int TRT_GUEST_ABI dd_SetEventNotification(void*, void*) { return DI_OK_; }
int TRT_GUEST_ABI dd_SetCooperativeLevel(void* self, void* /*hwnd*/, u32 level) {
  ((dinput_device*)self)->coop_level = level;
  return DI_OK_;
}
int TRT_GUEST_ABI dd_GetObjectInfo(void* self, void* info, u32 obj, u32 how) {
  dinput_device* d = (dinput_device*)self;
  if (!info) return DIERR_INVALIDPARAM_;
  // The size lives in the struct itself (Wine checks dwSize ==
  // sizeof(DIDEVICEOBJECTINSTANCEW) == 580); the 3rd COM arg is the
  // object identifier and the 4th is the DIPH_* method -- NOT a size.
  u32 struct_size = *(u32*)info;
  if (struct_size == 0) struct_size = 580u;  // tolerate an uninitialised header
  if (struct_size < 580u) return DIERR_INVALIDPARAM_;
  u8* o = (u8*)info;
  memset(o, 0, 580);
  *(u32*)(o + 0) = 580u;
  auto fill = [&](u32 ofs, u32 type, const u8* guid, const char* name,
                  u16 usage_page, u16 usage) {
    memcpy(o + 4, guid, 16);
    memcpy(o + 20, &ofs, 4);
    memcpy(o + 24, &type, 4);
    u16* wn = (u16*)(o + 32);
    for (int i = 0; name[i] && i < 259; ++i) wn[i] = (u16)(u8)name[i];
    *(u16*)(o + 564) = usage_page;
    *(u16*)(o + 566) = usage;
    return DI_OK_;
  };
  if (d->kind == DEV_KEYBOARD) {
    if (how == kDiphByoffset) {
      if (obj > 255u) return DIERR_OBJECTNOTFOUND_;
      char name[24];
      snprintf(name, sizeof(name), "Key 0x%02X", obj);
      return fill(obj, 0x0000000Cu | (obj << 8), k_guid_key, name, 0x0007, 0);
    }
    if (how == kDiphByid) {
      u32 type = obj & 0xFFu, inst = (obj >> 8) & 0xFFFFu;
      if (type != 0x0Cu || inst > 255u) return DIERR_OBJECTNOTFOUND_;
      char name[24];
      snprintf(name, sizeof(name), "Key 0x%02X", inst);
      return fill(inst, 0x0000000Cu | (inst << 8), k_guid_key, name, 0x0007, 0);
    }
    return DIERR_INVALIDPARAM_;
  }
  if (d->kind == DEV_MOUSE) {
    if (how == kDiphByoffset) {
      if (obj == 0) return fill(0, 0x00000003u, k_guid_xaxis, "X Axis", 0x0001, 0x30);
      if (obj == 4) return fill(4, 0x00000103u, k_guid_yaxis, "Y Axis", 0x0001, 0x31);
      if (obj == 8) return fill(8, 0x00000203u, k_guid_zaxis, "Z Axis", 0x0001, 0x38);
      if (obj >= 12 && obj < 17) {
        char name[24];
        snprintf(name, sizeof(name), "Button %u", obj - 12);
        return fill(obj, 0x0000000Cu | ((obj - 12) << 8), k_guid_button, name, 0x0009, (u16)(obj - 11));
      }
      return DIERR_OBJECTNOTFOUND_;
    }
    if (how == kDiphByid) {
      u32 type = obj & 0xFFu, inst = (obj >> 8) & 0xFFFFu;
      if (type == 0x03u && inst == 0) return fill(0, 0x00000003u, k_guid_xaxis, "X Axis", 0x0001, 0x30);
      if (type == 0x03u && inst == 1) return fill(4, 0x00000103u, k_guid_yaxis, "Y Axis", 0x0001, 0x31);
      if (type == 0x03u && inst == 2) return fill(8, 0x00000203u, k_guid_zaxis, "Z Axis", 0x0001, 0x38);
      if (type == 0x0Cu && inst < 5) {
        char name[24];
        snprintf(name, sizeof(name), "Button %u", inst);
        return fill(12u + inst, 0x0000000Cu | (inst << 8), k_guid_button, name, 0x0009, (u16)(inst + 1));
      }
      return DIERR_OBJECTNOTFOUND_;
    }
    return DIERR_INVALIDPARAM_;
  }
  // Gamepad.
  static const struct { u32 ofs; u32 type; const u8* guid; const char* name; u16 upage; u16 usage; } k_pad_objs[21] = {
    {0, 0x00000003u, k_guid_xaxis, "X Axis", 0x0001, 0x30},
    {4, 0x00000103u, k_guid_yaxis, "Y Axis", 0x0001, 0x31},
    {8, 0x00000203u, k_guid_zaxis, "Z Axis", 0x0001, 0x32},
    {12, 0x00000303u, k_guid_rxaxis, "Rx Axis", 0x0001, 0x33},
    {16, 0x00000403u, k_guid_ryaxis, "Ry Axis", 0x0001, 0x34},
    {20, 0x00000503u, k_guid_rzaxis, "Rz Axis", 0x0001, 0x35},
    {32, 0x00000010u, k_guid_pov, "POV Hat", 0x0001, 0x39},
  };
  if (how == kDiphByoffset) {
    for (int i = 0; i < 7; ++i)
      if (k_pad_objs[i].ofs == obj)
        return fill(k_pad_objs[i].ofs, k_pad_objs[i].type, k_pad_objs[i].guid,
                    k_pad_objs[i].name, k_pad_objs[i].upage, k_pad_objs[i].usage);
    if (obj >= 48 && obj < 62) {
      char name[24];
      snprintf(name, sizeof(name), "Button %u", obj - 48);
      return fill(obj, 0x0000000Cu | ((obj - 48) << 8), k_guid_button, name, 0x0009, (u16)(obj - 47));
    }
    return DIERR_OBJECTNOTFOUND_;
  }
  if (how == kDiphByid) {
    u32 type = obj & 0xFFu, inst = (obj >> 8) & 0xFFFFu;
    for (int i = 0; i < 7; ++i)
      if ((k_pad_objs[i].type & 0xFFu) == type && ((k_pad_objs[i].type >> 8) & 0xFFFFu) == inst)
        return fill(k_pad_objs[i].ofs, k_pad_objs[i].type, k_pad_objs[i].guid,
                    k_pad_objs[i].name, k_pad_objs[i].upage, k_pad_objs[i].usage);
    if (type == 0x0Cu && inst < 14) {
      char name[24];
      snprintf(name, sizeof(name), "Button %u", inst);
      return fill(48u + inst, 0x0000000Cu | (inst << 8), k_guid_button, name, 0x0009, (u16)(inst + 1));
    }
    return DIERR_OBJECTNOTFOUND_;
  }
  return DIERR_INVALIDPARAM_;
}
int TRT_GUEST_ABI dd_GetDeviceInfo(void* self, void* info) {
  auto* d = (dinput_device*)self;
  if (!d || !info) return DIERR_INVALIDPARAM_;
  const u8* guid = k_guid_mouse;
  u32 dev_type = 0x00000212u;
  const char* name = "Tiramisu Mouse";
  if (d->kind == DEV_KEYBOARD) {
    guid = k_guid_keyboard;
    dev_type = 0x00000413u;
    name = "Tiramisu Keyboard";
  } else if (d->kind == DEV_GAMEPAD) {
    static u8 pad_guid[4][16];
    static bool pad_guid_init = false;
    if (!pad_guid_init) {
      for (u32 p = 0; p < 4; ++p) di_guid_for_pad(p, pad_guid[p]);
      pad_guid_init = true;
    }
    guid = pad_guid[d->pad_index];
    dev_type = 0x00010215u;
    name = "Tiramisu Xbox Gamepad";
  }
  fill_di_dev_inst(info, guid, dev_type, name);
  return DI_OK_;
}
int TRT_GUEST_ABI dd_RunControlPanel(void*, void*, u32) { return DIERR_UNSUPPORTED_; }
int TRT_GUEST_ABI dd_Initialize(void*, void*, u32, const u8*) { return DI_OK_; }

// ---- IDirectInputEffect: force feedback -> Xbox rumble ----
// DIEFFECT layout (80 bytes, 64-bit): dwSize(0) dwFlags(4) dwDuration(8)
// dwSamplePeriod(12) dwGain(16) dwTriggerButton(20) dwTriggerRepeatInterval(24)
// cAxes(28) rgdwAxes(32,ptr) rglDirection(40,ptr) lpEnvelope(48,ptr)
// cbTypeSpecificParams(56) lpvTypeSpecificParams(64,ptr) dwStartDelay(72).
void di_effect_apply(dinput_effect* e) {
  if (!e || !e->device) return;
  dinput_device* d = e->device;
  if (!e->playing) return;
  i32 mag = e->magnitude;
  if (e->eff_index == 1) {  // RampForce: average of start/end
    mag = (e->magnitude + e->magnitude2) / 2;
    if (mag < 0) mag = -mag;
  } else if (mag < 0) {
    mag = -mag;
  }
  if (mag > 10000) mag = 10000;
  u32 scaled = (u32)((i64)mag * 65535 / 10000 * d->ff_gain / 10000);
  if (scaled > 65535) scaled = 65535;
  trt_pad_set_vibration(d->pad_index, (u16)scaled, (u16)scaled);
}
void di_effect_stop(dinput_effect* e) {
  if (!e || !e->device) return;
  trt_pad_set_vibration(e->device->pad_index, 0, 0);
}
void di_effect_read_params(dinput_effect* e, const void* desc) {
  const u8* p = (const u8*)desc;
  e->duration = *(const u32*)(p + 8);
  e->sample_period = *(const u32*)(p + 12);
  e->gain = *(const u32*)(p + 16);
  e->trigger_button = *(const u32*)(p + 20);
  e->trigger_repeat = *(const u32*)(p + 24);
  e->start_delay = *(const u32*)(p + 72);
  u32 cb = *(const u32*)(p + 56);
  const void* tsp = *(const void* const*)(p + 64);
  if (tsp && cb >= 4) {
    const i32* v = (const i32*)tsp;
    e->magnitude = v[0];
    if (cb >= 8) e->magnitude2 = v[1];
    if (e->eff_index >= 2 && e->eff_index <= 6 && cb >= 16) {
      // DIPERIODIC: dwMagnitude(0) lOffset(4) dwPhase(8) dwPeriod(12)
      e->magnitude = (i32)*(const u32*)(tsp);
      e->magnitude2 = v[1];
      e->phase = *(const u32*)((const u8*)tsp + 8);
      e->period = *(const u32*)((const u8*)tsp + 12);
    }
  }
}
int TRT_GUEST_ABI de_QueryInterface(void* self, const u8*, void** out) {
  if (out) *out = self;
  return DI_OK_;
}
u32 TRT_GUEST_ABI de_AddRef(void* self) {
  u32* r = (u32*)self;
  return ++r[1];
}
u32 TRT_GUEST_ABI de_Release(void* self) {
  dinput_effect* e = (dinput_effect*)self;
  u32 r = e->refcount ? --e->refcount : 0;
  if (r == 0) {
    di_effect_stop(e);
    if (e->device) {
      for (u32 i = 0; i < e->device->effect_count; ++i) {
        if (e->device->effects[i] == e) {
          e->device->effects[i] = e->device->effects[--e->device->effect_count];
          break;
        }
      }
    }
    delete e;
  }
  return r;
}
int TRT_GUEST_ABI de_Initialize(void*, void*, u32, const u8*) { return DI_OK_; }
int TRT_GUEST_ABI de_GetEffectGuid(void* self, u8* guid) {
  dinput_effect* e = (dinput_effect*)self;
  if (!guid) return DIERR_INVALIDPARAM_;
  memcpy(guid, e->guid, 16);
  return DI_OK_;
}
int TRT_GUEST_ABI de_GetParameters(void* self, void* desc, u32 flags) {
  dinput_effect* e = (dinput_effect*)self;
  if (!desc) return DIERR_INVALIDPARAM_;
  u8* p = (u8*)desc;
  u32 size = *(u32*)(p + 0);
  if (size < 80u) return DIERR_INVALIDPARAM_;
  // DIEP_* mask selects which fields to fill; 0 means all.
  auto set32 = [&](int off, u32 v, u32 bit) {
    if (flags == 0 || (flags & bit)) *(u32*)(p + off) = v;
  };
  set32(8, e->duration, 0x00000001u);
  set32(12, e->sample_period, 0x00000002u);
  set32(16, e->gain, 0x00000004u);
  set32(20, e->trigger_button, 0x00000008u);
  set32(24, e->trigger_repeat, 0x00000010u);
  set32(72, e->start_delay, 0x00000200u);  // DIEP_STARTDELAY
  if (flags == 0 || (flags & 0x00000100u)) {  // DIEP_TYPESPECIFICPARAMS
    // Caller supplies the buffer; report the size it must hold.
    u32 need = (e->eff_index == 1) ? 8u : 16u;
    *(u32*)(p + 56) = need;
  }
  return DI_OK_;
}
int TRT_GUEST_ABI de_SetParameters(void* self, const void* desc, u32 flags) {
  dinput_effect* e = (dinput_effect*)self;
  if (!desc) return DIERR_INVALIDPARAM_;
  (void)flags;
  di_effect_read_params(e, desc);
  if (e->playing) di_effect_apply(e);
  return DI_OK_;
}
int TRT_GUEST_ABI de_Start(void* self, u32 iterations, u32 flags) {
  dinput_effect* e = (dinput_effect*)self;
  (void)iterations; (void)flags;
  e->playing = true;
  di_effect_apply(e);
  return DI_OK_;
}
int TRT_GUEST_ABI de_Stop(void* self) {
  dinput_effect* e = (dinput_effect*)self;
  e->playing = false;
  di_effect_stop(e);
  return DI_OK_;
}
int TRT_GUEST_ABI de_GetEffectStatus(void* self, u32* status) {
  dinput_effect* e = (dinput_effect*)self;
  if (!status) return DIERR_INVALIDPARAM_;
  *status = e->playing ? 0x00000001u : 0u;  // DIEGES_PLAYING
  return DI_OK_;
}
int TRT_GUEST_ABI de_Download(void*) { return DI_OK_; }
int TRT_GUEST_ABI de_Unload(void*) { return DI_OK_; }
int TRT_GUEST_ABI de_Escape(void*, void*) { return DIERR_UNSUPPORTED_; }

int TRT_GUEST_ABI dd_CreateEffect(void* self, const u8* guid, const void* desc,
                                  void** out, void*) {
  dinput_device* d = (dinput_device*)self;
  if (out) *out = nullptr;
  if (!guid || !desc) return DIERR_INVALIDPARAM_;
  if (d->kind != DEV_GAMEPAD) return DIERR_UNSUPPORTED_;
  int idx = -1;
  for (int i = 0; i < 7; ++i)
    if (memcmp(guid, k_guid_effects[i], 16) == 0) { idx = i; break; }
  if (idx < 0) return DIERR_UNSUPPORTED_;  // condition/custom: no rumble map
  if (d->effect_count >= kMaxEffects) return (int)0x8007000E;  // E_OUTOFMEMORY
  dinput_effect* e = new (std::nothrow) dinput_effect();
  if (!e) return (int)0x8007000E;
  e->vtbl = g_dieffect_vtbl;
  e->refcount = 1;
  e->device = d;
  memcpy(e->guid, guid, 16);
  e->eff_type = k_effect_types[idx];
  e->eff_index = idx;
  e->playing = false;
  e->gain = 10000u;
  di_effect_read_params(e, desc);
  d->effects[d->effect_count++] = e;
  if (out) *out = e;
  return DI_OK_;
}
int TRT_GUEST_ABI dd_EnumEffects(void* self, void* callback, void* context, u32 flags) {
  dinput_device* d = (dinput_device*)self;
  if (!callback) return DIERR_INVALIDPARAM_;
  if (d->kind != DEV_GAMEPAD) return DI_OK_;
  using cb_t = int (TRT_GUEST_ABI*)(const void*, void*);
  u8 info[552];
  for (int i = 0; i < 7; ++i) {
    // DIEFFECTINFOW (552 bytes): dwSize, guid, dwEffType, dwStaticParams,
    // dwDynamicParams, tszName[260].
    memset(info, 0, sizeof(info));
    *(u32*)(info + 0) = 552u;
    memcpy(info + 4, k_guid_effects[i], 16);
    *(u32*)(info + 20) = k_effect_types[i];
    *(u32*)(info + 24) = 0x00004E00u;  // FFATTACK|FFFADE|SATURATION|DEADBAND
    *(u32*)(info + 28) = 0x000000FFu;  // duration/gain/axes/direction/...
    u16* name = (u16*)(info + 32);
    for (int j = 0; k_effect_names[i][j] && j < 259; ++j) name[j] = (u16)(u8)k_effect_names[i][j];
    u32 want = flags;  // DIEFT_* filter: 0 = all
    if (want != 0 && want != k_effect_types[i] && want != 0xFFFFFFFFu) continue;
    if (((cb_t)callback)(info, context) == 0) return DI_OK_;
  }
  return DI_OK_;
}
int TRT_GUEST_ABI dd_GetEffectInfo(void* self, void* info, const u8* guid) {
  dinput_device* d = (dinput_device*)self;
  if (!info || !guid) return DIERR_INVALIDPARAM_;
  if (d->kind != DEV_GAMEPAD) return DIERR_NOTFOUND_;
  for (int i = 0; i < 7; ++i) {
    if (memcmp(guid, k_guid_effects[i], 16) != 0) continue;
    u32 sz = *(u32*)info;
    if (sz < 552u) return DIERR_INVALIDPARAM_;
    memset(info, 0, 552);
    *(u32*)((u8*)info + 0) = 552u;
    memcpy((u8*)info + 4, k_guid_effects[i], 16);
    *(u32*)((u8*)info + 20) = k_effect_types[i];
    *(u32*)((u8*)info + 24) = 0x00004E00u;
    *(u32*)((u8*)info + 28) = 0x000000FFu;
    u16* name = (u16*)((u8*)info + 32);
    for (int j = 0; k_effect_names[i][j] && j < 259; ++j) name[j] = (u16)(u8)k_effect_names[i][j];
    return DI_OK_;
  }
  return DIERR_NOTFOUND_;
}
int TRT_GUEST_ABI dd_GetForceFeedbackState(void* self, u32* state) {
  dinput_device* d = (dinput_device*)self;
  if (!state) return DIERR_INVALIDPARAM_;
  if (d->kind != DEV_GAMEPAD || !trt_pad_connected(d->pad_index)) {
    *state = 0;
    return DI_OK_;
  }
  // DIGFFS_ACTUATORSON (0x10) | DIGFFS_POWERON (0x40).
  *state = 0x00000050u;
  return DI_OK_;
}
int TRT_GUEST_ABI dd_SendForceFeedbackCommand(void* self, u32 cmd) {
  dinput_device* d = (dinput_device*)self;
  // DISFFC_RESET (1), DISFFC_STOPALL (2), DISFFC_PAUSE (3), DISFFC_CONTINUE (4),
  // DISFFC_SETACTUATORSON (5), DISFFC_SETACTUATORSOFF (6).
  if (d && d->kind == DEV_GAMEPAD) {
    if (cmd == 1u || cmd == 2u || cmd == 3u || cmd == 6u) {
      for (u32 i = 0; i < d->effect_count; ++i) d->effects[i]->playing = false;
      trt_pad_set_vibration(d->pad_index, 0, 0);
    } else if (cmd == 4u || cmd == 5u) {
      for (u32 i = 0; i < d->effect_count; ++i)
        if (d->effects[i]->playing) di_effect_apply(d->effects[i]);
    }
  }
  return DI_OK_;
}
int TRT_GUEST_ABI dd_EnumCreatedEffectObjects(void* self, void* callback, void* context, u32) {
  dinput_device* d = (dinput_device*)self;
  if (!callback) return DIERR_INVALIDPARAM_;
  using cb_t = int (TRT_GUEST_ABI*)(const void*, void*);
  for (u32 i = 0; i < d->effect_count; ++i) {
    if (((cb_t)callback)(d->effects[i], context) == 0) return DI_OK_;
  }
  return DI_OK_;
}
int TRT_GUEST_ABI dd_Escape(void*, void*) { return DIERR_UNSUPPORTED_; }
int TRT_GUEST_ABI dd_SendDeviceData(void* self, u32 size, const void* data, u32* count, u32 flags) {
  dinput_device* d = (dinput_device*)self;
  (void)flags;
  if (!data || !count) return DIERR_INVALIDPARAM_;
  if (!d->buffer_size) return DIERR_NOTBUFFERED_;
  if (size < 16u) return DIERR_INVALIDPARAM_;
  u32 n = *count;
  for (u32 i = 0; i < n; ++i) {
    const u8* src = (const u8*)data + (size_t)size * i;
    u32 ofs = *(const u32*)(src + 0);
    u32 val = *(const u32*)(src + 4);
    di_queue_event(d, ofs, val);
  }
  *count = n;
  return DI_OK_;
}
int TRT_GUEST_ABI dd_EnumEffectsInFile(void*, const u16*, void*, void*, u32) {
  return E_NOTIMPL_;
}
int TRT_GUEST_ABI dd_WriteEffectToFile(void*, const u16*, u32, void*, u32) {
  return E_NOTIMPL_;
}
int TRT_GUEST_ABI dd_BuildActionMap(void*, void*, const u16*, u32) {
  return E_NOTIMPL_;
}
int TRT_GUEST_ABI dd_SetActionMap(void*, void*, const u16*, u32) {
  return E_NOTIMPL_;
}
int TRT_GUEST_ABI dd_GetImageInfo(void*, void*) { return E_NOTIMPL_; }

dinput_object g_di8_obj = {g_di8_vtbl, 1};
dinput_device g_dev_keyboard{};
dinput_device g_dev_mouse{};
dinput_device g_dev_gamepad[4]{};

// Initialise the per-device property defaults (the aggregate initialisers
// above leave the property fields zeroed; axis_mode/saturation/range need
// their real defaults).
struct di_device_init {
  di_device_init() {
    di_init_device(&g_dev_keyboard, DEV_KEYBOARD, 0);
    di_init_device(&g_dev_mouse, DEV_MOUSE, 0);
    for (int i = 0; i < 4; ++i) di_init_device(&g_dev_gamepad[i], DEV_GAMEPAD, (u32)i);
  }
};
di_device_init g_di_device_init;

// the objects and the vtables are defined below
extern const void* g_di8_vtbl[11];
extern const void* g_didev_vtbl[34];
extern const void* g_dieffect_vtbl[13];

// IUnknown (defined below, shared by both objects)
int di_QueryInterface(void* self, const u8* riid, void** out);
u32 di_AddRef(void* self);
u32 di_Release(void* self);

// ---- IDirectInput8W (slots 3..10) ----
int di_CreateDevice(void* self, const u8* guid, void** out_device,
                    void* unk);
int di_EnumDevices(void* self, u32 type, void* callback, void* context,
                   u32 flags);
int di_GetDeviceStatus(void* self, const u8* guid);
int di_RunControlPanel(void* self, void* hwnd, u32 flags);
int di_Initialize(void* self, void* hinst, u32 version);
int di_FindDevice(void* self, const u8* guid, const u16* name, u8* out);
int di_EnumDevicesBySemantics(void* self, const u16* semantics, void* fmt,
                              void* callback, void* context, u32 flags);
int di_ConfigureDevices(void* self, void* callback, void* params, u32 flags,
                        void* context);

// IUnknown + the eight IDirectInput8 methods
const void* g_di8_vtbl[11] = {
    (const void*)&di_QueryInterface,
    (const void*)&di_AddRef,
    (const void*)&di_Release,
    (const void*)&di_CreateDevice,
    (const void*)&di_EnumDevices,
    (const void*)&di_GetDeviceStatus,
    (const void*)&di_RunControlPanel,
    (const void*)&di_Initialize,
    (const void*)&di_FindDevice,
    (const void*)&di_EnumDevicesBySemantics,
    (const void*)&di_ConfigureDevices,
};

// ---- IDirectInputDevice8W (slots 3..33) ----
int dd_GetCapabilities(void* self, void* caps);
int dd_EnumObjects(void* self, void* callback, void* context, u32 flags);
int dd_GetProperty(void* self, const u8* guid, void* header);
int dd_SetProperty(void* self, const u8* guid, const void* header);
int dd_Acquire(void* self);
int dd_Unacquire(void* self);
int dd_GetDeviceState(void* self, u32 size, void* buf);
int dd_GetDeviceData(void* self, u32 size, void* data, u32* count, u32 flags);
int dd_SetDataFormat(void* self, const void* format);
int dd_SetEventNotification(void* self, void* handle);
int dd_SetCooperativeLevel(void* self, void* hwnd, u32 level);
int dd_GetObjectInfo(void* self, void* info, u32 obj, u32 how);
int dd_GetDeviceInfo(void* self, void* info);
int dd_RunControlPanel(void* self, void* hwnd, u32 flags);
int dd_Initialize(void* self, void* hinst, u32 version, const u8* guid);
int dd_CreateEffect(void* self, const u8* guid, const void* desc,
                    void** out, void* unk);
int dd_EnumEffects(void* self, void* callback, void* context, u32 flags);
int dd_GetEffectInfo(void* self, void* info, const u8* guid);
int dd_GetForceFeedbackState(void* self, u32* state);
int dd_SendForceFeedbackCommand(void* self, u32 cmd);
int dd_EnumCreatedEffectObjects(void* self, void* callback, void* context,
                                u32 flags);
int dd_Escape(void* self, void* escape);
int dd_Poll(void* self);
int dd_SendDeviceData(void* self, u32 size, const void* data, u32* count,
                      u32 flags);
int dd_EnumEffectsInFile(void* self, const u16* file, void* callback,
                         void* context, u32 flags);
int dd_WriteEffectToFile(void* self, const u16* file, u32 size, void* data,
                         u32 flags);
int dd_BuildActionMap(void* self, void* format, const u16* path, u32 flags);
int dd_SetActionMap(void* self, void* format, const u16* path, u32 flags);
int dd_GetImageInfo(void* self, void* info);

const void* g_didev_vtbl[34] = {
    (const void*)&di_QueryInterface,
    (const void*)&di_AddRef,
    (const void*)&di_Release,
    (const void*)&dd_GetCapabilities,
    (const void*)&dd_EnumObjects,
    (const void*)&dd_GetProperty,
    (const void*)&dd_SetProperty,
    (const void*)&dd_Acquire,
    (const void*)&dd_Unacquire,
    (const void*)&dd_GetDeviceState,
    (const void*)&dd_GetDeviceData,
    (const void*)&dd_SetDataFormat,
    (const void*)&dd_SetEventNotification,
    (const void*)&dd_SetCooperativeLevel,
    (const void*)&dd_GetObjectInfo,
    (const void*)&dd_GetDeviceInfo,
    (const void*)&dd_RunControlPanel,
    (const void*)&dd_Initialize,
    (const void*)&dd_CreateEffect,
    (const void*)&dd_EnumEffects,
    (const void*)&dd_GetEffectInfo,
    (const void*)&dd_GetForceFeedbackState,
    (const void*)&dd_SendForceFeedbackCommand,
    (const void*)&dd_EnumCreatedEffectObjects,
    (const void*)&dd_Escape,
    (const void*)&dd_Poll,
    (const void*)&dd_SendDeviceData,
    (const void*)&dd_EnumEffectsInFile,
    (const void*)&dd_WriteEffectToFile,
    (const void*)&dd_BuildActionMap,
    (const void*)&dd_SetActionMap,
    (const void*)&dd_GetImageInfo,
};

// ---- IDirectInputEffect (slots 3..12) ----
int de_QueryInterface(void* self, const u8* riid, void** out);
u32 de_AddRef(void* self);
u32 de_Release(void* self);
int de_Initialize(void* self, void* hinst, u32 version, const u8* guid);
int de_GetEffectGuid(void* self, u8* guid);
int de_GetParameters(void* self, void* desc, u32 flags);
int de_SetParameters(void* self, const void* desc, u32 flags);
int de_Start(void* self, u32 iterations, u32 flags);
int de_Stop(void* self);
int de_GetEffectStatus(void* self, u32* status);
int de_Download(void* self);
int de_Unload(void* self);
int de_Escape(void* self, void* escape);

const void* g_dieffect_vtbl[13] = {
    (const void*)&de_QueryInterface,
    (const void*)&de_AddRef,
    (const void*)&de_Release,
    (const void*)&de_Initialize,
    (const void*)&de_GetEffectGuid,
    (const void*)&de_GetParameters,
    (const void*)&de_SetParameters,
    (const void*)&de_Start,
    (const void*)&de_Stop,
    (const void*)&de_GetEffectStatus,
    (const void*)&de_Download,
    (const void*)&de_Unload,
    (const void*)&de_Escape,
};

} // namespace

extern "C" {

// ---- guest-side input feed (guest ABI: the guest calls these directly) ----
void TRT_GUEST_ABI trt_di_feed_move(i32 dx, i32 dy) {
  trt_input_mouse_delta_raw(dx, dy);
}
void TRT_GUEST_ABI trt_di_feed_button(i32 btn, u32 down) {
  trt_input_mouse_button((int)btn, down != 0);
}
// The argument is a DirectInput scan code (DIK_*), matching the layout of a
// real IDirectInputDevice8 keyboard state (DIK_A = 0x1E, DIK_Z = 0x2C;
// bit 7 marks E0-extended keys). The state this bridge hands out is indexed
// by scan code, so the feed must be translated to (vk, scan) or a fed key
// would never appear in GetDeviceState.
void TRT_GUEST_ABI trt_di_feed_key(u16 dik, u32 down) {
  const u16 scan = (u16)(dik & 0x7FU);
  const u8 extended = (dik & 0x80U) ? 1 : 0;
  const u32 vsc = (u32)scan | (extended ? 0xE000U : 0U);
  u16 vk = (u16)(trt_MapVirtualKeyW(vsc, 3 /*MAPVK_VSC_TO_VK_EX*/) & 0xFFU);
  if (!vk) vk = dik ? dik : scan;  // unknown scan: keep the key visible
  trt_input_key_event2(vk, down != 0, scan, extended, 0);
}

// DirectInput8Create(hinst, version, riid, ppv, unk)
int TRT_GUEST_ABI trt_DirectInput8Create(void* hinst, u32 version,
                                         const u8* riid, void** out,
                                         void* unk) {
  static thread_local u32 direct_calls = 0;
  const u32 direct_seq = ++direct_calls;
  const bool direct_enabled = gap_trace_direct_enabled(direct_seq);
  const u64 direct_value = reinterpret_cast<u64>(riid);
  if (direct_enabled) gap_trace_direct_log("DirectInput8Create.entry", direct_value, direct_seq);
  struct direct_input_create_return_probe {
    bool enabled;
    u64 value;
    u32 sequence;
    ~direct_input_create_return_probe() {
      if (enabled) gap_trace_direct_log("DirectInput8Create.return", value, sequence);
    }
  } return_probe{direct_enabled, direct_value, direct_seq};
  gap_trace_record("DirectInput8Create");
  (void)hinst; (void)version; (void)riid; (void)unk;
  if (!out) return E_NOTIMPL_;
  *out = &g_di8_obj;
  return DI_OK_;
}

} // extern "C"

// CLSID_DirectInput8 {25E609E4-B259-11CF-BFC7-444553540000} — the COM path
// to the same object DirectInput8Create hands out. Games created through
// CoCreateInstance (Unity input plugins, SDL windows) were refused with
// REGDB_E_CLASSNOTREG even though the dll surface existed (measured: the
// corpus gap list named this CLSID).
// NOTE: factories are invoked by the HOST ole bridge (plain SysV); only the
// vtbl methods of the returned object are TRT_GUEST_ABI.
int dinput8_com_factory(const void* iid, void** out, void* user) {
  static thread_local u32 direct_calls = 0;
  const u32 direct_seq = ++direct_calls;
  const bool direct_enabled = gap_trace_direct_enabled(direct_seq);
  const u64 direct_value = reinterpret_cast<u64>(iid);
  if (direct_enabled) gap_trace_direct_log("DirectInput8ComFactory.entry", direct_value, direct_seq);
  struct direct_input_factory_return_probe {
    bool enabled;
    u64 value;
    u32 sequence;
    ~direct_input_factory_return_probe() {
      if (enabled) gap_trace_direct_log("DirectInput8ComFactory.return", value, sequence);
    }
  } return_probe{direct_enabled, direct_value, direct_seq};
  (void)user;
  if (!iid || !out) return (int)0x80070057;  // E_INVALIDARG
  *out = &g_di8_obj;
  char line[128];
  // IID_IDirectInput8W  {1237BF00-12BE-101C-9B1D-08002BB30F25}
  // IID_IDirectInput8A  {1237BF01-12BE-101C-9B1D-08002BB30F25}
  static const u8 k_iid_di8w[16] = {0x00, 0xBF, 0x37, 0x12, 0xBE, 0x12, 0x1C,
                                    0x10, 0x9B, 0x1D, 0x08, 0x00, 0x2B, 0xB3,
                                    0x0F, 0x25};
  static const u8 k_iid_di8a[16] = {0x01, 0xBF, 0x37, 0x12, 0xBE, 0x12, 0x1C,
                                    0x10, 0x9B, 0x1D, 0x08, 0x00, 0x2B, 0xB3,
                                    0x0F, 0x25};
  const bool w = memcmp(iid, k_iid_di8w, 16) == 0;
  const bool a = memcmp(iid, k_iid_di8a, 16) == 0;
  if (w || a) {
    snprintf(line, sizeof(line),
             "dinput8: CoCreateInstance(CLSID_DirectInput8, IID_IDirectInput8%c)"
             " -> IDirectInput8W object (A-twin served by the W vtable)",
             a ? 'A' : 'W');
    log_line(line);
    return DI_OK_;
  }
  snprintf(line, sizeof(line),
           "dinput8: CoCreateInstance(CLSID_DirectInput8) -> E_NOINTERFACE "
           "(IID not IDirectInput8W/A)");
  log_line(line);
  return (int)0x80004002;  // E_NOINTERFACE
}

static int TRT_GUEST_ABI trt_DirectInputCreateLegacy(void*, u32, const void*,
                                                     void** out, void*) {
  // Legacy IDirectInput (pre-8) objects are not bridged; fail visibly.
  if (out) *out = nullptr;
  return (int)0x80004001;  // E_NOTIMPL
}

extern "C" int trt_bridge_register_dinput(void) {
  // CLSID_DirectInput8 {25E609E4-B259-11CF-BFC7-444553540000}
  static const u8 k_clsid_dinput8[16] = {0xE4, 0x09, 0xE6, 0x25, 0x59, 0xB2,
                                         0xCF, 0x11, 0xBF, 0xC7, 0x44, 0x45,
                                         0x53, 0x54, 0x00, 0x00};
  trt_ole_register_class(k_clsid_dinput8, &dinput8_com_factory, nullptr);

  static const trt_named_fn k_fns[] = {
      {"DirectInput8Create", (void*)&trt_DirectInput8Create},
      {"DirectInputCreateA", (void*)&trt_DirectInputCreateLegacy},
      {"DirectInputCreateW", (void*)&trt_DirectInputCreateLegacy},
      {"DirectInputCreateEx", (void*)&trt_DirectInputCreateLegacy},
      {"trt_di_feed_move", (void*)&trt_di_feed_move},
      {"trt_di_feed_button", (void*)&trt_di_feed_button},
      {"trt_di_feed_key", (void*)&trt_di_feed_key},
  };
  trt_module_register("dinput8.dll", TRT_ROUTE_BUILTIN, k_fns,
                       (int)(sizeof(k_fns) / sizeof(k_fns[0])));
  trt_module_register("dinput.dll", TRT_ROUTE_BUILTIN, k_fns,
                       (int)(sizeof(k_fns) / sizeof(k_fns[0])));
  return 0;
}

} // extern "C"

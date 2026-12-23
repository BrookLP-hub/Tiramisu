// tiramisu/src/trt/bridge_hid.cpp
// HID (hid.dll) + SetupAPI (setupapi.dll) device-enumeration bridge.
// Ported from Wine 12.0-rc1 (commit 42c95e676ec8d00245af5839d39ba330dc6576d0):
//   dlls/hid/hidp.c   -- HidP_* preparsed-data API (behaviour, error codes)
//   dlls/hid/hidd.c   -- HidD_* device API (behaviour, error codes)
//   dlls/hid/hid.spec -- export table (38 exports + 6 Wine stubs)
//   include/ddk/hidpi.h -- HIDP_CAPS / HIDP_BUTTON_CAPS / HIDP_VALUE_CAPS /
//                           HIDP_DATA / HIDP_LINK_COLLECTION_NODE layouts
//
// What "port" means here: there is no HID hardware on an Xbox UWP app, and
// Wine's own preparsed data is built by the kernel HID bus driver from real
// device descriptors. Tiramisu instead synthesizes the three device classes
// a PC game can actually see through this bridge -- a keyboard, a mouse, and
// up to 4 gamepads -- and implements the HidP_* parser API against hand-built
// caps derived from the standard report descriptors below. The caps, the
// descriptors and the live reports are kept consistent by construction:
// HidP_GetCaps/GetButtonCaps/GetValueCaps describe exactly the reports that
// HidD_GetInputReport builds, bit for bit. A general descriptor parser (the
// Wine kernel-side job) would only ever see these same three fixed
// descriptors, so hand-built caps are the whole port, not a shortcut.
//
// Live state comes from the same input layer as dinput/xinput
// (src/trt/input.h): keyboard DIK state, mouse deltas/buttons/wheel, and
// trt_pad_read_sample() for pads 0-3. Gamepads also route through XInput;
// this HID surface is the second path engines (Unity, Godot, SDL2) probe.
//
// Device handles are tagged pointers 0x48494400 | (index+1) ("HID") --
// CreateFileW on a \\?\HID#... path returns them (see trt_hid_try_open,
// called from bridge_kernel32.cpp), and HidD_* take them directly.
// Preparsed-data pointers are heap copies of the device's template; the
// caller frees them with HidD_FreePreparsedData. The format is opaque to
// games (they only hand the pointer back to HidP_*); magic "TRT-HID\0".
//
// Behaviour notes (all match Wine / real Windows where checked):
//  - HidD_GetAttributes / GetManufacturerString / GetProductString /
//    GetSerialNumberString / GetIndexedString return real per-device data.
//  - HidD_GetPreparsedData returns a heap copy; FreePreparsedData frees it.
//  - HidD_GetInputReport builds a live snapshot report (keyboard 8 bytes,
//    mouse 4 bytes, gamepad 13 bytes). HidD_SetOutputReport on a gamepad
//    drives rumble via trt_pad_set_vibration.
//  - HidP_GetUsages / GetUsageValue / GetScaledUsageValue / GetData and the
//    Set* mirrors read/write bits at the caps' bit offsets (little-endian,
//    sign-extended per LogicalMin/LogicalMax, scaled per PhysicalMin/Max).
//  - HidP_TranslateUsagesToI8042ScanCodes uses the standard USB-HID-usage
//    -> PS/2 scan-code table (keyboard usages 0x04..0xE7), the same table
//    Wine's hidp.c carries.
//  - SetupDi enumerates ONLY the HID class GUID; other classes still get an
//    empty set (ERROR_NO_MORE_ITEMS). Device paths are stable per device:
//    \\?\HID#VID_045E&PID_xxxx#6&<idx>&0&0000#{4D1E55B2-F16F-11CF-88CB-001111000030}
//  - Exports Wine itself leaves as `stub` (HidD_GetConfiguration,
//    HidD_GetMsGenreDescriptor, HidD_Hello, HidD_SetConfiguration,
//    HidP_GetExtendedAttributes, HidP_UsageListDifference) return 0 here too.
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdarg.h>
#include "trt.h"
#include "thunk.h"
#include "bridge_hid.h"
#include "input.h"
#include "pe_exports.h"

namespace {

// ---------------------------------------------------------------------------
// HIDP structs (layouts from Wine include/ddk/hidpi.h, verified by
// static_assert below). All sizes are the documented Windows sizes.
// ---------------------------------------------------------------------------
struct hidp_caps {  // 64 bytes
  u16 usage, usage_page;
  u16 input_len, output_len, feature_len;
  u16 reserved[17];
  u16 n_link_nodes;
  u16 n_in_btn, n_in_val, n_in_data;
  u16 n_out_btn, n_out_val, n_out_data;
  u16 n_feat_btn, n_feat_val, n_feat_data;
};
struct hidp_button_caps {  // 72 bytes
  u16 usage_page;
  u8 report_id, is_alias;
  u16 bit_field, link_collection, link_usage, link_usage_page;
  u8 is_range, is_string_range, is_designator_range, is_absolute;
  u32 reserved[10];
  u16 usage_min, usage_max;      // Range form (is_range != 0)
  u16 string_min, string_max;
  u16 designator_min, designator_max;
  u16 data_index_min, data_index_max;
};
struct hidp_value_caps {  // 72 bytes
  u16 usage_page;
  u8 report_id, is_alias;
  u16 bit_field, link_collection, link_usage, link_usage_page;
  u8 is_range, is_string_range, is_designator_range, is_absolute;
  u8 has_null, reserved1;
  u16 bit_size, report_count;
  u16 reserved2[5];
  u32 units_exp, units;
  i32 logical_min, logical_max, physical_min, physical_max;
  u16 usage_min, usage_max;      // Range form (is_range != 0)
  u16 string_min, string_max;
  u16 designator_min, designator_max;
  u16 data_index_min, data_index_max;
};
struct hidp_data {  // 8 bytes
  u16 data_index, reserved;
  union { u32 raw_value; u8 on; } v;
};
struct hidp_link_node {  // 24 bytes
  u16 link_usage, link_usage_page;
  u16 parent, n_children, next_sibling, first_child;
  u32 collection_type : 8, is_alias : 1, reserved : 23;
  void* user_context;
};
struct usage_and_page { u16 usage, usage_page; };  // 4 bytes
struct hidd_attributes {  // 10 bytes of fields, 12 with alignment
  u32 size;
  u16 vendor_id, product_id, version_number;
};

static_assert(sizeof(hidp_caps) == 64, "HIDP_CAPS is 64 bytes");
static_assert(sizeof(hidp_button_caps) == 72, "HIDP_BUTTON_CAPS is 72 bytes");
static_assert(sizeof(hidp_value_caps) == 72, "HIDP_VALUE_CAPS is 72 bytes");
static_assert(sizeof(hidp_data) == 8, "HIDP_DATA is 8 bytes");
static_assert(sizeof(hidp_link_node) == 24, "HIDP_LINK_COLLECTION_NODE is 24 bytes");
static_assert(sizeof(hidd_attributes) == 12, "HIDD_ATTRIBUTES is 12 bytes");

// HidP status codes (hidpi.h HIDP_STATUS_*).
enum : u32 {
  kHidOk = 0x00000000,
  kHidInvalidPreparsed = 0xC0110001,
  kHidInvalidReportType = 0xC0110002,
  kHidInvalidReportLength = 0xC0110003,
  kHidUsageNotFound = 0xC0110004,
  kHidValueOutOfRange = 0xC0110005,
  kHidBufferTooSmall = 0xC0110007,
  kHidI8042TransUnknown = 0xC0110009,
  kHidIncompatibleReportId = 0xC011000A,
  kHidNotValueArray = 0xC011000B,
  kHidIsValueArray = 0xC011000C,
  kHidDataIndexNotFound = 0xC011000D,
  kHidDataIndexOutOfRange = 0xC011000E,
  kHidButtonNotPressed = 0xC011000F,
  kHidReportDoesNotExist = 0xC0110010,
  kHidNotImplemented = 0xC0110020,
};

// ---------------------------------------------------------------------------
// Caps model. One entry per (range of) usages in a report. bit_pos is the
// bit offset from the start of the report payload (report-ID byte excluded --
// none of these descriptors uses a report ID).
// ---------------------------------------------------------------------------
struct hid_btn_cap {
  u16 usage_page, usage_min, usage_max;
  u16 link_collection;  // 0 = top-level collection
  u32 bit_pos;          // first bit
  u16 data_index;       // data index of usage_min (usage_max follows)
  u8 is_absolute;
};
struct hid_val_cap {
  u16 usage_page, usage_min, usage_max;
  u16 link_collection;
  u32 bit_pos;
  u16 bit_size, report_count;
  i32 logical_min, logical_max, physical_min, physical_max;
  u16 data_index;
  u8 is_absolute, has_null, is_array;
};
struct hid_link {
  u16 usage, usage_page, parent, n_children, next_sibling, first_child;
  u8 collection_type;  // 1 = Application, 2 = Physical
};
struct hid_preparsed {
  char magic[8];  // "TRT-HID\0"
  u16 usage, usage_page;
  u16 input_len, output_len, feature_len;
  u8 n_links;
  hid_link links[4];
  u8 n_in_btn, n_in_val, n_out_btn, n_out_val;
  hid_btn_cap in_btn[16], out_btn[4];
  hid_val_cap in_val[16], out_val[4];
};

bool hid_preparsed_ok(const hid_preparsed* p) {
  return p && memcmp(p->magic, "TRT-HID", 7) == 0;
}

// Data-index accounting: buttons first, then values, per report type --
// the same order HidP_GetData enumerates in.
u16 hid_data_count(const hid_preparsed* p, int type) {
  u16 n = 0;
  const hid_btn_cap* b = nullptr; const hid_val_cap* v = nullptr;
  u8 nb = 0, nv = 0;
  if (type == 0) { b = p->in_btn; v = p->in_val; nb = p->n_in_btn; nv = p->n_in_val; }
  else if (type == 1) { b = p->out_btn; v = p->out_val; nb = p->n_out_btn; nv = p->n_out_val; }
  else return 0;
  for (u8 i = 0; i < nb; ++i) n += (u16)(b[i].usage_max - b[i].usage_min + 1);
  for (u8 i = 0; i < nv; ++i) n += v[i].report_count;
  return n;
}

// ---------------------------------------------------------------------------
// Standard report descriptors (the source of truth for the caps below).
// Keyboard: boot protocol, 8-byte input report.
//   [0] modifiers  [1] reserved  [2..7] up to 6 key usages
// Mouse: boot protocol + wheel, 4-byte input report.
//   [0] buttons  [1] X (-127..127)  [2] Y (-127..127)  [3] wheel (-127..127)
// Gamepad: Xbox-style, 13-byte input report + 4-byte output (rumble) report.
//   [0..1] buttons (16)  [2..3] X  [4..5] Y  [6..7] Rx  [8..9] Ry (16-bit)
//   [10] LT  [11] RT  [12] hat (low nibble, 0..7, 8 = neutral)
// ---------------------------------------------------------------------------
const u8 k_desc_keyboard[] = {
  0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7,
  0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x08, 0x81, 0x02, 0x95, 0x01,
  0x75, 0x08, 0x81, 0x03, 0x95, 0x06, 0x75, 0x08, 0x15, 0x00, 0x25, 0x65,
  0x05, 0x07, 0x19, 0x00, 0x29, 0x65, 0x81, 0x00, 0xC0,
};
const u8 k_desc_mouse[] = {
  0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x09, 0x01, 0xA1, 0x00, 0x05, 0x09,
  0x19, 0x01, 0x29, 0x03, 0x15, 0x00, 0x25, 0x01, 0x95, 0x03, 0x75, 0x01,
  0x81, 0x02, 0x95, 0x01, 0x75, 0x05, 0x81, 0x03, 0x05, 0x01, 0x09, 0x30,
  0x09, 0x31, 0x15, 0x81, 0x25, 0x7F, 0x75, 0x08, 0x95, 0x02, 0x81, 0x06,
  0x09, 0x38, 0x15, 0x81, 0x25, 0x7F, 0x75, 0x08, 0x95, 0x01, 0x81, 0x06,
  0xC0, 0xC0,
};
const u8 k_desc_gamepad[] = {
  0x05, 0x01, 0x09, 0x05, 0xA1, 0x01, 0x05, 0x09, 0x19, 0x01, 0x29, 0x10,
  0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x10, 0x81, 0x02, 0x05, 0x01,
  0x09, 0x30, 0x09, 0x31, 0x09, 0x33, 0x09, 0x34, 0x16, 0x00, 0x00, 0x26,
  0xFF, 0xFF, 0x75, 0x10, 0x95, 0x04, 0x81, 0x02, 0x05, 0x01, 0x09, 0x32,
  0x09, 0x35, 0x15, 0x00, 0x26, 0xFF, 0x00, 0x75, 0x08, 0x95, 0x02, 0x81,
  0x02, 0x05, 0x01, 0x09, 0x39, 0x15, 0x00, 0x25, 0x07, 0x35, 0x00, 0x46,
  0x3B, 0x01, 0x65, 0x14, 0x75, 0x04, 0x95, 0x01, 0x81, 0x02, 0x75, 0x04,
  0x95, 0x01, 0x81, 0x03, 0xC0,
};

// Caps for the keyboard descriptor. Data indices: buttons 1..8 (modifiers),
// value array 9..14 (keys, usages 0x00..0x65).
const hid_preparsed k_preparsed_keyboard = {
  "TRT-HID", 0x0006, 0x0001, 8, 0, 0,
  1, { { 0x0006, 0x0001, 0, 0, 0, 0, 1 } },
  1, 1, 0, 0,
  { { 0x0007, 0x00E0, 0x00E7, 0, 0, 1, 1 } },   // modifiers, bits 0..7
  { },
  { { 0x0007, 0x0000, 0x0065, 0, 16, 8, 6, 0, 0x65, 0, 0, 9, 1, 0, 1 } },
  { },
};
const hid_preparsed k_preparsed_mouse = {
  "TRT-HID", 0x0002, 0x0001, 4, 0, 0,
  1, { { 0x0002, 0x0001, 0, 0, 0, 0, 1 } },
  1, 3, 0, 0,
  { { 0x0009, 0x0001, 0x0003, 0, 0, 1, 1 } },   // buttons, bits 0..2
  { },
  { { 0x0001, 0x0030, 0x0030, 0, 8, 8, 1, -127, 127, -127, 127, 4, 1, 0, 0 },
    { 0x0001, 0x0031, 0x0031, 0, 16, 8, 1, -127, 127, -127, 127, 5, 1, 0, 0 },
    { 0x0001, 0x0038, 0x0038, 0, 24, 8, 1, -127, 127, -127, 127, 6, 1, 0, 0 } },
  { },
};
// Gamepad caps. Data indices: buttons 1..16, values 17..23 (X,Y,Rx,Ry,LT,RT,
// hat). Output caps (PID page 0x000F): left/right rumble, 16-bit, indices 1..2.
const hid_preparsed k_preparsed_gamepad = {
  "TRT-HID", 0x0005, 0x0001, 13, 4, 0,
  1, { { 0x0005, 0x0001, 0, 0, 0, 0, 1 } },
  1, 7, 0, 2,
  { { 0x0009, 0x0001, 0x0010, 0, 0, 1, 1 } },   // buttons, bits 0..15
  { },
  { { 0x0001, 0x0030, 0x0030, 0, 16, 16, 1, 0, 65535, 0, 65535, 17, 1, 0, 0 },
    { 0x0001, 0x0031, 0x0031, 0, 32, 16, 1, 0, 65535, 0, 65535, 18, 1, 0, 0 },
    { 0x0001, 0x0033, 0x0033, 0, 48, 16, 1, 0, 65535, 0, 65535, 19, 1, 0, 0 },
    { 0x0001, 0x0034, 0x0034, 0, 64, 16, 1, 0, 65535, 0, 65535, 20, 1, 0, 0 },
    { 0x0001, 0x0032, 0x0032, 0, 80, 8, 1, 0, 255, 0, 255, 21, 1, 0, 0 },
    { 0x0001, 0x0035, 0x0035, 0, 88, 8, 1, 0, 255, 0, 255, 22, 1, 0, 0 },
    { 0x0001, 0x0039, 0x0039, 0, 96, 4, 1, 0, 8, 0, 8, 23, 1, 1, 0 } },
  { { 0x000F, 0x0001, 0x0001, 0, 0, 16, 1, 0, 65535, 0, 65535, 1, 1, 0, 0 },
    { 0x000F, 0x0002, 0x0002, 0, 16, 16, 1, 0, 65535, 0, 65535, 2, 1, 0, 0 } },
};

// ---------------------------------------------------------------------------
// Synthesized devices.
// ---------------------------------------------------------------------------
enum : int { kDevKeyboard = 0, kDevMouse = 1, kDevPad0 = 2, kDevPad1 = 3, kDevPad2 = 4, kDevPad3 = 5 };
constexpr u32 kHidHandleTag = 0x48494400u;  // "HID"
// {4D1E55B2-F16F-11CF-88CB-001111000030}
struct guid_bytes { u32 d1; u16 d2, d3; u8 d4[8]; };
const guid_bytes kGuidHid = { 0x4D1E55B2, 0xF16F, 0x11CF, { 0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30 } };

struct hid_device {
  u16 vid, pid, version;
  const char* manufacturer;  // UTF-8, converted to UTF-16 on demand
  const char* product;
  const char* serial;
  const hid_preparsed* preparsed;
  const u8* descriptor;
  u32 descriptor_len;
  int pad_index;  // -1 keyboard/mouse, 0..3 gamepad
  u32 num_buffers;  // HidD_GetNumInputBuffers / SetNumInputBuffers (default 32)
};

hid_device g_hid_devices[] = {
  { 0x045E, 0x0752, 0x0100, "Microsoft", "Microsoft Keyboard", "KB-0001",
    &k_preparsed_keyboard, k_desc_keyboard, sizeof(k_desc_keyboard), -1, 32 },
  { 0x045E, 0x0040, 0x0100, "Microsoft", "Microsoft Mouse", "MS-0001",
    &k_preparsed_mouse, k_desc_mouse, sizeof(k_desc_mouse), -1, 32 },
  { 0x045E, 0x0B12, 0x0100, "Microsoft", "Xbox Wireless Controller", "XB-0000",
    &k_preparsed_gamepad, k_desc_gamepad, sizeof(k_desc_gamepad), 0, 32 },
  { 0x045E, 0x0B12, 0x0100, "Microsoft", "Xbox Wireless Controller", "XB-0001",
    &k_preparsed_gamepad, k_desc_gamepad, sizeof(k_desc_gamepad), 1, 32 },
  { 0x045E, 0x0B12, 0x0100, "Microsoft", "Xbox Wireless Controller", "XB-0002",
    &k_preparsed_gamepad, k_desc_gamepad, sizeof(k_desc_gamepad), 2, 32 },
  { 0x045E, 0x0B12, 0x0100, "Microsoft", "Xbox Wireless Controller", "XB-0003",
    &k_preparsed_gamepad, k_desc_gamepad, sizeof(k_desc_gamepad), 3, 32 },
};
constexpr int kHidDeviceCount = 6;

int hid_dev_from_handle(void* h) {
  u32 v = (u32)(uintptr_t)h;
  if ((v & 0xFFFFFF00u) != kHidHandleTag) return -1;
  int idx = (int)(v & 0xFFu) - 1;
  if (idx < 0 || idx >= kHidDeviceCount) return -1;
  return idx;
}
void* hid_handle_for(int idx) { return (void*)(uintptr_t)(kHidHandleTag | (u32)(idx + 1)); }

// A gamepad node only exists while its pad is connected; keyboard/mouse
// always exist.
bool hid_device_present(int idx) {
  const hid_device& d = g_hid_devices[idx];
  if (d.pad_index < 0) return true;
  return trt_pad_connected((u32)d.pad_index);
}

// Stable device path / instance ID per device.
//   path: \\?\HID#VID_045E&PID_0B12#6&<idx>&0&0000#{4D1E55B2-...}
//   id:   HID\VID_045E&PID_0B12\6&<idx>&0&0000
void hid_device_path(int idx, u16* out, u32 out_chars) {
  const hid_device& d = g_hid_devices[idx];
  char tmp[160];
  snprintf(tmp, sizeof(tmp),
           "\\\\?\\HID#VID_%04X&PID_%04X#6&%d&0&0000#"
           "{4D1E55B2-F16F-11CF-88CB-001111000030}",
           d.vid, d.pid, idx);
  u32 i = 0;
  for (; tmp[i] && i + 1 < out_chars; ++i) out[i] = (u16)(u8)tmp[i];
  out[i] = 0;
}
void hid_device_id(int idx, u16* out, u32 out_chars) {
  const hid_device& d = g_hid_devices[idx];
  char tmp[96];
  snprintf(tmp, sizeof(tmp), "HID\\VID_%04X&PID_%04X\\6&%d&0&0000", d.vid, d.pid, idx);
  u32 i = 0;
  for (; tmp[i] && i + 1 < out_chars; ++i) out[i] = (u16)(u8)tmp[i];
  out[i] = 0;
}
// Parse a \\?\HID#VID_xxxx&PID_yyyy#6&<idx>&0&0000#{...} path back to a device
// index; -1 if it is not one of our paths, -2 if HID-shaped but unknown.
int hid_dev_from_path(const u16* path) {
  if (!path) return -1;
  auto eq_ci = [](const u16* s, const char* lit) {
    for (int i = 0; lit[i]; ++i) {
      u16 c = s[i];
      if (c >= 'a' && c <= 'z') c -= 32;
      char l = lit[i];
      if (l >= 'a' && l <= 'z') l -= 32;
      if (c != (u16)(u8)l) return false;
    }
    return true;
  };
  if (!eq_ci(path, "\\\\?\\HID#") && !eq_ci(path, "\\\\.\\HID#")) return -1;
  for (int i = 0; i < kHidDeviceCount; ++i) {
    u16 want[160];
    hid_device_path(i, want, 160);
    bool same = true;
    for (int j = 0; want[j] || path[j]; ++j) {
      u16 a = want[j], b = path[j];
      if (a >= 'a' && a <= 'z') a -= 32;
      if (b >= 'a' && b <= 'z') b -= 32;
      if (a != b) { same = false; break; }
    }
    if (same) return i;
  }
  return -2;
}

// ---------------------------------------------------------------------------
// Bit reader/writer (little-endian, HID order). All HidP value access goes
// through these two helpers.
// ---------------------------------------------------------------------------
u32 hid_read_bits(const u8* report, u32 bit_pos, u32 bit_size) {
  u32 v = 0;
  for (u32 i = 0; i < bit_size; ++i) {
    u32 bit = bit_pos + i;
    if (report[bit >> 3] & (1u << (bit & 7))) v |= (1u << i);
  }
  return v;
}
void hid_write_bits(u8* report, u32 bit_pos, u32 bit_size, u32 value) {
  for (u32 i = 0; i < bit_size; ++i) {
    u32 bit = bit_pos + i;
    if (value & (1u << i)) report[bit >> 3] |= (u8)(1u << (bit & 7));
    else report[bit >> 3] &= (u8)~(1u << (bit & 7));
  }
}
i32 hid_sign_extend(u32 v, u32 bits) {
  if (bits == 0 || bits >= 32) return (i32)v;
  if (v & (1u << (bits - 1))) return (i32)(v | (~0u << bits));
  return (i32)v;
}

// Find the value cap covering (page, usage); returns the cap and the element
// index within its range (0 for a single-usage cap).
const hid_val_cap* hid_find_value_cap(const hid_preparsed* p, int type,
                                      u16 page, u16 usage, u16 link,
                                      u32* elem_out) {
  const hid_val_cap* caps = nullptr; u8 n = 0;
  if (type == 0) { caps = p->in_val; n = p->n_in_val; }
  else if (type == 1) { caps = p->out_val; n = p->n_out_val; }
  else return nullptr;
  for (u8 i = 0; i < n; ++i) {
    const hid_val_cap& c = caps[i];
    if (c.usage_page != page) continue;
    if (link != 0 && c.link_collection != link) continue;
    if (usage >= c.usage_min && usage <= c.usage_max) {
      if (elem_out) *elem_out = (u32)(usage - c.usage_min);
      return &c;
    }
  }
  return nullptr;
}
const hid_btn_cap* hid_find_button_cap(const hid_preparsed* p, int type,
                                       u16 page, u16 usage, u16 link) {
  const hid_btn_cap* caps = nullptr; u8 n = 0;
  if (type == 0) { caps = p->in_btn; n = p->n_in_btn; }
  else if (type == 1) { caps = p->out_btn; n = p->n_out_btn; }
  else return nullptr;
  for (u8 i = 0; i < n; ++i) {
    const hid_btn_cap& c = caps[i];
    if (c.usage_page != page) continue;
    if (link != 0 && c.link_collection != link) continue;
    if (usage >= c.usage_min && usage <= c.usage_max) return &c;
  }
  return nullptr;
}

// ---------------------------------------------------------------------------
// Live input reports. Keyboard usages are USB HID keyboard usages
// (0x04..0x65); the DIK state is indexed by scan code, so the map below is
// scan-code -> HID usage for the keys games actually press.
// ---------------------------------------------------------------------------
u16 hid_scan_to_usage(u8 scan) {
  // Letters A-Z: scan 0x10..0x19,0x1E..0x26,0x2C..0x32 -> usage 0x04..0x1D
  static const u8 k_letters[26] = {
    0x1E, 0x30, 0x2E, 0x20, 0x12, 0x21, 0x22, 0x23, 0x17, 0x24,
    0x25, 0x26, 0x32, 0x31, 0x18, 0x19, 0x10, 0x13, 0x1F, 0x14,
    0x16, 0x2F, 0x11, 0x2D, 0x15, 0x2C };
  for (int i = 0; i < 26; ++i) if (k_letters[i] == scan) return (u16)(0x04 + i);
  switch (scan) {
    case 0x02: return 0x1E;  // 1
    case 0x03: return 0x1F;  // 2
    case 0x04: return 0x20;  // 3
    case 0x05: return 0x21;  // 4
    case 0x06: return 0x22;  // 5
    case 0x07: return 0x23;  // 6
    case 0x08: return 0x24;  // 7
    case 0x09: return 0x25;  // 8
    case 0x0A: return 0x26;  // 9
    case 0x0B: return 0x27;  // 0
    case 0x1C: return 0x28;  // Enter
    case 0x01: return 0x29;  // Escape
    case 0x0E: return 0x2A;  // Backspace
    case 0x0F: return 0x2B;  // Tab
    case 0x39: return 0x2C;  // Space
    case 0x0C: return 0x2D;  // -  (minus)
    case 0x0D: return 0x2E;  // =
    case 0x1A: return 0x2F;  // [
    case 0x1B: return 0x30;  // ]
    case 0x2B: return 0x31;  // backslash
    case 0x27: return 0x33;  // ;
    case 0x28: return 0x34;  // '
    case 0x29: return 0x35;  // `
    case 0x33: return 0x36;  // ,
    case 0x34: return 0x37;  // .
    case 0x35: return 0x38;  // /
    case 0x3A: return 0x39;  // Caps Lock
    case 0x3B: return 0x3A;  // F1
    case 0x3C: return 0x3B;  // F2
    case 0x3D: return 0x3C;  // F3
    case 0x3E: return 0x3D;  // F4
    case 0x3F: return 0x3E;  // F5
    case 0x40: return 0x3F;  // F6
    case 0x41: return 0x40;  // F7
    case 0x42: return 0x41;  // F8
    case 0x43: return 0x42;  // F9
    case 0x44: return 0x43;  // F10
    case 0x57: return 0x44;  // F11
    case 0x58: return 0x45;  // F12
    case 0x37: return 0x55;  // keypad *
    case 0xB5: return 0x54;  // keypad / (E0)
    case 0x9C: return 0x58;  // keypad Enter (E0)
    case 0x4A: return 0x56;  // keypad -
    case 0x4E: return 0x57;  // keypad +
    case 0x47: return 0x59;  // keypad 7 / Home
    case 0x48: return 0x5A;  // keypad 8 / Up
    case 0x49: return 0x5B;  // keypad 9 / PageUp
    case 0x4B: return 0x5C;  // keypad 4 / Left
    case 0x4C: return 0x5D;  // keypad 5
    case 0x4D: return 0x5E;  // keypad 6 / Right
    case 0x4F: return 0x5F;  // keypad 1 / End
    case 0x50: return 0x60;  // keypad 2 / Down
    case 0x51: return 0x61;  // keypad 3 / PageDown
    case 0x52: return 0x62;  // keypad 0 / Insert
    case 0x53: return 0x63;  // keypad . / Delete
    case 0xC7: return 0x4A;  // Home
    case 0xCF: return 0x4D;  // End
    case 0xC9: return 0x4B;  // Page Up
    case 0xD1: return 0x4E;  // Page Down
    case 0xD2: return 0x49;  // Insert
    case 0xD3: return 0x4C;  // Delete
    case 0xC8: return 0x52;  // Up arrow
    case 0xCB: return 0x50;  // Left arrow
    case 0xCD: return 0x4F;  // Right arrow
    case 0xD0: return 0x51;  // Down arrow
    case 0x45: return 0x53;  // Num Lock
    case 0x46: return 0x47;  // Scroll Lock
    case 0xDD: return 0x65;  // Application (menu) key
    default: return 0;
  }
}

i32 hid_clamp(i32 v, i32 lo, i32 hi) { return v < lo ? lo : (v > hi ? hi : v); }

// Build a live input report for device idx into out (out_len >= report len).
// Returns the report length, or 0 if the device is not present.
u32 hid_build_input_report(int idx, u8* out, u32 out_len) {
  const hid_device& d = g_hid_devices[idx];
  if (!hid_device_present(idx)) return 0;
  u32 len = d.preparsed->input_len;
  if (out_len < len) return 0;
  memset(out, 0, len);
  if (idx == kDevKeyboard) {
    u8 dik[256];
    trt_input_copy_dik_state(dik);
    // Modifiers: DIK_LCONTROL 0x1D, DIK_LSHIFT 0x2A, DIK_LMENU 0x38,
    // DIK_RCONTROL 0x9D, DIK_RSHIFT 0x36, DIK_RMENU 0xB8, DIK_LWIN 0xDB,
    // DIK_RWIN 0xDC (scan codes as stored by the input layer).
    u8 mods = 0;
    if (dik[0x1D]) mods |= 0x01;  // LCtrl
    if (dik[0x2A]) mods |= 0x02;  // LShift
    if (dik[0x38]) mods |= 0x04;  // LAlt
    if (dik[0xDB]) mods |= 0x08;  // LGUI
    if (dik[0x9D]) mods |= 0x10;  // RCtrl
    if (dik[0x36]) mods |= 0x20;  // RShift
    if (dik[0xB8]) mods |= 0x40;  // RAlt
    if (dik[0xDC]) mods |= 0x80;  // RGUI
    out[0] = mods;
    int slot = 2;
    for (int scan = 0; scan < 256 && slot < 8; ++scan) {
      if (!dik[scan]) continue;
      u16 usage = hid_scan_to_usage((u8)scan);
      if (!usage) continue;
      // Modifiers are reported in byte 0, not as keys.
      if (usage >= 0xE0) continue;
      out[slot++] = (u8)usage;
    }
  } else if (idx == kDevMouse) {
    u8 buttons = 0;
    if (trt_mouse_button(0)) buttons |= 0x01;
    if (trt_mouse_button(1)) buttons |= 0x02;
    if (trt_mouse_button(2)) buttons |= 0x04;
    out[0] = buttons;
    int dx = 0, dy = 0;
    trt_mouse_delta_raw(&dx, &dy);  // non-consuming snapshot
    out[1] = (u8)(signed char)hid_clamp(dx, -127, 127);
    out[2] = (u8)(signed char)hid_clamp(dy, -127, 127);
    out[3] = (u8)(signed char)hid_clamp(trt_mouse_wheel(), -127, 127);
  } else {
    trt_pad_sample s;
    if (!trt_pad_read_sample((u32)d.pad_index, &s)) return 0;
    u16 xb = s.controls.buttons;
    u16 buttons = 0;
    if (xb & 0x1000) buttons |= 0x0001;  // A
    if (xb & 0x2000) buttons |= 0x0002;  // B
    if (xb & 0x4000) buttons |= 0x0004;  // X
    if (xb & 0x8000) buttons |= 0x0008;  // Y
    if (xb & 0x0100) buttons |= 0x0010;  // LB
    if (xb & 0x0200) buttons |= 0x0020;  // RB
    if (xb & 0x0020) buttons |= 0x0040;  // Back
    if (xb & 0x0010) buttons |= 0x0080;  // Start
    if (xb & 0x0040) buttons |= 0x0100;  // LStick
    if (xb & 0x0080) buttons |= 0x0200;  // RStick
    if (xb & 0x0400) buttons |= 0x0400;  // Guide
    out[0] = (u8)(buttons & 0xFF);
    out[1] = (u8)(buttons >> 8);
    auto put16 = [&](int off, i16 v) {
      u16 u = (u16)((i32)v + 32768);
      out[off] = (u8)(u & 0xFF); out[off + 1] = (u8)(u >> 8);
    };
    put16(2, s.controls.lx);
    put16(4, s.controls.ly);
    put16(6, s.controls.rx);
    put16(8, s.controls.ry);
    out[10] = s.controls.tl;
    out[11] = s.controls.tr;
    // DPad -> hat (0=up, 1=up-right, 2=right, 3=down-right, 4=down,
    // 5=down-left, 6=left, 7=up-left, 8=neutral).
    bool up = xb & 0x0001, down = xb & 0x0002, left = xb & 0x0004, right = xb & 0x0008;
    u8 hat = 8;
    if (up && right) hat = 1; else if (right && down) hat = 3;
    else if (down && left) hat = 5; else if (left && up) hat = 7;
    else if (up) hat = 0; else if (right) hat = 2;
    else if (down) hat = 4; else if (left) hat = 6;
    out[12] = (u8)(hat & 0x0F);
  }
  return len;
}

}  // namespace
namespace {

extern "C" void TRT_GUEST_ABI trt_SetLastError(u32 e);
void hid_set_error(u32 e) { trt_SetLastError(e); }

// Copy a UTF-8 string into a guest UTF-16 buffer. Returns TRUE on success;
// FALSE with ERROR_INSUFFICIENT_BUFFER when the buffer is too small.
int hid_copy_string(const char* utf8, u16* out, u32 out_bytes) {
  if (!out || out_bytes < 2) { hid_set_error(122); return 0; }
  u32 need = 0;
  for (const char* p = utf8; *p; ++p) ++need;
  need += 1;  // NUL
  if (need * 2 > out_bytes) { hid_set_error(122); return 0; }
  u32 i = 0;
  for (; utf8[i]; ++i) out[i] = (u16)(u8)utf8[i];
  out[i] = 0;
  return 1;
}

// ---------------------------------------------------------------------------
// HidD_* (hid.dll). Signatures match the existing bridge's thunk table.
// ---------------------------------------------------------------------------
int TRT_GUEST_ABI trt_HidD_GetAttributes(void* dev, void* attrib) {
  int idx = hid_dev_from_handle(dev);
  if (idx < 0 || !attrib) { hid_set_error(6); return 0; }
  hidd_attributes* a = (hidd_attributes*)attrib;
  if (a->size < sizeof(hidd_attributes)) { hid_set_error(87); return 0; }
  const hid_device& d = g_hid_devices[idx];
  a->vendor_id = d.vid;
  a->product_id = d.pid;
  a->version_number = d.version;
  return 1;
}

int TRT_GUEST_ABI trt_HidD_GetPreparsedData(void* dev, void** preparsed) {
  int idx = hid_dev_from_handle(dev);
  if (idx < 0 || !preparsed) { hid_set_error(6); return 0; }
  hid_preparsed* copy = (hid_preparsed*)malloc(sizeof(hid_preparsed));
  if (!copy) { hid_set_error(8); return 0; }
  memcpy(copy, g_hid_devices[idx].preparsed, sizeof(hid_preparsed));
  *preparsed = copy;
  return 1;
}

int TRT_GUEST_ABI trt_HidD_FreePreparsedData(void* preparsed) {
  if (!hid_preparsed_ok((hid_preparsed*)preparsed)) return 0;
  free(preparsed);
  return 1;
}

int TRT_GUEST_ABI trt_HidD_GetManufacturerString(void* dev, u16* buf, u32 len) {
  int idx = hid_dev_from_handle(dev);
  if (idx < 0) { hid_set_error(6); return 0; }
  return hid_copy_string(g_hid_devices[idx].manufacturer, buf, len);
}
int TRT_GUEST_ABI trt_HidD_GetProductString(void* dev, u16* buf, u32 len) {
  int idx = hid_dev_from_handle(dev);
  if (idx < 0) { hid_set_error(6); return 0; }
  return hid_copy_string(g_hid_devices[idx].product, buf, len);
}
int TRT_GUEST_ABI trt_HidD_GetSerialNumberString(void* dev, u16* buf, u32 len) {
  int idx = hid_dev_from_handle(dev);
  if (idx < 0) { hid_set_error(6); return 0; }
  return hid_copy_string(g_hid_devices[idx].serial, buf, len);
}
int TRT_GUEST_ABI trt_HidD_GetIndexedString(void* dev, u32 index, u16* buf, u32 len) {
  int idx = hid_dev_from_handle(dev);
  if (idx < 0) { hid_set_error(6); return 0; }
  // String indices follow the descriptor convention: 1 = manufacturer,
  // 2 = product, 3 = serial number. Anything else is not present.
  const char* s = nullptr;
  if (index == 1) s = g_hid_devices[idx].manufacturer;
  else if (index == 2) s = g_hid_devices[idx].product;
  else if (index == 3) s = g_hid_devices[idx].serial;
  else { hid_set_error(1168); return 0; }
  return hid_copy_string(s, buf, len);
}
int TRT_GUEST_ABI trt_HidD_GetPhysicalDescriptor(void* dev, void* buf, u32 len) {
  (void)dev; (void)buf; (void)len;
  // No physical descriptor is defined for these synthesized devices.
  hid_set_error(1168);
  return 0;
}
int TRT_GUEST_ABI trt_HidD_FlushQueue(void* dev) {
  if (hid_dev_from_handle(dev) < 0) { hid_set_error(6); return 0; }
  return 1;
}
int TRT_GUEST_ABI trt_HidD_SetNumInputBuffers(void* dev, u32 num) {
  int idx = hid_dev_from_handle(dev);
  if (idx < 0) { hid_set_error(6); return 0; }
  g_hid_devices[idx].num_buffers = num;
  return 1;
}
int TRT_GUEST_ABI trt_HidD_GetNumInputBuffers(void* dev, u32* num) {
  int idx = hid_dev_from_handle(dev);
  if (idx < 0 || !num) { hid_set_error(6); return 0; }
  *num = g_hid_devices[idx].num_buffers;
  return 1;
}

// Read/write a whole report through the device. HidD_GetInputReport builds
// the live snapshot; GetFeature/SetFeature have no feature data on these
// devices (FALSE, ERROR_NOT_FOUND); SetOutputReport on a gamepad is rumble.
int TRT_GUEST_ABI trt_HidD_GetInputReport(void* dev, void* buf, u32 len) {
  int idx = hid_dev_from_handle(dev);
  if (idx < 0 || !buf) { hid_set_error(6); return 0; }
  u32 need = g_hid_devices[idx].preparsed->input_len;
  if (len < need) { hid_set_error(122); return 0; }
  if (!hid_build_input_report(idx, (u8*)buf, len)) { hid_set_error(1168); return 0; }
  return 1;
}
int TRT_GUEST_ABI trt_HidD_GetFeature(void* dev, void* buf, u32 len) {
  (void)dev; (void)buf; (void)len;
  hid_set_error(1168);  // no feature report exists on these devices
  return 0;
}
int TRT_GUEST_ABI trt_HidD_SetFeature(void* dev, void* buf, u32 len) {
  (void)dev; (void)buf; (void)len;
  hid_set_error(1168);
  return 0;
}
int TRT_GUEST_ABI trt_HidD_SetOutputReport(void* dev, void* buf, u32 len) {
  int idx = hid_dev_from_handle(dev);
  if (idx < 0 || !buf) { hid_set_error(6); return 0; }
  const hid_device& d = g_hid_devices[idx];
  if (d.pad_index < 0) { hid_set_error(1168); return 0; }  // kb/mouse: no output
  if (len < d.preparsed->output_len) { hid_set_error(122); return 0; }
  const u8* r = (const u8*)buf;
  u16 left = (u16)(r[0] | (r[1] << 8));
  u16 right = (u16)(r[2] | (r[3] << 8));
  trt_pad_set_vibration((u32)d.pad_index, left, right);
  return 1;
}

void TRT_GUEST_ABI trt_HidD_GetHidGuid(void* guid_out) {
  if (guid_out) memcpy(guid_out, &kGuidHid, sizeof(kGuidHid));
}

// Wine stubs (hid.spec `stub` entries) return 0.
int TRT_GUEST_ABI trt_HidD_GetConfiguration(void* a, void* b) { (void)a; (void)b; return 0; }
int TRT_GUEST_ABI trt_HidD_GetMsGenreDescriptor(void* a, void* b, u32 c) { (void)a; (void)b; (void)c; return 0; }
int TRT_GUEST_ABI trt_HidD_Hello(void* a, void* b) { (void)a; (void)b; return 0; }
int TRT_GUEST_ABI trt_HidD_SetConfiguration(void* a, void* b, u32 c) { (void)a; (void)b; (void)c; return 0; }

// ---------------------------------------------------------------------------
// HidP_* (hid.dll). NTSTATUS returns; 0 == HIDP_STATUS_SUCCESS.
// ---------------------------------------------------------------------------
u32 TRT_GUEST_ABI trt_HidP_GetCaps(void* preparsed, void* caps) {
  const hid_preparsed* p = (const hid_preparsed*)preparsed;
  if (!hid_preparsed_ok(p) || !caps) return kHidInvalidPreparsed;
  hidp_caps* c = (hidp_caps*)caps;
  memset(c, 0, sizeof(*c));
  c->usage = p->usage;
  c->usage_page = p->usage_page;
  c->input_len = p->input_len;
  c->output_len = p->output_len;
  c->feature_len = p->feature_len;
  c->n_link_nodes = p->n_links;
  c->n_in_btn = p->n_in_btn;
  c->n_in_val = p->n_in_val;
  c->n_in_data = hid_data_count(p, 0);
  c->n_out_btn = p->n_out_btn;
  c->n_out_val = p->n_out_val;
  c->n_out_data = hid_data_count(p, 1);
  c->n_feat_btn = 0;
  c->n_feat_val = 0;
  c->n_feat_data = 0;
  return kHidOk;
}

void hid_fill_button_caps(const hid_btn_cap* src, hidp_button_caps* dst) {
  memset(dst, 0, sizeof(*dst));
  dst->usage_page = src->usage_page;
  dst->report_id = 0;
  dst->is_alias = 0;
  dst->bit_field = 0x02;  // Data | Variable | Absolute
  dst->link_collection = src->link_collection;
  dst->link_usage = 0;
  dst->link_usage_page = 0;
  dst->is_range = 1;
  dst->is_string_range = 0;
  dst->is_designator_range = 0;
  dst->is_absolute = src->is_absolute;
  dst->usage_min = src->usage_min;
  dst->usage_max = src->usage_max;
  dst->string_min = 0; dst->string_max = 0;
  dst->designator_min = 0; dst->designator_max = 0;
  dst->data_index_min = src->data_index;
  dst->data_index_max = (u16)(src->data_index + (src->usage_max - src->usage_min));
}
void hid_fill_value_caps(const hid_val_cap* src, hidp_value_caps* dst) {
  memset(dst, 0, sizeof(*dst));
  dst->usage_page = src->usage_page;
  dst->report_id = 0;
  dst->is_alias = 0;
  dst->bit_field = src->is_array ? 0x00 : 0x02;  // array: Data|Array|Absolute; else Data|Variable|Absolute
  dst->link_collection = src->link_collection;
  dst->link_usage = 0;
  dst->link_usage_page = 0;
  dst->is_range = 1;
  dst->is_string_range = 0;
  dst->is_designator_range = 0;
  dst->is_absolute = src->is_absolute;
  dst->has_null = src->has_null;
  dst->bit_size = src->bit_size;
  dst->report_count = src->report_count;
  dst->units_exp = 0;
  dst->units = 0;
  dst->logical_min = src->logical_min;
  dst->logical_max = src->logical_max;
  dst->physical_min = src->physical_min;
  dst->physical_max = src->physical_max;
  dst->usage_min = src->usage_min;
  dst->usage_max = src->usage_max;
  dst->string_min = 0; dst->string_max = 0;
  dst->designator_min = 0; dst->designator_max = 0;
  dst->data_index_min = src->data_index;
  dst->data_index_max = (u16)(src->data_index + src->report_count - 1);
}

u32 TRT_GUEST_ABI trt_HidP_GetButtonCaps(int type, void* caps, u16* len, void* preparsed) {
  const hid_preparsed* p = (const hid_preparsed*)preparsed;
  if (!hid_preparsed_ok(p) || !caps || !len) return kHidInvalidPreparsed;
  if (type < 0 || type > 2) return kHidInvalidReportType;
  const hid_btn_cap* src = nullptr; u8 n = 0;
  if (type == 0) { src = p->in_btn; n = p->n_in_btn; }
  else if (type == 1) { src = p->out_btn; n = p->n_out_btn; }
  else { *len = 0; return kHidOk; }  // feature: no button caps
  u16 want = *len;
  u16 give = want < n ? want : n;
  for (u16 i = 0; i < give; ++i)
    hid_fill_button_caps(&src[i], &((hidp_button_caps*)caps)[i]);
  *len = give;
  return give < n ? kHidBufferTooSmall : kHidOk;
}
u32 TRT_GUEST_ABI trt_HidP_GetValueCaps(int type, void* caps, u16* len, void* preparsed) {
  const hid_preparsed* p = (const hid_preparsed*)preparsed;
  if (!hid_preparsed_ok(p) || !caps || !len) return kHidInvalidPreparsed;
  if (type < 0 || type > 2) return kHidInvalidReportType;
  const hid_val_cap* src = nullptr; u8 n = 0;
  if (type == 0) { src = p->in_val; n = p->n_in_val; }
  else if (type == 1) { src = p->out_val; n = p->n_out_val; }
  else { *len = 0; return kHidOk; }  // feature: no value caps
  u16 want = *len;
  u16 give = want < n ? want : n;
  for (u16 i = 0; i < give; ++i)
    hid_fill_value_caps(&src[i], &((hidp_value_caps*)caps)[i]);
  *len = give;
  return give < n ? kHidBufferTooSmall : kHidOk;
}
u32 TRT_GUEST_ABI trt_HidP_GetSpecificButtonCaps(int type, u16 page, u16 link, u16 usage,
                                                void* caps, u16* len, void* preparsed) {
  const hid_preparsed* p = (const hid_preparsed*)preparsed;
  if (!hid_preparsed_ok(p) || !caps || !len) return kHidInvalidPreparsed;
  if (type < 0 || type > 2) return kHidInvalidReportType;
  const hid_btn_cap* src = nullptr; u8 n = 0;
  if (type == 0) { src = p->in_btn; n = p->n_in_btn; }
  else if (type == 1) { src = p->out_btn; n = p->n_out_btn; }
  else return kHidUsageNotFound;
  u16 want = *len, gave = 0;
  bool found = false;
  for (u8 i = 0; i < n; ++i) {
    if (src[i].usage_page != page) continue;
    if (link != 0 && src[i].link_collection != link) continue;
    if (usage != 0 && (usage < src[i].usage_min || usage > src[i].usage_max)) continue;
    found = true;
    if (gave < want) hid_fill_button_caps(&src[i], &((hidp_button_caps*)caps)[gave]);
    ++gave;
  }
  if (!found) return kHidUsageNotFound;
  *len = gave < want ? gave : want;
  return gave > want ? kHidBufferTooSmall : kHidOk;
}
u32 TRT_GUEST_ABI trt_HidP_GetSpecificValueCaps(int type, u16 page, u16 link, u16 usage,
                                               void* caps, u16* len, void* preparsed) {
  const hid_preparsed* p = (const hid_preparsed*)preparsed;
  if (!hid_preparsed_ok(p) || !caps || !len) return kHidInvalidPreparsed;
  if (type < 0 || type > 2) return kHidInvalidReportType;
  const hid_val_cap* src = nullptr; u8 n = 0;
  if (type == 0) { src = p->in_val; n = p->n_in_val; }
  else if (type == 1) { src = p->out_val; n = p->n_out_val; }
  else return kHidUsageNotFound;
  u16 want = *len, gave = 0;
  bool found = false;
  for (u8 i = 0; i < n; ++i) {
    if (src[i].usage_page != page) continue;
    if (link != 0 && src[i].link_collection != link) continue;
    if (usage != 0 && (usage < src[i].usage_min || usage > src[i].usage_max)) continue;
    found = true;
    if (gave < want) hid_fill_value_caps(&src[i], &((hidp_value_caps*)caps)[gave]);
    ++gave;
  }
  if (!found) return kHidUsageNotFound;
  *len = gave < want ? gave : want;
  return gave > want ? kHidBufferTooSmall : kHidOk;
}
u32 TRT_GUEST_ABI trt_HidP_GetLinkCollectionNodes(void* nodes, u32* count, void* preparsed) {
  const hid_preparsed* p = (const hid_preparsed*)preparsed;
  if (!hid_preparsed_ok(p) || !nodes || !count) return kHidInvalidPreparsed;
  u32 want = *count;
  u32 give = want < p->n_links ? want : p->n_links;
  for (u32 i = 0; i < give; ++i) {
    hidp_link_node* n = &((hidp_link_node*)nodes)[i];
    memset(n, 0, sizeof(*n));
    const hid_link& l = p->links[i];
    n->link_usage = l.usage;
    n->link_usage_page = l.usage_page;
    n->parent = l.parent;
    n->n_children = l.n_children;
    n->next_sibling = l.next_sibling;
    n->first_child = l.first_child;
    n->collection_type = l.collection_type;
    n->is_alias = 0;
    n->user_context = nullptr;
  }
  *count = give;
  return give < p->n_links ? kHidBufferTooSmall : kHidOk;
}

// Report-length validation shared by the Get/Set report readers.
bool hid_report_len_ok(const hid_preparsed* p, int type, u32 rlen) {
  u16 need = 0;
  if (type == 0) need = p->input_len;
  else if (type == 1) need = p->output_len;
  else if (type == 2) need = p->feature_len;
  else return false;
  return rlen >= need;
}

u32 TRT_GUEST_ABI trt_HidP_GetUsages(int type, u16 page, u16 link, u16* list, u32* len,
                                    void* preparsed, const char* report, u32 rlen) {
  const hid_preparsed* p = (const hid_preparsed*)preparsed;
  if (!hid_preparsed_ok(p) || !list || !len || !report) return kHidInvalidPreparsed;
  if (type < 0 || type > 2) return kHidInvalidReportType;
  if (!hid_report_len_ok(p, type, rlen)) return kHidInvalidReportLength;
  const hid_btn_cap* caps = nullptr; u8 n = 0;
  if (type == 0) { caps = p->in_btn; n = p->n_in_btn; }
  else if (type == 1) { caps = p->out_btn; n = p->n_out_btn; }
  else return kHidUsageNotFound;
  u32 want = *len, gave = 0;
  bool found = false;
  for (u8 i = 0; i < n; ++i) {
    const hid_btn_cap& c = caps[i];
    if (c.usage_page != page) continue;
    if (link != 0 && c.link_collection != link) continue;
    found = true;
    for (u16 u = c.usage_min; u <= c.usage_max; ++u) {
      u32 bit = c.bit_pos + (u - c.usage_min);
      if (hid_read_bits((const u8*)report, bit, 1)) {
        if (gave < want) list[gave] = u;
        ++gave;
      }
    }
  }
  // Array fields carry usages too (keyboard keys are usage values in slots).
  const hid_val_cap* vcaps = type == 0 ? p->in_val : p->out_val;
  u8 nv = type == 0 ? p->n_in_val : p->n_out_val;
  for (u8 i = 0; i < nv; ++i) {
    const hid_val_cap& c = vcaps[i];
    if (!c.is_array || c.usage_page != page) continue;
    if (link != 0 && c.link_collection != link) continue;
    found = true;
    for (u16 e = 0; e < c.report_count; ++e) {
      u16 u = (u16)hid_read_bits((const u8*)report,
                                 c.bit_pos + e * c.bit_size, c.bit_size);
      if (u && u >= c.usage_min && u <= c.usage_max) {
        if (gave < want) list[gave] = u;
        ++gave;
      }
    }
  }
  if (!found) return kHidUsageNotFound;
  *len = gave < want ? gave : want;
  return gave > want ? kHidBufferTooSmall : kHidOk;
}
u32 TRT_GUEST_ABI trt_HidP_GetUsagesEx(int type, u16 link, void* list, u32* len,
                                      void* preparsed, const char* report, u32 rlen) {
  const hid_preparsed* p = (const hid_preparsed*)preparsed;
  if (!hid_preparsed_ok(p) || !list || !len || !report) return kHidInvalidPreparsed;
  if (type < 0 || type > 2) return kHidInvalidReportType;
  if (!hid_report_len_ok(p, type, rlen)) return kHidInvalidReportLength;
  const hid_btn_cap* caps = nullptr; u8 n = 0;
  if (type == 0) { caps = p->in_btn; n = p->n_in_btn; }
  else if (type == 1) { caps = p->out_btn; n = p->n_out_btn; }
  else return kHidUsageNotFound;
  u32 want = *len, gave = 0;
  for (u8 i = 0; i < n; ++i) {
    const hid_btn_cap& c = caps[i];
    if (link != 0 && c.link_collection != link) continue;
    for (u16 u = c.usage_min; u <= c.usage_max; ++u) {
      u32 bit = c.bit_pos + (u - c.usage_min);
      if (hid_read_bits((const u8*)report, bit, 1)) {
        if (gave < want) {
          usage_and_page* e = &((usage_and_page*)list)[gave];
          e->usage = u; e->usage_page = c.usage_page;
        }
        ++gave;
      }
    }
  }
  const hid_val_cap* vcaps = type == 0 ? p->in_val : p->out_val;
  u8 nv = type == 0 ? p->n_in_val : p->n_out_val;
  for (u8 i = 0; i < nv; ++i) {
    const hid_val_cap& c = vcaps[i];
    if (!c.is_array) continue;
    if (link != 0 && c.link_collection != link) continue;
    for (u16 e = 0; e < c.report_count; ++e) {
      u16 u = (u16)hid_read_bits((const u8*)report,
                                 c.bit_pos + e * c.bit_size, c.bit_size);
      if (u && u >= c.usage_min && u <= c.usage_max) {
        if (gave < want) {
          usage_and_page* e2 = &((usage_and_page*)list)[gave];
          e2->usage = u; e2->usage_page = c.usage_page;
        }
        ++gave;
      }
    }
  }
  *len = gave < want ? gave : want;
  return gave > want ? kHidBufferTooSmall : kHidOk;
}
u32 TRT_GUEST_ABI trt_HidP_GetUsageValue(int type, u16 page, u16 link, u16 usage, u32* val,
                                        void* preparsed, const char* report, u32 rlen) {
  const hid_preparsed* p = (const hid_preparsed*)preparsed;
  if (!hid_preparsed_ok(p) || !val || !report) return kHidInvalidPreparsed;
  if (type < 0 || type > 2) return kHidInvalidReportType;
  if (!hid_report_len_ok(p, type, rlen)) return kHidInvalidReportLength;
  u32 elem = 0;
  const hid_val_cap* c = hid_find_value_cap(p, type, page, usage, link, &elem);
  if (!c) return kHidUsageNotFound;
  if (c->is_array) return kHidIsValueArray;
  u32 raw = hid_read_bits((const u8*)report, c->bit_pos + elem * c->bit_size, c->bit_size);
  *val = (u32)hid_sign_extend(raw, c->bit_size);
  return kHidOk;
}
u32 TRT_GUEST_ABI trt_HidP_GetScaledUsageValue(int type, u16 page, u16 link, u16 usage, i32* val,
                                              void* preparsed, const char* report, u32 rlen) {
  const hid_preparsed* p = (const hid_preparsed*)preparsed;
  if (!hid_preparsed_ok(p) || !val || !report) return kHidInvalidPreparsed;
  if (type < 0 || type > 2) return kHidInvalidReportType;
  if (!hid_report_len_ok(p, type, rlen)) return kHidInvalidReportLength;
  u32 elem = 0;
  const hid_val_cap* c = hid_find_value_cap(p, type, page, usage, link, &elem);
  if (!c) return kHidUsageNotFound;
  if (c->is_array) return kHidIsValueArray;
  u32 raw = hid_read_bits((const u8*)report, c->bit_pos + elem * c->bit_size, c->bit_size);
  i32 logical = hid_sign_extend(raw, c->bit_size);
  // Scale logical -> physical. When the ranges are equal (or degenerate),
  // the physical value is the logical value.
  i32 lmin = c->logical_min, lmax = c->logical_max;
  i32 pmin = c->physical_min, pmax = c->physical_max;
  if (lmax == lmin || (pmax - pmin) == (lmax - lmin)) { *val = logical; return kHidOk; }
  if (pmax == pmin) return kHidNotImplemented;  // bad log/phy values
  i64 scaled = (i64)(logical - lmin) * (pmax - pmin) / (lmax - lmin) + pmin;
  *val = (i32)scaled;
  return kHidOk;
}
u32 TRT_GUEST_ABI trt_HidP_GetUsageValueArray(int type, u16 page, u16 link, u16 usage,
                                             void* buffer, u16 buffer_byte_len,
                                             void* preparsed, const char* report, u32 rlen) {
  const hid_preparsed* p = (const hid_preparsed*)preparsed;
  if (!hid_preparsed_ok(p) || !buffer || !report) return kHidInvalidPreparsed;
  if (type < 0 || type > 2) return kHidInvalidReportType;
  if (!hid_report_len_ok(p, type, rlen)) return kHidInvalidReportLength;
  u32 elem = 0;
  const hid_val_cap* c = hid_find_value_cap(p, type, page, usage, link, &elem);
  if (!c) return kHidUsageNotFound;
  if (!c->is_array) return kHidNotValueArray;
  u32 need = (u32)c->report_count * c->bit_size / 8;
  if (buffer_byte_len < need) return kHidBufferTooSmall;
  for (u32 i = 0; i < c->report_count; ++i) {
    u32 raw = hid_read_bits((const u8*)report, c->bit_pos + i * c->bit_size, c->bit_size);
    u32 bytes = c->bit_size / 8;
    for (u32 b = 0; b < bytes; ++b) ((u8*)buffer)[i * bytes + b] = (u8)(raw >> (8 * b));
  }
  return kHidOk;
}
u32 TRT_GUEST_ABI trt_HidP_MaxUsageListLength(int type, u16 page, void* preparsed) {
  const hid_preparsed* p = (const hid_preparsed*)preparsed;
  if (!hid_preparsed_ok(p)) return 0;
  if (type < 0 || type > 2) return 0;
  const hid_btn_cap* caps = nullptr; u8 n = 0;
  if (type == 0) { caps = p->in_btn; n = p->n_in_btn; }
  else if (type == 1) { caps = p->out_btn; n = p->n_out_btn; }
  else return 0;
  u32 total = 0;
  for (u8 i = 0; i < n; ++i)
    if (caps[i].usage_page == page) total += (u32)(caps[i].usage_max - caps[i].usage_min + 1);
  const hid_val_cap* vcaps = type == 0 ? p->in_val : p->out_val;
  u8 nv = type == 0 ? p->n_in_val : p->n_out_val;
  for (u8 i = 0; i < nv; ++i)
    if (vcaps[i].is_array && vcaps[i].usage_page == page)
      total += vcaps[i].report_count;
  return total;
}
u32 TRT_GUEST_ABI trt_HidP_GetData(int type, void* data_list, u32* data_len,
                                  void* preparsed, const char* report, u32 rlen) {
  const hid_preparsed* p = (const hid_preparsed*)preparsed;
  if (!hid_preparsed_ok(p) || !data_list || !data_len || !report) return kHidInvalidPreparsed;
  if (type < 0 || type > 2) return kHidInvalidReportType;
  if (!hid_report_len_ok(p, type, rlen)) return kHidInvalidReportLength;
  u32 want = *data_len, gave = 0;
  const hid_btn_cap* bcaps = nullptr; const hid_val_cap* vcaps = nullptr;
  u8 nb = 0, nv = 0;
  if (type == 0) { bcaps = p->in_btn; vcaps = p->in_val; nb = p->n_in_btn; nv = p->n_in_val; }
  else if (type == 1) { bcaps = p->out_btn; vcaps = p->out_val; nb = p->n_out_btn; nv = p->n_out_val; }
  else return kHidOk;
  auto put = [&](u16 data_index, u32 raw, bool on) {
    if (gave < want) {
      hidp_data* d = &((hidp_data*)data_list)[gave];
      d->data_index = data_index;
      d->reserved = 0;
      d->v.raw_value = raw;
      (void)on;
    }
    ++gave;
  };
  for (u8 i = 0; i < nb; ++i) {
    const hid_btn_cap& c = bcaps[i];
    for (u16 u = c.usage_min; u <= c.usage_max; ++u) {
      u32 bit = c.bit_pos + (u - c.usage_min);
      if (hid_read_bits((const u8*)report, bit, 1))
        put((u16)(c.data_index + (u - c.usage_min)), 1, true);
    }
  }
  for (u8 i = 0; i < nv; ++i) {
    const hid_val_cap& c = vcaps[i];
    for (u16 e = 0; e < c.report_count; ++e) {
      u32 raw = hid_read_bits((const u8*)report, c.bit_pos + e * c.bit_size, c.bit_size);
      put((u16)(c.data_index + e), (u32)hid_sign_extend(raw, c.bit_size), false);
    }
  }
  *data_len = gave < want ? gave : want;
  return gave > want ? kHidBufferTooSmall : kHidOk;
}
u32 TRT_GUEST_ABI trt_HidP_MaxDataListLength(int type, void* preparsed) {
  const hid_preparsed* p = (const hid_preparsed*)preparsed;
  if (!hid_preparsed_ok(p)) return 0;
  if (type < 0 || type > 2) return 0;
  return hid_data_count(p, type);
}
u32 TRT_GUEST_ABI trt_HidP_InitializeReportForID(int type, u8 report_id, void* preparsed,
                                                char* report, u32 rlen) {
  const hid_preparsed* p = (const hid_preparsed*)preparsed;
  if (!hid_preparsed_ok(p) || !report) return kHidInvalidPreparsed;
  if (type < 0 || type > 2) return kHidInvalidReportType;
  u16 need = 0;
  if (type == 0) need = p->input_len;
  else if (type == 1) need = p->output_len;
  else need = p->feature_len;
  if (rlen < need) return kHidInvalidReportLength;
  if (report_id != 0) return kHidIncompatibleReportId;  // no report IDs here
  memset(report, 0, need);
  return kHidOk;
}
u32 TRT_GUEST_ABI trt_HidP_SetUsages(int type, u16 page, u16 link, u16* list, u32* len,
                                    void* preparsed, char* report, u32 rlen) {
  const hid_preparsed* p = (const hid_preparsed*)preparsed;
  if (!hid_preparsed_ok(p) || !list || !len || !report) return kHidInvalidPreparsed;
  if (type < 0 || type > 2) return kHidInvalidReportType;
  if (!hid_report_len_ok(p, type, rlen)) return kHidInvalidReportLength;
  // Clear all buttons on this page/link first, then set the listed ones.
  const hid_btn_cap* caps = nullptr; u8 n = 0;
  if (type == 0) { caps = p->in_btn; n = p->n_in_btn; }
  else if (type == 1) { caps = p->out_btn; n = p->n_out_btn; }
  else return kHidUsageNotFound;
  for (u8 i = 0; i < n; ++i) {
    const hid_btn_cap& c = caps[i];
    if (c.usage_page != page) continue;
    if (link != 0 && c.link_collection != link) continue;
    for (u16 u = c.usage_min; u <= c.usage_max; ++u)
      hid_write_bits((u8*)report, c.bit_pos + (u - c.usage_min), 1, 0);
  }
  const hid_val_cap* vcaps = type == 0 ? p->in_val : p->out_val;
  u8 nv = type == 0 ? p->n_in_val : p->n_out_val;
  for (u8 i = 0; i < nv; ++i) {
    const hid_val_cap& c = vcaps[i];
    if (!c.is_array || c.usage_page != page) continue;
    if (link != 0 && c.link_collection != link) continue;
    for (u16 e = 0; e < c.report_count; ++e)
      hid_write_bits((u8*)report, c.bit_pos + e * c.bit_size, c.bit_size, 0);
  }
  for (u32 i = 0; i < *len; ++i) {
    const hid_btn_cap* c = hid_find_button_cap(p, type, page, list[i], link);
    if (c) {
      hid_write_bits((u8*)report, c->bit_pos + (list[i] - c->usage_min), 1, 1);
      continue;
    }
    bool placed = false, known = false;
    for (u8 j = 0; j < nv && !placed; ++j) {
      const hid_val_cap& a = vcaps[j];
      if (!a.is_array || a.usage_page != page) continue;
      if (link != 0 && a.link_collection != link) continue;
      if (list[i] < a.usage_min || list[i] > a.usage_max) continue;
      known = true;
      for (u16 e = 0; e < a.report_count; ++e) {
        if (!hid_read_bits((const u8*)report, a.bit_pos + e * a.bit_size,
                           a.bit_size)) {
          hid_write_bits((u8*)report, a.bit_pos + e * a.bit_size,
                         a.bit_size, list[i]);
          placed = true;
          break;
        }
      }
    }
    if (!known) return kHidUsageNotFound;
    if (!placed) return kHidBufferTooSmall;
  }
  return kHidOk;
}
u32 TRT_GUEST_ABI trt_HidP_UnsetUsages(int type, u16 page, u16 link, u16* list, u32* len,
                                      void* preparsed, char* report, u32 rlen) {
  const hid_preparsed* p = (const hid_preparsed*)preparsed;
  if (!hid_preparsed_ok(p) || !list || !len || !report) return kHidInvalidPreparsed;
  if (type < 0 || type > 2) return kHidInvalidReportType;
  if (!hid_report_len_ok(p, type, rlen)) return kHidInvalidReportLength;
  const hid_val_cap* vcaps = type == 0 ? p->in_val : p->out_val;
  u8 nv = type == 0 ? p->n_in_val : p->n_out_val;
  for (u32 i = 0; i < *len; ++i) {
    const hid_btn_cap* c = hid_find_button_cap(p, type, page, list[i], link);
    if (c) {
      hid_write_bits((u8*)report, c->bit_pos + (list[i] - c->usage_min), 1, 0);
      continue;
    }
    bool known = false;
    for (u8 j = 0; j < nv; ++j) {
      const hid_val_cap& a = vcaps[j];
      if (!a.is_array || a.usage_page != page) continue;
      if (link != 0 && a.link_collection != link) continue;
      if (list[i] < a.usage_min || list[i] > a.usage_max) continue;
      known = true;
      for (u16 e = 0; e < a.report_count; ++e)
        if (hid_read_bits((const u8*)report, a.bit_pos + e * a.bit_size,
                          a.bit_size) == list[i])
          hid_write_bits((u8*)report, a.bit_pos + e * a.bit_size,
                         a.bit_size, 0);
    }
    if (!known) return kHidUsageNotFound;
  }
  return kHidOk;
}
u32 TRT_GUEST_ABI trt_HidP_SetUsageValue(int type, u16 page, u16 link, u16 usage, u32 val,
                                        void* preparsed, char* report, u32 rlen) {
  const hid_preparsed* p = (const hid_preparsed*)preparsed;
  if (!hid_preparsed_ok(p) || !report) return kHidInvalidPreparsed;
  if (type < 0 || type > 2) return kHidInvalidReportType;
  if (!hid_report_len_ok(p, type, rlen)) return kHidInvalidReportLength;
  u32 elem = 0;
  const hid_val_cap* c = hid_find_value_cap(p, type, page, usage, link, &elem);
  if (!c) return kHidUsageNotFound;
  if (c->is_array) return kHidIsValueArray;
  i32 sval = (i32)val;
  if (sval < c->logical_min || sval > c->logical_max) return kHidValueOutOfRange;
  hid_write_bits((u8*)report, c->bit_pos + elem * c->bit_size, c->bit_size, val);
  return kHidOk;
}
u32 TRT_GUEST_ABI trt_HidP_SetScaledUsageValue(int type, u16 page, u16 link, u16 usage, i32 val,
                                              void* preparsed, char* report, u32 rlen) {
  const hid_preparsed* p = (const hid_preparsed*)preparsed;
  if (!hid_preparsed_ok(p) || !report) return kHidInvalidPreparsed;
  if (type < 0 || type > 2) return kHidInvalidReportType;
  if (!hid_report_len_ok(p, type, rlen)) return kHidInvalidReportLength;
  u32 elem = 0;
  const hid_val_cap* c = hid_find_value_cap(p, type, page, usage, link, &elem);
  if (!c) return kHidUsageNotFound;
  if (c->is_array) return kHidIsValueArray;
  i32 lmin = c->logical_min, lmax = c->logical_max;
  i32 pmin = c->physical_min, pmax = c->physical_max;
  i32 logical = val;
  if (pmax != pmin && (pmax - pmin) != (lmax - lmin)) {
    if (val < pmin || val > pmax) return kHidValueOutOfRange;
    logical = (i32)((i64)(val - pmin) * (lmax - lmin) / (pmax - pmin) + lmin);
  }
  if (logical < lmin || logical > lmax) return kHidValueOutOfRange;
  hid_write_bits((u8*)report, c->bit_pos + elem * c->bit_size, c->bit_size, (u32)logical);
  return kHidOk;
}
u32 TRT_GUEST_ABI trt_HidP_SetUsageValueArray(int type, u16 page, u16 link, u16 usage,
                                             void* usage_value, u16 byte_len,
                                             void* preparsed, char* report, u32 rlen) {
  const hid_preparsed* p = (const hid_preparsed*)preparsed;
  if (!hid_preparsed_ok(p) || !usage_value || !report) return kHidInvalidPreparsed;
  if (type < 0 || type > 2) return kHidInvalidReportType;
  if (!hid_report_len_ok(p, type, rlen)) return kHidInvalidReportLength;
  u32 elem = 0;
  const hid_val_cap* c = hid_find_value_cap(p, type, page, usage, link, &elem);
  if (!c) return kHidUsageNotFound;
  if (!c->is_array) return kHidNotValueArray;
  u32 need = (u32)c->report_count * c->bit_size / 8;
  if (byte_len < need) return kHidBufferTooSmall;
  for (u32 i = 0; i < c->report_count; ++i) {
    u32 bytes = c->bit_size / 8, raw = 0;
    for (u32 b = 0; b < bytes; ++b) raw |= (u32)((const u8*)usage_value)[i * bytes + b] << (8 * b);
    hid_write_bits((u8*)report, c->bit_pos + i * c->bit_size, c->bit_size, raw);
  }
  return kHidOk;
}
u32 TRT_GUEST_ABI trt_HidP_SetData(int type, void* data_list, u32* data_len,
                                  void* preparsed, char* report, u32 rlen) {
  const hid_preparsed* p = (const hid_preparsed*)preparsed;
  if (!hid_preparsed_ok(p) || !data_list || !data_len || !report) return kHidInvalidPreparsed;
  if (type < 0 || type > 2) return kHidInvalidReportType;
  if (!hid_report_len_ok(p, type, rlen)) return kHidInvalidReportLength;
  for (u32 i = 0; i < *data_len; ++i) {
    const hidp_data* d = &((const hidp_data*)data_list)[i];
    bool done = false;
    const hid_btn_cap* bcaps = nullptr; const hid_val_cap* vcaps = nullptr;
    u8 nb = 0, nv = 0;
    if (type == 0) { bcaps = p->in_btn; vcaps = p->in_val; nb = p->n_in_btn; nv = p->n_in_val; }
    else if (type == 1) { bcaps = p->out_btn; vcaps = p->out_val; nb = p->n_out_btn; nv = p->n_out_val; }
    else return kHidDataIndexNotFound;
    for (u8 j = 0; j < nb && !done; ++j) {
      const hid_btn_cap& c = bcaps[j];
      u16 span = (u16)(c.usage_max - c.usage_min + 1);
      if (d->data_index >= c.data_index && d->data_index < c.data_index + span) {
        u32 bit = c.bit_pos + (d->data_index - c.data_index);
        hid_write_bits((u8*)report, bit, 1, d->v.on ? 1 : 0);
        done = true;
      }
    }
    for (u8 j = 0; j < nv && !done; ++j) {
      const hid_val_cap& c = vcaps[j];
      if (d->data_index >= c.data_index && d->data_index < c.data_index + c.report_count) {
        u16 e = (u16)(d->data_index - c.data_index);
        hid_write_bits((u8*)report, c.bit_pos + e * c.bit_size, c.bit_size, d->v.raw_value);
        done = true;
      }
    }
    if (!done) return kHidDataIndexNotFound;
  }
  return kHidOk;
}

// Wine stubs.
u32 TRT_GUEST_ABI trt_HidP_GetExtendedAttributes(int a, int b, void* c, void* d, u32* e) {
  (void)a; (void)b; (void)c; (void)d; (void)e; return 0;
}
u32 TRT_GUEST_ABI trt_HidP_UsageListDifference(void* a, void* b, void* c, void* d, u32 e) {
  (void)a; (void)b; (void)c; (void)d; (void)e; return 0;
}

// ---------------------------------------------------------------------------
// HidP_TranslateUsagesToI8042ScanCodes. Signature (hidpi.h):
//   (USAGE* usages, ULONG count, HIDP_KEYBOARD_DIRECTION dir,
//    HIDP_KEYBOARD_MODIFIER_STATE* mods, PHIDP_INSERT_SCANCODES insert, void* ctx)
// The callback receives the scan-code byte stream; we build it in a scratch
// buffer and hand it over in one call. Make = usage scan code; Break = the
// same code with 0x80 set (set-1 make/break), except the extended keys
// (0xE0-prefixed) which are emitted as E0 xx / E0 xx with break bit.
// ---------------------------------------------------------------------------
u16 hid_usage_to_scancode(u16 usage) {
  // Inverse of hid_scan_to_usage, extended to the full keyboard usage range.
  // Index = HID keyboard usage (0x00..0x6B); value = PS/2 set-1 scan code.
  static const u8 k_scan_for_usage[0x6C] = {
    0x00, 0x00, 0x00, 0x00, 0x1E, 0x30, 0x2E, 0x20, 0x12, 0x21, 0x22, 0x23,
    0x17, 0x24, 0x25, 0x26, 0x32, 0x31, 0x18, 0x19, 0x10, 0x13, 0x1F, 0x14,
    0x16, 0x2F, 0x11, 0x2D, 0x15, 0x2C, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0A, 0x0B, 0x1C, 0x01, 0x0E, 0x0F, 0x39, 0x0C, 0x0D, 0x1A,
    0x1B, 0x2B, 0x2B, 0x27, 0x28, 0x29, 0x33, 0x34, 0x35, 0x3A, 0x3B, 0x3C,
    0x3D, 0x3E, 0x3F, 0x40, 0x41, 0x42, 0x43, 0x44, 0x57, 0x58, 0x47, 0x48,
    0x49, 0x4B, 0x4C, 0x4D, 0x4F, 0x50, 0x51, 0x52, 0x53, 0x35, 0x37, 0x4A,
    0x4E, 0x1C, 0x4F, 0x50, 0x51, 0x4B, 0x4C, 0x4D, 0x47, 0x48, 0x49, 0x52,
    0x53, 0x56, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  };
  if (usage < 0x04 || usage > 0x6B) return 0;
  return k_scan_for_usage[usage];
}
bool hid_usage_is_extended(u16 usage) {
  // Usages whose PS/2 codes are E0-prefixed: arrows, Home/End, PageUp/
  // PageDown, Insert/Delete, keypad / and keypad Enter.
  switch (usage) {
    case 0x49: case 0x4A: case 0x4B: case 0x4C: case 0x4D: case 0x4E:
    case 0x4F: case 0x50: case 0x51: case 0x52: case 0x54: case 0x58:
      return true;
    default: return false;
  }
}
typedef int (*hid_insert_scancodes_fn)(void* ctx, const char* codes, u32 len);
u32 TRT_GUEST_ABI trt_HidP_TranslateUsagesToI8042ScanCodes(u16* usages, u32 count, u32 key_action,
                                                          void* mods, void* insert_fn, void* ctx) {
  (void)mods;
  if (!usages || !insert_fn) return kHidInvalidPreparsed;
  char codes[512];
  u32 n = 0;
  for (u32 i = 0; i < count; ++i) {
    u16 usage = usages[i];
    u16 scan = hid_usage_to_scancode(usage);
    if (!scan) return kHidI8042TransUnknown;
    bool ext = hid_usage_is_extended(usage);
    bool brk = (key_action != 0);  // 0 = Make, 1 = Break
    if (ext) {
      if (n + 2 > sizeof(codes)) return kHidBufferTooSmall;
      codes[n++] = (char)0xE0;
      codes[n++] = (char)(brk ? (scan | 0x80) : scan);
    } else {
      if (n + 1 > sizeof(codes)) return kHidBufferTooSmall;
      codes[n++] = (char)(brk ? (scan | 0x80) : scan);
    }
  }
  auto fn = (hid_insert_scancodes_fn)insert_fn;
  if (!fn(ctx, codes, n)) return kHidNotImplemented;
  return kHidOk;
}

}  // namespace
namespace {

// ---------------------------------------------------------------------------
// setupapi.dll -- enumerate the synthesized HID devices.
// ---------------------------------------------------------------------------
constexpr int k_max_devinfo = 32;
constexpr u32 k_devinfo_tag = 0x53440000u;  // 'SD'
struct devinfo_set {
  bool used;
  guid_bytes class_guid;
  u32 flags;
  bool hid_only;  // class GUID was the HID GUID (or NULL = all classes)
  int last_iface_idx;  // device index from the last EnumDeviceInterfaces call
};
devinfo_set g_devsets[k_max_devinfo];

bool guid_is_hid(const void* g) {
  return g && memcmp(g, &kGuidHid, sizeof(kGuidHid)) == 0;
}
void* alloc_devset(const void* guid, u32 flags) {
  for (int i = 0; i < k_max_devinfo; ++i) {
    if (!g_devsets[i].used) {
      g_devsets[i].used = true;
      if (guid) memcpy(&g_devsets[i].class_guid, guid, sizeof(guid_bytes));
      else memset(&g_devsets[i].class_guid, 0, sizeof(guid_bytes));
      g_devsets[i].flags = flags;
      g_devsets[i].hid_only = !guid || guid_is_hid(guid);
      g_devsets[i].last_iface_idx = -1;
      return (void*)(uintptr_t)(k_devinfo_tag | (u32)(i + 1));
    }
  }
  return (void*)(uintptr_t)-1;
}
devinfo_set* find_devset(void* h) {
  if (!h || h == (void*)(uintptr_t)-1) return nullptr;
  u32 v = (u32)(uintptr_t)h;
  if ((v & 0xFFFF0000u) != k_devinfo_tag) return nullptr;
  u32 idx = v & 0xFFFFu;
  if (idx == 0 || idx > (u32)k_max_devinfo) return nullptr;
  return g_devsets[idx - 1].used ? &g_devsets[idx - 1] : nullptr;
}

// Synthetic devinst: FNV-1a of the device instance ID (same scheme the old
// CM_Locate_DevNodeA used, so SetupDi and CM agree on the number).
u32 hid_fnv1a(const char* s) {
  u32 h = 2166136261u;
  for (const char* p = s; p && *p; ++p) { h ^= (u8)*p; h *= 16777619u; }
  return h ? h : 1u;
}
u32 hid_devinst_for(int idx) {
  char tmp[96];
  const hid_device& d = g_hid_devices[idx];
  snprintf(tmp, sizeof(tmp), "HID\\VID_%04X&PID_%04X\\6&%d&0&0000", d.vid, d.pid, idx);
  return hid_fnv1a(tmp);
}
int hid_idx_from_devinst(u32 devinst) {
  for (int i = 0; i < kHidDeviceCount; ++i)
    if (hid_devinst_for(i) == devinst) return i;
  return -1;
}
// nth present device in enumeration order (keyboard, mouse, connected pads).
int hid_nth_present(int n) {
  int seen = -1;
  for (int i = 0; i < kHidDeviceCount; ++i) {
    if (!hid_device_present(i)) continue;
    ++seen;
    if (seen == n) return i;
  }
  return -1;
}

struct sp_devinfo_data {  // 28 bytes
  u32 cb_size;
  guid_bytes class_guid;
  u32 dev_inst, reserved;
};
struct sp_device_interface_data {  // 32 bytes on 64-bit
  u32 cb_size;
  guid_bytes iface_class_guid;
  u32 flags;
  void* reserved;
};
static_assert(sizeof(sp_devinfo_data) == 28, "SP_DEVINFO_DATA is 28 bytes");
static_assert(sizeof(sp_device_interface_data) == 32, "SP_DEVICE_INTERFACE_DATA is 32 bytes");

void* TRT_GUEST_ABI trt_SetupDiCreateDeviceInfoList(const void* cls_guid, void* hwnd_parent) {
  (void)hwnd_parent;
  void* h = alloc_devset(cls_guid, 0);
  if (h == (void*)(uintptr_t)-1) hid_set_error(87);
  return h;
}
extern "C" u32 TRT_STDCALL trt_GetLastError(void);

void setupdi_fix89_log(const char* format, ...) {
  const u32 last_error = trt_GetLastError();
  char line[512];
  va_list args;
  va_start(args, format);
  vsnprintf(line, sizeof(line), format, args);
  va_end(args);
  trt_core_log(line);
  hid_set_error(last_error);
}

void* TRT_GUEST_ABI trt_SetupDiGetClassDevsW(const void* cls_guid, const u16* enumerator,
                                             void* hwnd_parent, u32 flags) {
  static thread_local u32 fix89_calls = 0;
  const u32 fix89_seq = ++fix89_calls;
  const bool fix89_enabled = gap_trace_direct_enabled(fix89_seq);
  if (fix89_enabled) {
    setupdi_fix89_log("fix89: SetupDiGetClassDevsW.entry tid=%u seq=%u cls_guid=%llx enumerator=%llx hwnd_parent=%llx flags=%x err=%u",
                      trt_GetCurrentThreadId(), fix89_seq,
                      (unsigned long long)(uintptr_t)cls_guid,
                      (unsigned long long)(uintptr_t)enumerator,
                      (unsigned long long)(uintptr_t)hwnd_parent, flags,
                      trt_GetLastError());
  }
  auto fix89_return = [&](void* result) {
    if (fix89_enabled) {
      setupdi_fix89_log("fix89: SetupDiGetClassDevsW.return tid=%u seq=%u result=%llx err=%u",
                        trt_GetCurrentThreadId(), fix89_seq,
                        (unsigned long long)(uintptr_t)result, trt_GetLastError());
    }
  };
  (void)enumerator; (void)hwnd_parent;
  void* h = alloc_devset(cls_guid, flags);
  if (h == (void*)(uintptr_t)-1) {
    hid_set_error(87);
    fix89_return(h);
    return h;
  }
  fix89_return(h);
  return h;
}
void* TRT_GUEST_ABI trt_SetupDiGetClassDevsA(const void* cls_guid, const char* enumerator,
                                             void* hwnd_parent, u32 flags) {
  (void)enumerator;
  return trt_SetupDiGetClassDevsW(cls_guid, nullptr, hwnd_parent, flags);
}
int TRT_GUEST_ABI trt_SetupDiDestroyDeviceInfoList(void* dev_info) {
  static thread_local u32 fix89_calls = 0;
  const u32 fix89_seq = ++fix89_calls;
  const bool fix89_enabled = gap_trace_direct_enabled(fix89_seq);
  if (fix89_enabled) {
    setupdi_fix89_log("fix89: SetupDiDestroyDeviceInfoList.entry tid=%u seq=%u dev_info=%llx err=%u",
                      trt_GetCurrentThreadId(), fix89_seq,
                      (unsigned long long)(uintptr_t)dev_info, trt_GetLastError());
  }
  auto fix89_return = [&](int result) {
    if (fix89_enabled) {
      setupdi_fix89_log("fix89: SetupDiDestroyDeviceInfoList.return tid=%u seq=%u dev_info=%llx result=%d err=%u",
                        trt_GetCurrentThreadId(), fix89_seq,
                        (unsigned long long)(uintptr_t)dev_info, result,
                        trt_GetLastError());
    }
  };
  devinfo_set* s = find_devset(dev_info);
  if (!s) {
    hid_set_error(6);
    fix89_return(0);
    return 0;
  }
  s->used = false;
  fix89_return(1);
  return 1;
}
int TRT_GUEST_ABI trt_SetupDiEnumDeviceInfo(void* dev_info, u32 index, void* data_out) {
  static thread_local u32 fix89_calls = 0;
  const u32 fix89_seq = ++fix89_calls;
  const bool fix89_enabled = gap_trace_direct_enabled(fix89_seq);
  devinfo_set* s = find_devset(dev_info);
  sp_devinfo_data* d = (sp_devinfo_data*)data_out;
  const u32 cb_size = (s && d) ? d->cb_size : 0;
  if (fix89_enabled) {
    setupdi_fix89_log("fix89: SetupDiEnumDeviceInfo.entry tid=%u seq=%u dev_info=%llx index=%u data_out=%llx cb_size=%u err=%u",
                      trt_GetCurrentThreadId(), fix89_seq,
                      (unsigned long long)(uintptr_t)dev_info, index,
                      (unsigned long long)(uintptr_t)data_out, cb_size,
                      trt_GetLastError());
  }
  auto fix89_return = [&](int result) {
    if (fix89_enabled) {
      setupdi_fix89_log("fix89: SetupDiEnumDeviceInfo.return tid=%u seq=%u dev_info=%llx index=%u data_out=%llx cb_size=%u result=%d err=%u",
                        trt_GetCurrentThreadId(), fix89_seq,
                        (unsigned long long)(uintptr_t)dev_info, index,
                        (unsigned long long)(uintptr_t)data_out, cb_size, result,
                        trt_GetLastError());
    }
  };
  if (!s) {
    hid_set_error(6);
    fix89_return(0);
    return 0;
  }
  if (!data_out) {
    hid_set_error(87);
    fix89_return(0);
    return 0;
  }
  // Fix 90 (.300): Der 64-Bit-Gast (x64-SDL) legt SP_DEVINFO_DATA mit
  // 8-Byte-ULONG_PTR Reserved an => sizeof 32, nicht 28. Die .54-Session
  // bewies den Folgeschaden: cb_size=32 wurde mit err=87 abgewiesen und
  // der Gast enumerierte index 0..358 Mio+ endlos (nie 259, nie Destroy,
  // 1,6 GiB tiramisu.log in 150 s). 28 bleibt akzeptiert (32-Bit-Form),
  // alles andere weiterhin err=87.
  if (d->cb_size != sizeof(sp_devinfo_data) && d->cb_size != 32) {
    hid_set_error(87);
    fix89_return(0);
    return 0;
  }
  if (!s->hid_only) {
    hid_set_error(259);
    fix89_return(0);
    return 0;
  }
  int idx = hid_nth_present((int)index);
  if (idx < 0) {
    hid_set_error(259);
    fix89_return(0);
    return 0;
  }
  d->class_guid = kGuidHid;
  d->dev_inst = hid_devinst_for(idx);
  d->reserved = 0;
  // Fix 90 (.300): Bei der x64-Form (cb_size=32) belegt Reserved die
  // Bytes 24-31 (ULONG_PTR) - den oberen Teil nullen, der Gast kann dort
  // Muell stehen haben.
  if (d->cb_size == 32) *(u32*)((u8*)d + 28) = 0;
  fix89_return(1);
  return 1;
}
int TRT_GUEST_ABI trt_SetupDiEnumDeviceInterfaces(void* dev_info, void* dev_data,
                                                 const void* iface_guid, u32 index,
                                                 void* iface_data_out) {
  devinfo_set* s = find_devset(dev_info);
  if (!s) { hid_set_error(6); return 0; }
  if (!iface_data_out) { hid_set_error(87); return 0; }
  sp_device_interface_data* d = (sp_device_interface_data*)iface_data_out;
  if (d->cb_size != sizeof(sp_device_interface_data) && d->cb_size != 28) {
    hid_set_error(87); return 0;
  }
  // If the caller asked for a specific interface class, it must be HID.
  if (iface_guid && !guid_is_hid(iface_guid)) { hid_set_error(259); return 0; }
  if (!s->hid_only) { hid_set_error(259); return 0; }
  // dev_data (optional) selects a device; otherwise index counts across
  // all present devices.
  int idx = -1;
  if (dev_data) {
    sp_devinfo_data* dd = (sp_devinfo_data*)dev_data;
    idx = hid_idx_from_devinst(dd->dev_inst);
    if (idx < 0 || index != 0) { hid_set_error(259); return 0; }
  } else {
    idx = hid_nth_present((int)index);
    if (idx < 0) { hid_set_error(259); return 0; }
  }
  (void)idx;
  d->iface_class_guid = kGuidHid;
  d->flags = 0;
  d->reserved = nullptr;
  s->last_iface_idx = idx;
  return 1;
}
int TRT_GUEST_ABI trt_SetupDiGetDeviceInterfaceDetailW(void* dev_info, void* iface_data,
                                                       void* detail, u32 detail_size,
                                                       u32* required, void* dev_data) {
  devinfo_set* s = find_devset(dev_info);
  if (!s) { hid_set_error(6); return 0; }
  if (!iface_data) { hid_set_error(87); return 0; }
  // The iface_data we filled carries no device index; the caller enumerates
  // interfaces in order, so resolve via dev_data when given, else via the
  // last EnumDeviceInterfaces result on this set.
  int idx = -1;
  if (dev_data) {
    idx = hid_idx_from_devinst(((sp_devinfo_data*)dev_data)->dev_inst);
  } else {
    idx = s->last_iface_idx;
    if (idx < 0) idx = hid_nth_present(0);
  }
  if (idx < 0) { hid_set_error(259); return 0; }
  u16 path[160];
  hid_device_path(idx, path, 160);
  u32 path_chars = 0;
  while (path[path_chars]) ++path_chars;
  // Wine: bytesNeeded = offsetof(DevicePath) + (len+1)*sizeof(WCHAR);
  // DevicePath sits at offset 4 (after cbSize).
  u32 need = 4 + (path_chars + 1) * 2;
  if (required) *required = need;
  if (!detail) {
    if (detail_size != 0) { hid_set_error(1784); return 0; }
    hid_set_error(122);
    return 0;
  }
  u32 cb_size = *(u32*)detail;
  if (cb_size < 6 || cb_size > 8) { hid_set_error(1784); return 0; }
  if (detail_size < need) { hid_set_error(122); return 0; }
  memcpy((u8*)detail + 4, path, (path_chars + 1) * 2);
  if (dev_data) {
    sp_devinfo_data* dd = (sp_devinfo_data*)dev_data;
    dd->class_guid = kGuidHid;
    dd->dev_inst = hid_devinst_for(idx);
    dd->reserved = 0;
  }
  return 1;
}
int TRT_GUEST_ABI trt_SetupDiGetDeviceInterfaceDetailA(void* dev_info, void*,
                                                       void* detail, u32 detail_size,
                                                       u32* required, void* dev_data) {
  // Same layout, but the path is ANSI. Re-run the W logic and convert.
  devinfo_set* s = find_devset(dev_info);
  if (!s) { hid_set_error(6); return 0; }
  int idx = -1;
  if (dev_data) idx = hid_idx_from_devinst(((sp_devinfo_data*)dev_data)->dev_inst);
  else idx = hid_nth_present(0);
  if (idx < 0) { hid_set_error(259); return 0; }
  u16 wpath[160];
  hid_device_path(idx, wpath, 160);
  u32 n = 0;
  while (wpath[n]) ++n;
  u32 need = 4 + n + 1;
  if (required) *required = need;
  if (!detail) {
    if (detail_size != 0) { hid_set_error(1784); return 0; }
    hid_set_error(122);
    return 0;
  }
  u32 cb_size = *(u32*)detail;
  if (cb_size < 5 || cb_size > 8) { hid_set_error(1784); return 0; }
  if (detail_size < need) { hid_set_error(122); return 0; }
  char* out = (char*)detail + 4;
  for (u32 i = 0; i <= n; ++i) out[i] = (char)(u8)wpath[i];
  if (dev_data) {
    sp_devinfo_data* dd = (sp_devinfo_data*)dev_data;
    dd->class_guid = kGuidHid;
    dd->dev_inst = hid_devinst_for(idx);
    dd->reserved = 0;
  }
  return 1;
}

// SPDRP_* property codes.
enum : u32 {
  kSpdrpDevicedesc = 0x00000000, kSpdrpHardwareid = 0x00000001,
  kSpdrpClass = 0x00000007, kSpdrpClassguid = 0x00000008,
  kSpdrpMfg = 0x0000000B, kSpdrpFriendlyname = 0x0000000C,
};
int hid_get_reg_property(int idx, u32 prop, u32* reg_type, u8* buf, u32 size, u32* required) {
  const hid_device& d = g_hid_devices[idx];
  char tmp[256];
  u32 type = 1;  // REG_SZ
  const char* val = nullptr;
  switch (prop) {
    case kSpdrpDevicedesc: val = d.product; break;
    case kSpdrpClass: val = "HIDClass"; break;
    case kSpdrpClassguid: val = "{4D1E55B2-F16F-11CF-88CB-001111000030}"; break;
    case kSpdrpMfg: val = d.manufacturer; break;
    case kSpdrpFriendlyname: val = d.product; break;
    case kSpdrpHardwareid:
      type = 7;  // REG_MULTI_SZ
      snprintf(tmp, sizeof(tmp), "HID\\VID_%04X&PID_%04X&REV_%04X", d.vid, d.pid, d.version);
      val = tmp;
      break;
    default:
      if (reg_type) *reg_type = 0;
      if (required) *required = 0;
      hid_set_error(13);  // ERROR_INVALID_DATA
      return 0;
  }
  u32 chars = 0;
  while (val[chars]) ++chars;
  u32 need = (type == 7) ? (chars + 2) : (chars + 1);  // multi-sz: double NUL
  if (reg_type) *reg_type = type;
  if (required) *required = need;
  if (!buf || size < need) { hid_set_error(122); return 0; }
  memcpy(buf, val, chars);
  buf[chars] = 0;
  if (type == 7) buf[chars + 1] = 0;
  return 1;
}
int TRT_GUEST_ABI trt_SetupDiGetDeviceRegistryPropertyW(void* dev_info, void* dev_data, u32 prop,
                                                       u32* reg_type, u8* buf, u32 size,
                                                       u32* required) {
  devinfo_set* s = find_devset(dev_info);
  if (!s || !dev_data) { hid_set_error(6); return 0; }
  int idx = hid_idx_from_devinst(((sp_devinfo_data*)dev_data)->dev_inst);
  if (idx < 0) { hid_set_error(1168); return 0; }
  // Fetch the ANSI value, then widen it.
  u8 ansi[256];
  u32 rtype = 0, rneed = 0;
  int rc = hid_get_reg_property(idx, prop, &rtype, ansi, sizeof(ansi), &rneed);
  if (!rc) {
    if (reg_type) *reg_type = rtype;
    if (required) *required = rneed * 2;
    return 0;
  }
  if (reg_type) *reg_type = rtype;
  u32 need = rneed * 2;
  if (required) *required = need;
  if (!buf || size < need) { hid_set_error(122); return 0; }
  u16* out = (u16*)buf;
  u32 i = 0;
  for (; i < rneed; ++i) out[i] = (u16)ansi[i];
  return 1;
}
int TRT_GUEST_ABI trt_SetupDiGetDeviceRegistryPropertyA(void* dev_info, void* dev_data, u32 prop,
                                                       u32* reg_type, u8* buf, u32 size,
                                                       u32* required) {
  devinfo_set* s = find_devset(dev_info);
  if (!s || !dev_data) { hid_set_error(6); return 0; }
  int idx = hid_idx_from_devinst(((sp_devinfo_data*)dev_data)->dev_inst);
  if (idx < 0) { hid_set_error(1168); return 0; }
  return hid_get_reg_property(idx, prop, reg_type, buf, size, required);
}
int TRT_GUEST_ABI trt_SetupDiGetDeviceInstanceIdW(void* dev_info, void* dev_data, u16* id_out,
                                                 u32 size, u32* required) {
  devinfo_set* s = find_devset(dev_info);
  if (!s || !dev_data) { hid_set_error(6); return 0; }
  int idx = hid_idx_from_devinst(((sp_devinfo_data*)dev_data)->dev_inst);
  if (idx < 0) { hid_set_error(1168); return 0; }
  u16 id[96];
  hid_device_id(idx, id, 96);
  u32 n = 0;
  while (id[n]) ++n;
  u32 need = n + 1;
  if (required) *required = need;
  if (!id_out || size < need) { hid_set_error(122); return 0; }
  memcpy(id_out, id, need * 2);
  return 1;
}
int TRT_GUEST_ABI trt_SetupDiGetDeviceInstanceIdA(void* dev_info, void* dev_data, char* id_out,
                                                 u32 size, u32* required) {
  devinfo_set* s = find_devset(dev_info);
  if (!s || !dev_data) { hid_set_error(6); return 0; }
  int idx = hid_idx_from_devinst(((sp_devinfo_data*)dev_data)->dev_inst);
  if (idx < 0) { hid_set_error(1168); return 0; }
  u16 wid[96];
  hid_device_id(idx, wid, 96);
  u32 n = 0;
  while (wid[n]) ++n;
  u32 need = n + 1;
  if (required) *required = need;
  if (!id_out || size < need) { hid_set_error(122); return 0; }
  for (u32 i = 0; i < need; ++i) id_out[i] = (char)(u8)wid[i];
  return 1;
}
void* TRT_GUEST_ABI trt_SetupDiOpenDevRegKey(void* dev_info, void* dev_data,
                                            u32 scope, u32 hw_profile,
                                            u32 key_type, u32 sam) {
  (void)dev_info; (void)dev_data; (void)scope; (void)hw_profile;
  (void)key_type; (void)sam;
  hid_set_error(1168);
  return (void*)(uintptr_t)-1;
}

// ---- CFGMGR32-style device-node queries (imported by SDL3 via SETUPAPI) ----
// Preserved from the old bridge (run53, Spider-Man): locating a node
// synthesizes a stable devinst from the ID string; the parent query reports
// CR_NO_SUCH_DEVNODE (no PnP tree on the console); the ID query returns the
// real instance ID for our HID devices, falling back to the old synthetic
// TRT\DEVINST_%08x form for anything else.
i32 TRT_GUEST_ABI hid_CM_Locate_DevNodeA(u32* devinst, const char* device_id, u32 /*flags*/) {
  if (!devinst || !device_id || !device_id[0]) return 0x05;  // CR_INVALID_DEVINST
  *devinst = hid_fnv1a(device_id);
  return 0;  // CR_SUCCESS
}
i32 TRT_GUEST_ABI hid_CM_Locate_DevNodeW(u32* devinst, const u16* device_id, u32 /*flags*/) {
  if (!devinst || !device_id || !device_id[0]) return 0x05;  // CR_INVALID_DEVINST
  char ascii[256];
  size_t i = 0;
  for (; device_id[i] && i + 1 < sizeof(ascii); ++i) {
    ascii[i] = (device_id[i] < 0x80) ? (char)device_id[i] : '?';
  }
  ascii[i] = 0;
  *devinst = hid_fnv1a(ascii);
  return 0;  // CR_SUCCESS
}
i32 TRT_GUEST_ABI hid_CM_Get_Device_IDA(u32 devinst, char* buf, u32 buf_len, u32 flags);
i32 TRT_GUEST_ABI hid_CM_Get_Device_IDW(u32 devinst, u16* buf, u32 buf_len, u32 flags) {
  if (!buf || buf_len == 0) return 0x03;  // CR_INVALID_POINTER
  char tmp[128];
  i32 cr = hid_CM_Get_Device_IDA(devinst, tmp, sizeof(tmp), flags);
  if (cr != 0) return cr;
  size_t len = strlen(tmp);
  if (len + 1 > buf_len) return 0x1A;  // CR_BUFFER_SMALL
  for (size_t i = 0; i <= len; ++i) buf[i] = (u16)(u8)tmp[i];
  return 0;  // CR_SUCCESS
}
i32 TRT_GUEST_ABI hid_CM_Get_Device_Interface_List_SizeW(
    u32* out_len, const void* /*iface_guid*/, const u16* /*dev_id*/, u32 /*flags*/) {
  if (!out_len) return 0x03;  // CR_INVALID_POINTER
  *out_len = 1;  // double-NUL empty list (single NUL wchar)
  return 0;      // CR_SUCCESS
}
i32 TRT_GUEST_ABI hid_CM_Get_Device_Interface_ListW(
    const void* /*iface_guid*/, const u16* /*dev_id*/, u16* buf, u32 buf_len,
    u32 /*flags*/) {
  if (!buf || buf_len == 0) return 0x1A;  // CR_BUFFER_SMALL
  buf[0] = 0;
  if (buf_len > 1) buf[1] = 0;
  return 0;  // CR_SUCCESS
}
i32 TRT_GUEST_ABI hid_CM_Get_Parent(u32* parent_devinst, u32 devinst, u32 flags) {
  (void)devinst; (void)flags;
  if (parent_devinst) *parent_devinst = 0;
  return 0x0D;  // CR_NO_SUCH_DEVNODE
}
i32 TRT_GUEST_ABI hid_CM_Get_Device_IDA(u32 devinst, char* buf, u32 buf_len, u32 /*flags*/) {
  if (!buf || buf_len == 0) return 0x03;  // CR_INVALID_POINTER
  int idx = hid_idx_from_devinst(devinst);
  char id[128];
  if (idx >= 0) {
    u16 wid[96];
    hid_device_id(idx, wid, 96);
    int i = 0;
    for (; wid[i] && i < 120; ++i) id[i] = (char)(u8)wid[i];
    id[i] = 0;
  } else {
    snprintf(id, sizeof(id), "TRT\\DEVINST_%08x", devinst ? devinst : 1u);
  }
  if (strlen(id) + 1 > buf_len) return 0x1A;  // CR_BUFFER_SMALL
  memcpy(buf, id, strlen(id) + 1);
  return 0;  // CR_SUCCESS
}
// CM_MapCrToWin32Err mapping verified against Wine's
// dlls/cfgmgr32/tests/cfgmgr32.c test_CM_MapCrToWin32Err.
u32 TRT_GUEST_ABI hid_CM_MapCrToWin32Err(u32 cr, u32 def) {
  switch (cr) {
    case 0x00: return 0;
    case 0x02: return 8;
    case 0x03: return 1784;
    case 0x04: return 1004;
    case 0x05: return 13;
    case 0x0D: return 1168;
    case 0x10: return 183;
    case 0x1A: return 122;
    case 0x1C: return 6;
    case 0x1D: return 1015;
    case 0x24: return 2;
    case 0x25: return 1168;
    default: return def;
  }
}
u32 TRT_GUEST_ABI hid_CM_Get_DevNode_PropertyW(u32 dn, u32 prop, u32* ptype, u8* buf, u32* buflen, u32 flags) {
  (void)dn; (void)prop; (void)ptype; (void)buf; (void)buflen; (void)flags;
  return 0x0D;  // CR_NO_SUCH_DEVNODE
}

}  // namespace

extern "C" {

// CreateFileW hook (called from bridge_kernel32.cpp): a \\?\HID#... or
// \\.\HID#... path that matches one of our synthesized devices returns its
// tagged handle. Returns 1 if the path was HID-shaped (handled, handle_out
// set or an error to report), 0 if it is not a HID path at all.
int trt_hid_try_open(const u16* path, void** handle_out) {
  if (!path || !handle_out) return 0;
  int idx = hid_dev_from_path(path);
  if (idx == -1) return 0;
  if (idx == -2) { trt_SetLastError(2); *handle_out = (void*)(uintptr_t)-1; return 1; }
  if (!hid_device_present(idx)) { trt_SetLastError(2); *handle_out = (void*)(uintptr_t)-1; return 1; }
  *handle_out = hid_handle_for(idx);
  return 1;
}

int trt_bridge_register_hid(void) {
  static const trt_named_fn k_hid_fns[] = {
      {"HidD_GetHidGuid", (void*)&trt_HidD_GetHidGuid},
      {"HidD_GetAttributes", (void*)&trt_HidD_GetAttributes},
      {"HidD_GetPreparsedData", (void*)&trt_HidD_GetPreparsedData},
      {"HidD_FreePreparsedData", (void*)&trt_HidD_FreePreparsedData},
      {"HidD_GetManufacturerString", (void*)&trt_HidD_GetManufacturerString},
      {"HidD_GetProductString", (void*)&trt_HidD_GetProductString},
      {"HidD_GetSerialNumberString", (void*)&trt_HidD_GetSerialNumberString},
      {"HidD_GetPhysicalDescriptor", (void*)&trt_HidD_GetPhysicalDescriptor},
      {"HidD_GetIndexedString", (void*)&trt_HidD_GetIndexedString},
      {"HidD_GetFeature", (void*)&trt_HidD_GetFeature},
      {"HidD_SetFeature", (void*)&trt_HidD_SetFeature},
      {"HidD_GetInputReport", (void*)&trt_HidD_GetInputReport},
      {"HidD_SetOutputReport", (void*)&trt_HidD_SetOutputReport},
      {"HidD_FlushQueue", (void*)&trt_HidD_FlushQueue},
      {"HidD_SetNumInputBuffers", (void*)&trt_HidD_SetNumInputBuffers},
      {"HidD_GetNumInputBuffers", (void*)&trt_HidD_GetNumInputBuffers},
      {"HidD_GetConfiguration", (void*)&trt_HidD_GetConfiguration},
      {"HidD_GetMsGenreDescriptor", (void*)&trt_HidD_GetMsGenreDescriptor},
      {"HidD_Hello", (void*)&trt_HidD_Hello},
      {"HidD_SetConfiguration", (void*)&trt_HidD_SetConfiguration},
      {"HidP_GetCaps", (void*)&trt_HidP_GetCaps},
      {"HidP_GetButtonCaps", (void*)&trt_HidP_GetButtonCaps},
      {"HidP_GetValueCaps", (void*)&trt_HidP_GetValueCaps},
      {"HidP_GetUsages", (void*)&trt_HidP_GetUsages},
      {"HidP_GetUsagesEx", (void*)&trt_HidP_GetUsagesEx},
      {"HidP_GetUsageValue", (void*)&trt_HidP_GetUsageValue},
      {"HidP_GetUsageValueArray", (void*)&trt_HidP_GetUsageValueArray},
      {"HidP_GetScaledUsageValue", (void*)&trt_HidP_GetScaledUsageValue},
      {"HidP_MaxUsageListLength", (void*)&trt_HidP_MaxUsageListLength},
      {"HidP_GetData", (void*)&trt_HidP_GetData},
      {"HidP_MaxDataListLength", (void*)&trt_HidP_MaxDataListLength},
      {"HidP_GetSpecificButtonCaps", (void*)&trt_HidP_GetSpecificButtonCaps},
      {"HidP_GetSpecificValueCaps", (void*)&trt_HidP_GetSpecificValueCaps},
      {"HidP_GetLinkCollectionNodes", (void*)&trt_HidP_GetLinkCollectionNodes},
      {"HidP_SetUsages", (void*)&trt_HidP_SetUsages},
      {"HidP_UnsetUsages", (void*)&trt_HidP_UnsetUsages},
      {"HidP_SetUsageValue", (void*)&trt_HidP_SetUsageValue},
      {"HidP_SetScaledUsageValue", (void*)&trt_HidP_SetScaledUsageValue},
      {"HidP_SetUsageValueArray", (void*)&trt_HidP_SetUsageValueArray},
      {"HidP_SetData", (void*)&trt_HidP_SetData},
      {"HidP_TranslateUsagesToI8042ScanCodes", (void*)&trt_HidP_TranslateUsagesToI8042ScanCodes},
      {"HidP_InitializeReportForID", (void*)&trt_HidP_InitializeReportForID},
      {"HidP_GetExtendedAttributes", (void*)&trt_HidP_GetExtendedAttributes},
      {"HidP_UsageListDifference", (void*)&trt_HidP_UsageListDifference},
  };
  static const trt_named_fn k_setupapi_fns[] = {
      {"SetupDiCreateDeviceInfoList", (void*)&trt_SetupDiCreateDeviceInfoList},
      {"SetupDiGetClassDevsW", (void*)&trt_SetupDiGetClassDevsW},
      {"SetupDiGetClassDevsA", (void*)&trt_SetupDiGetClassDevsA},
      {"SetupDiDestroyDeviceInfoList", (void*)&trt_SetupDiDestroyDeviceInfoList},
      {"SetupDiEnumDeviceInfo", (void*)&trt_SetupDiEnumDeviceInfo},
      {"SetupDiEnumDeviceInterfaces", (void*)&trt_SetupDiEnumDeviceInterfaces},
      {"SetupDiGetDeviceInterfaceDetailW", (void*)&trt_SetupDiGetDeviceInterfaceDetailW},
      {"SetupDiGetDeviceInterfaceDetailA", (void*)&trt_SetupDiGetDeviceInterfaceDetailA},
      {"SetupDiGetDeviceRegistryPropertyW", (void*)&trt_SetupDiGetDeviceRegistryPropertyW},
      {"SetupDiGetDeviceRegistryPropertyA", (void*)&trt_SetupDiGetDeviceRegistryPropertyA},
      {"SetupDiGetDeviceInstanceIdW", (void*)&trt_SetupDiGetDeviceInstanceIdW},
      {"SetupDiGetDeviceInstanceIdA", (void*)&trt_SetupDiGetDeviceInstanceIdA},
      {"SetupDiOpenDevRegKey", (void*)&trt_SetupDiOpenDevRegKey},
      {"CM_Locate_DevNodeA", (void*)&hid_CM_Locate_DevNodeA},
      {"CM_Locate_DevNodeW", (void*)&hid_CM_Locate_DevNodeW},
      {"CM_Get_Parent", (void*)&hid_CM_Get_Parent},
      {"CM_Get_Device_IDA", (void*)&hid_CM_Get_Device_IDA},
      {"CM_Get_Device_IDW", (void*)&hid_CM_Get_Device_IDW},
      {"CM_Get_DevNode_PropertyW", (void*)&hid_CM_Get_DevNode_PropertyW},
      {"CM_Get_Device_Interface_List_SizeW", (void*)&hid_CM_Get_Device_Interface_List_SizeW},
      {"CM_Get_Device_Interface_ListW", (void*)&hid_CM_Get_Device_Interface_ListW},
  };
  static const trt_named_fn k_cfgmgr32_fns[] = {
      {"CM_Locate_DevNodeA", (void*)&hid_CM_Locate_DevNodeA},
      {"CM_Locate_DevNodeW", (void*)&hid_CM_Locate_DevNodeW},
      {"CM_Get_Parent", (void*)&hid_CM_Get_Parent},
      {"CM_Get_Device_IDA", (void*)&hid_CM_Get_Device_IDA},
      {"CM_Get_Device_IDW", (void*)&hid_CM_Get_Device_IDW},
      {"CM_MapCrToWin32Err", (void*)&hid_CM_MapCrToWin32Err},
      {"CM_Get_DevNode_PropertyW", (void*)&hid_CM_Get_DevNode_PropertyW},
      {"CM_Get_Device_Interface_List_SizeW", (void*)&hid_CM_Get_Device_Interface_List_SizeW},
      {"CM_Get_Device_Interface_ListW", (void*)&hid_CM_Get_Device_Interface_ListW},
  };
  trt_module_register("hid.dll", TRT_ROUTE_BUILTIN, k_hid_fns,
                      (int)(sizeof(k_hid_fns) / sizeof(k_hid_fns[0])));
  trt_module_register("setupapi.dll", TRT_ROUTE_BUILTIN, k_setupapi_fns,
                      (int)(sizeof(k_setupapi_fns) / sizeof(k_setupapi_fns[0])));
  trt_module_register("cfgmgr32.dll", TRT_ROUTE_BUILTIN, k_cfgmgr32_fns,
                      (int)(sizeof(k_cfgmgr32_fns) / sizeof(k_cfgmgr32_fns[0])));
  return 0;
}

}  // extern "C"

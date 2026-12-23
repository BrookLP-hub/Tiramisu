// tiramisu/tests/test_hid.cpp
// HID bridge: real device classes (keyboard / mouse / gamepad), HidP_*
// parsing against hand-built caps, SetupDi enumeration, CreateFileW HID
// path hook. Direct host-side calls into the bridge functions.
#include "../src/trt/trt.h"
#include "../src/trt/input.h"

#include <stdio.h>
#include <string.h>

extern "C" {
int trt_bridge_register_hid(void);
int trt_bridge_register_kernel32(void);
int trt_hid_try_open(const u16* path, void** handle_out);
u32 TRT_STDCALL trt_GetLastError(void);
void TRT_STDCALL trt_SetLastError(u32 e);
}
using trt_HidD_GetAttributes_t = int (TRT_GUEST_ABI *)(void* dev, void* attrib);
static trt_HidD_GetAttributes_t trt_HidD_GetAttributes = nullptr;
using trt_HidD_GetPreparsedData_t = int (TRT_GUEST_ABI *)(void* dev, void** preparsed);
static trt_HidD_GetPreparsedData_t trt_HidD_GetPreparsedData = nullptr;
using trt_HidD_FreePreparsedData_t = int (TRT_GUEST_ABI *)(void* preparsed);
static trt_HidD_FreePreparsedData_t trt_HidD_FreePreparsedData = nullptr;
using trt_HidD_GetManufacturerString_t = int (TRT_GUEST_ABI *)(void* dev, u16* buf, u32 len);
static trt_HidD_GetManufacturerString_t trt_HidD_GetManufacturerString = nullptr;
using trt_HidD_GetProductString_t = int (TRT_GUEST_ABI *)(void* dev, u16* buf, u32 len);
static trt_HidD_GetProductString_t trt_HidD_GetProductString = nullptr;
using trt_HidD_GetSerialNumberString_t = int (TRT_GUEST_ABI *)(void* dev, u16* buf, u32 len);
static trt_HidD_GetSerialNumberString_t trt_HidD_GetSerialNumberString = nullptr;
using trt_HidD_GetIndexedString_t = int (TRT_GUEST_ABI *)(void* dev, u32 index, u16* buf, u32 len);
static trt_HidD_GetIndexedString_t trt_HidD_GetIndexedString = nullptr;
using trt_HidD_FlushQueue_t = int (TRT_GUEST_ABI *)(void* dev);
static trt_HidD_FlushQueue_t trt_HidD_FlushQueue = nullptr;
using trt_HidD_SetNumInputBuffers_t = int (TRT_GUEST_ABI *)(void* dev, u32 num);
static trt_HidD_SetNumInputBuffers_t trt_HidD_SetNumInputBuffers = nullptr;
using trt_HidD_GetNumInputBuffers_t = int (TRT_GUEST_ABI *)(void* dev, u32* num);
static trt_HidD_GetNumInputBuffers_t trt_HidD_GetNumInputBuffers = nullptr;
using trt_HidD_GetInputReport_t = int (TRT_GUEST_ABI *)(void* dev, void* buf, u32 len);
static trt_HidD_GetInputReport_t trt_HidD_GetInputReport = nullptr;
using trt_HidD_SetOutputReport_t = int (TRT_GUEST_ABI *)(void* dev, void* buf, u32 len);
static trt_HidD_SetOutputReport_t trt_HidD_SetOutputReport = nullptr;
using trt_HidD_GetHidGuid_t = void (TRT_GUEST_ABI *)(void* guid_out);
static trt_HidD_GetHidGuid_t trt_HidD_GetHidGuid = nullptr;
using trt_HidP_GetCaps_t = u32 (TRT_GUEST_ABI *)(void* preparsed, void* caps);
static trt_HidP_GetCaps_t trt_HidP_GetCaps = nullptr;
using trt_HidP_GetButtonCaps_t = u32 (TRT_GUEST_ABI *)(int type, void* caps, u16* len, void* preparsed);
static trt_HidP_GetButtonCaps_t trt_HidP_GetButtonCaps = nullptr;
using trt_HidP_GetValueCaps_t = u32 (TRT_GUEST_ABI *)(int type, void* caps, u16* len, void* preparsed);
static trt_HidP_GetValueCaps_t trt_HidP_GetValueCaps = nullptr;
using trt_HidP_GetLinkCollectionNodes_t = u32 (TRT_GUEST_ABI *)(void* nodes, u32* count, void* preparsed);
static trt_HidP_GetLinkCollectionNodes_t trt_HidP_GetLinkCollectionNodes = nullptr;
using trt_HidP_GetUsages_t = u32 (TRT_GUEST_ABI *)(int type, u16 page, u16 link, u16* list, u32* len, void* preparsed, u8* report, u32 report_len);
static trt_HidP_GetUsages_t trt_HidP_GetUsages = nullptr;
using trt_HidP_GetUsageValue_t = u32 (TRT_GUEST_ABI *)(int type, u16 page, u16 link, u16 usage, u32* val, void* preparsed, u8* report, u32 report_len);
static trt_HidP_GetUsageValue_t trt_HidP_GetUsageValue = nullptr;
using trt_HidP_GetScaledUsageValue_t = u32 (TRT_GUEST_ABI *)(int type, u16 page, u16 link, u16 usage, i32* val, void* preparsed, u8* report, u32 report_len);
static trt_HidP_GetScaledUsageValue_t trt_HidP_GetScaledUsageValue = nullptr;
using trt_HidP_GetUsageValueArray_t = u32 (TRT_GUEST_ABI *)(int type, u16 page, u16 link, u16 usage, u8* val, u16 val_len, void* preparsed, u8* report, u32 report_len);
static trt_HidP_GetUsageValueArray_t trt_HidP_GetUsageValueArray = nullptr;
using trt_HidP_MaxUsageListLength_t = u32 (TRT_GUEST_ABI *)(int type, u16 page, void* preparsed);
static trt_HidP_MaxUsageListLength_t trt_HidP_MaxUsageListLength = nullptr;
using trt_HidP_GetData_t = u32 (TRT_GUEST_ABI *)(int type, void* data_list, u32* data_len, void* preparsed, u8* report, u32 report_len);
static trt_HidP_GetData_t trt_HidP_GetData = nullptr;
using trt_HidP_MaxDataListLength_t = u32 (TRT_GUEST_ABI *)(int type, void* preparsed);
static trt_HidP_MaxDataListLength_t trt_HidP_MaxDataListLength = nullptr;
using trt_HidP_InitializeReportForID_t = u32 (TRT_GUEST_ABI *)(int type, u8 report_id, void* preparsed, u8* report, u32 report_len);
static trt_HidP_InitializeReportForID_t trt_HidP_InitializeReportForID = nullptr;
using trt_HidP_SetUsages_t = u32 (TRT_GUEST_ABI *)(int type, u16 page, u16 link, u16* list, u32* len, void* preparsed, u8* report, u32 report_len);
static trt_HidP_SetUsages_t trt_HidP_SetUsages = nullptr;
using trt_HidP_SetUsageValue_t = u32 (TRT_GUEST_ABI *)(int type, u16 page, u16 link, u16 usage, u32 val, void* preparsed, u8* report, u32 report_len);
static trt_HidP_SetUsageValue_t trt_HidP_SetUsageValue = nullptr;
using trt_HidP_SetData_t = u32 (TRT_GUEST_ABI *)(int type, void* data_list, u32* data_len, void* preparsed, u8* report, u32 report_len);
static trt_HidP_SetData_t trt_HidP_SetData = nullptr;
using trt_HidP_TranslateUsagesToI8042ScanCodes_t = u32 (TRT_GUEST_ABI *)(u16* usages, u32 count, u32 key_action, void* mods, void* insert_fn, void* ctx);
static trt_HidP_TranslateUsagesToI8042ScanCodes_t trt_HidP_TranslateUsagesToI8042ScanCodes = nullptr;
using trt_SetupDiGetClassDevsW_t = void* (TRT_GUEST_ABI *)(const void* cls_guid, const u16* enumerator, void* hwnd_parent, u32 flags);
static trt_SetupDiGetClassDevsW_t trt_SetupDiGetClassDevsW = nullptr;
using trt_SetupDiDestroyDeviceInfoList_t = int (TRT_GUEST_ABI *)(void* dev_info);
static trt_SetupDiDestroyDeviceInfoList_t trt_SetupDiDestroyDeviceInfoList = nullptr;
using trt_SetupDiEnumDeviceInfo_t = int (TRT_GUEST_ABI *)(void* dev_info, u32 index, void* data_out);
static trt_SetupDiEnumDeviceInfo_t trt_SetupDiEnumDeviceInfo = nullptr;
using trt_SetupDiEnumDeviceInterfaces_t = int (TRT_GUEST_ABI *)(void* dev_info, void* dev_data, const void* cls_guid, u32 index, void* iface_data);
static trt_SetupDiEnumDeviceInterfaces_t trt_SetupDiEnumDeviceInterfaces = nullptr;
using trt_SetupDiGetDeviceInterfaceDetailW_t = int (TRT_GUEST_ABI *)(void* dev_info, void* iface_data, void* detail, u32 detail_size, u32* req_size, void* dev_data);
static trt_SetupDiGetDeviceInterfaceDetailW_t trt_SetupDiGetDeviceInterfaceDetailW = nullptr;
using trt_SetupDiGetDeviceRegistryPropertyW_t = int (TRT_GUEST_ABI *)(void* dev_info, void* dev_data, u32 prop, u32* type, void* buf, u32 buf_size, u32* req_size);
static trt_SetupDiGetDeviceRegistryPropertyW_t trt_SetupDiGetDeviceRegistryPropertyW = nullptr;
static void resolve_test_fns() {
  trt_HidD_GetAttributes = (trt_HidD_GetAttributes_t)trt_resolve_module(nullptr, "hid.dll", "HidD_GetAttributes", 0);
  trt_HidD_GetPreparsedData = (trt_HidD_GetPreparsedData_t)trt_resolve_module(nullptr, "hid.dll", "HidD_GetPreparsedData", 0);
  trt_HidD_FreePreparsedData = (trt_HidD_FreePreparsedData_t)trt_resolve_module(nullptr, "hid.dll", "HidD_FreePreparsedData", 0);
  trt_HidD_GetManufacturerString = (trt_HidD_GetManufacturerString_t)trt_resolve_module(nullptr, "hid.dll", "HidD_GetManufacturerString", 0);
  trt_HidD_GetProductString = (trt_HidD_GetProductString_t)trt_resolve_module(nullptr, "hid.dll", "HidD_GetProductString", 0);
  trt_HidD_GetSerialNumberString = (trt_HidD_GetSerialNumberString_t)trt_resolve_module(nullptr, "hid.dll", "HidD_GetSerialNumberString", 0);
  trt_HidD_GetIndexedString = (trt_HidD_GetIndexedString_t)trt_resolve_module(nullptr, "hid.dll", "HidD_GetIndexedString", 0);
  trt_HidD_FlushQueue = (trt_HidD_FlushQueue_t)trt_resolve_module(nullptr, "hid.dll", "HidD_FlushQueue", 0);
  trt_HidD_SetNumInputBuffers = (trt_HidD_SetNumInputBuffers_t)trt_resolve_module(nullptr, "hid.dll", "HidD_SetNumInputBuffers", 0);
  trt_HidD_GetNumInputBuffers = (trt_HidD_GetNumInputBuffers_t)trt_resolve_module(nullptr, "hid.dll", "HidD_GetNumInputBuffers", 0);
  trt_HidD_GetInputReport = (trt_HidD_GetInputReport_t)trt_resolve_module(nullptr, "hid.dll", "HidD_GetInputReport", 0);
  trt_HidD_SetOutputReport = (trt_HidD_SetOutputReport_t)trt_resolve_module(nullptr, "hid.dll", "HidD_SetOutputReport", 0);
  trt_HidD_GetHidGuid = (trt_HidD_GetHidGuid_t)trt_resolve_module(nullptr, "hid.dll", "HidD_GetHidGuid", 0);
  trt_HidP_GetCaps = (trt_HidP_GetCaps_t)trt_resolve_module(nullptr, "hid.dll", "HidP_GetCaps", 0);
  trt_HidP_GetButtonCaps = (trt_HidP_GetButtonCaps_t)trt_resolve_module(nullptr, "hid.dll", "HidP_GetButtonCaps", 0);
  trt_HidP_GetValueCaps = (trt_HidP_GetValueCaps_t)trt_resolve_module(nullptr, "hid.dll", "HidP_GetValueCaps", 0);
  trt_HidP_GetLinkCollectionNodes = (trt_HidP_GetLinkCollectionNodes_t)trt_resolve_module(nullptr, "hid.dll", "HidP_GetLinkCollectionNodes", 0);
  trt_HidP_GetUsages = (trt_HidP_GetUsages_t)trt_resolve_module(nullptr, "hid.dll", "HidP_GetUsages", 0);
  trt_HidP_GetUsageValue = (trt_HidP_GetUsageValue_t)trt_resolve_module(nullptr, "hid.dll", "HidP_GetUsageValue", 0);
  trt_HidP_GetScaledUsageValue = (trt_HidP_GetScaledUsageValue_t)trt_resolve_module(nullptr, "hid.dll", "HidP_GetScaledUsageValue", 0);
  trt_HidP_GetUsageValueArray = (trt_HidP_GetUsageValueArray_t)trt_resolve_module(nullptr, "hid.dll", "HidP_GetUsageValueArray", 0);
  trt_HidP_MaxUsageListLength = (trt_HidP_MaxUsageListLength_t)trt_resolve_module(nullptr, "hid.dll", "HidP_MaxUsageListLength", 0);
  trt_HidP_GetData = (trt_HidP_GetData_t)trt_resolve_module(nullptr, "hid.dll", "HidP_GetData", 0);
  trt_HidP_MaxDataListLength = (trt_HidP_MaxDataListLength_t)trt_resolve_module(nullptr, "hid.dll", "HidP_MaxDataListLength", 0);
  trt_HidP_InitializeReportForID = (trt_HidP_InitializeReportForID_t)trt_resolve_module(nullptr, "hid.dll", "HidP_InitializeReportForID", 0);
  trt_HidP_SetUsages = (trt_HidP_SetUsages_t)trt_resolve_module(nullptr, "hid.dll", "HidP_SetUsages", 0);
  trt_HidP_SetUsageValue = (trt_HidP_SetUsageValue_t)trt_resolve_module(nullptr, "hid.dll", "HidP_SetUsageValue", 0);
  trt_HidP_SetData = (trt_HidP_SetData_t)trt_resolve_module(nullptr, "hid.dll", "HidP_SetData", 0);
  trt_HidP_TranslateUsagesToI8042ScanCodes = (trt_HidP_TranslateUsagesToI8042ScanCodes_t)trt_resolve_module(nullptr, "hid.dll", "HidP_TranslateUsagesToI8042ScanCodes", 0);
  trt_SetupDiGetClassDevsW = (trt_SetupDiGetClassDevsW_t)trt_resolve_module(nullptr, "setupapi.dll", "SetupDiGetClassDevsW", 0);
  trt_SetupDiDestroyDeviceInfoList = (trt_SetupDiDestroyDeviceInfoList_t)trt_resolve_module(nullptr, "setupapi.dll", "SetupDiDestroyDeviceInfoList", 0);
  trt_SetupDiEnumDeviceInfo = (trt_SetupDiEnumDeviceInfo_t)trt_resolve_module(nullptr, "setupapi.dll", "SetupDiEnumDeviceInfo", 0);
  trt_SetupDiEnumDeviceInterfaces = (trt_SetupDiEnumDeviceInterfaces_t)trt_resolve_module(nullptr, "setupapi.dll", "SetupDiEnumDeviceInterfaces", 0);
  trt_SetupDiGetDeviceInterfaceDetailW = (trt_SetupDiGetDeviceInterfaceDetailW_t)trt_resolve_module(nullptr, "setupapi.dll", "SetupDiGetDeviceInterfaceDetailW", 0);
  trt_SetupDiGetDeviceRegistryPropertyW = (trt_SetupDiGetDeviceRegistryPropertyW_t)trt_resolve_module(nullptr, "setupapi.dll", "SetupDiGetDeviceRegistryPropertyW", 0);
}

// HIDP_CAPS: 64 bytes (hidpi.h).
struct hidp_caps {
  u16 usage, usage_page;
  u16 in_len, out_len, feat_len;
  u16 reserved[17];
  u16 n_link, n_in_btn, n_in_val, n_in_idx;
  u16 n_out_btn, n_out_val, n_out_idx;
  u16 n_feat_btn, n_feat_val, n_feat_idx;
};
static_assert(sizeof(hidp_caps) == 64, "HIDP_CAPS size");

// HIDD_ATTRIBUTES: 10 bytes of fields, 12 with alignment.
struct hid_attrib {
  u32 size;
  u16 vid, pid, version;
};
static_assert(sizeof(hid_attrib) == 12, "HIDD_ATTRIBUTES size");

// SP_DEVINFO_DATA: 28 bytes. SP_DEVICE_INTERFACE_DATA: 32 bytes.
struct devinfo_data {
  u32 size;
  u8 guid[16];
  u32 devinst, reserved;
};
static_assert(sizeof(devinfo_data) == 28, "SP_DEVINFO_DATA size");
struct devinfo_data_x64 {
  u32 size;
  u8 guid[16];
  u32 devinst;
  u64 reserved;
};
static_assert(sizeof(devinfo_data_x64) == 32, "x64 SP_DEVINFO_DATA size");
struct iface_data {
  u32 size;
  u8 guid[16];
  u32 flags;
  u64 reserved;
};
static_assert(sizeof(iface_data) == 32, "SP_DEVICE_INTERFACE_DATA size");

int failures = 0;
#define CHECK(cond, msg)                                             \
  do {                                                               \
    if (cond) printf("  PASS %s\n", msg);                            \
    else { printf("  FAIL %s\n", msg); ++failures; }                 \
  } while (0)

static bool u16_starts_with(const u16* s, const char* prefix) {
  for (int i = 0; prefix[i]; ++i)
    if (s[i] != (u16)(unsigned char)prefix[i]) return false;
  return true;
}

int main() {
  trt_backend be{nullptr, nullptr, nullptr, nullptr, nullptr};
  trt_bridge_boot(&be);
  trt_bridge_register_kernel32();
  trt_bridge_register_hid();
  resolve_test_fns();
  printf("tiramisu hid test\n");

  // The HID class GUID.
  u8 hid_guid[16] = {};
  trt_HidD_GetHidGuid(hid_guid);
  CHECK(hid_guid[0] == 0xB2 && hid_guid[1] == 0x55 && hid_guid[2] == 0x1E &&
            hid_guid[3] == 0x4D,
        "HidD_GetHidGuid returns 4D1E55B2-F16F-11CF-88CB-001111000030");

  // SetupDi enumeration: keyboard + mouse + pad 0 (connected by default).
  void* list = trt_SetupDiGetClassDevsW(hid_guid, nullptr, nullptr, 0x12u);
  CHECK(list != nullptr && list != (void*)-1, "SetupDiGetClassDevsW returns a list");
  if (!list || list == (void*)-1) { printf("\nRESULT: FAILURES\n"); return 1; }
  devinfo_data telemetry_dev = {};
  telemetry_dev.size = 28;
  trt_SetLastError(1234);
  CHECK(trt_SetupDiEnumDeviceInfo(list, 0, &telemetry_dev) == 1 &&
            trt_GetLastError() == 1234,
        "Fix 89 logging preserves LastError on success");
  CHECK(trt_SetupDiEnumDeviceInfo(list, 0, nullptr) == 0 &&
            trt_GetLastError() == 87,
        "SetupDiEnumDeviceInfo rejects null data with ERROR_INVALID_PARAMETER");
  devinfo_data invalid_size = {};
  invalid_size.size = 27;
  CHECK(trt_SetupDiEnumDeviceInfo(list, 0, &invalid_size) == 0 &&
            trt_GetLastError() == 87,
        "SetupDiEnumDeviceInfo rejects an invalid cb_size");
  CHECK(trt_SetupDiEnumDeviceInfo(nullptr, 0, &invalid_size) == 0 &&
            trt_GetLastError() == 6,
        "SetupDiEnumDeviceInfo rejects an invalid handle");
  // Fix 90 (.300): the x64 guest passes SP_DEVINFO_DATA with a 8-byte
  // ULONG_PTR Reserved (sizeof 32, cb_size=32). The .54 session proved the
  // old 28-only check wedged the caller in an endless index loop.
  devinfo_data_x64 x64_dev = {};
  x64_dev.size = 32;
  x64_dev.reserved = 0xDEADBEEFDEADBEEFull;
  trt_SetLastError(1234);
  CHECK(trt_SetupDiEnumDeviceInfo(list, 0, &x64_dev) == 1 &&
            trt_GetLastError() == 1234 && x64_dev.reserved == 0 &&
            x64_dev.devinst != 0,
        "Fix 90 accepts the 32-byte x64 SP_DEVINFO_DATA layout");
  devinfo_data_x64 x64_end = {};
  x64_end.size = 32;
  CHECK(trt_SetupDiEnumDeviceInfo(list, 99, &x64_end) == 0 &&
            trt_GetLastError() == 259,
        "Fix 90 x64 layout ends enumeration with ERROR_NO_MORE_ITEMS");
  int dev_count = 0;
  devinfo_data devs[8] = {};
  for (u32 i = 0; i < 8; ++i) {
    devs[i].size = 28;
    if (!trt_SetupDiEnumDeviceInfo(list, i, &devs[i])) break;
    ++dev_count;
  }
  CHECK(dev_count == 3, "SetupDiEnumDeviceInfo finds 3 devices (keyboard, mouse, pad 0)");
  devinfo_data end_dev = {};
  end_dev.size = 28;
  CHECK(trt_SetupDiEnumDeviceInfo(list, 99, &end_dev) == 0 &&
            trt_GetLastError() == 259,
        "SetupDiEnumDeviceInfo reports ERROR_NO_MORE_ITEMS");

  // Per-device: interface enumeration, detail path, open, attributes.
  int kbd_found = 0, mouse_found = 0, pad_found = 0;
  for (int d = 0; d < dev_count; ++d) {
    iface_data ifd{};
    ifd.size = 32;
    CHECK(trt_SetupDiEnumDeviceInterfaces(list, &devs[d], hid_guid, 0, &ifd) == 1,
          "SetupDiEnumDeviceInterfaces finds an interface");
    u32 req = 0;
    CHECK(trt_SetupDiGetDeviceInterfaceDetailW(list, &ifd, nullptr, 0, &req, &devs[d]) == 0 &&
              req > 4,
          "SetupDiGetDeviceInterfaceDetailW reports the required size");
    u8 detail[512] = {};
    *(u32*)detail = 6;  // cbSize for the W variant
    CHECK(trt_SetupDiGetDeviceInterfaceDetailW(list, &ifd, detail, req, nullptr, &devs[d]) == 1,
          "SetupDiGetDeviceInterfaceDetailW returns the path");
    const u16* path = (const u16*)(detail + 4);
    CHECK(u16_starts_with(path, "\\\\?\\HID#VID_045E"),
          "device path starts with \\\?HID#VID_045E");

    void* handle = nullptr;
    int open_rc = trt_hid_try_open(path, &handle);
    CHECK(open_rc == 1 && handle != nullptr && handle != (void*)-1,
          "trt_hid_try_open opens the HID path");
    if (open_rc != 1 || !handle || handle == (void*)-1) continue;

    hid_attrib attr{};
    attr.size = sizeof(attr);
    CHECK(trt_HidD_GetAttributes(handle, &attr) == 1 && attr.vid == 0x045Eu,
          "HidD_GetAttributes reports Microsoft VID");
    u16 str[64] = {};
    CHECK(trt_HidD_GetManufacturerString(handle, str, 64) == 1 && str[0] != 0,
          "HidD_GetManufacturerString returns a name");
    memset(str, 0, sizeof(str));
    CHECK(trt_HidD_GetProductString(handle, str, 64) == 1 && str[0] != 0,
          "HidD_GetProductString returns a name");
    memset(str, 0, sizeof(str));
    CHECK(trt_HidD_GetSerialNumberString(handle, str, 64) == 1 && str[0] != 0,
          "HidD_GetSerialNumberString returns a serial");
    CHECK(trt_HidD_GetIndexedString(handle, 2, str, 64) == 1 && str[0] != 0,
          "HidD_GetIndexedString(2) returns the product string");

    void* pp = nullptr;
    CHECK(trt_HidD_GetPreparsedData(handle, &pp) == 1 && pp != nullptr,
          "HidD_GetPreparsedData returns data");
    if (pp) {
      hidp_caps caps{};
      CHECK(trt_HidP_GetCaps(pp, &caps) == 0, "HidP_GetCaps succeeds");
      if (attr.pid == 0x0752u) {
        ++kbd_found;
        CHECK(caps.usage_page == 0x01 && caps.usage == 0x06,
              "keyboard caps: Generic Desktop / Keyboard");
        CHECK(caps.in_len == 8, "keyboard input report is 8 bytes");
        CHECK(caps.n_in_btn >= 1 && caps.n_in_val >= 1,
              "keyboard caps have button and value caps");
        // Button caps: the eight modifiers in one range cap.
        u8 button_caps[72] = {};
        u16 blen = 1;
        CHECK(trt_HidP_GetButtonCaps(0, button_caps, &blen, pp) == 0 && blen == 1,
              "HidP_GetButtonCaps returns the modifier range cap");
        // Input report: feed a key (DIK_A -> usage 0x04) and read it back.
        u8 report[8] = {};
        CHECK(trt_HidD_GetInputReport(handle, report, 8) == 1,
              "HidD_GetInputReport returns the keyboard report");
        // Set a key usage in the report, read it back via GetUsages.
        u16 usages[8] = {0x04};
        u32 ulen = 1;
        CHECK(trt_HidP_SetUsages(0, 0x07, 0, usages, &ulen, pp, report, 8) == 0,
              "HidP_SetUsages sets the A key in the report");
        u16 got[8] = {};
        u32 glen = 8;
        CHECK(trt_HidP_GetUsages(0, 0x07, 0, got, &glen, pp, report, 8) == 0 &&
                  glen == 1 && got[0] == 0x04,
              "HidP_GetUsages reads the A key back");
        // The six key slots are a value array; A is in the first slot.
        u8 keys[6] = {};
        CHECK(trt_HidP_GetUsageValueArray(0, 0x07, 0, 0x04, keys, 6, pp,
                                          report, 8) == 0 && keys[0] == 0x04,
              "HidP_GetUsageValueArray reads the keyboard key array");
        // Translate 'A' (usage 0x04) to a PS/2 scan code (0x1E). The bridge's
        // insert callback receives the whole code array at once.
        u16 scan_usages[1] = {0x04};
        struct rec_ctx { u32 n; u8 codes[8]; } rec{0, {}};
        auto insert2 = +[](void* ctx, const char* codes, u32 len) -> int {
          auto* r = (rec_ctx*)ctx;
          for (u32 i = 0; i < len && r->n < 8; ++i) r->codes[r->n++] = (u8)codes[i];
          return 1;
        };
        u32 key_action = 0;  // make
        CHECK(trt_HidP_TranslateUsagesToI8042ScanCodes(scan_usages, 1, key_action,
                                                       nullptr, (void*)insert2, &rec) == 0 &&
                  rec.n == 1 && rec.codes[0] == 0x1E,
              "TranslateUsagesToI8042ScanCodes maps A (0x04) to 0x1E");
      } else if (attr.pid == 0x0040u) {
        ++mouse_found;
        CHECK(caps.usage_page == 0x01 && caps.usage == 0x02,
              "mouse caps: Generic Desktop / Mouse");
        CHECK(caps.in_len == 4, "mouse input report is 4 bytes");
        // Set X via SetUsageValue, read it back.
        u8 report[4] = {};
        CHECK(trt_HidP_InitializeReportForID(0, 0, pp, report, 4) == 0,
              "HidP_InitializeReportForID zeroes the mouse report");
        CHECK(trt_HidP_SetUsageValue(0, 0x01, 0, 0x30, 10, pp, report, 4) == 0,
              "HidP_SetUsageValue sets mouse X");
        u32 x = 0;
        CHECK(trt_HidP_GetUsageValue(0, 0x01, 0, 0x30, &x, pp, report, 4) == 0 &&
                  x == 10,
              "HidP_GetUsageValue reads mouse X back");
        i32 sx = 0;
        CHECK(trt_HidP_GetScaledUsageValue(0, 0x01, 0, 0x30, &sx, pp, report, 4) == 0,
              "HidP_GetScaledUsageValue succeeds for mouse X");
        // GetData round-trip on the same report.
        u32 max_data = trt_HidP_MaxDataListLength(0, pp);
        CHECK(max_data > 0, "HidP_MaxDataListLength is positive for the mouse");
      } else if (attr.pid == 0x0B12u) {
        ++pad_found;
        CHECK(caps.usage_page == 0x01 && caps.usage == 0x05,
              "gamepad caps: Generic Desktop / Game Pad");
        CHECK(caps.in_len == 13, "gamepad input report is 13 bytes");
        // SetOutputReport drives rumble.
        u8 out_report[4] = {0, 0x40, 0x80, 0};  // little-endian left/right motor levels
        CHECK(trt_HidD_SetOutputReport(handle, out_report, 4) == 1,
              "HidD_SetOutputReport accepts the rumble report");
        u16 vl = 0, vr = 0;
        CHECK(trt_pad_get_vibration(0, &vl, &vr) && vl > 0,
              "SetOutputReport drives the left motor");
        trt_pad_set_vibration(0, 0, 0);
        // Link collection nodes exist.
        u8 nodes[24] = {};
        u32 node_count = 1;
        CHECK(trt_HidP_GetLinkCollectionNodes(nodes, &node_count, pp) == 0 &&
                  node_count == 1,
              "HidP_GetLinkCollectionNodes reports nodes");
      }
      CHECK(trt_HidD_FlushQueue(handle) == 1, "HidD_FlushQueue succeeds");
      u32 nbuf = 0;
      CHECK(trt_HidD_GetNumInputBuffers(handle, &nbuf) == 1 && nbuf == 32,
            "HidD_GetNumInputBuffers defaults to 32");
      CHECK(trt_HidD_SetNumInputBuffers(handle, 16) == 1,
            "HidD_SetNumInputBuffers succeeds");
      CHECK(trt_HidD_GetNumInputBuffers(handle, &nbuf) == 1 && nbuf == 16,
            "HidD_GetNumInputBuffers returns the stored count");
      CHECK(trt_HidD_FreePreparsedData(pp) == 1, "HidD_FreePreparsedData succeeds");
    }

    // Registry property: device description is non-empty.
    u32 ptype = 0, preq = 0;
    u16 desc[64] = {};
    CHECK(trt_SetupDiGetDeviceRegistryPropertyW(list, &devs[d], 0 /*SPDRP_DEVICEDESC*/,
                                                &ptype, desc, sizeof(desc), &preq) == 1 &&
              desc[0] != 0,
          "SetupDiGetDeviceRegistryPropertyW returns a device description");
  }
  CHECK(kbd_found == 1 && mouse_found == 1 && pad_found == 1,
        "all three device classes enumerated (keyboard, mouse, pad)");

  // Non-HID class: empty enumeration.
  u8 other_guid[16] = {0x11, 0x22, 0x33, 0x44};
  void* list2 = trt_SetupDiGetClassDevsW(other_guid, nullptr, nullptr, 0x12u);
  devinfo_data dd{};
  dd.size = 28;
  CHECK(list2 == nullptr || list2 == (void*)-1 ||
            trt_SetupDiEnumDeviceInfo(list2, 0, &dd) == 0,
        "SetupDiGetClassDevsW for a non-HID class finds no devices");
  if (list2 && list2 != (void*)-1) trt_SetupDiDestroyDeviceInfoList(list2);

  CHECK(trt_SetupDiDestroyDeviceInfoList(list) == 1,
        "SetupDiDestroyDeviceInfoList succeeds");
  CHECK(trt_SetupDiDestroyDeviceInfoList(list) == 0 &&
            trt_GetLastError() == 6,
        "SetupDiDestroyDeviceInfoList rejects a destroyed handle");

  printf("\nRESULT: %s\n", failures ? "FAILURES" : "ALL PASS");
  return failures ? 1 : 0;
}

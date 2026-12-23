// tiramisu/src/trt/bridge_sys.cpp
// The system-information and file APIs every engine touches at startup.
//
// Games query the OS version, the CPU/memory layout, the temp path, the
// ANSI/Unicode code pages and the file system before they will start. A
// missing answer here is often a silent "game quits at launch".
#include "trt.h"
#include "thunk.h"
#include "iso.h"
#include "vfs_remote.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(_WIN32)
#  include <direct.h>
#  define mkdir_portable(p) _mkdir(p)
#  define rmdir_portable(p) _rmdir(p)
#else
#  include <sys/stat.h>
#  include <unistd.h>
#  define mkdir_portable(p) mkdir((p), 0755)
#  define rmdir_portable(p) rmdir(p)
#endif

#include <errno.h>
#include <atomic>

namespace {

size_t wcslen_(const u16* s) {
  size_t n = 0;
  while (s && s[n]) ++n;
  return n;
}

void utf16_to_utf8(const u16* in, char* out, size_t cap) {
  size_t o = 0;
  for (size_t i = 0; in && in[i] && o + 1 < cap; ++i) {
    if (in[i] < 0x80) out[o++] = (char)in[i];
    else if (in[i] < 0x800) {
      if (o + 2 >= cap) break;
      out[o++] = (char)(0xC0 | (in[i] >> 6));
      out[o++] = (char)(0x80 | (in[i] & 0x3F));
    } else {
      if (o + 3 >= cap) break;
      out[o++] = (char)(0xE0 | (in[i] >> 12));
      out[o++] = (char)(0x80 | ((in[i] >> 6) & 0x3F));
      out[o++] = (char)(0x80 | (in[i] & 0x3F));
    }
  }
  out[o] = 0;
}

// CP1252 byte -> UTF-16. 0x80..0x9F is where CP1252 differs from Latin-1;
// 0x81/0x8D/0x8F/0x90/0x9D are undefined in CP1252 and map to the C1 control
// code point, like Windows' default (MB_ERR_INVALID_CHARS off).
u16 cp1252_to_u16(u8 c) {
  if (c < 0x80 || c >= 0xA0) return (u16)c;
  static const u16 k_cp1252_80_9f[32] = {
    0x20AC, 0x0081, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021,
    0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x008D, 0x017D, 0x008F,
    0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
    0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x009D, 0x017E, 0x0178,
  };
  return k_cp1252_80_9f[c - 0x80];
}

u8 u16_to_cp1252(u16 c, u8 def_ch) {
  if (c < 0x80 || (c >= 0xA0 && c <= 0xFF)) return (u8)c;
  static const u16 k_cp1252_80_9f[32] = {
    0x20AC, 0x0081, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021,
    0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x008D, 0x017D, 0x008F,
    0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
    0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x009D, 0x017E, 0x0178,
  };
  for (int i = 0; i < 32; ++i)
    if (k_cp1252_80_9f[i] == c) return (u8)(0x80 + i);
  return def_ch;
}

// Decode one UTF-8 sequence; always consumes >= 1 byte. Invalid, overlong,
// truncated, surrogate, or out-of-range input yields U+FFFD and consumes
// 1 byte (Windows' default without MB_ERR_INVALID_CHARS).
int utf8_decode(const char* s, int avail, u32* cp_out) {
  const u8 c = (u8)s[0];
  if (c < 0x80) { *cp_out = c; return 1; }
  int need = 0;
  u32 cp = 0;
  if ((c & 0xE0) == 0xC0) { need = 2; cp = c & 0x1F; }
  else if ((c & 0xF0) == 0xE0) { need = 3; cp = c & 0x0F; }
  else if ((c & 0xF8) == 0xF0) { need = 4; cp = c & 0x07; }
  else { *cp_out = 0xFFFD; return 1; }
  if (avail < need) { *cp_out = 0xFFFD; return 1; }
  for (int k = 1; k < need; ++k) {
    const u8 cc = (u8)s[k];
    if ((cc & 0xC0) != 0x80) { *cp_out = 0xFFFD; return 1; }
    cp = (cp << 6) | (cc & 0x3F);
  }
  if ((need == 2 && cp < 0x80) || (need == 3 && cp < 0x800) ||
      (need == 4 && cp < 0x10000) || cp > 0x10FFFF ||
      (cp >= 0xD800 && cp <= 0xDFFF)) {
    *cp_out = 0xFFFD;
    return 1;
  }
  *cp_out = cp;
  return need;
}

} // namespace

extern "C" {

void TRT_STDCALL trt_SetLastError(u32 error);
u32 TRT_STDCALL trt_GetLastError();
u32 TRT_STDCALL trt_GetFileAttributesW(const u16* path);
void* TRT_STDCALL trt_CreateFileW(const u16*, u32, u32, void*, u32, u32, void*);
int TRT_STDCALL trt_CloseHandle(void*);
int trt_vfs_resolve_utf16(const u16* guest_path, char* out, size_t out_cap);

// ---- system information ----

// Host-settings hook (weak: absent when trt runs without the host layer —
// offline tests). File-scope: clang rejects attributed block-scope externs.
extern "C" void trt_settings_os(int*, int*, int*) __attribute__((weak));

// GetVersionExW(OSVERSIONINFOW*) — reports the USER-SET OS personality
// (dashboard settings), not a hardcoded constant: engines gate install/run
// paths on the version, and Win11-only builds check build >= 22000.
u32 TRT_STDCALL trt_GetVersionExW(void* info) {
  if (!info) return 0;
  // values come from the host settings layer (defaults: Win10 22H2)
  int mj = 10, mn = 0, bd = 19045;
  if (trt_settings_os) trt_settings_os(&mj, &mn, &bd);
  // OSVERSIONINFOW: dwOSVersionInfoSize, dwMajorVersion, dwMinorVersion,
  // dwBuildNumber, dwPlatformId, szCSDVersion[128]
  u32* p = (u32*)info;
  const u32 caller_sz = p[0];
  p[0] = caller_sz ? caller_sz : 276u;
  p[1] = (u32)mj;
  p[2] = (u32)mn;
  p[3] = (u32)bd;
  p[4] = 2;     // VER_PLATFORM_WIN32_NT
  if (caller_sz == 0 || caller_sz >= 276u) {
    memset((u8*)info + 20, 0, 256);  // szCSDVersion
  }
  if (caller_sz >= 284u) {           // OSVERSIONINFOEXW
    *(u16*)((u8*)info + 276) = 0;    // wServicePackMajor
    *(u16*)((u8*)info + 278) = 0;    // wServicePackMinor
    *(u16*)((u8*)info + 280) = 0x100u; // VER_SUITE_SINGLEUSERTS
    ((u8*)info)[282] = 1;            // VER_NT_WORKSTATION
    ((u8*)info)[283] = 0;
  }
  return 1;
}

u32 TRT_STDCALL trt_GetVersionExA(void* info) {
  if (!info) return 0;
  int mj = 10, mn = 0, bd = 19045;
  if (trt_settings_os) trt_settings_os(&mj, &mn, &bd);
  u32* p = (u32*)info;
  const u32 caller_sz = p[0];
  p[0] = caller_sz ? caller_sz : 148u;
  p[1] = (u32)mj;
  p[2] = (u32)mn;
  p[3] = (u32)bd;
  p[4] = 2;     // VER_PLATFORM_WIN32_NT
  if (caller_sz == 0 || caller_sz >= 148u) {
    memset((u8*)info + 20, 0, 128);  // szCSDVersion
  }
  if (caller_sz >= 156u) {           // OSVERSIONINFOEXA
    *(u16*)((u8*)info + 148) = 0;    // wServicePackMajor
    *(u16*)((u8*)info + 150) = 0;    // wServicePackMinor
    *(u16*)((u8*)info + 152) = 0x100u; // VER_SUITE_SINGLEUSERTS
    ((u8*)info)[154] = 1;            // VER_NT_WORKSTATION
    ((u8*)info)[155] = 0;
  }
  return 1;
}

u32 TRT_STDCALL trt_GetVersion(void) {
  int mj = 10, mn = 0, bd = 19045;
  if (trt_settings_os) trt_settings_os(&mj, &mn, &bd);
  // Windows GetVersion(): low byte = major, next byte = minor, high word = build
  return ((u32)bd << 16) | ((u32)mn << 8) | (u32)mj;
}

// GetSystemInfo(SYSTEM_INFO*)
void TRT_STDCALL trt_GetSystemInfo(void* si) {
  if (!si) return;
  // Win64 SYSTEM_INFO layout (48 bytes):
  //   +0x00 u16 wProcessorArchitecture (9 = PROCESSOR_ARCHITECTURE_AMD64)
  //   +0x02 u16 wReserved (0)
  //   +0x04 u32 dwPageSize (4096)
  //   +0x08 u64 lpMinimumApplicationAddress (0x10000)
  //   +0x10 u64 lpMaximumApplicationAddress (0x00007FFFFFFEFFFF)
  //   +0x18 u64 dwActiveProcessorMask (0xFF = 8 logical processors)
  //   +0x20 u32 dwNumberOfProcessors (8)
  //   +0x24 u32 dwProcessorType (8664 = PROCESSOR_AMD_X8664)
  //   +0x28 u32 dwAllocationGranularity (0x10000 = 64 KB)
  //   +0x2C u16 wProcessorLevel (6)
  //   +0x2E u16 wProcessorRevision (0)
  memset(si, 0, 48);
  u8* b = (u8*)si;
  *(u16*)(b + 0x00) = 9;                        // PROCESSOR_ARCHITECTURE_AMD64
  *(u16*)(b + 0x02) = 0;                        // wReserved
  *(u32*)(b + 0x04) = 4096;                     // dwPageSize
  *(u64*)(b + 0x08) = 0x0000000000010000ULL;    // lpMinimumApplicationAddress
  *(u64*)(b + 0x10) = 0x00007FFFFFFEFFFFULL;    // lpMaximumApplicationAddress
  *(u64*)(b + 0x18) = 0x00000000000000FFULL;    // dwActiveProcessorMask
  *(u32*)(b + 0x20) = 8;                        // dwNumberOfProcessors
  *(u32*)(b + 0x24) = 8664;                     // PROCESSOR_AMD_X8664
  *(u32*)(b + 0x28) = 0x10000;                  // dwAllocationGranularity
  *(u16*)(b + 0x2C) = 6;                        // wProcessorLevel
  *(u16*)(b + 0x2E) = 0;                        // wProcessorRevision
}

// GetNativeSystemInfo(SYSTEM_INFO*) - same numbers, no WOW64 downgrade
void TRT_STDCALL trt_GetNativeSystemInfo(void* si) {
  trt_GetSystemInfo(si);
}

// GetSystemTimes(idle, kernel, user)
int TRT_STDCALL trt_GetSystemTimes(u64* idle, u64* kernel, u64* user) {
  const u64 now = (u64)clock() / (CLOCKS_PER_SEC / 1000);
  if (idle) *idle = now / 2;
  if (kernel) *kernel = now;
  if (user) *user = now / 2;
  return 1;
}

u32 TRT_STDCALL trt_GetEnvironmentVariableW(const u16* name, u16* buf,
                                               u32 size) {
  if (!name) { trt_core_log("strtrace: GetEnvironmentVariableW -> name=NULL value=NULL"); return 0; }
  char n[256];
  utf16_to_utf8(name, n, sizeof(n));
  // the SetEnvironmentVariableW store first (cross-call consistency: a
  // value the guest WROTE must be readable back — PyInstaller's onefile
  // child flow depends on _PYI_APPLICATION_HOME_DIR), then host getenv
  const char* v = nullptr;
  {
    extern const char* trt_gap_env_get(const char*);
    v = trt_gap_env_get(n);
  }
  if (!v) v = getenv(n);
  static u32 s_gev_log = 0;
  const bool do_log = (++s_gev_log <= 64);
  if (!v) {
    if (do_log) { char st_line[256]; snprintf(st_line, sizeof(st_line), "strtrace: GetEnvironmentVariableW -> name=\"%.64s\" value=NULL", n); trt_core_log(st_line); }
    return 0;
  }
  const u32 need = (u32)strlen(v) + 1;
  if (do_log) { char st_line[256]; snprintf(st_line, sizeof(st_line), "strtrace: GetEnvironmentVariableW -> name=\"%.64s\" buf=%p value=\"%.128s\"", n, (void*)buf, v); trt_core_log(st_line); }
  if (buf && size >= need) {
    for (u32 i = 0; i < need; ++i) buf[i] = (u16)(u8)v[i];
    return need;
  }
  return need;
}

u32 TRT_STDCALL trt_ExpandEnvironmentStringsW(const u16* in, u16* out,
                                                u32 size) {
  if (!in) return 0;
  char src[1024], dst[2048];
  utf16_to_utf8(in, src, sizeof(src));
  // Expand each %VAR% token in place (Windows semantics): an unknown or
  // unterminated token is copied through verbatim. The old code looked the
  // WHOLE input up as one variable name, so "%SystemRoot%\\x" never expanded.
  size_t o = 0;
  for (size_t i = 0; src[i] && o + 1 < sizeof(dst);) {
    if (src[i] != '%') { dst[o++] = src[i++]; continue; }
    const char* close = strchr(src + i + 1, '%');
    if (!close) { dst[o++] = src[i++]; continue; }  // unterminated: verbatim
    const size_t nlen = (size_t)(close - (src + i + 1));
    char name[128];
    const char* base = nullptr;
    if (nlen < sizeof(name)) {
      memcpy(name, src + i + 1, nlen);
      name[nlen] = 0;
      {
        extern const char* trt_gap_env_get(const char*);
        base = trt_gap_env_get(name);
      }
      if (!base) base = getenv(name);
    }
    if (!base) {  // unknown var (or absurdly long name): copy "%NAME%" verbatim
      for (const char* p = src + i; p <= close && o + 1 < sizeof(dst); ++p)
        dst[o++] = *p;
    } else {
      for (const char* p = base; *p && o + 1 < sizeof(dst); ++p) dst[o++] = *p;
    }
    i = (size_t)(close - src) + 1;
  }
  dst[o] = 0;
  { char st_line[320]; snprintf(st_line, sizeof(st_line), "strtrace: ExpandEnvironmentStringsW -> in=\"%.64s\" value=\"%.128s\"", src, dst); trt_core_log(st_line); }
  const u32 need = (u32)strlen(dst) + 1;
  if (out && size >= need) {
    for (u32 i = 0; i < need; ++i) out[i] = (u16)(u8)dst[i];
  }
  return need;
}

u32 TRT_STDCALL trt_GetACP(void) { return 1252; }
u32 TRT_STDCALL trt_GetOEMCP(void) { return 437; }
u32 TRT_STDCALL trt_GetUserDefaultLCID(void) { return 0x0409; }
u32 TRT_STDCALL trt_GetUserDefaultLangID(void) { return 0x0409; }
u32 TRT_STDCALL trt_GetSystemDefaultLCID(void) { return 0x0409; }
u32 TRT_STDCALL trt_GetSystemDefaultLangID(void) { return 0x0409; }

int TRT_STDCALL trt_GetComputerNameW(u16* buf, u32* size) {
  const char* host = getenv("COMPUTERNAME");
  if (!host) host = "TIRAMISU";
  const u32 need = (u32)strlen(host) + 1;
  { char st_line[256]; snprintf(st_line, sizeof(st_line), "strtrace: GetComputerNameW -> buf=%p value=\"%.128s\"", (void*)buf, host); trt_core_log(st_line); }
  if (buf && size && *size >= need) {
    for (u32 i = 0; i < need; ++i) buf[i] = (u16)(u8)host[i];
    *size = need;
    return 1;
  }
  if (size) *size = need;
  return 0;
}

// ---- wide/ANSI conversion ----

// MultiByteToWideChar(codepage, flags, src, srclen, dst, dstlen)
// Real conversion: CP_UTF8 (65001) decodes UTF-8 (surrogate pairs above
// U+FFFF); anything else is the ANSI code page, CP1252 here (GetACP
// returns 1252). The old code emitted TWO UTF-16 units per byte >= 0x80
// (a UTF-8 encoding of the byte value stored as UTF-16) — mojibake, and
// a buffer overrun for callers that sized the buffer from the size query.
int TRT_STDCALL trt_MultiByteToWideChar(u32 codepage, u32 flags,
                                          const char* src, int srclen,
                                          u16* dst, int dstlen) {
  (void)flags;
  if (!src) return 0;
  const bool utf8 = (codepage == 65001u);  // CP_UTF8
  const int len = srclen < 0 ? (int)strlen(src) : srclen;
  // Pass 1: required UTF-16 units (the size query must decode, not count
  // bytes — a UTF-8 multibyte sequence is fewer units than bytes).
  int need = 0;
  for (int i = 0; i < len;) {
    u32 cp = 0;
    int used = 0;
    if (utf8) {
      used = utf8_decode(src + i, len - i, &cp);
    } else {
      cp = cp1252_to_u16((u8)src[i]);
      used = 1;
    }
    need += (cp > 0xFFFF) ? 2 : 1;
    i += used;
  }
  if (srclen < 0) need += 1;  // terminating NUL is part of the conversion
  if (!dst || dstlen <= 0) return need;
  // Pass 2: fill what fits (whole code points only).
  int n = 0;
  for (int i = 0; i < len;) {
    u32 cp = 0;
    int used = 0;
    if (utf8) {
      used = utf8_decode(src + i, len - i, &cp);
    } else {
      cp = cp1252_to_u16((u8)src[i]);
      used = 1;
    }
    const int units = (cp > 0xFFFF) ? 2 : 1;
    if (n + units > dstlen) break;
    if (units == 2) {
      const u32 v = cp - 0x10000;
      dst[n++] = (u16)(0xD800 + (v >> 10));
      dst[n++] = (u16)(0xDC00 + (v & 0x3FF));
    } else {
      dst[n++] = (u16)cp;
    }
    i += used;
  }
  if (srclen < 0 && n < dstlen) dst[n++] = 0;
  return n;
}

// WideCharToMultiByte(codepage, flags, src, srclen, dst, dstlen, def, used)
int TRT_STDCALL trt_WideCharToMultiByte(u32 codepage, u32 flags,
                                          const u16* src, int srclen, char* dst,
                                          int dstlen, const char* def,
                                          void* used) {
  (void)flags;
  if (used) *(int*)used = 0;
  if (!src || srclen == 0) return 0;
  const bool utf8 = (codepage == 65001u);  // CP_UTF8
  const int len = srclen < 0 ? (int)wcslen_(src) : srclen;
  const u8 def_ch = (def && def[0]) ? (u8)def[0] : (u8)'?';
  int need = 0;
  for (int i = 0; i < len; ++i) {
    const u16 c = src[i];
    if (!utf8) {
      need += 1;
    } else if (c < 0x80) {
      need += 1;
    } else if (c < 0x800) {
      need += 2;
    } else if (c >= 0xD800 && c <= 0xDBFF && i + 1 < len &&
               src[i + 1] >= 0xDC00 && src[i + 1] <= 0xDFFF) {
      need += 4;
      ++i;
    } else {
      need += 3;
    }
  }
  if (srclen < 0) need += 1;  // terminating NUL is part of the conversion
  if (!dst || dstlen <= 0) return need;
  int n = 0;
  for (int i = 0; i < len && n < dstlen; ++i) {
    const u16 c = src[i];
    if (!utf8) {
      dst[n++] = (char)u16_to_cp1252(c, def_ch);
    } else if (c < 0x80) {
      dst[n++] = (char)c;
    } else if (c < 0x800) {
      if (n + 1 >= dstlen) break;
      dst[n++] = (char)(0xC0 | (c >> 6));
      dst[n++] = (char)(0x80 | (c & 0x3F));
    } else if (c >= 0xD800 && c <= 0xDBFF && i + 1 < len &&
               src[i + 1] >= 0xDC00 && src[i + 1] <= 0xDFFF) {
      if (n + 3 >= dstlen) break;
      const u32 cp = 0x10000u + (((u32)(c - 0xD800) << 10) |
                                 (u32)(src[i + 1] - 0xDC00));
      dst[n++] = (char)(0xF0 | (cp >> 18));
      dst[n++] = (char)(0x80 | ((cp >> 12) & 0x3F));
      dst[n++] = (char)(0x80 | ((cp >> 6) & 0x3F));
      dst[n++] = (char)(0x80 | (cp & 0x3F));
      ++i;
    } else {
      if (n + 2 >= dstlen) break;
      dst[n++] = (char)(0xE0 | (c >> 12));
      dst[n++] = (char)(0x80 | ((c >> 6) & 0x3F));
      dst[n++] = (char)(0x80 | (c & 0x3F));
    }
  }
  if (srclen < 0 && n < dstlen) dst[n++] = 0;
  return n;
}

// ---- files and directories ----

u32 TRT_STDCALL trt_GetTempPathW(u32 size, u16* buf) {
  // GUEST-style path under a mounted drive. Returning the HOST path ("/tmp/")
  // used to poison every derived path: PyInstaller built "/tmp\_MEIxxxx"
  // which the resolver treated as a RELATIVE guest path (host-absolute paths
  // are not guest paths), so the temp dir never materialised and the
  // candidate-name probe looped for 2.5M opens (watchdog exit 43). The
  // environment block already advertises TEMP=C:\Temp — match it.
  const char* t = "C:\\Temp\\";
  const u32 need = (u32)strlen(t) + 1;
  { char st_line[256]; snprintf(st_line, sizeof(st_line), "strtrace: GetTempPathW -> buf=%p size=%u value=\"%.128s\"", (void*)buf, size, t); trt_core_log(st_line); }
  if (buf && size >= need) {
    for (u32 i = 0; i < need; ++i) buf[i] = (u16)(u8)t[i];
    return need - 1;
  }
  return need;
}

u32 TRT_STDCALL trt_GetTempFileNameW(const u16* dir, const u16* prefix,
                                       u32 unique, u16* buf) {
  if (!dir || !*dir || !prefix || !buf) {
    trt_SetLastError(87);  // ERROR_INVALID_PARAMETER
    return 0;
  }

  // Match the Win32 MAX_PATH buffer contract and keep the generated file
  // beneath the requested directory. The VFS enforces the host mount policy.
  constexpr size_t capacity = 260;
  size_t length = 0;
  while (length < capacity && dir[length]) ++length;
  if (length > capacity - 13) {
    trt_SetLastError(206);  // ERROR_FILENAME_EXCED_RANGE
    return 0;
  }
  const u32 attributes = trt_GetFileAttributesW(dir);
  if (attributes == 0xffffffffu || !(attributes & 0x10u)) {
    trt_SetLastError(3);  // ERROR_PATH_NOT_FOUND
    return 0;
  }
  u16 name[capacity]{};
  memcpy(name, dir, length * sizeof(u16));
  if (name[length - 1] != '\\' && name[length - 1] != '/')
    name[length++] = '\\';
  for (size_t i = 0; i < 3 && prefix[i]; ++i) {
    const u16 c = prefix[i];
    if (c < 32 || c == '\\' || c == '/' || c == ':') {
      trt_SetLastError(123);  // ERROR_INVALID_NAME
      return 0;
    }
    name[length++] = c;
  }

  // A caller-supplied number reserves no file. An automatically selected
  // number must create an empty file exclusively, retrying occupied names.
  static std::atomic<u32> counter{0};
  constexpr char hex[] = "0123456789ABCDEF";
  for (unsigned attempt = 0; attempt < 0xffffu; ++attempt) {
    const u32 id = unique ? unique : 1 + (counter.fetch_add(1) % 0xffffu);
    for (unsigned i = 0; i < 4; ++i)
      name[length + i] = static_cast<u16>(hex[(id >> ((3 - i) * 4)) & 15u]);
    name[length + 4] = '.';
    name[length + 5] = 't';
    name[length + 6] = 'm';
    name[length + 7] = 'p';

    if (!unique) {
      void* file = trt_CreateFileW(name, 0x40000000u, 0, nullptr, 1, 0x80u, nullptr);
      if (file == reinterpret_cast<void*>(static_cast<uintptr_t>(-1))) {
        const u32 error = trt_GetLastError();
        if (error == 80 || error == 183) continue;
        return 0;
      }
      if (!trt_CloseHandle(file)) return 0;
    }
    memcpy(buf, name, (length + 9) * sizeof(u16));
    return id;
  }
  trt_SetLastError(80);  // ERROR_FILE_EXISTS
  return 0;
}

u32 TRT_STDCALL trt_GetWindowsDirectoryW(u16* buf, u32 size) {
  const char* w = "C:\\Windows";
  const u32 wlen = (u32)strlen(w);
  const u32 need = wlen + 1;
  { char st_line[256]; snprintf(st_line, sizeof(st_line), "strtrace: GetWindowsDirectoryW -> buf=%p size=%u value=\"%.128s\"", (void*)buf, size, w); trt_core_log(st_line); }
  if (!buf || size < need) return need;
  for (u32 i = 0; i <= wlen; ++i) buf[i] = (u16)(u8)w[i];
  return wlen;
}

u32 TRT_STDCALL trt_GetFileAttributesW(const u16* path) {
  int is_dir = 0;
  char p[1024];
  // If an overlaid write file exists (e.g. in C:\_d_write or C:\_z_write),
  // answer its attributes directly.
  if (trt_vfs_resolve_utf16_rw(path, 0, p, sizeof(p)) == 0 &&
      trt_vfs_stat(p, &is_dir, nullptr) == 0) {
    return is_dir ? 0x10u /*FILE_ATTRIBUTE_DIRECTORY*/ : 0x80u /*FILE_ATTRIBUTE_NORMAL*/;
  }
  // disc image: answer from the ISO records, never extract
  if (trt_vfs_is_image_utf16(path)) {
    char rel[1024] = "";
    struct trt_iso* iso = trt_vfs_image_for_guest_utf16(path, rel, sizeof(rel));
    if (!iso || trt_iso_stat(iso, rel, &is_dir, nullptr) != 0)
      return 0xFFFFFFFFu;
    return is_dir ? 0x10u : 0x80u;
  }
  if (trt_vfs_resolve_utf16_rw(path, 0, p, sizeof(p)) != 0)
    utf16_to_utf8(path, p, sizeof(p));
  if (trt_vfs_stat(p, &is_dir, nullptr) != 0) {
    if (trt_vfs_remote_active() &&
        trt_vfs_remote_stat_utf16(path, nullptr, &is_dir)) {
      return is_dir ? 0x10u : 0x80u;
    }
    return 0xFFFFFFFFu;  // INVALID_FILE_ATTRIBUTES
  }
  return is_dir ? 0x10u /*FILE_ATTRIBUTE_DIRECTORY*/ : 0x80u /*FILE_ATTRIBUTE_NORMAL*/;
}

int TRT_STDCALL trt_SetFileAttributesW(const u16* path, u32 attrs) {
  (void)path; (void)attrs;
  return 1;
}
// run108 (Geometry Dash os-fallback): ANSI twin, same contract as W.
int TRT_STDCALL trt_SetFileAttributesA(const char* path, u32 attrs) {
  (void)attrs;
  return path ? 1 : 0;
}

extern void TRT_STDCALL trt_SetLastError(u32 err);

int TRT_STDCALL trt_DeleteFileW(const u16* path) {
  // If an overlaid write file exists in C:\_d_write, remove the overlay copy.
  char p[1024];
  if (trt_vfs_resolve_utf16_rw(path, 0, p, sizeof(p)) == 0 && strstr(p, "_d_write")) {
    int is_dir = 0;
    if (trt_vfs_stat(p, &is_dir, nullptr) == 0 && !is_dir) {
      if (remove(p) == 0) return 1;
    }
  }
  if (trt_vfs_is_image_utf16(path)) {
    trt_SetLastError(19);  // ERROR_WRITE_PROTECT: a disc is read-only
    return 0;
  }
  u32 werr = 0;
  if (trt_vfs_delete_file_utf16(path, &werr) == 0) return 1;
  (void)werr;
  return 0;
}

int TRT_STDCALL trt_CreateDirectoryW(const u16* path, void* sa) {
  (void)sa;
  char p[1024];
  // Fix 93 (.303): Zuerst die READ-View pruefen. Existiert das Ziel als
  // Verzeichnis im Basis-Mount, ist echtes Windows-Verhalten
  // ERROR_ALREADY_EXISTS - KEINE Schattenkopie in _z_write und KEIN
  // Opaque-Mark. Beweislage .57: der Gast (GameEngine.start, createDirs)
  // legte .\mods an, trt_CreateDirectoryW erzeugte _z_write/mods und
  // markierte "mods" opaque; FindFirstFile("z:\mods\*") (JDK-NIO
  // WindowsDirectoryStream) enumerierte dadurch NUR die leere Schatten-
  // kopie -> ERROR_FILE_NOT_FOUND -> NoSuchFileException, obwohl
  // games/severedchains/mods existierte (fix92: stat-ok-dir auf der Base).
  // Der Aufruf raeumt zusaetzlich haengende deleted/opaque-Marks des Pfads
  // ab (mark ... is_deleted=0, is_dir=0 entfernt beide), damit die Box
  // auch mit dem persistierten _z_whiteouts.idx-Eintrag weiterlaeuft.
  {
    char ro[1024];
    int ro_dir = 0;
    if (trt_vfs_resolve_utf16_rw(path, 0, ro, sizeof(ro)) == 0 &&
        trt_vfs_stat(ro, &ro_dir, nullptr) == 0 && ro_dir) {
      trt_vfs_mark_z_deleted_utf16(path, 0, 0);
      trt_SetLastError(183);  // ERROR_ALREADY_EXISTS
      return 0;
    }
  }
  if (trt_vfs_resolve_utf16_rw(path, 1, p, sizeof(p)) != 0) {
    utf16_to_utf8(path, p, sizeof(p));  // fail-visible: try the raw name
  }
  int is_dir = 0;
  if (trt_vfs_stat(p, &is_dir, nullptr) == 0 && is_dir) {
    trt_SetLastError(183);  // ERROR_ALREADY_EXISTS
    return 0;
  }
  if (trt_vfs_mkdir_p(p) == 0) {
    trt_vfs_mark_z_deleted_utf16(path, 0, 1);
    return 1;
  }
  trt_SetLastError(3);  // ERROR_PATH_NOT_FOUND
  return 0;
}

int TRT_STDCALL trt_RemoveDirectoryW(const u16* path) {
  if (trt_vfs_is_image_utf16(path)) {
    trt_SetLastError(19);  // ERROR_WRITE_PROTECT
    return 0;
  }
  u32 werr = 0;
  if (trt_vfs_remove_dir_utf16(path, &werr) == 0) return 1;
  trt_SetLastError(werr ? werr : 3);
  return 0;
}

int TRT_STDCALL trt_RemoveDirectoryA(const char* path) {
  if (!path || !*path) { trt_SetLastError(87); return 0; }
  u16 wide[1024];
  size_t count = 0;
  while (count < 1024 && path[count]) ++count;
  if (count == 1024) { trt_SetLastError(206); return 0; }
  if (trt_MultiByteToWideChar(0, 0, path, -1, wide, 1024) != int(count + 1)) {
    trt_SetLastError(1113);
    return 0;
  }
  return trt_RemoveDirectoryW(wide);
}

int TRT_STDCALL trt_CopyFileW(const u16* src, const u16* dst, bool fail) {
  char s[1024], d[1024], d_read[1024];
  if (trt_vfs_resolve_utf16_rw(src, 0, s, sizeof(s)) != 0)
    utf16_to_utf8(src, s, sizeof(s));
  if (trt_vfs_resolve_utf16_rw(dst, 1, d, sizeof(d)) != 0)
    utf16_to_utf8(dst, d, sizeof(d));
  if (trt_vfs_resolve_utf16_rw(dst, 0, d_read, sizeof(d_read)) != 0)
    snprintf(d_read, sizeof(d_read), "%s", d);
  if (fail && trt_vfs_stat(d_read, nullptr, nullptr) == 0) return 0;
  trt_vfs_ensure_parents(d);
  FILE* in = fopen(s, "rb");
  if (!in) return 0;
  FILE* out = fopen(d, "wb");
  if (!out) { fclose(in); return 0; }
  char buf[65536];
  size_t n;
  while ((n = fread(buf, 1, sizeof(buf), in)) > 0) fwrite(buf, 1, n, out);
  fclose(in);
  fclose(out);
  trt_vfs_mark_z_deleted_utf16(dst, 0, 0);
  return 1;
}

u32 TRT_STDCALL trt_GetWindowsDirectoryA(char* buf, u32 size) {
  const char* w = "C:\\Windows";
  const u32 len = (u32)strlen(w);
  if (buf && size > len) {
    memcpy(buf, w, len + 1);
    return len;
  }
  return len + 1;
}

u32 TRT_STDCALL trt_ExpandEnvironmentStringsA(const char* src, char* dst,
                                              u32 size) {
  if (!src) return 0;
  u16 wsrc[2048]{};
  size_t i = 0;
  for (; src[i] && i < 2047; ++i) wsrc[i] = (u16)(u8)src[i];
  wsrc[i] = 0;
  u16 wdst[2048]{};
  const u32 need = trt_ExpandEnvironmentStringsW(wsrc, wdst, 2048);
  if (need == 0 || need > 2048) return need;
  if (dst && size >= need) {
    for (u32 k = 0; k < need; ++k) dst[k] = (char)(u8)wdst[k];
  }
  return need;
}

int TRT_STDCALL trt_CreateDirectoryExW(const u16* tpl, const u16* path,
                                       void* sa) {
  (void)tpl;
  return trt_CreateDirectoryW(path, sa);
}

int trt_bridge_register_system(void) {
  static const trt_named_fn k_fns[] = {
      {"GetVersionExW", (void*)&trt_GetVersionExW},
      {"GetVersionExA", (void*)&trt_GetVersionExA},
      {"GetVersion", (void*)&trt_GetVersion},
      {"GetSystemInfo", (void*)&trt_GetSystemInfo},
      {"GetNativeSystemInfo", (void*)&trt_GetNativeSystemInfo},
      {"GetSystemTimes", (void*)&trt_GetSystemTimes},
      {"GetEnvironmentVariableW", (void*)&trt_GetEnvironmentVariableW},
      {"ExpandEnvironmentStringsW", (void*)&trt_ExpandEnvironmentStringsW},
      {"ExpandEnvironmentStringsA", (void*)&trt_ExpandEnvironmentStringsA},
      {"GetACP", (void*)&trt_GetACP},
      {"GetOEMCP", (void*)&trt_GetOEMCP},
      {"GetUserDefaultLCID", (void*)&trt_GetUserDefaultLCID},
      {"GetUserDefaultLangID", (void*)&trt_GetUserDefaultLangID},
      {"GetSystemDefaultLCID", (void*)&trt_GetSystemDefaultLCID},
      {"GetSystemDefaultLangID", (void*)&trt_GetSystemDefaultLangID},
      {"GetComputerNameW", (void*)&trt_GetComputerNameW},
      {"MultiByteToWideChar", (void*)&trt_MultiByteToWideChar},
      {"WideCharToMultiByte", (void*)&trt_WideCharToMultiByte},
      {"GetTempPathW", (void*)&trt_GetTempPathW},
      // Win8+ sibling the UCRT itself imports (kernel32!GetTempPath2W);
      // blanket-0 bind made UCRT's temp-name loop spin -> boot backstop.
      {"GetTempPath2W", (void*)&trt_GetTempPathW},
      {"GetTempFileNameW", (void*)&trt_GetTempFileNameW},
      {"GetWindowsDirectoryW", (void*)&trt_GetWindowsDirectoryW},
      {"GetWindowsDirectoryA", (void*)&trt_GetWindowsDirectoryA},
      {"GetFileAttributesW", (void*)&trt_GetFileAttributesW},
      {"SetFileAttributesW", (void*)&trt_SetFileAttributesW},
      {"SetFileAttributesA", (void*)&trt_SetFileAttributesA},
      {"DeleteFileW", (void*)&trt_DeleteFileW},
      {"CreateDirectoryW", (void*)&trt_CreateDirectoryW},
      {"CreateDirectoryExW", (void*)&trt_CreateDirectoryExW},
      {"RemoveDirectoryA", (void*)&trt_RemoveDirectoryA},
      {"RemoveDirectoryW", (void*)&trt_RemoveDirectoryW},
      {"CopyFileW", (void*)&trt_CopyFileW},
  };
  trt_module_register("kernel32.dll", TRT_ROUTE_BUILTIN, k_fns,
                       (int)(sizeof(k_fns) / sizeof(k_fns[0])));
  return 0;
}

} // extern "C"

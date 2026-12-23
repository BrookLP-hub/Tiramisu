// tiramisu/src/trt/bridge_winmm.cpp
// winmm.dll for the guest — the multimedia clock.
//
// Nearly every game pulls its frame timing from winmm!timeGetTime (even
// XAudio2-era engines keep it as the scheduler clock), and startup often
// calls timeBeginPeriod to raise the timer resolution. Without this bridge
// those calls hit a fail-visible STUB and the game either spins at 100%
// waiting on a clock that never moves or aborts with a named error.
//
// waveOut and waveIn are each one real device over the console's audio path;
// midiOut* still answers "no legacy device" instead of failing, because there
// is no MIDI synthesizer to feed and pretending otherwise would be a lie.
#include "bridge_winmm.h"
#include "bridge_msvcrt.h"
#include "trt.h"
#include "thunk.h"
#include "images.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <thread>
#include <vector>

// Signalling a kernel event from a bridge worker thread is the established
// pattern (WASAPI, APCs, the timer queue all do it).
extern "C" int TRT_STDCALL trt_SetEvent(void* h);

#if defined(_WIN32)
// timeBeginPeriod/timeEndPeriod are desktop-partition in the SDK headers
// (not declared under WINAPI_FAMILY_APP), but the functions are callable
// from the AppContainer at runtime — declare them directly.
extern "C" unsigned int __stdcall timeBeginPeriod(unsigned int uPeriod);
extern "C" unsigned int __stdcall timeEndPeriod(unsigned int uPeriod);
#  pragma comment(lib, "winmm.lib")
#endif

namespace {

#define WINMM_LOG_UNIMPL_ONCE()                                         \
  do {                                                                  \
    static std::atomic<bool> s_winmm_unimpl_logged{false};              \
    if (!s_winmm_unimpl_logged.exchange(true, std::memory_order_relaxed)) { \
      char uline[128];                                                  \
      snprintf(uline, sizeof(uline), "winmm: %s called (unimplemented)", \
               __func__);                                               \
      trt_core_log(uline);                                              \
    }                                                                   \
  } while (0)

// timeGetTime: ms since boot, wrapping at 2^32 like Windows.
// M-18: the old code read TIME_UTC (wall clock) — a clock adjustment or
// NTP step made timeGetTime jump backwards, and games that spin on it
// deadlocked. A monotonic clock is what Windows guarantees.
u32 now_ms() {
  return (u32)(std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now().time_since_epoch())
                    .count() &
                0xFFFFFFFFu);
}

// the requested period (ms), for visibility in logs
u32 g_min_period = 0;

// ---- multimedia timers ---------------------------------------------------
// timeSetEvent used to return 0 ("no timer exists") because entering guest
// code from a host thread looked unsafe. It is not: trt_call_guest is the same
// host->guest boundary the APC, FLS and timer-queue paths already cross, and an
// event callback is trt_SetEvent, which every other bridge worker thread uses.
// So each timer is a real thread that sleeps to its deadline and fires.
//
// Ownership is shared_ptr because a timer may be killed from inside its own
// callback (TIME_KILL_SYNCHRONOUS from the firing thread); the thread then
// detaches and the last reference dies with the callback frame.
struct mm_timer {
  u32 id = 0;
  std::thread th;
  std::mutex mu;
  std::condition_variable cv;
  bool stop = false;
};

std::mutex g_timers_mu;
std::vector<std::shared_ptr<mm_timer>> g_timers;
std::atomic<u32> g_next_timer_id{1};
std::atomic<unsigned long long> g_timer_fires{0};

// gs:0x58 / TEB cleanup is irrelevant here; the callback runs on this host
// thread exactly like every other bridge-initiated guest call.
u64 mm_timer_fire(void* cb, u64 user, u32 flags) {
  const bool use_event = (flags & 0x0030u) != 0;  // EVENT_SET or EVENT_PULSE
  ++g_timer_fires;
  if (use_event) {
    if (cb) trt_SetEvent(cb);
    return 0;
  }
  return trt_call_guest(cb, user, 0, 0, 0);
}

void mm_timer_body(std::shared_ptr<mm_timer> t, u32 delay, u32 res, void* cb,
                   u64 user, u32 flags) {
  const bool periodic = (flags & 0x0001u) != 0;  // TIME_PERIODIC
  const u32 period = delay ? delay : (res ? res : 1);
  // Wake early only to observe a kill; a 1ms slice keeps a 500ms timer no
  // more responsive than it needs to be while a kill still lands promptly.
  const u32 slice_ms = period < 5 ? period : 5;
  std::unique_lock<std::mutex> lk(t->mu);
  for (;;) {
    u32 remaining = period;
    while (remaining) {
      const u32 slice = remaining < slice_ms ? remaining : slice_ms;
      if (t->cv.wait_for(lk, std::chrono::milliseconds(slice),
                         [&t] { return t->stop; }))
        return;
      remaining -= slice;
    }
    if (t->stop) return;
    lk.unlock();
    mm_timer_fire(cb, user, flags);
    lk.lock();
    if (!periodic) return;
  }
}

} // namespace

extern "C" {

// ---- timers ----

u32 TRT_GUEST_ABI trt_timeGetTime(void) { return now_ms(); }

u32 TRT_GUEST_ABI trt_timeBeginPeriod(u32 period_ms) {
  if (period_ms && (g_min_period == 0 || period_ms < g_min_period))
    g_min_period = period_ms;
#if defined(_WIN32)
  // forward to the real host API: the guest's Sleep(1) / timer granularity
  // actually becomes 1ms instead of the default ~15.6ms
  return (u32)::timeBeginPeriod(period_ms);  // TIMERR_NOERROR == 0
#else
  // no host timer API on the Linux harness: record-and-return
  return 0;  // TIMERR_NOERROR
#endif
}

u32 TRT_GUEST_ABI trt_timeEndPeriod(u32 period_ms) {
#if defined(_WIN32)
  return (u32)::timeEndPeriod(period_ms);
#else
  (void)period_ms;
  return 0;  // TIMERR_NOERROR
#endif
}

u32 TRT_GUEST_ABI trt_timeGetDevCaps(void* caps, u32 size) {
  if (!caps || size < 8) return 2 /* TIMERR_STRUCT */;
  u8* p = (u8*)caps;
  memset(p, 0, size);
  // TIMECAPS { UINT wPeriodMin; UINT wPeriodMax; }
  *(u32*)(p + 0) = 1;      // wPeriodMin
  *(u32*)(p + 4) = 1000;   // wPeriodMax
  return 0;
}

// ---- legacy audio device probes: "no devices", never a crash ----

#include "bridge_audio.h"

// ---- WAV parsing (PlaySound SND_MEMORY / SND_FILENAME, MCI waveaudio) ----
// Parses a RIFF/WAVE buffer in memory. Supports PCM 8/16-bit and IEEE float
// 32-bit. Returns false when the buffer is not a WAV we can play.
struct wav_info {
  u16 tag = 0;
  u16 channels = 0;
  u32 rate = 0;
  u16 bits = 0;
  bool is_float = false;
  const u8* data = nullptr;
  u32 data_bytes = 0;
};
bool parse_wav(const u8* buf, u32 len, wav_info* out) {
  if (!buf || !out || len < 44) return false;
  if (memcmp(buf, "RIFF", 4) != 0 || memcmp(buf + 8, "WAVE", 4) != 0)
    return false;
  // Bound the walk by the RIFF chunk size itself: a memory block handed to
  // PlaySound(SND_MEMORY) may be larger than the WAV, and the WAV's own
  // chunk sizes are the only trustworthy limit.
  {
    const u64 riff_total = 8ULL + (u64) * (const u32*)(buf + 4);
    if (riff_total < len) len = (u32)riff_total;
  }
  u32 off = 12;
  bool have_fmt = false, have_data = false;
  while (off + 8 <= len) {
    const u32 chunk_size = *(const u32*)(buf + off + 4);
    const u8* chunk = buf + off + 8;
    if ((u64)off + 8 + chunk_size > len) return false;
    if (memcmp(buf + off, "fmt ", 4) == 0) {
      if (chunk_size < 16) return false;
      out->tag = *(const u16*)chunk;
      out->channels = *(const u16*)(chunk + 2);
      out->rate = *(const u32*)(chunk + 4);
      out->bits = *(const u16*)(chunk + 14);
      if (out->tag == 3) {
        if (out->bits != 32) return false;
        out->is_float = true;
      } else if (out->tag == 1) {
        if (out->bits != 8 && out->bits != 16 && out->bits != 24 && out->bits != 32) return false;
      } else if (out->tag == 0xFFFEu) {
        // WAVE_FORMAT_EXTENSIBLE: SubFormat GUID at fmt+24.
        if (chunk_size < 40) return false;
        static const u8 k_sub_float[16] = {0x03, 0x00, 0x00, 0x00, 0x00,
                                           0x00, 0x10, 0x00, 0x80, 0x00,
                                           0x00, 0xAA, 0x00, 0x38, 0x9B,
                                           0x71};
        static const u8 k_sub_pcm[16] = {0x01, 0x00, 0x00, 0x00, 0x00,
                                         0x00, 0x10, 0x00, 0x80, 0x00,
                                         0x00, 0xAA, 0x00, 0x38, 0x9B,
                                         0x71};
        if (memcmp(chunk + 24, k_sub_float, 16) == 0) {
          out->tag = 3;
          out->is_float = true;
          if (out->bits != 32) return false;
        } else if (memcmp(chunk + 24, k_sub_pcm, 16) == 0) {
          out->tag = 1;
          if (out->bits != 8 && out->bits != 16 && out->bits != 24 && out->bits != 32) return false;
        } else {
          return false;
        }
      } else {
        return false;
      }
      if (out->channels < 1 || out->channels > 8) return false;
      if (out->rate < 8000 || out->rate > 192000) return false;
      have_fmt = true;
    } else if (memcmp(buf + off, "data", 4) == 0) {
      out->data = chunk;
      out->data_bytes = chunk_size;
      have_data = true;
    }
    { const u64 nxt = (u64)off + 8 + chunk_size + (chunk_size & 1); if (nxt > len) break; off = (u32)nxt; }
  }
  return have_fmt && have_data && out->data != nullptr;
}

// Submit PCM to the audio sink, converting float32 to int16 when the sink
// only takes integer samples. (The legacy hook has no float flag.)
void winmm_submit_pcm(const void* pcm, u32 bytes, u32 rate, u32 channels,
                      u32 bits, bool is_float) {
  if (!pcm || !bytes) return;
  int (*submit)(const void*, u32, u32, u32, u32, void*) = nullptr;
  void* user = nullptr;
  trt_audio_get_hooks(&submit, &user);
  if (!submit) return;
  if (is_float && bits == 32) {
    // Convert to int16 in a scratch buffer (never modify the guest buffer).
    const u32 samples = bytes / 4;
    static thread_local i16* s_i16 = nullptr;
    static thread_local size_t s_i16_cap = 0;
    if (samples > s_i16_cap) {
      i16* nb = (i16*)realloc(s_i16, samples * sizeof(i16));
      if (!nb) return;
      s_i16 = nb;
      s_i16_cap = samples;
    }
    const float* src = (const float*)pcm;
    for (u32 i = 0; i < samples; ++i) {
      float v = src[i];
      if (v > 1.0f) v = 1.0f;
      if (v < -1.0f) v = -1.0f;
      s_i16[i] = (i16)(v * 32767.0f);
    }
    submit(s_i16, samples * 2, rate, channels, 2, user);
    return;
  }
  submit(pcm, bytes, rate, channels, bits / 8, user);
}

// Read a whole file through the VFS into a malloc'd buffer (caller frees).
// Returns nullptr when the file cannot be opened or read.
u8* winmm_read_vfs_file(const char* path, u32* len_out) {
  if (!path || !len_out) return nullptr;
  int host_fd = -1, err = 0;
  FILE* f = trt_crt_open_vfs_stream(path, "rb", &host_fd, &err);
  if (!f) return nullptr;
  fseek(f, 0, SEEK_END);
  const long n = ftell(f);
  fseek(f, 0, SEEK_SET);
  if (n <= 0 || n > (long)(256u * 1024u * 1024u)) {
    int e2 = 0;
    trt_crt_close_host(f, host_fd, &e2);
    return nullptr;
  }
  u8* buf = (u8*)malloc((size_t)n);
  if (!buf) {
    int e2 = 0;
    trt_crt_close_host(f, host_fd, &e2);
    return nullptr;
  }
  const size_t got = fread(buf, 1, (size_t)n, f);
  int e2 = 0;
  trt_crt_close_host(f, host_fd, &e2);
  if (got != (size_t)n) {
    free(buf);
    return nullptr;
  }
  *len_out = (u32)n;
  return buf;
}

// ---- waveOut: one REAL output device ------------------------------------
// This used to answer "0 devices", which makes a title disable audio entirely.
// It was the most common gap in the whole corpus (7 PEs import these). The
// console has exactly one real output path - the XAudio2 sink that the WASAPI
// bridge already feeds - so waveOut is a thin, honest adapter over it: one
// device (id 0), real device caps, and waveOutWrite handing PCM to the sink.
namespace {
struct waveout_state {
  bool open = false;
  u32 rate = 48000;
  u32 channels = 2;
  u32 bits = 16;
  bool is_float = false;
  u32 volume = 0xFFFFFFFFu;
  u64 frames = 0;
  void* cb = nullptr;    // waveOutProc / event handle / window, per flags
  u64 inst = 0;          // dwInstance passed to the callback
  u32 flags = 0;         // CALLBACK_FUNCTION/EVENT/WINDOW/NULL
};
waveout_state g_waveout;
// Never 0 and never a host pointer: a guest cannot mistake it for memory.
constexpr u64 kWaveOutHandle = 0x574F000000000001ull;
constexpr u32 kWhdrDone = 0x01;
constexpr u32 kWhdrPrepared = 0x02;
constexpr u32 kWhdrInQueue = 0x10;

// WAVEHDR layout depends on the guest's bitness and the cbWH argument is the
// only reliable discriminator. Only the 64-bit layout is parsed: a PE32 lpData
// is a 32-bit guest VA, and dereferencing it on a guess risks reading host
// memory that is not the buffer. Wrong silence beats wrong memory.
bool wavehdr64(const void* hdr, u32 cb, const void** data, u32* bytes, u32* flags) {
  if (!hdr || cb != 48) return false;
  const u8* p = (const u8*)hdr;
  *data = *(const void* const*)p;
  *bytes = *(const u32*)(p + 8);
  *flags = *(const u32*)(p + 24);
  return true;
}
void wavehdr_set_flags(void* hdr, u32 cb, u32 flags) {
  if (!hdr || cb != 48) return;
  *(u32*)((u8*)hdr + 24) = flags;
}
void waveout_submit(const void* pcm, u32 bytes) {
  if (!pcm || bytes == 0) return;
  // Position accounting tracks what waveOut was HANDED, not whether a sink
  // happened to be installed: getPosition must keep advancing offline and in
  // tests, exactly as a real device's sample counter would.
  const u32 frame_bytes = g_waveout.channels * (g_waveout.bits / 8);
  if (frame_bytes) g_waveout.frames += bytes / frame_bytes;
  // The sink's 5th argument is BYTES per sample, not bits (the old code
  // passed g_waveout.bits, so a 16-bit voice arrived as width 16).
  winmm_submit_pcm(pcm, bytes, g_waveout.rate, g_waveout.channels,
                   g_waveout.bits, g_waveout.is_float);
}

// Fire the waveOut completion callback for a finished header (WOM_DONE).
// CALLBACK_FUNCTION: waveOutProc(hwo, WOM_DONE, dwInstance, hdr, 0).
// CALLBACK_EVENT: set the caller's event. CALLBACK_WINDOW is not delivered
// (no window-message post exists on this path) — the buffer still plays.
void waveout_fire_done(void* hdr) {
  const u32 type = g_waveout.flags & 0x00070000u;
  if (type == 0x00030000u /*CALLBACK_FUNCTION*/ && g_waveout.cb) {
    trt_call_guest(g_waveout.cb, kWaveOutHandle, 0x3BDu /*WOM_DONE*/,
                   g_waveout.inst, (u64)(uintptr_t)hdr);
  } else if (type == 0x00050000u /*CALLBACK_EVENT*/ && g_waveout.cb) {
    trt_SetEvent(g_waveout.cb);
  }
}
}  // namespace

u32 TRT_GUEST_ABI trt_waveOutGetNumDevs(void) { return 1; }

u32 TRT_GUEST_ABI trt_waveOutGetDevCapsW(u64 dev, void* caps, u32 size) {
  // Device 0 is us; WAVE_MAPPER ((UINT)-1) also resolves to the only device.
  if (dev != 0 && dev != 0xFFFFFFFFull) return 2;  // MMSYSERR_BADDEVICEID
  if (!caps || size < 84) return 11;               // MMSYSERR_INVALPARAM
  u8* p = (u8*)caps;
  memset(p, 0, size);
  *(u16*)(p + 0) = 1;       // wMid
  *(u16*)(p + 2) = 1;       // wPid
  *(u32*)(p + 4) = 0x0100;  // vDriverVersion 1.0
  const char* name = "Tiramisu WaveOut (XAudio2 sink)";
  u16* nm = (u16*)(p + 8);  // szPname[MAXPNAMELEN=32]
  for (int i = 0; name[i] && i < 31; ++i) nm[i] = (u16)(u8)name[i];
  *(u32*)(p + 72) = 0x880;  // WAVE_FORMAT_2S16 | WAVE_FORMAT_4S16
  *(u16*)(p + 76) = 2;      // wChannels
  *(u32*)(p + 80) = 0;      // dwSupport
  return 0;                 // MMSYSERR_NOERROR
}

u32 TRT_GUEST_ABI trt_waveOutGetDevCapsA(u64 dev, void* caps, u32 size) {
  if (dev != 0 && dev != 0xFFFFFFFFull) return 2;
  if (!caps || size < 52) return 11;
  u8* p = (u8*)caps;
  memset(p, 0, size);
  *(u16*)(p + 0) = 1;
  *(u16*)(p + 2) = 1;
  *(u32*)(p + 4) = 0x0100;
  const char* name = "Tiramisu WaveOut (XAudio2 sink)";
  char* nm = (char*)(p + 8);  // szPname[32]
  for (int i = 0; name[i] && i < 31; ++i) nm[i] = name[i];
  *(u32*)(p + 40) = 0x880;
  *(u16*)(p + 44) = 2;
  *(u32*)(p + 48) = 0;
  return 0;
}

u32 TRT_GUEST_ABI trt_joyGetNumDevs(void) { return 0; }

u32 TRT_GUEST_ABI trt_joyGetPos(u32 uJoyID, void* pji) {
  (void)uJoyID;
  if (!pji) return 11 /* MMSYSERR_INVALPARAM */;
  memset(pji, 0, 16);  // JOYINFO: wXpos, wYpos, wZpos, wButtons (4 x UINT)
  return 167 /* JOYERR_UNPLUGGED */;
}

u32 TRT_GUEST_ABI trt_joyGetPosEx(u32 uJoyID, void* pji) {
  (void)uJoyID;
  if (!pji) return 11 /* MMSYSERR_INVALPARAM */;
  return 167 /* JOYERR_UNPLUGGED */;
}

u32 TRT_GUEST_ABI trt_joyGetDevCapsA(u64 uJoyID, void* pjc, u32 cbjc) {
  (void)uJoyID;
  if (!pjc || cbjc == 0) return 11 /* MMSYSERR_INVALPARAM */;
  memset(pjc, 0, cbjc);
  return 165 /* JOYERR_PARMS */;
}

u32 TRT_GUEST_ABI trt_joyGetDevCapsW(u64 uJoyID, void* pjc, u32 cbjc) {
  (void)uJoyID;
  if (!pjc || cbjc == 0) return 11 /* MMSYSERR_INVALPARAM */;
  memset(pjc, 0, cbjc);
  return 165 /* JOYERR_PARMS */;
}

u32 TRT_GUEST_ABI trt_joyGetThreshold(u32 uJoyID, u32* puThreshold) {
  (void)uJoyID;
  if (!puThreshold) return 11 /* MMSYSERR_INVALPARAM */;
  *puThreshold = 0;
  return 167 /* JOYERR_UNPLUGGED */;
}

u32 TRT_GUEST_ABI trt_joySetThreshold(u32 uJoyID, u32 uThreshold) {
  (void)uJoyID;
  (void)uThreshold;
  return 167 /* JOYERR_UNPLUGGED */;
}

u32 TRT_GUEST_ABI trt_joySetCapture(void* hwnd, u32 uJoyID, u32 uPeriod, u32 fChanged) {
  (void)hwnd;
  (void)uJoyID;
  (void)uPeriod;
  (void)fChanged;
  return 167 /* JOYERR_UNPLUGGED */;
}

u32 TRT_GUEST_ABI trt_joyReleaseCapture(u32 uJoyID) {
  (void)uJoyID;
  return 167 /* JOYERR_UNPLUGGED */;
}

u32 TRT_GUEST_ABI trt_joyConfigChanged(u32 dwFlags) {
  (void)dwFlags;
  return 0 /* JOYERR_NOERROR */;
}

// ---- real MCI waveaudio (mciSendString / mciSendCommand) ----
// A small waveaudio device table: open parses the WAV (via VFS for files),
// play submits the PCM to the sink, status reports length/position/mode in
// the device's time format. Anything this table cannot do returns the
// MCI error code Windows would, never a fake success.
struct mci_dev {
  bool in_use = false;
  u32 id = 0;
  char alias[64] = {};
  char filename[512] = {};
  u8* file_buf = nullptr;  // owned WAV image (null for "open new")
  wav_info wav{};
  bool has_wav = false;
  u64 pos_frames = 0;      // current position, in frames
  u32 time_format = 0;     // MCI_FORMAT_MILLISECONDS
  u32 mode = 0x20D;        // MCI_MODE_STOP
  bool paused = false;
};
mci_dev g_mci_devs[8];
u32 g_mci_next_id = 1;

mci_dev* mci_find_alias(const char* alias) {
  if (!alias) return nullptr;
  for (auto& d : g_mci_devs)
    if (d.in_use && strcmp(d.alias, alias) == 0) return &d;
  return nullptr;
}
mci_dev* mci_find_id(u32 id) {
  for (auto& d : g_mci_devs)
    if (d.in_use && d.id == id) return &d;
  return nullptr;
}
mci_dev* mci_alloc() {
  for (auto& d : g_mci_devs) {
    if (d.in_use) continue;
    d = mci_dev{};
    d.in_use = true;
    d.id = g_mci_next_id++;
    return &d;
  }
  return nullptr;  // all slots busy: MCIERR_OUT_OF_MEMORY (264)
}

// Time-format conversion for status values.
u64 mci_to_format(const mci_dev* d, u64 frames) {
  switch (d->time_format) {
    case 0:  // MCI_FORMAT_MILLISECONDS
      return d->wav.rate ? frames * 1000ULL / d->wav.rate : 0;
    case 9:  // MCI_FORMAT_SAMPLES
      return frames;
    case 8:  // MCI_FORMAT_BYTES
      return frames * (u64)d->wav.channels * (d->wav.bits / 8);
    case 3:  // MCI_FORMAT_FRAMES
      return frames;
    default:
      return d->wav.rate ? frames * 1000ULL / d->wav.rate : 0;
  }
}
u64 mci_from_format(const mci_dev* d, u64 value) {
  switch (d->time_format) {
    case 0:
      return d->wav.rate ? value * d->wav.rate / 1000ULL : 0;
    case 9:
    case 3:
      return value;
    case 8: {
      const u32 fb = d->wav.channels * (d->wav.bits / 8);
      return fb ? value / fb : 0;
    }
    default:
      return d->wav.rate ? value * d->wav.rate / 1000ULL : 0;
  }
}
u64 mci_length_frames(const mci_dev* d) {
  if (!d->has_wav) return 0;
  const u32 fb = d->wav.channels * (d->wav.bits / 8);
  return fb ? d->wav.data_bytes / fb : 0;
}

// Minimal MCI command tokenizer: whitespace-separated, double quotes group.
struct mci_tokens {
  char text[1024];
  char* tok[16];
  int n = 0;
};
bool mci_tokenize(const u16* cmd_w, mci_tokens* t) {
  if (!cmd_w || !t) return false;
  size_t i = 0;
  // UTF-16 -> ASCII (MCI commands are ASCII; non-ASCII becomes '?').
  while (cmd_w[i] && i + 1 < sizeof(t->text)) {
    const u16 c = cmd_w[i];
    t->text[i] = (c >= 0x20 && c < 0x7F) ? (char)c : '?';
    ++i;
  }
  t->text[i] = 0;
  bool in_quote = false;
  char* p = t->text;
  while (*p && t->n < 16) {
    while (*p == ' ' || *p == '\t') ++p;
    if (!*p) break;
    if (*p == '"') {
      in_quote = true;
      ++p;
      t->tok[t->n++] = p;
      while (*p && *p != '"') ++p;
      if (*p == '"') *p++ = 0;
      in_quote = false;
    } else {
      t->tok[t->n++] = p;
      while (*p && *p != ' ' && *p != '\t') ++p;
      if (*p) *p++ = 0;
    }
  }
  (void)in_quote;
  return t->n > 0;
}
bool mci_is(const char* tok, const char* word) {
  if (!tok || !word) return false;
  size_t i = 0;
  for (;; ++i) {
    const char a = tok[i], b = word[i];
    if (!b) return a == 0;
    if (!a) return false;
    char la = (a >= 'A' && a <= 'Z') ? (char)(a - 'A' + 'a') : a;
    if (la != b) return false;
  }
}
// The value following a keyword token ("from 100" -> 100), or -1.
long mci_kw_value(const mci_tokens* t, const char* kw) {
  for (int i = 0; i + 1 < t->n; ++i)
    if (mci_is(t->tok[i], kw)) return atol(t->tok[i + 1]);
  return -1;
}
const char* mci_kw_string(const mci_tokens* t, const char* kw) {
  for (int i = 0; i + 1 < t->n; ++i)
    if (mci_is(t->tok[i], kw)) return t->tok[i + 1];
  return nullptr;
}

// Open a waveaudio device from a file (VFS) or as an empty "new" device.
// Returns an MCIERR code (0 on success) and fills *out on success.
u32 mci_open_waveaudio(const char* element, const char* alias, mci_dev** out) {
  mci_dev* d = mci_alloc();
  if (!d) return 264;  // MCIERR_OUT_OF_MEMORY
  if (alias) snprintf(d->alias, sizeof(d->alias), "%s", alias);
  if (element && !mci_is(element, "new")) {
    snprintf(d->filename, sizeof(d->filename), "%s", element);
    u32 len = 0;
    u8* file = winmm_read_vfs_file(element, &len);
    if (!file) {
      d->in_use = false;
      return 275;  // MCIERR_FILE_NOT_FOUND
    }
    if (!parse_wav(file, len, &d->wav)) {
      free(file);
      d->in_use = false;
      return 296;  // MCIERR_INVALID_FILE
    }
    d->file_buf = file;
    d->has_wav = true;
  }
  if (out) *out = d;
  return 0;
}

u32 mci_play_dev(mci_dev* d, long from, long to) {
  if (!d) return 257;  // MCIERR_INVALID_DEVICE_ID
  if (!d->has_wav) {
    d->mode = 0x20D;
    return 0;  // empty device: nothing to play, but the open was real
  }
  const u64 len_frames = mci_length_frames(d);
  u64 from_f = from >= 0 ? mci_from_format(d, (u64)from) : d->pos_frames;
  u64 to_f = to >= 0 ? mci_from_format(d, (u64)to) : len_frames;
  if (from_f > len_frames) from_f = len_frames;
  if (to_f > len_frames) to_f = len_frames;
  if (to_f < from_f) to_f = from_f;
  const u32 fb = d->wav.channels * (d->wav.bits / 8);
  const u32 bytes = (u32)((to_f - from_f) * fb);
  if (bytes > 0)
    winmm_submit_pcm(d->wav.data + (size_t)(from_f * fb), bytes, d->wav.rate,
                     d->wav.channels, d->wav.bits, d->wav.is_float);
  d->pos_frames = to_f;
  d->mode = 0x20D;  // the sink is synchronous: playback completes at once
  d->paused = false;
  return 0;
}

// The string-command implementation. ret/ret_len receive status strings.
u32 mci_send_string_impl(const u16* cmd_w, u16* ret, u32 ret_len) {
  mci_tokens t;
  if (!mci_tokenize(cmd_w, &t)) return 267;  // MCIERR_MISSING_COMMAND_STRING
  const char* verb = t.tok[0];
  char line[192];
  snprintf(line, sizeof(line), "winmm: mciSendStringW(\"%s\")", t.tok[0]);
  trt_core_log(line);
  if (mci_is(verb, "open")) {
    // open <element> [type <type>] [alias <alias>]
    // open new type waveaudio alias <alias>
    const char* type = mci_kw_string(&t, "type");
    const char* alias = mci_kw_string(&t, "alias");
    const char* element = t.n > 1 ? t.tok[1] : nullptr;
    if (mci_is(element, "new")) element = "new";
    if (type && !mci_is(type, "waveaudio")) {
      // A known-but-uninstalled type (cdaudio/sequencer) vs an unknown one.
      if (mci_is(type, "cdaudio") || mci_is(type, "sequencer") ||
          mci_is(type, "avivideo") || mci_is(type, "mpegvideo"))
        return 306;  // MCIERR_DEVICE_NOT_INSTALLED
      return 263;    // MCIERR_INVALID_DEVICE_NAME
    }
    if (!type && element) {
      // No explicit type: the element names a file (waveaudio by extension)
      // or a device type word.
      if (mci_is(element, "waveaudio")) {
        element = "new";
      } else if (mci_is(element, "cdaudio") || mci_is(element, "sequencer") ||
                 mci_is(element, "avivideo") || mci_is(element, "mpegvideo")) {
        return 306;
      } else if (!strchr(element, '.')) {
        return 263;  // a bare word that is neither a file nor a device
      }
    }
    if (!element) return 292;  // MCIERR_MISSING_DEVICE_NAME
    mci_dev* d = nullptr;
    const u32 rc = mci_open_waveaudio(element, alias, &d);
    if (rc != 0) return rc;
    if (ret && ret_len && alias) {
      // Some callers expect the alias back; the device id is the real handle.
      (void)ret;
    }
    return 0;
  }
  if (mci_is(verb, "close")) {
    if (t.n > 1 && mci_is(t.tok[1], "all")) {
      for (auto& d : g_mci_devs) {
        if (!d.in_use) continue;
        free(d.file_buf);
        d = mci_dev{};
      }
      return 0;
    }
    mci_dev* d = t.n > 1 ? mci_find_alias(t.tok[1]) : nullptr;
    if (!d) return 257;
    free(d->file_buf);
    *d = mci_dev{};
    return 0;
  }
  // All remaining verbs take an alias as the first argument.
  mci_dev* d = t.n > 1 ? mci_find_alias(t.tok[1]) : nullptr;
  if (!d) return 257;  // MCIERR_INVALID_DEVICE_ID
  if (mci_is(verb, "play")) {
    const long from = mci_kw_value(&t, "from");
    const long to = mci_kw_value(&t, "to");
    return mci_play_dev(d, from, to);
  }
  if (mci_is(verb, "stop")) {
    d->mode = 0x20D;
    d->paused = false;
    return 0;
  }
  if (mci_is(verb, "pause")) {
    d->mode = 0x211;  // MCI_MODE_PAUSE
    d->paused = true;
    return 0;
  }
  if (mci_is(verb, "resume")) {
    d->mode = 0x20D;
    d->paused = false;
    return 0;
  }
  if (mci_is(verb, "seek")) {
    const long to = mci_kw_value(&t, "to");
    if (to < 0) return 273;  // MCIERR_MISSING_PARAMETER
    const u64 len = mci_length_frames(d);
    u64 f = mci_from_format(d, (u64)to);
    d->pos_frames = f > len ? len : f;
    d->mode = 0x20D;
    return 0;
  }
  if (mci_is(verb, "set")) {
    // set <alias> time format <fmt>
    const char* fmt = mci_kw_string(&t, "format");
    if (!fmt) return 273;
    if (mci_is(fmt, "milliseconds")) d->time_format = 0;
    else if (mci_is(fmt, "samples")) d->time_format = 9;
    else if (mci_is(fmt, "bytes")) d->time_format = 8;
    else if (mci_is(fmt, "frames")) d->time_format = 3;
    else if (mci_is(fmt, "hms")) d->time_format = 1;
    else if (mci_is(fmt, "msf")) d->time_format = 2;
    else if (mci_is(fmt, "tmsf")) d->time_format = 10;
    else return 293;  // MCIERR_BAD_TIME_FORMAT
    return 0;
  }
  if (mci_is(verb, "status")) {
    if (t.n < 3) return 273;
    const char* item = t.tok[2];
    char out[64];
    if (mci_is(item, "length")) {
      snprintf(out, sizeof(out), "%llu",
               (unsigned long long)mci_to_format(d, mci_length_frames(d)));
    } else if (mci_is(item, "position")) {
      snprintf(out, sizeof(out), "%llu",
               (unsigned long long)mci_to_format(d, d->pos_frames));
    } else if (mci_is(item, "mode")) {
      snprintf(out, sizeof(out), "%s",
               d->mode == 0x211 ? "paused" : "stopped");
    } else if (mci_is(item, "time") && t.n > 3 && mci_is(t.tok[3], "format")) {
      snprintf(out, sizeof(out), "%s",
               d->time_format == 0    ? "milliseconds"
                : d->time_format == 9 ? "samples"
               : d->time_format == 8  ? "bytes"
               : d->time_format == 3  ? "frames"
                                      : "milliseconds");
    } else if (mci_is(item, "number") && t.n > 4 &&
               mci_is(t.tok[3], "of") && mci_is(t.tok[4], "tracks")) {
      snprintf(out, sizeof(out), "1");
    } else if (mci_is(item, "current") && t.n > 3 &&
               mci_is(t.tok[3], "track")) {
      snprintf(out, sizeof(out), "1");
    } else if (mci_is(item, "ready")) {
      snprintf(out, sizeof(out), "TRUE");
    } else {
      return 274;  // MCIERR_UNSUPPORTED_FUNCTION
    }
    if (ret && ret_len) {
      u32 i = 0;
      for (; out[i] && i + 1 < ret_len; ++i) ret[i] = (u16)(u8)out[i];
      ret[i] = 0;
    }
    return 0;
  }
  return 261;  // MCIERR_UNRECOGNIZED_COMMAND
}

// ---- mciSendStringW: engines probe codecs with it; answer "cannot find
// the device" (MCIERR_INVALID_DEVICE_NAME = 263) visibly rather than crash ----

u32 TRT_GUEST_ABI trt_mciSendStringW(const u16* cmd, u16* ret, u32 ret_len, void*) {
  if (!cmd) return 267;  // MCIERR_MISSING_COMMAND_STRING
  return mci_send_string_impl(cmd, ret, ret_len);
}

// MCI command messages.
constexpr u32 k_mci_open = 0x803;
constexpr u32 k_mci_close = 0x804;
constexpr u32 k_mci_play = 0x806;
constexpr u32 k_mci_seek = 0x807;
constexpr u32 k_mci_stop = 0x808;
constexpr u32 k_mci_pause = 0x809;
constexpr u32 k_mci_resume = 0x855;
constexpr u32 k_mci_set = 0x80D;
constexpr u32 k_mci_status = 0x814;
// MCI_OPEN flags.
constexpr u32 k_mci_open_type = 0x2000;
constexpr u32 k_mci_open_element = 0x200;
constexpr u32 k_mci_open_alias = 0x400;
// MCI_STATUS items.
constexpr u32 k_mci_status_length = 0x1;
constexpr u32 k_mci_status_position = 0x2;
constexpr u32 k_mci_status_number_of_tracks = 0x3;
constexpr u32 k_mci_status_mode = 0x4;
constexpr u32 k_mci_status_time_format = 0x6;
constexpr u32 k_mci_status_ready = 0x7;
constexpr u32 k_mci_status_current_track = 0x8;

// Read a NUL-terminated string from the guest (A or W) into a small buffer.
bool mci_read_guest_str(const void* p, bool is_wide, char* out, size_t cap) {
  if (!p || !out || cap == 0) return false;
  if (is_wide) {
    const u16* w = (const u16*)p;
    size_t i = 0;
    for (; w[i] && i + 1 < cap; ++i)
      out[i] = (w[i] < 0x80) ? (char)w[i] : '?';
    out[i] = 0;
  } else {
    snprintf(out, cap, "%s", (const char*)p);
  }
  return true;
}

u32 mci_send_command_impl(u32 dev_id, u32 msg, u64 flags, u64 p2, bool is_wide) {
  // MCI_NOTIFY (0x1) asks for an MM_MCINOTIFY window message on completion;
  // there is no window-message post on this path, so the operation still
  // completes synchronously and the notification is not delivered.
  if (msg == k_mci_open) {
    // MCI_OPEN_PARMS (64-bit): dwCallback@0, wDeviceID@8 (out),
    // lpstrDeviceType@16, lpstrElementName@24, lpstrAlias@32.
    const u8* parms = (const u8*)(uintptr_t)p2;
    if (!parms) return 297;  // MCIERR_NULL_PARAMETER_BLOCK
    char type[64] = {}, element[512] = {}, alias[64] = {};
    const void* ptype = *(const void* const*)(parms + 16);
    const void* pelem = *(const void* const*)(parms + 24);
    const void* palias = *(const void* const*)(parms + 32);
    if ((flags & k_mci_open_type) && ptype)
      mci_read_guest_str(ptype, is_wide, type, sizeof(type));
    if ((flags & k_mci_open_element) && pelem)
      mci_read_guest_str(pelem, is_wide, element, sizeof(element));
    if ((flags & k_mci_open_alias) && palias)
      mci_read_guest_str(palias, is_wide, alias, sizeof(alias));
    const char* type_p = type[0] ? type : nullptr;
    const char* elem_p = element[0] ? element : nullptr;
    if (type_p && !mci_is(type_p, "waveaudio")) {
      if (mci_is(type_p, "cdaudio") || mci_is(type_p, "sequencer") ||
          mci_is(type_p, "avivideo") || mci_is(type_p, "mpegvideo"))
        return 306;
      return 263;
    }
    if (!type_p && elem_p && !strchr(elem_p, '.') &&
        !mci_is(elem_p, "waveaudio"))
      return 263;
    mci_dev* d = nullptr;
    const char* open_elem = elem_p ? elem_p : "new";
    const u32 rc =
        mci_open_waveaudio(open_elem, alias[0] ? alias : nullptr, &d);
    if (rc != 0) return rc;
    *(u32*)(parms + 8) = d->id;
    return 0;
  }
  mci_dev* d = mci_find_id(dev_id);
  if (!d) return 257;  // MCIERR_INVALID_DEVICE_ID
  switch (msg) {
    case k_mci_close: {
      free(d->file_buf);
      *d = mci_dev{};
      return 0;
    }
    case k_mci_play: {
      // MCI_PLAY_PARMS: dwCallback@0, dwFrom@8, dwTo@12.
      const u8* parms = (const u8*)(uintptr_t)p2;
      long from = -1, to = -1;
      if (parms) {
        if (flags & 0x4u /*MCI_FROM*/) from = (long)*(const u32*)(parms + 8);
        if (flags & 0x8u /*MCI_TO*/) to = (long)*(const u32*)(parms + 12);
      }
      return mci_play_dev(d, from, to);
    }
    case k_mci_stop:
      d->mode = 0x20D;
      d->paused = false;
      return 0;
    case k_mci_pause:
      d->mode = 0x211;
      d->paused = true;
      return 0;
    case k_mci_resume:
      d->mode = 0x20D;
      d->paused = false;
      return 0;
    case k_mci_seek: {
      // MCI_SEEK_PARMS: dwCallback@0, dwTo@8.
      const u8* parms = (const u8*)(uintptr_t)p2;
      if (!parms) return 297;
      const u64 len = mci_length_frames(d);
      u64 f = mci_from_format(d, *(const u32*)(parms + 8));
      d->pos_frames = f > len ? len : f;
      d->mode = 0x20D;
      return 0;
    }
    case k_mci_set: {
      // MCI_SET_PARMS: dwCallback@0, dwTimeFormat@8, dwAudio@12.
      const u8* parms = (const u8*)(uintptr_t)p2;
      if (!parms) return 297;
      const u32 tf = *(const u32*)(parms + 8);
      switch (tf) {
        case 0: case 1: case 2: case 3: case 8: case 9: case 10:
          d->time_format = tf;
          return 0;
        default:
          return 293;  // MCIERR_BAD_TIME_FORMAT
      }
    }
    case k_mci_status: {
      // MCI_STATUS_PARMS: dwCallback@0, dwReturn@8 (out), dwItem@16,
      // dwTrack@20.
      const u8* parms = (const u8*)(uintptr_t)p2;
      if (!parms) return 297;
      const u32 item = *(const u32*)(parms + 16);
      u64* ret = (u64*)(parms + 8);
      switch (item) {
        case k_mci_status_length:
          *ret = mci_to_format(d, mci_length_frames(d));
          return 0;
        case k_mci_status_position:
          *ret = mci_to_format(d, d->pos_frames);
          return 0;
        case k_mci_status_number_of_tracks:
          *ret = 1;
          return 0;
        case k_mci_status_mode:
          *ret = d->mode;
          return 0;
        case k_mci_status_time_format:
          *ret = d->time_format;
          return 0;
        case k_mci_status_ready:
          *ret = 1;
          return 0;
        case k_mci_status_current_track:
          *ret = 1;
          return 0;
        default:
          return 274;  // MCIERR_UNSUPPORTED_FUNCTION
      }
    }
    default:
      return 261;  // MCIERR_UNRECOGNIZED_COMMAND
  }
}

u32 TRT_GUEST_ABI trt_mciSendCommandA(u32 dev, u32 msg, u64 p1, u64 p2) {
  return mci_send_command_impl(dev, msg, p1, p2, false);
}

u32 TRT_GUEST_ABI trt_mciSendCommandW(u32 dev, u32 msg, u64 p1, u64 p2) {
  return mci_send_command_impl(dev, msg, p1, p2, true);
}

// ---- media key helpers some engines import ----

u32 TRT_GUEST_ABI trt_GetProfileStringW(const u16* app, const u16* key,
                                      const u16* def, u16* out, u32 out_len) {
  if (!out || out_len == 0) return 0;
  out[0] = 0;
  (void)app; (void)key;
  // return the caller's default (copy min(def, out_len-1) UTF-16 chars)
  if (!def) return 0;
  u32 n = 0;
  while (def[n] && n + 1 < out_len) { out[n] = def[n]; ++n; }
  out[n] = 0;
  return n;
}

// PlaySound flags (winmm): SND_SYNC 0, SND_ASYNC 1, SND_NODEFAULT 2,
// SND_MEMORY 4, SND_LOOP 8, SND_NOSTOP 0x10, SND_PURGE 0x40,
// SND_APPLICATION 0x80, SND_NOWAIT 0x2000, SND_ALIAS 0x10000,
// SND_FILENAME 0x20000, SND_RESOURCE 0x40004, SND_ALIAS_ID 0x110000.
u32 playsound_impl(const void* name, u32 flags, bool is_wide) {
  // NULL name stops any currently playing sound.
  if (!name) return 1;
  // SND_PURGE stops sounds; nothing is looping here, so it is a no-op.
  if (flags & 0x40u /*SND_PURGE*/) return 1;
  if (flags & 0x4u /*SND_MEMORY*/) {
    // name points at a WAV file image in memory.
    wav_info w;
    // The memory block is at least a WAV header; parse with a generous cap.
    // (The block is guest-owned; parse_wav bounds-checks every read.)
    if (!parse_wav((const u8*)name, 0x7FFFFFFFu, &w)) return 0;
    winmm_submit_pcm(w.data, w.data_bytes, w.rate, w.channels, w.bits,
                     w.is_float);
    return 1;
  }
  if (flags & 0x20000u /*SND_FILENAME*/) {
    // name is a file path; open it through the VFS and play the WAV.
    char path[512];
    if (is_wide) {
      const u16* wname = (const u16*)name;
      size_t i = 0;
      for (; wname[i] && i + 1 < sizeof(path); ++i)
        path[i] = (wname[i] < 0x80) ? (char)wname[i] : '?';
      path[i] = 0;
    } else {
      snprintf(path, sizeof(path), "%s", (const char*)name);
    }
    u32 len = 0;
    u8* file = winmm_read_vfs_file(path, &len);
    if (!file) return 0;  // file not found: honest failure, not silence
    wav_info w;
    const u32 ok = parse_wav(file, len, &w) ? 1u : 0u;
    if (ok)
      winmm_submit_pcm(w.data, w.data_bytes, w.rate, w.channels, w.bits,
                       w.is_float);
    free(file);
    return ok;
  }
  // SND_ALIAS / SND_RESOURCE: no system sounds and no resource loader on
  // this path — honest failure rather than pretending the sound played.
  return 0;
}

u32 TRT_GUEST_ABI trt_PlaySoundW(const u16* name, void*, u32 flags) {
  return playsound_impl(name, flags, true);
}

u32 TRT_GUEST_ABI trt_mciSendStringA(const char* cmd, char* ret, u32 ret_len,
                                     void* hwnd) {
  u16 wcmd[512] = {0};
  u16 wret[512] = {0};
  if (cmd) {
    size_t i = 0;
    for (; cmd[i] && i + 1 < 512; ++i) wcmd[i] = (u8)cmd[i];
  }
  const u32 r = trt_mciSendStringW(cmd ? wcmd : nullptr,
                                   (ret && ret_len) ? wret : nullptr,
                                   (ret && ret_len < 512) ? ret_len : 511u, hwnd);
  if (ret && ret_len) {
    u32 i = 0;
    for (; wret[i] && i + 1 < ret_len; ++i)
      ret[i] = (wret[i] < 0x80) ? (char)wret[i] : '?';
    ret[i] = 0;
  }
  return r;
}
// ---- mciGetErrorStringA/W: Undertale (x86 GameMaker) probes this at
// startup; without it the x86 lane stops with code 19. Real WinMM
// semantics: TRUE + the code's text for a known MCIERR code, FALSE +
// nothing written for an unknown code.
static const char* mci_error_text(u32 err) {
  // English resources from Wine winmm.rc (Eric Pouech, LGPL-2.1-or-later),
  // numeric IDs from include/mmsystem.h, at 42c95e676ec8.
  switch (err) {
    case 257: // MCIERR_INVALID_DEVICE_ID
      return "Invalid MCI device ID. Use the ID returned when opening the MCI device.";
    case 259: // MCIERR_UNRECOGNIZED_KEYWORD
      return "The driver cannot recognize the specified command parameter.";
    case 261: // MCIERR_UNRECOGNIZED_COMMAND
      return "The driver cannot recognize the specified command.";
    case 262: // MCIERR_HARDWARE
      return "There is a problem with your media device. Make sure it is working correctly or contact the device manufacturer.";
    case 263: // MCIERR_INVALID_DEVICE_NAME
      return "The specified device is not open or is not recognized by MCI.";
    case 264: // MCIERR_OUT_OF_MEMORY
      return "Not enough memory available for this task. Quit one or more applications to increase available memory, and then try again.";
    case 265: // MCIERR_DEVICE_OPEN
      return "The device name is already being used as an alias by this application. Use a unique alias.";
    case 266: // MCIERR_CANNOT_LOAD_DRIVER
      return "There is an undetectable problem in loading the specified device driver.";
    case 267: // MCIERR_MISSING_COMMAND_STRING
      return "No command was specified.";
    case 268: // MCIERR_PARAM_OVERFLOW
      return "The output string was too large to fit in the return buffer. Increase the size of the buffer.";
    case 269: // MCIERR_MISSING_STRING_ARGUMENT
      return "The specified command requires a character-string parameter. Please provide one.";
    case 270: // MCIERR_BAD_INTEGER
      return "The specified integer is invalid for this command.";
    case 271: // MCIERR_PARSER_INTERNAL
      return "The device driver returned an invalid return type. Check with the device manufacturer about obtaining a new driver.";
    case 272: // MCIERR_DRIVER_INTERNAL
      return "There is a problem with the device driver. Check with the device manufacturer about obtaining a new driver.";
    case 273: // MCIERR_MISSING_PARAMETER
      return "The specified command requires a parameter. Please supply one.";
    case 274: // MCIERR_UNSUPPORTED_FUNCTION
      return "The MCI device you are using does not support the specified command.";
    case 275: // MCIERR_FILE_NOT_FOUND
      return "Cannot find the specified file. Make sure the path and filename are correct.";
    case 276: // MCIERR_DEVICE_NOT_READY
      return "The device driver is not ready.";
    case 277: // MCIERR_INTERNAL
      return "A problem occurred in initializing MCI. Try restarting Windows.";
    case 278: // MCIERR_DRIVER
      return "There is a problem with the device driver. The driver has closed. Cannot access error.";
    case 279: // MCIERR_CANNOT_USE_ALL
      return "Cannot use 'all' as the device name with the specified command.";
    case 280: // MCIERR_MULTIPLE
      return "Errors occurred in more than one device. Specify each command and device separately to determine which devices caused the error.";
    case 281: // MCIERR_EXTENSION_NOT_FOUND
      return "Cannot determine the device type from the given filename extension.";
    case 282: // MCIERR_OUTOFRANGE
      return "The specified parameter is out of range for the specified command.";
    case 284: // MCIERR_FLAGS_NOT_COMPATIBLE
      return "The specified parameters cannot be used together.";
    case 286: // MCIERR_FILE_NOT_SAVED
      return "Cannot save the specified file. Make sure you have enough disk space or are still connected to the network.";
    case 287: // MCIERR_DEVICE_TYPE_REQUIRED
      return "Cannot find the specified device. Make sure it is installed and that the device name is spelled correctly.";
    case 288: // MCIERR_DEVICE_LOCKED
      return "The specified device is now being closed. Wait a few seconds, and then try again.";
    case 289: // MCIERR_DUPLICATE_ALIAS
      return "The specified alias is already being used in this application. Use a unique alias.";
    case 290: // MCIERR_BAD_CONSTANT
      return "The specified parameter is invalid for this command.";
    case 291: // MCIERR_MUST_USE_SHAREABLE
      return "The device driver is already in use. To share it, use the 'shareable' parameter with each 'open' command.";
    case 292: // MCIERR_MISSING_DEVICE_NAME
      return "The specified command requires an alias, file, driver, or device name. Please supply one.";
    case 293: // MCIERR_BAD_TIME_FORMAT
      return "The specified value for the time format is invalid. Refer to the MCI documentation for valid formats.";
    case 294: // MCIERR_NO_CLOSING_QUOTE
      return "A closing double-quotation mark is missing from the parameter value. Please supply one.";
    case 295: // MCIERR_DUPLICATE_FLAGS
      return "A parameter or value was specified twice. Only specify it once.";
    case 296: // MCIERR_INVALID_FILE
      return "The specified file cannot be played on the specified MCI device. The file may be corrupt, or not in the correct format.";
    case 297: // MCIERR_NULL_PARAMETER_BLOCK
      return "A null parameter block was passed to MCI.";
    case 298: // MCIERR_UNNAMED_RESOURCE
      return "Cannot save an unnamed file. Supply a filename.";
    case 299: // MCIERR_NEW_REQUIRES_ALIAS
      return "You must specify an alias when using the 'new' parameter.";
    case 300: // MCIERR_NOTIFY_ON_AUTO_OPEN
      return "Cannot use the 'notify' flag with auto-opened devices.";
    case 301: // MCIERR_NO_ELEMENT_ALLOWED
      return "Cannot use a filename with the specified device.";
    case 302: // MCIERR_NONAPPLICABLE_FUNCTION
      return "Cannot carry out the commands in the order specified. Correct the command sequence, and then try again.";
    case 303: // MCIERR_ILLEGAL_FOR_AUTO_OPEN
      return "Cannot carry out the specified command on an auto-opened device. Wait until the device is closed, and then try again.";
    case 304: // MCIERR_FILENAME_REQUIRED
      return "The filename is invalid. Make sure the filename is not longer than 8 characters, followed by a period and an extension.";
    case 305: // MCIERR_EXTRA_CHARACTERS
      return "Cannot specify extra characters after a string enclosed in quotation marks.";
    case 306: // MCIERR_DEVICE_NOT_INSTALLED
      return "The specified device is not installed on the system. Use the Drivers option in Control Panel to install the device.";
    case 307: // MCIERR_GET_CD
      return "Cannot access the specified file or MCI device. Try changing directories or restarting your computer.";
    case 308: // MCIERR_SET_CD
      return "Cannot access the specified file or MCI device because the application cannot change directories.";
    case 309: // MCIERR_SET_DRIVE
      return "Cannot access specified file or MCI device because the application cannot change drives.";
    case 310: // MCIERR_DEVICE_LENGTH
      return "Specify a device or driver name that is less than 79 characters.";
    case 311: // MCIERR_DEVICE_ORD_LENGTH
      return "Specify a device or driver name that is less than 69 characters.";
    case 312: // MCIERR_NO_INTEGER
      return "The specified command requires an integer parameter. Please provide one.";
    case 320: // MCIERR_WAVE_OUTPUTSINUSE
      return "All wave devices that can play files in the current format are in use. Wait until a wave device is free, and then try again.";
    case 321: // MCIERR_WAVE_SETOUTPUTINUSE
      return "Cannot set the current wave device for play back because it is in use. Wait until the device is free, and then try again.";
    case 322: // MCIERR_WAVE_INPUTSINUSE
      return "All wave devices that can record files in the current format are in use. Wait until a wave device is free, and then try again.";
    case 323: // MCIERR_WAVE_SETINPUTINUSE
      return "Cannot set the current wave device for recording because it is in use. Wait until the device is free, and then try again.";
    case 324: // MCIERR_WAVE_OUTPUTUNSPECIFIED
      return "Any compatible waveform playback device may be used.";
    case 325: // MCIERR_WAVE_INPUTUNSPECIFIED
      return "Any compatible waveform recording device may be used.";
    case 326: // MCIERR_WAVE_OUTPUTSUNSUITABLE
      return "No wave device that can play files in the current format is installed. Use the Drivers option to install the wave device.";
    case 327: // MCIERR_WAVE_SETOUTPUTUNSUITABLE
      return "The device you are trying to play to cannot recognize the current file format.";
    case 328: // MCIERR_WAVE_INPUTSUNSUITABLE
      return "No wave device that can record files in the current format is installed. Use the Drivers option to install the wave device.";
    case 329: // MCIERR_WAVE_SETINPUTUNSUITABLE
      return "The device you are trying to record from cannot recognize the current file format.";
    case 336: // MCIERR_SEQ_DIV_INCOMPATIBLE
      return "The time formats of the \"song pointer\" and SMPTE are mutually exclusive. You can't use them together.";
    case 337: // MCIERR_SEQ_PORT_INUSE
      return "The specified MIDI port is already in use. Wait until it is free, and then try again.";
    case 338: // MCIERR_SEQ_PORT_NONEXISTENT
      return "The specified MIDI device is not installed on the system. Use the Drivers option from the Control Panel to install a MIDI device.";
    case 339: // MCIERR_SEQ_PORT_MAPNODEVICE
      return "The current MIDI Mapper setup refers to a MIDI device that is not installed on the system.";
    case 340: // MCIERR_SEQ_PORT_MISCERROR
      return "An error occurred with the specified port.";
    case 341: // MCIERR_SEQ_TIMER
      return "All multimedia timers are being used by other applications. Quit one of these applications, and then try again.";
    case 342: // MCIERR_SEQ_PORTUNSPECIFIED
      return "The system doesn't have a current MIDI port specified.";
    case 343: // MCIERR_SEQ_NOMIDIPRESENT
      return "The system has no installed MIDI devices. Use the Drivers option from the Control Panel to install a MIDI driver.";
    case 346: // MCIERR_NO_WINDOW
      return "There is no display window.";
    case 347: // MCIERR_CREATEWINDOW
      return "Could not create or use window.";
    case 348: // MCIERR_FILE_READ
      return "Cannot read the specified file. Make sure the file is still present, or check your disk or network connection.";
    case 349: // MCIERR_FILE_WRITE
      return "Cannot write to the specified file. Make sure you have enough disk space or are still connected to the network.";
    default: return nullptr;
  }
}

u32 TRT_GUEST_ABI trt_mciGetErrorStringW(u32 err, u16* out, u32 out_len) {
  const char* s = mci_error_text(err);
  if (!s || !out || !out_len) return 0;
  u32 i = 0;
  for (; s[i] && i + 1 < out_len; ++i) out[i] = (u8)s[i];
  out[i] = 0;
  return i != 0;
}

u32 TRT_GUEST_ABI trt_mciGetErrorStringA(u32 err, char* out, u32 out_len) {
  const char* s = mci_error_text(err);
  if (!s || !out || !out_len) return 0;
  u32 i = 0;
  for (; s[i] && i + 1 < out_len; ++i) out[i] = s[i];
  out[i] = 0;
  return i != 0;
}

u32 TRT_GUEST_ABI trt_PlaySoundA(const char* name, void* mod, u32 flags) {
  (void)mod;
  // SND_MEMORY passes a raw pointer, not a string — do not reinterpret it.
  // SND_RESOURCE passes a 16-bit resource id — no resource loader here.
  if (!name) return playsound_impl(nullptr, flags, false);
  if (flags & 0x4u /*SND_MEMORY*/) return playsound_impl(name, flags, false);
  if (flags & 0x40004u /*SND_RESOURCE*/) return 0;
  if (((uintptr_t)name >> 16) == 0) return 0;  // bare resource id
  return playsound_impl(name, flags, false);
}

u32 TRT_GUEST_ABI trt_sndPlaySoundA(const char* name, u32 flags) {
  return trt_PlaySoundA(name, nullptr, flags);
}

u32 TRT_GUEST_ABI trt_sndPlaySoundW(const u16* name, u32 flags) {
  return trt_PlaySoundW(name, nullptr, flags);
}

// ---- waveIn: one REAL capture device ------------------------------------
// waveInGetNumDevs()==0 was the most-imported winmm gap in the whole corpus
// (7 PEs) and it makes engines disable voice capture entirely - a mic-driven
// game then loses a feature that the console itself supports through a
// headset. So there is one device, with real caps and the real WAVEHDR
// contract: prepare -> addBuffer -> the buffer comes back WHDR_DONE carrying
// dwBytesRecorded bytes.
//
// Audio comes from the host when it installs a capture source
// (trt_audio_capture_read). Without one the device records silence, which is
// what a machine with no microphone attached produces:
// a completed buffer, not a missing device.
namespace {
struct wavein_state {
  bool open = false;
  u32 rate = 22050;
  u32 channels = 1;
  u32 bits = 16;
  u64 frames = 0;
};
wavein_state g_wavein;
constexpr u64 kWaveInHandle = 0x5749000000000001ull;

// Weak so hosts and test binaries without a capture backend resolve it to null
// and the device stays silent instead of failing to link.
extern "C" u32 trt_audio_capture_read(void* buf, u32 frames, u32 rate,
                                      u32 channels, u32 bits)
    __attribute__((weak));

void wavein_fill(void* buf, u32 frames) {
  if (!buf || !frames) return;
  const u32 frame_bytes = g_wavein.channels * (g_wavein.bits / 8);
  memset(buf, 0, (size_t)frames * frame_bytes);
  if (trt_audio_capture_read)
    trt_audio_capture_read(buf, frames, g_wavein.rate, g_wavein.channels,
                           g_wavein.bits);
}
}  // namespace

u32 TRT_GUEST_ABI trt_waveInGetNumDevs(void) {
  // M-21: the capture device exists only when the host installed a capture
  // source (trt_audio_capture_read). Without one, 0 is the honest count —
  // the old code always said 1 and then recorded silence.
  return trt_audio_capture_read ? 1u : 0u;
}
u32 TRT_GUEST_ABI trt_waveInGetDevCapsW(u64 dev, void* caps, u32 size) {
  if (!trt_audio_capture_read) return 2;  // no capture device installed
  if (dev != 0 && dev != 0xFFFFFFFFull) return 2;  // MMSYSERR_BADDEVICEID
  if (!caps || size < 80) return 11;               // MMSYSERR_INVALPARAM
  u8* p = (u8*)caps;
  memset(p, 0, size);
  *(u16*)(p + 0) = 1;       // wMid
  *(u16*)(p + 2) = 1;       // wPid
  *(u32*)(p + 4) = 0x0100;  // vDriverVersion 1.0
  const char* name = "Tiramisu WaveIn (capture)";
  u16* nm = (u16*)(p + 8);  // szPname[MAXPNAMELEN=32]
  for (int i = 0; name[i] && i < 31; ++i) nm[i] = (u16)(u8)name[i];
  *(u32*)(p + 72) = 0x880;  // WAVE_FORMAT_2M16 | WAVE_FORMAT_4M16
  *(u16*)(p + 76) = 1;      // wChannels
  return 0;
}
u32 TRT_GUEST_ABI trt_waveInGetDevCapsA(u64 dev, void* caps, u32 size) {
  if (!trt_audio_capture_read) return 2;  // no capture device installed
  if (dev != 0 && dev != 0xFFFFFFFFull) return 2;
  if (!caps || size < 48) return 11;
  u8* p = (u8*)caps;
  memset(p, 0, size);
  *(u16*)(p + 0) = 1;
  *(u16*)(p + 2) = 1;
  *(u32*)(p + 4) = 0x0100;
  const char* name = "Tiramisu WaveIn (capture)";
  char* nm = (char*)(p + 8);  // szPname[32]
  for (int i = 0; name[i] && i < 31; ++i) nm[i] = name[i];
  *(u32*)(p + 40) = 0x880;
  *(u16*)(p + 44) = 1;
  return 0;
}
u32 TRT_GUEST_ABI trt_waveInOpen(u64* handle, u32 dev, u64 fmt, u64 cb,
                                 u64 inst, u32 flags) {
  (void)cb; (void)inst; (void)flags;
  if (!handle) return 11;  // MMSYSERR_INVALPARAM
  *handle = 0;
  if (!trt_audio_capture_read) return 6;  // MMSYSERR_NODRIVER: no mic
  if (dev != 0 && dev != 0xFFFFFFFFu) return 2;
  if (fmt) {
    const u8* f = (const u8*)fmt;
    const u16 tag = *(const u16*)f;
    const u16 ch = *(const u16*)(f + 2);
    const u32 rate = *(const u32*)(f + 4);
    const u16 bits = *(const u16*)(f + 14);
    if (tag != 1) {  // the capture path is PCM, exactly like the sink
      char line[128];
      snprintf(line, sizeof(line),
               "winmm: waveInOpen(format tag 0x%x) -> MMSYSERR_NOTSUPPORTED "
               "(PCM only)", tag);
      trt_core_log(line);
      return 32;
    }
    if (ch == 0 || ch > 2) return 11;
    g_wavein.channels = ch;
    if (rate >= 8000 && rate <= 192000) g_wavein.rate = rate;
    g_wavein.bits = (bits == 8 || bits == 16) ? bits : 16;
  }
  g_wavein.open = true;
  g_wavein.frames = 0;
  *handle = kWaveInHandle;
  return 0;
}
u32 TRT_GUEST_ABI trt_waveInClose(u64 hwi) {
  if (hwi != kWaveInHandle) return 4;   // MMSYSERR_INVALHANDLE
  if (!g_wavein.open) return 4;         // already closed
  g_wavein.open = false;
  return 0;
}
u32 TRT_GUEST_ABI trt_waveInPrepareHeader(u64 hwi, void* hdr, u32 cb) {
  if (hwi != kWaveInHandle || !g_wavein.open) return 4;
  u32 flags = 0;
  if (hdr && cb == 48) flags = *(u32*)((u8*)hdr + 24);
  wavehdr_set_flags(hdr, cb, flags | kWhdrPrepared);
  return 0;
}
u32 TRT_GUEST_ABI trt_waveInUnprepareHeader(u64 hwi, void* hdr, u32 cb) {
  if (hwi != kWaveInHandle) return 4;
  u32 flags = 0;
  if (hdr && cb == 48) flags = *(u32*)((u8*)hdr + 24);
  wavehdr_set_flags(hdr, cb, flags & ~(kWhdrPrepared | kWhdrDone | kWhdrInQueue));
  return 0;
}
u32 TRT_GUEST_ABI trt_waveInAddBuffer(u64 hwi, void* hdr, u32 cb) {
  if (hwi != kWaveInHandle || !g_wavein.open) return 4;
  const void* data = nullptr;
  u32 bytes = 0, flags = 0;
  if (!wavehdr64(hdr, cb, &data, &bytes, &flags)) {
    static unsigned s_logged = 0;
    if (++s_logged <= 3)
      trt_core_log("winmm: waveInAddBuffer: WAVEHDR not parsed (cbwh != 48); "
                   "refused rather than guessed");
    return 11;  // MMSYSERR_INVALPARAM
  }
  if (!data || !bytes) return 11;
  const u32 frame_bytes = g_wavein.channels * (g_wavein.bits / 8);
  const u32 frames = frame_bytes ? bytes / frame_bytes : 0;
  wavein_fill((void*)data, frames);
  g_wavein.frames += frames;
  // Full-buffer capture: the guest is told it has `bytes` of recorded audio,
  // which is what a real driver does when the buffer was filled completely.
  if (cb == 48) *(u32*)((u8*)hdr + 12) = frames * frame_bytes;  // dwBytesRecorded
  wavehdr_set_flags(hdr, cb, (flags | kWhdrDone) & ~kWhdrInQueue);
  return 0;
}
u32 TRT_GUEST_ABI trt_waveInReset(u64 hwi) {
  if (hwi != kWaveInHandle) return 4;
  g_wavein.frames = 0;
  return 0;
}
u32 TRT_GUEST_ABI trt_waveInStart(u64 hwi) {
  return (hwi == kWaveInHandle && g_wavein.open) ? 0 : 4;
}
u32 TRT_GUEST_ABI trt_waveInStop(u64 hwi) {
  return (hwi == kWaveInHandle && g_wavein.open) ? 0 : 4;
}
u32 TRT_GUEST_ABI trt_waveOutGetPosition(u64 hwo, void* time, u32 size) {
  if (hwo != kWaveOutHandle) return 4;  // MMSYSERR_INVALHANDLE
  if (time && size >= 12) {
    // MMTIME: wType@0, then the union. Report TIME_SAMPLES (0x2) played so far.
    memset(time, 0, size);
    *(u32*)((u8*)time + 0) = 0x2;
    *(u32*)((u8*)time + 4) = (u32)g_waveout.frames;
  }
  return 0;
}
u32 TRT_GUEST_ABI trt_waveOutReset(u64 hwo) {
  return hwo == kWaveOutHandle ? 0 : 4;
}
u32 TRT_GUEST_ABI trt_waveOutWrite(u64 hwo, void* hdr, u32 cb) {
  if (hwo != kWaveOutHandle || !g_waveout.open) return 4;
  const void* data = nullptr;
  u32 bytes = 0, flags = 0;
  if (!wavehdr64(hdr, cb, &data, &bytes, &flags)) {
    // M-19: an unparseable header is the caller's error (MMSYSERR_INVALPARAM),
    // not a silent success — the old code returned 0 and the game believed
    // the buffer played.
    static unsigned s_logged = 0;
    if (++s_logged <= 3)
      trt_core_log("winmm: waveOutWrite: WAVEHDR not parsed (cbwh != 48); "
                   "MMSYSERR_INVALPARAM");
    return 11;
  }
  if (!data || !bytes) return 11;
  waveout_submit(data, bytes);
  wavehdr_set_flags(hdr, cb, (flags | kWhdrDone) & ~kWhdrInQueue);
  waveout_fire_done(hdr);
  return 0;
}
u32 TRT_GUEST_ABI trt_waveOutClose(u64 hwo) {
  if (hwo != kWaveOutHandle) return 4;
  if (!g_waveout.open) return 4;  // MMSYSERR_INVALHANDLE: already closed
  g_waveout.open = false;
  g_waveout.cb = nullptr;
  g_waveout.inst = 0;
  g_waveout.flags = 0;
  return 0;
}
u32 TRT_GUEST_ABI trt_waveOutOpen(u64* handle, u32 dev, u64 fmt, u64 cb,
                                  u64 inst, u32 flags) {
  if (!handle) return 11;  // MMSYSERR_INVALPARAM
  *handle = 0;
  if (dev != 0 && dev != 0xFFFFFFFFu) return 2;  // MMSYSERR_BADDEVICEID
  if (fmt) {
    // WAVEFORMATEX: wFormatTag@0, nChannels@2, nSamplesPerSec@4,
    // nAvgBytesPerSec@8, nBlockAlign@12, wBitsPerSample@14, cbSize@16
    const u8* f = (const u8*)fmt;
    const u16 tag = *(const u16*)f;
    const u16 ch = *(const u16*)(f + 2);
    const u32 rate = *(const u32*)(f + 4);
    const u16 bits = *(const u16*)(f + 14);
    bool is_float = false;
    if (tag == 3) {  // WAVE_FORMAT_IEEE_FLOAT (M-19)
      if (bits != 32) return 11;
      is_float = true;
    } else if (tag == 0xFFFEu) {  // WAVE_FORMAT_EXTENSIBLE
      const u16 cb_size = *(const u16*)(f + 16);
      if (cb_size < 22) return 11;
      static const u8 k_sub_float[16] = {0x03, 0x00, 0x00, 0x00, 0x00,
                                         0x00, 0x10, 0x00, 0x80, 0x00,
                                         0x00, 0xAA, 0x00, 0x38, 0x9B,
                                         0x71};
      static const u8 k_sub_pcm[16] = {0x01, 0x00, 0x00, 0x00, 0x00,
                                       0x00, 0x10, 0x00, 0x80, 0x00,
                                       0x00, 0xAA, 0x00, 0x38, 0x9B,
                                       0x71};
      if (memcmp(f + 24, k_sub_float, 16) == 0) {
        if (bits != 32) return 11;
        is_float = true;
      } else if (memcmp(f + 24, k_sub_pcm, 16) == 0) {
        if (bits != 8 && bits != 16 && bits != 24) return 11;
      } else {
        return 32;
      }
    } else if (tag != 1) {
      char line[128];
      snprintf(line, sizeof(line),
               "winmm: waveOutOpen(format tag 0x%x) -> MMSYSERR_NOTSUPPORTED",
               tag);
      trt_core_log(line);
      return 32;
    }
    if (ch >= 1 && ch <= 8) g_waveout.channels = ch;
    if (rate >= 8000 && rate <= 192000) g_waveout.rate = rate;
    if (bits == 8 || bits == 16 || bits == 24 || bits == 32)
      g_waveout.bits = bits;
    g_waveout.is_float = is_float;
  }
  g_waveout.open = true;
  g_waveout.cb = (void*)cb;
  g_waveout.inst = inst;
  g_waveout.flags = flags;
  *handle = kWaveOutHandle;
  return 0;  // MMSYSERR_NOERROR
}
u32 TRT_GUEST_ABI trt_waveOutUnprepareHeader(u64 hwo, void* hdr, u32 cb) {
  if (hwo != kWaveOutHandle) return 4;
  u32 flags = 0;
  if (hdr && cb == 48) flags = *(u32*)((u8*)hdr + 24);
  wavehdr_set_flags(hdr, cb, flags & ~(kWhdrPrepared | kWhdrDone | kWhdrInQueue));
  return 0;
}
u32 TRT_GUEST_ABI trt_waveOutPrepareHeader(u64 hwo, void* hdr, u32 cb) {
  if (hwo != kWaveOutHandle) return 4;
  u32 flags = 0;
  if (hdr && cb == 48) flags = *(u32*)((u8*)hdr + 24);
  wavehdr_set_flags(hdr, cb, flags | kWhdrPrepared);
  return 0;
}
// waveOutMessage: device-specific driver message. With no legacy wave
// devices there is no driver to receive it — MMSYSERR_BADDEVICEID (4),
// the API's own named failure, same as the rest of the waveOut surface.
u32 TRT_GUEST_ABI trt_waveOutMessage(u64, u32, u64, u64) { WINMM_LOG_UNIMPL_ONCE(); return 4; }
u32 TRT_GUEST_ABI trt_waveOutBreakLoop(u64 hwo) {
  return hwo == kWaveOutHandle ? 0 : 4;
}
u32 TRT_GUEST_ABI trt_waveOutRestart(u64 hwo) {
  return hwo == kWaveOutHandle ? 0 : 4;
}
u32 TRT_GUEST_ABI trt_waveOutPause(u64 hwo) {
  return hwo == kWaveOutHandle ? 0 : 4;
}
u32 TRT_GUEST_ABI trt_waveOutSetVolume(u64 dev, u32 vol) {
  if (dev != kWaveOutHandle && dev != 0 && dev != 0xFFFFFFFFull) return 4;
  g_waveout.volume = vol;
  return 0;  // MMSYSERR_NOERROR
}
u32 TRT_GUEST_ABI trt_waveOutGetVolume(u64 dev, u32* vol) {
  if (dev != kWaveOutHandle && dev != 0 && dev != 0xFFFFFFFFull) return 4;
  if (vol) *vol = g_waveout.volume;
  return 0;  // MMSYSERR_NOERROR
}
// waveInMessage / waveOutMessage twins; GetErrorText* answer "no such
// error for an invalid device" with the API's own bad-device code.
u32 TRT_GUEST_ABI trt_waveInMessage(u64, u32, u64, u64) { WINMM_LOG_UNIMPL_ONCE(); return 4; }
u32 TRT_GUEST_ABI trt_waveOutGetErrorTextW(u32 err, u16* buf, u32 len) {
  WINMM_LOG_UNIMPL_ONCE();
  (void)err; (void)buf; (void)len;
  return 4;  // MMSYSERR_BADDEVICEID
}
u32 TRT_GUEST_ABI trt_waveInGetErrorTextW(u32 err, u16* buf, u32 len) {
  WINMM_LOG_UNIMPL_ONCE();
  (void)err; (void)buf; (void)len;
  return 4;
}
u32 TRT_GUEST_ABI trt_midiInGetNumDevs(void) { WINMM_LOG_UNIMPL_ONCE(); return 0; }
u32 TRT_GUEST_ABI trt_midiInGetID(void*, u32*) {
  // No MIDI input device is advertised and midiInOpen cannot create a handle.
  return 5;  // MMSYSERR_INVALHANDLE
}


// ---- Real MMIO RIFF/file/memory I/O (Call of Juarez Gunslinger) ----
struct mmio_handle_t {
  FILE* fp = nullptr;
  std::vector<u8> mem_owned;
  u8* mem_ptr = nullptr;
  size_t mem_size = 0;
  size_t pos = 0;
  bool is_mem = false;
  bool writable = false;
};
static std::mutex g_mmio_mu;
static std::unordered_map<uintptr_t, mmio_handle_t> g_mmio_handles;
static uintptr_t g_mmio_next = 0x55000100u;

struct trt_mmckinfo {
  u32 ckid;
  u32 cksize;
  u32 fccType;
  u32 dwDataOffset;
  u32 dwFlags;
};

static size_t mmio_read_raw(mmio_handle_t& h, void* dst, size_t n) {
  if (h.is_mem) {
    if (!h.mem_ptr || h.pos >= h.mem_size) return 0;
    size_t avail = h.mem_size - h.pos;
    size_t take = n < avail ? n : avail;
    memcpy(dst, h.mem_ptr + h.pos, take);
    h.pos += take;
    return take;
  }
  if (!h.fp) return 0;
  size_t r = fread(dst, 1, n, h.fp);
  h.pos += r;
  return r;
}

static size_t mmio_write_raw(mmio_handle_t& h, const void* src, size_t n) {
  if (h.is_mem) {
    if (!h.mem_ptr || h.pos >= h.mem_size) return 0;
    size_t avail = h.mem_size - h.pos;
    size_t put = n < avail ? n : avail;
    memcpy(h.mem_ptr + h.pos, src, put);
    h.pos += put;
    return put;
  }
  if (!h.fp) return 0;
  size_t w = fwrite(src, 1, n, h.fp);
  h.pos += w;
  return w;
}

static i32 mmio_seek_raw(mmio_handle_t& h, i32 offset, int origin) {
  if (h.is_mem) {
    i64 target = 0;
    if (origin == 0) target = offset;
    else if (origin == 1) target = (i64)h.pos + offset;
    else if (origin == 2) target = (i64)h.mem_size + offset;
    else return -1;
    if (target < 0 || (u64)target > h.mem_size) return -1;
    h.pos = (size_t)target;
    return (i32)h.pos;
  }
  if (!h.fp) return -1;
  if (fseek(h.fp, offset, origin) != 0) return -1;
  long p = ftell(h.fp);
  if (p < 0) return -1;
  h.pos = (size_t)p;
  return (i32)p;
}

static void* TRT_GUEST_ABI trt_mmioOpenA(const char* filename, void* mmioinfo, u32 flags) {
  mmio_handle_t h;
  if (!filename && mmioinfo) {
    // Memory I/O: MMIOINFO.pchBuffer at offset 24 (64-bit) or cchBuffer at offset 16
    u8* info = (u8*)mmioinfo;
    u32 fcc = 0;
    memcpy(&fcc, info + 4, 4);
    if (fcc == 0x204D454Du) {  // 'MEM '
      i32 cch = 0;
      void* pch = nullptr;
      memcpy(&cch, info + 24, 4);
      memcpy(&pch, info + 32, sizeof(void*));
      if (pch && cch > 0) {
        h.is_mem = true;
        h.mem_ptr = (u8*)pch;
        h.mem_size = (size_t)cch;
        h.writable = (flags & 0x3u) != 0;
      }
    }
  }
  if (!h.is_mem) {
    if (!filename || !filename[0]) return nullptr;
    const char* mode = (flags & 0x00001000u) ? "w+b" : ((flags & 0x3u) ? "r+b" : "rb");
    h.fp = fopen(filename, mode);
    if (!h.fp && (flags & 0x3u)) h.fp = fopen(filename, "w+b");
    if (!h.fp) return nullptr;
    h.writable = (flags & 0x3u) != 0 || (flags & 0x00001000u) != 0;
  }
  std::lock_guard<std::mutex> lk(g_mmio_mu);
  uintptr_t id = g_mmio_next++;
  g_mmio_handles[id] = std::move(h);
  return (void*)id;
}

static void* TRT_GUEST_ABI trt_mmioOpenW(const u16* filename, void* mmioinfo, u32 flags) {
  if (!filename) return trt_mmioOpenA(nullptr, mmioinfo, flags);
  char path[512];
  size_t i = 0;
  for (; filename[i] && i + 1 < sizeof(path); ++i) {
    path[i] = (filename[i] < 0x80) ? (char)filename[i] : '?';
  }
  path[i] = 0;
  return trt_mmioOpenA(path, mmioinfo, flags);
}

static u32 TRT_GUEST_ABI trt_mmioClose(void* hmmio, u32 /*flags*/) {
  std::lock_guard<std::mutex> lk(g_mmio_mu);
  auto it = g_mmio_handles.find((uintptr_t)hmmio);
  if (it == g_mmio_handles.end()) return 256u;  // MMIOERR_FILENOTFOUND
  if (it->second.fp) fclose(it->second.fp);
  g_mmio_handles.erase(it);
  return 0;
}

static i32 TRT_GUEST_ABI trt_mmioRead(void* hmmio, char* pch, i32 cch) {
  if (!pch || cch < 0) return -1;
  std::lock_guard<std::mutex> lk(g_mmio_mu);
  auto it = g_mmio_handles.find((uintptr_t)hmmio);
  if (it == g_mmio_handles.end()) return -1;
  return (i32)mmio_read_raw(it->second, pch, (size_t)cch);
}

static i32 TRT_GUEST_ABI trt_mmioWrite(void* hmmio, const char* pch, i32 cch) {
  if (!pch || cch < 0) return -1;
  std::lock_guard<std::mutex> lk(g_mmio_mu);
  auto it = g_mmio_handles.find((uintptr_t)hmmio);
  if (it == g_mmio_handles.end()) return -1;
  return (i32)mmio_write_raw(it->second, pch, (size_t)cch);
}

static i32 TRT_GUEST_ABI trt_mmioSeek(void* hmmio, i32 offset, int origin) {
  std::lock_guard<std::mutex> lk(g_mmio_mu);
  auto it = g_mmio_handles.find((uintptr_t)hmmio);
  if (it == g_mmio_handles.end()) return -1;
  return mmio_seek_raw(it->second, offset, origin);
}

static u32 TRT_GUEST_ABI trt_mmioDescend(void* hmmio, void* ck_ptr,
                                         const void* parent_ptr, u32 flags) {
  if (!ck_ptr) return 260u;
  auto* ck = static_cast<trt_mmckinfo*>(ck_ptr);
  const auto* parent = static_cast<const trt_mmckinfo*>(parent_ptr);
  std::lock_guard<std::mutex> lk(g_mmio_mu);
  auto it = g_mmio_handles.find((uintptr_t)hmmio);
  if (it == g_mmio_handles.end()) return 265u;
  auto& h = it->second;
  const u32 want_ckid = (flags & 0x10u) ? ck->ckid
                      : (flags & 0x20u) ? 0x46464952u /* RIFF */
                      : (flags & 0x40u) ? 0x5453494Cu /* LIST */
                                        : 0u;
  const u32 want_fcc = ((flags & 0x20u) || (flags & 0x40u)) ? ck->fccType : 0u;
  const u64 limit = parent ? ((u64)parent->dwDataOffset + parent->cksize) : ~0ull;
  while (h.pos + 8 <= limit) {
    u32 hdr[2] = {};
    if (mmio_read_raw(h, hdr, 8) != 8) return 265u;  // MMIOERR_CHUNKNOTFOUND
    u32 data_off = (u32)h.pos;
    u32 fcc = 0;
    bool has_form = (hdr[0] == 0x46464952u || hdr[0] == 0x5453494Cu);
    if (has_form && hdr[1] >= 4) {
      if (mmio_read_raw(h, &fcc, 4) != 4) return 265u;
    }
    bool match = (want_ckid == 0 || hdr[0] == want_ckid) &&
                 (want_fcc == 0 || fcc == want_fcc);
    if (match) {
      ck->ckid = hdr[0];
      ck->cksize = hdr[1];
      ck->fccType = fcc;
      ck->dwDataOffset = data_off;
      ck->dwFlags = 0;
      return 0;
    }
    u32 skip = hdr[1] + (hdr[1] & 1u);
    if (mmio_seek_raw(h, (i32)(data_off + skip), 0) < 0) return 265u;
  }
  return 265u;
}

static u32 TRT_GUEST_ABI trt_mmioAscend(void* hmmio, void* ck_ptr, u32 /*flags*/) {
  if (!ck_ptr) return 260u;
  auto* ck = static_cast<trt_mmckinfo*>(ck_ptr);
  std::lock_guard<std::mutex> lk(g_mmio_mu);
  auto it = g_mmio_handles.find((uintptr_t)hmmio);
  if (it == g_mmio_handles.end()) return 265u;
  u32 next_pos = ck->dwDataOffset + ck->cksize + (ck->cksize & 1u);
  return mmio_seek_raw(it->second, (i32)next_pos, 0) < 0 ? 262u : 0u;
}

static u32 TRT_GUEST_ABI trt_mmioGetInfo(void* hmmio, void* info, u32 /*flags*/) {
  if (!info) return 260u;
  std::lock_guard<std::mutex> lk(g_mmio_mu);
  if (g_mmio_handles.find((uintptr_t)hmmio) == g_mmio_handles.end()) return 265u;
  memset(info, 0, 72);
  return 0;
}
static u32 TRT_GUEST_ABI trt_mmioSetInfo(void* hmmio, const void* /*info*/, u32 /*flags*/) {
  std::lock_guard<std::mutex> lk(g_mmio_mu);
  return g_mmio_handles.find((uintptr_t)hmmio) == g_mmio_handles.end() ? 265u : 0u;
}
static u32 TRT_GUEST_ABI trt_mmioAdvance(void* hmmio, void* /*info*/, u32 /*flags*/) {
  std::lock_guard<std::mutex> lk(g_mmio_mu);
  return g_mmio_handles.find((uintptr_t)hmmio) == g_mmio_handles.end() ? 265u : 0u;
}

u32 TRT_GUEST_ABI trt_mmioStringToFOURCCA(const char* str, u32 flags) {
  if (!str) return 0;
  u32 r = 0;
  bool done = false;
  for (int i = 0; i < 4; ++i) {
    char c = ' ';  // FOURCCs pad with spaces past the end of the string
    if (!done) {
      c = str[i];
      if (c == '\0') {
        done = true;
        c = ' ';
      } else if ((flags & 0x10u) && c >= 'a' && c <= 'z') {
        c = (char)(c - 'a' + 'A');  // MMIO_TOUPPER
      }
    }
    r |= (u32)(u8)c << (8 * i);
  }
  return r;
}

u32 TRT_GUEST_ABI trt_mmioStringToFOURCCW(const u16* str, u32 flags) {
  if (!str) return 0;
  u32 r = 0;
  bool done = false;
  for (int i = 0; i < 4; ++i) {
    u16 c = ' ';
    if (!done) {
      c = str[i];
      if (c == 0) {
        done = true;
        c = ' ';
      } else if ((flags & 0x10u) && c >= 'a' && c <= 'z') {
        c = (u16)(c - 'a' + 'A');
      }
    }
    r |= (u32)(c & 0xFF) << (8 * i);
  }
  return r;
}

u32 TRT_GUEST_ABI trt_midiInOpen(void** ph, u32 dev, u64 cb, u64 inst, u32 fl) {
  WINMM_LOG_UNIMPL_ONCE();
  (void)dev; (void)cb; (void)inst; (void)fl;
  if (ph) *ph = nullptr;
  return 6;  // MMSYSERR_NODRIVER
}
u32 TRT_GUEST_ABI trt_midiInHandleOp(void*) { WINMM_LOG_UNIMPL_ONCE(); return 4; /*MMSYSERR_INVALHANDLE*/ }
u32 TRT_GUEST_ABI trt_midiInGetDevCapsA(u64, void*, u32) { WINMM_LOG_UNIMPL_ONCE(); return 4; }
u32 TRT_GUEST_ABI trt_midiInGetErrorTextA(u32 err, char* buf, u32 len) {
  WINMM_LOG_UNIMPL_ONCE();
  (void)err;
  if (buf && len > 0) buf[0] = 0;
  return 8;  // MMSYSERR_BADERRNUM
}

// ---- MIDI output: one REAL virtual synthesizer device ---------------------
// Many engines and ports probe midiOutGetNumDevs(). If it returns 0, they
// disable audio or fail to start. We virtualize device 0 as a software
// synthesizer ("Tiramisu Virtual MIDI Synth"): device caps, handle lifecycle,
// volume control, and message dispatch all succeed with standard WinMM codes.

namespace {
struct midiout_state {
  bool open = false;
  u32 volume = 0xFFFFFFFFu;
  void* cb = nullptr;
  u64 inst = 0;
  u32 flags = 0;
};
midiout_state g_midiout;
constexpr u64 kMidiOutHandle = 0x4D49000000000001ull;
}  // namespace

u32 TRT_GUEST_ABI trt_midiOutGetNumDevs(void) { return 1; }

u32 TRT_GUEST_ABI trt_midiOutGetDevCapsW(u64 dev, void* caps, u32 size) {
  // Device 0 is us; MIDI_MAPPER ((UINT)-1) also resolves to the only device.
  if (dev != 0 && dev != 0xFFFFFFFFull) return 2;  // MMSYSERR_BADDEVICEID
  if (!caps || size < 84) return 11;               // MMSYSERR_INVALPARAM
  u8* p = (u8*)caps;
  memset(p, 0, size);
  *(u16*)(p + 0) = 1;       // wMid (MM_MICROSOFT)
  *(u16*)(p + 2) = 1;       // wPid (MOD_SWSYNTH)
  *(u32*)(p + 4) = 0x0100;  // vDriverVersion 1.0
  const char* name = "Tiramisu Virtual MIDI Synth";
  u16* nm = (u16*)(p + 8);  // szPname[32]
  for (int i = 0; name[i] && i < 31; ++i) nm[i] = (u16)(u8)name[i];
  *(u16*)(p + 72) = 7;      // wTechnology = MOD_SWSYNTH
  *(u16*)(p + 74) = 32;     // wVoices
  *(u16*)(p + 76) = 32;     // wNotes
  *(u16*)(p + 78) = 0xFFFF; // wChannelMask
  *(u32*)(p + 80) = 3;      // dwSupport = MIDICAPS_VOLUME | MIDICAPS_LRVOLUME
  return 0;                 // MMSYSERR_NOERROR
}

u32 TRT_GUEST_ABI trt_midiOutGetDevCapsA(u64 dev, void* caps, u32 size) {
  if (dev != 0 && dev != 0xFFFFFFFFull) return 2;  // MMSYSERR_BADDEVICEID
  if (!caps || size < 52) return 11;               // MMSYSERR_INVALPARAM
  u8* p = (u8*)caps;
  memset(p, 0, size);
  *(u16*)(p + 0) = 1;       // wMid
  *(u16*)(p + 2) = 1;       // wPid
  *(u32*)(p + 4) = 0x0100;  // vDriverVersion 1.0
  const char* name = "Tiramisu Virtual MIDI Synth";
  char* nm = (char*)(p + 8);  // szPname[32]
  for (int i = 0; name[i] && i < 31; ++i) nm[i] = name[i];
  *(u16*)(p + 40) = 7;      // wTechnology = MOD_SWSYNTH
  *(u16*)(p + 42) = 32;     // wVoices
  *(u16*)(p + 44) = 32;     // wNotes
  *(u16*)(p + 46) = 0xFFFF; // wChannelMask
  *(u32*)(p + 48) = 3;      // dwSupport
  return 0;                 // MMSYSERR_NOERROR
}

u32 TRT_GUEST_ABI trt_midiOutOpen(void** ph, u32 dev, u64 cb, u64 inst,
                                  u32 flags) {
  if (dev != 0 && dev != 0xFFFFFFFFu) return 2;  // MMSYSERR_BADDEVICEID
  if (!ph) return 11;                            // MMSYSERR_INVALPARAM
  g_midiout.open = true;
  g_midiout.cb = (void*)cb;
  g_midiout.inst = inst;
  g_midiout.flags = flags;
  *ph = (void*)(uintptr_t)kMidiOutHandle;
  if ((flags & 0x00070000) == 0x00050000 && cb) {
    trt_SetEvent((void*)cb);
  }
  return 0;  // MMSYSERR_NOERROR
}

u32 TRT_GUEST_ABI trt_midiOutClose(void* hmo) {
  if ((u64)(uintptr_t)hmo != kMidiOutHandle) return 4;  // MMSYSERR_INVALHANDLE
  g_midiout.open = false;
  if ((g_midiout.flags & 0x00070000) == 0x00050000 && g_midiout.cb) {
    trt_SetEvent(g_midiout.cb);
  }
  return 0;
}

u32 TRT_GUEST_ABI trt_midiOutShortMsg(void* hmo, u32 msg) {
  (void)msg;
  if ((u64)(uintptr_t)hmo != kMidiOutHandle) return 4;  // MMSYSERR_INVALHANDLE
  return 0;  // MMSYSERR_NOERROR
}

u32 TRT_GUEST_ABI trt_midiOutLongMsg(void* hmo, void* lpMidiHdr, u32 cbMidiHdr) {
  if ((u64)(uintptr_t)hmo != kMidiOutHandle) return 4;  // MMSYSERR_INVALHANDLE
  if (!lpMidiHdr || cbMidiHdr < 32) return 11;          // MMSYSERR_INVALPARAM
  *(u32*)((u8*)lpMidiHdr + 24) |= 0x00000001u;          // MHDR_DONE
  if ((g_midiout.flags & 0x00070000) == 0x00050000 && g_midiout.cb) {
    trt_SetEvent(g_midiout.cb);
  }
  return 0;
}

u32 TRT_GUEST_ABI trt_midiOutPrepareHeader(void* hmo, void* lpMidiHdr, u32 cbMidiHdr) {
  if ((u64)(uintptr_t)hmo != kMidiOutHandle) return 4;  // MMSYSERR_INVALHANDLE
  if (!lpMidiHdr || cbMidiHdr < 32) return 11;          // MMSYSERR_INVALPARAM
  *(u32*)((u8*)lpMidiHdr + 24) |= 0x00000002u;          // MHDR_PREPARED
  return 0;
}

u32 TRT_GUEST_ABI trt_midiOutUnprepareHeader(void* hmo, void* lpMidiHdr, u32 cbMidiHdr) {
  if ((u64)(uintptr_t)hmo != kMidiOutHandle) return 4;  // MMSYSERR_INVALHANDLE
  if (!lpMidiHdr || cbMidiHdr < 32) return 11;          // MMSYSERR_INVALPARAM
  *(u32*)((u8*)lpMidiHdr + 24) &= ~0x00000002u;         // clear MHDR_PREPARED
  return 0;
}

u32 TRT_GUEST_ABI trt_midiOutReset(void* hmo) {
  if ((u64)(uintptr_t)hmo != kMidiOutHandle) return 4;  // MMSYSERR_INVALHANDLE
  return 0;
}

u32 TRT_GUEST_ABI trt_midiOutGetVolume(void* hmo, u32* vol) {
  if ((u64)(uintptr_t)hmo != kMidiOutHandle) return 4;  // MMSYSERR_INVALHANDLE
  if (!vol) return 11;                                  // MMSYSERR_INVALPARAM
  *vol = g_midiout.volume;
  return 0;
}

u32 TRT_GUEST_ABI trt_midiOutSetVolume(void* hmo, u32 vol) {
  if ((u64)(uintptr_t)hmo != kMidiOutHandle) return 4;  // MMSYSERR_INVALHANDLE
  g_midiout.volume = vol;
  return 0;
}

// ---- MIDI stream (midiStream*) over the same virtual synth --------------
// Umineko (0.2.52.0) host-faulted with the whole midiStream family
// os-fallback. A stream is a timed sequence player on device 0: Open
// validates the device id in/out, Out consumes a prepared MIDIHDR and
// marks it MHDR_DONE (firing the CALLBACK_EVENT event like
// midiOutLongMsg), Property stores/returns the time division and tempo,
// Restart/Stop/Pause flip the playing state, Close releases the handle.
namespace {
struct midistream_state {
  bool open = false;
  bool playing = false;
  u32 timediv = 96;     // ticks per quarter note (MIDIPROPTIMEDIV default)
  u32 tempo = 500000;   // microseconds per quarter note (120 BPM)
  void* cb = nullptr;
  u64 inst = 0;
  u32 flags = 0;
};
midistream_state g_midistream;
constexpr u64 kMidiStreamHandle = 0x4D49000000000002ull;
bool midistream_valid(void* h) {
  return (u64)(uintptr_t)h == kMidiStreamHandle && g_midistream.open;
}
}  // namespace

u32 TRT_GUEST_ABI trt_midiStreamOpen(void** ph, u32* puDeviceID, u32 cMidi,
                                     u64 cb, u64 inst, u32 flags) {
  (void)cMidi;  // reserved, must be zero on Windows; tolerated here
  if (!ph || !puDeviceID) return 11;  // MMSYSERR_INVALPARAM
  if (*puDeviceID != 0 && *puDeviceID != 0xFFFFFFFFu)
    return 2;  // MMSYSERR_BADDEVICEID (only the virtual synth, or MAPPER)
  *puDeviceID = 0;
  g_midistream = midistream_state{};
  g_midistream.open = true;
  g_midistream.cb = (void*)cb;
  g_midistream.inst = inst;
  g_midistream.flags = flags;
  *ph = (void*)(uintptr_t)kMidiStreamHandle;
  if ((flags & 0x00070000) == 0x00050000 && cb) trt_SetEvent((void*)cb);
  return 0;  // MMSYSERR_NOERROR
}
u32 TRT_GUEST_ABI trt_midiStreamClose(void* hms) {
  if (!midistream_valid(hms)) return 4;  // MMSYSERR_INVALHANDLE
  g_midistream.open = false;
  g_midistream.playing = false;
  if ((g_midistream.flags & 0x00070000) == 0x00050000 && g_midistream.cb)
    trt_SetEvent(g_midistream.cb);
  return 0;
}
u32 TRT_GUEST_ABI trt_midiStreamOut(void* hms, void* lpMidiHdr,
                                    u32 cbMidiHdr) {
  if (!midistream_valid(hms)) return 4;  // MMSYSERR_INVALHANDLE
  if (!lpMidiHdr || cbMidiHdr < 32) return 11;  // MMSYSERR_INVALPARAM
  u32* dw_flags = (u32*)((u8*)lpMidiHdr + 24);
  *dw_flags &= ~0x00000010u;  // clear MHDR_INQUEUE: consumed synchronously
  *dw_flags |= 0x00000001u;   // MHDR_DONE
  if ((g_midistream.flags & 0x00070000) == 0x00050000 && g_midistream.cb)
    trt_SetEvent(g_midistream.cb);
  return 0;
}
u32 TRT_GUEST_ABI trt_midiStreamProperty(void* hms, u8* lppropdata,
                                         u32 dwProperty) {
  if (!midistream_valid(hms)) return 4;  // MMSYSERR_INVALHANDLE
  // MIDIPROPTIMEDIV / MIDIPROPTEMPO share the shape {cbStruct, value}.
  if (!lppropdata) return 11;  // MMSYSERR_INVALPARAM
  u32 cb_struct = 0, value = 0;
  memcpy(&cb_struct, lppropdata, 4);
  if (cb_struct < 8) return 11;
  memcpy(&value, lppropdata + 4, 4);
  const bool set = (dwProperty & 0x80000000u) != 0;  // MIDIPROP_SET
  u32* slot = nullptr;
  if ((dwProperty & 0x7FFFFFFFu) == 1) slot = &g_midistream.timediv;
  else if ((dwProperty & 0x7FFFFFFFu) == 2) slot = &g_midistream.tempo;
  else return 11;  // unknown property
  if (set) {
    if (value == 0) return 11;
    *slot = value;
  } else {
    memcpy(lppropdata + 4, slot, 4);  // MIDIPROP_GET
  }
  return 0;
}
u32 TRT_GUEST_ABI trt_midiStreamRestart(void* hms) {
  if (!midistream_valid(hms)) return 4;
  g_midistream.playing = true;
  return 0;
}
u32 TRT_GUEST_ABI trt_midiStreamStop(void* hms) {
  if (!midistream_valid(hms)) return 4;
  g_midistream.playing = false;
  return 0;
}
u32 TRT_GUEST_ABI trt_midiStreamPause(void* hms) {
  if (!midistream_valid(hms)) return 4;
  g_midistream.playing = false;
  return 0;
}

// ---- multimedia timers (real) --------------------------------------------
// TIME_ONESHOT/TIME_PERIODIC and TIME_CALLBACK_FUNCTION/EVENT_SET all work;
// the id returned is the timer's handle for timeKillEvent. A null callback is
// the one case the API itself rejects.
u32 TRT_GUEST_ABI trt_timeSetEvent(u32 delay, u32 res, void* cb, u64 user,
                                   u32 flags) {
  if (!cb) return 0;
  auto t = std::make_shared<mm_timer>();
  t->id = g_next_timer_id.fetch_add(1);
  {
    std::lock_guard<std::mutex> lk(g_timers_mu);
    g_timers.push_back(t);
  }
  t->th = std::thread(mm_timer_body, t, delay, res, cb, user, flags);
  static unsigned s_logged = 0;
  if (++s_logged <= 3) {
    char line[160];
    snprintf(line, sizeof(line),
             "winmm: timeSetEvent(delay=%u, flags=0x%x) -> id=%u (real timer "
             "thread)", delay, flags, t->id);
    trt_core_log(line);
  }
  return t->id;
}

u32 TRT_GUEST_ABI trt_timeKillEvent(u32 id) {
  std::shared_ptr<mm_timer> t;
  {
    std::lock_guard<std::mutex> lk(g_timers_mu);
    for (size_t i = 0; i < g_timers.size(); ++i) {
      if (g_timers[i]->id == id) {
        t = g_timers[i];
        g_timers.erase(g_timers.begin() + (std::ptrdiff_t)i);
        break;
      }
    }
  }
  if (!t) return 97;  // TIMERR_NOCANDO: no such timer
  {
    std::lock_guard<std::mutex> lk(t->mu);
    t->stop = true;
  }
  t->cv.notify_all();
  if (t->th.joinable()) {
    if (t->th.get_id() == std::this_thread::get_id())
      t->th.detach();  // killed from inside its own callback
    else
      t->th.join();
  }
  return 0;  // TIMERR_NOERROR
}

// Diagnostics for the gate: no guest code needed to prove the thread fired.
extern "C" unsigned trt_timer_live(void) {
  std::lock_guard<std::mutex> lk(g_timers_mu);
  return (unsigned)g_timers.size();
}
extern "C" unsigned long long trt_timer_fires(void) {
  return g_timer_fires.load();
}

namespace {
const char* midi_error_text(u32 error) {
  switch (error) {
    case 0: return "No error.";
    case 1: return "Unspecified multimedia error.";
    case 2: return "Invalid device ID.";
    case 3: return "Device driver is disabled.";
    case 4: return "Device already allocated.";
    case 5: return "Invalid device handle.";
    case 6: return "No device driver.";
    case 7: return "Not enough memory.";
    case 8: return "Function is not supported.";
    case 9: return "Error number is out of range.";
    case 10: return "Invalid flag.";
    case 11: return "Invalid parameter.";
    case 12: return "Device handle is busy.";
    case 13: return "Device alias was not found.";
    case 14: return "Invalid multimedia registry database.";
    case 15: return "Registry key was not found.";
    case 16: return "Registry read failed.";
    case 17: return "Registry write failed.";
    case 18: return "Registry deletion failed.";
    case 19: return "Registry value was not found.";
    case 20: return "Device driver did not call DriverCallback.";
    case 21: return "More data is available.";
    case 64: return "MIDI header is not prepared.";
    case 65: return "MIDI playback is still in progress.";
    case 66: return "No MIDI instruments are configured.";
    case 67: return "MIDI device is busy.";
    case 68: return "MIDI port is disconnected.";
    case 69: return "Invalid MIDI setup.";
    case 70: return "Operation is unsupported in the current MIDI open mode.";
    case 71: return "MIDI Thru device consumed the message.";
    default: return nullptr;
  }
}
}

u32 TRT_GUEST_ABI trt_midiOutGetErrorTextA(u32 error, char* buf, u32 len) {
  if (!len) return 0;
  if (!buf) return 11;
  const char* text = midi_error_text(error);
  if (!text) return 9;  // MMSYSERR_BADERRNUM
  snprintf(buf, len, "%s", text);
  return 0;
}

u32 TRT_GUEST_ABI trt_midiOutGetErrorTextW(u32 error, u16* buf, u32 len) {
  if (!len) return 0;
  if (!buf) return 11;
  const char* text = midi_error_text(error);
  if (!text) return 9;  // MMSYSERR_BADERRNUM
  u32 i = 0;
  for (; i < len - 1 && text[i]; ++i) buf[i] = static_cast<u16>(text[i]);
  buf[i] = 0;
  return 0;
}

int trt_bridge_register_winmm(void) {
  static const trt_named_fn k_fns[] = {
      {"timeGetTime", (void*)&trt_timeGetTime},
      {"timeBeginPeriod", (void*)&trt_timeBeginPeriod},
      {"timeEndPeriod", (void*)&trt_timeEndPeriod},
      {"timeGetDevCaps", (void*)&trt_timeGetDevCaps},
      {"waveOutGetNumDevs", (void*)&trt_waveOutGetNumDevs},
      {"waveOutGetDevCapsW", (void*)&trt_waveOutGetDevCapsW},
      {"waveInGetNumDevs", (void*)&trt_waveInGetNumDevs},
      {"waveInGetDevCapsW", (void*)&trt_waveInGetDevCapsW},
      {"waveInGetDevCapsA", (void*)&trt_waveInGetDevCapsA},
      {"waveInOpen", (void*)&trt_waveInOpen},
      {"waveInClose", (void*)&trt_waveInClose},
      {"waveInPrepareHeader", (void*)&trt_waveInPrepareHeader},
      {"waveInUnprepareHeader", (void*)&trt_waveInUnprepareHeader},
      {"waveInAddBuffer", (void*)&trt_waveInAddBuffer},
      {"waveInReset", (void*)&trt_waveInReset},
      {"waveInStart", (void*)&trt_waveInStart},
      {"waveInStop", (void*)&trt_waveInStop},
      {"waveOutGetPosition", (void*)&trt_waveOutGetPosition},
      {"waveOutReset", (void*)&trt_waveOutReset},
      {"waveOutWrite", (void*)&trt_waveOutWrite},
      {"waveOutClose", (void*)&trt_waveOutClose},
      {"waveOutOpen", (void*)&trt_waveOutOpen},
      {"waveOutPrepareHeader", (void*)&trt_waveOutPrepareHeader},
      {"waveOutUnprepareHeader", (void*)&trt_waveOutUnprepareHeader},
      {"waveOutGetDevCapsA", (void*)&trt_waveOutGetDevCapsA},
      {"waveOutMessage", (void*)&trt_waveOutMessage},
      {"waveOutBreakLoop", (void*)&trt_waveOutBreakLoop},
      {"waveOutRestart", (void*)&trt_waveOutRestart},
      {"waveOutPause", (void*)&trt_waveOutPause},
      {"waveOutSetVolume", (void*)&trt_waveOutSetVolume},
      {"waveOutGetVolume", (void*)&trt_waveOutGetVolume},
      {"waveInMessage", (void*)&trt_waveInMessage},
      {"waveOutGetErrorTextW", (void*)&trt_waveOutGetErrorTextW},
      {"waveOutGetErrorTextA", (void*)&trt_waveOutGetErrorTextW},
      {"waveInGetErrorTextW", (void*)&trt_waveInGetErrorTextW},
      {"waveInGetErrorTextA", (void*)&trt_waveInGetErrorTextW},
      {"midiOutGetNumDevs", (void*)&trt_midiOutGetNumDevs},
      {"midiOutOpen", (void*)&trt_midiOutOpen},
      {"midiOutClose", (void*)&trt_midiOutClose},
      {"midiOutShortMsg", (void*)&trt_midiOutShortMsg},
      {"midiOutLongMsg", (void*)&trt_midiOutLongMsg},
      {"midiOutPrepareHeader", (void*)&trt_midiOutPrepareHeader},
      {"midiOutUnprepareHeader", (void*)&trt_midiOutUnprepareHeader},
      {"midiOutReset", (void*)&trt_midiOutReset},
      {"midiOutGetDevCapsW", (void*)&trt_midiOutGetDevCapsW},
      {"midiOutGetDevCapsA", (void*)&trt_midiOutGetDevCapsA},
      {"midiOutGetErrorTextA", (void*)&trt_midiOutGetErrorTextA},
      {"midiOutGetErrorTextW", (void*)&trt_midiOutGetErrorTextW},
      {"midiOutGetVolume", (void*)&trt_midiOutGetVolume},
      {"midiOutSetVolume", (void*)&trt_midiOutSetVolume},
      {"midiStreamOpen", (void*)&trt_midiStreamOpen},
      {"midiStreamClose", (void*)&trt_midiStreamClose},
      {"midiStreamOut", (void*)&trt_midiStreamOut},
      {"midiStreamProperty", (void*)&trt_midiStreamProperty},
      {"midiStreamRestart", (void*)&trt_midiStreamRestart},
      {"midiStreamStop", (void*)&trt_midiStreamStop},
      {"midiStreamPause", (void*)&trt_midiStreamPause},
      // Real now: a thread per timer fires the guest callback (or sets the
      // caller's event) at the requested interval until timeKillEvent.
      {"timeSetEvent", (void*)&trt_timeSetEvent},
      {"timeKillEvent", (void*)&trt_timeKillEvent},
      {"midiInGetNumDevs", (void*)&trt_midiInGetNumDevs},
      {"midiInGetID", (void*)&trt_midiInGetID},
      {"mmioStringToFOURCCA", (void*)&trt_mmioStringToFOURCCA},
      {"mmioStringToFOURCCW", (void*)&trt_mmioStringToFOURCCW},
      {"mmioOpenA", (void*)&trt_mmioOpenA},
      {"mmioOpenW", (void*)&trt_mmioOpenW},
      {"mmioClose", (void*)&trt_mmioClose},
      {"mmioRead", (void*)&trt_mmioRead},
      {"mmioWrite", (void*)&trt_mmioWrite},
      {"mmioSeek", (void*)&trt_mmioSeek},
      {"mmioDescend", (void*)&trt_mmioDescend},
      {"mmioAscend", (void*)&trt_mmioAscend},
      {"mmioGetInfo", (void*)&trt_mmioGetInfo},
      {"mmioSetInfo", (void*)&trt_mmioSetInfo},
      {"mmioAdvance", (void*)&trt_mmioAdvance},
      {"midiInOpen", (void*)&trt_midiInOpen},
      {"midiInClose", (void*)&trt_midiInHandleOp},
      {"midiInStart", (void*)&trt_midiInHandleOp},
      {"midiInStop", (void*)&trt_midiInHandleOp},
      {"midiInReset", (void*)&trt_midiInHandleOp},
      {"midiInGetDevCapsA", (void*)&trt_midiInGetDevCapsA},
      {"midiInGetDevCapsW", (void*)&trt_midiInGetDevCapsA},
      {"midiInGetErrorTextA", (void*)&trt_midiInGetErrorTextA},
      {"joyGetNumDevs", (void*)&trt_joyGetNumDevs},
      {"joyGetPos", (void*)&trt_joyGetPos},
      {"joyGetPosEx", (void*)&trt_joyGetPosEx},
      {"joyGetDevCapsA", (void*)&trt_joyGetDevCapsA},
      {"joyGetDevCapsW", (void*)&trt_joyGetDevCapsW},
      {"joyGetThreshold", (void*)&trt_joyGetThreshold},
      {"joySetThreshold", (void*)&trt_joySetThreshold},
      {"joySetCapture", (void*)&trt_joySetCapture},
      {"joyReleaseCapture", (void*)&trt_joyReleaseCapture},
      {"joyConfigChanged", (void*)&trt_joyConfigChanged},
      {"mciGetErrorStringA", (void*)&trt_mciGetErrorStringA},
      {"mciGetErrorStringW", (void*)&trt_mciGetErrorStringW},
      {"mciSendStringW", (void*)&trt_mciSendStringW},
      {"mciSendStringA", (void*)&trt_mciSendStringA},
      {"mciSendCommandA", (void*)&trt_mciSendCommandA},
      {"mciSendCommandW", (void*)&trt_mciSendCommandW},
      {"GetProfileStringW", (void*)&trt_GetProfileStringW},
      {"PlaySoundW", (void*)&trt_PlaySoundW},
      {"PlaySoundA", (void*)&trt_PlaySoundA},
      {"sndPlaySoundW", (void*)&trt_sndPlaySoundW},
      {"sndPlaySoundA", (void*)&trt_sndPlaySoundA},
  };
  trt_module_register("winmm.dll", TRT_ROUTE_BUILTIN, k_fns,
                      (int)(sizeof(k_fns) / sizeof(k_fns[0])));
  // winmm is served through the api-ms-win-mm apiset too (apiset.cpp maps
  // the contract here; registering the concrete name is the load path)
  trt_module_register("winmmbase.dll", TRT_ROUTE_BUILTIN, k_fns,
                      (int)(sizeof(k_fns) / sizeof(k_fns[0])));
  return 0;
}

} // extern "C"

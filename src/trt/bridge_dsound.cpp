// tiramisu/src/trt/bridge_dsound.cpp
// DirectSound bridge (M6 coverage). See bridge_dsound.h.
//
// Vtable slot orders verified against the Windows SDK's dsound.h:
//   IDirectSound8       = 12 slots (CreateSoundBuffer = 3)
//   IDirectSoundBuffer8 = 22 slots (Lock = 11, Play = 12, Unlock = 19)
//   IDirectSound        = 11, IDirectSoundBuffer = 21 (same prefixes)
//
// The buffer model: each secondary buffer owns a grow-on-lock byte store.
// Lock hands the guest a pointer into that store (with the wrap-around
// second region DirectSound allows); Unlock marshals the whole buffer's
// PCM to the console sink. Play/Stop loop the buffer at the sink.
#include "bridge_dsound.h"
#include "bridge_audio.h"
#include "trt.h"
#include "thunk.h"
#include "images.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <chrono>
#include <cmath>
#include <mutex>
#include <string>
#include <unordered_set>

namespace {

constexpr int DS_OK_ = 0;
constexpr int k_ds_e_notimpl = static_cast<int>(0x80004001u);
constexpr int DSERR_INVALIDPARAM_ = (int)0x80070057;
constexpr int DSERR_UNSUPPORTED_ = (int)0x80004025;

int dsound_notimpl(const char* fn) {
  // ds_DuplicateSoundBuffer already logs its own "(unimplemented)" line.
  if (fn && strcmp(fn, "ds_DuplicateSoundBuffer") != 0) {
    static std::mutex s_mu;
    static std::unordered_set<std::string> s_logged;
    bool emit = false;
    {
      std::lock_guard<std::mutex> lk(s_mu);
      emit = s_logged.emplace(fn).second;
    }
    if (emit) {
      char line[128];
      snprintf(line, sizeof(line), "dsound: %s called (unimplemented)", fn);
      trt_core_log(line);
    }
  }
  return k_ds_e_notimpl;
}

#define E_NOTIMPL_DS dsound_notimpl(__func__)

// ---- hooks: the console sink (same one XAudio2 feeds) ----
// resolved once at register time; the sink marshals PCM to XAudio2 2.8
int (*g_submit)(const void* pcm, u32 bytes, u32 rate, u32 channels,
                u32 bytes_per_sample, void* user) = nullptr;
void* g_submit_user = nullptr;

void dsound_emit(u64 voice_id, const void* pcm, u32 bytes, u32 rate,
                 u32 channels, u32 bps) {
  if (!bytes) return;
  if (trt_audio_submit_voice(voice_id, pcm, bytes, rate, channels, bps, 0,
                             1.0f)) {
    return;
  }
  if (!g_submit) {
    int (*fn)(const void*, u32, u32, u32, u32, void*) = nullptr;
    trt_audio_get_hooks(&fn, &g_submit_user);
    g_submit = fn;
  }
  if (g_submit) g_submit(pcm, bytes, rate, channels, bps, g_submit_user);
}

// (dsound_emit_buf lives below, next to ds_buf, so it can see the type.)

}  // namespace

// forward: the vtables (defined at the bottom, SDK order)
extern "C" {
extern const void* g_ds8_vtbl[12];
extern const void* g_dsb_vtbl[22];
}

extern "C" void trt_dsound_bind_sink(int (*submit)(const void*, u32, u32, u32,
                                                   u32, void*),
                                     void* user) {
  g_submit = submit;
  g_submit_user = user;
}

namespace {

// ---- COM object header ----
struct ds_obj {
  const void** vtbl;
  u32 refcount;
  u32 kind;      // 1 = IDirectSound(8), 2 = secondary buffer
  u32 buf_idx;   // for kind 2: index into g_bufs
};

// ---- secondary buffer state ----
struct ds_buf {
  u32 in_use;
  u8* data;
  u32 bytes;
  u32 rate;
  u32 channels;
  u32 bits;  // bytes_per_sample derivable: bits/8
  u32 playing;
  u32 loop;
  // --- Wine-audio port: per-buffer state (audit M-14, D-01, D-04) ---
  i32 volume = 0;        // DSBVOLUME hundredths dB, 0 = max, -10000 = silent
  i32 pan = 0;           // -10000 left .. +10000 right
  u32 format_tag = 1;    // WAVE_FORMAT_* of the stored format
  u32 is_primary = 0;    // created with a null format (M-16)
  // last Lock regions, so Unlock emits exactly what the guest wrote (D-01)
  u32 lock_off1 = 0, lock_len1 = 0, lock_off2 = 0, lock_len2 = 0;
  // virtual play cursor (D-04): advances in real time while playing
  u64 play_start_ns = 0;  // steady-clock ns when Play (re)started
  u32 play_base = 0;      // play cursor (bytes) at play_start_ns
  u32 play_pos = 0;       // last computed play cursor (bytes), frozen on Stop
  // --- DirectSound3D (Wine sound3d.c) ---
  float pos3d[3] = {0, 0, 0};
  float vel3d[3] = {0, 0, 0};
  float min_dist = 1.0f, max_dist = 1000000.0f;
  u32 has3d = 0;  // 3D position was ever set
  u32 mode3d = 0;  // 0 = normal, 1 = head-relative, 2 = disabled
  float cone_angles[2] = {360.0f, 360.0f};  // inside, outside (degrees)
  float cone_orient[3] = {0, 0, 1};
  i32 cone_outside_vol = 0;  // hundredths dB
};

constexpr u32 k_max_bufs = 64;
ds_buf g_bufs[k_max_bufs];

ds_buf* buf_at(u32 idx) {
  return (idx < k_max_bufs && g_bufs[idx].in_use) ? &g_bufs[idx] : nullptr;
}

// objects reference buffers through ds_obj::buf_idx

// ---- Wine-audio port helpers (D-01, D-04, M-14) ----

u64 ds_now_ns() {
  return (u64)std::chrono::duration_cast<std::chrono::nanoseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

// Virtual play cursor: advances at the buffer rate while playing (Wine
// sec_playpos). Frozen at Stop / SetCurrentPosition.
u32 ds_play_pos(ds_buf* b) {
  if (!b) return 0;
  if (!b->playing) return b->play_pos;
  const u64 elapsed_ns = ds_now_ns() - b->play_start_ns;
  const u32 frame_bytes = b->channels * (b->bits / 8);
  if (!frame_bytes || !b->rate) return b->play_pos;
  const u64 frames =
      (elapsed_ns * (u64)b->rate) / 1000000000ULL;
  u64 pos = (u64)b->play_base + frames * (u64)frame_bytes;
  if (b->loop && b->bytes) {
    pos %= b->bytes;
  } else if (pos > b->bytes) {
    pos = b->bytes;
  }
  b->play_pos = (u32)pos;
  return b->play_pos;
}

// DSBVOLUME hundredths-dB -> linear gain.
float ds_vol_linear(i32 v) {
  if (v <= -10000) return 0.0f;
  if (v >= 0) return 1.0f;
  return powf(10.0f, (float)v / 2000.0f);
}

// Apply per-buffer volume/pan into a scratch buffer (8/16-bit PCM, float32).
// Returns pointer to the (possibly copied) PCM, or the original when no
// gain/pan is applied (zero-copy fast path).
const void* ds_apply_gain_pan(const ds_buf* b, const void* pcm, u32 bytes,
                              u8** scratch, size_t* scratch_cap) {
  if (!b || b->volume >= 0 || b->volume == 0) {
    // volume 0 == max; pan 0 == centre: fast path unless pan is set
    if (!b || b->pan == 0) return pcm;
  }
  const float vol = ds_vol_linear(b->volume);
  const float lg = b->pan <= 0 ? 1.0f : 1.0f - (float)b->pan / 10000.0f;
  const float rg = b->pan >= 0 ? 1.0f : 1.0f + (float)b->pan / 10000.0f;
  if (bytes > *scratch_cap) {
    u8* nb = (u8*)realloc(*scratch, bytes ? bytes : 64);
    if (!nb) return pcm;  // fall back to unmodified on OOM
    *scratch = nb;
    *scratch_cap = bytes ? bytes : 64;
  }
  const u32 ch = b->channels ? b->channels : 2;
  if (b->bits == 16) {
    const i16* src = (const i16*)pcm;
    i16* dst = (i16*)*scratch;
    const u32 samples = bytes / 2;
    for (u32 i = 0; i < samples; ++i) {
      const float g = (ch == 2) ? ((i & 1) ? rg : lg) : 1.0f;
      float v = (float)src[i] * vol * g;
      if (v > 32767.0f) v = 32767.0f;
      if (v < -32768.0f) v = -32768.0f;
      dst[i] = (i16)v;
    }
  } else if (b->bits == 8) {
    const u8* src = (const u8*)pcm;
    u8* dst = *scratch;
    const u32 samples = bytes;
    for (u32 i = 0; i < samples; ++i) {
      const float g = (ch == 2) ? ((i & 1) ? rg : lg) : 1.0f;
      float v = ((float)src[i] - 128.0f) * vol * g + 128.0f;
      if (v > 255.0f) v = 255.0f;
      if (v < 0.0f) v = 0.0f;
      dst[i] = (u8)v;
    }
  } else if (b->bits == 32) {
    const float* src = (const float*)pcm;
    float* dst = (float*)*scratch;
    const u32 samples = bytes / 4;
    for (u32 i = 0; i < samples; ++i) {
      const float g = (ch == 2) ? ((i & 1) ? rg : lg) : 1.0f;
      dst[i] = src[i] * vol * g;
    }
  } else {
    return pcm;
  }
  return *scratch;
}

// Per-buffer emit: applies the buffer's volume/pan (M-14) and its 3D
// attenuation (Wine sound3d.c) before handing PCM to the sink.
// (Defined here, next to ds_buf, so the type is visible.)
void dsound_emit_buf(ds_buf* b, const void* pcm, u32 bytes) {
  if (!b || !bytes || !pcm) return;
  // 3D attenuation folds into the volume: distance rolloff + cone.
  extern float ds3d_gain_for_buffer(const ds_buf* b);
  const float g3d = ds3d_gain_for_buffer(b);
  static thread_local u8* s_scratch = nullptr;
  static thread_local size_t s_scratch_cap = 0;
  const void* out_pcm = pcm;
  if (b->volume < 0 || b->pan != 0) {
    out_pcm = ds_apply_gain_pan(b, pcm, bytes, &s_scratch, &s_scratch_cap);
  }
  if (g3d < 0.999f && (b->bits == 16 || b->bits == 32)) {
    // 3D gain needs a writable copy; never modify the guest buffer in place.
    if (out_pcm == pcm) {
      if (bytes > s_scratch_cap) {
        u8* nb = (u8*)realloc(s_scratch, bytes ? bytes : 64);
        if (!nb) {
          // OOM: emit without the 3D gain rather than corrupting anything.
          dsound_emit((u64)(uintptr_t)b | 0x4453000000000000ULL, pcm, bytes,
                      b->rate, b->channels, b->bits / 8);
          return;
        }
        s_scratch = nb;
        s_scratch_cap = bytes ? bytes : 64;
      }
      memcpy(s_scratch, pcm, bytes);
      out_pcm = s_scratch;
    }
    if (b->bits == 16) {
      i16* d = (i16*)out_pcm;
      const u32 n = bytes / 2;
      for (u32 i = 0; i < n; ++i) d[i] = (i16)((float)d[i] * g3d);
    } else {
      float* d = (float*)out_pcm;
      const u32 n = bytes / 4;
      for (u32 i = 0; i < n; ++i) d[i] *= g3d;
    }
  }
  dsound_emit((u64)(uintptr_t)b | 0x4453000000000000ULL, out_pcm, bytes,
              b->rate, b->channels, b->bits / 8);
}

// ---- DirectSound3D (Wine sound3d.c) ----
// Listener state (global: one listener per DirectSound object in practice).
struct ds3d_listener_state {
  float pos[3] = {0, 0, 0};
  float vel[3] = {0, 0, 0};
  float front[3] = {0, 0, 1};
  float top[3] = {0, 1, 0};
  float distance_factor = 1.0f;
  float rolloff_factor = 1.0f;
  float doppler_factor = 1.0f;
};
ds3d_listener_state g_ds3d_listener;

// Gain for a 3D buffer from listener/emitter geometry (Wine sound3d.c:
// inverse-distance rolloff, cone attenuation). Returns 1.0 for non-3D
// buffers (mode disabled) and for the degenerate cases.
float ds3d_gain_for_buffer(const ds_buf* b) {
  if (!b || !b->has3d || b->mode3d == 2) return 1.0f;  // DS3DMODE_DISABLE
  // A buffer is 3D only if the game ever set a position on it; the
  // default position is the listener origin, which yields gain 1.0.
  const float* lp = g_ds3d_listener.pos;
  float dx = b->pos3d[0] - lp[0];
  float dy = b->pos3d[1] - lp[1];
  float dz = b->pos3d[2] - lp[2];
  const float dist = sqrtf(dx * dx + dy * dy + dz * dz);
  const float df = g_ds3d_listener.distance_factor > 0
                       ? g_ds3d_listener.distance_factor
                       : 1.0f;
  const float d = dist * df;
  const float mn = b->min_dist > 0 ? b->min_dist : 1.0f;
  const float mx = b->max_dist > mn ? b->max_dist : 1000000.0f;
  float gain = 1.0f;
  if (d > mn) {
    const float eff = d > mx ? mx : d;
    gain = mn / (mn + g_ds3d_listener.rolloff_factor * (eff - mn));
  }
  // Cone: angle between the emitter's cone axis and the direction to the
  // listener. Inside the inner cone: full gain. Outside the outer cone:
  // cone_outside_vol. Between: linear interpolation (Wine's model).
  const float inside = b->cone_angles[0];
  const float outside = b->cone_angles[1];
  if (dist > 1e-4f && outside < 360.0f) {
    // direction from emitter to listener
    const float lx = -dx / dist, ly = -dy / dist, lz = -dz / dist;
    const float dot = b->cone_orient[0] * lx + b->cone_orient[1] * ly +
                      b->cone_orient[2] * lz;
    float cos_v = dot;
    if (cos_v > 1.0f) cos_v = 1.0f;
    if (cos_v < -1.0f) cos_v = -1.0f;
    const float angle = acosf(cos_v) * 57.29578f;  // radians -> degrees
    if (angle >= outside) {
      gain *= powf(10.0f, (float)b->cone_outside_vol / 2000.0f);
    } else if (angle > inside) {
      const float t = (angle - inside) / (outside - inside);
      const float cone_gain = powf(10.0f, (float)b->cone_outside_vol / 2000.0f);
      gain *= 1.0f + t * (cone_gain - 1.0f);
    }
  }
  return gain;
}

// ---- WAVEFORMATEX peek (guest-owned memory; read carefully) ----
struct wfx_peek {
  u16 wFormatTag;
  u16 nChannels;
  u32 nSamplesPerSec;
  u32 nAvgBytesPerSec;
  u16 nBlockAlign;
  u16 wBitsPerSample;
};

void log_line(const char* s) { trt_core_log(s); }

}  // namespace

extern "C" {

// ---- IUnknown ----
// IID_IDirectSound3DListener {279AFA84-4981-11CE-A521-0020AF0BE560}
// IID_IDirectSound3DBuffer   {279AFA86-4981-11CE-A521-0020AF0BE560}
constexpr u8 k_iid_ds3d_listener[16] = {0x84, 0xFA, 0x9A, 0x27, 0x81, 0x49,
                                        0xCE, 0x11, 0xA5, 0x21, 0x00, 0x20,
                                        0xAF, 0x0B, 0xE5, 0x60};
constexpr u8 k_iid_ds3d_buffer[16] = {0x86, 0xFA, 0x9A, 0x27, 0x81, 0x49,
                                      0xCE, 0x11, 0xA5, 0x21, 0x00, 0x20,
                                      0xAF, 0x0B, 0xE5, 0x60};

struct ds3d_obj {
  const void** vtbl;
  u32 refcount;
  u32 kind;  // 3 = listener, 4 = 3D buffer
  u32 buf_idx;  // for kind 4
};
extern const void* g_ds3dl_vtbl[18];
extern const void* g_ds3db_vtbl[21];

int TRT_GUEST_ABI ds_QI(void* self, const void* iid, void** ppv) {
  if (!ppv) return DSERR_INVALIDPARAM_;
  ds_obj* o = (ds_obj*)self;
  if (iid && o->kind == 1 &&
      memcmp(iid, k_iid_ds3d_listener, 16) == 0) {
    static ds3d_obj g_listener_obj = {g_ds3dl_vtbl, 1, 3, 0};
    g_listener_obj.refcount++;
    *ppv = &g_listener_obj;
    return DS_OK_;
  }
  if (iid && o->kind == 2 &&
      memcmp(iid, k_iid_ds3d_buffer, 16) == 0) {
    ds3d_obj* t = (ds3d_obj*)malloc(sizeof(ds3d_obj));
    if (!t) return DSERR_UNSUPPORTED_;
    t->vtbl = g_ds3db_vtbl;
    t->refcount = 1;
    t->kind = 4;
    t->buf_idx = o->buf_idx;
    *ppv = t;
    return DS_OK_;
  }
  o->refcount++;
  *ppv = self;
  return DS_OK_;
}
u32 TRT_GUEST_ABI ds_AR(void* self) { return ++((ds_obj*)self)->refcount; }
u32 TRT_GUEST_ABI ds_Rel(void* self) {
  ds_obj* o = (ds_obj*)self;
  if (o->refcount) --o->refcount;
  if (o->refcount == 0 && o->kind == 2) {
    // free the buffer store; the slot is reused by the next Create
    if (o->buf_idx < k_max_bufs) {
      free(g_bufs[o->buf_idx].data);
      g_bufs[o->buf_idx] = {};
    }
    free(o);
    return 0;
  }
  return o->refcount;
}

// ---- IDirectSound8 (12 slots) ----
int TRT_GUEST_ABI ds_CreateSoundBuffer(void* self, const void* desc,
                                       void** out_buf, void* unused) {
  (void)self; (void)unused;
  if (!desc || !out_buf) return DSERR_INVALIDPARAM_;
  // DSBUFFERDESC { dwSize, dwFlags, dwBufferBytes, dwReserved,
  //                LPWAVEFORMATEX, GUID guid3DAlgorithm }
  const u32* d = (const u32*)desc;
  const u32 flags = d[1];
  const u32 buf_bytes = d[2];
  // lpwfxFormat is a pointer at +16 on x64 (d[4] would only be its low
  // half — casting that to a pointer is the crash this replaces);
  // guid3DAlgorithm follows only when dwSize says so (DSBUFFERDESC=32)
  const wfx_peek* wfx = (const wfx_peek*)*(const void* const*)((const u8*)desc + 16);
  (void)flags;

  // Primary buffers pass a null format (M-16): accept with device defaults.
  const bool primary = (wfx == nullptr);
  char line[160];
  snprintf(line, sizeof(line),
           "dsound: CreateSoundBuffer(bytes=%u fmt=%uch/%ubit rate=%u%s)", buf_bytes,
           primary ? 2 : wfx->nChannels,
           primary ? 16 : wfx->wBitsPerSample,
           primary ? 48000 : wfx->nSamplesPerSec,
           primary ? " primary" : "");
  log_line(line);

  u32 idx = k_max_bufs;
  for (u32 i = 0; i < k_max_bufs; ++i) {
    if (!g_bufs[i].in_use) { idx = i; break; }
  }
  if (idx == k_max_bufs) return DSERR_UNSUPPORTED_;  // table full, visible

  ds_buf& b = g_bufs[idx];
  b = {};  // fresh state (volume/pan/cursor/3D all reset)
  b.in_use = 1;
  b.bytes = buf_bytes ? buf_bytes : 4096;
  b.data = (u8*)calloc(1, b.bytes);
  b.rate = primary ? 48000 : wfx->nSamplesPerSec;
  b.channels = primary ? 2 : (wfx->nChannels ? wfx->nChannels : 2);
  b.bits = primary ? 16 : (wfx->wBitsPerSample ? wfx->wBitsPerSample : 16);
  b.format_tag = primary ? 1 : wfx->wFormatTag;
  b.is_primary = primary ? 1 : 0;
  b.playing = 0;
  b.loop = (flags & 0x1u) ? 1 : 0;  // DSBCAPS_STATIC? loop flags live at Play
  (void)flags;

  ds_obj* o = (ds_obj*)malloc(sizeof(ds_obj));
  o->vtbl = g_dsb_vtbl;
  o->refcount = 1;
  o->kind = 2;
  o->buf_idx = idx;
  *out_buf = o;
  return DS_OK_;
}
int TRT_GUEST_ABI ds_GetCaps(void* self, void* caps) {
  (void)self;
  if (!caps) return DSERR_INVALIDPARAM_;
  u32* p = (u32*)caps;
  const u32 size = p[0];  // DSCAPS::dwSize first
  (void)size;
  // DSCAPS: flags at +4. Answer "stereo 16-bit primary + secondary, rate
  // free" — the shape every engine probes for.
  p[1] = 0x0000021B;  // PRIMARYSTEREO|PRIMARY16BIT|CONTINUOUSRATE|
                      // SECONDARYMONO|SECONDARYSTEREO|SECONDARY16BIT
  p[2] = 0x00200000;  // dwMinSecondarySampleRate (DSCAPS_SECONDARY…)
  p[3] = 200000;      // dwMaxSecondarySampleRate
  return DS_OK_;
}
int TRT_GUEST_ABI ds_DuplicateSoundBuffer(void*, void* src, void** out) {
  // Engines clone one-shot SFX: a real copy of the source buffer's data,
  // format, volume/pan and 3D state (Wine duplicates the buffer object).
  if (!src || !out) return DSERR_INVALIDPARAM_;
  const ds_obj* so = (const ds_obj*)src;
  const ds_buf* sb = buf_at(so->buf_idx);
  if (!sb) return DSERR_INVALIDPARAM_;
  u32 idx = k_max_bufs;
  for (u32 i = 0; i < k_max_bufs; ++i) {
    if (!g_bufs[i].in_use) { idx = i; break; }
  }
  if (idx == k_max_bufs) return DSERR_UNSUPPORTED_;
  ds_buf& b = g_bufs[idx];
  b = *sb;  // copy format/volume/pan/cursor/3D state
  b.in_use = 1;
  b.playing = 0;
  b.data = (u8*)malloc(sb->bytes ? sb->bytes : 1);
  if (!b.data) { b = {}; return DSERR_UNSUPPORTED_; }
  memcpy(b.data, sb->data, sb->bytes);
  ds_obj* o = (ds_obj*)malloc(sizeof(ds_obj));
  o->vtbl = g_dsb_vtbl;
  o->refcount = 1;
  o->kind = 2;
  o->buf_idx = idx;
  *out = o;
  return DS_OK_;
}
int TRT_GUEST_ABI ds_SetCooperativeLevel(void*, void* hwnd, u32 level) {
  (void)hwnd; (void)level;
  return DS_OK_;  // console has no mixer to compete with
}
int TRT_GUEST_ABI ds_Compact(void*) { return DS_OK_; }
int TRT_GUEST_ABI ds_GetSpeakerConfig(void*, u32* out) {
  if (out) *out = 0x00000004;  // DSSPEAKER_STEREO | (speaker config << 16)
  return DS_OK_;
}
int TRT_GUEST_ABI ds_SetSpeakerConfig(void*, u32) { return DS_OK_; }
int TRT_GUEST_ABI ds_Initialize(void*, const void*, void*) { return DS_OK_; }
int TRT_GUEST_ABI ds_VerifyCertification(void*, u32* out) {
  if (out) *out = 1;  // DS_CERTIFIED
  return DS_OK_;
}

// ---- IDirectSoundBuffer8 (22 slots; DS8 adds SetFX etc. after Restore) ----
int TRT_GUEST_ABI dsb_GetCaps(void* self, void* caps) {
  (void)self;
  if (!caps) return DSERR_INVALIDPARAM_;
  u32* p = (u32*)caps;
  p[1] = 0x00008000;  // DSBCAPS_GETCURRENTPOSITION2
  return DS_OK_;
}
int TRT_GUEST_ABI dsb_GetCurrentPosition(void* self, u32* play, u32* write) {
  // Wine sec_playpos/sec_mixpos: the play cursor advances in real time
  // while the buffer plays; the write cursor sits a safety margin ahead.
  const ds_obj* o = (ds_obj*)self;
  ds_buf* b = buf_at(o->buf_idx);
  if (!b) return DSERR_INVALIDPARAM_;
  const u32 pos = ds_play_pos(b);
  if (play) *play = pos;
  if (write) {
    const u32 frame_bytes = b->channels * (b->bits / 8);
    const u32 margin_frames = b->rate / 10;  // ~100 ms safety margin
    const u32 margin = margin_frames * (frame_bytes ? frame_bytes : 4);
    u32 w = pos + margin;
    if (b->bytes) w %= b->bytes;
    *write = w;
  }
  return DS_OK_;
}
int TRT_GUEST_ABI dsb_GetFormat(void* self, void* wfx, u32* size) {
  const ds_obj* o = (ds_obj*)self;
  const ds_buf* b = buf_at(o->buf_idx);
  if (!size) return DSERR_INVALIDPARAM_;
  if (wfx && *size >= 18) {
    wfx_peek* w = (wfx_peek*)wfx;
    w->wFormatTag = (u16)(b ? b->format_tag : 1);
    w->nChannels = (u16)(b ? b->channels : 2);
    w->nSamplesPerSec = b ? b->rate : 44100;
    const u32 block_align = (b ? b->channels : 2) * ((b ? b->bits : 16) / 8);
    w->nAvgBytesPerSec = w->nSamplesPerSec * block_align;
    w->nBlockAlign = (u16)block_align;
    w->wBitsPerSample = (u16)(b ? b->bits : 16);
  }
  *size = 18;
  return DS_OK_;
}
int TRT_GUEST_ABI dsb_GetVolume(void* self, i32* out) {
  const ds_obj* o = (ds_obj*)self;
  const ds_buf* b = buf_at(o->buf_idx);
  if (out) *out = b ? b->volume : 0;  // 0 = full volume (DSBVOLUME_MAX)
  return DS_OK_;
}
int TRT_GUEST_ABI dsb_GetPan(void* self, i32* out) {
  const ds_obj* o = (ds_obj*)self;
  const ds_buf* b = buf_at(o->buf_idx);
  if (out) *out = b ? b->pan : 0;
  return DS_OK_;
}
int TRT_GUEST_ABI dsb_GetFrequency(void* self, u32* out) {
  const ds_obj* o = (ds_obj*)self;
  const ds_buf* b = buf_at(o->buf_idx);
  if (out) *out = b ? b->rate : 44100;
  return DS_OK_;
}
int TRT_GUEST_ABI dsb_GetStatus(void* self, u32* out) {
  const ds_obj* o = (ds_obj*)self;
  const u32 idx = o->buf_idx;
  const ds_buf* b = buf_at(idx);
  if (out) *out = (b && b->playing) ? (0x1 | 0x2) : 0;  // PLAYING|LOOPING
  return DS_OK_;
}
int TRT_GUEST_ABI dsb_Initialize(void*, const void*, void*) {
  return DSERR_UNSUPPORTED_;  // already initialized
}
int TRT_GUEST_ABI dsb_Lock(void* self, u32 offset, u32 bytes, void** ptr1,
                           u32* bytes1, void** ptr2, u32* bytes2, u32) {
  const ds_obj* o = (ds_obj*)self;
  const u32 idx = o->buf_idx;
  ds_buf* b = buf_at(idx);
  if (!b || !ptr1 || !bytes1) return DSERR_INVALIDPARAM_;
  if (offset >= b->bytes) return DSERR_INVALIDPARAM_;
  // Wine Lock: when the range wraps past the end of the buffer, the tail
  // comes back as a second region starting at the buffer base (M-15).
  u32 len1 = bytes, len2 = 0;
  if (bytes == 0 || offset + bytes > b->bytes) {
    len1 = b->bytes - offset;
    if (bytes != 0) len2 = (offset + bytes) - b->bytes;
  }
  *ptr1 = b->data + offset;
  *bytes1 = len1;
  if (ptr2 && bytes2) {
    if (len2) { *ptr2 = b->data; *bytes2 = len2; }
    else { *ptr2 = nullptr; *bytes2 = 0; }
  }
  b->lock_off1 = offset;
  b->lock_len1 = len1;
  b->lock_off2 = 0;
  b->lock_len2 = len2;
  return DS_OK_;
}
int TRT_GUEST_ABI dsb_Play(void* self, u32, u32, u32 flags) {  // reserved, priority, flags
  const ds_obj* o = (ds_obj*)self;
  const u32 idx = o->buf_idx;
  ds_buf* b = buf_at(idx);
  if (!b) return DSERR_INVALIDPARAM_;
  // Resume from the frozen cursor (Stop/SetCurrentPosition left it there).
  b->play_base = b->play_pos;
  b->play_start_ns = ds_now_ns();
  b->playing = 1;
  b->loop = (flags & 0x1u) ? 1 : 0;  // DSBPLAY_LOOPING
  // Emit the whole buffer once (short SFX written before Play). Unlock
  // emits only while playing, so this is the single submission (M-17).
  dsound_emit_buf(b, b->data, b->bytes);
  return DS_OK_;
}
int TRT_GUEST_ABI dsb_SetCurrentPosition(void* self, u32 pos) {
  const ds_obj* o = (ds_obj*)self;
  ds_buf* b = buf_at(o->buf_idx);
  if (!b) return DSERR_INVALIDPARAM_;
  if (pos > b->bytes) return DSERR_INVALIDPARAM_;
  b->play_pos = pos;
  b->play_base = pos;
  if (b->playing) b->play_start_ns = ds_now_ns();
  return DS_OK_;
}
int TRT_GUEST_ABI dsb_SetFormat(void* self, const void* wfx) {
  const ds_obj* o = (ds_obj*)self;
  ds_buf* b = buf_at(o->buf_idx);
  if (!b) return DSERR_INVALIDPARAM_;
  if (!b->is_primary) return DSERR_INVALIDPARAM_;  // secondary: not allowed
  if (!wfx) return DSERR_INVALIDPARAM_;
  const wfx_peek* w = (const wfx_peek*)wfx;
  b->format_tag = w->wFormatTag;
  if (w->nChannels) b->channels = w->nChannels;
  if (w->nSamplesPerSec) b->rate = w->nSamplesPerSec;
  if (w->wBitsPerSample) b->bits = w->wBitsPerSample;
  return DS_OK_;
}
int TRT_GUEST_ABI dsb_SetVolume(void* self, i32 v) {
  const ds_obj* o = (ds_obj*)self;
  ds_buf* b = buf_at(o->buf_idx);
  if (!b) return DSERR_INVALIDPARAM_;
  if (v < -10000) v = -10000;
  if (v > 0) v = 0;
  b->volume = v;
  return DS_OK_;
}
int TRT_GUEST_ABI dsb_SetPan(void* self, i32 p) {
  const ds_obj* o = (ds_obj*)self;
  ds_buf* b = buf_at(o->buf_idx);
  if (!b) return DSERR_INVALIDPARAM_;
  if (p < -10000) p = -10000;
  if (p > 10000) p = 10000;
  b->pan = p;
  return DS_OK_;
}
int TRT_GUEST_ABI dsb_SetFrequency(void* self, u32 f) {
  const ds_obj* o = (ds_obj*)self;
  const u32 idx = o->buf_idx;
  ds_buf* b = buf_at(idx);
  if (b && f) b->rate = f;
  return DS_OK_;
}
int TRT_GUEST_ABI dsb_Stop(void* self) {
  const ds_obj* o = (ds_obj*)self;
  const u32 idx = o->buf_idx;
  ds_buf* b = buf_at(idx);
  if (b) {
    (void)ds_play_pos(b);  // freeze the cursor where it stopped (D-04)
    b->playing = 0;
  }
  return DS_OK_;
}
int TRT_GUEST_ABI dsb_Unlock(void* self, void* ptr1, u32 bytes1, void* ptr2,
                             u32 bytes2) {
  const ds_obj* o = (ds_obj*)self;
  const u32 idx = o->buf_idx;
  ds_buf* b = buf_at(idx);
  if (!b) return DSERR_INVALIDPARAM_;
  // The engine wrote into the locked regions; emit exactly those regions
  // (D-01) — and only while the buffer is playing (M-17: Play already
  // emitted the whole buffer, so emitting here while stopped would double
  // the submission). Region bounds come from the pointers the guest hands
  // back, validated against the buffer store.
  if (!b->playing) return DS_OK_;
  const u8* base = b->data;
  if (ptr1 && bytes1) {
    const u8* p = (const u8*)ptr1;
    u32 off = (p >= base && p < base + b->bytes) ? (u32)(p - base) : b->lock_off1;
    u32 len = bytes1;
    if (off + len > b->bytes) len = b->bytes - off;
    if (len) dsound_emit_buf(b, base + off, len);
  }
  if (ptr2 && bytes2) {
    const u8* p = (const u8*)ptr2;
    u32 off = (p >= base && p < base + b->bytes) ? (u32)(p - base) : b->lock_off2;
    u32 len = bytes2;
    if (off + len > b->bytes) len = b->bytes - off;
    if (len) dsound_emit_buf(b, base + off, len);
  }
  return DS_OK_;
}
int TRT_GUEST_ABI dsb_Restore(void*) { return DS_OK_; }
int TRT_GUEST_ABI dsb_SetFX(void*, u32, const void*, void*) {
  return E_NOTIMPL_DS;  // DS8 FX graphs: visible, rare
}
int TRT_GUEST_ABI dsb_AcquireResources(void*, u32, u32) { return DS_OK_; }
int TRT_GUEST_ABI dsb_GetObjectInPath(void*, const void*, u32, const void*,
                                      void**) {
  return E_NOTIMPL_DS;
}

// ---- DirectSound3D objects (Wine sound3d.c) ----
// DS3DLISTENER (64 bytes): dwSize, vPosition[3], vVelocity[3],
// vOrientFront[3], vOrientTop[3], flDistanceFactor, flRolloffFactor,
// flDopplerFactor. DS3DBUFFER (64 bytes): dwSize, vPosition[3],
// vVelocity[3], dwInsideConeAngle, dwOutsideConeAngle,
// vConeOrientation[3], lConeOutsideVolume, flMinDistance, flMaxDistance,
// dwMode.
namespace {
void ds3d_read_vec(const u8* p, u32 off, float* v) {
  memcpy(v, p + off, 12);
}
void ds3d_write_vec(u8* p, u32 off, const float* v) {
  memcpy(p + off, v, 12);
}
ds_buf* ds3d_buf_of(void* self) {
  ds3d_obj* o = (ds3d_obj*)self;
  return (o && o->kind == 4) ? buf_at(o->buf_idx) : nullptr;
}
}  // namespace

u32 TRT_GUEST_ABI ds3d_AR(void* self) {
  return ++((ds3d_obj*)self)->refcount;
}
u32 TRT_GUEST_ABI ds3d_Rel(void* self) {
  ds3d_obj* o = (ds3d_obj*)self;
  if (o->refcount) --o->refcount;
  if (o->refcount == 0 && o->kind == 4) { free(o); return 0; }
  return o->refcount;
}
int TRT_GUEST_ABI ds3d_QI(void* self, const void*, void** ppv) {
  if (!ppv) return DSERR_INVALIDPARAM_;
  ((ds3d_obj*)self)->refcount++;
  *ppv = self;
  return DS_OK_;
}

// ---- IDirectSound3DListener (18 slots) ----
int TRT_GUEST_ABI ds3dl_GetAllParameters(void* self, void* params) {
  (void)self;
  if (!params) return DSERR_INVALIDPARAM_;
  u8* p = (u8*)params;
  if (*(const u32*)p < 64) return DSERR_INVALIDPARAM_;
  ds3d_write_vec(p, 4, g_ds3d_listener.pos);
  ds3d_write_vec(p, 16, g_ds3d_listener.vel);
  ds3d_write_vec(p, 28, g_ds3d_listener.front);
  ds3d_write_vec(p, 40, g_ds3d_listener.top);
  memcpy(p + 52, &g_ds3d_listener.distance_factor, 4);
  memcpy(p + 56, &g_ds3d_listener.rolloff_factor, 4);
  memcpy(p + 60, &g_ds3d_listener.doppler_factor, 4);
  return DS_OK_;
}
int TRT_GUEST_ABI ds3dl_GetDistanceFactor(void*, float* out) {
  if (!out) return DSERR_INVALIDPARAM_;
  *out = g_ds3d_listener.distance_factor;
  return DS_OK_;
}
int TRT_GUEST_ABI ds3dl_GetDopplerFactor(void*, float* out) {
  if (!out) return DSERR_INVALIDPARAM_;
  *out = g_ds3d_listener.doppler_factor;
  return DS_OK_;
}
int TRT_GUEST_ABI ds3dl_GetOrientation(void*, float* front, float* top) {
  if (front) memcpy(front, g_ds3d_listener.front, 12);
  if (top) memcpy(top, g_ds3d_listener.top, 12);
  return DS_OK_;
}
int TRT_GUEST_ABI ds3dl_GetPosition(void*, float* pos) {
  if (!pos) return DSERR_INVALIDPARAM_;
  memcpy(pos, g_ds3d_listener.pos, 12);
  return DS_OK_;
}
int TRT_GUEST_ABI ds3dl_GetRolloffFactor(void*, float* out) {
  if (!out) return DSERR_INVALIDPARAM_;
  *out = g_ds3d_listener.rolloff_factor;
  return DS_OK_;
}
int TRT_GUEST_ABI ds3dl_GetVelocity(void*, float* vel) {
  if (!vel) return DSERR_INVALIDPARAM_;
  memcpy(vel, g_ds3d_listener.vel, 12);
  return DS_OK_;
}
int TRT_GUEST_ABI ds3dl_SetAllParameters(void* self, const void* params, u32) {
  (void)self;
  if (!params) return DSERR_INVALIDPARAM_;
  const u8* p = (const u8*)params;
  if (*(const u32*)p < 64) return DSERR_INVALIDPARAM_;
  ds3d_read_vec(p, 4, g_ds3d_listener.pos);
  ds3d_read_vec(p, 16, g_ds3d_listener.vel);
  ds3d_read_vec(p, 28, g_ds3d_listener.front);
  ds3d_read_vec(p, 40, g_ds3d_listener.top);
  memcpy(&g_ds3d_listener.distance_factor, p + 52, 4);
  memcpy(&g_ds3d_listener.rolloff_factor, p + 56, 4);
  memcpy(&g_ds3d_listener.doppler_factor, p + 60, 4);
  return DS_OK_;
}
int TRT_GUEST_ABI ds3dl_SetDistanceFactor(void*, float v, u32) {
  if (v <= 0) return DSERR_INVALIDPARAM_;
  g_ds3d_listener.distance_factor = v;
  return DS_OK_;
}
int TRT_GUEST_ABI ds3dl_SetDopplerFactor(void*, float v, u32) {
  if (v < 0) return DSERR_INVALIDPARAM_;
  g_ds3d_listener.doppler_factor = v;
  return DS_OK_;
}
int TRT_GUEST_ABI ds3dl_SetOrientation(void*, const float* front,
                                       const float* top, u32) {
  if (front) memcpy(g_ds3d_listener.front, front, 12);
  if (top) memcpy(g_ds3d_listener.top, top, 12);
  return DS_OK_;
}
int TRT_GUEST_ABI ds3dl_SetPosition(void*, const float* pos, u32) {
  if (!pos) return DSERR_INVALIDPARAM_;
  memcpy(g_ds3d_listener.pos, pos, 12);
  return DS_OK_;
}
int TRT_GUEST_ABI ds3dl_SetRolloffFactor(void*, float v, u32) {
  if (v < 0) return DSERR_INVALIDPARAM_;
  g_ds3d_listener.rolloff_factor = v;
  return DS_OK_;
}
int TRT_GUEST_ABI ds3dl_SetVelocity(void*, const float* vel, u32) {
  if (!vel) return DSERR_INVALIDPARAM_;
  memcpy(g_ds3d_listener.vel, vel, 12);
  return DS_OK_;
}
int TRT_GUEST_ABI ds3dl_CommitDeferredSettings(void*) { return DS_OK_; }

// ---- IDirectSound3DBuffer (21 slots) ----
int TRT_GUEST_ABI ds3db_GetAllParameters(void* self, void* params) {
  ds_buf* b = ds3d_buf_of(self);
  if (!b || !params) return DSERR_INVALIDPARAM_;
  u8* p = (u8*)params;
  if (*(const u32*)p < 64) return DSERR_INVALIDPARAM_;
  ds3d_write_vec(p, 4, b->pos3d);
  ds3d_write_vec(p, 16, b->vel3d);
  *(u32*)(p + 28) = (u32)b->cone_angles[0];
  *(u32*)(p + 32) = (u32)b->cone_angles[1];
  ds3d_write_vec(p, 36, b->cone_orient);
  *(i32*)(p + 48) = b->cone_outside_vol;
  memcpy(p + 52, &b->min_dist, 4);
  memcpy(p + 56, &b->max_dist, 4);
  *(u32*)(p + 60) = b->mode3d;
  return DS_OK_;
}
int TRT_GUEST_ABI ds3db_GetConeAngles(void* self, u32* inside, u32* outside) {
  ds_buf* b = ds3d_buf_of(self);
  if (!b) return DSERR_INVALIDPARAM_;
  if (inside) *inside = (u32)b->cone_angles[0];
  if (outside) *outside = (u32)b->cone_angles[1];
  return DS_OK_;
}
int TRT_GUEST_ABI ds3db_GetConeOrientation(void* self, float* orient) {
  ds_buf* b = ds3d_buf_of(self);
  if (!b || !orient) return DSERR_INVALIDPARAM_;
  memcpy(orient, b->cone_orient, 12);
  return DS_OK_;
}
int TRT_GUEST_ABI ds3db_GetConeOutsideVolume(void* self, i32* out) {
  ds_buf* b = ds3d_buf_of(self);
  if (!b || !out) return DSERR_INVALIDPARAM_;
  *out = b->cone_outside_vol;
  return DS_OK_;
}
int TRT_GUEST_ABI ds3db_GetMaxDistance(void* self, float* out) {
  ds_buf* b = ds3d_buf_of(self);
  if (!b || !out) return DSERR_INVALIDPARAM_;
  *out = b->max_dist;
  return DS_OK_;
}
int TRT_GUEST_ABI ds3db_GetMinDistance(void* self, float* out) {
  ds_buf* b = ds3d_buf_of(self);
  if (!b || !out) return DSERR_INVALIDPARAM_;
  *out = b->min_dist;
  return DS_OK_;
}
int TRT_GUEST_ABI ds3db_GetMode(void* self, u32* out) {
  ds_buf* b = ds3d_buf_of(self);
  if (!b || !out) return DSERR_INVALIDPARAM_;
  *out = b->mode3d;
  return DS_OK_;
}
int TRT_GUEST_ABI ds3db_GetPosition(void* self, float* pos) {
  ds_buf* b = ds3d_buf_of(self);
  if (!b || !pos) return DSERR_INVALIDPARAM_;
  memcpy(pos, b->pos3d, 12);
  return DS_OK_;
}
int TRT_GUEST_ABI ds3db_GetVelocity(void* self, float* vel) {
  ds_buf* b = ds3d_buf_of(self);
  if (!b || !vel) return DSERR_INVALIDPARAM_;
  memcpy(vel, b->vel3d, 12);
  return DS_OK_;
}
int TRT_GUEST_ABI ds3db_SetAllParameters(void* self, const void* params, u32) {
  ds_buf* b = ds3d_buf_of(self);
  if (!b || !params) return DSERR_INVALIDPARAM_;
  const u8* p = (const u8*)params;
  if (*(const u32*)p < 64) return DSERR_INVALIDPARAM_;
  ds3d_read_vec(p, 4, b->pos3d);
  b->has3d = 1;
  ds3d_read_vec(p, 16, b->vel3d);
  b->cone_angles[0] = (float)*(const u32*)(p + 28);
  b->cone_angles[1] = (float)*(const u32*)(p + 32);
  ds3d_read_vec(p, 36, b->cone_orient);
  b->cone_outside_vol = *(const i32*)(p + 48);
  memcpy(&b->min_dist, p + 52, 4);
  memcpy(&b->max_dist, p + 56, 4);
  b->mode3d = *(const u32*)(p + 60);
  return DS_OK_;
}
int TRT_GUEST_ABI ds3db_SetConeAngles(void* self, u32 inside, u32 outside, u32) {
  ds_buf* b = ds3d_buf_of(self);
  if (!b) return DSERR_INVALIDPARAM_;
  if (inside > 360 || outside > 360 || inside > outside)
    return DSERR_INVALIDPARAM_;
  b->cone_angles[0] = (float)inside;
  b->cone_angles[1] = (float)outside;
  return DS_OK_;
}
int TRT_GUEST_ABI ds3db_SetConeOrientation(void* self, const float* orient, u32) {
  ds_buf* b = ds3d_buf_of(self);
  if (!b || !orient) return DSERR_INVALIDPARAM_;
  memcpy(b->cone_orient, orient, 12);
  return DS_OK_;
}
int TRT_GUEST_ABI ds3db_SetConeOutsideVolume(void* self, i32 vol, u32) {
  ds_buf* b = ds3d_buf_of(self);
  if (!b) return DSERR_INVALIDPARAM_;
  if (vol < -10000) vol = -10000;
  if (vol > 0) vol = 0;
  b->cone_outside_vol = vol;
  return DS_OK_;
}
int TRT_GUEST_ABI ds3db_SetMaxDistance(void* self, float v, u32) {
  ds_buf* b = ds3d_buf_of(self);
  if (!b) return DSERR_INVALIDPARAM_;
  if (v <= 0) return DSERR_INVALIDPARAM_;
  b->max_dist = v;
  return DS_OK_;
}
int TRT_GUEST_ABI ds3db_SetMinDistance(void* self, float v, u32) {
  ds_buf* b = ds3d_buf_of(self);
  if (!b) return DSERR_INVALIDPARAM_;
  if (v <= 0) return DSERR_INVALIDPARAM_;
  b->min_dist = v;
  return DS_OK_;
}
int TRT_GUEST_ABI ds3db_SetMode(void* self, u32 mode, u32) {
  ds_buf* b = ds3d_buf_of(self);
  if (!b) return DSERR_INVALIDPARAM_;
  if (mode > 2) return DSERR_INVALIDPARAM_;
  b->mode3d = mode;
  return DS_OK_;
}
int TRT_GUEST_ABI ds3db_SetPosition(void* self, const float* pos, u32) {
  ds_buf* b = ds3d_buf_of(self);
  if (!b || !pos) return DSERR_INVALIDPARAM_;
  memcpy(b->pos3d, pos, 12);
  b->has3d = 1;
  return DS_OK_;
}
int TRT_GUEST_ABI ds3db_SetVelocity(void* self, const float* vel, u32) {
  ds_buf* b = ds3d_buf_of(self);
  if (!b || !vel) return DSERR_INVALIDPARAM_;
  memcpy(b->vel3d, vel, 12);
  return DS_OK_;
}

const void* g_ds3dl_vtbl[18] = {
    (const void*)&ds3d_QI,
    (const void*)&ds3d_AR,
    (const void*)&ds3d_Rel,
    (const void*)&ds3dl_GetAllParameters,      // 3
    (const void*)&ds3dl_GetDistanceFactor,     // 4
    (const void*)&ds3dl_GetDopplerFactor,      // 5
    (const void*)&ds3dl_GetOrientation,        // 6
    (const void*)&ds3dl_GetPosition,           // 7
    (const void*)&ds3dl_GetRolloffFactor,      // 8
    (const void*)&ds3dl_GetVelocity,           // 9
    (const void*)&ds3dl_SetAllParameters,      // 10
    (const void*)&ds3dl_SetDistanceFactor,     // 11
    (const void*)&ds3dl_SetDopplerFactor,      // 12
    (const void*)&ds3dl_SetOrientation,        // 13
    (const void*)&ds3dl_SetPosition,           // 14
    (const void*)&ds3dl_SetRolloffFactor,      // 15
    (const void*)&ds3dl_SetVelocity,           // 16
    (const void*)&ds3dl_CommitDeferredSettings,  // 17
};
const void* g_ds3db_vtbl[21] = {
    (const void*)&ds3d_QI,
    (const void*)&ds3d_AR,
    (const void*)&ds3d_Rel,
    (const void*)&ds3db_GetAllParameters,     // 3
    (const void*)&ds3db_GetConeAngles,        // 4
    (const void*)&ds3db_GetConeOrientation,   // 5
    (const void*)&ds3db_GetConeOutsideVolume, // 6
    (const void*)&ds3db_GetMaxDistance,       // 7
    (const void*)&ds3db_GetMinDistance,       // 8
    (const void*)&ds3db_GetMode,              // 9
    (const void*)&ds3db_GetPosition,          // 10
    (const void*)&ds3db_GetVelocity,          // 11
    (const void*)&ds3db_SetAllParameters,     // 12
    (const void*)&ds3db_SetConeAngles,        // 13
    (const void*)&ds3db_SetConeOrientation,   // 14
    (const void*)&ds3db_SetConeOutsideVolume, // 15
    (const void*)&ds3db_SetMaxDistance,       // 16
    (const void*)&ds3db_SetMinDistance,       // 17
    (const void*)&ds3db_SetMode,              // 18
    (const void*)&ds3db_SetPosition,          // 19
    (const void*)&ds3db_SetVelocity,          // 20
};

// ---- module entry points ----
int TRT_GUEST_ABI trt_DirectSoundCreate(const void* guid, void** out_ds,
                                        void* unk) {
  (void)guid; (void)unk;
  char line[96];
  snprintf(line, sizeof(line), "dsound: DirectSoundCreate");
  log_line(line);
  if (!out_ds) return DSERR_INVALIDPARAM_;
  static ds_obj g_ds;  // IDirectSound (v11) — the non-8 flavor
  g_ds.vtbl = g_ds8_vtbl;  // vtable prefix-compatible (slots 0-10 identical)
  g_ds.refcount = 1;
  g_ds.kind = 1;
  *out_ds = &g_ds;
  return DS_OK_;
}
int TRT_GUEST_ABI trt_DirectSoundCreate8(const void* guid, void** out_ds,
                                         void* unk) {
  (void)guid; (void)unk;
  char line[96];
  snprintf(line, sizeof(line), "dsound: DirectSoundCreate8");
  log_line(line);
  if (!out_ds) return DSERR_INVALIDPARAM_;
  static ds_obj g_ds8;
  g_ds8.vtbl = g_ds8_vtbl;
  g_ds8.refcount = 1;
  g_ds8.kind = 1;
  *out_ds = &g_ds8;
  return DS_OK_;
}
// LPDSENUMCALLBACK(guid, desc, module, ctx): BOOL, 4 args. The A flavour
// takes char strings, the W flavour UTF-16. Called once with the primary
// device (guid == nullptr), exactly like Wine's enumeration.
u32 TRT_GUEST_ABI trt_DirectSoundEnumerateW(void* cb, void* ctx) {
  char line[96];
  snprintf(line, sizeof(line), "dsound: EnumerateW (1 device, callback fired)");
  log_line(line);
  if (cb) {
    static const u16 k_desc[] = {'P', 'r', 'i', 'm', 'a', 'r', 'y', ' ',
                                 'S', 'o', 'u', 'n', 'd', ' ', 'D', 'r',
                                 'i', 'v', 'e', 'r', 0};
    static const u16 k_mod[] = {'d', 's', 'o', 'u', 'n', 'd', '.', 'd',
                                'l', 'l', 0};
    const u64 cont = trt_call_guest(cb, 0, (u64)(uintptr_t)k_desc,
                                    (u64)(uintptr_t)k_mod, (u64)(uintptr_t)ctx);
    (void)cont;  // FALSE would stop enumeration; only one device exists
  }
  return DS_OK_;
}
u32 TRT_GUEST_ABI trt_DirectSoundEnumerateA(void* cb, void* ctx) {
  char line[96];
  snprintf(line, sizeof(line), "dsound: EnumerateA (1 device, callback fired)");
  log_line(line);
  if (cb) {
    static const char k_desc[] = "Primary Sound Driver";
    static const char k_mod[] = "dsound.dll";
    const u64 cont = trt_call_guest(cb, 0, (u64)(uintptr_t)k_desc,
                                    (u64)(uintptr_t)k_mod, (u64)(uintptr_t)ctx);
    (void)cont;
  }
  return DS_OK_;
}
int TRT_GUEST_ABI trt_DirectSoundCaptureCreate(const void*, void** out,
                                               void*) {
  if (out) *out = nullptr;
  return DSERR_UNSUPPORTED_;  // no capture on console (mic is GDK-only)
}
int TRT_GUEST_ABI trt_DirectSoundCaptureCreate8(const void*, void** out, void*) {
  if (out) *out = nullptr;
  return DSERR_UNSUPPORTED_;
}
u32 TRT_GUEST_ABI trt_DirectSoundCaptureEnumerateW(void*, void*) {
  return DS_OK_;  // zero capture devices
}
int TRT_GUEST_ABI trt_GetDeviceID(const void* guid_src, void* guid_dest) {
  if (!guid_src || !guid_dest) return (int)0x80070057u;  // E_INVALIDARG
  memcpy(guid_dest, guid_src, 16);
  return DS_OK_;
}
int TRT_GUEST_ABI trt_DirectSoundFullDuplexCreate(
    const void*, const void*, const void*, const void*, void*, u32,
    void** pp_dsfd, void** pp_cap8, void** pp_buf8, void*) {
  if (pp_dsfd) *pp_dsfd = nullptr;
  if (pp_cap8) *pp_cap8 = nullptr;
  if (pp_buf8) *pp_buf8 = nullptr;
  return DSERR_UNSUPPORTED_;  // mic capture unsupported on console
}

// ---- vtables (SDK order) ----
const void* g_ds8_vtbl[12] = {
    (const void*)&ds_QI,
    (const void*)&ds_AR,
    (const void*)&ds_Rel,
    (const void*)&ds_CreateSoundBuffer,   // 3
    (const void*)&ds_GetCaps,             // 4
    (const void*)&ds_DuplicateSoundBuffer,// 5
    (const void*)&ds_SetCooperativeLevel, // 6
    (const void*)&ds_Compact,             // 7
    (const void*)&ds_GetSpeakerConfig,    // 8
    (const void*)&ds_SetSpeakerConfig,    // 9
    (const void*)&ds_Initialize,          // 10
    (const void*)&ds_VerifyCertification, // 11 (DS8 only; harmless on DS)
};
const void* g_dsb_vtbl[22] = {
    (const void*)&ds_QI,
    (const void*)&ds_AR,
    (const void*)&ds_Rel,
    (const void*)&dsb_GetCaps,            // 3
    (const void*)&dsb_GetCurrentPosition, // 4
    (const void*)&dsb_GetFormat,          // 5
    (const void*)&dsb_GetVolume,          // 6
    (const void*)&dsb_GetPan,             // 7
    (const void*)&dsb_GetFrequency,       // 8
    (const void*)&dsb_GetStatus,          // 9
    (const void*)&dsb_Initialize,         // 10
    (const void*)&dsb_Lock,               // 11
    (const void*)&dsb_Play,               // 12
    (const void*)&dsb_SetCurrentPosition, // 13
    (const void*)&dsb_SetFormat,          // 14
    (const void*)&dsb_SetVolume,          // 15
    (const void*)&dsb_SetPan,             // 16
    (const void*)&dsb_SetFrequency,       // 17
    (const void*)&dsb_Stop,               // 18
    (const void*)&dsb_Unlock,             // 19
    (const void*)&dsb_Restore,            // 20
    (const void*)&dsb_SetFX,              // 21 — DS8-only tail; vtable is
                                          //     22 for Buffer8, 21 for Buffer
};

int trt_bridge_register_dsound(void) {
  static const trt_named_fn k_fns[] = {
      {"DirectSoundCreate", (void*)&trt_DirectSoundCreate},
      {"#1", (void*)&trt_DirectSoundCreate},
      {"DirectSoundCreate8", (void*)&trt_DirectSoundCreate8},
      {"#11", (void*)&trt_DirectSoundCreate8},
      {"DirectSoundEnumerateA", (void*)&trt_DirectSoundEnumerateA},
      {"#2", (void*)&trt_DirectSoundEnumerateW},
      {"DirectSoundEnumerateW", (void*)&trt_DirectSoundEnumerateW},
      {"#3", (void*)&trt_DirectSoundEnumerateW},
      {"DirectSoundCaptureCreate", (void*)&trt_DirectSoundCaptureCreate},
      {"#6", (void*)&trt_DirectSoundCaptureCreate},
      {"DirectSoundCaptureCreate8", (void*)&trt_DirectSoundCaptureCreate8},
      {"#12", (void*)&trt_DirectSoundCaptureCreate8},
      {"DirectSoundCaptureEnumerateA", (void*)&trt_DirectSoundCaptureEnumerateW},
      {"#7", (void*)&trt_DirectSoundCaptureEnumerateW},
      {"DirectSoundCaptureEnumerateW", (void*)&trt_DirectSoundCaptureEnumerateW},
      {"#8", (void*)&trt_DirectSoundCaptureEnumerateW},
      {"GetDeviceID", (void*)&trt_GetDeviceID},
      {"#9", (void*)&trt_GetDeviceID},
      {"DirectSoundFullDuplexCreate", (void*)&trt_DirectSoundFullDuplexCreate},
      {"#10", (void*)&trt_DirectSoundFullDuplexCreate},
  };
  trt_module_register("dsound.dll", TRT_ROUTE_BUILTIN, k_fns,
                      (int)(sizeof(k_fns) / sizeof(k_fns[0])));
  return 0;
}

}  // extern "C"

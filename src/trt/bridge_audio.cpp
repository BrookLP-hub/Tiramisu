// tiramisu/src/trt/bridge_audio.cpp
// XAudio2 for the guest.
//
// Games output sound through XAudio2: they create the engine, a mastering
// voice, source voices per sound, submit buffers and poll GetState. Without
// this bridge a game either crashes at startup or runs muted.
//
// The COM objects use the SDK's EXACT vtable layouts:
//   IXAudio2             3 + 8  slots
//   IXAudio2 voices do NOT inherit IUnknown (Wine xaudio2.idl):
//   base voice 19 slots, source 29, mastering 20 (2.8+), submix 19
// On the console the host publishes a real audio sink through
// trt_audio_set_hooks; the offline harness counts bytes.
#include "bridge_audio.h"
#include "bridge_ole.h"
#include "trt.h"
#include "thunk.h"
#include "images.h"

#include <atomic>
#include <chrono>
#include <deque>
#include <math.h>
#include <vector>
#include <mutex>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include <unordered_set>

namespace {

constexpr int k_xa_e_notimpl = static_cast<int>(0x80004001u);
constexpr int S_OK_ = 0;

int xa_notimpl(const char* fn) {
  // Never log from per-buffer hot path (SubmitSourceBuffer arg guard).
  if (fn && strcmp(fn, "xv_SubmitSourceBuffer") != 0) {
    static std::mutex s_mu;
    static std::unordered_set<std::string> s_logged;
    bool emit = false;
    {
      std::lock_guard<std::mutex> lk(s_mu);
      emit = s_logged.emplace(fn).second;
    }
    if (emit) {
      char line[128];
      snprintf(line, sizeof(line), "xaudio2: %s called (unimplemented)", fn);
      trt_core_log(line);
    }
  }
  return k_xa_e_notimpl;
}

#define E_NOTIMPL_ xa_notimpl(__func__)

// ---- the host audio sink (the console fills this in) ----
struct audio_hooks {
  // a PCM buffer was submitted (pcm bytes, sample rate, channels, bytes/sample)
  int (*submit)(const void* pcm, u32 bytes, u32 rate, u32 channels,
                u32 bytes_per_sample, void* user);
  void* user;
};
audio_hooks g_hooks = {nullptr, nullptr};

trt_audio_voice_submit_fn g_voice_hook = nullptr;
void* g_voice_user = nullptr;

} // namespace

extern "C" void trt_audio_set_hooks(int (*submit)(const void*, u32, u32, u32,
                                                  u32, void*),
                                    void* user) {
  g_hooks.submit = submit;
  g_hooks.user = user;
}

// getter for sibling bridges (openal drives the same sink)
extern "C" void trt_audio_get_hooks(int (**submit)(const void*, u32, u32, u32,
                                                   u32, void*),
                                    void** user) {
  if (submit) *submit = g_hooks.submit;
  if (user) *user = g_hooks.user;
}

extern "C" void trt_audio_set_voice_hook(trt_audio_voice_submit_fn fn,
                                         void* user) {
  g_voice_hook = fn;
  g_voice_user = user;
}

extern "C" int trt_audio_submit_voice(u64 voice_id, const void* pcm, u32 bytes,
                                      u32 rate, u32 channels,
                                      u32 bytes_per_sample, u32 is_float,
                                      float volume) {
  if (!bytes) return 0;
  if (g_voice_hook) {
    g_voice_hook(voice_id, pcm, bytes, rate, channels, bytes_per_sample,
                 is_float, volume, g_voice_user);
    return 1;
  }
  return 0;
}

namespace {

// ---- objects ----
enum voice_kind { VK_MASTER = 1, VK_SOURCE = 2, VK_SUBMIX = 3 };

// One queued buffer in the Wine/FAudio playback model: the buffer plays
// from the voice's playhead, which advances with wall time at
// sample_rate * freq_ratio. BuffersQueued counts entries still in this
// queue; SamplesPlayed advances only as frames are consumed.
struct xa_pending {
  void* context = nullptr;
  u64 frames_total = 0;  // play region + loop expansion
  u64 frames_left = 0;
  u32 flags = 0;
  u32 loop_len = 0;      // frames per loop iteration (0 = no loop)
  u32 loop_count = 0;    // iterations remaining after the first play-through
  u64 loop_end_abs = 0;  // consumed-frame count where the current iteration ends
  const void* pcm = nullptr;  // sliced play region (guest-owned)
  u32 pcm_bytes = 0;
  u32 frame_bytes = 0;
  u32 emitted = 0;       // PCM already handed to the host sink
};

struct xaudio_voice {
  const void** vtbl;
  u32 refcount;
  u32 kind;              // voice_kind
  u32 started;
  u32 stopped;
  u32 buffers_queued;
  u64 samples_played;
  // the source format (WAVEFORMATEX)
  u16 format_tag;
  u16 channels;
  u32 sample_rate;
  u16 bits_per_sample;
  u32 is_float;
  float volume;
  u32 bytes_total;
  u32 creation_flags;
  float freq_ratio = 1.0f;
  float max_ratio = 2.0f;  // XAUDIO2_DEFAULT_FREQ_RATIO
  u32 channel_mask = 0;
  u32 xa_version = 9;
  void* callback = nullptr;  // IXAudio2VoiceCallback (guest COM object)
  u32 stream_ended = 0;      // END_OF_STREAM buffer fully played
  u64 decay_ns = 0;          // steady-clock ns of the last playhead advance
  std::deque<xa_pending> pending;
  float channel_volumes[8] = {1, 1, 1, 1, 1, 1, 1, 1};
  float output_matrix[64] = {};
  u32 matrix_src = 0, matrix_dst = 0;
  // XAUDIO2_FILTER_PARAMETERS + per-channel biquad state.
  u32 filter_type = 0;  // 0 lowpass 1 bandpass 2 highpass 3 notch
  float filter_freq = 1.0f;
  float filter_q = 1.0f;
  bool filter_set = false;
  float filt_z1[8] = {}, filt_z2[8] = {};
  // No XAPO processor is hosted. Never accept a chain that cannot run.
};

struct xaudio_engine {
  const void** vtbl;
  u32 refcount;
  u32 started;
};

std::mutex g_voices_mu;
std::deque<xaudio_voice> g_voices;  // uncapped, pointer-stable across push_back
xaudio_engine g_engine_obj;
xaudio_engine g_engine27_obj;

u64 xa_now_ns() {
  return (u64)std::chrono::duration_cast<std::chrono::nanoseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

xaudio_voice* alloc_voice() {
  std::lock_guard<std::mutex> lk(g_voices_mu);
  g_voices.emplace_back();
  xaudio_voice* v = &g_voices.back();
  // NOTE: no memset here — xaudio_voice now owns a std::deque, and
  // value-initialisation above already zeroed the POD fields.
  v->volume = 1.0f;
  v->freq_ratio = 1.0f;
  v->max_ratio = 2.0f;
  v->decay_ns = xa_now_ns();
  return v;
}

// forward decls for the vtables
extern const void* g_xaudio2_vtbl[13];
extern const void* g_xaudio27_vtbl[16];
extern const void* g_srcvoice_vtbl[29];
extern const void* g_mastervoice_vtbl[20];
extern const void* g_submixvoice_vtbl[19];
u32 xa_mask_for_channels(u16 ch);

// ---- IUnknown on every object ----
u32 TRT_GUEST_ABI xq_AddRef(void* self) {
  if (!self) return 0;
  u32* r = (u32*)self;
  return ++r[2];
}
u32 TRT_GUEST_ABI xq_Release(void* self) {
  if (!self) return 0;
  u32* r = (u32*)self;
  return r[2] ? --r[2] : 0;
}
int TRT_GUEST_ABI xq_QueryInterface(void* self, const u8* riid, void** out) {
  (void)riid;
  if (out) *out = self;
  return S_OK_;
}

// ---- IXAudio2 (slots 3..12 for 2.8/2.9, slots 3..15 for 2.7 COM) ----
int TRT_GUEST_ABI xe_RegisterForCallbacks(void*, void*) { return S_OK_; }
void TRT_GUEST_ABI xe_UnregisterForCallbacks(void*, void*) {}
int TRT_GUEST_ABI xe_CreateSourceVoice(void* self, void** out_voice,
                                       const void* format, u32 flags,
                                       float max_ratio, void* callback,
                                       const void* sends, const void* effects);
int TRT_GUEST_ABI xe_CreateSubmixVoice(void* self, void** out_voice,
                                       u32 channels, u32 rate, u32 flags,
                                       u32 processor, const void* sends,
                                       const void* effects) {
  (void)processor; (void)sends;
  if (!out_voice) return E_NOTIMPL_;
  *out_voice = nullptr;
  if (effects && *(const u32*)effects) return E_NOTIMPL_;
  xaudio_voice* v = alloc_voice();
  v->vtbl = g_submixvoice_vtbl;
  v->xa_version = (self == &g_engine27_obj) ? 7 : 9;
  v->refcount = 1;
  v->kind = VK_SUBMIX;
  v->creation_flags = flags;
  v->channels = (u16)(channels ? channels : 2);
  v->sample_rate = rate ? rate : 48000;
  v->bits_per_sample = 32;
  v->is_float = 1;
  v->channel_mask = xa_mask_for_channels(v->channels);
  *out_voice = v;
  return S_OK_;
}
int TRT_GUEST_ABI xe_CreateMasteringVoice(void* self, void** out_voice,
                                          u32 channels, u32 rate, u32 flags,
                                          const u16* device_id,
                                          const void* effects,
                                          u32 category) {
  (void)device_id; (void)category;
  if (!out_voice) return E_NOTIMPL_;
  *out_voice = nullptr;
  if (effects && *(const u32*)effects) return E_NOTIMPL_;
  xaudio_voice* v = alloc_voice();
  v->xa_version = (self == &g_engine27_obj) ? 7 : 9;
  v->vtbl = v->xa_version == 7 ? g_submixvoice_vtbl : g_mastervoice_vtbl;
  v->refcount = 1;
  v->kind = VK_MASTER;
  v->creation_flags = flags;
  v->channels = (u16)(channels ? channels : 2);
  v->sample_rate = rate ? rate : 48000;
  v->bits_per_sample = 32;
  v->is_float = 1;
  v->channel_mask = xa_mask_for_channels(v->channels);
  *out_voice = v;
  return S_OK_;
}
int TRT_GUEST_ABI xe27_CreateMasteringVoice(void* self, void** out_voice,
                                            u32 channels, u32 rate, u32 flags,
                                            u32 dev_index, const void* effects) {
  (void)dev_index;
  return xe_CreateMasteringVoice(self, out_voice, channels, rate, flags,
                                 nullptr, effects, 0);
}
int TRT_GUEST_ABI xe27_GetDeviceCount(void*, u32* count) {
  if (!count) return E_NOTIMPL_;
  *count = 1u;
  return S_OK_;
}
int TRT_GUEST_ABI xe27_GetDeviceDetails(void*, u32 index, void* details) {
  if (index != 0 || !details) return E_NOTIMPL_;
  // XAUDIO2_DEVICE_DETAILS: DeviceID[256] (512B), DisplayName[256] (512B),
  // Role (u32 @1024), WAVEFORMATEXTENSIBLE OutputFormat (40B @1028)
  memset(details, 0, 1068);
  const char* id = "default";
  const char* name = "Tiramisu Audio";
  u16* wid = (u16*)details;
  u16* wname = (u16*)((u8*)details + 512);
  for (int i = 0; id[i]; ++i) wid[i] = (u16)(u8)id[i];
  for (int i = 0; name[i]; ++i) wname[i] = (u16)(u8)name[i];
  *(u32*)((u8*)details + 1024) = 0xFu;  // GlobalDefaultDevice
  u16* wf = (u16*)((u8*)details + 1028);
  wf[0] = 0xFFFEu;  // WAVE_FORMAT_EXTENSIBLE
  wf[1] = 2u;       // channels
  *(u32*)((u8*)details + 1032) = 48000u;
  *(u32*)((u8*)details + 1036) = 48000u * 8u;
  wf[6] = 8u;       // nBlockAlign
  wf[7] = 32u;      // wBitsPerSample
  wf[8] = 22u;      // cbSize
  *(u32*)((u8*)details + 1048) = 0x3u;  // SPEAKER_FRONT_LEFT | RIGHT
  return S_OK_;
}
int TRT_GUEST_ABI xe27_Initialize(void*, u32, u32) { return S_OK_; }
int TRT_GUEST_ABI xe_StartEngine(void* self) {
  ((xaudio_engine*)self)->started = 1;
  return S_OK_;
}
void TRT_GUEST_ABI xe_StopEngine(void* self) {
  ((xaudio_engine*)self)->started = 0;
}
int TRT_GUEST_ABI xe_CommitChanges(void*, u32) { return S_OK_; }
void TRT_GUEST_ABI xe_GetPerformanceData(void*, void* perf) {
  if (perf) memset(perf, 0, 64);
}
void TRT_GUEST_ABI xe_SetDebugConfiguration(void*, const void*, void*) {}

const void* g_xaudio2_vtbl[13] = {
    (const void*)&xq_QueryInterface,
    (const void*)&xq_AddRef,
    (const void*)&xq_Release,
    (const void*)&xe_RegisterForCallbacks,
    (const void*)&xe_UnregisterForCallbacks,
    (const void*)&xe_CreateSourceVoice,
    (const void*)&xe_CreateSubmixVoice,
    (const void*)&xe_CreateMasteringVoice,
    (const void*)&xe_StartEngine,
    (const void*)&xe_StopEngine,
    (const void*)&xe_CommitChanges,
    (const void*)&xe_GetPerformanceData,
    (const void*)&xe_SetDebugConfiguration,
};

const void* g_xaudio27_vtbl[16] = {
    (const void*)&xq_QueryInterface,
    (const void*)&xq_AddRef,
    (const void*)&xq_Release,
    (const void*)&xe27_GetDeviceCount,
    (const void*)&xe27_GetDeviceDetails,
    (const void*)&xe27_Initialize,
    (const void*)&xe_RegisterForCallbacks,
    (const void*)&xe_UnregisterForCallbacks,
    (const void*)&xe_CreateSourceVoice,
    (const void*)&xe_CreateSubmixVoice,
    (const void*)&xe27_CreateMasteringVoice,
    (const void*)&xe_StartEngine,
    (const void*)&xe_StopEngine,
    (const void*)&xe_CommitChanges,
    (const void*)&xe_GetPerformanceData,
    (const void*)&xe_SetDebugConfiguration,
};

// ---- playback model (D-02, M-10) ----
// IXAudio2VoiceCallback does NOT inherit IUnknown (Wine xaudio2.idl):
//   0 OnVoiceProcessingPassStart 1 OnVoiceProcessingPassEnd 2 OnStreamEnd
//   3 OnBufferStart 4 OnBufferEnd 5 OnLoopEnd 6 OnVoiceError
void xa_fire_callback(xaudio_voice* v, u32 slot, u64 arg) {
  if (!v || !v->callback) return;
  void** vt = *(void***)v->callback;
  if (!vt || !vt[slot]) return;
  trt_call_guest((void*)vt[slot], (u64)(uintptr_t)v->callback, arg, 0, 0);
}

struct xa_event {
  u32 slot;
  u64 arg;
};

// Advance the playhead to now, consuming queued buffers. Events (buffer
// ends, loop ends, stream end) are collected and fired AFTER the queue is
// consistent, so a callback that submits/flushes cannot corrupt the walk.
void xa_decay(xaudio_voice* v) {
  if (!v || !v->started || v->stopped || v->pending.empty()) {
    if (v) v->decay_ns = xa_now_ns();
    return;
  }
  const u64 now = xa_now_ns();
  u64 elapsed_ns = now >= v->decay_ns ? now - v->decay_ns : 0;
  v->decay_ns = now;
  if (!elapsed_ns) return;
  // Frames consumed since the last decay, at the voice rate * freq ratio.
  const u64 frames_total_elapsed =
      (u64)((double)elapsed_ns * (double)v->sample_rate *
            (double)v->freq_ratio / 1e9);
  u64 frames = frames_total_elapsed;
  std::vector<xa_event> events;
  while (frames > 0 && !v->pending.empty()) {
    xa_pending& p = v->pending.front();
    const u64 take = frames < p.frames_left ? frames : p.frames_left;
    frames -= take;
    p.frames_left -= take;
    v->samples_played += take;
    const u64 consumed = p.frames_total - p.frames_left;
    // Loop iteration boundary crossed: fire OnLoopEnd, advance the marker.
    while (p.loop_len > 0 && p.loop_count > 0 &&
           consumed >= p.loop_end_abs) {
      events.push_back({5, (u64)(uintptr_t)p.context}); // OnLoopEnd
      --p.loop_count;
      p.loop_end_abs += p.loop_len;
    }
    if (p.frames_left == 0) {
      events.push_back({4, (u64)(uintptr_t)p.context});  // OnBufferEnd
      if (p.flags & 0x40u) {  // XAUDIO2_END_OF_STREAM
        events.push_back({2, 0});  // OnStreamEnd
        v->stream_ended = 1;
      }
      v->pending.pop_front();
    }
  }
  v->buffers_queued = (u32)v->pending.size();
  for (const xa_event& e : events) xa_fire_callback(v, e.slot, e.arg);
}

// Apply channel volumes, a destination-major output matrix and the voice biquad
// filter to a copy of the PCM. Returns an empty buffer when no transform applies.
std::vector<u8> xa_transform_pcm(xaudio_voice* v, const xa_pending& p,
                                 u32 bps) {
  const u32 ch = v->channels ? v->channels : 2;
  bool need = v->filter_set;
  for (u32 i = 0; i < ch && i < 8; ++i)
    if (v->channel_volumes[i] != 1.0f) need = true;
  const bool matrix = v->matrix_src == ch && v->matrix_dst && v->matrix_dst <= 8;
  const u32 channels_out = matrix ? v->matrix_dst : ch;
  if (matrix) need = true;
  if (!need || !bps || bps>4 || ch>8) return {};
  const u32 frames = p.frame_bytes ? p.pcm_bytes / p.frame_bytes : 0;
  const u64 size = (u64)frames * bps * channels_out;
  if (!size || size > 0xffffffffu) return {};
  std::vector<u8> out((size_t)size);
  // Biquad coefficients (RBJ cookbook). XAudio2 Frequency is normalised
  // 0..1 against Nyquist; OneOverQ is 1/Q.
  float b0 = 1, b1 = 0, b2 = 0, a1 = 0, a2 = 0;
  if (v->filter_set) {
    const float rate = v->sample_rate ? (float)v->sample_rate : 48000.0f;
    float f = v->filter_freq * rate * 0.5f;
    if (f < 10.0f) f = 10.0f;
    if (f > rate * 0.49f) f = rate * 0.49f;
    const float w0 = 6.2831853f * f / rate;
    const float alpha = sinf(w0) * 0.5f * v->filter_q;
    const float cw = cosf(w0);
    const float a0 = 1.0f + alpha;
    switch (v->filter_type) {
      case 1:  // bandpass (constant 0 dB peak)
        b0 = alpha / a0; b1 = 0; b2 = -alpha / a0; break;
      case 2:  // highpass
        b0 = (1 + cw) * 0.5f / a0; b1 = -(1 + cw) / a0;
        b2 = (1 + cw) * 0.5f / a0; break;
      case 3:  // notch
        b0 = 1.0f / a0; b1 = -2 * cw / a0; b2 = 1.0f / a0; break;
      default:  // lowpass
        b0 = (1 - cw) * 0.5f / a0; b1 = (1 - cw) / a0;
        b2 = (1 - cw) * 0.5f / a0; break;
    }
    a1 = -2 * cw / a0;
    a2 = (1 - alpha) / a0;
  }
  for (u32 fr = 0; fr < frames; ++fr) {
    float in[8] = {}, mixed[8] = {};
    for (u32 c = 0; c < ch; ++c) {
      const u8* px = (const u8*)p.pcm + (size_t)fr * p.frame_bytes + (size_t)c * bps;
      if (v->is_float && bps == 4) {
        memcpy(&in[c], px, 4);
      } else if (bps == 1) {
        in[c] = ((int)*px - 128) / 128.0f;
      } else if (bps == 3) {
        int sample = px[0] | (px[1]<<8) | (px[2]<<16);
        in[c] = ((sample ^ 0x800000) - 0x800000) / 8388608.0f;
      } else if (bps == 2) {
        i16 s16;
        memcpy(&s16, px, 2);
        in[c] = (float)s16 / 32768.0f;
      } else {
        i32 s32;
        memcpy(&s32, px, 4);
        in[c] = (float)s32 / 2147483648.0f;
      }
      in[c] *= v->channel_volumes[c];
    }
    if (matrix) {
      // Destination-major: one row of source coefficients per output.
      for (u32 d = 0; d < channels_out; ++d) {
        float acc = 0;
        for (u32 s2 = 0; s2 < ch; ++s2)
          acc += in[s2] * v->output_matrix[d * ch + s2];
        mixed[d] = acc;
      }
    } else {
      for (u32 c = 0; c < ch; ++c) mixed[c] = in[c];
    }
    for (u32 c = 0; c < channels_out; ++c) {
      float y = mixed[c];
      if (v->filter_set) {
        y = b0 * mixed[c] + v->filt_z1[c];
        v->filt_z1[c] = b1 * mixed[c] - a1 * y + v->filt_z2[c];
        v->filt_z2[c] = b2 * mixed[c] - a2 * y;
      }
      if (!isfinite(y)) y = 0.0f;
      if (y > 1.0f) y = 1.0f;
      if (y < -1.0f) y = -1.0f;
      u8* px = out.data() + ((size_t)fr * channels_out + c) * bps;
      if (v->is_float && bps == 4) {
        memcpy(px, &y, 4);
      } else if (bps == 2) {
        const i16 s16 = y >= 1.0f ? 32767 : (i16)(y * 32768.0f);
        memcpy(px, &s16, 2);
      } else {
        if (bps == 1) {
          *px = y >= 1.0f ? 255 : (u8)((int)(y * 128.0f) + 128);
        } else if (bps == 3) {
          const i32 sample = y >= 1.0f ? 8388607 : (i32)(y * 8388608.0f);
          memcpy(px, &sample, 3);
        } else {
          const i32 sample = y >= 1.0f ? 2147483647 : (i32)(y * 2147483648.0);
          memcpy(px, &sample, 4);
        }
      }
    }
  }
  return out;
}

// Hand one queued buffer's sliced PCM to the host sink.
void xa_emit_pending(xaudio_voice* v, xa_pending& p) {
  if (p.emitted || !p.pcm || !p.pcm_bytes) return;
  const u32 bps = p.frame_bytes && v->channels
                      ? p.frame_bytes / (v->channels ? v->channels : 1)
                      : 2;
  std::vector<u8> transformed = xa_transform_pcm(v, p, bps);
  const void* pcm = transformed.empty() ? p.pcm : transformed.data();
  const u32 channels = !transformed.empty() && v->matrix_dst ? v->matrix_dst : v->channels;
  const u32 bytes = transformed.empty() ? p.pcm_bytes : (u32)transformed.size();
  if (!trt_audio_submit_voice((u64)(uintptr_t)v, pcm, bytes,
                              v->sample_rate ? v->sample_rate : 48000,
                              channels, bps,
                              v->is_float, v->volume)) {
    if (g_hooks.submit) {
      g_hooks.submit(pcm, bytes, v->sample_rate, channels, bps,
                     g_hooks.user);
    }
  }
  p.emitted = 1;
}

// ---- IXAudio2Voice base (slots 0..18, no IUnknown) ----
int TRT_GUEST_ABI xv_GetVoiceDetails(void* self, void* details) {
  // XAUDIO2_VOICE_DETAILS: CreationFlags, ActiveFlags, InputChannels,
  // InputSampleRate (16 bytes). The old code wrote a phantom SizeOf word
  // and hardcoded 1ch/48kHz.
  xaudio_voice* v = (xaudio_voice*)self;
  if (!v || !details) return E_NOTIMPL_;
  u32* d = (u32*)details;
  d[0] = v->creation_flags;
  if (v->xa_version == 7) {  // no ActiveFlags before 2.8
    d[1] = v->channels; d[2] = v->sample_rate;
  } else {
    d[1] = 0; d[2] = v->channels; d[3] = v->sample_rate;
  }
  return S_OK_;
}
int TRT_GUEST_ABI xv_SetOutputVoices(void*, const void*) { return S_OK_; }
int TRT_GUEST_ABI xv_SetEffectChain(void* self, const void* chain) {
  if (!self) return (int)0x88960001u;
  // Removing a chain is valid. No XAPO processor is available to attach.
  return chain && *(const u32*)chain ? E_NOTIMPL_ : S_OK_;
}
int TRT_GUEST_ABI xv_EnableEffect(void*, u32, u32) { return E_NOTIMPL_; }
int TRT_GUEST_ABI xv_DisableEffect(void*, u32, u32) { return E_NOTIMPL_; }
void TRT_GUEST_ABI xv_GetEffectState(void*, u32, u32* enabled) {
  if (enabled) *enabled = 0;
}
int TRT_GUEST_ABI xv_SetEffectParameters(void*, u32, const void*, u32, u32) {
  return E_NOTIMPL_;
}
int TRT_GUEST_ABI xv_GetEffectParameters(void*, u32, void*, u32) {
  return E_NOTIMPL_;
}
int TRT_GUEST_ABI xv_SetFilterParameters(void* self, const void* params, u32) {
  // XAUDIO2_FILTER_PARAMETERS: Type, Frequency, OneOverQ
  xaudio_voice* v = (xaudio_voice*)self;
  if (!v || !params) return E_NOTIMPL_;
  const u32* u = (const u32*)params;
  const float* f = (const float*)params;
  v->filter_type = u[0];
  v->filter_freq = f[1];
  v->filter_q = f[2] > 0.0f ? f[2] : 1.0f;
  v->filter_set = true;
  return S_OK_;
}
void TRT_GUEST_ABI xv_GetFilterParameters(void* self, void* params) {
  xaudio_voice* v = (xaudio_voice*)self;
  if (!v || !params) return;
  u32* u = (u32*)params;
  float* f = (float*)params;
  u[0] = v->filter_type;
  f[1] = v->filter_freq;
  f[2] = v->filter_q;
}
int TRT_GUEST_ABI xv_SetOutputFilterParameters(void* self, void*, const void* p,
                                               u32 opset) {
  return xv_SetFilterParameters(self, p, opset);
}
void TRT_GUEST_ABI xv_GetOutputFilterParameters(void* self, void*, void* p) {
  xv_GetFilterParameters(self, p);
}
int TRT_GUEST_ABI xv_SetVolume(void* self, float volume, u32 opset) {
  (void)opset;
  if (self) ((xaudio_voice*)self)->volume = volume;
  return S_OK_;
}
void TRT_GUEST_ABI xv_GetVolume(void* self, float* out) {
  if (out) *out = self ? ((xaudio_voice*)self)->volume : 1.0f;
}
int TRT_GUEST_ABI xv_SetChannelVolumes(void* self, u32 channels,
                                       const float* vols, u32) {
  xaudio_voice* v = (xaudio_voice*)self;
  if (!v || !vols || channels!=v->channels || channels>8) return (int)0x88960001u;
  for (u32 i=0; i<channels; ++i) if (!isfinite(vols[i])) return (int)0x88960001u;
  for (u32 i = 0; i < channels; ++i) v->channel_volumes[i] = vols[i];
  return S_OK_;
}
void TRT_GUEST_ABI xv_GetChannelVolumes(void* self, u32 channels, float* out) {
  xaudio_voice* v = (xaudio_voice*)self;
  if (!v || !out || channels!=v->channels || channels>8) return;
  for (u32 i = 0; i < channels; ++i)
    out[i] = (v && i < 8) ? v->channel_volumes[i] : 1.0f;
}
int TRT_GUEST_ABI xv_SetOutputMatrix(void* self, void*, u32 src, u32 dst,
                                     const float* matrix, u32) {
  xaudio_voice* v = (xaudio_voice*)self;
  if (!v || !matrix || !src || !dst || src != v->channels || src > 8 || dst > 8 ||
      !v->bits_per_sample || v->bits_per_sample % 8 || v->bits_per_sample > 32)
    return (int)0x88960001u;
  for (u32 i=0;i<src*dst;++i) if (!isfinite(matrix[i])) return (int)0x88960001u;
  memcpy(v->output_matrix, matrix, (size_t)src * dst * sizeof(float));
  v->matrix_src = src;
  v->matrix_dst = dst;
  return S_OK_;
}
void TRT_GUEST_ABI xv_GetOutputMatrix(void* self, void*, u32 src, u32 dst,
                                      float* out) {
  xaudio_voice* v = (xaudio_voice*)self;
  if (!v || !out || !src || !dst || src != v->channels || src > 8 || dst > 8) return;
  for (u32 i = 0; i < src * dst; ++i) out[i] = 0.0f;
  if (v && v->matrix_src == src && v->matrix_dst == dst)
    memcpy(out, v->output_matrix, (size_t)src * dst * sizeof(float));
  else
    for (u32 i = 0; i < src && i < dst; ++i) out[i * src + i] = 1.0f;
}
void TRT_GUEST_ABI xv_DestroyVoice(void*) {}

// ---- IXAudio2SourceVoice (slots 19..28) ----
int TRT_GUEST_ABI xv_Start(void* self, u32 flags, u32 opset) {
  (void)flags; (void)opset;
  xaudio_voice* v = (xaudio_voice*)self;
  if (!v) return E_NOTIMPL_;
  const u32 was_started = v->started;
  v->started = 1;
  v->stopped = 0;
  v->decay_ns = xa_now_ns();
  if (!was_started) {
    // Buffers submitted while stopped were queued, not played: hand their
    // PCM to the host sink now, in order (Wine starts them on Start).
    for (auto& p : v->pending) xa_emit_pending(v, p);
    if (!v->pending.empty())
      xa_fire_callback(v, 3, (u64)(uintptr_t)v->pending.front().context);
  }
  static std::atomic<unsigned> starts{0};
  if (starts.fetch_add(1, std::memory_order_relaxed) < 16) {
    char line[128];
    snprintf(line, sizeof(line), "audio: guest XAudio Start rate=%u ch=%u",
             v->sample_rate, (unsigned)v->channels);
    trt_core_log(line);
  }
  return S_OK_;
}
int TRT_GUEST_ABI xv_Stop(void* self, u32 flags, u32 opset) {
  (void)flags; (void)opset;
  xaudio_voice* v = (xaudio_voice*)self;
  if (!v) return E_NOTIMPL_;
  xa_decay(v);  // freeze the playhead at the current position
  v->started = 0;
  v->stopped = 1;
  return S_OK_;
}
// XAUDIO2_BUFFER: Flags, AudioBytes, pAudioData, PlayBegin, PlayLength,
//                LoopBegin, LoopLength, LoopCount, pContext
struct x2_buffer {
  u32 flags;
  u32 audio_bytes;
  const void* audio_data;
  u32 play_begin;
  u32 play_length;
  u32 loop_begin;
  u32 loop_length;
  u32 loop_count;
  void* context;
};
constexpr u32 k_xa_e_invalid_call = 0x88960001u;  // XAUDIO2_E_INVALID_CALL
constexpr u32 k_xa_e_invalid_arg = 0x80070057u;     // E_INVALIDARG
constexpr u32 k_xa_loop_infinite = 255u;

int TRT_GUEST_ABI xv_SubmitSourceBuffer(void* self, const x2_buffer* buf,
                                        const void* wma) {
  (void)wma;
  xaudio_voice* v = (xaudio_voice*)self;
  if (!v || !buf) return (int)k_xa_e_invalid_arg;
  const u32 bps = v->bits_per_sample >= 8 ? (v->bits_per_sample / 8) : 2;
  const u32 frame_bytes = (v->channels ? v->channels : 2) * bps;
  if (!frame_bytes || !buf->audio_data || !buf->audio_bytes)
    return (int)k_xa_e_invalid_call;
  const u64 frames_avail = buf->audio_bytes / frame_bytes;
  // PlayBegin/PlayLength slice the submitted region (Wine validates the
  // range; PlayLength 0 means "to the end of the buffer").
  if (buf->play_begin >= frames_avail) return (int)k_xa_e_invalid_call;
  u64 play_frames = frames_avail - buf->play_begin;
  if (buf->play_length > 0) {
    if ((u64)buf->play_length > play_frames) return (int)k_xa_e_invalid_call;
    play_frames = buf->play_length;
  }
  // Loop region: LoopBegin/LoopLength must sit inside the play region.
  u64 loop_len = 0;
  u32 loop_count = 0;
  if (buf->loop_count > 0 && buf->loop_length > 0) {
    if ((u64)buf->loop_begin >= play_frames ||
        (u64)buf->loop_begin + buf->loop_length > play_frames)
      return (int)k_xa_e_invalid_call;
    loop_len = buf->loop_length;
    loop_count = buf->loop_count;
  }
  xa_decay(v);
  xa_pending p;
  p.context = buf->context;
  p.flags = buf->flags;
  p.loop_len = (u32)loop_len;
  p.loop_count = loop_count == k_xa_loop_infinite ? 0xFFFFFFFEu : loop_count;
  // Total timeline: play region once, then the loop region loop_count times
  // (infinite loops are capped — ExitLoop/Stop/Flush ends them).
  u64 total = play_frames;
  if (loop_len > 0) {
    const u64 extra =
        loop_count == k_xa_loop_infinite
            ? loop_len * 4096ULL
            : loop_len * (u64)loop_count;
    total += extra;
  }
  p.frames_total = total;
  p.frames_left = total;
  p.loop_end_abs = play_frames;
  p.pcm = (const u8*)buf->audio_data + (size_t)buf->play_begin * frame_bytes;
  p.pcm_bytes = (u32)(play_frames * frame_bytes);
  p.frame_bytes = frame_bytes;
  v->bytes_total += buf->audio_bytes;
  static std::atomic<unsigned> submits{0};
  if (submits.fetch_add(1, std::memory_order_relaxed) < 16) {
    char line[144];
    snprintf(line, sizeof(line),
             "audio: guest XAudio Submit bytes=%u rate=%u ch=%u started=%u",
             buf->audio_bytes, v->sample_rate, (unsigned)v->channels,
             (unsigned)v->started);
    trt_core_log(line);
  }
  const bool was_empty = v->pending.empty();
  v->pending.push_back(p);
  v->buffers_queued = (u32)v->pending.size();
  if (v->started && !v->stopped) {
    xa_emit_pending(v, v->pending.back());
    if (was_empty)
      xa_fire_callback(v, 3, (u64)(uintptr_t)buf->context);  // OnBufferStart
  }
  // Not started: the buffer stays queued (silence) until Start emits it.
  return S_OK_;
}
int TRT_GUEST_ABI xv_FlushSourceBuffers(void* self) {
  xaudio_voice* v = (xaudio_voice*)self;
  if (!v) return (int)k_xa_e_invalid_arg;
  v->pending.clear();
  v->buffers_queued = 0;
  v->stream_ended = 0;
  return S_OK_;
}
int TRT_GUEST_ABI xv_Discontinuity(void*) { return S_OK_; }
int TRT_GUEST_ABI xv_ExitLoop(void* self, u32 opset) {
  (void)opset;
  xaudio_voice* v = (xaudio_voice*)self;
  if (!v) return (int)k_xa_e_invalid_arg;
  xa_decay(v);
  if (v->pending.empty()) return S_OK_;
  // Truncate the current buffer to the end of its current loop iteration;
  // no further iterations play. A non-looping buffer is unaffected.
  xa_pending& p = v->pending.front();
  if (p.loop_len == 0 || p.loop_count == 0) return S_OK_;
  const u64 consumed = p.frames_total - p.frames_left;
  if (consumed < p.loop_end_abs) p.frames_left = p.loop_end_abs - consumed;
  p.loop_count = 0;
  return S_OK_;
}
// XAUDIO2_VOICE_STATE: pCurrentBufferContext, BuffersQueued, SamplesPlayed
void TRT_GUEST_ABI xv_GetState(void* self, void* state, u32 flags) {
  (void)flags;
  xaudio_voice* v = (xaudio_voice*)self;
  if (!v || !state) return;
  xa_decay(v);
  void** s = (void**)state;
  // pCurrentBufferContext: the oldest buffer not yet fully played.
  s[0] = v->pending.empty() ? nullptr : v->pending.front().context;
  u32* q = (u32*)state;
  q[2] = (u32)v->pending.size();     // BuffersQueued (offset 8)
  u64* sp = (u64*)state;
  sp[2] = v->samples_played;         // SamplesPlayed (offset 16)
}
int TRT_GUEST_ABI xv_SetFrequencyRatio(void* self, float ratio, u32 opset) {
  (void)opset;
  xaudio_voice* v = (xaudio_voice*)self;
  if (!v) return (int)k_xa_e_invalid_arg;
  // XAUDIO2_MIN_FREQ_RATIO 1/1024 .. the voice's max_ratio (CreateSourceVoice
  // maxRatio, default XAUDIO2_DEFAULT_FREQ_RATIO 2.0).
  if (!(ratio >= (1.0f/1024.0f)) || ratio > v->max_ratio) return (int)k_xa_e_invalid_call;
  xa_decay(v);  // freeze the playhead at the old rate before switching
  v->freq_ratio = ratio;
  return S_OK_;
}
void TRT_GUEST_ABI xv_GetFrequencyRatio(void* self, float* out) {
  xaudio_voice* v = (xaudio_voice*)self;
  if (out) *out = v ? v->freq_ratio : 1.0f;
}
int TRT_GUEST_ABI xv_SetSourceSampleRate(void* self, u32 rate) {
  ((xaudio_voice*)self)->sample_rate = rate;
  return S_OK_;
}
int TRT_GUEST_ABI xv_GetChannelMask(void* self, u32* mask) {
  xaudio_voice* v = (xaudio_voice*)self;
  if (!v || !mask) return (int)k_xa_e_invalid_arg;
  *mask = v->channel_mask ? v->channel_mask : 0x3;
  return S_OK_;
}

const void* g_srcvoice_vtbl[29] = {
    (const void*)&xv_GetVoiceDetails,
    (const void*)&xv_SetOutputVoices,
    (const void*)&xv_SetEffectChain,
    (const void*)&xv_EnableEffect,
    (const void*)&xv_DisableEffect,
    (const void*)&xv_GetEffectState,
    (const void*)&xv_SetEffectParameters,
    (const void*)&xv_GetEffectParameters,
    (const void*)&xv_SetFilterParameters,
    (const void*)&xv_GetFilterParameters,
    (const void*)&xv_SetOutputFilterParameters,
    (const void*)&xv_GetOutputFilterParameters,
    (const void*)&xv_SetVolume,
    (const void*)&xv_GetVolume,
    (const void*)&xv_SetChannelVolumes,
    (const void*)&xv_GetChannelVolumes,
    (const void*)&xv_SetOutputMatrix,
    (const void*)&xv_GetOutputMatrix,
    (const void*)&xv_DestroyVoice,
    (const void*)&xv_Start,
    (const void*)&xv_Stop,
    (const void*)&xv_SubmitSourceBuffer,
    (const void*)&xv_FlushSourceBuffers,
    (const void*)&xv_Discontinuity,
    (const void*)&xv_ExitLoop,
    (const void*)&xv_GetState,
    (const void*)&xv_SetFrequencyRatio,
    (const void*)&xv_GetFrequencyRatio,
    (const void*)&xv_SetSourceSampleRate,
};
const void* g_mastervoice_vtbl[20] = {
    (const void*)&xv_GetVoiceDetails,
    (const void*)&xv_SetOutputVoices,
    (const void*)&xv_SetEffectChain,
    (const void*)&xv_EnableEffect,
    (const void*)&xv_DisableEffect,
    (const void*)&xv_GetEffectState,
    (const void*)&xv_SetEffectParameters,
    (const void*)&xv_GetEffectParameters,
    (const void*)&xv_SetFilterParameters,
    (const void*)&xv_GetFilterParameters,
    (const void*)&xv_SetOutputFilterParameters,
    (const void*)&xv_GetOutputFilterParameters,
    (const void*)&xv_SetVolume,
    (const void*)&xv_GetVolume,
    (const void*)&xv_SetChannelVolumes,
    (const void*)&xv_GetChannelVolumes,
    (const void*)&xv_SetOutputMatrix,
    (const void*)&xv_GetOutputMatrix,
    (const void*)&xv_DestroyVoice,
    (const void*)&xv_GetChannelMask,
};
const void* g_submixvoice_vtbl[19] = {
    (const void*)&xv_GetVoiceDetails,
    (const void*)&xv_SetOutputVoices,
    (const void*)&xv_SetEffectChain,
    (const void*)&xv_EnableEffect,
    (const void*)&xv_DisableEffect,
    (const void*)&xv_GetEffectState,
    (const void*)&xv_SetEffectParameters,
    (const void*)&xv_GetEffectParameters,
    (const void*)&xv_SetFilterParameters,
    (const void*)&xv_GetFilterParameters,
    (const void*)&xv_SetOutputFilterParameters,
    (const void*)&xv_GetOutputFilterParameters,
    (const void*)&xv_SetVolume,
    (const void*)&xv_GetVolume,
    (const void*)&xv_SetChannelVolumes,
    (const void*)&xv_GetChannelVolumes,
    (const void*)&xv_SetOutputMatrix,
    (const void*)&xv_GetOutputMatrix,
    (const void*)&xv_DestroyVoice,
};

// Channel mask for a channel count (Wine/FAudio default layout).
u32 xa_mask_for_channels(u16 ch) {
  switch (ch) {
    case 1: return 0x4;    // SPEAKER_FRONT_CENTER
    case 2: return 0x3;    // FRONT_LEFT | FRONT_RIGHT
    case 3: return 0x7;    // + FRONT_CENTER
    case 4: return 0x33;   // quad
    case 5: return 0x37;   // 5.0
    case 6: return 0x3F;   // 5.1
    case 7: return 0x13F;  // 6.1
    case 8: return 0xFF;   // 7.1
    default: return 0x3;
  }
}

int TRT_GUEST_ABI xe_CreateSourceVoice(void* self, void** out_voice,
                                       const void* format, u32 flags,
                                       float max_ratio, void* callback,
                                       const void* sends, const void* effects) {
  (void)sends;
  if (!out_voice) return E_NOTIMPL_;
  *out_voice = nullptr;
  if (effects && *(const u32*)effects) return E_NOTIMPL_;
  xaudio_voice* v = alloc_voice();
  v->vtbl = g_srcvoice_vtbl;
  v->refcount = 1;
  v->kind = VK_SOURCE;
  v->xa_version = (self == &g_engine27_obj) ? 7 : 9;
  v->creation_flags = flags;
  v->callback = callback;  // IXAudio2VoiceCallback (may be null)
  v->max_ratio = max_ratio > 0.0f ? max_ratio : 2.0f;
  if (v->max_ratio > 1024.0f) v->max_ratio = 1024.0f;  // XAUDIO2_MAX_FREQ_RATIO
  if (format) {
    // WAVEFORMATEX as u16 words: w[0]=tag, w[1]=channels,
    // w[2..3]=rate (u32), w[4..5]=avg bytes/sec (u32), w[6]=block
    // align, w[7]=bits/sample, w[8]=cbSize. NOTE: w[5] is the HIGH
    // half of avg bytes/sec, NOT bits/sample — reading bits from w[5]
    // gave float voices (avg high word 5) bps=2, so the mixer read
    // float32 PCM as int16: full-scale noise, and reads past the end
    // of the submitted buffer (Celeste loud noise + level-open crash).
    const u16* w = (const u16*)format;
    v->format_tag = w[0];
    v->channels = w[1] ? w[1] : 2;
    v->sample_rate = *(const u32*)(const void*)(w + 2);
    if (!v->sample_rate) v->sample_rate = 48000;
    v->bits_per_sample = w[7] ? w[7] : 16;
    if (v->format_tag == 3 /*WAVE_FORMAT_IEEE_FLOAT*/) {
      v->is_float = 1;
    } else if (v->format_tag == 0xFFFEu && w[8] >= 22) {
      const u8* subfmt = (const u8*)format + 24;
      v->is_float = (subfmt[0] == 3 && subfmt[1] == 0 && subfmt[2] == 0 &&
                     subfmt[3] == 0)
                        ? 1u
                        : 0u;
    }
  } else {
    v->channels = 2;
    v->sample_rate = 48000;
    v->bits_per_sample = 16;
  }
  v->channel_mask = xa_mask_for_channels(v->channels);
  *out_voice = v;
  static std::atomic<unsigned> creates{0};
  if (creates.fetch_add(1, std::memory_order_relaxed) < 16) {
    char line[144];
    snprintf(line, sizeof(line),
             "audio: guest XAudio CreateSourceVoice rate=%u ch=%u bits=%u tag=%u",
             v->sample_rate, (unsigned)v->channels, (unsigned)v->bits_per_sample,
             (unsigned)v->format_tag);
    trt_core_log(line);
  }
  return S_OK_;
}

// ---- CLSID_XAudio2 COM factory (XAudio 2.7 / DirectX June 2010) ----
int xaudio27_com_factory(const void* iid, void** out, void* user) {
  (void)iid; (void)user;
  if (!out) return E_NOTIMPL_;
  memset(&g_engine27_obj, 0, sizeof(g_engine27_obj));
  g_engine27_obj.vtbl = g_xaudio27_vtbl;
  g_engine27_obj.refcount = 1;
  *out = &g_engine27_obj;
  return S_OK_;
}

// ---- X3DAudio1_7 (stereo attenuation + pan + Doppler) ----
struct x3d_vec { float x, y, z; };
struct x3d_listener {
  x3d_vec front;
  x3d_vec top;
  x3d_vec pos;
  x3d_vec vel;
  const void* cone;
};
struct x3d_emitter {
  const void* cone;
  x3d_vec front;
  x3d_vec top;
  x3d_vec pos;
  x3d_vec vel;
  float inner_radius;
  float inner_angle;
  u32 channel_count;
  float channel_radius;
  const float* channel_azimuths;
  const void* vol_curve;
  const void* lfe_curve;
  const void* lpf_direct;
  const void* lpf_reverb;
  const void* reverb_curve;
  float curve_dist_scaler;
  float doppler_scaler;
};
struct x3d_dsp {
  float* matrix_coeffs;
  float* delay_times;
  u32 src_channels;
  u32 dst_channels;
  float lpf_direct;
  float lpf_reverb;
  float reverb_level;
  float doppler_factor;
  float angle;
  float dist;
};

int TRT_GUEST_ABI trt_X3DAudioInitialize(u32 channel_mask, float speed_of_sound,
                                         u8* instance) {
  if (!instance) return E_NOTIMPL_;
  memset(instance, 0, 20);
  memcpy(instance + 0, &channel_mask, 4);
  memcpy(instance + 4, &speed_of_sound, 4);
  return S_OK_;
}

void TRT_GUEST_ABI trt_X3DAudioCalculate(const u8* instance,
                                         const x3d_listener* l,
                                         const x3d_emitter* e, u32,
                                         x3d_dsp* dsp) {
  if (!dsp) return;
  float dx = 0, dy = 0, dz = 0;
  if (l && e) {
    dx = e->pos.x - l->pos.x;
    dy = e->pos.y - l->pos.y;
    dz = e->pos.z - l->pos.z;
  }
  const float dist = sqrtf(dx * dx + dy * dy + dz * dz);
  const float scale = (e && e->curve_dist_scaler > 0.0f) ? e->curve_dist_scaler : 1.0f;
  const float atten = (dist <= scale) ? 1.0f : (scale / dist);
  // Right vector = OrientTop x OrientFront (LH) or cross sign clamped to [-1,1]
  float pan = 0.0f;
  if (l && dist > 1e-4f) {
    const float rx = l->top.y * l->front.z - l->top.z * l->front.y;
    const float ry = l->top.z * l->front.x - l->top.x * l->front.z;
    const float rz = l->top.x * l->front.y - l->top.y * l->front.x;
    pan = (rx * dx + ry * dy + rz * dz) / dist;
    if (pan < -1.0f) pan = -1.0f;
    if (pan > 1.0f) pan = 1.0f;
  }
  const float g_l = atten * sqrtf(0.5f * (1.0f - pan));
  const float g_r = atten * sqrtf(0.5f * (1.0f + pan));
  // EmitterToListenerAngle: angle between the listener's front and the
  // direction to the emitter, in radians (X3DAUDIO_DSP_SETTINGS).
  float angle = 0.0f;
  if (l && dist > 1e-4f) {
    float dot = (l->front.x * dx + l->front.y * dy + l->front.z * dz) / dist;
    if (dot > 1.0f) dot = 1.0f;
    if (dot < -1.0f) dot = -1.0f;
    angle = acosf(dot);
  }
  // Doppler (M-12): f' = f * (c + v_l.along) / (c + v_e.along), where
  // "along" is the velocity component toward the emitter along the
  // listener->emitter axis; scaled by the emitter's DopplerScaler and
  // clamped to >= 0. Speed of sound comes from the X3DAudio instance
  // (X3DAudioInitialize writes it at +4; default 343 m/s).
  float doppler = 1.0f;
  if (l && e && dist > 1e-4f) {
    float sos = 343.0f;
    if (instance) memcpy(&sos, instance + 4, 4);
    if (sos <= 0) sos = 343.0f;
    const float nx = dx / dist, ny = dy / dist, nz = dz / dist;
    const float vl = l->vel.x * nx + l->vel.y * ny + l->vel.z * nz;
    const float ve = e->vel.x * nx + e->vel.y * ny + e->vel.z * nz;
    doppler = (sos + vl) / (sos + ve);
    const float scaler = e->doppler_scaler > 0.0f ? e->doppler_scaler : 1.0f;
    doppler = 1.0f + (doppler - 1.0f) * scaler;
    if (doppler < 0.0f) doppler = 0.0f;
    // Emitter/Lister velocity components (DSP_SETTINGS +48/+52).
    memcpy((u8*)dsp + 48, &ve, 4);
    memcpy((u8*)dsp + 52, &vl, 4);
  }
  dsp->dist = dist;
  dsp->angle = angle;
  dsp->doppler_factor = doppler;
  dsp->lpf_direct = 1.0f;
  dsp->lpf_reverb = 1.0f;
  dsp->reverb_level = 0.0f;
  if (dsp->matrix_coeffs && dsp->src_channels > 0 && dsp->dst_channels > 0) {
    for (u32 dst = 0; dst < dsp->dst_channels; ++dst) {
      for (u32 src = 0; src < dsp->src_channels; ++src) {
        float g = (dst == 0) ? g_l : ((dst == 1) ? g_r : atten * 0.5f);
        dsp->matrix_coeffs[dst * dsp->src_channels + src] = g;
      }
    }
  }
}

// ---- XAPOFX1_5 (CreateFX minimal IXAPO COM effect) ----
struct xapo_obj {
  const void** vtbl;
  u32 refcount;
};
extern const void* g_xapo_vtbl[14];
u32 TRT_GUEST_ABI xapo_Release(void* self) {
  auto* x = (xapo_obj*)self;
  if (!x) return 0;
  if (x->refcount && --x->refcount == 0) { delete x; return 0; }
  return x->refcount;
}
int TRT_GUEST_ABI xapo_GetRegProps(void*, void** props) {
  if (props) *props = nullptr;
  return S_OK_;
}
int TRT_GUEST_ABI xapo_IsInputSupported(void*, const void*, const void*, int* sup) {
  if (sup) *sup = 1;
  return S_OK_;
}
int TRT_GUEST_ABI xapo_IsOutputSupported(void*, const void*, const void*, int* sup) {
  if (sup) *sup = 1;
  return S_OK_;
}
int TRT_GUEST_ABI xapo_Initialize(void*, const void*, u32) { return S_OK_; }
void TRT_GUEST_ABI xapo_Reset(void*) {}
int TRT_GUEST_ABI xapo_LockForProcess(void*, u32, const void*, u32, const void*) {
  return S_OK_;
}
void TRT_GUEST_ABI xapo_UnlockForProcess(void*) {}
void TRT_GUEST_ABI xapo_Process(void*, u32, const void*, u32, void*, int) {}
u32 TRT_GUEST_ABI xapo_CalcFrames(void*, u32 n) { return n; }
const void* g_xapo_vtbl[14] = {
    (const void*)&xq_QueryInterface,
    (const void*)&xq_AddRef,
    (const void*)&xapo_Release,
    (const void*)&xapo_GetRegProps,
    (const void*)&xapo_IsInputSupported,
    (const void*)&xapo_IsOutputSupported,
    (const void*)&xapo_Initialize,
    (const void*)&xapo_Reset,
    (const void*)&xapo_LockForProcess,
    (const void*)&xapo_UnlockForProcess,
    (const void*)&xapo_Process,
    (const void*)&xapo_CalcFrames,
    (const void*)&xapo_CalcFrames,
    (const void*)&xapo_Initialize,
};

int TRT_GUEST_ABI trt_CreateFX(const u8*, void** out, const void*, u32) {
  if (!out) return E_NOTIMPL_;
  auto* x = new xapo_obj{g_xapo_vtbl, 1};
  *out = x;
  return S_OK_;
}
int TRT_GUEST_ABI trt_CreateAudioReverb(void** out) {
  return trt_CreateFX(nullptr, out, nullptr, 0);
}
int TRT_GUEST_ABI trt_CreateAudioVolumeMeter(void** out) {
  return trt_CreateFX(nullptr, out, nullptr, 0);
}

} // namespace

extern "C" {

// XAudio2Create(out_engine, flags, processor)
int TRT_GUEST_ABI trt_XAudio2Create(void** out_engine, u32 flags, u32 processor) {
  (void)flags; (void)processor;
  if (!out_engine) return E_NOTIMPL_;
  memset(&g_engine_obj, 0, sizeof(g_engine_obj));
  g_engine_obj.vtbl = g_xaudio2_vtbl;
  g_engine_obj.refcount = 1;
  {
    std::lock_guard<std::mutex> lk(g_voices_mu);
    g_voices.clear();
  }
  *out_engine = &g_engine_obj;
  return 0;
}

// ---- test hooks: the guest proves its PCM reached the sink ----
u32 TRT_GUEST_ABI trt_audio_note_submit(u32 bytes) {
  if (g_hooks.submit) {
    g_hooks.submit(nullptr, bytes, 48000, 2, 2, g_hooks.user);
  }
  return bytes;
}
void TRT_GUEST_ABI trt_audio_note_start(void) {}

int trt_bridge_register_audio(void) {
  // XAudio 2.7 COM CLSIDs ({5a508685-a254-4fba-9b82-9a24b00306af} & debug)
  static const u8 k_clsid_xaudio2[16] = {
      0x85, 0x86, 0x50, 0x5A, 0x54, 0xA2, 0xBA, 0x4F,
      0x9B, 0x82, 0x9A, 0x24, 0xB0, 0x03, 0x06, 0xAF};
  static const u8 k_clsid_xaudio2_dbg[16] = {
      0x35, 0xEA, 0x05, 0xDB, 0x29, 0x03, 0x4B, 0x4D,
      0xA5, 0x3A, 0x6D, 0xEA, 0xD0, 0x3D, 0x38, 0x52};
  trt_ole_register_class(k_clsid_xaudio2, &xaudio27_com_factory, nullptr);
  trt_ole_register_class(k_clsid_xaudio2_dbg, &xaudio27_com_factory, nullptr);

  static const trt_named_fn k_fns[] = {
      {"XAudio2Create", (void*)&trt_XAudio2Create},
      {"XAudio2CreateWithVersionInfo", (void*)&trt_XAudio2Create},
      {"X3DAudioInitialize", (void*)&trt_X3DAudioInitialize},
      {"X3DAudioCalculate", (void*)&trt_X3DAudioCalculate},
      {"CreateFX", (void*)&trt_CreateFX},
      {"CreateAudioReverb", (void*)&trt_CreateAudioReverb},
      {"CreateAudioVolumeMeter", (void*)&trt_CreateAudioVolumeMeter},
      {"trt_audio_note_submit", (void*)&trt_audio_note_submit},
      {"trt_audio_note_start", (void*)&trt_audio_note_start},
  };
  static const char* const k_xa_dlls[] = {
      "xaudio2_9.dll", "xaudio2_8.dll", "xaudio2_7.dll", "xaudio2_6.dll",
      "xaudio2_5.dll", "xaudio2_4.dll", "xaudio2_3.dll", "xaudio2_2.dll",
      "xaudio2_1.dll", "xaudio2_0.dll", "xaudio2.dll",
  };
  for (const char* name : k_xa_dlls) {
    trt_module_register(name, TRT_ROUTE_BUILTIN, k_fns,
                        (int)(sizeof(k_fns) / sizeof(k_fns[0])));
  }

  static const trt_named_fn k_x3d_fns[] = {
      {"X3DAudioInitialize", (void*)&trt_X3DAudioInitialize},
      {"X3DAudioCalculate", (void*)&trt_X3DAudioCalculate},
      {"_X3DAudioInitialize@12", (void*)&trt_X3DAudioInitialize},
      {"_X3DAudioCalculate@20", (void*)&trt_X3DAudioCalculate},
  };
  static const char* const k_x3d_dlls[] = {
      "x3daudio1_7.dll", "x3daudio1_6.dll", "x3daudio1_5.dll", "x3daudio1_4.dll",
      "x3daudio1_3.dll", "x3daudio1_2.dll", "x3daudio1_1.dll", "x3daudio1_0.dll",
  };
  for (const char* name : k_x3d_dlls) {
    trt_module_register(name, TRT_ROUTE_BUILTIN, k_x3d_fns,
                        (int)(sizeof(k_x3d_fns) / sizeof(k_x3d_fns[0])));
  }

  static const trt_named_fn k_fx_fns[] = {
      {"CreateFX", (void*)&trt_CreateFX},
      {"CreateAudioReverb", (void*)&trt_CreateAudioReverb},
      {"CreateAudioVolumeMeter", (void*)&trt_CreateAudioVolumeMeter},
  };
  static const char* const k_fx_dlls[] = {
      "xapofx1_5.dll", "xapofx1_4.dll", "xapofx1_3.dll",
      "xapofx1_2.dll", "xapofx1_1.dll",
  };
  for (const char* name : k_fx_dlls) {
    trt_module_register(name, TRT_ROUTE_BUILTIN, k_fx_fns,
                        (int)(sizeof(k_fx_fns) / sizeof(k_fx_fns[0])));
  }
  return 0;
}

} // extern "C"

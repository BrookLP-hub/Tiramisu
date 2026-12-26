// tiramisu/src/trt/bridge_opengl32.cpp
// Real OpenGL 1.x-4.x & WGL -> HLSL/D3D11 translation bridge.
// Implements WGL context/extension lifecycle, OpenGL matrix stacks, fixed-function
// vertex/fragment synthesis, immediate mode & display lists, VAOs/VBOs/EBOs/UBOs,
// FBOs/RBOs/textures/samplers, GLSL->HLSL compilation (via glsl_to_hlsl),
// uniform/attrib/UBO/sampler reflection, compute dispatch, and 180+ GL/WGL procs.
#include "bridge_opengl32.h"
#include "glsl_hlsl.h"
#include "thunk.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <type_traits>
#include <map>
#include <memory>
#include <mutex>
#include <new>
#include <set>
#include <string>
#include <utility>
#include <vector>

// Note: kernel32 handles handle lookup if needed; bridge_opengl32 tracks
// GL objects + WGL contexts directly in-process.
namespace {

static std::mutex g_gl_mu;
static trt_gl_hooks g_gl_hooks = {};
static bool g_gl_hooks_set = false;

static void opengl_log(const char* msg) {
  trt_core_log(msg);
}

// ---- GL / WGL constants (subset matching OpenGL 1.1..4.6 headers) ---------
[[maybe_unused]] static constexpr u32 GL_NO_ERROR_V = 0;
[[maybe_unused]] static constexpr u32 GL_INVALID_ENUM_V = 0x0500;
[[maybe_unused]] static constexpr u32 GL_INVALID_VALUE_V = 0x0501;
[[maybe_unused]] static constexpr u32 GL_INVALID_OPERATION_V = 0x0502;
[[maybe_unused]] static constexpr u32 GL_STACK_OVERFLOW_V = 0x0503;
[[maybe_unused]] static constexpr u32 GL_STACK_UNDERFLOW_V = 0x0504;
[[maybe_unused]] static constexpr u32 GL_OUT_OF_MEMORY_V = 0x0505;
[[maybe_unused]] static constexpr u32 GL_INVALID_FRAMEBUFFER_OPERATION_V = 0x0506;

[[maybe_unused]] static constexpr u32 GL_FALSE_V = 0;
[[maybe_unused]] static constexpr u32 GL_TRUE_V = 1;

[[maybe_unused]] static constexpr u32 GL_DEPTH_BUFFER_BIT_V = 0x00000100;
[[maybe_unused]] static constexpr u32 GL_STENCIL_BUFFER_BIT_V = 0x00000400;
[[maybe_unused]] static constexpr u32 GL_COLOR_BUFFER_BIT_V = 0x00004000;

[[maybe_unused]] static constexpr u32 GL_POINTS_V = 0x0000;
[[maybe_unused]] static constexpr u32 GL_LINES_V = 0x0001;
[[maybe_unused]] static constexpr u32 GL_LINE_LOOP_V = 0x0002;
[[maybe_unused]] static constexpr u32 GL_LINE_STRIP_V = 0x0003;
[[maybe_unused]] static constexpr u32 GL_TRIANGLES_V = 0x0004;
[[maybe_unused]] static constexpr u32 GL_TRIANGLE_STRIP_V = 0x0005;
[[maybe_unused]] static constexpr u32 GL_TRIANGLE_FAN_V = 0x0006;
[[maybe_unused]] static constexpr u32 GL_QUADS_V = 0x0007;
[[maybe_unused]] static constexpr u32 GL_QUAD_STRIP_V = 0x0008;
[[maybe_unused]] static constexpr u32 GL_POLYGON_V = 0x0009;

[[maybe_unused]] static constexpr u32 GL_NEVER_V = 0x0200;
[[maybe_unused]] static constexpr u32 GL_LESS_V = 0x0201;
[[maybe_unused]] static constexpr u32 GL_EQUAL_V = 0x0202;
[[maybe_unused]] static constexpr u32 GL_LEQUAL_V = 0x0203;
[[maybe_unused]] static constexpr u32 GL_GREATER_V = 0x0204;
[[maybe_unused]] static constexpr u32 GL_NOTEQUAL_V = 0x0205;
[[maybe_unused]] static constexpr u32 GL_GEQUAL_V = 0x0206;
[[maybe_unused]] static constexpr u32 GL_ALWAYS_V = 0x0207;

[[maybe_unused]] static constexpr u32 GL_ZERO_V = 0;
[[maybe_unused]] static constexpr u32 GL_ONE_V = 1;
[[maybe_unused]] static constexpr u32 GL_SRC_COLOR_V = 0x0300;
[[maybe_unused]] static constexpr u32 GL_ONE_MINUS_SRC_COLOR_V = 0x0301;
[[maybe_unused]] static constexpr u32 GL_SRC_ALPHA_V = 0x0302;
[[maybe_unused]] static constexpr u32 GL_ONE_MINUS_SRC_ALPHA_V = 0x0303;
[[maybe_unused]] static constexpr u32 GL_DST_ALPHA_V = 0x0304;
[[maybe_unused]] static constexpr u32 GL_ONE_MINUS_DST_ALPHA_V = 0x0305;
[[maybe_unused]] static constexpr u32 GL_DST_COLOR_V = 0x0306;
[[maybe_unused]] static constexpr u32 GL_ONE_MINUS_DST_COLOR_V = 0x0307;

[[maybe_unused]] static constexpr u32 GL_FRONT_V = 0x0404;
[[maybe_unused]] static constexpr u32 GL_BACK_V = 0x0405;
[[maybe_unused]] static constexpr u32 GL_FRONT_AND_BACK_V = 0x0408;

[[maybe_unused]] static constexpr u32 GL_CW_V = 0x0900;
[[maybe_unused]] static constexpr u32 GL_CCW_V = 0x0901;

[[maybe_unused]] static constexpr u32 GL_FOG_V = 0x0B60;
[[maybe_unused]] static constexpr u32 GL_LIGHTING_V = 0x0B50;
[[maybe_unused]] static constexpr u32 GL_DEPTH_TEST_V = 0x0B71;
[[maybe_unused]] static constexpr u32 GL_STENCIL_TEST_V = 0x0B90;
[[maybe_unused]] static constexpr u32 GL_ALPHA_TEST_V = 0x0BC0;
[[maybe_unused]] static constexpr u32 GL_BLEND_V = 0x0BE2;
[[maybe_unused]] static constexpr u32 GL_CULL_FACE_V = 0x0B44;
[[maybe_unused]] static constexpr u32 GL_SCISSOR_TEST_V = 0x0C11;
static constexpr u32 GL_TEXTURE_1D_V = 0x0DE0;
[[maybe_unused]] static constexpr u32 GL_TEXTURE_2D_V = 0x0DE1;
[[maybe_unused]] static constexpr u32 GL_TEXTURE_3D_V = 0x806F;
[[maybe_unused]] static constexpr u32 GL_TEXTURE_CUBE_MAP_V = 0x8513;
[[maybe_unused]] static constexpr u32 GL_TEXTURE_CUBE_MAP_POS_X = 0x8515;
[[maybe_unused]] static constexpr u32 GL_TEXTURE_CUBE_MAP_NEG_Z = 0x851A;
[[maybe_unused]] static constexpr u32 GL_TEXTURE_2D_ARRAY_V = 0x8C1A;
[[maybe_unused]] static constexpr u32 GL_FRAMEBUFFER_SRGB_V = 0x8DB9;
[[maybe_unused]] static constexpr u32 GL_POINT_SIZE_MIN_V = 0x8126;
[[maybe_unused]] static constexpr u32 GL_POINT_SIZE_MAX_V = 0x8127;
[[maybe_unused]] static constexpr u32 GL_POINT_FADE_THRESHOLD_SIZE_V = 0x8128;
[[maybe_unused]] static constexpr u32 GL_POINT_DISTANCE_ATTENUATION_V = 0x8129;

[[maybe_unused]] static constexpr u32 GL_BYTE_V = 0x1400;
[[maybe_unused]] static constexpr u32 GL_UNSIGNED_BYTE_V = 0x1401;
[[maybe_unused]] static constexpr u32 GL_SHORT_V = 0x1402;
[[maybe_unused]] static constexpr u32 GL_UNSIGNED_SHORT_V = 0x1403;
[[maybe_unused]] static constexpr u32 GL_INT_V = 0x1404;
[[maybe_unused]] static constexpr u32 GL_UNSIGNED_INT_V = 0x1405;
[[maybe_unused]] static constexpr u32 GL_FLOAT_V = 0x1406;
[[maybe_unused]] static constexpr u32 GL_FLOAT_VEC2_V = 0x8B50;
[[maybe_unused]] static constexpr u32 GL_FLOAT_VEC3_V = 0x8B51;
[[maybe_unused]] static constexpr u32 GL_FLOAT_VEC4_V = 0x8B52;
[[maybe_unused]] static constexpr u32 GL_INT_VEC2_V = 0x8B53;
[[maybe_unused]] static constexpr u32 GL_INT_VEC3_V = 0x8B54;
[[maybe_unused]] static constexpr u32 GL_INT_VEC4_V = 0x8B55;
[[maybe_unused]] static constexpr u32 GL_BOOL_V = 0x8B56;
[[maybe_unused]] static constexpr u32 GL_BOOL_VEC2_V = 0x8B57;
[[maybe_unused]] static constexpr u32 GL_BOOL_VEC3_V = 0x8B58;
[[maybe_unused]] static constexpr u32 GL_BOOL_VEC4_V = 0x8B59;
[[maybe_unused]] static constexpr u32 GL_FLOAT_MAT2_V = 0x8B5A;
[[maybe_unused]] static constexpr u32 GL_FLOAT_MAT3_V = 0x8B5B;
[[maybe_unused]] static constexpr u32 GL_FLOAT_MAT4_V = 0x8B5C;
[[maybe_unused]] static constexpr u32 GL_SAMPLER_2D_V = 0x8B5E;
[[maybe_unused]] static constexpr u32 GL_SAMPLER_3D_V = 0x8B5F;
[[maybe_unused]] static constexpr u32 GL_SAMPLER_CUBE_V = 0x8B60;
[[maybe_unused]] static constexpr u32 GL_SAMPLER_2D_SHADOW_V = 0x8B62;
[[maybe_unused]] static constexpr u32 GL_UNSIGNED_INT_VEC2_V = 0x8DC6;
[[maybe_unused]] static constexpr u32 GL_UNSIGNED_INT_VEC3_V = 0x8DC7;
[[maybe_unused]] static constexpr u32 GL_UNSIGNED_INT_VEC4_V = 0x8DC8;
[[maybe_unused]] static constexpr u32 GL_SAMPLER_2D_ARRAY_V = 0x8DC1;
[[maybe_unused]] static constexpr u32 GL_IMAGE_2D_V = 0x904D;
[[maybe_unused]] static constexpr u32 GL_UNSIGNED_SHORT_5_6_5_V = 0x8363;
[[maybe_unused]] static constexpr u32 GL_UNSIGNED_SHORT_4_4_4_4_V = 0x8033;
[[maybe_unused]] static constexpr u32 GL_UNSIGNED_SHORT_5_5_5_1_V = 0x8034;
[[maybe_unused]] static constexpr u32 GL_UNSIGNED_INT_24_8_V = 0x84FA;

[[maybe_unused]] static constexpr u32 GL_DEPTH_COMPONENT_V = 0x1902;
[[maybe_unused]] static constexpr u32 GL_RED_V = 0x1903;
[[maybe_unused]] static constexpr u32 GL_RGB_V = 0x1907;
[[maybe_unused]] static constexpr u32 GL_RGBA_V = 0x1908;
[[maybe_unused]] static constexpr u32 GL_LUMINANCE_V = 0x1909;
[[maybe_unused]] static constexpr u32 GL_LUMINANCE_ALPHA_V = 0x190A;
[[maybe_unused]] static constexpr u32 GL_BGR_V = 0x80E0;
[[maybe_unused]] static constexpr u32 GL_BGRA_V = 0x80E1;
[[maybe_unused]] static constexpr u32 GL_RG_V = 0x8227;
[[maybe_unused]] static constexpr u32 GL_DEPTH_STENCIL_V = 0x84F9;

[[maybe_unused]] static constexpr u32 GL_RGBA8_V = 0x8058;
[[maybe_unused]] static constexpr u32 GL_RGB8_V = 0x8051;
[[maybe_unused]] static constexpr u32 GL_R8_V = 0x8229;
[[maybe_unused]] static constexpr u32 GL_RG8_V = 0x822B;
[[maybe_unused]] static constexpr u32 GL_RGBA16F_V = 0x881A;
[[maybe_unused]] static constexpr u32 GL_RGBA32F_V = 0x8814;
[[maybe_unused]] static constexpr u32 GL_R32F_V = 0x822E;
[[maybe_unused]] static constexpr u32 GL_SRGB8_V = 0x8C41;
[[maybe_unused]] static constexpr u32 GL_SRGB8_ALPHA8_V = 0x8C43;
[[maybe_unused]] static constexpr u32 GL_DEPTH24_STENCIL8_V = 0x88F0;
[[maybe_unused]] static constexpr u32 GL_DEPTH_COMPONENT24_V = 0x81A6;
[[maybe_unused]] static constexpr u32 GL_DEPTH_COMPONENT32F_V = 0x8CAC;
[[maybe_unused]] static constexpr u32 GL_COMPRESSED_RGB_S3TC_DXT1_V = 0x83F0;
[[maybe_unused]] static constexpr u32 GL_COMPRESSED_RGBA_S3TC_DXT1_V = 0x83F1;
[[maybe_unused]] static constexpr u32 GL_COMPRESSED_RGBA_S3TC_DXT3_V = 0x83F2;
[[maybe_unused]] static constexpr u32 GL_COMPRESSED_RGBA_S3TC_DXT5_V = 0x83F3;

[[maybe_unused]] static constexpr u32 GL_TEXTURE_MAG_FILTER_V = 0x2800;
[[maybe_unused]] static constexpr u32 GL_TEXTURE_MIN_FILTER_V = 0x2801;
[[maybe_unused]] static constexpr u32 GL_TEXTURE_WRAP_S_V = 0x2802;
[[maybe_unused]] static constexpr u32 GL_TEXTURE_WRAP_T_V = 0x2803;
[[maybe_unused]] static constexpr u32 GL_TEXTURE_WRAP_R_V = 0x8072;
[[maybe_unused]] static constexpr u32 GL_TEXTURE_COMPARE_MODE_V = 0x884C;
static constexpr u32 GL_TEXTURE_BORDER_COLOR_V = 0x1004;
static constexpr u32 GL_TEXTURE_MIN_LOD_V = 0x813A;
static constexpr u32 GL_TEXTURE_MAX_LOD_V = 0x813B;
static constexpr u32 GL_TEXTURE_LOD_BIAS_V = 0x8501;
static constexpr u32 GL_TEXTURE_COMPARE_FUNC_V = 0x884D;
static constexpr u32 GL_UNSIGNED_INT_10_10_10_2_V = 0x8036;
static constexpr u32 GL_UNSIGNED_INT_2_10_10_10_REV_V = 0x8368;
static constexpr u32 GL_INT_2_10_10_10_REV_V = 0x8D9F;
[[maybe_unused]] static constexpr u32 GL_NEAREST_V = 0x2600;
[[maybe_unused]] static constexpr u32 GL_LINEAR_V = 0x2601;
[[maybe_unused]] static constexpr u32 GL_NEAREST_MIPMAP_NEAREST_V = 0x2700;
[[maybe_unused]] static constexpr u32 GL_LINEAR_MIPMAP_NEAREST_V = 0x2701;
[[maybe_unused]] static constexpr u32 GL_NEAREST_MIPMAP_LINEAR_V = 0x2702;
[[maybe_unused]] static constexpr u32 GL_LINEAR_MIPMAP_LINEAR_V = 0x2703;
[[maybe_unused]] static constexpr u32 GL_REPEAT_V = 0x2901;
[[maybe_unused]] static constexpr u32 GL_CLAMP_TO_EDGE_V = 0x812F;

[[maybe_unused]] static constexpr u32 GL_MODELVIEW_V = 0x1700;
[[maybe_unused]] static constexpr u32 GL_PROJECTION_V = 0x1701;
[[maybe_unused]] static constexpr u32 GL_TEXTURE_V = 0x1702;

[[maybe_unused]] static constexpr u32 GL_VERTEX_ARRAY_V = 0x8074;
[[maybe_unused]] static constexpr u32 GL_NORMAL_ARRAY_V = 0x8075;
[[maybe_unused]] static constexpr u32 GL_COLOR_ARRAY_V = 0x8076;
[[maybe_unused]] static constexpr u32 GL_TEXTURE_COORD_ARRAY_V = 0x8078;

[[maybe_unused]] static constexpr u32 GL_LINE_V = 0x1B01;
[[maybe_unused]] static constexpr u32 GL_FILL_V = 0x1B02;
[[maybe_unused]] static constexpr u32 GL_KEEP_V = 0x1E00;
[[maybe_unused]] static constexpr u32 GL_FUNC_ADD_V = 0x8006;

[[maybe_unused]] static constexpr u32 GL_VENDOR_V = 0x1F00;
[[maybe_unused]] static constexpr u32 GL_RENDERER_V = 0x1F01;
[[maybe_unused]] static constexpr u32 GL_VERSION_V = 0x1F02;
[[maybe_unused]] static constexpr u32 GL_EXTENSIONS_V = 0x1F03;
[[maybe_unused]] static constexpr u32 GL_SHADING_LANGUAGE_VERSION_V = 0x8B8C;

[[maybe_unused]] static constexpr u32 GL_ARRAY_BUFFER_V = 0x8892;
[[maybe_unused]] static constexpr u32 GL_ELEMENT_ARRAY_BUFFER_V = 0x8893;
[[maybe_unused]] static constexpr u32 GL_PIXEL_UNPACK_BUFFER_V = 0x88EC;
[[maybe_unused]] static constexpr u32 GL_UNIFORM_BUFFER_V = 0x8A11;
[[maybe_unused]] static constexpr u32 GL_SHADER_STORAGE_BUFFER_V = 0x90D2;
[[maybe_unused]] static constexpr u32 GL_COPY_READ_BUFFER_V = 0x8F36;
[[maybe_unused]] static constexpr u32 GL_COPY_WRITE_BUFFER_V = 0x8F37;

[[maybe_unused]] static constexpr u32 GL_FRAGMENT_SHADER_V = 0x8B30;
[[maybe_unused]] static constexpr u32 GL_VERTEX_SHADER_V = 0x8B31;
[[maybe_unused]] static constexpr u32 GL_COMPUTE_SHADER_V = 0x91B9;
[[maybe_unused]] static constexpr u32 GL_SHADER_TYPE_V = 0x8B4F;
[[maybe_unused]] static constexpr u32 GL_DELETE_STATUS_V = 0x8B80;
[[maybe_unused]] static constexpr u32 GL_COMPILE_STATUS_V = 0x8B81;
[[maybe_unused]] static constexpr u32 GL_LINK_STATUS_V = 0x8B82;
[[maybe_unused]] static constexpr u32 GL_VALIDATE_STATUS_V = 0x8B83;
[[maybe_unused]] static constexpr u32 GL_INFO_LOG_LENGTH_V = 0x8B84;
[[maybe_unused]] static constexpr u32 GL_ATTACHED_SHADERS_V = 0x8B85;
[[maybe_unused]] static constexpr u32 GL_ACTIVE_UNIFORMS_V = 0x8B86;
[[maybe_unused]] static constexpr u32 GL_ACTIVE_UNIFORM_MAX_LENGTH_V = 0x8B87;
[[maybe_unused]] static constexpr u32 GL_SHADER_SOURCE_LENGTH_V = 0x8B88;
[[maybe_unused]] static constexpr u32 GL_ACTIVE_ATTRIBUTES_V = 0x8B89;
[[maybe_unused]] static constexpr u32 GL_ACTIVE_ATTRIBUTE_MAX_LENGTH_V = 0x8B8A;
[[maybe_unused]] static constexpr u32 GL_ACTIVE_UNIFORM_BLOCKS_V = 0x8A36;
[[maybe_unused]] static constexpr u32 GL_UNIFORM_BLOCK_DATA_SIZE_V = 0x8A40;
[[maybe_unused]] static constexpr u32 GL_UNIFORM_BLOCK_NAME_LENGTH_V = 0x8A41;

[[maybe_unused]] static constexpr u32 GL_FRAMEBUFFER_V = 0x8D40;
[[maybe_unused]] static constexpr u32 GL_READ_FRAMEBUFFER_V = 0x8CA8;
[[maybe_unused]] static constexpr u32 GL_DRAW_FRAMEBUFFER_V = 0x8CA9;
[[maybe_unused]] static constexpr u32 GL_RENDERBUFFER_V = 0x8D41;
[[maybe_unused]] static constexpr u32 GL_COLOR_ATTACHMENT0_V = 0x8CE0;
[[maybe_unused]] static constexpr u32 GL_DEPTH_ATTACHMENT_V = 0x8D00;
[[maybe_unused]] static constexpr u32 GL_STENCIL_ATTACHMENT_V = 0x8D20;
[[maybe_unused]] static constexpr u32 GL_DEPTH_STENCIL_ATTACHMENT_V = 0x821A;
[[maybe_unused]] static constexpr u32 GL_FRAMEBUFFER_COMPLETE_V = 0x8CD5;

[[maybe_unused]] static constexpr u32 GL_ACTIVE_TEXTURE_V = 0x84E0;
[[maybe_unused]] static constexpr u32 GL_MAX_TEXTURE_SIZE_V = 0x0D33;
[[maybe_unused]] static constexpr u32 GL_MAX_TEXTURE_IMAGE_UNITS_V = 0x8872;
[[maybe_unused]] static constexpr u32 GL_MAX_VERTEX_ATTRIBS_V = 0x8869;
[[maybe_unused]] static constexpr u32 GL_MAX_COLOR_ATTACHMENTS_V = 0x8CDF;
[[maybe_unused]] static constexpr u32 GL_MAX_DRAW_BUFFERS_V = 0x8824;
[[maybe_unused]] static constexpr u32 GL_NUM_EXTENSIONS_V = 0x821D;
[[maybe_unused]] static constexpr u32 GL_VIEWPORT_V = 0x0BA2;
[[maybe_unused]] static constexpr u32 GL_SCISSOR_BOX_V = 0x0C10;
[[maybe_unused]] static constexpr u32 GL_CURRENT_PROGRAM_V = 0x8B8D;
[[maybe_unused]] static constexpr u32 GL_VERTEX_ARRAY_BINDING_V = 0x85B5;
[[maybe_unused]] static constexpr u32 GL_ARRAY_BUFFER_BINDING_V = 0x8894;
[[maybe_unused]] static constexpr u32 GL_ELEMENT_ARRAY_BUFFER_BINDING_V = 0x8895;
[[maybe_unused]] static constexpr u32 GL_FRAMEBUFFER_BINDING_V = 0x8CA6;
[[maybe_unused]] static constexpr u32 GL_TEXTURE_BINDING_2D_V = 0x8069;
[[maybe_unused]] static constexpr u32 GL_MAJOR_VERSION_V = 0x821B;
[[maybe_unused]] static constexpr u32 GL_MINOR_VERSION_V = 0x821C;

[[maybe_unused]] static constexpr u32 GL_UNPACK_ROW_LENGTH_V = 0x0CF2;
[[maybe_unused]] static constexpr u32 GL_UNPACK_SKIP_ROWS_V = 0x0CF3;
[[maybe_unused]] static constexpr u32 GL_UNPACK_SKIP_PIXELS_V = 0x0CF4;
[[maybe_unused]] static constexpr u32 GL_UNPACK_ALIGNMENT_V = 0x0CF5;
[[maybe_unused]] static constexpr u32 GL_PACK_ALIGNMENT_V = 0x0D05;

[[maybe_unused]] static constexpr u32 GL_FOG_MODE_V = 0x0B65;
[[maybe_unused]] static constexpr u32 GL_FOG_DENSITY_V = 0x0B62;
[[maybe_unused]] static constexpr u32 GL_FOG_START_V = 0x0B63;
[[maybe_unused]] static constexpr u32 GL_FOG_END_V = 0x0B64;
[[maybe_unused]] static constexpr u32 GL_FOG_COLOR_V = 0x0B66;
[[maybe_unused]] static constexpr u32 GL_EXP_V = 0x0800;
[[maybe_unused]] static constexpr u32 GL_EXP2_V = 0x0801;
[[maybe_unused]] static constexpr u32 GL_LINEAR_FOG_V = 0x2601;

[[maybe_unused]] static constexpr u32 GL_AMBIENT_V = 0x1200;
[[maybe_unused]] static constexpr u32 GL_DIFFUSE_V = 0x1201;
[[maybe_unused]] static constexpr u32 GL_SPECULAR_V = 0x1202;
[[maybe_unused]] static constexpr u32 GL_POSITION_V = 0x1203;
[[maybe_unused]] static constexpr u32 GL_LIGHT0_V = 0x4000;
[[maybe_unused]] static constexpr u32 GL_LIGHT_MODEL_AMBIENT_V = 0x0B53;
static constexpr u32 GL_TEXTURE_ENV_V = 0x2300;
static constexpr u32 GL_TEXTURE_ENV_MODE_V = 0x2200;
static constexpr u32 GL_MODULATE_V = 0x2100;
static constexpr u32 GL_TEXTURE_GEN_MODE_V = 0x2500;
static constexpr u32 GL_EYE_LINEAR_V = 0x2400;
static constexpr u32 GL_S_V = 0x2000;

[[maybe_unused]] static constexpr u32 GL_SYNC_GPU_COMMANDS_COMPLETE_V = 0x9117;
[[maybe_unused]] static constexpr u32 GL_ALREADY_SIGNALED_V = 0x911A;
[[maybe_unused]] static constexpr u32 GL_CONDITION_SATISFIED_V = 0x911C;
[[maybe_unused]] static constexpr u32 GL_SYNC_STATUS_V = 0x9114;
[[maybe_unused]] static constexpr u32 GL_SIGNALED_V = 0x9119;
[[maybe_unused]] static constexpr u32 GL_QUERY_RESULT_V = 0x8866;
[[maybe_unused]] static constexpr u32 GL_QUERY_RESULT_AVAILABLE_V = 0x8867;
[[maybe_unused]] static constexpr u32 GL_QUERY_COUNTER_BITS_V = 0x8864;
[[maybe_unused]] static constexpr u32 GL_CURRENT_QUERY_V = 0x8865;
[[maybe_unused]] static constexpr u32 GL_SAMPLES_PASSED_V = 0x8914;
[[maybe_unused]] static constexpr u32 GL_ANY_SAMPLES_PASSED_V = 0x8C2F;
[[maybe_unused]] static constexpr u32 GL_ANY_SAMPLES_PASSED_CONSERVATIVE_V = 0x8D6A;
[[maybe_unused]] static constexpr u32 GL_PRIMITIVES_GENERATED_V = 0x8C87;
[[maybe_unused]] static constexpr u32 GL_TRANSFORM_FEEDBACK_PRIMITIVES_WRITTEN_V = 0x8C88;
[[maybe_unused]] static constexpr u32 GL_TIME_ELAPSED_V = 0x88BF;
[[maybe_unused]] static constexpr u32 GL_TIMESTAMP_V = 0x8E28;

[[maybe_unused]] static constexpr u32 GL_FF_PROG_BASE = 0x80000000u;

static const char* k_gl_exts[] = {
    "GL_ARB_vertex_buffer_object",
    "GL_ARB_vertex_array_object",
    "GL_ARB_framebuffer_object",
    "GL_EXT_framebuffer_object",
    "GL_EXT_framebuffer_blit",
    "GL_ARB_shader_objects",
    "GL_ARB_vertex_shader",
    "GL_ARB_fragment_shader",
    "GL_ARB_shading_language_100",
    "GL_ARB_uniform_buffer_object",
    "GL_ARB_compute_shader",
    "GL_ARB_shader_image_load_store",
    "GL_ARB_instanced_arrays",
    "GL_ARB_draw_instanced",
    "GL_ARB_draw_elements_base_vertex",
    "GL_ARB_base_instance",
    "GL_ARB_sampler_objects",
    "GL_ARB_texture_storage",
    "GL_ARB_texture_non_power_of_two",
    "GL_ARB_multitexture",
    "GL_ARB_pixel_buffer_object",
    "GL_ARB_map_buffer_range",
    "GL_ARB_sync",
    "GL_ARB_timer_query",
    "GL_EXT_timer_query",
    "GL_ARB_framebuffer_sRGB",
    "GL_EXT_texture_compression_s3tc",
    "GL_EXT_texture_filter_anisotropic",
    "GL_KHR_debug",
};

static std::string build_ext_string() {
  std::string s;
  for (size_t i = 0; i < sizeof(k_gl_exts) / sizeof(k_gl_exts[0]); ++i) {
    if (i) s.push_back(' ');
    s += k_gl_exts[i];
  }
  return s;
}

// ---- Math helpers (column-major 4x4) --------------------------------------
struct gl_mat4 {
  float m[16];
};

static gl_mat4 mat4_identity() {
  gl_mat4 r{};
  r.m[0] = r.m[5] = r.m[10] = r.m[15] = 1.0f;
  return r;
}

static gl_mat4 mat4_mul(const gl_mat4& a, const gl_mat4& b) {
  gl_mat4 r{};
  for (int col = 0; col < 4; ++col) {
    for (int row = 0; row < 4; ++row) {
      float s = 0.0f;
      for (int k = 0; k < 4; ++k) s += a.m[k * 4 + row] * b.m[col * 4 + k];
      r.m[col * 4 + row] = s;
    }
  }
  return r;
}

static void mat4_normal3x3(const gl_mat4& mv, float out3x4[12]) {
  // Inverse transpose of upper-left 3x3 of mv, stored as 3 float4 columns
  const float a00 = mv.m[0], a01 = mv.m[4], a02 = mv.m[8];
  const float a10 = mv.m[1], a11 = mv.m[5], a12 = mv.m[9];
  const float a20 = mv.m[2], a21 = mv.m[6], a22 = mv.m[10];
  const float c00 = a11 * a22 - a12 * a21;
  const float c01 = a12 * a20 - a10 * a22;
  const float c02 = a10 * a21 - a11 * a20;
  const float det = a00 * c00 + a01 * c01 + a02 * c02;
  if (fabsf(det) < 1e-12f) {
    memset(out3x4, 0, sizeof(float) * 12);
    out3x4[0] = out3x4[5] = out3x4[10] = 1.0f;
    return;
  }
  const float inv = 1.0f / det;
  // Row/column of inverse-transpose:
  out3x4[0] = c00 * inv;
  out3x4[1] = c01 * inv;
  out3x4[2] = c02 * inv;
  out3x4[3] = 0.0f;
  out3x4[4] = (a02 * a21 - a01 * a22) * inv;
  out3x4[5] = (a00 * a22 - a02 * a20) * inv;
  out3x4[6] = (a01 * a20 - a00 * a21) * inv;
  out3x4[7] = 0.0f;
  out3x4[8] = (a01 * a12 - a02 * a11) * inv;
  out3x4[9] = (a02 * a10 - a00 * a12) * inv;
  out3x4[10] = (a00 * a11 - a01 * a10) * inv;
  out3x4[11] = 0.0f;
}

static u32 gl_type_bytes(u32 t) {
  switch (t) {
    case GL_BYTE_V:
    case GL_UNSIGNED_BYTE_V: return 1;
    case GL_SHORT_V:
    case GL_UNSIGNED_SHORT_V: return 2;
    case GL_INT_V:
    case GL_UNSIGNED_INT_V:
    case GL_FLOAT_V: return 4;
    default: return 4;
  }
}

static u32 hlsl_val_kind_comp_bytes(glsl_val_kind k) {
  switch (k) {
    case GLSL_T_FLOAT: case GLSL_T_INT: case GLSL_T_UINT: case GLSL_T_BOOL: return 4;
    case GLSL_T_VEC2: case GLSL_T_IVEC2: case GLSL_T_UVEC2: case GLSL_T_BVEC2: return 8;
    case GLSL_T_VEC3: case GLSL_T_IVEC3: case GLSL_T_UVEC3: case GLSL_T_BVEC3: return 12;
    case GLSL_T_VEC4: case GLSL_T_IVEC4: case GLSL_T_UVEC4: case GLSL_T_BVEC4: return 16;
    case GLSL_T_MAT2: return 32;
    case GLSL_T_MAT3: return 48;
    case GLSL_T_MAT4: return 64;
    default: return 4;
  }
}

// ---- GL Objects (in shareable namespace) -----------------------------------
struct gl_buf_obj {
  bool alive = false;
  u32 kind_hint = TRT_GL_BUF_VERTEX;
  std::vector<u8> data;
  u32 version = 0;
  bool dirty = false;
  bool mapped = false;
  u64 map_off = 0;
  u64 map_len = 0;
  u32 map_access = 0;
};

struct gl_tex_obj {
  bool alive = false;
  u32 target = TRT_GL_TARGET_2D;
  u32 fmt = TRT_GL_TEX_RGBA8;
  u32 w = 0, h = 0, depth = 1;
  u32 mip_levels = 1;
  u32 min_filter = GL_NEAREST_MIPMAP_LINEAR_V;
  u32 mag_filter = GL_LINEAR_V;
  u32 wrap_s = GL_REPEAT_V;
  u32 wrap_t = GL_REPEAT_V;
  u32 wrap_r = GL_REPEAT_V;
  u32 compare_mode = 0;
  float priority = 1.0f;
  std::vector<u8> level0_rgba;
  u32 version = 0;
};

struct gl_sampler_obj {
  bool alive = false;
  u32 min_filter = GL_NEAREST_MIPMAP_LINEAR_V;
  u32 mag_filter = GL_LINEAR_V;
  u32 wrap_s = GL_REPEAT_V;
  u32 wrap_t = GL_REPEAT_V;
  u32 wrap_r = GL_REPEAT_V;
  u32 compare_mode = 0;
  u32 compare_func = GL_LEQUAL_V;
  float min_lod = -1000.0f;
  float max_lod = 1000.0f;
  float lod_bias = 0.0f;
  float border_color[4] = {};
};

struct gl_rbo_obj {
  bool alive = false;
  u32 backing_tex = 0; // backed directly by a shadow texture handle for FBO reuse
  u32 fmt = TRT_GL_TEX_RGBA8;
  u32 w = 0, h = 0;
};

struct gl_shader_obj {
  bool alive = false;
  u32 type = 0; // GL_VERTEX_SHADER / GL_FRAGMENT_SHADER / GL_COMPUTE_SHADER
  std::string source;
  std::string log;
  bool compiled = false;
  bool delete_flagged = false;
};

struct gl_prog_uniform {
  std::string name;
  glsl_val_kind kind = GLSL_T_UNKNOWN;
  u32 array_len = 1;
  int vs_off = -1;
  int ps_off = -1;
  int cs_off = -1;
  int vs_tex = -1;
  int ps_tex = -1;
  int cs_tex = -1;
  bool is_sampler = false;
  bool is_image = false;
  int sampler_unit = 0;
};

struct gl_prog_ubo {
  std::string name;
  u32 slot = 0;
  u32 size_bytes = 0;
  u32 block_binding = 0;
};

struct gl_prog_obj {
  bool alive = false;
  std::vector<u32> attached;
  std::map<std::string, int> explicit_attrib_locs;
  std::map<std::string, int> explicit_frag_locs;
  std::map<std::string, int> explicit_frag_indices;
  bool linked = false;
  bool validated = true;
  bool delete_flagged = false;
  std::string log;
  glsl_compile_result vs_res;
  glsl_compile_result ps_res;
  glsl_compile_result cs_res;
  std::vector<u8> vs_cb0;
  std::vector<u8> ps_cb0;
  std::vector<u8> cs_cb0;
  std::vector<gl_prog_uniform> uniforms;
  std::map<std::string, u32> uniform_name_to_idx;
  std::vector<gl_prog_ubo> ubos;
  int mvp_uidx = -1, mv_uidx = -1, proj_uidx = -1, norm_uidx = -1;
};

struct gl_vao_obj {
  bool alive = false;
  u32 ibo = 0;
  trt_gl_attrib_binding attribs[16] = {};
  bool bound = false;
  const void* ptrs[16] = {};
};

struct gl_fbo_obj {
  bool alive = false;
  u32 color_tex[8] = {};
  u32 color_mip[8] = {};
  u32 color_layer[8] = {};
  u32 depth_tex = 0;
  u32 stencil_tex = 0;
  u32 draw_bufs[8] = {GL_COLOR_ATTACHMENT0_V};
  u32 draw_buf_count = 1;
  u32 read_buf = GL_COLOR_ATTACHMENT0_V;
  bool dirty = false;
};

struct gl_ff_vert {
  float pos[4];
  float nrm[3];
  float col[4];
  float tc0[4];
  float tc1[4];
};

enum gl_dl_op_kind : u8 {
  DL_OP_DRAW_IMMED = 1,
  DL_OP_LOAD_IDENTITY = 2,
  DL_OP_LOAD_MATRIX = 3,
  DL_OP_MULT_MATRIX = 4,
  DL_OP_PUSH_MATRIX = 5,
  DL_OP_POP_MATRIX = 6,
  DL_OP_TRANSLATE = 7,
  DL_OP_SCALE = 8,
  DL_OP_ROTATE = 9,
  DL_OP_BIND_TEX = 10,
  DL_OP_ENABLE = 11,
  DL_OP_DISABLE = 12,
};

struct gl_dl_op {
  gl_dl_op_kind kind{};
  u32 u = 0;
  u32 u2 = 0;
  float f[16] = {};
  std::vector<gl_ff_vert> verts;
};

struct gl_display_list {
  bool alive = false;
  std::vector<gl_dl_op> ops;
};

struct gl_share_group {
  u32 refs = 1;
  u32 next_tex = 1;
  u32 next_buf = 1;
  u32 next_sh = 1;
  u32 next_prog = 1;
  u32 next_samp = 1;
  u32 next_rbo = 1;
  u32 next_dl = 1;
  std::map<u32, gl_buf_obj> bufs;
  std::map<u32, gl_tex_obj> texs;
  std::map<u32, gl_sampler_obj> samps;
  std::map<u32, gl_rbo_obj> rbos;
  std::map<u32, gl_shader_obj> shaders;
  std::map<u32, gl_prog_obj> progs;
  std::map<u32, gl_prog_obj> ff_progs;
  std::map<u32, gl_display_list> dls;
};

struct wgl_binding;

struct wgl_ctx {
  u32 handle = 0;
  const wgl_binding* binding = nullptr;
  void* hdc = nullptr;
  gl_share_group* share = nullptr;
  u32 last_error = GL_NO_ERROR_V;
  u32 context_flags = 0;
  u32 profile_mask = 2;

  // Per-context containers (VAOs & FBOs are non-shared per WGL spec)
  u32 next_vao = 1;
  u32 next_fbo = 1;
  u32 next_query = 1;
  struct gl_query_obj {
    u32 target = 0;
    u64 start_ns = 0;
    u64 result = 0;
    bool active = false;
    bool available = false;
  };
  std::map<u32, gl_query_obj> queries;
  std::map<u32, u32> active_queries;  // target -> query id
  std::map<u32, gl_vao_obj> vaos;
  std::map<u32, gl_fbo_obj> fbos;

  // Active bindings
  u32 cur_vao = 0;
  u32 cur_vbo = 0;
  u32 cur_ubo = 0;
  u32 cur_ssbo = 0;
  u32 cur_pbo_unpack = 0;
  u32 cur_prog = 0;
  u32 cur_draw_fbo = 0;
  u32 cur_read_fbo = 0;
  u32 cur_rbo = 0;
  u32 active_tex_unit = 0;
  u32 client_active_tex = 0;
  u32 bound_tex_2d[32] = {};
  u32 bound_tex_cube[32] = {};
  u32 bound_tex_3d[32] = {};
  u32 bound_tex_arr[32] = {};
  std::map<u32, gl_tex_obj> default_textures;
  u32 bound_samplers[32] = {};
  u32 bound_image[8] = {};
  struct ubo_bind { u32 buf = 0; u32 off = 0; u32 sz = 0; };
  ubo_bind ubo_binds[16] = {};
  ubo_bind ssbo_binds[16] = {};

  // OpenGL 1.1 state lives on the current context, not its share group.
  struct Legacy {
    u32 mode=0x1c00, type=0x600;
    u32 *selection=nullptr, select_cap=0, feedback_cap=0, used=0, records=0;
    float* feedback=nullptr;
    std::vector<u32> names;
    bool hit=false,overflow=false;
    u32 near_z=0,far_z=0;
    float accum[4]{},index=0;
    u32 mask=~0u;
    int repeat=1;
    u16 pattern=0xffff;
    u8 stipple[128]{};
    double clip[6][4]{},object[4][4]{},eye[4][4]{};
    bool plane[6]{},line=false,polygon=false;
    i32 light[8][5]{},shine[2]{};
    Legacy() {
        memset(stipple,0xff,sizeof(stipple));
        for (auto& l:light) { l[1]=180; l[2]=1; }
        for (int i=0;i<2;++i) object[i][i]=eye[i][i]=1;
    }
  } legacy;
  // Render state
  float clear_color[4] = {0, 0, 0, 0};
  float clear_depth = 1.0f;
  int clear_stencil = 0;
  trt_gl_render_state rs{};
  bool tex2d_enabled[8] = {};
  bool lighting_en = false;
  bool alpha_test_en = false;
  u32 alpha_func = GL_ALWAYS_V;
  float alpha_ref = 0.0f;
  bool fog_en = false;
  u32 fog_mode = GL_EXP_V;
  float fog_density = 1.0f, fog_start = 0.0f, fog_end = 1.0f;
  float fog_color[4] = {0, 0, 0, 0};
  float cur_index = 0.0f;
  bool cur_edge_flag = true;
  float raster_pos[4] = {0, 0, 0, 1};
  bool raster_valid = true;
  float fog_coord = 0.0f;
  u32 logic_op = 0x1503;
  float point_size_min = 0.0f, point_size_max = 1.0f, point_fade_threshold = 1.0f;
  float point_atten[3] = {1.0f, 0.0f, 0.0f};
  float light_ambient[4] = {0.2f, 0.2f, 0.2f, 1.0f};
  float light0_diffuse[4] = {1, 1, 1, 1};
  float light0_pos[4] = {0, 0, 1, 0};
  float light0_amb[4] = {0, 0, 0, 1};
  float mat_diffuse[4] = {0.8f, 0.8f, 0.8f, 1.0f};
  float mat_ambient[4] = {0.2f, 0.2f, 0.2f, 1.0f};
  int texgen_mode[4] = {GL_EYE_LINEAR_V, GL_EYE_LINEAR_V, GL_EYE_LINEAR_V,
                        GL_EYE_LINEAR_V};
  int texenv_mode[8] = {GL_MODULATE_V, GL_MODULATE_V, GL_MODULATE_V,
                        GL_MODULATE_V, GL_MODULATE_V, GL_MODULATE_V,
                        GL_MODULATE_V, GL_MODULATE_V};
  int color_material_face = 0x0408;   // GL_FRONT_AND_BACK
  int color_material_mode = 0x1602;   // GL_AMBIENT_AND_DIFFUSE
  int unpack_row_len = 0, unpack_skip_rows = 0, unpack_skip_pixels = 0, unpack_align = 4;
  int swap_interval = 1;

  // Matrix stacks
  u32 matrix_mode = GL_MODELVIEW_V;
  std::vector<gl_mat4> mv_stack = {mat4_identity()};
  std::vector<gl_mat4> proj_stack = {mat4_identity()};
  std::vector<gl_mat4> tex_stack[8];

  // Current vertex attributes & client arrays
  float cur_attrib[16][4] = {};
  struct client_arr {
    bool enabled = false;
    u32 comps = 4;
    u32 type = GL_FLOAT_V;
    u32 stride = 0;
    const void* ptr = nullptr;
    u32 vbo = 0;
  };
  client_arr ff_pos{};
  client_arr ff_nrm{};
  client_arr ff_col{};
  client_arr ff_tc[8]{};

  // Immediate mode & display list recording
  bool in_begin = false;
  u32 immed_mode = 0;
  std::vector<gl_ff_vert> immed_verts;
  u32 recording_list = 0;
  bool recording_exec = false;
  u32 list_base = 0;

  // Reusable per-draw scratch
  std::vector<u8> scratch_vb;
  std::vector<u32> scratch_idx;
  std::vector<u8> scratch_tex;
};

static std::vector<wgl_ctx*> g_contexts;
static u32 g_next_context_handle = 0xc6000001u;
static std::map<void*, int> g_pixel_formats;
static std::string g_ext_string_cache;

struct wgl_binding {
  wgl_ctx* context = nullptr;

  void set(wgl_ctx* next) {
    if (context) context->binding = nullptr;
    context = next;
    if (next) next->binding = this;
  }

  ~wgl_binding() {
    if (!context) return;
    std::lock_guard<std::mutex> lock(g_gl_mu);
    set(nullptr);
  }
};

static thread_local wgl_binding t_wgl;

// HGLRC is opaque. Use the same 32-bit-safe handles for both guest ABIs.
static auto find_wgl_context(void* handle) {
  return std::find_if(g_contexts.begin(), g_contexts.end(), [handle](const wgl_ctx* c) {
    return c->handle == reinterpret_cast<uintptr_t>(handle);
  });
}

static void* wgl_context_handle(const wgl_ctx* c) {
  return c ? reinterpret_cast<void*>(uintptr_t(c->handle)) : nullptr;
}

static void init_ctx_defaults(wgl_ctx* c) {
  c->vaos[0].alive = true;
  c->fbos[0].alive = true;
  for (int i = 0; i < 8; ++i) c->tex_stack[i].push_back(mat4_identity());
  memset(&c->rs, 0, sizeof(c->rs));
  c->rs.depth_write = 1;
  c->rs.depth_func = GL_LESS_V;
  c->rs.cull_face = GL_BACK_V;
  c->rs.front_ccw = 1;
  c->rs.color_mask = 0x0Fu;
  c->rs.blend_src_rgb = GL_ONE_V;
  c->rs.blend_dst_rgb = GL_ZERO_V;
  c->rs.blend_src_a = GL_ONE_V;
  c->rs.blend_dst_a = GL_ZERO_V;
  c->rs.blend_eq_rgb = GL_FUNC_ADD_V;
  c->rs.blend_eq_a = GL_FUNC_ADD_V;
  c->rs.stencil_func = GL_ALWAYS_V;
  c->rs.stencil_mask = 0xFFFFFFFFu;
  c->rs.stencil_wmask = 0xFFFFFFFFu;
  c->rs.stencil_sfail = GL_KEEP_V;
  c->rs.stencil_dpfail = GL_KEEP_V;
  c->rs.stencil_dppass = GL_KEEP_V;
  c->rs.vp[0] = 0; c->rs.vp[1] = 0; c->rs.vp[2] = 1280; c->rs.vp[3] = 720;
  c->rs.sc[0] = 0; c->rs.sc[1] = 0; c->rs.sc[2] = 1280; c->rs.sc[3] = 720;
  c->rs.depth_min = 0.0f;
  c->rs.depth_max = 1.0f;
  for (int i = 0; i < 16; ++i) {
    c->cur_attrib[i][0] = 0.0f;
    c->cur_attrib[i][1] = 0.0f;
    c->cur_attrib[i][2] = 0.0f;
    c->cur_attrib[i][3] = 1.0f;
  }
  c->cur_attrib[2][2] = 1.0f; // normal default (0,0,1)
  c->cur_attrib[3][0] = c->cur_attrib[3][1] = c->cur_attrib[3][2] = c->cur_attrib[3][3] = 1.0f;
}

static wgl_ctx* cur_ctx() {
  return t_wgl.context;
}

static void set_gl_err(wgl_ctx* c, u32 err) {
  if (c && c->last_error == GL_NO_ERROR_V) c->last_error = err;
}

static std::vector<gl_mat4>& active_mat_stack(wgl_ctx* c) {
  if (c->matrix_mode == GL_PROJECTION_V) return c->proj_stack;
  if (c->matrix_mode == GL_TEXTURE_V) {
    u32 u = std::min(c->active_tex_unit, 7u);
    return c->tex_stack[u];
  }
  return c->mv_stack;
}

static gl_vao_obj* get_cur_vao(wgl_ctx* c) {
  auto it = c->vaos.find(c->cur_vao);
  if (it != c->vaos.end() && it->second.alive) return &it->second;
  return &c->vaos[0];
}

static gl_buf_obj* get_target_buf(wgl_ctx* c, u32 target, u32* out_id = nullptr) {
  u32 bid = 0;
  if (target == GL_ARRAY_BUFFER_V) bid = c->cur_vbo;
  else if (target == GL_ELEMENT_ARRAY_BUFFER_V) bid = get_cur_vao(c)->ibo;
  else if (target == GL_UNIFORM_BUFFER_V) bid = c->cur_ubo;
  else if (target == GL_SHADER_STORAGE_BUFFER_V) bid = c->cur_ssbo;
  else if (target == GL_PIXEL_UNPACK_BUFFER_V) bid = c->cur_pbo_unpack;
  if (out_id) *out_id = bid;
  if (!bid) return nullptr;
  auto it = c->share->bufs.find(bid);
  return (it != c->share->bufs.end() && it->second.alive) ? &it->second : nullptr;
}

static u32 bound_tex_for_target(wgl_ctx* c, u32 target, u32 unit) {
  unit = std::min(unit, 31u);
  if (target == GL_TEXTURE_CUBE_MAP_V ||
      (target >= GL_TEXTURE_CUBE_MAP_POS_X && target <= GL_TEXTURE_CUBE_MAP_NEG_Z)) {
    return c->bound_tex_cube[unit];
  }
  if (target == GL_TEXTURE_3D_V) return c->bound_tex_3d[unit];
  if (target == GL_TEXTURE_2D_ARRAY_V) return c->bound_tex_arr[unit];
  return c->bound_tex_2d[unit];
}

static u32 gl_fmt_to_trt(u32 internal_fmt, u32 fmt, u32 type) {
  switch (internal_fmt) {
    case GL_COMPRESSED_RGB_S3TC_DXT1_V:
    case GL_COMPRESSED_RGBA_S3TC_DXT1_V: return TRT_GL_TEX_BC1;
    case GL_COMPRESSED_RGBA_S3TC_DXT3_V: return TRT_GL_TEX_BC2;
    case GL_COMPRESSED_RGBA_S3TC_DXT5_V: return TRT_GL_TEX_BC3;
    case GL_SRGB8_V:
    case GL_SRGB8_ALPHA8_V: return TRT_GL_TEX_SRGBA8;
    case GL_RGBA16F_V: return TRT_GL_TEX_RGBA16F;
    case GL_RGBA32F_V: return TRT_GL_TEX_RGBA32F;
    case GL_R32F_V: return TRT_GL_TEX_R32F;
    case GL_DEPTH24_STENCIL8_V:
    case GL_DEPTH_COMPONENT24_V:
    case GL_DEPTH_COMPONENT32F_V:
    case GL_DEPTH_COMPONENT_V:
    case GL_DEPTH_STENCIL_V: return TRT_GL_TEX_D24S8;
    default: break;
  }
  if (fmt == GL_DEPTH_COMPONENT_V || fmt == GL_DEPTH_STENCIL_V) return TRT_GL_TEX_D24S8;
  if (fmt == GL_BGRA_V && type == GL_UNSIGNED_BYTE_V) return TRT_GL_TEX_BGRA8;
  return TRT_GL_TEX_RGBA8;
}

static void sync_buf_to_host(u32 bid, gl_buf_obj& b) {
  if (!b.dirty) return;
  b.dirty = false;
  b.version++;
  if (g_gl_hooks_set && g_gl_hooks.sync_buffer) {
    g_gl_hooks.sync_buffer(bid, b.kind_hint,
                           b.data.empty() ? nullptr : b.data.data(),
                           (u32)b.data.size(), b.version, g_gl_hooks.user);
  }
}

// Normalize guest pixels to 4-byte-per-pixel texture bytes. The output
// byte order follows the TEXTURE format, not the input format: RGBA8
// textures get [R,G,B,A], BGRA8 textures get [B,G,R,A]. (Sonic 3D Blast:
// BGRA input was unconditionally swizzled to RGBA and uploaded into a
// B8G8R8A8 texture, swapping red and blue.)
static void convert_pixels_to_tex8(const u8* src, int w, int h, u32 fmt, u32 type,
                                   int row_len, int skip_rows, int skip_px,
                                   int align, bool bgra_out, std::vector<u8>& dst) {
  dst.assign((size_t)w * (size_t)h * 4u, 255u);
  if (skip_rows < 0) skip_rows = 0;
  if (skip_px < 0) skip_px = 0;
  if (!src) {
    memset(dst.data(), 0, dst.size());
    return;
  }
  u32 src_comps = 4;
  switch (fmt) {
    case GL_RED_V:
    case GL_LUMINANCE_V: src_comps = 1; break;
    case GL_RG_V:
    case GL_LUMINANCE_ALPHA_V: src_comps = 2; break;
    case GL_RGB_V:
    case GL_BGR_V: src_comps = 3; break;
    case GL_RGBA_V:
    case GL_BGRA_V: src_comps = 4; break;
    default: src_comps = 4; break;
  }
  u32 elem_bytes = src_comps;
  if (type == GL_UNSIGNED_SHORT_5_6_5_V || type == GL_UNSIGNED_SHORT_4_4_4_4_V ||
      type == GL_UNSIGNED_SHORT_5_5_5_1_V) {
    elem_bytes = 2;
  } else if (type == GL_FLOAT_V) {
    elem_bytes = src_comps * 4u;
  } else if (type == GL_UNSIGNED_SHORT_V) {
    elem_bytes = src_comps * 2u;
  }
  const u32 rpx = (row_len > 0) ? (u32)row_len : (u32)w;
  const u32 raw_pitch = rpx * elem_bytes;
  const u32 a = (align > 1) ? (u32)align : 1u;
  const u32 pitch = ((raw_pitch + a - 1u) / a) * a;

  for (int y = 0; y < h; ++y) {
    const u8* row = src + ((size_t)(y + skip_rows) * pitch) +
                    (size_t)skip_px * elem_bytes;
    u8* out = dst.data() + (size_t)y * (size_t)w * 4u;
    for (int x = 0; x < w; ++x) {
      const u8* p = row + (size_t)x * elem_bytes;
      u8 r = 0, g = 0, b = 0, al = 255;
      if (type == GL_UNSIGNED_SHORT_5_6_5_V) {
        u16 v = (u16)(p[0] | (p[1] << 8));
        r = (u8)(((v >> 11) & 0x1Fu) * 255u / 31u);
        g = (u8)(((v >> 5) & 0x3Fu) * 255u / 63u);
        b = (u8)((v & 0x1Fu) * 255u / 31u);
      } else if (type == GL_UNSIGNED_SHORT_4_4_4_4_V) {
        u16 v = (u16)(p[0] | (p[1] << 8));
        r = (u8)(((v >> 12) & 0xFu) * 17u);
        g = (u8)(((v >> 8) & 0xFu) * 17u);
        b = (u8)(((v >> 4) & 0xFu) * 17u);
        al = (u8)((v & 0xFu) * 17u);
      } else if (type == GL_UNSIGNED_SHORT_5_5_5_1_V) {
        u16 v = (u16)(p[0] | (p[1] << 8));
        r = (u8)(((v >> 11) & 0x1Fu) * 255u / 31u);
        g = (u8)(((v >> 6) & 0x1Fu) * 255u / 31u);
        b = (u8)(((v >> 1) & 0x1Fu) * 255u / 31u);
        al = (v & 1u) ? 255u : 0u;
      } else if (type == GL_FLOAT_V) {
        const float* fp = (const float*)p;
        auto cl = [](float v) -> u8 {
          if (v <= 0.0f) return 0;
          if (v >= 1.0f) return 255;
          return (u8)(v * 255.0f + 0.5f);
        };
        if (fmt == GL_RED_V || fmt == GL_LUMINANCE_V) {
          r = g = b = cl(fp[0]);
        } else if (fmt == GL_RG_V) {
          r = cl(fp[0]); g = cl(fp[1]);
        } else if (fmt == GL_LUMINANCE_ALPHA_V) {
          r = g = b = cl(fp[0]); al = cl(fp[1]);
        } else if (fmt == GL_RGB_V) {
          r = cl(fp[0]); g = cl(fp[1]); b = cl(fp[2]);
        } else if (fmt == GL_BGR_V) {
          b = cl(fp[0]); g = cl(fp[1]); r = cl(fp[2]);
        } else if (fmt == GL_BGRA_V) {
          b = cl(fp[0]); g = cl(fp[1]); r = cl(fp[2]); al = cl(fp[3]);
        } else {
          r = cl(fp[0]); g = cl(fp[1]); b = cl(fp[2]); al = cl(fp[3]);
        }
      } else {
        // GL_UNSIGNED_BYTE / generic
        if (fmt == GL_RED_V) {
          r = p[0]; g = 0; b = 0; al = 255;
        } else if (fmt == GL_LUMINANCE_V) {
          r = g = b = p[0]; al = 255;
        } else if (fmt == GL_RG_V) {
          r = p[0]; g = p[1]; b = 0; al = 255;
        } else if (fmt == GL_LUMINANCE_ALPHA_V) {
          r = g = b = p[0]; al = p[1];
        } else if (fmt == GL_RGB_V) {
          r = p[0]; g = p[1]; b = p[2]; al = 255;
        } else if (fmt == GL_BGR_V) {
          b = p[0]; g = p[1]; r = p[2]; al = 255;
        } else if (fmt == GL_BGRA_V) {
          b = p[0]; g = p[1]; r = p[2]; al = p[3];
        } else {
          r = p[0]; g = p[1]; b = p[2]; al = p[3];
        }
      }
      if (bgra_out) {
        out[x * 4 + 0] = b;
        out[x * 4 + 1] = g;
        out[x * 4 + 2] = r;
        out[x * 4 + 3] = al;
      } else {
        out[x * 4 + 0] = r;
        out[x * 4 + 1] = g;
        out[x * 4 + 2] = b;
        out[x * 4 + 3] = al;
      }
    }
  }
}

// ---- Program uniform reflection & linking ----------------------------------
static void populate_program_reflection(gl_prog_obj& p) {
  p.uniforms.clear();
  p.uniform_name_to_idx.clear();
  p.ubos.clear();
  p.vs_cb0.assign(std::max(p.vs_res.cb0_bytes, 16u), 0);
  p.ps_cb0.assign(std::max(p.ps_res.cb0_bytes, 16u), 0);
  p.cs_cb0.assign(std::max(p.cs_res.cb0_bytes, 16u), 0);
  p.mvp_uidx = p.mv_uidx = p.proj_uidx = p.norm_uidx = -1;

  auto merge_stage = [&](const glsl_compile_result& res, int stage_kind) {
    for (const auto& u : res.uniforms) {
      auto it = p.uniform_name_to_idx.find(u.name);
      u32 idx = 0;
      if (it == p.uniform_name_to_idx.end()) {
        idx = (u32)p.uniforms.size();
        gl_prog_uniform pu;
        pu.name = u.name;
        pu.kind = u.kind;
        pu.array_len = u.array_len;
        pu.is_sampler = (u.kind >= GLSL_T_SAMPLER_2D && u.kind <= GLSL_T_SAMPLER_2D_ARRAY);
        pu.is_image = (u.kind == GLSL_T_IMAGE_2D);
        pu.sampler_unit = (u.tex_slot >= 0) ? u.tex_slot : 0;
        p.uniforms.push_back(std::move(pu));
        p.uniform_name_to_idx[u.name] = idx;
      } else {
        idx = it->second;
      }
      gl_prog_uniform& pu = p.uniforms[idx];
      if (pu.is_sampler || pu.is_image) {
        if (stage_kind == 0) pu.vs_tex = u.tex_slot;
        else if (stage_kind == 1) pu.ps_tex = u.tex_slot;
        else pu.cs_tex = u.tex_slot;
      } else {
        if (stage_kind == 0) pu.vs_off = (int)u.cb_offset;
        else if (stage_kind == 1) pu.ps_off = (int)u.cb_offset;
        else pu.cs_off = (int)u.cb_offset;
      }
    }
    for (const auto& ub : res.ubos) {
      bool found = false;
      for (const auto& ex : p.ubos) {
        if (ex.name == ub.block_name) { found = true; break; }
      }
      if (!found) {
        p.ubos.push_back({ub.block_name, ub.binding, ub.size_bytes, ub.binding});
      }
    }
  };
  if (p.vs_res.ok) merge_stage(p.vs_res, 0);
  if (p.ps_res.ok) merge_stage(p.ps_res, 1);
  if (p.cs_res.ok) merge_stage(p.cs_res, 2);

  auto find_u = [&](const char* nm) -> int {
    auto it = p.uniform_name_to_idx.find(nm);
    return (it == p.uniform_name_to_idx.end()) ? -1 : (int)it->second;
  };
  p.mvp_uidx = find_u("gl_ModelViewProjectionMatrix");
  p.mv_uidx = find_u("gl_ModelViewMatrix");
  p.proj_uidx = find_u("gl_ProjectionMatrix");
  p.norm_uidx = find_u("gl_NormalMatrix");
}

static void write_prog_cb_bytes(gl_prog_obj& p, u32 uidx, u32 elem,
                                const void* data, u32 bytes) {
  if (uidx >= p.uniforms.size()) return;
  const gl_prog_uniform& u = p.uniforms[uidx];
  const u32 elem_sz = hlsl_val_kind_comp_bytes(u.kind);
  const u32 stride = (elem_sz <= 16) ? 16u : elem_sz;
  const u32 rel = elem * stride;
  auto patch = [&](std::vector<u8>& cb, int base) {
    if (base < 0) return;
    u32 off = (u32)base + rel;
    if (off >= cb.size()) return;
    u32 cp = std::min(bytes, (u32)cb.size() - off);
    memcpy(cb.data() + off, data, cp);
  };
  patch(p.vs_cb0, u.vs_off);
  patch(p.ps_cb0, u.ps_off);
  patch(p.cs_cb0, u.cs_off);
}

static gl_prog_obj* ensure_ff_program(wgl_ctx* c) {
  const u32 key_bits =
      (c->tex2d_enabled[0] ? 1u : 0u) |
      (c->tex2d_enabled[1] ? 2u : 0u) |
      (c->lighting_en ? 4u : 0u) |
      (c->alpha_test_en ? 8u : 0u) |
      (c->fog_en ? 16u : 0u);
  const u32 prog_id = GL_FF_PROG_BASE | key_bits;
  auto it = c->share->ff_progs.find(prog_id);
  if (it != c->share->ff_progs.end() && it->second.linked) {
    return &it->second;
  }
  gl_prog_obj& p = c->share->ff_progs[prog_id];
  p.alive = true;

  std::string vs = "#version 120\n"
      "attribute vec4 aPos;\n"
      "uniform mat4 u_mvp;\n"
      "uniform mat4 u_mv;\n"
      "uniform mat4 u_tex0;\n"
      "varying vec4 v_col;\n"
      "varying vec2 v_tc0;\n"
      "varying vec2 v_tc1;\n"
      "varying float v_fog_z;\n";
  vs += "varying vec4 v_nrm;\n";
  vs += "void main() {\n"
        "  vec4 vp = u_mv * gl_Vertex;\n"
        "  gl_Position = u_mvp * gl_Vertex;\n"
        "  v_col = gl_Color;\n"
        "  v_tc0 = (u_tex0 * gl_MultiTexCoord0).xy;\n"
        "  v_tc1 = gl_MultiTexCoord1.xy;\n"
        "  v_fog_z = abs(vp.z);\n"
        "  v_nrm = vec4(normalize(gl_Normal), 0.0);\n"
        "}\n";
  // Notice aPos wasn't needed when gl_Vertex is referenced; drop unused aPos:
  const size_t apos_pos = vs.find("attribute vec4 aPos;\n");
  if (apos_pos != std::string::npos) vs.erase(apos_pos, 20);

  std::string ps = "#version 120\n"
      "uniform vec4 u_light_dir;\n"
      "uniform vec4 u_light_diff;\n"
      "uniform vec4 u_light_amb;\n"
      "uniform vec4 u_fog_col;\n"
      "uniform vec4 u_fog_params;\n" // x=mode(0=none,1=lin,2=exp,3=exp2), y=density, z=start, w=end
      "uniform float u_alpha_ref;\n"
      "uniform int u_alpha_func;\n"
      "uniform sampler2D u_tex0;\n"
      "uniform sampler2D u_tex1;\n"
      "varying vec4 v_col;\n"
      "varying vec2 v_tc0;\n"
      "varying vec2 v_tc1;\n"
      "varying float v_fog_z;\n"
      "varying vec4 v_nrm;\n"
      "void main() {\n"
      "  vec4 col = v_col;\n";
  if (c->lighting_en) {
    ps += "  float ndl = max(dot(normalize(v_nrm.xyz), normalize(u_light_dir.xyz)), 0.0);\n"
          "  col.rgb *= (u_light_amb.rgb + u_light_diff.rgb * ndl);\n";
  }
  if (c->tex2d_enabled[0]) ps += "  col *= texture2D(u_tex0, v_tc0);\n";
  if (c->tex2d_enabled[1]) ps += "  col *= texture2D(u_tex1, v_tc1);\n";
  if (c->alpha_test_en) {
    ps += "  if (u_alpha_func == 516 && !(col.a > u_alpha_ref)) discard;\n"
          "  if (u_alpha_func == 518 && !(col.a >= u_alpha_ref)) discard;\n"
          "  if (u_alpha_func == 513 && !(col.a < u_alpha_ref)) discard;\n"
          "  if (u_alpha_func == 515 && !(col.a <= u_alpha_ref)) discard;\n"
          "  if (u_alpha_func == 514 && !(col.a == u_alpha_ref)) discard;\n"
          "  if (u_alpha_func == 517 && !(col.a != u_alpha_ref)) discard;\n"
          "  if (u_alpha_func == 512) discard;\n";
  }
  if (c->fog_en) {
    ps += "  float ff = 1.0;\n"
          "  if (u_fog_params.x < 1.5) ff = clamp((u_fog_params.w - v_fog_z) / max(u_fog_params.w - u_fog_params.z, 0.0001), 0.0, 1.0);\n"
          "  else if (u_fog_params.x < 2.5) ff = clamp(exp(-u_fog_params.y * v_fog_z), 0.0, 1.0);\n"
          "  else { float e = u_fog_params.y * v_fog_z; ff = clamp(exp(-e * e), 0.0, 1.0); }\n"
          "  col.rgb = mix(u_fog_col.rgb, col.rgb, ff);\n";
  }
  ps += "  gl_FragColor = col;\n}\n";

  glsl_link_bindings link{};
  p.vs_res = glsl_to_hlsl(vs.c_str(), (u32)vs.size(), GLSL_STAGE_VERTEX, &link);
  for (const auto& ov : p.vs_res.outputs) {
    if (!ov.is_builtin || ov.name.find("gl_") == std::string::npos) {
      link.varying_locs.push_back({ov.name.c_str(), ov.location});
    }
  }
  p.ps_res = glsl_to_hlsl(ps.c_str(), (u32)ps.size(), GLSL_STAGE_FRAGMENT, &link);
  populate_program_reflection(p);
  for (auto& u : p.uniforms) {
    if (u.name == "u_tex0") u.sampler_unit = 0;
    else if (u.name == "u_tex1") u.sampler_unit = 1;
  }
  p.linked = (p.vs_res.ok && p.ps_res.ok);
  if (p.linked && g_gl_hooks_set && g_gl_hooks.compile_program) {
    g_gl_hooks.compile_program(
        prog_id, p.vs_res.hlsl.c_str(), (u32)p.vs_res.hlsl.size(),
        p.ps_res.hlsl.c_str(), (u32)p.ps_res.hlsl.size(), nullptr, 0,
        g_gl_hooks.user);
  }
  return &p;
}

static void push_ff_and_compat_uniforms(wgl_ctx* c, gl_prog_obj* p) {
  const gl_mat4& mv = c->mv_stack.back();
  const gl_mat4& pr = c->proj_stack.back();
  const gl_mat4 mvp = mat4_mul(pr, mv);
  if (p->mvp_uidx >= 0) write_prog_cb_bytes(p[0], (u32)p->mvp_uidx, 0, mvp.m, 64);
  if (p->mv_uidx >= 0) write_prog_cb_bytes(p[0], (u32)p->mv_uidx, 0, mv.m, 64);
  if (p->proj_uidx >= 0) write_prog_cb_bytes(p[0], (u32)p->proj_uidx, 0, pr.m, 64);
  if (p->norm_uidx >= 0) {
    float n3[12];
    mat4_normal3x3(mv, n3);
    write_prog_cb_bytes(p[0], (u32)p->norm_uidx, 0, n3, 48);
  }
  auto set_nm = [&](const char* nm, const void* data, u32 bytes) {
    auto it = p->uniform_name_to_idx.find(nm);
    if (it != p->uniform_name_to_idx.end()) {
      write_prog_cb_bytes(*p, it->second, 0, data, bytes);
    }
  };
  set_nm("u_mvp", mvp.m, 64);
  set_nm("u_mv", mv.m, 64);
  set_nm("u_tex0", c->tex_stack[0].back().m, 64);
  if (c->lighting_en) {
    float amb[4] = {
        c->light_ambient[0] * c->mat_ambient[0] + c->light0_amb[0] * c->mat_ambient[0],
        c->light_ambient[1] * c->mat_ambient[1] + c->light0_amb[1] * c->mat_ambient[1],
        c->light_ambient[2] * c->mat_ambient[2] + c->light0_amb[2] * c->mat_ambient[2],
        1.0f};
    float diff[4] = {
        c->light0_diffuse[0] * c->mat_diffuse[0],
        c->light0_diffuse[1] * c->mat_diffuse[1],
        c->light0_diffuse[2] * c->mat_diffuse[2],
        c->mat_diffuse[3]};
    set_nm("u_light_dir", c->light0_pos, 16);
    set_nm("u_light_diff", diff, 16);
    set_nm("u_light_amb", amb, 16);
  }
  if (c->alpha_test_en) {
    int af = (int)c->alpha_func;
    set_nm("u_alpha_ref", &c->alpha_ref, 4);
    set_nm("u_alpha_func", &af, 4);
  }
  if (c->fog_en) {
    float fm = (c->fog_mode == GL_LINEAR_FOG_V) ? 1.0f
             : (c->fog_mode == GL_EXP_V ? 2.0f : 3.0f);
    float fp[4] = {fm, c->fog_density, c->fog_start, c->fog_end};
    set_nm("u_fog_col", c->fog_color, 16);
    set_nm("u_fog_params", fp, 16);
  }
}

static void fill_sampler_and_ubo_state(wgl_ctx* c, const gl_prog_obj& p,
                                       trt_gl_draw_cmd& cmd) {
  cmd.vs_tex_count = 0;
  cmd.ps_tex_count = 0;
  for (const auto& u : p.uniforms) {
    if (!u.is_sampler) continue;
    u32 unit = (u32)std::max(0, std::min(31, u.sampler_unit));
    u32 tex_id = c->bound_tex_2d[unit];
    if (!tex_id) tex_id = c->bound_tex_cube[unit];
    if (!tex_id) tex_id = c->bound_tex_arr[unit];
    if (!tex_id) tex_id = c->bound_tex_3d[unit];
    trt_gl_sampler_slot slot{};
    slot.gl_tex = tex_id;
    slot.min_filter = GL_LINEAR_V;
    slot.mag_filter = GL_LINEAR_V;
    slot.wrap_s = GL_REPEAT_V;
    slot.wrap_t = GL_REPEAT_V;
    if (tex_id) {
      auto tit = c->share->texs.find(tex_id);
      if (tit != c->share->texs.end()) {
        slot.min_filter = tit->second.min_filter;
        slot.mag_filter = tit->second.mag_filter;
        slot.wrap_s = tit->second.wrap_s;
        slot.wrap_t = tit->second.wrap_t;
        slot.compare_mode = tit->second.compare_mode;
      }
    }
    u32 sid = c->bound_samplers[unit];
    if (sid) {
      auto sit = c->share->samps.find(sid);
      if (sit != c->share->samps.end()) {
        slot.min_filter = sit->second.min_filter;
        slot.mag_filter = sit->second.mag_filter;
        slot.wrap_s = sit->second.wrap_s;
        slot.wrap_t = sit->second.wrap_t;
        slot.compare_mode = sit->second.compare_mode;
      }
    }
    if (u.vs_tex >= 0 && u.vs_tex < 16) {
      cmd.vs_tex[u.vs_tex] = slot;
      cmd.vs_tex_count = std::max(cmd.vs_tex_count, (u32)(u.vs_tex + 1));
    }
    if (u.ps_tex >= 0 && u.ps_tex < 16) {
      cmd.ps_tex[u.ps_tex] = slot;
      cmd.ps_tex_count = std::max(cmd.ps_tex_count, (u32)(u.ps_tex + 1));
    }
  }
  cmd.ubo_count = 0;
  for (const auto& ub : p.ubos) {
    if (ub.slot >= 14 || ub.block_binding >= 16) continue;
    const auto& b = c->ubo_binds[ub.block_binding];
    if (b.buf) {
      auto bit = c->share->bufs.find(b.buf);
      if (bit != c->share->bufs.end()) {
        bit->second.kind_hint = TRT_GL_BUF_UNIFORM;
        sync_buf_to_host(b.buf, bit->second);
      }
      cmd.ubos[ub.slot] = {b.buf, b.off,
                           b.sz ? b.sz : (bit != c->share->bufs.end() ? (u32)bit->second.data.size() : 0u)};
      cmd.ubo_count = std::max(cmd.ubo_count, ub.slot + 1u);
    }
  }
}

static void sync_active_fbo(wgl_ctx* c) {
  if (!c->cur_draw_fbo) return;
  auto it = c->fbos.find(c->cur_draw_fbo);
  if (it == c->fbos.end() || !it->second.alive || !it->second.dirty) return;
  it->second.dirty = false;
  if (g_gl_hooks_set && g_gl_hooks.sync_fbo) {
    g_gl_hooks.sync_fbo(c->cur_draw_fbo, it->second.color_tex, it->second.color_mip,
                        it->second.color_layer, it->second.draw_buf_count,
                        it->second.depth_tex, it->second.stencil_tex, g_gl_hooks.user);
  }
}

static u32 convert_nonindex_prim(u32 mode, u32 first, u32 count,
                                 std::vector<u32>& out_idx, u32& out_prim) {
  out_idx.clear();
  if (mode == GL_POINTS_V) { out_prim = TRT_GL_PRIM_POINTS; return count; }
  if (mode == GL_LINES_V) { out_prim = TRT_GL_PRIM_LINES; return count; }
  if (mode == GL_LINE_STRIP_V) { out_prim = TRT_GL_PRIM_LINE_STRIP; return count; }
  if (mode == GL_TRIANGLES_V) { out_prim = TRT_GL_PRIM_TRIANGLES; return count; }
  if (mode == GL_TRIANGLE_STRIP_V) { out_prim = TRT_GL_PRIM_TRIANGLE_STRIP; return count; }
  if (mode == GL_LINE_LOOP_V && count >= 2) {
    out_prim = TRT_GL_PRIM_LINE_STRIP;
    for (u32 i = 0; i < count; ++i) out_idx.push_back(first + i);
    out_idx.push_back(first);
    return (u32)out_idx.size();
  }
  if ((mode == GL_TRIANGLE_FAN_V || mode == GL_POLYGON_V) && count >= 3) {
    out_prim = TRT_GL_PRIM_TRIANGLES;
    for (u32 i = 1; i + 1 < count; ++i) {
      out_idx.push_back(first);
      out_idx.push_back(first + i);
      out_idx.push_back(first + i + 1);
    }
    return (u32)out_idx.size();
  }
  if (mode == GL_QUADS_V && count >= 4) {
    out_prim = TRT_GL_PRIM_TRIANGLES;
    for (u32 q = 0; q + 3 < count; q += 4) {
      u32 v0 = first + q, v1 = v0 + 1, v2 = v0 + 2, v3 = v0 + 3;
      out_idx.push_back(v0); out_idx.push_back(v1); out_idx.push_back(v2);
      out_idx.push_back(v0); out_idx.push_back(v2); out_idx.push_back(v3);
    }
    return (u32)out_idx.size();
  }
  if (mode == GL_QUAD_STRIP_V && count >= 4) {
    out_prim = TRT_GL_PRIM_TRIANGLES;
    for (u32 q = 0; q + 3 < count; q += 2) {
      u32 a = first + q, b = a + 1, c2 = a + 2, d = a + 3;
      out_idx.push_back(a); out_idx.push_back(b); out_idx.push_back(d);
      out_idx.push_back(a); out_idx.push_back(d); out_idx.push_back(c2);
    }
    return (u32)out_idx.size();
  }
  out_prim = TRT_GL_PRIM_TRIANGLES;
  return count;
}

static void convert_indexed_prim(u32 mode, const u8* idx_ptr, u32 idx_type,
                                 u32 count, std::vector<u32>& out_idx,
                                 u32& out_prim) {
  auto read_i = [&](u32 i) -> u32 {
    if (idx_type == GL_UNSIGNED_BYTE_V) return idx_ptr[i];
    if (idx_type == GL_UNSIGNED_SHORT_V) return ((const u16*)idx_ptr)[i];
    return ((const u32*)idx_ptr)[i];
  };
  out_idx.clear();
  if (mode == GL_TRIANGLES_V || mode == GL_TRIANGLE_STRIP_V ||
      mode == GL_LINES_V || mode == GL_LINE_STRIP_V || mode == GL_POINTS_V) {
    out_prim = mode;
    if (idx_type == GL_UNSIGNED_BYTE_V) {
      out_idx.reserve(count);
      for (u32 i = 0; i < count; ++i) out_idx.push_back(idx_ptr[i]);
    }
    return;
  }
  if ((mode == GL_TRIANGLE_FAN_V || mode == GL_POLYGON_V) && count >= 3) {
    out_prim = TRT_GL_PRIM_TRIANGLES;
    u32 v0 = read_i(0);
    for (u32 i = 1; i + 1 < count; ++i) {
      out_idx.push_back(v0); out_idx.push_back(read_i(i)); out_idx.push_back(read_i(i + 1));
    }
    return;
  }
  if (mode == GL_QUADS_V && count >= 4) {
    out_prim = TRT_GL_PRIM_TRIANGLES;
    for (u32 q = 0; q + 3 < count; q += 4) {
      u32 v0 = read_i(q), v1 = read_i(q + 1), v2 = read_i(q + 2), v3 = read_i(q + 3);
      out_idx.push_back(v0); out_idx.push_back(v1); out_idx.push_back(v2);
      out_idx.push_back(v0); out_idx.push_back(v2); out_idx.push_back(v3);
    }
    return;
  }
  if (mode == GL_LINE_LOOP_V && count >= 2) {
    out_prim = TRT_GL_PRIM_LINE_STRIP;
    for (u32 i = 0; i < count; ++i) out_idx.push_back(read_i(i));
    out_idx.push_back(read_i(0));
    return;
  }
  out_prim = TRT_GL_PRIM_TRIANGLES;
}

#include "gl_legacy.inc"

static void emit_immediate_verts(wgl_ctx* c, u32 mode,
                                 const std::vector<gl_ff_vert>& verts) {
  if (verts.empty()) return;
  if (c->legacy.mode!=render_mode) return gl_legacy_draw(c,mode,verts);
  gl_prog_obj* prog = nullptr;
  u32 prog_id = c->cur_prog;
  if (prog_id) {
    auto it = c->share->progs.find(prog_id);
    if (it != c->share->progs.end() && it->second.linked) prog = &it->second;
  }
  if (!prog) {
    prog = ensure_ff_program(c);
    prog_id = prog ? (GL_FF_PROG_BASE | (c->tex2d_enabled[0] ? 1u : 0u) |
                      (c->tex2d_enabled[1] ? 2u : 0u) |
                      (c->lighting_en ? 4u : 0u) |
                      (c->alpha_test_en ? 8u : 0u) |
                      (c->fog_en ? 16u : 0u)) : 0;
  }
  if (!prog) return;
  push_ff_and_compat_uniforms(c, prog);
  sync_active_fbo(c);

  u32 prim = TRT_GL_PRIM_TRIANGLES;
  u32 dcount = convert_nonindex_prim(mode, 0, (u32)verts.size(), c->scratch_idx, prim);

  trt_gl_attrib_binding ab[5] = {};
  ab[0] = {0, 0xFFFFFFFFu, 4, GL_FLOAT_V, 0, 0, 0, 1, (u32)sizeof(gl_ff_vert), 0};
  ab[1] = {2, 0xFFFFFFFFu, 3, GL_FLOAT_V, 0, 0, 0, 1, (u32)sizeof(gl_ff_vert), 16};
  ab[2] = {3, 0xFFFFFFFFu, 4, GL_FLOAT_V, 0, 0, 0, 1, (u32)sizeof(gl_ff_vert), 28};
  ab[3] = {8, 0xFFFFFFFFu, 4, GL_FLOAT_V, 0, 0, 0, 1, (u32)sizeof(gl_ff_vert), 44};
  ab[4] = {9, 0xFFFFFFFFu, 4, GL_FLOAT_V, 0, 0, 0, 1, (u32)sizeof(gl_ff_vert), 60};

  trt_gl_draw_cmd cmd{};
  cmd.gl_prog = prog_id;
  cmd.prim_mode = prim;
  cmd.indexed = c->scratch_idx.empty() ? 0 : 1;
  cmd.use_inline_idx = cmd.indexed;
  cmd.idx_type = GL_UNSIGNED_INT_V;
  cmd.inline_idx = c->scratch_idx.empty() ? nullptr : c->scratch_idx.data();
  cmd.inline_idx_bytes = (u32)(c->scratch_idx.size() * 4u);
  cmd.count = cmd.indexed ? (u32)c->scratch_idx.size() : dcount;
  cmd.first = 0;
  cmd.instance_count = 1;
  cmd.inline_vb = verts.data();
  cmd.inline_vb_bytes = (u32)(verts.size() * sizeof(gl_ff_vert));
  cmd.attribs = ab;
  cmd.attrib_count = 5;
  cmd.active_fbo = c->cur_draw_fbo;
  cmd.vs_cb0 = prog->vs_cb0.data();
  cmd.vs_cb0_bytes = (u32)prog->vs_cb0.size();
  cmd.ps_cb0 = prog->ps_cb0.data();
  cmd.ps_cb0_bytes = (u32)prog->ps_cb0.size();
  fill_sampler_and_ubo_state(c, *prog, cmd);
  cmd.rs = c->rs;
  if (g_gl_hooks_set && g_gl_hooks.draw) g_gl_hooks.draw(&cmd, g_gl_hooks.user);
}

static void emit_array_draw(wgl_ctx* c, u32 mode, u8 indexed, u32 count,
                            u32 first, u32 idx_type, const void* idx_ptr_or_off,
                            u32 instance_count, int base_vertex) {
  if (!count || !instance_count) return;
  if (c->legacy.mode!=render_mode) return set_gl_err(c,GL_INVALID_OPERATION_V);
  gl_prog_obj* prog = nullptr;
  u32 prog_id = c->cur_prog;
  if (prog_id) {
    auto it = c->share->progs.find(prog_id);
    if (it != c->share->progs.end() && it->second.linked) prog = &it->second;
  }
  const bool ff = (prog == nullptr);
  if (ff) {
    prog = ensure_ff_program(c);
    prog_id = GL_FF_PROG_BASE | (c->tex2d_enabled[0] ? 1u : 0u) |
              (c->tex2d_enabled[1] ? 2u : 0u) |
              (c->lighting_en ? 4u : 0u) |
              (c->alpha_test_en ? 8u : 0u) |
              (c->fog_en ? 16u : 0u);
  }
  if (!prog) return;
  push_ff_and_compat_uniforms(c, prog);
  sync_active_fbo(c);

  gl_vao_obj* vao = get_cur_vao(c);
  std::vector<trt_gl_attrib_binding> active_ab;
  const void* inline_vb_ptr = nullptr;
  u32 inline_vb_bytes = 0;

  if (ff) {
    // Fixed-function client arrays OR vertex arrays
    auto add_ff = [&](const wgl_ctx::client_arr& a, u32 loc) {
      if (!a.enabled) return;
      trt_gl_attrib_binding b{};
      b.location = loc;
      b.vbo_gl = a.vbo ? a.vbo : 0xFFFFFFFFu;
      b.components = a.comps;
      b.gl_type = a.type;
      b.normalized = (loc == 2 || loc == 3) ? 1 : 0;
      b.enabled = 1;
      b.stride = a.stride ? a.stride : (a.comps * gl_type_bytes(a.type));
      b.offset = (u32)(uintptr_t)a.ptr;
      active_ab.push_back(b);
      if (a.vbo) {
        auto bit = c->share->bufs.find(a.vbo);
        if (bit != c->share->bufs.end()) sync_buf_to_host(a.vbo, bit->second);
      }
    };
    add_ff(c->ff_pos, 0);
    add_ff(c->ff_nrm, 2);
    add_ff(c->ff_col, 3);
    for (int t = 0; t < 2; ++t) add_ff(c->ff_tc[t], 8u + (u32)t);
  } else {
    for (u32 i = 0; i < 16; ++i) {
      const auto& ab = vao->attribs[i];
      if (!ab.enabled) continue;
      trt_gl_attrib_binding copy = ab;
      if (ab.vbo_gl != 0 && ab.vbo_gl != 0xFFFFFFFFu) {
        auto bit = c->share->bufs.find(ab.vbo_gl);
        if (bit != c->share->bufs.end()) sync_buf_to_host(ab.vbo_gl, bit->second);
      } else {
        copy.vbo_gl = 0xFFFFFFFFu;
      }
      active_ab.push_back(copy);
    }
  }

  // Gather client pointers (vbo_gl == 0xFFFFFFFFu) into c->scratch_vb
  bool has_client_arr = false;
  u32 max_vtx = first + count;
  if (indexed && max_vtx < 65536u) max_vtx = std::max(max_vtx, count);
  c->scratch_vb.clear();
  for (auto& ab : active_ab) {
    if (ab.vbo_gl != 0xFFFFFFFFu) continue;
    const u8* ptr = ff ? nullptr : (const u8*)vao->ptrs[ab.location];
    if (ff) {
      if (ab.location == 0) ptr = (const u8*)c->ff_pos.ptr;
      else if (ab.location == 2) ptr = (const u8*)c->ff_nrm.ptr;
      else if (ab.location == 3) ptr = (const u8*)c->ff_col.ptr;
      else if (ab.location == 8) ptr = (const u8*)c->ff_tc[0].ptr;
      else if (ab.location == 9) ptr = (const u8*)c->ff_tc[1].ptr;
    }
    if (!ptr) continue;
    has_client_arr = true;
    u32 bytes = max_vtx * ab.stride;
    if (!bytes) bytes = ab.stride;
    u32 base_off = (u32)((c->scratch_vb.size() + 15u) & ~15u);
    c->scratch_vb.resize(base_off + bytes);
    memcpy(c->scratch_vb.data() + base_off, ptr, bytes);
    ab.offset = base_off;
  }
  if (has_client_arr) {
    inline_vb_ptr = c->scratch_vb.data();
    inline_vb_bytes = (u32)c->scratch_vb.size();
  }

  // Fallback constant row for any disabled attrib slot (packed at end or via default_attribs)
  // Emit a 16-entry constant vertex block at index 0 of scratch_vb? Even better:
  // add missing required VS input locations with a 1-vertex constant entry in scratch_vb!
  for (const auto& iv : prog->vs_res.inputs) {
    if (iv.location < 0 || iv.location >= 16) continue;
    bool present = false;
    for (const auto& ab : active_ab) if (ab.location == (u32)iv.location) { present = true; break; }
    if (!present) {
      u32 base_off = (u32)((c->scratch_vb.size() + 15u) & ~15u);
      c->scratch_vb.resize(base_off + 16u);
      memcpy(c->scratch_vb.data() + base_off, c->cur_attrib[iv.location], 16u);
      trt_gl_attrib_binding db{};
      db.location = (u32)iv.location;
      db.vbo_gl = 0xFFFFFFFFu;
      db.components = 4;
      db.gl_type = GL_FLOAT_V;
      db.enabled = 1;
      db.divisor = 0xFEu; // special marker for gl_backend: constant per-instance step 0
      db.stride = 16;
      db.offset = base_off;
      active_ab.push_back(db);
      inline_vb_ptr = c->scratch_vb.data();
      inline_vb_bytes = (u32)c->scratch_vb.size();
    }
  }

  // Handle indexing & primitive topology conversion
  trt_gl_draw_cmd cmd{};
  cmd.gl_prog = prog_id;
  cmd.indexed = indexed;
  cmd.instance_count = instance_count;
  cmd.base_vertex = base_vertex;
  cmd.inline_vb = inline_vb_ptr;
  cmd.inline_vb_bytes = inline_vb_bytes;
  cmd.attribs = active_ab.empty() ? nullptr : active_ab.data();
  cmd.attrib_count = (u32)active_ab.size();
  cmd.active_fbo = c->cur_draw_fbo;
  if (auto fit = c->fbos.find(c->cur_draw_fbo); fit != c->fbos.end()) {
    cmd.draw_buf_count = fit->second.draw_buf_count;
    memcpy(cmd.draw_bufs, fit->second.draw_bufs, sizeof(cmd.draw_bufs));
  }
  cmd.vs_cb0 = prog->vs_cb0.data();
  cmd.vs_cb0_bytes = (u32)prog->vs_cb0.size();
  cmd.ps_cb0 = prog->ps_cb0.data();
  cmd.ps_cb0_bytes = (u32)prog->ps_cb0.size();
  fill_sampler_and_ubo_state(c, *prog, cmd);
  cmd.rs = c->rs;

  if (!indexed) {
    u32 dprim = TRT_GL_PRIM_TRIANGLES;
    u32 dc = convert_nonindex_prim(mode, first, count, c->scratch_idx, dprim);
    cmd.prim_mode = dprim;
    if (!c->scratch_idx.empty()) {
      cmd.indexed = 1;
      cmd.use_inline_idx = 1;
      cmd.idx_type = GL_UNSIGNED_INT_V;
      cmd.inline_idx = c->scratch_idx.data();
      cmd.inline_idx_bytes = (u32)(c->scratch_idx.size() * 4u);
      cmd.count = (u32)c->scratch_idx.size();
      cmd.first = 0;
    } else {
      cmd.count = dc;
      cmd.first = first;
    }
  } else {
    const u32 ibo_id = vao->ibo;
    const u8* ib_bytes_ptr = nullptr;
    u64 ib_off = 0;
    if (ibo_id) {
      auto bit = c->share->bufs.find(ibo_id);
      if (bit != c->share->bufs.end()) {
        bit->second.kind_hint = TRT_GL_BUF_INDEX;
        sync_buf_to_host(ibo_id, bit->second);
        ib_off = (u64)(uintptr_t)idx_ptr_or_off;
        if (ib_off < bit->second.data.size()) ib_bytes_ptr = bit->second.data.data() + ib_off;
      }
    } else {
      ib_bytes_ptr = (const u8*)idx_ptr_or_off;
    }
    u32 dprim = mode;
    c->scratch_idx.clear();
    if (ib_bytes_ptr) {
      convert_indexed_prim(mode, ib_bytes_ptr, idx_type, count, c->scratch_idx, dprim);
    }
    cmd.prim_mode = dprim;
    if (!c->scratch_idx.empty()) {
      cmd.use_inline_idx = 1;
      cmd.idx_type = GL_UNSIGNED_INT_V;
      cmd.inline_idx = c->scratch_idx.data();
      cmd.inline_idx_bytes = (u32)(c->scratch_idx.size() * 4u);
      cmd.count = (u32)c->scratch_idx.size();
    } else if (ibo_id) {
      cmd.ibo_gl = ibo_id;
      cmd.ibo_offset = ib_off;
      cmd.idx_type = idx_type;
      cmd.count = count;
    } else {
      cmd.use_inline_idx = 1;
      cmd.inline_idx = idx_ptr_or_off;
      cmd.idx_type = idx_type;
      const u32 esz = (idx_type == GL_UNSIGNED_INT_V) ? 4u : 2u;
      cmd.inline_idx_bytes = count * esz;
      cmd.count = count;
    }
  }

  if (g_gl_hooks_set && g_gl_hooks.draw) g_gl_hooks.draw(&cmd, g_gl_hooks.user);
}

// Forward declare WGL/GL functions so wglGetProcAddress can return them
struct gl_proc_entry { const char* name; void* fn; };
extern const gl_proc_entry k_all_gl_procs[];
extern const size_t k_all_gl_proc_count;

// ---- WGL Implementations ---------------------------------------------------
static void* create_wgl_context(void* hdc, void* share_ctx, const int* attrib_list) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  const auto share = find_wgl_context(share_ctx);
  if (share_ctx && share == g_contexts.end()) return nullptr;
  if (g_next_context_handle == 0xc7000000u) return nullptr;
  auto context = std::make_unique<wgl_ctx>();
  context->handle = g_next_context_handle;
  context->hdc = hdc;
  if (attrib_list) {
    context->profile_mask = 0;
    for (size_t i = 0; attrib_list[i] != 0; i += 2) {
      const int name = attrib_list[i];
      const int value = attrib_list[i + 1];
      if (name == 0x2094) context->context_flags = (u32)value;
      else if (name == 0x9126) context->profile_mask = (u32)value;
    }
  }
  auto group = share_ctx ? nullptr : std::make_unique<gl_share_group>();
  context->share = share_ctx ? (*share)->share : group.get();
  init_ctx_defaults(context.get());
  g_contexts.push_back(context.get());
  if (share_ctx) ++context->share->refs;
  else group.release();
  ++g_next_context_handle;
  char msg[180];
  snprintf(msg, sizeof(msg),
           "opengl32: wglCreateContext -> created D3D11-backed GL context profile=%u flags=%u",
           context->profile_mask, context->context_flags);
  opengl_log(msg);
  const auto handle = wgl_context_handle(context.release());
  return handle;
}

void* TRT_GUEST_ABI trt_wglCreateContext(void* hdc) {
  return create_wgl_context(hdc, nullptr, nullptr);
}

void* TRT_GUEST_ABI trt_wglCreateLayerContext(void* hdc, int layer_plane) {
  (void)layer_plane;
  return trt_wglCreateContext(hdc);
}

void* TRT_GUEST_ABI trt_wglCreateContextAttribsARB(void* hdc, void* share_ctx,
                                                   const int* attrib_list) {
  return create_wgl_context(hdc, share_ctx, attrib_list);
}

int TRT_GUEST_ABI trt_wglDeleteContext(void* hglrc) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  const auto it = find_wgl_context(hglrc);
  if (it == g_contexts.end()) return 0;
  wgl_ctx* c = *it;
  if (c->binding && c->binding != &t_wgl) return 0;
  if (c->binding) t_wgl.set(nullptr);
  g_contexts.erase(it);
  if (c->share) {
    if (--c->share->refs == 0) delete c->share;
  }
  delete c;
  return 1;
}

int TRT_GUEST_ABI trt_wglMakeCurrent(void* hdc, void* hglrc) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (!hglrc) {
    t_wgl.set(nullptr);
    return 1;
  }
  const auto it = find_wgl_context(hglrc);
  if (it == g_contexts.end()) return 0;
  wgl_ctx* c = *it;
  if (c->binding && c->binding != &t_wgl) return 0;
  c->hdc = hdc;
  t_wgl.set(c);
  return 1;
}

void* TRT_GUEST_ABI trt_wglGetCurrentContext(void) { return wgl_context_handle(cur_ctx()); }
void* TRT_GUEST_ABI trt_wglGetCurrentDC(void) {
  const auto* c = cur_ctx();
  return c ? c->hdc : nullptr;
}

int TRT_GUEST_ABI trt_wglShareLists(void* ctx1, void* ctx2) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  const auto first = find_wgl_context(ctx1);
  const auto second = find_wgl_context(ctx2);
  if (first == g_contexts.end() || second == g_contexts.end()) return 0;
  wgl_ctx* c1 = *first;
  wgl_ctx* c2 = *second;
  if (c2->share == c1->share) return 1;
  if (c2->share && --c2->share->refs == 0) delete c2->share;
  c2->share = c1->share;
  c1->share->refs++;
  return 1;
}

int TRT_GUEST_ABI trt_wglCopyContext(void* src_h, void* dst_h, u32 mask) {
  (void)mask;  // mask granularity not filtered: the whole context-local
               // state set below is copied (bindings are share-group
               // dependent and are deliberately NOT copied).
  std::lock_guard<std::mutex> lk(g_gl_mu);
  const auto src_it = find_wgl_context(src_h);
  const auto dst_it = find_wgl_context(dst_h);
  if (src_it == g_contexts.end() || dst_it == g_contexts.end()) return 0;
  wgl_ctx* src = *src_it;
  wgl_ctx* dst = *dst_it;
  dst->rs = src->rs;
  memcpy(dst->clear_color, src->clear_color, sizeof(dst->clear_color));
  dst->clear_depth = src->clear_depth;
  dst->clear_stencil = src->clear_stencil;
  memcpy(dst->tex2d_enabled, src->tex2d_enabled, sizeof(dst->tex2d_enabled));
  dst->lighting_en = src->lighting_en;
  dst->alpha_test_en = src->alpha_test_en;
  dst->alpha_func = src->alpha_func;
  dst->alpha_ref = src->alpha_ref;
  dst->fog_en = src->fog_en;
  dst->fog_mode = src->fog_mode;
  dst->fog_density = src->fog_density;
  dst->fog_start = src->fog_start;
  dst->fog_end = src->fog_end;
  memcpy(dst->fog_color, src->fog_color, sizeof(dst->fog_color));
  dst->cur_index = src->cur_index;
  dst->cur_edge_flag = src->cur_edge_flag;
  memcpy(dst->raster_pos, src->raster_pos, sizeof(dst->raster_pos));
  dst->fog_coord = src->fog_coord;
  dst->logic_op = src->logic_op;
  dst->point_size_min = src->point_size_min;
  dst->point_size_max = src->point_size_max;
  dst->point_fade_threshold = src->point_fade_threshold;
  memcpy(dst->point_atten, src->point_atten, sizeof(dst->point_atten));
  memcpy(dst->light_ambient, src->light_ambient, sizeof(dst->light_ambient));
  memcpy(dst->light0_diffuse, src->light0_diffuse, sizeof(dst->light0_diffuse));
  memcpy(dst->light0_pos, src->light0_pos, sizeof(dst->light0_pos));
  memcpy(dst->light0_amb, src->light0_amb, sizeof(dst->light0_amb));
  memcpy(dst->mat_diffuse, src->mat_diffuse, sizeof(dst->mat_diffuse));
  memcpy(dst->mat_ambient, src->mat_ambient, sizeof(dst->mat_ambient));
  memcpy(dst->texgen_mode, src->texgen_mode, sizeof(dst->texgen_mode));
  memcpy(dst->texenv_mode, src->texenv_mode, sizeof(dst->texenv_mode));
  dst->color_material_face = src->color_material_face;
  dst->color_material_mode = src->color_material_mode;
  dst->unpack_row_len = src->unpack_row_len;
  dst->unpack_skip_rows = src->unpack_skip_rows;
  dst->unpack_skip_pixels = src->unpack_skip_pixels;
  dst->unpack_align = src->unpack_align;
  dst->swap_interval = src->swap_interval;
  dst->matrix_mode = src->matrix_mode;
  dst->mv_stack = src->mv_stack;
  dst->proj_stack = src->proj_stack;
  for (int i = 0; i < 8; ++i) dst->tex_stack[i] = src->tex_stack[i];
  memcpy(dst->cur_attrib, src->cur_attrib, sizeof(dst->cur_attrib));
  dst->active_tex_unit = src->active_tex_unit;
  dst->client_active_tex = src->client_active_tex;
  dst->ff_pos = src->ff_pos;
  dst->ff_nrm = src->ff_nrm;
  dst->ff_col = src->ff_col;
  for (int i = 0; i < 8; ++i) dst->ff_tc[i] = src->ff_tc[i];
  return 1;
}
int TRT_GUEST_ABI trt_wglUseFontBitmapsA(void*, u32, u32 count, u32 list_base) {
  // No font rasterizer exists in the bridge, so glyph bitmaps cannot be
  // drawn; the display lists are still created (empty) so glCallLists
  // executes valid lists instead of missing ones.
  if (count == 0) return 0;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return 0;
  for (u32 i = 0; i < count; ++i) {
    c->share->dls[list_base + i].alive = true;
    c->share->dls[list_base + i].ops.clear();
  }
  return 1;
}
int TRT_GUEST_ABI trt_wglUseFontBitmapsW(void* hdc, u32 first, u32 count, u32 list_base) {
  return trt_wglUseFontBitmapsA(hdc, first, count, list_base);
}
int TRT_GUEST_ABI trt_wglSwapLayerBuffers(void* hdc, u32) {
  return trt_wgl_swap_buffers(hdc);
}
// No Wine source: routes directly to Tiramisu's existing trt_wgl_swap_buffers
// present path (matching GDI SwapBuffers -> trt_wgl_swap_buffers).
int TRT_GUEST_ABI trt_wglSwapBuffers(void* hdc) {
  return trt_wgl_swap_buffers(hdc);
}

int TRT_GUEST_ABI trt_wglChoosePixelFormat(void*, const void*) { return 1; }
int TRT_GUEST_ABI trt_wglSetPixelFormat(void* hdc, int fmt, const void*) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  g_pixel_formats[hdc] = fmt ? fmt : 1;
  return 1;
}
int TRT_GUEST_ABI trt_wglGetPixelFormat(void* hdc) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  auto it = g_pixel_formats.find(hdc);
  return (it != g_pixel_formats.end()) ? it->second : 1;
}
int TRT_GUEST_ABI trt_wglDescribePixelFormat(void*, int, u32 bytes, void* ppfd) {
  if (ppfd && bytes >= 40) {
    memset(ppfd, 0, bytes);
    u8* p = (u8*)ppfd;
    *(u16*)(p + 0) = 40;
    *(u16*)(p + 2) = 1;
    *(u32*)(p + 4) = 0x25; // DRAW_TO_WINDOW | SUPPORT_OPENGL | DOUBLEBUFFER
    p[9] = 32; p[10] = 8; p[12] = 8; p[14] = 8; p[16] = 8;
    p[23] = 24; p[24] = 8;
  }
  return 1;
}

const char* TRT_GUEST_ABI trt_wglGetExtensionsStringARB(void*) {
  return "WGL_ARB_extensions_string WGL_EXT_extensions_string "
         "WGL_ARB_pixel_format WGL_ARB_create_context "
         "WGL_ARB_create_context_profile WGL_EXT_swap_control "
         "WGL_EXT_swap_control_tear WGL_ARB_multisample WGL_ARB_framebuffer_sRGB";
}
const char* TRT_GUEST_ABI trt_wglGetExtensionsStringEXT(void) {
  return trt_wglGetExtensionsStringARB(nullptr);
}

int TRT_GUEST_ABI trt_wglChoosePixelFormatARB(void*, const int*, const float*,
                                              u32 max_fmts, int* formats,
                                              u32* num_formats) {
  if (num_formats) *num_formats = 1;
  if (formats && max_fmts > 0) formats[0] = 1;
  return 1;
}

int TRT_GUEST_ABI trt_wglGetPixelFormatAttribivARB(void*, int, int, u32 count,
                                                   const int* attrs, int* vals) {
  if (!attrs || !vals) return 0;
  bool ok = true;  // an unknown attribute fails the whole call (real WGL)
  for (u32 i = 0; i < count; ++i) {
    switch (attrs[i]) {
      case 0x2001: /*DRAW_TO_WINDOW*/ vals[i] = 1; break;
      case 0x2003: /*ACCELERATION*/ vals[i] = 0x2027; break; // FULL
      case 0x2010: /*SUPPORT_OPENGL*/ vals[i] = 1; break;
      case 0x2011: /*DOUBLE_BUFFER*/ vals[i] = 1; break;
      case 0x2013: /*PIXEL_TYPE*/ vals[i] = 0x202B; break; // RGBA
      case 0x2014: /*COLOR_BITS*/ vals[i] = 32; break;
      case 0x2015: case 0x2017: case 0x2019: case 0x201B: vals[i] = 8; break;
      case 0x2022: /*DEPTH_BITS*/ vals[i] = 24; break;
      case 0x2023: /*STENCIL_BITS*/ vals[i] = 8; break;
      case 0x2002: /*DRAW_TO_BITMAP*/ vals[i] = 0; break;
      case 0x2004: /*NEED_PALETTE*/ vals[i] = 0; break;
      case 0x2005: /*NEED_SYSTEM_PALETTE*/ vals[i] = 0; break;
      case 0x2006: /*SWAP_LAYER_BUFFERS*/ vals[i] = 0; break;
      case 0x2007: /*SWAP_METHOD*/ vals[i] = 0x2028; break; // EXCHANGE
      case 0x2008: /*NUMBER_OVERLAYS*/ vals[i] = 0; break;
      case 0x2009: /*NUMBER_UNDERLAYS*/ vals[i] = 0; break;
      case 0x200A: /*TRANSPARENT*/ vals[i] = 0; break;
      case 0x200B: /*TRANSPARENT_VALUE*/ vals[i] = 0; break;
      case 0x200F: /*SUPPORT_GDI*/ vals[i] = 0; break;
      case 0x2012: /*STEREO*/ vals[i] = 0; break;
      case 0x2016: case 0x2018: case 0x201A: case 0x201C: vals[i] = 0; break; // *_SHIFT
      case 0x201D: case 0x201E: case 0x201F: case 0x2020: case 0x2021: vals[i] = 0; break; // ACCUM_*
      case 0x2024: /*AUX_BUFFERS*/ vals[i] = 0; break;
      default: vals[i] = 0; ok = false; break;
    }
  }
  return ok ? 1 : 0;
}

int TRT_GUEST_ABI trt_wglSwapIntervalEXT(int interval) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) c->swap_interval = interval;
  return 1;
}
int TRT_GUEST_ABI trt_wglGetSwapIntervalEXT(void) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  return c ? c->swap_interval : 1;
}

void* TRT_GUEST_ABI trt_wglGetProcAddress(const char* name) {
  return trt_gl_find_proc(name);
}

// ---- GL Core State & Queries -----------------------------------------------
u32 TRT_GUEST_ABI trt_glGetError(void) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return GL_NO_ERROR_V;
  u32 e = c->last_error;
  c->last_error = GL_NO_ERROR_V;
  return e;
}

const u8* TRT_GUEST_ABI trt_glGetString(u32 name) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  switch (name) {
    case GL_VENDOR_V: return (const u8*)"Tiramisu (D3D11 Translation)";
    case GL_RENDERER_V: return (const u8*)"Tiramisu GL-on-D3D11";
    case GL_VERSION_V: return (const u8*)"4.3.0 Tiramisu GLSL->HLSL";
    case GL_SHADING_LANGUAGE_VERSION_V: return (const u8*)"4.30 Tiramisu";
    case GL_EXTENSIONS_V:
      if (g_ext_string_cache.empty()) g_ext_string_cache = build_ext_string();
      return (const u8*)g_ext_string_cache.c_str();
    default: return (const u8*)"";
  }
}

const u8* TRT_GUEST_ABI trt_glGetStringi(u32 name, u32 index) {
  if (name == GL_EXTENSIONS_V) {
    const u32 n = (u32)(sizeof(k_gl_exts) / sizeof(k_gl_exts[0]));
    if (index < n) return (const u8*)k_gl_exts[index];
  }
  return nullptr;
}

static int gl_scalar_integer(wgl_ctx* c, u32 pname) {
  switch (pname) {
    case GL_MAJOR_VERSION_V: return 4;
    case GL_MINOR_VERSION_V: return 3;
    case GL_NUM_EXTENSIONS_V: return (int)(sizeof(k_gl_exts) / sizeof(k_gl_exts[0]));
    case GL_MAX_TEXTURE_SIZE_V: return 16384;
    case GL_MAX_TEXTURE_IMAGE_UNITS_V: return 16;
    case GL_MAX_VERTEX_ATTRIBS_V: return 16;
    case GL_MAX_COLOR_ATTACHMENTS_V:
    case GL_MAX_DRAW_BUFFERS_V: return 8;
    case GL_CURRENT_PROGRAM_V: return c ? (int)c->cur_prog : 0;
    case GL_VERTEX_ARRAY_BINDING_V: return c ? (int)c->cur_vao : 0;
    case GL_ARRAY_BUFFER_BINDING_V: return c ? (int)c->cur_vbo : 0;
    case GL_ELEMENT_ARRAY_BUFFER_BINDING_V:
      return c ? (int)get_cur_vao(c)->ibo : 0;
    case GL_FRAMEBUFFER_BINDING_V: return c ? (int)c->cur_draw_fbo : 0;
    case GL_ACTIVE_TEXTURE_V: return c ? (int)(0x84C0u + c->active_tex_unit) : 0x84C0;
    case GL_TEXTURE_BINDING_2D_V:
      return c ? (int)c->bound_tex_2d[std::min(c->active_tex_unit, 31u)] : 0;
    case 0x8037: return 0; // GL_POLYGON_OFFSET_FILL (boolean; bridge never enables it)
    case 0x821E: return c ? (int)c->context_flags : 0;
    case 0x9126: return c ? (int)c->profile_mask : 0;
    default: return 0;
  }
}

template<typename T> static T gl_query_convert(double value) {
  if constexpr (std::is_same_v<T, u8>) return value != 0;
  if constexpr (std::is_integral_v<T>) {
    if (std::isnan(value)) return 0;
    if (value >= double(std::numeric_limits<T>::max())) return std::numeric_limits<T>::max();
    if (value <= double(std::numeric_limits<T>::lowest())) return std::numeric_limits<T>::lowest();
    return static_cast<T>(std::round(value));
  }
  return static_cast<T>(value);
}

template<typename T> static void gl_query_state(u32 pname, T* data) {
  if (!data) return;
  std::lock_guard<std::mutex> lock(g_gl_mu);
  auto* c = cur_ctx();
  if (c) {
    auto copy = [&](const auto& values) {
      for (size_t i = 0; i < sizeof(values)/sizeof(values[0]); ++i)
        data[i] = gl_query_convert<T>(values[i]);
    };
    switch (pname) {
      case 0x0c40: *data=T(c->legacy.mode); return;
      case 0x0d70: *data=T(c->legacy.names.size()); return;
      case 0x0d37: *data=T(64); return;
      case 0x0d32: *data=T(6); return;
      case 0x0b80: copy(c->legacy.accum); return;
      case 0x0c20: *data=T(c->legacy.index); return;
      case 0x0c21: *data=T(c->legacy.mask); return;
      case 0x0b25: *data=T(c->legacy.pattern); return;
      case 0x0b26: *data=T(c->legacy.repeat); return;
      case 0x0df1: *data=T(c->legacy.feedback_cap); return;
      case 0x0df2: *data=T(c->legacy.type); return;
      case 0x0df4: *data=T(c->legacy.select_cap); return;
      case GL_FOG_COLOR_V: copy(c->fog_color); return;
      case GL_LIGHT_MODEL_AMBIENT_V: copy(c->light_ambient); return;
      case GL_FOG_START_V: *data=gl_query_convert<T>(c->fog_start); return;
      case GL_FOG_END_V: *data=gl_query_convert<T>(c->fog_end); return;
      case GL_FOG_DENSITY_V: *data=gl_query_convert<T>(c->fog_density); return;
      case GL_VIEWPORT_V: copy(c->rs.vp); return;
      case GL_SCISSOR_BOX_V: copy(c->rs.sc); return;
      case 0x0ba6: copy(c->mv_stack.back().m); return; // GL_MODELVIEW_MATRIX
      case 0x0ba7: copy(c->proj_stack.back().m); return; // GL_PROJECTION_MATRIX
      case 0x0b03: copy(c->cur_attrib[8 + std::min(c->active_tex_unit, 7u)]); return; // GL_CURRENT_TEXTURE_COORDS
      case 0x0b07: copy(c->raster_pos); return; // GL_CURRENT_RASTER_POSITION
      case 0x0b08: *data = T(c->raster_valid); return; // GL_CURRENT_RASTER_POSITION_VALID
    }
  }
  *data = gl_query_convert<T>(gl_scalar_integer(c, pname));
}

void TRT_GUEST_ABI trt_glGetIntegerv(u32 pname, int* data) { gl_query_state(pname, data); }
void TRT_GUEST_ABI trt_glGetInteger64v(u32 pname, i64* data) { gl_query_state(pname, data); }
void TRT_GUEST_ABI trt_glGetIntegeri_v(u32 pname, u32 idx, int* data) {
  if (!data) return;
  if (pname == 0x91BE) { // GL_MAX_COMPUTE_WORK_GROUP_COUNT
    data[0] = (idx == 2) ? 65535 : 65535;
    return;
  }
  if (pname == 0x91BF) { data[0] = (idx == 2) ? 64 : 1024; return; }
  trt_glGetIntegerv(pname, data);
}
void TRT_GUEST_ABI trt_glGetBooleanv(u32 pname, u8* data) { gl_query_state(pname, data); }
void TRT_GUEST_ABI trt_glGetFloatv(u32 pname, float* data) { gl_query_state(pname, data); }
void TRT_GUEST_ABI trt_glGetDoublev(u32 pname, double* data) { gl_query_state(pname, data); }

static void set_cap(wgl_ctx* c, u32 cap, bool en) {
  if (cap-0x3000u<6) { c->legacy.plane[cap-0x3000]=en; return; }
  if (cap==0x0b24) { c->legacy.line=en; return; }
  if (cap==0x0b42) { c->legacy.polygon=en; return; }
  switch (cap) {
    case GL_BLEND_V: c->rs.blend_en = en ? 1 : 0; break;
    case GL_DEPTH_TEST_V: c->rs.depth_test = en ? 1 : 0; break;
    case GL_CULL_FACE_V: c->rs.cull_en = en ? 1 : 0; break;
    case GL_SCISSOR_TEST_V: c->rs.scissor_en = en ? 1 : 0; break;
    case GL_STENCIL_TEST_V: c->rs.stencil_en = en ? 1 : 0; break;
    case GL_TEXTURE_2D_V:
      if (c->active_tex_unit < 8u) c->tex2d_enabled[c->active_tex_unit] = en;
      break;
    case GL_LIGHTING_V: c->lighting_en = en; break;
    case GL_ALPHA_TEST_V: c->alpha_test_en = en; break;
    case GL_FOG_V: c->fog_en = en; break;
    case GL_FRAMEBUFFER_SRGB_V: c->rs.srgb_en = en ? 1 : 0; break;
    default: break;
  }
}

void TRT_GUEST_ABI trt_glEnable(u32 cap) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  if (c->recording_list) {
    c->share->dls[c->recording_list].ops.push_back({DL_OP_ENABLE, cap, 0, {}, {}});
    if (!c->recording_exec) return;
  }
  set_cap(c, cap, true);
}
void TRT_GUEST_ABI trt_glDisable(u32 cap) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  if (c->recording_list) {
    c->share->dls[c->recording_list].ops.push_back({DL_OP_DISABLE, cap, 0, {}, {}});
    if (!c->recording_exec) return;
  }
  set_cap(c, cap, false);
}
u8 TRT_GUEST_ABI trt_glIsEnabled(u32 cap) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return 0;
  if (cap-0x3000u<6) return c->legacy.plane[cap-0x3000];
  if (cap==0x0b24) return c->legacy.line;
  if (cap==0x0b42) return c->legacy.polygon;
  switch (cap) {
    case GL_BLEND_V: return c->rs.blend_en;
    case GL_DEPTH_TEST_V: return c->rs.depth_test;
    case GL_CULL_FACE_V: return c->rs.cull_en;
    case GL_SCISSOR_TEST_V: return c->rs.scissor_en;
    case GL_STENCIL_TEST_V: return c->rs.stencil_en;
    case GL_TEXTURE_2D_V: return c->active_tex_unit < 8u ? (c->tex2d_enabled[c->active_tex_unit] ? 1 : 0) : 0;
    case GL_LIGHTING_V: return c->lighting_en ? 1 : 0;
    case GL_ALPHA_TEST_V: return c->alpha_test_en ? 1 : 0;
    case GL_FOG_V: return c->fog_en ? 1 : 0;
    default: return 0;
  }
}

void TRT_GUEST_ABI trt_glViewport(int x, int y, int w, int h) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) {
    c->rs.vp[0] = x; c->rs.vp[1] = y; c->rs.vp[2] = w; c->rs.vp[3] = h;
  }
  if (g_gl_hooks_set && g_gl_hooks.viewport) {
    g_gl_hooks.viewport(x, y, w, h, g_gl_hooks.user);
  }
}
void TRT_GUEST_ABI trt_glScissor(int x, int y, int w, int h) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) {
    c->rs.sc[0] = x; c->rs.sc[1] = y; c->rs.sc[2] = w; c->rs.sc[3] = h;
  }
}
void TRT_GUEST_ABI trt_glDepthRange(double zmin, double zmax) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) {
    c->rs.depth_min = float(std::clamp(zmin, 0., 1.));
    c->rs.depth_max = float(std::clamp(zmax, 0., 1.));
  }
}
void TRT_GUEST_ABI trt_glDepthRangef(float zmin, float zmax) {
  trt_glDepthRange(zmin, zmax);
}
void TRT_GUEST_ABI trt_glClearColor(float r, float g, float b, float a) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) {
    c->clear_color[0] = r; c->clear_color[1] = g;
    c->clear_color[2] = b; c->clear_color[3] = a;
  }
}
void TRT_GUEST_ABI trt_glClearDepth(double d) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) c->clear_depth = (float)d;
}
void TRT_GUEST_ABI trt_glClearDepthf(float d) { trt_glClearDepth(d); }
void TRT_GUEST_ABI trt_glClearStencil(int s) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) c->clear_stencil = s;
}
void TRT_GUEST_ABI trt_glClear(u32 mask) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  sync_active_fbo(c);
  u32 trt_m = 0;
  if (mask & GL_COLOR_BUFFER_BIT_V) trt_m |= 1u;
  if (mask & GL_DEPTH_BUFFER_BIT_V) trt_m |= 2u;
  if (mask & GL_STENCIL_BUFFER_BIT_V) trt_m |= 4u;
  if (trt_m && g_gl_hooks_set && g_gl_hooks.clear) {
    g_gl_hooks.clear(trt_m, c->clear_color, c->clear_depth, c->clear_stencil,
                     g_gl_hooks.user);
  }
}

void TRT_GUEST_ABI trt_glColorMask(u8 r, u8 g, u8 b, u8 a) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) {
    c->rs.color_mask = (r ? 1u : 0u) | (g ? 2u : 0u) | (b ? 4u : 0u) | (a ? 8u : 0u);
  }
}
void TRT_GUEST_ABI trt_glDepthMask(u8 flag) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) c->rs.depth_write = flag ? 1 : 0;
}
void TRT_GUEST_ABI trt_glDepthFunc(u32 func) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) c->rs.depth_func = func;
}
void TRT_GUEST_ABI trt_glCullFace(u32 mode) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) c->rs.cull_face = mode;
}
void TRT_GUEST_ABI trt_glFrontFace(u32 mode) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) c->rs.front_ccw = (mode == GL_CCW_V) ? 1 : 0;
}
void TRT_GUEST_ABI trt_glPolygonMode(u32 face, u32 mode) {
  (void)face;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) c->rs.wireframe = (mode == GL_LINE_V) ? 1 : 0;
}
void TRT_GUEST_ABI trt_glBlendFunc(u32 s, u32 d) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) {
    c->rs.blend_src_rgb = c->rs.blend_src_a = s;
    c->rs.blend_dst_rgb = c->rs.blend_dst_a = d;
  }
}
void TRT_GUEST_ABI trt_glBlendFuncSeparate(u32 sr, u32 dr, u32 sa, u32 da) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) {
    c->rs.blend_src_rgb = sr; c->rs.blend_dst_rgb = dr;
    c->rs.blend_src_a = sa; c->rs.blend_dst_a = da;
  }
}
void TRT_GUEST_ABI trt_glBlendEquation(u32 mode) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) c->rs.blend_eq_rgb = c->rs.blend_eq_a = mode;
}
void TRT_GUEST_ABI trt_glBlendEquationSeparate(u32 mr, u32 ma) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) { c->rs.blend_eq_rgb = mr; c->rs.blend_eq_a = ma; }
}
void TRT_GUEST_ABI trt_glBlendColor(float r, float g, float b, float a) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) {
    c->rs.blend_const[0] = r; c->rs.blend_const[1] = g;
    c->rs.blend_const[2] = b; c->rs.blend_const[3] = a;
  }
}
void TRT_GUEST_ABI trt_glAlphaFunc(u32 func, float ref) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) { c->alpha_func = func; c->alpha_ref = ref; }
}
void TRT_GUEST_ABI trt_glStencilFunc(u32 func, int ref, u32 mask) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) {
    c->rs.stencil_func = func; c->rs.stencil_ref = ref; c->rs.stencil_mask = mask;
  }
}
void TRT_GUEST_ABI trt_glStencilMask(u32 mask) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) c->rs.stencil_wmask = mask;
}
void TRT_GUEST_ABI trt_glStencilOp(u32 fail, u32 zfail, u32 zpass) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) {
    c->rs.stencil_sfail = fail; c->rs.stencil_dpfail = zfail; c->rs.stencil_dppass = zpass;
  }
}
void TRT_GUEST_ABI trt_glStencilFuncSeparate(u32, u32 func, int ref, u32 mask) {
  trt_glStencilFunc(func, ref, mask);
}
void TRT_GUEST_ABI trt_glStencilOpSeparate(u32, u32 sf, u32 df, u32 dp) {
  trt_glStencilOp(sf, df, dp);
}
void TRT_GUEST_ABI trt_glStencilMaskSeparate(u32, u32 m) { trt_glStencilMask(m); }

void TRT_GUEST_ABI trt_glPixelStorei(u32 pname, int param) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  if (pname == GL_UNPACK_ROW_LENGTH_V) c->unpack_row_len = param;
  else if (pname == GL_UNPACK_SKIP_ROWS_V) c->unpack_skip_rows = param;
  else if (pname == GL_UNPACK_SKIP_PIXELS_V) c->unpack_skip_pixels = param;
  else if (pname == GL_UNPACK_ALIGNMENT_V) c->unpack_align = param;
}
void TRT_GUEST_ABI trt_glPixelStoref(u32 pname, float p) {
  trt_glPixelStorei(pname, (int)p);
}

void TRT_GUEST_ABI trt_glFogf(u32 pname, float p) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  if (pname == GL_FOG_MODE_V) c->fog_mode = (u32)p;
  else if (pname == GL_FOG_DENSITY_V) c->fog_density = p;
  else if (pname == GL_FOG_START_V) c->fog_start = p;
  else if (pname == GL_FOG_END_V) c->fog_end = p;
}
void TRT_GUEST_ABI trt_glFogi(u32 pname, int p) { trt_glFogf(pname, (float)p); }
void TRT_GUEST_ABI trt_glFogfv(u32 pname, const float* params) {
  if (!params) return;
  if (pname == GL_FOG_COLOR_V) {
    std::lock_guard<std::mutex> lk(g_gl_mu);
    if (wgl_ctx* c = cur_ctx()) memcpy(c->fog_color, params, 16);
  } else {
    trt_glFogf(pname, params[0]);
  }
}
void TRT_GUEST_ABI trt_glLightfv(u32 light, u32 pname, const float* params) {
  if (!params || light != GL_LIGHT0_V) return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  if (pname == GL_DIFFUSE_V) memcpy(c->light0_diffuse, params, 16);
  else if (pname == GL_AMBIENT_V) memcpy(c->light0_amb, params, 16);
  else if (pname == GL_POSITION_V) memcpy(c->light0_pos, params, 16);
}
void TRT_GUEST_ABI trt_glLightModelfv(u32 pname, const float* params) {
  if (!params || pname != GL_LIGHT_MODEL_AMBIENT_V) return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) memcpy(c->light_ambient, params, 16);
}
void TRT_GUEST_ABI trt_glMaterialfv(u32, u32 pname, const float* params) {
  if (!params) return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  if (pname == GL_DIFFUSE_V) memcpy(c->mat_diffuse, params, 16);
  else if (pname == GL_AMBIENT_V) memcpy(c->mat_ambient, params, 16);
}
// Integer color vectors use the signed normalized domain. Positions
// and scalar distances retain their numeric values instead.
static void fixed_vector(float* dst,const i32* src,bool color) {
  for (int i=0; i<4; ++i)
    dst[i]=color ? std::max(-1.f,float(src[i]/2147483647.0)) : (float)src[i];
}
static void fixed_error(u32 code) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  set_gl_err(cur_ctx(),code);
}
void TRT_GUEST_ABI trt_glFogiv(u32 key,const i32* v) {
  if (!v) return;
  if (key==GL_FOG_COLOR_V) {
    float color[4]; fixed_vector(color,v,true);
    trt_glFogfv(key,color);
  } else if (key==GL_FOG_DENSITY_V && *v<0) fixed_error(GL_INVALID_VALUE_V);
  else if (key==GL_FOG_START_V || key==GL_FOG_END_V || key==GL_FOG_DENSITY_V ||
           key==GL_FOG_MODE_V) trt_glFogi(key,*v);
  else fixed_error(GL_INVALID_ENUM_V);
}
void TRT_GUEST_ABI trt_glLightModeliv(u32 key,const i32* v) {
  if (!v) return;
  if (key!=GL_LIGHT_MODEL_AMBIENT_V) return fixed_error(GL_INVALID_ENUM_V);
  float color[4]; fixed_vector(color,v,true);
  trt_glLightModelfv(key,color);
}
void TRT_GUEST_ABI trt_glLightiv(u32 light,u32 key,const i32* v) {
  if (!v) return;
  if (light!=GL_LIGHT0_V || (key!=GL_POSITION_V && key!=GL_DIFFUSE_V && key!=GL_AMBIENT_V))
    return fixed_error(GL_INVALID_ENUM_V);
  float vec[4]; fixed_vector(vec,v,key!=GL_POSITION_V);
  trt_glLightfv(light,key,vec);
}
void TRT_GUEST_ABI trt_glMaterialiv(u32 face,u32 key,const i32* v) {
  if (!v) return;
  if ((face!=GL_FRONT_AND_BACK_V && face!=GL_FRONT_V) ||
      (key!=GL_DIFFUSE_V && key!=GL_AMBIENT_V && key!=0x1602))
    return fixed_error(GL_INVALID_ENUM_V);
  float vec[4]; fixed_vector(vec,v,true);
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (auto* c=cur_ctx()) {
    if (key!=GL_DIFFUSE_V) memcpy(c->mat_ambient,vec,16);
    if (key!=GL_AMBIENT_V) memcpy(c->mat_diffuse,vec,16);
  }
}
// Scalar fixed-function variants delegate to the vector forms with a full
// 4-component buffer so the vector paths never read past the value.
void TRT_GUEST_ABI trt_glLightf(u32 light, u32 pname, float param) {
  float v[4] = {param, 0.0f, 0.0f, 1.0f};
  trt_glLightfv(light, pname, v);
}
void TRT_GUEST_ABI trt_glLightModelf(u32 pname, float param) {
  float v[4] = {param, 0.0f, 0.0f, 1.0f};
  trt_glLightModelfv(pname, v);
}
void TRT_GUEST_ABI trt_glLightModeli(u32 pname, int param) {
  trt_glLightModelf(pname, (float)param);
}
void TRT_GUEST_ABI trt_glMaterialf(u32 face, u32 pname, float param) {
  float v[4] = {param, 0.0f, 0.0f, 1.0f};
  trt_glMaterialfv(face, pname, v);
}
void TRT_GUEST_ABI trt_glTexGeni(u32 coord, u32 pname, int param) {
  if (pname != GL_TEXTURE_GEN_MODE_V || coord < GL_S_V || coord > GL_S_V + 3)
    return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  c->texgen_mode[coord - GL_S_V] = param;
}
void TRT_GUEST_ABI trt_glTexGenfv(u32 coord, u32 pname, const float* params) {
  if (params) trt_glTexGeni(coord, pname, (int)params[0]);
}
void TRT_GUEST_ABI trt_glColorMaterial(u32 face, u32 mode) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  c->color_material_face = (int)face;
  c->color_material_mode = (int)mode;
}

void TRT_GUEST_ABI trt_glReadPixels(int x, int y, int w, int h, u32 fmt,
                                    u32 type, void* pixels) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  if (w < 0 || h < 0) { set_gl_err(c, GL_INVALID_VALUE_V); return; }
  if (!w || !h) return;
  // Never write four bytes per pixel into e.g. an RGB caller's three.
  if (!pixels || fmt != GL_RGBA_V || type != GL_UNSIGNED_BYTE_V ||
      (u64)w * h > 16777216 || !g_gl_hooks_set || !g_gl_hooks.read_pixels ||
      !g_gl_hooks.read_pixels(c->cur_read_fbo, x, y, w, h, pixels, g_gl_hooks.user))
    set_gl_err(c, GL_INVALID_OPERATION_V);
}

void TRT_GUEST_ABI trt_glHint(u32, u32) {}
void TRT_GUEST_ABI trt_glFinish(void) {}
void TRT_GUEST_ABI trt_glFlush(void) {}
void TRT_GUEST_ABI trt_glPolygonOffset(float, float) {}
void TRT_GUEST_ABI trt_glLineWidth(float) {}
void TRT_GUEST_ABI trt_glPointSize(float) {}
void TRT_GUEST_ABI trt_glShadeModel(u32) {}
void TRT_GUEST_ABI trt_glReadBuffer(u32 mode) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) c->fbos[c->cur_read_fbo].read_buf = mode;
}
void TRT_GUEST_ABI trt_glDrawBuffer(u32 mode) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) {
    auto& f = c->fbos[c->cur_draw_fbo];
    f.draw_buf_count = 1;
    f.draw_bufs[0] = mode;
  }
}
void TRT_GUEST_ABI trt_glDrawBuffers(int n, const u32* bufs) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) {
    auto& f = c->fbos[c->cur_draw_fbo];
    if (n > 0 && !bufs) { set_gl_err(c, GL_INVALID_VALUE_V); return; }
    f.draw_buf_count = (u32)std::max(0, std::min(8, n));
    for (u32 i = 0; i < f.draw_buf_count; ++i) f.draw_bufs[i] = bufs[i];
  }
}
void TRT_GUEST_ABI trt_glPushAttrib(u32) {}
void TRT_GUEST_ABI trt_glPopAttrib(void) {}
void TRT_GUEST_ABI trt_glPushClientAttrib(u32) {}
void TRT_GUEST_ABI trt_glPopClientAttrib(void) {}

// ---- Matrix Stack ----------------------------------------------------------
void TRT_GUEST_ABI trt_glMatrixMode(u32 mode) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) c->matrix_mode = mode;
}
void TRT_GUEST_ABI trt_glLoadIdentity(void) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  if (c->recording_list) {
    c->share->dls[c->recording_list].ops.push_back({DL_OP_LOAD_IDENTITY, c->matrix_mode, 0, {}, {}});
    if (!c->recording_exec) return;
  }
  active_mat_stack(c).back() = mat4_identity();
}
void TRT_GUEST_ABI trt_glLoadMatrixf(const float* m) {
  if (!m) return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  if (c->recording_list) {
    gl_dl_op op{DL_OP_LOAD_MATRIX, c->matrix_mode, 0, {}, {}};
    memcpy(op.f, m, 64);
    c->share->dls[c->recording_list].ops.push_back(std::move(op));
    if (!c->recording_exec) return;
  }
  memcpy(active_mat_stack(c).back().m, m, 64);
}
void TRT_GUEST_ABI trt_glLoadMatrixd(const double* m) {
  if (!m) return;
  float mf[16];
  for (int i = 0; i < 16; ++i) mf[i] = (float)m[i];
  trt_glLoadMatrixf(mf);
}
void TRT_GUEST_ABI trt_glMultMatrixf(const float* m) {
  if (!m) return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  if (c->recording_list) {
    gl_dl_op op{DL_OP_MULT_MATRIX, c->matrix_mode, 0, {}, {}};
    memcpy(op.f, m, 64);
    c->share->dls[c->recording_list].ops.push_back(std::move(op));
    if (!c->recording_exec) return;
  }
  gl_mat4 rhs;
  memcpy(rhs.m, m, 64);
  auto& st = active_mat_stack(c);
  st.back() = mat4_mul(st.back(), rhs);
}
void TRT_GUEST_ABI trt_glMultMatrixd(const double* m) {
  if (!m) return;
  float mf[16];
  for (int i = 0; i < 16; ++i) mf[i] = (float)m[i];
  trt_glMultMatrixf(mf);
}
void TRT_GUEST_ABI trt_glLoadTransposeMatrixf(const float* m) {
  if (!m) return;
  float t[16];
  for (int r = 0; r < 4; ++r)
    for (int c = 0; c < 4; ++c)
      t[c * 4 + r] = m[r * 4 + c];
  trt_glLoadMatrixf(t);
}
void TRT_GUEST_ABI trt_glLoadTransposeMatrixd(const double* m) {
  if (!m) return;
  float t[16];
  for (int r = 0; r < 4; ++r)
    for (int c = 0; c < 4; ++c)
      t[c * 4 + r] = (float)m[r * 4 + c];
  trt_glLoadMatrixf(t);
}
void TRT_GUEST_ABI trt_glMultTransposeMatrixf(const float* m) {
  if (!m) return;
  float t[16];
  for (int r = 0; r < 4; ++r)
    for (int c = 0; c < 4; ++c)
      t[c * 4 + r] = m[r * 4 + c];
  trt_glMultMatrixf(t);
}
void TRT_GUEST_ABI trt_glMultTransposeMatrixd(const double* m) {
  if (!m) return;
  float t[16];
  for (int r = 0; r < 4; ++r)
    for (int c = 0; c < 4; ++c)
      t[c * 4 + r] = (float)m[r * 4 + c];
  trt_glMultMatrixf(t);
}
void TRT_GUEST_ABI trt_glPushMatrix(void) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  if (c->recording_list) {
    c->share->dls[c->recording_list].ops.push_back({DL_OP_PUSH_MATRIX, c->matrix_mode, 0, {}, {}});
    if (!c->recording_exec) return;
  }
  auto& st = active_mat_stack(c);
  if (st.size() >= 64) { set_gl_err(c, GL_STACK_OVERFLOW_V); return; }
  st.push_back(st.back());
}
void TRT_GUEST_ABI trt_glPopMatrix(void) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  if (c->recording_list) {
    c->share->dls[c->recording_list].ops.push_back({DL_OP_POP_MATRIX, c->matrix_mode, 0, {}, {}});
    if (!c->recording_exec) return;
  }
  auto& st = active_mat_stack(c);
  if (st.size() <= 1) { set_gl_err(c, GL_STACK_UNDERFLOW_V); return; }
  st.pop_back();
}
void TRT_GUEST_ABI trt_glOrtho(double l, double r, double b, double t, double n, double f) {
  if (l == r || b == t || n == f) return;
  gl_mat4 m{};
  m.m[0] = (float)(2.0 / (r - l));
  m.m[5] = (float)(2.0 / (t - b));
  m.m[10] = (float)(-2.0 / (f - n));
  m.m[12] = (float)(-(r + l) / (r - l));
  m.m[13] = (float)(-(t + b) / (t - b));
  m.m[14] = (float)(-(f + n) / (f - n));
  m.m[15] = 1.0f;
  trt_glMultMatrixf(m.m);
}
void TRT_GUEST_ABI trt_glFrustum(double l, double r, double b, double t, double n, double f) {
  if (l == r || b == t || n == f || n <= 0 || f <= 0) return;
  gl_mat4 m{};
  m.m[0] = (float)((2.0 * n) / (r - l));
  m.m[5] = (float)((2.0 * n) / (t - b));
  m.m[8] = (float)((r + l) / (r - l));
  m.m[9] = (float)((t + b) / (t - b));
  m.m[10] = (float)(-(f + n) / (f - n));
  m.m[11] = -1.0f;
  m.m[14] = (float)(-(2.0 * f * n) / (f - n));
  trt_glMultMatrixf(m.m);
}
void TRT_GUEST_ABI trt_glTranslatef(float x, float y, float z) {
  gl_mat4 m = mat4_identity();
  m.m[12] = x; m.m[13] = y; m.m[14] = z;
  trt_glMultMatrixf(m.m);
}
void TRT_GUEST_ABI trt_glTranslated(double x, double y, double z) {
  trt_glTranslatef((float)x, (float)y, (float)z);
}
void TRT_GUEST_ABI trt_glScalef(float x, float y, float z) {
  gl_mat4 m{};
  m.m[0] = x; m.m[5] = y; m.m[10] = z; m.m[15] = 1.0f;
  trt_glMultMatrixf(m.m);
}
void TRT_GUEST_ABI trt_glScaled(double x, double y, double z) {
  trt_glScalef((float)x, (float)y, (float)z);
}
void TRT_GUEST_ABI trt_glRotatef(float angle, float x, float y, float z) {
  float len = sqrtf(x * x + y * y + z * z);
  if (len < 1e-8f) return;
  x /= len; y /= len; z /= len;
  const float rad = angle * 3.14159265358979323846f / 180.0f;
  const float c = cosf(rad), s = sinf(rad), ic = 1.0f - c;
  gl_mat4 m{};
  m.m[0] = x * x * ic + c;     m.m[4] = x * y * ic - z * s; m.m[8] = x * z * ic + y * s;
  m.m[1] = y * x * ic + z * s; m.m[5] = y * y * ic + c;     m.m[9] = y * z * ic - x * s;
  m.m[2] = z * x * ic - y * s; m.m[6] = z * y * ic + x * s; m.m[10] = z * z * ic + c;
  m.m[15] = 1.0f;
  trt_glMultMatrixf(m.m);
}
void TRT_GUEST_ABI trt_glRotated(double a, double x, double y, double z) {
  trt_glRotatef((float)a, (float)x, (float)y, (float)z);
}

// ---- Immediate Mode & Display Lists ----------------------------------------
void TRT_GUEST_ABI trt_glBegin(u32 mode) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  c->in_begin = true;
  c->immed_mode = mode;
  c->immed_verts.clear();
}
void TRT_GUEST_ABI trt_glEnd(void) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c || !c->in_begin) return;
  c->in_begin = false;
  if (c->recording_list) {
    gl_dl_op op;
    op.kind = DL_OP_DRAW_IMMED;
    op.u = c->immed_mode;
    op.verts = c->immed_verts;
    c->share->dls[c->recording_list].ops.push_back(std::move(op));
    if (!c->recording_exec) {
      c->immed_verts.clear();
      return;
    }
  }
  emit_immediate_verts(c, c->immed_mode, c->immed_verts);
  c->immed_verts.clear();
}
static void push_immed_v(float x, float y, float z, float w) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c || !c->in_begin) return;
  gl_ff_vert v{};
  v.pos[0] = x; v.pos[1] = y; v.pos[2] = z; v.pos[3] = w;
  memcpy(v.nrm, c->cur_attrib[2], 12);
  memcpy(v.col, c->cur_attrib[3], 16);
  memcpy(v.tc0, c->cur_attrib[8], 16);
  memcpy(v.tc1, c->cur_attrib[9], 16);
  c->immed_verts.push_back(v);
}
void TRT_GUEST_ABI trt_glVertex2f(float x, float y) { push_immed_v(x, y, 0.0f, 1.0f); }
void TRT_GUEST_ABI trt_glVertex2i(int x, int y) { push_immed_v((float)x, (float)y, 0.0f, 1.0f); }
void TRT_GUEST_ABI trt_glVertex2d(double x, double y) { push_immed_v((float)x, (float)y, 0.0f, 1.0f); }
void TRT_GUEST_ABI trt_glVertex2fv(const float* v) { if (v) push_immed_v(v[0], v[1], 0.0f, 1.0f); }
void TRT_GUEST_ABI trt_glVertex3f(float x, float y, float z) { push_immed_v(x, y, z, 1.0f); }
void TRT_GUEST_ABI trt_glVertex3d(double x, double y, double z) { push_immed_v((float)x, (float)y, (float)z, 1.0f); }
void TRT_GUEST_ABI trt_glVertex3fv(const float* v) { if (v) push_immed_v(v[0], v[1], v[2], 1.0f); }
void TRT_GUEST_ABI trt_glVertex4f(float x, float y, float z, float w) { push_immed_v(x, y, z, w); }
void TRT_GUEST_ABI trt_glVertex2dv(const double* v) { if (v) trt_glVertex2d(v[0], v[1]); }
void TRT_GUEST_ABI trt_glVertex2iv(const i32* v) { if (v) trt_glVertex2i(v[0], v[1]); }
void TRT_GUEST_ABI trt_glVertex2s(i16 x, i16 y) { trt_glVertex2f((float)x, (float)y); }
void TRT_GUEST_ABI trt_glVertex2sv(const i16* v) { if (v) trt_glVertex2s(v[0], v[1]); }
void TRT_GUEST_ABI trt_glVertex3dv(const double* v) { if (v) trt_glVertex3d(v[0], v[1], v[2]); }
void TRT_GUEST_ABI trt_glVertex3i(i32 x, i32 y, i32 z) { trt_glVertex3f((float)x, (float)y, (float)z); }
void TRT_GUEST_ABI trt_glVertex3iv(const i32* v) { if (v) trt_glVertex3i(v[0], v[1], v[2]); }
void TRT_GUEST_ABI trt_glVertex3s(i16 x, i16 y, i16 z) { trt_glVertex3f((float)x, (float)y, (float)z); }
void TRT_GUEST_ABI trt_glVertex3sv(const i16* v) { if (v) trt_glVertex3s(v[0], v[1], v[2]); }
void TRT_GUEST_ABI trt_glVertex4d(double x, double y, double z, double w) { trt_glVertex4f((float)x, (float)y, (float)z, (float)w); }
void TRT_GUEST_ABI trt_glVertex4dv(const double* v) { if (v) trt_glVertex4d(v[0], v[1], v[2], v[3]); }
void TRT_GUEST_ABI trt_glVertex4i(i32 x, i32 y, i32 z, i32 w) { trt_glVertex4f((float)x, (float)y, (float)z, (float)w); }
void TRT_GUEST_ABI trt_glVertex4iv(const i32* v) { if (v) trt_glVertex4i(v[0], v[1], v[2], v[3]); }
void TRT_GUEST_ABI trt_glVertex4s(i16 x, i16 y, i16 z, i16 w) { trt_glVertex4f((float)x, (float)y, (float)z, (float)w); }
void TRT_GUEST_ABI trt_glVertex4sv(const i16* v) { if (v) trt_glVertex4s(v[0], v[1], v[2], v[3]); }
void TRT_GUEST_ABI trt_glVertex4fv(const float* v) { if (v) push_immed_v(v[0], v[1], v[2], v[3]); }
void TRT_GUEST_ABI trt_glRectf(float x1, float y1, float x2, float y2) {
  // A rect draws its own quad through the immediate path. A rect inside
  // glBegin/glEnd is an error in real GL.
  {
    std::lock_guard<std::mutex> lk(g_gl_mu);
    wgl_ctx* c = cur_ctx();
    if (!c) return;
    if (c->in_begin) { set_gl_err(c, GL_INVALID_OPERATION_V); return; }
  }
  trt_glBegin(GL_QUADS_V);
  push_immed_v(x1, y1, 0.0f, 1.0f);
  push_immed_v(x2, y1, 0.0f, 1.0f);
  push_immed_v(x2, y2, 0.0f, 1.0f);
  push_immed_v(x1, y2, 0.0f, 1.0f);
  trt_glEnd();
}
void TRT_GUEST_ABI trt_glRectd(double x1, double y1, double x2, double y2) { trt_glRectf((float)x1, (float)y1, (float)x2, (float)y2); }
void TRT_GUEST_ABI trt_glRectdv(const double* v1, const double* v2) { if (v1 && v2) trt_glRectd(v1[0], v1[1], v2[0], v2[1]); }
void TRT_GUEST_ABI trt_glRectfv(const float* v1, const float* v2) { if (v1 && v2) trt_glRectf(v1[0], v1[1], v2[0], v2[1]); }
void TRT_GUEST_ABI trt_glRecti(i32 x1, i32 y1, i32 x2, i32 y2) { trt_glRectf((float)x1, (float)y1, (float)x2, (float)y2); }
void TRT_GUEST_ABI trt_glRectiv(const i32* v1, const i32* v2) { if (v1 && v2) trt_glRecti(v1[0], v1[1], v2[0], v2[1]); }
void TRT_GUEST_ABI trt_glRects(i16 x1, i16 y1, i16 x2, i16 y2) { trt_glRectf((float)x1, (float)y1, (float)x2, (float)y2); }
void TRT_GUEST_ABI trt_glRectsv(const i16* v1, const i16* v2) { if (v1 && v2) trt_glRects(v1[0], v1[1], v2[0], v2[1]); }
void TRT_GUEST_ABI trt_glNormal3f(float x, float y, float z) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) { c->cur_attrib[2][0] = x; c->cur_attrib[2][1] = y; c->cur_attrib[2][2] = z; }
}
void TRT_GUEST_ABI trt_glNormal3fv(const float* v) { if (v) trt_glNormal3f(v[0], v[1], v[2]); }
void TRT_GUEST_ABI trt_glNormal3b(int8_t x, int8_t y, int8_t z) { trt_glNormal3f(x / 127.0f, y / 127.0f, z / 127.0f); }
void TRT_GUEST_ABI trt_glNormal3bv(const int8_t* v) { if (v) trt_glNormal3b(v[0], v[1], v[2]); }
void TRT_GUEST_ABI trt_glNormal3d(double x, double y, double z) { trt_glNormal3f((float)x, (float)y, (float)z); }
void TRT_GUEST_ABI trt_glNormal3dv(const double* v) { if (v) trt_glNormal3d(v[0], v[1], v[2]); }
void TRT_GUEST_ABI trt_glNormal3i(i32 x, i32 y, i32 z) { trt_glNormal3f((float)(x / 2147483647.0), (float)(y / 2147483647.0), (float)(z / 2147483647.0)); }
void TRT_GUEST_ABI trt_glNormal3iv(const i32* v) { if (v) trt_glNormal3i(v[0], v[1], v[2]); }
void TRT_GUEST_ABI trt_glNormal3s(i16 x, i16 y, i16 z) { trt_glNormal3f(x / 32767.0f, y / 32767.0f, z / 32767.0f); }
void TRT_GUEST_ABI trt_glNormal3sv(const i16* v) { if (v) trt_glNormal3s(v[0], v[1], v[2]); }
void TRT_GUEST_ABI trt_glColor4f(float r, float g, float b, float a) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) {
    c->cur_attrib[3][0] = r; c->cur_attrib[3][1] = g;
    c->cur_attrib[3][2] = b; c->cur_attrib[3][3] = a;
  }
}
void TRT_GUEST_ABI trt_glColor3f(float r, float g, float b) { trt_glColor4f(r, g, b, 1.0f); }
void TRT_GUEST_ABI trt_glColor3fv(const float* v) { if (v) trt_glColor4f(v[0], v[1], v[2], 1.0f); }
void TRT_GUEST_ABI trt_glColor4fv(const float* v) { if (v) trt_glColor4f(v[0], v[1], v[2], v[3]); }
void TRT_GUEST_ABI trt_glColor3ub(u8 r, u8 g, u8 b) {
  trt_glColor4f(r / 255.0f, g / 255.0f, b / 255.0f, 1.0f);
}
void TRT_GUEST_ABI trt_glColor4ub(u8 r, u8 g, u8 b, u8 a) {
  trt_glColor4f(r / 255.0f, g / 255.0f, b / 255.0f, a / 255.0f);
}
void TRT_GUEST_ABI trt_glColor4ubv(const u8* v) { if (v) trt_glColor4ub(v[0], v[1], v[2], v[3]); }
void TRT_GUEST_ABI trt_glColor3ubv(const u8* v) { if (v) trt_glColor3ub(v[0], v[1], v[2]); }
void TRT_GUEST_ABI trt_glColor3b(int8_t r, int8_t g, int8_t b) { trt_glColor4f(r / 127.0f, g / 127.0f, b / 127.0f, 1.0f); }
void TRT_GUEST_ABI trt_glColor3bv(const int8_t* v) { if (v) trt_glColor3b(v[0], v[1], v[2]); }
void TRT_GUEST_ABI trt_glColor3d(double r, double g, double b) { trt_glColor4f((float)r, (float)g, (float)b, 1.0f); }
void TRT_GUEST_ABI trt_glColor3dv(const double* v) { if (v) trt_glColor3d(v[0], v[1], v[2]); }
void TRT_GUEST_ABI trt_glColor3i(i32 r, i32 g, i32 b) { trt_glColor4f((float)(r / 2147483647.0), (float)(g / 2147483647.0), (float)(b / 2147483647.0), 1.0f); }
void TRT_GUEST_ABI trt_glColor3iv(const i32* v) { if (v) trt_glColor3i(v[0], v[1], v[2]); }
void TRT_GUEST_ABI trt_glColor3s(i16 r, i16 g, i16 b) { trt_glColor4f(r / 32767.0f, g / 32767.0f, b / 32767.0f, 1.0f); }
void TRT_GUEST_ABI trt_glColor3sv(const i16* v) { if (v) trt_glColor3s(v[0], v[1], v[2]); }
void TRT_GUEST_ABI trt_glColor3ui(u32 r, u32 g, u32 b) { trt_glColor4f((float)(r / 4294967295.0), (float)(g / 4294967295.0), (float)(b / 4294967295.0), 1.0f); }
void TRT_GUEST_ABI trt_glColor3uiv(const u32* v) { if (v) trt_glColor3ui(v[0], v[1], v[2]); }
void TRT_GUEST_ABI trt_glColor3us(u16 r, u16 g, u16 b) { trt_glColor4f(r / 65535.0f, g / 65535.0f, b / 65535.0f, 1.0f); }
void TRT_GUEST_ABI trt_glColor3usv(const u16* v) { if (v) trt_glColor3us(v[0], v[1], v[2]); }
void TRT_GUEST_ABI trt_glColor4b(int8_t r, int8_t g, int8_t b, int8_t a) { trt_glColor4f(r / 127.0f, g / 127.0f, b / 127.0f, a / 127.0f); }
void TRT_GUEST_ABI trt_glColor4bv(const int8_t* v) { if (v) trt_glColor4b(v[0], v[1], v[2], v[3]); }
void TRT_GUEST_ABI trt_glColor4d(double r, double g, double b, double a) { trt_glColor4f((float)r, (float)g, (float)b, (float)a); }
void TRT_GUEST_ABI trt_glColor4dv(const double* v) { if (v) trt_glColor4d(v[0], v[1], v[2], v[3]); }
void TRT_GUEST_ABI trt_glColor4i(i32 r, i32 g, i32 b, i32 a) { trt_glColor4f((float)(r / 2147483647.0), (float)(g / 2147483647.0), (float)(b / 2147483647.0), (float)(a / 2147483647.0)); }
void TRT_GUEST_ABI trt_glColor4iv(const i32* v) { if (v) trt_glColor4i(v[0], v[1], v[2], v[3]); }
void TRT_GUEST_ABI trt_glColor4s(i16 r, i16 g, i16 b, i16 a) { trt_glColor4f(r / 32767.0f, g / 32767.0f, b / 32767.0f, a / 32767.0f); }
void TRT_GUEST_ABI trt_glColor4sv(const i16* v) { if (v) trt_glColor4s(v[0], v[1], v[2], v[3]); }
void TRT_GUEST_ABI trt_glColor4ui(u32 r, u32 g, u32 b, u32 a) { trt_glColor4f((float)(r / 4294967295.0), (float)(g / 4294967295.0), (float)(b / 4294967295.0), (float)(a / 4294967295.0)); }
void TRT_GUEST_ABI trt_glColor4uiv(const u32* v) { if (v) trt_glColor4ui(v[0], v[1], v[2], v[3]); }
void TRT_GUEST_ABI trt_glColor4us(u16 r, u16 g, u16 b, u16 a) { trt_glColor4f(r / 65535.0f, g / 65535.0f, b / 65535.0f, a / 65535.0f); }
void TRT_GUEST_ABI trt_glColor4usv(const u16* v) { if (v) trt_glColor4us(v[0], v[1], v[2], v[3]); }
void TRT_GUEST_ABI trt_glTexCoord4f(float s, float t, float r, float q) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) {
    c->cur_attrib[8][0] = s; c->cur_attrib[8][1] = t;
    c->cur_attrib[8][2] = r; c->cur_attrib[8][3] = q;
  }
}
void TRT_GUEST_ABI trt_glTexCoord4fv(const float* v) { if (v) trt_glTexCoord4f(v[0], v[1], v[2], v[3]); }
void TRT_GUEST_ABI trt_glTexCoord4d(double s, double t, double r, double q) { trt_glTexCoord4f((float)s, (float)t, (float)r, (float)q); }
void TRT_GUEST_ABI trt_glTexCoord4dv(const double* v) { if (v) trt_glTexCoord4d(v[0], v[1], v[2], v[3]); }
void TRT_GUEST_ABI trt_glTexCoord4i(i32 s, i32 t, i32 r, i32 q) { trt_glTexCoord4f((float)s, (float)t, (float)r, (float)q); }
void TRT_GUEST_ABI trt_glTexCoord4iv(const i32* v) { if (v) trt_glTexCoord4i(v[0], v[1], v[2], v[3]); }
void TRT_GUEST_ABI trt_glTexCoord4s(i16 s, i16 t, i16 r, i16 q) { trt_glTexCoord4f((float)s, (float)t, (float)r, (float)q); }
void TRT_GUEST_ABI trt_glTexCoord4sv(const i16* v) { if (v) trt_glTexCoord4s(v[0], v[1], v[2], v[3]); }
void TRT_GUEST_ABI trt_glTexCoord2f(float s, float t) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) {
    c->cur_attrib[8][0] = s; c->cur_attrib[8][1] = t; c->cur_attrib[8][2] = 0; c->cur_attrib[8][3] = 1;
  }
}
void TRT_GUEST_ABI trt_glTexCoord2d(double s, double t) { trt_glTexCoord2f((float)s, (float)t); }
void TRT_GUEST_ABI trt_glTexCoord2fv(const float* v) { if (v) trt_glTexCoord2f(v[0], v[1]); }
void TRT_GUEST_ABI trt_glTexCoord1f(float s) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) {
    c->cur_attrib[8][0] = s; c->cur_attrib[8][1] = 0; c->cur_attrib[8][2] = 0; c->cur_attrib[8][3] = 1;
  }
}
void TRT_GUEST_ABI trt_glTexCoord1d(double s) { trt_glTexCoord1f((float)s); }
void TRT_GUEST_ABI trt_glTexCoord1dv(const double* v) { if (v) trt_glTexCoord1d(v[0]); }
void TRT_GUEST_ABI trt_glTexCoord1fv(const float* v) { if (v) trt_glTexCoord1f(v[0]); }
void TRT_GUEST_ABI trt_glTexCoord1i(i32 s) { trt_glTexCoord1f((float)s); }
void TRT_GUEST_ABI trt_glTexCoord1iv(const i32* v) { if (v) trt_glTexCoord1i(v[0]); }
void TRT_GUEST_ABI trt_glTexCoord1s(i16 s) { trt_glTexCoord1f((float)s); }
void TRT_GUEST_ABI trt_glTexCoord1sv(const i16* v) { if (v) trt_glTexCoord1s(v[0]); }
void TRT_GUEST_ABI trt_glTexCoord3f(float s, float t, float r) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) {
    c->cur_attrib[8][0] = s; c->cur_attrib[8][1] = t; c->cur_attrib[8][2] = r; c->cur_attrib[8][3] = 1;
  }
}
void TRT_GUEST_ABI trt_glTexCoord3d(double s, double t, double r) { trt_glTexCoord3f((float)s, (float)t, (float)r); }
void TRT_GUEST_ABI trt_glTexCoord3dv(const double* v) { if (v) trt_glTexCoord3d(v[0], v[1], v[2]); }
void TRT_GUEST_ABI trt_glTexCoord3fv(const float* v) { if (v) trt_glTexCoord3f(v[0], v[1], v[2]); }
void TRT_GUEST_ABI trt_glTexCoord3i(i32 s, i32 t, i32 r) { trt_glTexCoord3f((float)s, (float)t, (float)r); }
void TRT_GUEST_ABI trt_glTexCoord3iv(const i32* v) { if (v) trt_glTexCoord3i(v[0], v[1], v[2]); }
void TRT_GUEST_ABI trt_glTexCoord3s(i16 s, i16 t, i16 r) { trt_glTexCoord3f((float)s, (float)t, (float)r); }
void TRT_GUEST_ABI trt_glTexCoord3sv(const i16* v) { if (v) trt_glTexCoord3s(v[0], v[1], v[2]); }
void TRT_GUEST_ABI trt_glTexCoord2dv(const double* v) { if (v) trt_glTexCoord2d(v[0], v[1]); }
void TRT_GUEST_ABI trt_glTexCoord2i(i32 s, i32 t) { trt_glTexCoord2f((float)s, (float)t); }
void TRT_GUEST_ABI trt_glTexCoord2iv(const i32* v) { if (v) trt_glTexCoord2i(v[0], v[1]); }
void TRT_GUEST_ABI trt_glTexCoord2s(i16 s, i16 t) { trt_glTexCoord2f((float)s, (float)t); }
void TRT_GUEST_ABI trt_glTexCoord2sv(const i16* v) { if (v) trt_glTexCoord2s(v[0], v[1]); }
void TRT_GUEST_ABI trt_glMultiTexCoord2f(u32 unit_gl, float s, float t) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) {
    u32 u = (unit_gl >= 0x84C0u) ? std::min(unit_gl - 0x84C0u, 7u) : 0u;
    c->cur_attrib[8u + u][0] = s; c->cur_attrib[8u + u][1] = t;
    c->cur_attrib[8u + u][2] = 0; c->cur_attrib[8u + u][3] = 1;
  }
}
void TRT_GUEST_ABI trt_glMultiTexCoord4f(u32 unit_gl, float s, float t, float r, float q) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) {
    u32 u = (unit_gl >= 0x84C0u) ? std::min(unit_gl - 0x84C0u, 7u) : 0u;
    c->cur_attrib[8u + u][0] = s; c->cur_attrib[8u + u][1] = t;
    c->cur_attrib[8u + u][2] = r; c->cur_attrib[8u + u][3] = q;
  }
}
void TRT_GUEST_ABI trt_glMultiTexCoord4fv(u32 unit_gl, const float* v) {
  if (v) trt_glMultiTexCoord4f(unit_gl, v[0], v[1], v[2], v[3]);
}
void TRT_GUEST_ABI trt_glMultiTexCoord4d(u32 unit_gl, double s, double t, double r, double q) {
  trt_glMultiTexCoord4f(unit_gl, (float)s, (float)t, (float)r, (float)q);
}
void TRT_GUEST_ABI trt_glMultiTexCoord4dv(u32 unit_gl, const double* v) {
  if (v) trt_glMultiTexCoord4d(unit_gl, v[0], v[1], v[2], v[3]);
}
void TRT_GUEST_ABI trt_glMultiTexCoord4i(u32 unit_gl, i32 s, i32 t, i32 r, i32 q) {
  trt_glMultiTexCoord4f(unit_gl, (float)s, (float)t, (float)r, (float)q);
}
void TRT_GUEST_ABI trt_glMultiTexCoord4iv(u32 unit_gl, const i32* v) {
  if (v) trt_glMultiTexCoord4i(unit_gl, v[0], v[1], v[2], v[3]);
}
void TRT_GUEST_ABI trt_glMultiTexCoord4s(u32 unit_gl, i16 s, i16 t, i16 r, i16 q) {
  trt_glMultiTexCoord4f(unit_gl, (float)s, (float)t, (float)r, (float)q);
}
void TRT_GUEST_ABI trt_glMultiTexCoord4sv(u32 unit_gl, const i16* v) {
  if (v) trt_glMultiTexCoord4s(unit_gl, v[0], v[1], v[2], v[3]);
}
void TRT_GUEST_ABI trt_glIndexf(float cidx) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) c->cur_index = cidx;
}
void TRT_GUEST_ABI trt_glIndexfv(const float* v) { if (v) trt_glIndexf(v[0]); }
void TRT_GUEST_ABI trt_glIndexd(double cidx) { trt_glIndexf((float)cidx); }
void TRT_GUEST_ABI trt_glIndexdv(const double* v) { if (v) trt_glIndexd(v[0]); }
void TRT_GUEST_ABI trt_glIndexi(i32 cidx) { trt_glIndexf((float)cidx); }
void TRT_GUEST_ABI trt_glIndexiv(const i32* v) { if (v) trt_glIndexi(v[0]); }
void TRT_GUEST_ABI trt_glIndexs(i16 cidx) { trt_glIndexf((float)cidx); }
void TRT_GUEST_ABI trt_glIndexsv(const i16* v) { if (v) trt_glIndexs(v[0]); }
void TRT_GUEST_ABI trt_glEdgeFlag(u8 flag) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) c->cur_edge_flag = (flag != 0);
}
void TRT_GUEST_ABI trt_glEdgeFlagv(const u8* flag) { if (flag) trt_glEdgeFlag(*flag); }
void TRT_GUEST_ABI trt_glRasterPos4d(double x, double y, double z, double w) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) {
    if (c->in_begin) { set_gl_err(c, GL_INVALID_OPERATION_V); return; }
    const gl_mat4 transform = mat4_mul(c->proj_stack.back(), c->mv_stack.back());
    double clip[4];
    for (int i = 0; i < 4; ++i) {
      clip[i] = transform.m[i] * x + transform.m[4+i] * y +
                transform.m[8+i] * z + transform.m[12+i] * w;
    }
    const double cw = clip[3];
    c->raster_valid = cw > 0 && std::abs(clip[0]) <= cw && std::abs(clip[1]) <= cw &&
                      std::abs(clip[2]) <= cw;
    if (!c->raster_valid) return;
    c->raster_pos[0] = float(c->rs.vp[0] + (clip[0]/cw + 1) * .5 * c->rs.vp[2]);
    c->raster_pos[1] = float(c->rs.vp[1] + (clip[1]/cw + 1) * .5 * c->rs.vp[3]);
    c->raster_pos[2] = float(c->rs.depth_min + (clip[2]/cw + 1) * .5 *
                            (c->rs.depth_max - c->rs.depth_min));
    c->raster_pos[3] = float(cw);
  }
}
void TRT_GUEST_ABI trt_glRasterPos4dv(const double* v) { if (v) trt_glRasterPos4d(v[0], v[1], v[2], v[3]); }
void TRT_GUEST_ABI trt_glRasterPos2d(double x, double y) { trt_glRasterPos4d(x, y, 0.0, 1.0); }
void TRT_GUEST_ABI trt_glRasterPos2dv(const double* v) { if (v) trt_glRasterPos2d(v[0], v[1]); }
void TRT_GUEST_ABI trt_glRasterPos2f(float x, float y) { trt_glRasterPos2d((double)x, (double)y); }
void TRT_GUEST_ABI trt_glRasterPos2fv(const float* v) { if (v) trt_glRasterPos2f(v[0], v[1]); }
void TRT_GUEST_ABI trt_glRasterPos2i(i32 x, i32 y) { trt_glRasterPos2d((double)x, (double)y); }
void TRT_GUEST_ABI trt_glRasterPos2iv(const i32* v) { if (v) trt_glRasterPos2i(v[0], v[1]); }
void TRT_GUEST_ABI trt_glRasterPos2s(i16 x, i16 y) { trt_glRasterPos2d((double)x, (double)y); }
void TRT_GUEST_ABI trt_glRasterPos2sv(const i16* v) { if (v) trt_glRasterPos2s(v[0], v[1]); }
void TRT_GUEST_ABI trt_glRasterPos3d(double x, double y, double z) { trt_glRasterPos4d(x, y, z, 1.0); }
void TRT_GUEST_ABI trt_glRasterPos3dv(const double* v) { if (v) trt_glRasterPos3d(v[0], v[1], v[2]); }
void TRT_GUEST_ABI trt_glRasterPos3f(float x, float y, float z) { trt_glRasterPos3d((double)x, (double)y, (double)z); }
void TRT_GUEST_ABI trt_glRasterPos3fv(const float* v) { if (v) trt_glRasterPos3f(v[0], v[1], v[2]); }
void TRT_GUEST_ABI trt_glRasterPos3i(i32 x, i32 y, i32 z) { trt_glRasterPos3d((double)x, (double)y, (double)z); }
void TRT_GUEST_ABI trt_glRasterPos3iv(const i32* v) { if (v) trt_glRasterPos3i(v[0], v[1], v[2]); }
void TRT_GUEST_ABI trt_glRasterPos3s(i16 x, i16 y, i16 z) { trt_glRasterPos3d((double)x, (double)y, (double)z); }
void TRT_GUEST_ABI trt_glRasterPos3sv(const i16* v) { if (v) trt_glRasterPos3s(v[0], v[1], v[2]); }
void TRT_GUEST_ABI trt_glRasterPos4f(float x, float y, float z, float w) { trt_glRasterPos4d((double)x, (double)y, (double)z, (double)w); }
void TRT_GUEST_ABI trt_glRasterPos4fv(const float* v) { if (v) trt_glRasterPos4f(v[0], v[1], v[2], v[3]); }
void TRT_GUEST_ABI trt_glRasterPos4i(i32 x, i32 y, i32 z, i32 w) { trt_glRasterPos4d((double)x, (double)y, (double)z, (double)w); }
void TRT_GUEST_ABI trt_glRasterPos4iv(const i32* v) { if (v) trt_glRasterPos4i(v[0], v[1], v[2], v[3]); }
void TRT_GUEST_ABI trt_glRasterPos4s(i16 x, i16 y, i16 z, i16 w) { trt_glRasterPos4d((double)x, (double)y, (double)z, (double)w); }
void TRT_GUEST_ABI trt_glRasterPos4sv(const i16* v) { if (v) trt_glRasterPos4s(v[0], v[1], v[2], v[3]); }
void TRT_GUEST_ABI trt_glBitmap(u32, u32, float, float, float xmove, float ymove, const u8*) {
  // Bitmap pixels are not drawn (no bitmap rasterizer); advance raster position per spec.
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) {
    if (!c->raster_valid) return;
    c->raster_pos[0] += xmove;
    c->raster_pos[1] += ymove;
  }
}
void TRT_GUEST_ABI trt_glLogicOp(u32 opcode) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) c->logic_op = opcode;
}
void TRT_GUEST_ABI trt_glFogCoordf(float coord) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) c->fog_coord = coord;
}
void TRT_GUEST_ABI trt_glFogCoordfv(const float* coord) { if (coord) trt_glFogCoordf(coord[0]); }
void TRT_GUEST_ABI trt_glFogCoordd(double coord) { trt_glFogCoordf((float)coord); }
void TRT_GUEST_ABI trt_glFogCoorddv(const double* coord) { if (coord) trt_glFogCoordd(coord[0]); }
void TRT_GUEST_ABI trt_glPointParameterfv(u32 pname, const float* params) {
  if (!params) return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  switch (pname) {
    case GL_POINT_SIZE_MIN_V: c->point_size_min = params[0]; break;
    case GL_POINT_SIZE_MAX_V: c->point_size_max = params[0]; break;
    case GL_POINT_FADE_THRESHOLD_SIZE_V: c->point_fade_threshold = params[0]; break;
    case GL_POINT_DISTANCE_ATTENUATION_V:
      c->point_atten[0] = params[0];
      c->point_atten[1] = params[1];
      c->point_atten[2] = params[2];
      break;
    default: set_gl_err(c, GL_INVALID_ENUM_V); break;
  }
}
void TRT_GUEST_ABI trt_glPointParameterf(u32 pname, float param) {
  trt_glPointParameterfv(pname, &param);
}
void TRT_GUEST_ABI trt_glPointParameteri(u32 pname, i32 param) {
  float f = (float)param;
  trt_glPointParameterfv(pname, &f);
}
void TRT_GUEST_ABI trt_glPointParameteriv(u32 pname, const i32* params) {
  if (!params) return;
  if (pname == GL_POINT_DISTANCE_ATTENUATION_V) {
    float f[3] = {(float)params[0], (float)params[1], (float)params[2]};
    trt_glPointParameterfv(pname, f);
  } else {
    float f = (float)params[0];
    trt_glPointParameterfv(pname, &f);
  }
}

u32 TRT_GUEST_ABI trt_glGenLists(int range) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c || range <= 0) return 0;
  u32 base = c->share->next_dl;
  c->share->next_dl += (u32)range;
  for (int i = 0; i < range; ++i) c->share->dls[base + (u32)i].alive = true;
  return base;
}
void TRT_GUEST_ABI trt_glDeleteLists(u32 list, int range) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  for (int i = 0; i < range; ++i) c->share->dls.erase(list + (u32)i);
}
void TRT_GUEST_ABI trt_glNewList(u32 list, u32 mode) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  c->share->dls[list].alive = true;
  c->share->dls[list].ops.clear();
  c->recording_list = list;
  c->recording_exec = (mode == 0x1301u); // GL_COMPILE_AND_EXECUTE
}
void TRT_GUEST_ABI trt_glEndList(void) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) { c->recording_list = 0; c->recording_exec = false; }
}
void TRT_GUEST_ABI trt_glCallList(u32 list) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  auto it = c->share->dls.find(list);
  if (it == c->share->dls.end() || !it->second.alive) return;
  const std::vector<gl_dl_op> ops = it->second.ops;
  u32 prev_mode = c->matrix_mode;
  for (const auto& op : ops) {
    switch (op.kind) {
      case DL_OP_DRAW_IMMED: emit_immediate_verts(c, op.u, op.verts); break;
      case DL_OP_LOAD_IDENTITY:
        c->matrix_mode = op.u; active_mat_stack(c).back() = mat4_identity(); break;
      case DL_OP_LOAD_MATRIX:
        c->matrix_mode = op.u; memcpy(active_mat_stack(c).back().m, op.f, 64); break;
      case DL_OP_MULT_MATRIX: {
        c->matrix_mode = op.u; gl_mat4 rhs; memcpy(rhs.m, op.f, 64);
        auto& st = active_mat_stack(c); st.back() = mat4_mul(st.back(), rhs);
      } break;
      case DL_OP_PUSH_MATRIX: {
        c->matrix_mode = op.u; auto& st = active_mat_stack(c);
        if (st.size() < 64) st.push_back(st.back());
      } break;
      case DL_OP_POP_MATRIX: {
        c->matrix_mode = op.u; auto& st = active_mat_stack(c);
        if (st.size() > 1) st.pop_back();
      } break;
      case DL_OP_BIND_TEX:
        if (op.u == GL_TEXTURE_2D_V) c->bound_tex_2d[std::min(c->active_tex_unit, 31u)] = op.u2;
        break;
      case DL_OP_ENABLE: set_cap(c, op.u, true); break;
      case DL_OP_DISABLE: set_cap(c, op.u, false); break;
      default: break;
    }
  }
  c->matrix_mode = prev_mode;
}
void TRT_GUEST_ABI trt_glListBase(u32 base) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) c->list_base = base;
}
void TRT_GUEST_ABI trt_glCallLists(int n, u32 type, const void* lists) {
  if (!lists || n <= 0) return;
  wgl_ctx* c = cur_ctx();
  u32 base = c ? c->list_base : 0;
  for (int i = 0; i < n; ++i) {
    u32 id = base;
    if (type == GL_UNSIGNED_BYTE_V) id += ((const u8*)lists)[i];
    else if (type == GL_UNSIGNED_SHORT_V) id += ((const u16*)lists)[i];
    else if (type == GL_UNSIGNED_INT_V) id += ((const u32*)lists)[i];
    else id += ((const u8*)lists)[i];
    trt_glCallList(id);
  }
}
u8 TRT_GUEST_ABI trt_glIsList(u32 list) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  return (c && c->share->dls.count(list)) ? 1 : 0;
}

// ---- Client arrays & draws -------------------------------------------------
void TRT_GUEST_ABI trt_glClientActiveTexture(u32 tex) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) {
    c->client_active_tex = (tex >= 0x84C0u) ? std::min(tex - 0x84C0u, 7u) : 0u;
  }
}
void TRT_GUEST_ABI trt_glEnableClientState(u32 arr) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  if (arr == GL_VERTEX_ARRAY_V) c->ff_pos.enabled = true;
  else if (arr == GL_NORMAL_ARRAY_V) c->ff_nrm.enabled = true;
  else if (arr == GL_COLOR_ARRAY_V) c->ff_col.enabled = true;
  else if (arr == GL_TEXTURE_COORD_ARRAY_V) c->ff_tc[std::min(c->client_active_tex, 7u)].enabled = true;
}
void TRT_GUEST_ABI trt_glDisableClientState(u32 arr) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  if (arr == GL_VERTEX_ARRAY_V) c->ff_pos.enabled = false;
  else if (arr == GL_NORMAL_ARRAY_V) c->ff_nrm.enabled = false;
  else if (arr == GL_COLOR_ARRAY_V) c->ff_col.enabled = false;
  else if (arr == GL_TEXTURE_COORD_ARRAY_V) c->ff_tc[std::min(c->client_active_tex, 7u)].enabled = false;
}
void TRT_GUEST_ABI trt_glVertexPointer(int size, u32 type, int stride, const void* ptr) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) {
    c->ff_pos.comps = (u32)size; c->ff_pos.type = type;
    c->ff_pos.stride = (u32)stride; c->ff_pos.ptr = ptr; c->ff_pos.vbo = c->cur_vbo;
  }
}
void TRT_GUEST_ABI trt_glNormalPointer(u32 type, int stride, const void* ptr) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) {
    c->ff_nrm.comps = 3; c->ff_nrm.type = type;
    c->ff_nrm.stride = (u32)stride; c->ff_nrm.ptr = ptr; c->ff_nrm.vbo = c->cur_vbo;
  }
}
void TRT_GUEST_ABI trt_glColorPointer(int size, u32 type, int stride, const void* ptr) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) {
    c->ff_col.comps = (u32)size; c->ff_col.type = type;
    c->ff_col.stride = (u32)stride; c->ff_col.ptr = ptr; c->ff_col.vbo = c->cur_vbo;
  }
}
void TRT_GUEST_ABI trt_glTexCoordPointer(int size, u32 type, int stride, const void* ptr) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) {
    auto& a = c->ff_tc[std::min(c->client_active_tex, 7u)];
    a.comps = (u32)size; a.type = type; a.stride = (u32)stride;
    a.ptr = ptr; a.vbo = c->cur_vbo;
  }
}

void TRT_GUEST_ABI trt_glDrawArrays(u32 mode, int first, int count) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (c && count > 0) emit_array_draw(c, mode, 0, (u32)count, (u32)std::max(0, first), 0, nullptr, 1, 0);
}
void TRT_GUEST_ABI trt_glDrawArraysInstanced(u32 mode, int first, int count, int inst_count) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (c && count > 0 && inst_count > 0)
    emit_array_draw(c, mode, 0, (u32)count, (u32)std::max(0, first), 0, nullptr, (u32)inst_count, 0);
}
void TRT_GUEST_ABI trt_glDrawElements(u32 mode, int count, u32 type, const void* indices) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (c && count > 0) emit_array_draw(c, mode, 1, (u32)count, 0, type, indices, 1, 0);
}
void TRT_GUEST_ABI trt_glDrawElementsInstanced(u32 mode, int count, u32 type,
                                               const void* indices, int inst) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (c && count > 0 && inst > 0)
    emit_array_draw(c, mode, 1, (u32)count, 0, type, indices, (u32)inst, 0);
}
void TRT_GUEST_ABI trt_glDrawElementsBaseVertex(u32 mode, int count, u32 type,
                                                const void* indices, int basev) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (c && count > 0) emit_array_draw(c, mode, 1, (u32)count, 0, type, indices, 1, basev);
}
void TRT_GUEST_ABI trt_glDrawElementsInstancedBaseVertex(u32 mode, int count, u32 type,
                                                         const void* indices, int inst, int basev) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (c && count > 0 && inst > 0)
    emit_array_draw(c, mode, 1, (u32)count, 0, type, indices, (u32)inst, basev);
}
void TRT_GUEST_ABI trt_glDrawRangeElements(u32 mode, u32, u32, int count, u32 type, const void* idx) {
  trt_glDrawElements(mode, count, type, idx);
}
void TRT_GUEST_ABI trt_glMultiDrawArrays(u32 mode, const int* first, const int* count, int dc) {
  if (dc <= 0) return;
  if (!first || !count) {
    std::lock_guard<std::mutex> lk(g_gl_mu);
    if (wgl_ctx* c = cur_ctx()) set_gl_err(c, GL_INVALID_VALUE_V);
    return;
  }
  for (int i = 0; i < dc; ++i) trt_glDrawArrays(mode, first[i], count[i]);
}
void TRT_GUEST_ABI trt_glMultiDrawElements(u32 mode, const int* count, u32 type,
                                           const void* const* idx, int dc) {
  if (dc <= 0) return;
  if (!count || !idx) {
    std::lock_guard<std::mutex> lk(g_gl_mu);
    if (wgl_ctx* c = cur_ctx()) set_gl_err(c, GL_INVALID_VALUE_V);
    return;
  }
  for (int i = 0; i < dc; ++i) trt_glDrawElements(mode, count[i], type, idx[i]);
}

// ---- Textures & Samplers ---------------------------------------------------
void TRT_GUEST_ABI trt_glActiveTexture(u32 tex) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) {
    c->active_tex_unit = (tex >= 0x84C0u) ? std::min(tex - 0x84C0u, 31u) : 0u;
  }
}
void TRT_GUEST_ABI trt_glGenTextures(int n, u32* textures) {
  if (!textures || n <= 0) return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  for (int i = 0; i < n; ++i) {
    u32 id = c->share->next_tex++;
    c->share->texs[id].alive = true;
    textures[i] = id;
  }
}
void TRT_GUEST_ABI trt_glDeleteTextures(int n, const u32* textures) {
  if (!textures || n <= 0) return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  for (int i = 0; i < n; ++i) {
    u32 id = textures[i];
    if (!id) continue;
    c->share->texs.erase(id);
    if (g_gl_hooks_set && g_gl_hooks.delete_texture) {
      g_gl_hooks.delete_texture(id, g_gl_hooks.user);
    }
  }
}
u8 TRT_GUEST_ABI trt_glIsTexture(u32 t) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  return (c && c->share->texs.count(t)) ? 1 : 0;
}
void TRT_GUEST_ABI trt_glBindTexture(u32 target, u32 texture) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  if (c->recording_list) {
    c->share->dls[c->recording_list].ops.push_back({DL_OP_BIND_TEX, target, texture, {}, {}});
    if (!c->recording_exec) return;
  }
  u32 u = std::min(c->active_tex_unit, 31u);
  if (texture) c->share->texs[texture].alive = true;
  if (target == GL_TEXTURE_CUBE_MAP_V) c->bound_tex_cube[u] = texture;
  else if (target == GL_TEXTURE_3D_V) c->bound_tex_3d[u] = texture;
  else if (target == GL_TEXTURE_2D_ARRAY_V) c->bound_tex_arr[u] = texture;
  else c->bound_tex_2d[u] = texture;
}

static void upload_tex_sub(wgl_ctx* c, u32 tid, u32 target, int level, int layer,
                           u32 internal_fmt, int w, int h, int depth, u32 fmt,
                           u32 type, const void* pixels, bool is_sub, int xoff, int yoff) {
  gl_tex_obj& tx = c->share->texs[tid];
  tx.alive = true;
  if (target >= GL_TEXTURE_CUBE_MAP_POS_X && target <= GL_TEXTURE_CUBE_MAP_NEG_Z) {
    tx.target = TRT_GL_TARGET_CUBE;
    layer = (int)(target - GL_TEXTURE_CUBE_MAP_POS_X);
  } else if (target == GL_TEXTURE_3D_V) {
    tx.target = TRT_GL_TARGET_3D;
  } else if (target == GL_TEXTURE_2D_ARRAY_V) {
    tx.target = TRT_GL_TARGET_2D_ARRAY;
  } else {
    tx.target = TRT_GL_TARGET_2D;
  }
  if (!is_sub && level == 0) {
    tx.fmt = gl_fmt_to_trt(internal_fmt, fmt, type);
    tx.w = (u32)std::max(1, w);
    tx.h = (u32)std::max(1, h);
    tx.depth = (u32)std::max(1, depth);
  }
  const u8* raw_ptr = (const u8*)pixels;
  size_t pbo_avail = SIZE_MAX;
  if (c->cur_pbo_unpack) {
    // With an unpack PBO bound, pixels is a byte offset into that buffer,
    // never a client pointer. An out-of-range offset (or a deleted PBO)
    // used to fall through and dereference the offset as an address.
    raw_ptr = nullptr;
    auto pit = c->share->bufs.find(c->cur_pbo_unpack);
    const uintptr_t off = pixels ? (uintptr_t)pixels : 0u;
    if (pit != c->share->bufs.end() && pit->second.alive &&
        off <= pit->second.data.size()) {
      raw_ptr = pit->second.data.data() + off;
      pbo_avail = pit->second.data.size() - off;
      if (!raw_ptr) pbo_avail = 0;
    } else {
      set_gl_err(c, GL_INVALID_OPERATION_V);
      return;
    }
  }
  if (w <= 0 || h <= 0) return;

  c->scratch_tex.clear();
  const void* upload_ptr = nullptr;
  u32 upload_bytes = 0;
  if (raw_ptr && pbo_avail != SIZE_MAX) {
    // Make sure the unpack PBO holds every byte the upload will read.
    u64 need = 0;
    const bool compressed = tx.fmt == TRT_GL_TEX_BC1 || tx.fmt == TRT_GL_TEX_BC2 ||
                            tx.fmt == TRT_GL_TEX_BC3;
    if (compressed) {
      const u64 bx = (u64)((w + 3) / 4), by = (u64)((h + 3) / 4);
      need = bx * by * (tx.fmt == TRT_GL_TEX_BC1 ? 8u : 16u);
    } else if (tx.fmt == TRT_GL_TEX_RGBA16F) {
      need = (u64)w * (u64)h * 8u;
    } else if (tx.fmt == TRT_GL_TEX_RGBA32F) {
      need = (u64)w * (u64)h * 16u;
    } else if (tx.fmt == TRT_GL_TEX_R32F || tx.fmt == TRT_GL_TEX_D24S8) {
      need = (u64)w * (u64)h * 4u;
    } else {
      u32 comps = 4;
      switch (fmt) {
        case GL_RED_V: case GL_LUMINANCE_V: comps = 1; break;
        case GL_RG_V: case GL_LUMINANCE_ALPHA_V: comps = 2; break;
        case GL_RGB_V: case GL_BGR_V: comps = 3; break;
        default: comps = 4; break;
      }
      u64 elem = comps;
      if (type == GL_UNSIGNED_SHORT_5_6_5_V || type == GL_UNSIGNED_SHORT_4_4_4_4_V ||
          type == GL_UNSIGNED_SHORT_5_5_5_1_V) elem = 2;
      else if (type == GL_FLOAT_V) elem = (u64)comps * 4u;
      else if (type == GL_UNSIGNED_SHORT_V) elem = (u64)comps * 2u;
      const u64 rpx = c->unpack_row_len > 0 ? (u64)c->unpack_row_len : (u64)w;
      const u64 a = c->unpack_align > 1 ? (u64)c->unpack_align : 1u;
      const u64 pitch = ((rpx * elem + a - 1u) / a) * a;
      const u64 skip_r = c->unpack_skip_rows > 0 ? (u64)c->unpack_skip_rows : 0u;
      const u64 skip_p = c->unpack_skip_pixels > 0 ? (u64)c->unpack_skip_pixels : 0u;
      need = (skip_r + (u64)h - 1u) * pitch + (skip_p + (u64)w) * elem;
    }
    if (need > (u64)pbo_avail) {
      set_gl_err(c, GL_INVALID_OPERATION_V);
      return;
    }
  }
  if (raw_ptr) {
    if (tx.fmt == TRT_GL_TEX_BC1 || tx.fmt == TRT_GL_TEX_BC2 || tx.fmt == TRT_GL_TEX_BC3) {
      u32 bx = (u32)((w + 3) / 4), by = (u32)((h + 3) / 4);
      u32 bsz = (tx.fmt == TRT_GL_TEX_BC1) ? 8u : 16u;
      upload_bytes = bx * by * bsz;
      upload_ptr = raw_ptr;
    } else if (tx.fmt == TRT_GL_TEX_RGBA16F) {
      upload_bytes = (u32)w * (u32)h * 8u;
      upload_ptr = raw_ptr;
    } else if (tx.fmt == TRT_GL_TEX_RGBA32F) {
      upload_bytes = (u32)w * (u32)h * 16u;
      upload_ptr = raw_ptr;
    } else if (tx.fmt == TRT_GL_TEX_R32F || tx.fmt == TRT_GL_TEX_D24S8) {
      upload_bytes = (u32)w * (u32)h * 4u;
      upload_ptr = raw_ptr;
    } else {
      convert_pixels_to_tex8(raw_ptr, w, h, fmt, type, c->unpack_row_len,
                             c->unpack_skip_rows, c->unpack_skip_pixels,
                             c->unpack_align, tx.fmt == TRT_GL_TEX_BGRA8,
                             c->scratch_tex);
      if (is_sub && level == 0 && !tx.level0_rgba.empty() && tx.w > 0 && tx.h > 0) {
        for (int yy = 0; yy < h; ++yy) {
          int dy = yoff + yy;
          if (dy < 0 || dy >= (int)tx.h) continue;
          for (int xx = 0; xx < w; ++xx) {
            int dx = xoff + xx;
            if (dx < 0 || dx >= (int)tx.w) continue;
            memcpy(&tx.level0_rgba[((size_t)dy * tx.w + (size_t)dx) * 4u],
                   &c->scratch_tex[((size_t)yy * (size_t)w + (size_t)xx) * 4u], 4u);
          }
        }
        upload_ptr = tx.level0_rgba.data();
        upload_bytes = (u32)tx.level0_rgba.size();
      } else {
        if (!is_sub && level == 0) tx.level0_rgba = c->scratch_tex;
        upload_ptr = c->scratch_tex.data();
        upload_bytes = (u32)c->scratch_tex.size();
      }
    }
  }
  tx.version++;
  trt_gl_tex_desc desc{};
  desc.target = tx.target; desc.fmt = tx.fmt;
  desc.w = tx.w; desc.h = tx.h; desc.depth = tx.depth;
  desc.mip_count = tx.mip_levels;
  desc.min_filter = tx.min_filter; desc.mag_filter = tx.mag_filter;
  desc.wrap_s = tx.wrap_s; desc.wrap_t = tx.wrap_t; desc.wrap_r = tx.wrap_r;
  desc.compare_mode = tx.compare_mode;
  if (g_gl_hooks_set && g_gl_hooks.sync_texture) {
    g_gl_hooks.sync_texture(tid, &desc, upload_ptr, upload_bytes,
                            (u32)std::max(0, level), (u32)std::max(0, layer),
                            tx.version, g_gl_hooks.user);
  }
}

void TRT_GUEST_ABI trt_glTexImage2D(u32 target, int level, int internalfmt,
                                    int w, int h, int border, u32 fmt,
                                    u32 type, const void* pixels) {
  (void)border;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  u32 tid = bound_tex_for_target(c, target, c->active_tex_unit);
  if (!tid) return;
  upload_tex_sub(c, tid, target, level, 0, (u32)internalfmt, w, h, 1, fmt, type,
                 pixels, false, 0, 0);
}
void TRT_GUEST_ABI trt_glTexSubImage2D(u32 target, int level, int xoff, int yoff,
                                       int w, int h, u32 fmt, u32 type,
                                       const void* pixels) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  u32 tid = bound_tex_for_target(c, target, c->active_tex_unit);
  if (!tid) return;
  upload_tex_sub(c, tid, target, level, 0, GL_RGBA8_V, w, h, 1, fmt, type,
                 pixels, true, xoff, yoff);
}
void TRT_GUEST_ABI trt_glTexSubImage1D(u32 target, int level, int xoff, int w,
                                       u32 fmt, u32 type, const void* pixels) {
  trt_glTexSubImage2D(target, level, xoff, 0, w, 1, fmt, type, pixels);
}
void TRT_GUEST_ABI trt_glTexImage1D(u32 target, int level, int internalfmt,
                                    int w, int border, u32 fmt, u32 type,
                                    const void* pixels) {
  (void)target;
  trt_glTexImage2D(GL_TEXTURE_2D_V, level, internalfmt, w, 1, border, fmt, type, pixels);
}
void TRT_GUEST_ABI trt_glTexStorage2D(u32 target, int levels, u32 internalfmt,
                                      int w, int h) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  u32 tid = bound_tex_for_target(c, target, c->active_tex_unit);
  if (!tid) return;
  c->share->texs[tid].mip_levels = (u32)std::max(1, levels);
  upload_tex_sub(c, tid, target, 0, 0, internalfmt, w, h, 1, GL_RGBA_V,
                 GL_UNSIGNED_BYTE_V, nullptr, false, 0, 0);
}
void TRT_GUEST_ABI trt_glCompressedTexImage2D(u32 target, int level, u32 internalfmt,
                                              int w, int h, int, int img_size,
                                              const void* data) {
  (void)img_size;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  u32 tid = bound_tex_for_target(c, target, c->active_tex_unit);
  if (!tid) return;
  upload_tex_sub(c, tid, target, level, 0, internalfmt, w, h, 1, GL_RGBA_V,
                 GL_UNSIGNED_BYTE_V, data, false, 0, 0);
}
void TRT_GUEST_ABI trt_glGenerateMipmap(u32 target) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  u32 tid = bound_tex_for_target(c, target, c->active_tex_unit);
  if (tid && g_gl_hooks_set && g_gl_hooks.gen_mipmaps) {
    g_gl_hooks.gen_mipmaps(tid, g_gl_hooks.user);
  }
}
static bool texture_parameter_target(u32 target) {
  return target == GL_TEXTURE_1D_V || target == GL_TEXTURE_2D_V ||
         target == GL_TEXTURE_3D_V || target == GL_TEXTURE_CUBE_MAP_V ||
         target == GL_TEXTURE_2D_ARRAY_V;
}

static u32 gl_tex_obj::* texture_parameter_member(u32 pname) {
  switch (pname) {
    case GL_TEXTURE_MIN_FILTER_V: return &gl_tex_obj::min_filter;
    case GL_TEXTURE_MAG_FILTER_V: return &gl_tex_obj::mag_filter;
    case GL_TEXTURE_WRAP_S_V: return &gl_tex_obj::wrap_s;
    case GL_TEXTURE_WRAP_T_V: return &gl_tex_obj::wrap_t;
    case GL_TEXTURE_WRAP_R_V: return &gl_tex_obj::wrap_r;
    case GL_TEXTURE_COMPARE_MODE_V: return &gl_tex_obj::compare_mode;
    default: return nullptr;
  }
}

void TRT_GUEST_ABI trt_glTexParameteri(u32 target, u32 pname, int param) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  u32 tid = bound_tex_for_target(c, target, c->active_tex_unit);
  auto member = texture_parameter_member(pname);
  if (!member) return;
  if (tid) {
    auto tex = c->share->texs.find(tid);
    if (tex != c->share->texs.end()) {
      tex->second.*member = (u32)param;
      return;
    }
  }
  if (texture_parameter_target(target))
    c->default_textures[target].*member = (u32)param;
}
void TRT_GUEST_ABI trt_glTexParameterf(u32 t, u32 p, float v) { trt_glTexParameteri(t, p, (int)v); }
void TRT_GUEST_ABI trt_glTexParameteriv(u32 t, u32 p, const int* v) { if (v) trt_glTexParameteri(t, p, *v); }
void TRT_GUEST_ABI trt_glTexParameterfv(u32 t, u32 p, const float* v) { if (v) trt_glTexParameteri(t, p, (int)*v); }
void TRT_GUEST_ABI trt_glTexEnvi(u32 target, u32 pname, int param) {
  if (target != GL_TEXTURE_ENV_V || pname != GL_TEXTURE_ENV_MODE_V) return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  c->texenv_mode[std::min(c->active_tex_unit, 7u)] = param;
}
void TRT_GUEST_ABI trt_glTexEnviv(u32 target,u32 key,const i32* v) {
  if (!v) return;
  if (target!=GL_TEXTURE_ENV_V || key!=GL_TEXTURE_ENV_MODE_V) return fixed_error(GL_INVALID_ENUM_V);
  trt_glTexEnvi(target,key,*v);
}
void TRT_GUEST_ABI trt_glTexGeniv(u32 coord,u32 key,const i32* v) {
  if (!v) return;
  if (key!=GL_TEXTURE_GEN_MODE_V || coord<GL_S_V || coord>GL_S_V+3) return fixed_error(GL_INVALID_ENUM_V);
  trt_glTexGeni(coord,key,*v);
}
void TRT_GUEST_ABI trt_glTexEnvf(u32 target, u32 pname, float param) {
  trt_glTexEnvi(target, pname, (int)param);
}
void TRT_GUEST_ABI trt_glTexEnvfv(u32 target, u32 pname, const float* params) {
  if (params) trt_glTexEnvi(target, pname, (int)params[0]);
}
void TRT_GUEST_ABI trt_glGetTexParameteriv(u32 target, u32 pname, int* params) {
  if (!params) return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  if (c->in_begin) {
    set_gl_err(c, GL_INVALID_OPERATION_V);
    return;
  }
  auto member = texture_parameter_member(pname);
  if (!texture_parameter_target(target) || !member) {
    set_gl_err(c, GL_INVALID_ENUM_V);
    return;
  }
  const int value = [&]() {
    u32 tid = bound_tex_for_target(c, target, c->active_tex_unit);
    auto tex = c->share->texs.find(tid);
    if (tex != c->share->texs.end()) return (int)(tex->second.*member);
    auto defaults = c->default_textures.find(target);
    if (defaults != c->default_textures.end()) return (int)(defaults->second.*member);
    return (int)(gl_tex_obj{}.*member);
  }();
  memcpy(params, &value, sizeof(value));
}
void TRT_GUEST_ABI trt_glGetTexLevelParameteriv(u32 target, int, u32 pname, int* params) {
  if (!params) return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  u32 tid = c ? bound_tex_for_target(c, target, c->active_tex_unit) : 0;
  if (!tid) { *params = 0; return; }
  const auto& tx = c->share->texs[tid];
  if (pname == 0x1000) *params = (int)tx.w;
  else if (pname == 0x1001) *params = (int)tx.h;
  else *params = 0;
}
void TRT_GUEST_ABI trt_glGetTexParameterfv(u32 target, u32 pname, float* params) {
  if (!params) return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  if (c->in_begin) {
    set_gl_err(c, GL_INVALID_OPERATION_V);
    return;
  }
  auto member = texture_parameter_member(pname);
  if (!texture_parameter_target(target) || !member) {
    set_gl_err(c, GL_INVALID_ENUM_V);
    return;
  }
  const float value = [&]() {
    u32 tid = bound_tex_for_target(c, target, c->active_tex_unit);
    auto tex = c->share->texs.find(tid);
    if (tex != c->share->texs.end()) return (float)(int)(tex->second.*member);
    auto defaults = c->default_textures.find(target);
    if (defaults != c->default_textures.end()) return (float)(int)(defaults->second.*member);
    return (float)(int)(gl_tex_obj{}.*member);
  }();
  memcpy(params, &value, sizeof(value));
}
void TRT_GUEST_ABI trt_glGetTexLevelParameterfv(u32 target, int, u32 pname, float* params) {
  if (!params) return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  u32 tid = c ? bound_tex_for_target(c, target, c->active_tex_unit) : 0;
  if (!tid) { *params = 0.0f; return; }
  const auto& tx = c->share->texs[tid];
  if (pname == 0x1000) *params = (float)tx.w;
  else if (pname == 0x1001) *params = (float)tx.h;
  else *params = 0.0f;
}
u32 TRT_GUEST_ABI trt_glAreTexturesResident(u32 n, const u32* textures, u8* residences) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  auto* c=cur_ctx();
  if (!c) return 0;
  if (c->in_begin) { set_gl_err(c,GL_INVALID_OPERATION_V); return 0; }
  if ((i32)n<0 || (n && (!textures || !residences))) {
    set_gl_err(c,GL_INVALID_VALUE_V); return 0;
  }
  // Software residency does not evict names. OpenGL leaves the output
  // array unchanged when all textures are resident or the query errors.
  for (u32 i=0;i<n;++i)
    if (!textures[i] || !c->share->texs.count(textures[i])) {
      set_gl_err(c,GL_INVALID_VALUE_V);
      return 0;
    }
  return 1;
}
void TRT_GUEST_ABI trt_glPrioritizeTextures(u32 n, const u32* textures, const float* priorities) {
  if (!textures || !priorities) return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  for (u32 i = 0; i < n; ++i) {
    auto it = c->share->texs.find(textures[i]);
    if (it != c->share->texs.end()) {
      float p = priorities[i];
      if (p < 0.0f) p = 0.0f;
      if (p > 1.0f) p = 1.0f;
      it->second.priority = p;
    }
  }
}
void TRT_GUEST_ABI trt_glCopyTexImage2D(u32, int, u32, int, int, int, int, int) {}
void TRT_GUEST_ABI trt_glCopyTexSubImage2D(u32, int, int, int, int, int, int, int) {}
void TRT_GUEST_ABI trt_glGetTexImage(u32 target, int, u32, u32, void* out) {
  if (!out) return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  u32 tid = c ? bound_tex_for_target(c, target, c->active_tex_unit) : 0;
  if (tid && !c->share->texs[tid].level0_rgba.empty()) {
    const auto& src = c->share->texs[tid].level0_rgba;
    memcpy(out, src.data(), src.size());
  }
}

void TRT_GUEST_ABI trt_glGenSamplers(int n, u32* s) {
  if (!s || n <= 0) return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  for (int i = 0; i < n; ++i) {
    u32 id = c->share->next_samp++;
    c->share->samps[id].alive = true;
    s[i] = id;
  }
}
void TRT_GUEST_ABI trt_glDeleteSamplers(int n, const u32* s) {
  if (!s) return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  for (int i = 0; i < n; ++i) c->share->samps.erase(s[i]);
}
void TRT_GUEST_ABI trt_glBindSampler(u32 unit, u32 sampler) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) c->bound_samplers[std::min(unit, 31u)] = sampler;
}
template<typename T>
static void gl_sampler_parameter(u32 sid, u32 pname, const T* params, bool vector) {
  if (!params) return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  auto it = c->share->samps.find(sid);
  if (sid == 0 || it == c->share->samps.end() || !it->second.alive) {
    set_gl_err(c, GL_INVALID_OPERATION_V);
    return;
  }
  auto& s = it->second;
  const int count = pname == GL_TEXTURE_BORDER_COLOR_V ? 4 : 1;
  if (!vector && count != 1) {
    set_gl_err(c, GL_INVALID_ENUM_V);
    return;
  }
  for (int i = 0; i < count; ++i) {
    const double value = (double)params[i];
    bool valid = true;
    switch (pname) {
      case GL_TEXTURE_MIN_FILTER_V: s.min_filter = (u32)(i64)value; break;
      case GL_TEXTURE_MAG_FILTER_V: s.mag_filter = (u32)(i64)value; break;
      case GL_TEXTURE_WRAP_S_V: s.wrap_s = (u32)(i64)value; break;
      case GL_TEXTURE_WRAP_T_V: s.wrap_t = (u32)(i64)value; break;
      case GL_TEXTURE_WRAP_R_V: s.wrap_r = (u32)(i64)value; break;
      case GL_TEXTURE_COMPARE_MODE_V: s.compare_mode = (u32)(i64)value; break;
      case GL_TEXTURE_COMPARE_FUNC_V: s.compare_func = (u32)(i64)value; break;
      case GL_TEXTURE_MIN_LOD_V: s.min_lod = (float)value; break;
      case GL_TEXTURE_MAX_LOD_V: s.max_lod = (float)value; break;
      case GL_TEXTURE_LOD_BIAS_V: s.lod_bias = (float)value; break;
      case GL_TEXTURE_BORDER_COLOR_V: s.border_color[i] = (float)value; break;
      default: valid = false; break;
    }
    if (!valid) {
      set_gl_err(c, GL_INVALID_ENUM_V);
      return;
    }
  }
}

template<typename T>
static void gl_get_sampler_parameter(u32 sid, u32 pname, T* params) {
  if (!params) return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  auto it = c->share->samps.find(sid);
  if (sid == 0 || it == c->share->samps.end() || !it->second.alive) {
    set_gl_err(c, GL_INVALID_OPERATION_V);
    return;
  }
  const auto& s = it->second;
  if (pname == GL_TEXTURE_BORDER_COLOR_V) {
    for (int i = 0; i < 4; ++i) params[i] = gl_query_convert<T>(s.border_color[i]);
    return;
  }
  double value = 0;
  switch (pname) {
    case GL_TEXTURE_MIN_FILTER_V: value = s.min_filter; break;
    case GL_TEXTURE_MAG_FILTER_V: value = s.mag_filter; break;
    case GL_TEXTURE_WRAP_S_V: value = s.wrap_s; break;
    case GL_TEXTURE_WRAP_T_V: value = s.wrap_t; break;
    case GL_TEXTURE_WRAP_R_V: value = s.wrap_r; break;
    case GL_TEXTURE_COMPARE_MODE_V: value = s.compare_mode; break;
    case GL_TEXTURE_COMPARE_FUNC_V: value = s.compare_func; break;
    case GL_TEXTURE_MIN_LOD_V: value = s.min_lod; break;
    case GL_TEXTURE_MAX_LOD_V: value = s.max_lod; break;
    case GL_TEXTURE_LOD_BIAS_V: value = s.lod_bias; break;
    default:
      set_gl_err(c, GL_INVALID_ENUM_V);
      return;
  }
  params[0] = gl_query_convert<T>(value);
}

u8 TRT_GUEST_ABI trt_glIsSampler(u32 sid) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c || sid == 0) return 0;
  auto it = c->share->samps.find(sid);
  return it != c->share->samps.end() && it->second.alive ? 1 : 0;
}
void TRT_GUEST_ABI trt_glSamplerParameteri(u32 sid, u32 pname, int param) {
  gl_sampler_parameter(sid, pname, &param, false);
}
void TRT_GUEST_ABI trt_glSamplerParameterf(u32 sid, u32 pname, float param) {
  gl_sampler_parameter(sid, pname, &param, false);
}
void TRT_GUEST_ABI trt_glSamplerParameteriv(u32 sid, u32 pname, const int* params) {
  gl_sampler_parameter(sid, pname, params, true);
}
void TRT_GUEST_ABI trt_glSamplerParameterfv(u32 sid, u32 pname, const float* params) {
  gl_sampler_parameter(sid, pname, params, true);
}
void TRT_GUEST_ABI trt_glSamplerParameterIiv(u32 sid, u32 pname, const int* params) {
  gl_sampler_parameter(sid, pname, params, true);
}
void TRT_GUEST_ABI trt_glSamplerParameterIuiv(u32 sid, u32 pname, const u32* params) {
  gl_sampler_parameter(sid, pname, params, true);
}
void TRT_GUEST_ABI trt_glGetSamplerParameteriv(u32 sid, u32 pname, int* params) {
  gl_get_sampler_parameter(sid, pname, params);
}
void TRT_GUEST_ABI trt_glGetSamplerParameterfv(u32 sid, u32 pname, float* params) {
  gl_get_sampler_parameter(sid, pname, params);
}
void TRT_GUEST_ABI trt_glGetSamplerParameterIiv(u32 sid, u32 pname, int* params) {
  gl_get_sampler_parameter(sid, pname, params);
}
void TRT_GUEST_ABI trt_glGetSamplerParameterIuiv(u32 sid, u32 pname, u32* params) {
  gl_get_sampler_parameter(sid, pname, params);
}

// ---- Buffers & VAOs --------------------------------------------------------
void TRT_GUEST_ABI trt_glGenBuffers(int n, u32* buffers) {
  if (!buffers || n <= 0) return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  for (int i = 0; i < n; ++i) {
    u32 id = c->share->next_buf++;
    c->share->bufs[id].alive = true;
    buffers[i] = id;
  }
}
void TRT_GUEST_ABI trt_glDeleteBuffers(int n, const u32* buffers) {
  if (!buffers) return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  for (int i = 0; i < n; ++i) {
    if (!buffers[i]) continue;
    c->share->bufs.erase(buffers[i]);
    if (g_gl_hooks_set && g_gl_hooks.delete_buffer) {
      g_gl_hooks.delete_buffer(buffers[i], g_gl_hooks.user);
    }
  }
}
u8 TRT_GUEST_ABI trt_glIsBuffer(u32 b) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  return (c && c->share->bufs.count(b)) ? 1 : 0;
}
void TRT_GUEST_ABI trt_glBindBuffer(u32 target, u32 buf) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  if (buf) c->share->bufs[buf].alive = true;
  if (target == GL_ARRAY_BUFFER_V) c->cur_vbo = buf;
  else if (target == GL_ELEMENT_ARRAY_BUFFER_V) get_cur_vao(c)->ibo = buf;
  else if (target == GL_UNIFORM_BUFFER_V) c->cur_ubo = buf;
  else if (target == GL_SHADER_STORAGE_BUFFER_V) c->cur_ssbo = buf;
  else if (target == GL_PIXEL_UNPACK_BUFFER_V) c->cur_pbo_unpack = buf;
}
void TRT_GUEST_ABI trt_glBindBufferBase(u32 target, u32 index, u32 buf) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c || index >= 16) return;
  if (target == GL_UNIFORM_BUFFER_V) {
    c->cur_ubo = buf;
    c->ubo_binds[index] = {buf, 0, 0};
  } else if (target == GL_SHADER_STORAGE_BUFFER_V) {
    c->cur_ssbo = buf;
    c->ssbo_binds[index] = {buf, 0, 0};
  }
}
void TRT_GUEST_ABI trt_glBindBufferRange(u32 target, u32 index, u32 buf,
                                         i64 offset, i64 size) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c || index >= 16) return;
  if (target == GL_UNIFORM_BUFFER_V) {
    c->cur_ubo = buf;
    c->ubo_binds[index] = {buf, (u32)std::max<i64>(0, offset), (u32)std::max<i64>(0, size)};
  } else if (target == GL_SHADER_STORAGE_BUFFER_V) {
    c->cur_ssbo = buf;
    c->ssbo_binds[index] = {buf, (u32)std::max<i64>(0, offset), (u32)std::max<i64>(0, size)};
  }
}
void TRT_GUEST_ABI trt_glBufferData(u32 target, i64 size, const void* data, u32 usage) {
  (void)usage;
  if (size < 0) return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  u32 bid = 0;
  gl_buf_obj* b = get_target_buf(c, target, &bid);
  if (!b) return;
  if (target == GL_ELEMENT_ARRAY_BUFFER_V) b->kind_hint = TRT_GL_BUF_INDEX;
  else if (target == GL_UNIFORM_BUFFER_V) b->kind_hint = TRT_GL_BUF_UNIFORM;
  else if (target == GL_SHADER_STORAGE_BUFFER_V) b->kind_hint = TRT_GL_BUF_STORAGE;
  else b->kind_hint = TRT_GL_BUF_VERTEX;
  // A guest-sized allocation must not escape as an uncaught C++ exception
  // across the guest ABI; report GL_OUT_OF_MEMORY and keep the old store.
  std::vector<u8> fresh;
  try {
    fresh.resize((size_t)size);
  } catch (const std::bad_alloc&) {
    set_gl_err(c, GL_OUT_OF_MEMORY_V);
    return;
  } catch (const std::length_error&) {
    set_gl_err(c, GL_OUT_OF_MEMORY_V);
    return;
  }
  b->data.swap(fresh);
  if (data && size > 0) memcpy(b->data.data(), data, (size_t)size);
  else if (size > 0) memset(b->data.data(), 0, (size_t)size);
  b->dirty = true;
}
void TRT_GUEST_ABI trt_glBufferSubData(u32 target, i64 offset, i64 size, const void* data) {
  if (!data || offset < 0 || size <= 0) return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  gl_buf_obj* b = get_target_buf(c, target);
  // Compare without forming offset+size, which overflows i64 for huge inputs.
  if (!b || offset > (i64)b->data.size() || size > (i64)b->data.size() - offset) return;
  memcpy(b->data.data() + offset, data, (size_t)size);
  b->dirty = true;
}
static size_t gl_clear_elem_size(u32 format, u32 type) {
  size_t comps = 1;
  switch (format) {
    case 0x1903: /* GL_RED */ case 0x8D94: /* GL_RED_INTEGER */ comps = 1; break;
    case 0x8227: /* GL_RG */ case 0x8228: /* GL_RG_INTEGER */ comps = 2; break;
    case 0x1907: /* GL_RGB */ case 0x8D98: /* GL_RGB_INTEGER */ comps = 3; break;
    case 0x1908: /* GL_RGBA */ case 0x8D99: /* GL_RGBA_INTEGER */ comps = 4; break;
    default: comps = 1; break;
  }
  size_t bpc = 1;
  switch (type) {
    case 0x1400: case 0x1401: bpc = 1; break;  // BYTE / UNSIGNED_BYTE
    case 0x1402: case 0x1403: case 0x140B: bpc = 2; break;  // SHORT / USHORT / HALF_FLOAT
    case 0x1404: case 0x1405: case 0x1406: bpc = 4; break;  // INT / UINT / FLOAT
    default: bpc = 4; break;
  }
  return comps * bpc;
}

void TRT_GUEST_ABI trt_glClearBufferSubData(u32 target, u32 /*internalformat*/,
                                            i64 offset, i64 size, u32 format,
                                            u32 type, const void* data) {
  if (offset < 0 || size <= 0) return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  gl_buf_obj* b = get_target_buf(c, target);
  if (!b || offset > (i64)b->data.size() || size > (i64)b->data.size() - offset) return;
  u8* dst = b->data.data() + offset;
  if (!data) {
    memset(dst, 0, (size_t)size);
  } else {
    size_t esz = gl_clear_elem_size(format, type);
    if (esz == 0) esz = 1;
    size_t pos = 0;
    while (pos < (size_t)size) {
      size_t chunk = ((size_t)size - pos < esz) ? ((size_t)size - pos) : esz;
      memcpy(dst + pos, data, chunk);
      pos += chunk;
    }
  }
  b->dirty = true;
}

void TRT_GUEST_ABI trt_glGetBufferSubData(u32 target, i64 offset, i64 size, void* data) {
  if (!data || offset < 0 || size <= 0) return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  gl_buf_obj* b = c ? get_target_buf(c, target) : nullptr;
  if (!b || offset > (i64)b->data.size() || size > (i64)b->data.size() - offset) return;
  memcpy(data, b->data.data() + offset, (size_t)size);
}
void* TRT_GUEST_ABI trt_glMapBufferRange(u32 target, i64 offset, i64 length, u32 access) {
  if (offset < 0 || length < 0) return nullptr;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  gl_buf_obj* b = c ? get_target_buf(c, target) : nullptr;
  if (!b || offset > (i64)b->data.size() || length > (i64)b->data.size() - offset) return nullptr;
  b->mapped = true; b->map_off = (u64)offset; b->map_len = (u64)length; b->map_access = access;
  return b->data.data() + offset;
}
void* TRT_GUEST_ABI trt_glMapBuffer(u32 target, u32 access) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  gl_buf_obj* b = c ? get_target_buf(c, target) : nullptr;
  if (!b) return nullptr;
  b->mapped = true; b->map_off = 0; b->map_len = b->data.size(); b->map_access = access;
  return b->data.data();
}
void TRT_GUEST_ABI trt_glFlushMappedBufferRange(u32 target, i64, i64) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) {
    if (gl_buf_obj* b = get_target_buf(c, target)) b->dirty = true;
  }
}
u8 TRT_GUEST_ABI trt_glUnmapBuffer(u32 target) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  gl_buf_obj* b = c ? get_target_buf(c, target) : nullptr;
  if (!b) return 0;
  b->mapped = false;
  b->dirty = true;
  return 1;
}
void TRT_GUEST_ABI trt_glGetBufferParameteriv(u32 target, u32 pname, int* params) {
  if (!params) return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  gl_buf_obj* b = c ? get_target_buf(c, target) : nullptr;
  if (!b) { *params = 0; return; }
  if (pname == 0x8764) *params = (int)b->data.size(); // GL_BUFFER_SIZE
  else *params = 0;
}

void TRT_GUEST_ABI trt_glGenVertexArrays(int n, u32* arrays) {
  if (!arrays || n <= 0) return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  for (int i = 0; i < n; ++i) {
    u32 id = c->next_vao++;
    c->vaos[id].alive = true;
    arrays[i] = id;
  }
}
void TRT_GUEST_ABI trt_glDeleteVertexArrays(int n, const u32* arrays) {
  if (!arrays) return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  for (int i = 0; i < n; ++i) if (arrays[i]) c->vaos.erase(arrays[i]);
}
void TRT_GUEST_ABI trt_glBindVertexArray(u32 arr) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  c->cur_vao = arr;
  c->vaos[arr].alive = true;
}
u8 TRT_GUEST_ABI trt_glIsVertexArray(u32 arr) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  return (c && c->vaos.count(arr)) ? 1 : 0;
}
void TRT_GUEST_ABI trt_glEnableVertexAttribArray(u32 idx) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) {
    if (idx < 16) get_cur_vao(c)->attribs[idx].enabled = 1;
  }
}
void TRT_GUEST_ABI trt_glDisableVertexAttribArray(u32 idx) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) {
    if (idx < 16) get_cur_vao(c)->attribs[idx].enabled = 0;
  }
}
void TRT_GUEST_ABI trt_glVertexAttribPointer(u32 idx, int size, u32 type, u8 norm,
                                             int stride, const void* ptr) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c || idx >= 16) return;
  auto* vao = get_cur_vao(c);
  auto& ab = vao->attribs[idx];
  ab.location = idx;
  ab.vbo_gl = c->cur_vbo;
  ab.components = (u32)size;
  ab.gl_type = type;
  ab.normalized = norm ? 1 : 0;
  ab.is_int = 0;
  ab.stride = stride > 0 ? (u32)stride : ((u32)size * gl_type_bytes(type));
  ab.offset = (u32)(uintptr_t)ptr;
  vao->ptrs[idx] = ptr;
}
void TRT_GUEST_ABI trt_glVertexAttribIPointer(u32 idx, int size, u32 type,
                                              int stride, const void* ptr) {
  trt_glVertexAttribPointer(idx, size, type, 0, stride, ptr);
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) {
    if (idx < 16) get_cur_vao(c)->attribs[idx].is_int = 1;
  }
}
void TRT_GUEST_ABI trt_glVertexAttribDivisor(u32 idx, u32 div) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) {
    if (idx < 16) get_cur_vao(c)->attribs[idx].divisor = (u8)std::min(div, 250u);
  }
}
void TRT_GUEST_ABI trt_glVertexAttrib4f(u32 idx, float x, float y, float z, float w) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) {
    if (idx < 16) {
      c->cur_attrib[idx][0] = x; c->cur_attrib[idx][1] = y;
      c->cur_attrib[idx][2] = z; c->cur_attrib[idx][3] = w;
    }
  }
}
void TRT_GUEST_ABI trt_glVertexAttrib3f(u32 i, float x, float y, float z) { trt_glVertexAttrib4f(i, x, y, z, 1); }
void TRT_GUEST_ABI trt_glVertexAttrib2f(u32 i, float x, float y) { trt_glVertexAttrib4f(i, x, y, 0, 1); }
void TRT_GUEST_ABI trt_glVertexAttrib1f(u32 i, float x) { trt_glVertexAttrib4f(i, x, 0, 0, 1); }
void TRT_GUEST_ABI trt_glVertexAttrib4fv(u32 i, const float* v) {
  if (v) trt_glVertexAttrib4f(i, v[0], v[1], v[2], v[3]);
}
void TRT_GUEST_ABI trt_glVertexAttrib2sv(u32 i, const i16* v) {
  if (v) trt_glVertexAttrib4f(i, (float)v[0], (float)v[1], 0.0f, 1.0f);
}
void TRT_GUEST_ABI trt_glVertexAttrib3d(u32 i, double x, double y, double z) { trt_glVertexAttrib4f(i, (float)x, (float)y, (float)z, 1.0f); }
void TRT_GUEST_ABI trt_glVertexAttrib3dv(u32 i, const double* v) { if (v) trt_glVertexAttrib3d(i, v[0], v[1], v[2]); }
void TRT_GUEST_ABI trt_glVertexAttrib3fv(u32 i, const float* v) { if (v) trt_glVertexAttrib4f(i, v[0], v[1], v[2], 1.0f); }
void TRT_GUEST_ABI trt_glVertexAttrib3s(u32 i, i16 x, i16 y, i16 z) { trt_glVertexAttrib4f(i, (float)x, (float)y, (float)z, 1.0f); }
void TRT_GUEST_ABI trt_glVertexAttrib3sv(u32 i, const i16* v) { if (v) trt_glVertexAttrib3s(i, v[0], v[1], v[2]); }
void TRT_GUEST_ABI trt_glVertexAttrib4Nbv(u32 i, const int8_t* v) {
  if (v) trt_glVertexAttrib4f(i, std::max(-1.0f, v[0] / 127.0f), std::max(-1.0f, v[1] / 127.0f), std::max(-1.0f, v[2] / 127.0f), std::max(-1.0f, v[3] / 127.0f));
}
void TRT_GUEST_ABI trt_glVertexAttrib4Niv(u32 i, const i32* v) {
  if (v) trt_glVertexAttrib4f(i, std::max(-1.0f, (float)(v[0] / 2147483647.0)), std::max(-1.0f, (float)(v[1] / 2147483647.0)), std::max(-1.0f, (float)(v[2] / 2147483647.0)), std::max(-1.0f, (float)(v[3] / 2147483647.0)));
}
void TRT_GUEST_ABI trt_glVertexAttrib4Nsv(u32 i, const i16* v) {
  if (v) trt_glVertexAttrib4f(i, std::max(-1.0f, v[0] / 32767.0f), std::max(-1.0f, v[1] / 32767.0f), std::max(-1.0f, v[2] / 32767.0f), std::max(-1.0f, v[3] / 32767.0f));
}
void TRT_GUEST_ABI trt_glVertexAttrib4Nub(u32 i, u8 x, u8 y, u8 z, u8 w) {
  trt_glVertexAttrib4f(i, x / 255.0f, y / 255.0f, z / 255.0f, w / 255.0f);
}

static i32 gl_sign_extend(u32 value, u32 bits) {
  const u32 sign = 1u << (bits - 1);
  if (value & sign) return (i32)(value | ~((1u << bits) - 1));
  return (i32)value;
}

static bool gl_unpack_vertex_p(u32 type, u8 normalized, u32 packed, int components,
                               float out[4]) {
  const bool reversed = type == GL_UNSIGNED_INT_2_10_10_10_REV_V ||
                        type == GL_INT_2_10_10_10_REV_V;
  const bool is_signed = type == GL_INT_2_10_10_10_REV_V;
  if (type != GL_UNSIGNED_INT_10_10_10_2_V && !reversed) return false;
  out[0] = 0.0f;
  out[1] = 0.0f;
  out[2] = 0.0f;
  out[3] = 1.0f;
  for (int i = 0; i < components; ++i) {
    const u32 bits = i == 3 ? 2u : 10u;
    const u32 shift = reversed ? (i == 3 ? 30u : (u32)i * 10u)
                               : (i == 3 ? 0u : 22u - (u32)i * 10u);
    const u32 raw = (packed >> shift) & ((1u << bits) - 1);
    if (is_signed) {
      const i32 value = gl_sign_extend(raw, bits);
      const float scale = bits == 10 ? 511.0f : 1.0f;
      out[i] = normalized ? std::max(-1.0f, value / scale) : (float)value;
    } else {
      const float scale = bits == 10 ? 1023.0f : 3.0f;
      out[i] = normalized ? raw / scale : (float)raw;
    }
  }
  return true;
}

static void gl_vertex_attrib_p(u32 idx, u32 type, u8 normalized, u32 value,
                               int components) {
  float unpacked[4];
  {
    std::lock_guard<std::mutex> lk(g_gl_mu);
    wgl_ctx* c = cur_ctx();
    if (!c) return;
    if (idx >= 16 || !gl_unpack_vertex_p(type, normalized, value, components, unpacked)) {
      set_gl_err(c, idx >= 16 ? GL_INVALID_VALUE_V : GL_INVALID_ENUM_V);
      return;
    }
  }
  trt_glVertexAttrib4f(idx, unpacked[0], unpacked[1], unpacked[2], unpacked[3]);
}

void TRT_GUEST_ABI trt_glVertexAttribP1ui(u32 idx, u32 type, u8 normalized, u32 value) {
  gl_vertex_attrib_p(idx, type, normalized, value, 1);
}
void TRT_GUEST_ABI trt_glVertexAttribP2ui(u32 idx, u32 type, u8 normalized, u32 value) {
  gl_vertex_attrib_p(idx, type, normalized, value, 2);
}
void TRT_GUEST_ABI trt_glVertexAttribP3ui(u32 idx, u32 type, u8 normalized, u32 value) {
  gl_vertex_attrib_p(idx, type, normalized, value, 3);
}
void TRT_GUEST_ABI trt_glVertexAttribP4ui(u32 idx, u32 type, u8 normalized, u32 value) {
  gl_vertex_attrib_p(idx, type, normalized, value, 4);
}
void TRT_GUEST_ABI trt_glVertexAttribP1uiv(u32 idx, u32 type, u8 normalized, const u32* value) {
  if (value) gl_vertex_attrib_p(idx, type, normalized, *value, 1);
}
void TRT_GUEST_ABI trt_glVertexAttribP2uiv(u32 idx, u32 type, u8 normalized, const u32* value) {
  if (value) gl_vertex_attrib_p(idx, type, normalized, *value, 2);
}
void TRT_GUEST_ABI trt_glVertexAttribP3uiv(u32 idx, u32 type, u8 normalized, const u32* value) {
  if (value) gl_vertex_attrib_p(idx, type, normalized, *value, 3);
}
void TRT_GUEST_ABI trt_glVertexAttribP4uiv(u32 idx, u32 type, u8 normalized, const u32* value) {
  if (value) gl_vertex_attrib_p(idx, type, normalized, *value, 4);
}

// ---- Shaders & Programs ----------------------------------------------------
u32 TRT_GUEST_ABI trt_glCreateShader(u32 shader_type) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return 0;
  u32 id = c->share->next_sh++;
  auto& s = c->share->shaders[id];
  s.alive = true; s.type = shader_type;
  return id;
}
void TRT_GUEST_ABI trt_glDeleteShader(u32 sh) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c || !sh) return;
  c->share->shaders.erase(sh);
}
void TRT_GUEST_ABI trt_glShaderSource(u32 sh, int count, const char* const* str,
                                      const int* length) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c || !str || count <= 0) return;
  auto it = c->share->shaders.find(sh);
  if (it == c->share->shaders.end()) return;
  it->second.source.clear();
  for (int i = 0; i < count; ++i) {
    if (!str[i]) continue;
    if (length && length[i] >= 0) it->second.source.append(str[i], (size_t)length[i]);
    else it->second.source.append(str[i]);
  }
}
void TRT_GUEST_ABI trt_glCompileShader(u32 sh) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  auto it = c->share->shaders.find(sh);
  if (it == c->share->shaders.end()) return;
  glsl_stage st = GLSL_STAGE_VERTEX;
  if (it->second.type == GL_FRAGMENT_SHADER_V) st = GLSL_STAGE_FRAGMENT;
  else if (it->second.type == GL_COMPUTE_SHADER_V) st = GLSL_STAGE_COMPUTE;
  glsl_compile_result r = glsl_to_hlsl(it->second.source.c_str(),
                                       (u32)it->second.source.size(), st, nullptr);
  it->second.compiled = r.ok;
  it->second.log = r.log;
}
void TRT_GUEST_ABI trt_glGetShaderiv(u32 sh, u32 pname, int* params) {
  if (!params) return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) { *params = 0; return; }
  auto it = c->share->shaders.find(sh);
  if (it == c->share->shaders.end()) { *params = 0; return; }
  if (pname == GL_COMPILE_STATUS_V) *params = it->second.compiled ? 1 : 0;
  else if (pname == GL_SHADER_TYPE_V) *params = (int)it->second.type;
  else if (pname == GL_INFO_LOG_LENGTH_V) *params = (int)it->second.log.size() + 1;
  else if (pname == GL_SHADER_SOURCE_LENGTH_V) *params = (int)it->second.source.size() + 1;
  else *params = 0;
}
void TRT_GUEST_ABI trt_glGetShaderInfoLog(u32 sh, int max_len, int* length, char* info) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  std::string msg;
  if (c) {
    auto it = c->share->shaders.find(sh);
    if (it != c->share->shaders.end()) msg = it->second.log;
  }
  int cp = (max_len > 0) ? (int)std::min<size_t>(msg.size(), (size_t)(max_len - 1)) : 0;
  if (info && max_len > 0) { memcpy(info, msg.data(), (size_t)cp); info[cp] = 0; }
  if (length) *length = cp;
}
u8 TRT_GUEST_ABI trt_glIsShader(u32 sh) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  return (c && c->share->shaders.count(sh)) ? 1 : 0;
}

u32 TRT_GUEST_ABI trt_glCreateProgram(void) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return 0;
  // Share object ID namespace with shaders so GL_ARB_shader_objects queries
  // (glGetObjectParameterivARB/glGetInfoLogARB/glDeleteObjectARB) never collide.
  u32 id = c->share->next_sh++;
  c->share->progs[id].alive = true;
  return id;
}
void TRT_GUEST_ABI trt_glDeleteProgram(u32 prog) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c || !prog) return;
  if (c->cur_prog == prog) c->cur_prog = 0;
  c->share->progs.erase(prog);
  if (g_gl_hooks_set && g_gl_hooks.delete_program) {
    g_gl_hooks.delete_program(prog, g_gl_hooks.user);
  }
}
void TRT_GUEST_ABI trt_glAttachShader(u32 prog, u32 sh) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  auto it = c->share->progs.find(prog);
  if (it != c->share->progs.end()) it->second.attached.push_back(sh);
}
void TRT_GUEST_ABI trt_glDetachShader(u32 prog, u32 sh) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  auto it = c->share->progs.find(prog);
  if (it == c->share->progs.end()) return;
  auto& a = it->second.attached;
  a.erase(std::remove(a.begin(), a.end(), sh), a.end());
}
void TRT_GUEST_ABI trt_glBindAttribLocation(u32 prog, u32 index, const char* name) {
  if (!name) return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (c && c->share->progs.count(prog)) {
    c->share->progs[prog].explicit_attrib_locs[name] = (int)index;
  }
}
void TRT_GUEST_ABI trt_glBindFragDataLocation(u32 prog, u32 col, const char* name) {
  if (!name) return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (c && c->share->progs.count(prog)) {
    auto& p = c->share->progs[prog];
    p.explicit_frag_locs[name] = (int)col;
    p.explicit_frag_indices[name] = 0;
  }
}
void TRT_GUEST_ABI trt_glBindFragDataLocationIndexed(u32 prog, u32 col, u32 index,
                                                      const char* name) {
  if (!name) return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (c && c->share->progs.count(prog)) {
    auto& p = c->share->progs[prog];
    p.explicit_frag_locs[name] = (int)col;
    p.explicit_frag_indices[name] = (int)index;
  }
}
int TRT_GUEST_ABI trt_glGetFragDataIndex(u32 prog, const char* name) {
  if (!name) return -1;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return -1;
  auto pit = c->share->progs.find(prog);
  if (pit == c->share->progs.end()) return -1;
  auto it = pit->second.explicit_frag_indices.find(name);
  return it == pit->second.explicit_frag_indices.end() ? -1 : it->second;
}
void TRT_GUEST_ABI trt_glLinkProgram(u32 prog) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  auto pit = c->share->progs.find(prog);
  if (pit == c->share->progs.end()) return;
  gl_prog_obj& p = pit->second;

  glsl_link_bindings link{};
  for (const auto& kv : p.explicit_attrib_locs) link.attrib_locs.push_back({kv.first.c_str(), kv.second});
  for (const auto& kv : p.explicit_frag_locs) link.frag_locs.push_back({kv.first.c_str(), kv.second});

  p.vs_res = {}; p.ps_res = {}; p.cs_res = {};
  const gl_shader_obj *vso = nullptr, *pso = nullptr, *cso = nullptr;
  for (u32 sid : p.attached) {
    auto sit = c->share->shaders.find(sid);
    if (sit == c->share->shaders.end()) continue;
    if (sit->second.type == GL_VERTEX_SHADER_V) vso = &sit->second;
    else if (sit->second.type == GL_FRAGMENT_SHADER_V) pso = &sit->second;
    else if (sit->second.type == GL_COMPUTE_SHADER_V) cso = &sit->second;
  }
  p.log.clear();
  if (cso) {
    p.cs_res = glsl_to_hlsl(cso->source.c_str(), (u32)cso->source.size(), GLSL_STAGE_COMPUTE, &link);
    p.linked = p.cs_res.ok;
    p.log += p.cs_res.log;
  } else {
    if (vso) {
      p.vs_res = glsl_to_hlsl(vso->source.c_str(), (u32)vso->source.size(), GLSL_STAGE_VERTEX, &link);
      for (const auto& ov : p.vs_res.outputs) {
        if (!ov.is_builtin) link.varying_locs.push_back({ov.name.c_str(), ov.location});
      }
      p.log += p.vs_res.log;
    }
    if (pso) {
      p.ps_res = glsl_to_hlsl(pso->source.c_str(), (u32)pso->source.size(), GLSL_STAGE_FRAGMENT, &link);
      p.log += p.ps_res.log;
    }
    p.linked = (!vso || p.vs_res.ok) && (!pso || p.ps_res.ok);
  }
  populate_program_reflection(p);
  if (p.linked && g_gl_hooks_set && g_gl_hooks.compile_program) {
    u32 hr = g_gl_hooks.compile_program(
        prog,
        p.vs_res.ok ? p.vs_res.hlsl.c_str() : nullptr, p.vs_res.ok ? (u32)p.vs_res.hlsl.size() : 0,
        p.ps_res.ok ? p.ps_res.hlsl.c_str() : nullptr, p.ps_res.ok ? (u32)p.ps_res.hlsl.size() : 0,
        p.cs_res.ok ? p.cs_res.hlsl.c_str() : nullptr, p.cs_res.ok ? (u32)p.cs_res.hlsl.size() : 0,
        g_gl_hooks.user);
    if (!hr) {
      p.linked = false;
      p.log += "\nD3DCompile backend failed to compile translated HLSL.";
    }
  }
  p.validated = p.linked;
}
void TRT_GUEST_ABI trt_glValidateProgram(u32 prog) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  auto it = c->share->progs.find(prog);
  if (it == c->share->progs.end()) {
    set_gl_err(c, GL_INVALID_VALUE_V);
    return;
  }
  gl_prog_obj& p = it->second;
  // A program validates when it linked and has the stage the pipeline
  // needs: a vertex shader for graphics, a compute shader for compute.
  // State-dependent checks (sampler counts vs the current FBO, etc.)
  // are not modelled; the D3D11 backend reports those at draw time.
  bool has_vs = false, has_cs = false;
  for (u32 sid : p.attached) {
    auto sit = c->share->shaders.find(sid);
    if (sit == c->share->shaders.end()) continue;
    if (sit->second.type == GL_VERTEX_SHADER_V) has_vs = true;
    if (sit->second.type == GL_COMPUTE_SHADER_V) has_cs = true;
  }
  p.validated = p.linked && (has_vs || has_cs);
  if (!p.validated && p.linked) {
    p.log += "\nValidation failed: linked program has no vertex or compute shader.";
  }
}
void TRT_GUEST_ABI trt_glUseProgram(u32 prog) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) c->cur_prog = prog;
}
void TRT_GUEST_ABI trt_glGetProgramiv(u32 prog, u32 pname, int* params) {
  if (!params) return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) { *params = 0; return; }
  auto it = c->share->progs.find(prog);
  if (it == c->share->progs.end()) { *params = 0; return; }
  const gl_prog_obj& p = it->second;
  if (pname == GL_LINK_STATUS_V) *params = p.linked ? 1 : 0;
  else if (pname == GL_VALIDATE_STATUS_V) *params = p.validated ? 1 : 0;
  else if (pname == GL_INFO_LOG_LENGTH_V) *params = (int)p.log.size() + 1;
  else if (pname == GL_ATTACHED_SHADERS_V) *params = (int)p.attached.size();
  else if (pname == GL_ACTIVE_UNIFORMS_V) *params = (int)p.uniforms.size();
  else if (pname == GL_ACTIVE_ATTRIBUTES_V) *params = (int)p.vs_res.inputs.size();
  else if (pname == GL_ACTIVE_UNIFORM_BLOCKS_V) *params = (int)p.ubos.size();
  else if (pname == GL_ACTIVE_UNIFORM_MAX_LENGTH_V || pname == GL_ACTIVE_ATTRIBUTE_MAX_LENGTH_V) *params = 128;
  else *params = 0;
}
void TRT_GUEST_ABI trt_glGetProgramInfoLog(u32 prog, int max_len, int* len, char* info) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  std::string msg;
  if (c && c->share->progs.count(prog)) msg = c->share->progs[prog].log;
  int cp = (max_len > 0) ? (int)std::min<size_t>(msg.size(), (size_t)(max_len - 1)) : 0;
  if (info && max_len > 0) { memcpy(info, msg.data(), (size_t)cp); info[cp] = 0; }
  if (len) *len = cp;
}
static bool gl_is_shader_handle(u32 obj) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  return c && c->share->shaders.count(obj) != 0;
}
void TRT_GUEST_ABI trt_glDeleteObjectARB(u32 obj) {
  if (!obj) return;
  if (gl_is_shader_handle(obj)) trt_glDeleteShader(obj);
  else trt_glDeleteProgram(obj);
}
void TRT_GUEST_ABI trt_glGetObjectParameterivARB(u32 obj, u32 pname, int* params) {
  if (!params) return;
  if (gl_is_shader_handle(obj)) trt_glGetShaderiv(obj, pname, params);
  else trt_glGetProgramiv(obj, pname, params);
}
void TRT_GUEST_ABI trt_glGetInfoLogARB(u32 obj, int max_len, int* len, char* info) {
  if (gl_is_shader_handle(obj)) trt_glGetShaderInfoLog(obj, max_len, len, info);
  else trt_glGetProgramInfoLog(obj, max_len, len, info);
}
u8 TRT_GUEST_ABI trt_glIsProgram(u32 p) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  return (c && c->share->progs.count(p)) ? 1 : 0;
}
int TRT_GUEST_ABI trt_glGetAttribLocation(u32 prog, const char* name) {
  if (!name) return -1;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c || !c->share->progs.count(prog)) return -1;
  for (const auto& iv : c->share->progs[prog].vs_res.inputs) {
    if (iv.name == name) return iv.location;
  }
  return -1;
}
int TRT_GUEST_ABI trt_glGetUniformLocation(u32 prog, const char* name) {
  if (!name) return -1;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c || !c->share->progs.count(prog)) return -1;
  const gl_prog_obj& p = c->share->progs[prog];
  std::string key(name);
  u32 elem = 0;
  size_t lb = key.find('[');
  if (lb != std::string::npos) {
    elem = (u32)atoi(key.c_str() + lb + 1);
    key.resize(lb);
  }
  auto it = p.uniform_name_to_idx.find(key);
  if (it == p.uniform_name_to_idx.end()) return -1;
  return (int)((it->second << 12) | (elem & 0xFFFu));
}
// Map a reflection kind to the GL enum glGetActiveUniform/glGetActiveAttrib report.
static u32 gl_uniform_gl_type(glsl_val_kind kind) {
  switch (kind) {
    case GLSL_T_FLOAT: return GL_FLOAT_V;
    case GLSL_T_VEC2: return GL_FLOAT_VEC2_V;
    case GLSL_T_VEC3: return GL_FLOAT_VEC3_V;
    case GLSL_T_VEC4: return GL_FLOAT_VEC4_V;
    case GLSL_T_INT: return GL_INT_V;
    case GLSL_T_IVEC2: return GL_INT_VEC2_V;
    case GLSL_T_IVEC3: return GL_INT_VEC3_V;
    case GLSL_T_IVEC4: return GL_INT_VEC4_V;
    case GLSL_T_UINT: return GL_UNSIGNED_INT_V;
    case GLSL_T_UVEC2: return GL_UNSIGNED_INT_VEC2_V;
    case GLSL_T_UVEC3: return GL_UNSIGNED_INT_VEC3_V;
    case GLSL_T_UVEC4: return GL_UNSIGNED_INT_VEC4_V;
    case GLSL_T_BOOL: return GL_BOOL_V;
    case GLSL_T_BVEC2: return GL_BOOL_VEC2_V;
    case GLSL_T_BVEC3: return GL_BOOL_VEC3_V;
    case GLSL_T_BVEC4: return GL_BOOL_VEC4_V;
    case GLSL_T_MAT2: return GL_FLOAT_MAT2_V;
    case GLSL_T_MAT3: return GL_FLOAT_MAT3_V;
    case GLSL_T_MAT4: return GL_FLOAT_MAT4_V;
    case GLSL_T_SAMPLER_2D: return GL_SAMPLER_2D_V;
    case GLSL_T_SAMPLER_CUBE: return GL_SAMPLER_CUBE_V;
    case GLSL_T_SAMPLER_3D: return GL_SAMPLER_3D_V;
    case GLSL_T_SAMPLER_2D_SHADOW: return GL_SAMPLER_2D_SHADOW_V;
    case GLSL_T_SAMPLER_2D_ARRAY: return GL_SAMPLER_2D_ARRAY_V;
    case GLSL_T_IMAGE_2D: return GL_IMAGE_2D_V;
    default: return GL_FLOAT_V;
  }
}
void TRT_GUEST_ABI trt_glGetActiveUniform(u32 prog, u32 idx, int buf_sz, int* len,
                                          int* size, u32* type, char* name) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c || !c->share->progs.count(prog)) return;
  const auto& p = c->share->progs[prog];
  if (idx >= p.uniforms.size()) return;
  const auto& u = p.uniforms[idx];
  if (size) *size = (int)u.array_len;
  if (type) *type = gl_uniform_gl_type(u.kind);
  int cp = (buf_sz > 0) ? (int)std::min<size_t>(u.name.size(), (size_t)(buf_sz - 1)) : 0;
  if (name && buf_sz > 0) { memcpy(name, u.name.data(), (size_t)cp); name[cp] = 0; }
  if (len) *len = cp;
}
void TRT_GUEST_ABI trt_glGetActiveAttrib(u32 prog, u32 idx, int buf_sz, int* len,
                                         int* size, u32* type, char* name) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c || !c->share->progs.count(prog)) return;
  const auto& ins = c->share->progs[prog].vs_res.inputs;
  if (idx >= ins.size()) return;
  if (size) *size = 1;
  if (type) *type = gl_uniform_gl_type(ins[idx].kind);
  int cp = (buf_sz > 0) ? (int)std::min<size_t>(ins[idx].name.size(), (size_t)(buf_sz - 1)) : 0;
  if (name && buf_sz > 0) { memcpy(name, ins[idx].name.data(), (size_t)cp); name[cp] = 0; }
  if (len) *len = cp;
}
u32 TRT_GUEST_ABI trt_glGetUniformBlockIndex(u32 prog, const char* name) {
  if (!name) return 0xFFFFFFFFu;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c || !c->share->progs.count(prog)) return 0xFFFFFFFFu;
  const auto& ubs = c->share->progs[prog].ubos;
  for (size_t i = 0; i < ubs.size(); ++i) if (ubs[i].name == name) return (u32)i;
  return 0xFFFFFFFFu;
}
void TRT_GUEST_ABI trt_glUniformBlockBinding(u32 prog, u32 idx, u32 binding) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c || !c->share->progs.count(prog)) return;
  auto& ubs = c->share->progs[prog].ubos;
  if (idx < ubs.size()) ubs[idx].block_binding = binding;
}

static void set_unif_bytes(int loc, const void* data, u32 bytes) {
  if (loc < 0) return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c || !c->cur_prog) return;
  auto it = c->share->progs.find(c->cur_prog);
  if (it == c->share->progs.end()) return;
  u32 uidx = (u32)loc >> 12;
  u32 elem = (u32)loc & 0xFFFu;
  write_prog_cb_bytes(it->second, uidx, elem, data, bytes);
}
void TRT_GUEST_ABI trt_glUniform1i(int loc, int v0) {
  if (loc < 0) return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c || !c->cur_prog) return;
  auto it = c->share->progs.find(c->cur_prog);
  if (it == c->share->progs.end()) return;
  u32 uidx = (u32)loc >> 12;
  u32 elem = (u32)loc & 0xFFFu;
  if (uidx < it->second.uniforms.size()) {
    auto& u = it->second.uniforms[uidx];
    if (u.is_sampler || u.is_image) { u.sampler_unit = v0; return; }
  }
  write_prog_cb_bytes(it->second, uidx, elem, &v0, 4);
}
void TRT_GUEST_ABI trt_glUniform2i(int l, int a, int b) { int v[2] = {a, b}; set_unif_bytes(l, v, 8); }
void TRT_GUEST_ABI trt_glUniform3i(int l, int a, int b, int c) { int v[3] = {a, b, c}; set_unif_bytes(l, v, 12); }
void TRT_GUEST_ABI trt_glUniform4i(int l, int a, int b, int c, int d) { int v[4] = {a, b, c, d}; set_unif_bytes(l, v, 16); }
void TRT_GUEST_ABI trt_glUniform1iv(int l, int cnt, const int* v) {
  if (v && cnt > 0) for (int i = 0; i < cnt; ++i) trt_glUniform1i(l + i, v[i]);
}
void TRT_GUEST_ABI trt_glUniform1f(int l, float a) { set_unif_bytes(l, &a, 4); }
void TRT_GUEST_ABI trt_glUniform2f(int l, float a, float b) { float v[2] = {a, b}; set_unif_bytes(l, v, 8); }
void TRT_GUEST_ABI trt_glUniform3f(int l, float a, float b, float c) { float v[3] = {a, b, c}; set_unif_bytes(l, v, 12); }
void TRT_GUEST_ABI trt_glUniform4f(int l, float a, float b, float c, float d) { float v[4] = {a, b, c, d}; set_unif_bytes(l, v, 16); }
void TRT_GUEST_ABI trt_glUniform1fv(int l, int cnt, const float* v) {
  if (v && cnt > 0) for (int i = 0; i < cnt; ++i) set_unif_bytes(l + i, &v[i], 4);
}
void TRT_GUEST_ABI trt_glUniform2fv(int l, int cnt, const float* v) {
  if (v && cnt > 0) for (int i = 0; i < cnt; ++i) set_unif_bytes(l + i, v + i * 2, 8);
}
void TRT_GUEST_ABI trt_glUniform3fv(int l, int cnt, const float* v) {
  if (v && cnt > 0) for (int i = 0; i < cnt; ++i) set_unif_bytes(l + i, v + i * 3, 12);
}
void TRT_GUEST_ABI trt_glUniform4fv(int l, int cnt, const float* v) {
  if (v && cnt > 0) for (int i = 0; i < cnt; ++i) set_unif_bytes(l + i, v + i * 4, 16);
}
void TRT_GUEST_ABI trt_glUniformMatrix4fv(int l, int cnt, u8 transp, const float* v) {
  if (!v || cnt <= 0 || l < 0) return;
  for (int i = 0; i < cnt; ++i) {
    float buf[16];
    const float* m = v + i * 16;
    if (transp) {
      for (int c = 0; c < 4; ++c) for (int r = 0; r < 4; ++r) buf[c * 4 + r] = m[r * 4 + c];
      m = buf;
    }
    set_unif_bytes(l + i, m, 64);
  }
}
void TRT_GUEST_ABI trt_glUniformMatrix3fv(int l, int cnt, u8 transp, const float* v) {
  if (!v || cnt <= 0 || l < 0) return;
  for (int i = 0; i < cnt; ++i) {
    float buf[12] = {};
    const float* m = v + i * 9;
    for (int col = 0; col < 3; ++col) {
      for (int row = 0; row < 3; ++row) {
        buf[col * 4 + row] = transp ? m[row * 3 + col] : m[col * 3 + row];
      }
    }
    set_unif_bytes(l + i, buf, 48);
  }
}
void TRT_GUEST_ABI trt_glUniformMatrix2fv(int l, int cnt, u8 transp, const float* v) {
  if (!v || cnt <= 0 || l < 0) return;
  for (int i = 0; i < cnt; ++i) {
    float buf[8] = {};
    const float* m = v + i * 4;
    for (int col = 0; col < 2; ++col) {
      for (int row = 0; row < 2; ++row) {
        buf[col * 4 + row] = transp ? m[row * 2 + col] : m[col * 2 + row];
      }
    }
    set_unif_bytes(l + i, buf, 32);
  }
}

// ---- Framebuffers, Renderbuffers, Compute ----------------------------------
void TRT_GUEST_ABI trt_glGenFramebuffers(int n, u32* fbos) {
  if (!fbos || n <= 0) return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  for (int i = 0; i < n; ++i) {
    u32 id = c->next_fbo++;
    c->fbos[id].alive = true;
    fbos[i] = id;
  }
}
void TRT_GUEST_ABI trt_glDeleteFramebuffers(int n, const u32* fbos) {
  if (!fbos) return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  for (int i = 0; i < n; ++i) {
    if (!fbos[i]) continue;
    if (c->cur_draw_fbo == fbos[i]) c->cur_draw_fbo = 0;
    if (c->cur_read_fbo == fbos[i]) c->cur_read_fbo = 0;
    c->fbos.erase(fbos[i]);
    if (g_gl_hooks_set && g_gl_hooks.delete_fbo) {
      g_gl_hooks.delete_fbo(fbos[i], g_gl_hooks.user);
    }
  }
}
void TRT_GUEST_ABI trt_glBindFramebuffer(u32 target, u32 fbo) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  c->fbos[fbo].alive = true;
  if (target == GL_FRAMEBUFFER_V || target == GL_DRAW_FRAMEBUFFER_V) c->cur_draw_fbo = fbo;
  if (target == GL_FRAMEBUFFER_V || target == GL_READ_FRAMEBUFFER_V) c->cur_read_fbo = fbo;
}
u32 TRT_GUEST_ABI trt_glCheckFramebufferStatus(u32) { return GL_FRAMEBUFFER_COMPLETE_V; }
void TRT_GUEST_ABI trt_glFramebufferTexture2D(u32 target, u32 attach, u32 textarget,
                                              u32 tex, int level) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  u32 fbo_id = (target == GL_READ_FRAMEBUFFER_V) ? c->cur_read_fbo : c->cur_draw_fbo;
  if (!fbo_id) return;
  auto& f = c->fbos[fbo_id];
  u32 layer = (textarget >= GL_TEXTURE_CUBE_MAP_POS_X && textarget <= GL_TEXTURE_CUBE_MAP_NEG_Z)
                  ? (textarget - GL_TEXTURE_CUBE_MAP_POS_X) : 0u;
  if (attach >= GL_COLOR_ATTACHMENT0_V && attach < GL_COLOR_ATTACHMENT0_V + 8u) {
    u32 slot = attach - GL_COLOR_ATTACHMENT0_V;
    f.color_tex[slot] = tex;
    f.color_mip[slot] = (u32)std::max(0, level);
    f.color_layer[slot] = layer;
    if (slot + 1 > f.draw_buf_count) f.draw_buf_count = slot + 1;
  } else if (attach == GL_DEPTH_ATTACHMENT_V || attach == GL_DEPTH_STENCIL_ATTACHMENT_V) {
    f.depth_tex = tex;
    if (attach == GL_DEPTH_STENCIL_ATTACHMENT_V) f.stencil_tex = tex;
  } else if (attach == GL_STENCIL_ATTACHMENT_V) {
    f.stencil_tex = tex;
  }
  f.dirty = true;
}
void TRT_GUEST_ABI trt_glFramebufferTexture(u32 target, u32 attach, u32 tex, int lvl) {
  trt_glFramebufferTexture2D(target, attach, GL_TEXTURE_2D_V, tex, lvl);
}
void TRT_GUEST_ABI trt_glGetFramebufferAttachmentParameteriv(u32 target, u32 attach,
                                                           u32 pname, int* params) {
  if (!params) return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) { *params = 0; return; }
  u32 fbo_id = (target == GL_READ_FRAMEBUFFER_V) ? c->cur_read_fbo : c->cur_draw_fbo;
  u32 tex_id = 0;
  if (fbo_id) {
    auto it = c->fbos.find(fbo_id);
    if (it != c->fbos.end()) {
      const auto& f = it->second;
      if (attach >= GL_COLOR_ATTACHMENT0_V && attach < GL_COLOR_ATTACHMENT0_V + 8u)
        tex_id = f.color_tex[attach - GL_COLOR_ATTACHMENT0_V];
      else if (attach == GL_DEPTH_ATTACHMENT_V || attach == GL_DEPTH_STENCIL_ATTACHMENT_V)
        tex_id = f.depth_tex;
      else if (attach == GL_STENCIL_ATTACHMENT_V)
        tex_id = f.stencil_tex;
    }
  }
  switch (pname) {
    case 0x8CD0u:  // GL_FRAMEBUFFER_ATTACHMENT_OBJECT_TYPE
      *params = fbo_id == 0 ? 0x1800 /*GL_FRAMEBUFFER_DEFAULT*/
                            : (tex_id ? 0x1702 /*GL_TEXTURE*/ : 0 /*GL_NONE*/);
      break;
    case 0x8CD1u: *params = (int)tex_id; break;  // GL_FRAMEBUFFER_ATTACHMENT_OBJECT_NAME
    case 0x8CD2u: *params = 0; break;            // TEXTURE_LEVEL
    case 0x8210u: *params = 0x2601; break;       // COLOR_ENCODING (GL_LINEAR)
    case 0x8211u: *params = 0x1401; break;       // COMPONENT_TYPE (GL_UNSIGNED_BYTE)
    case 0x8212u: case 0x8213u: case 0x8214u: case 0x8215u:
      *params = 8; break;                        // R/G/B/A_SIZE
    default: *params = 0; break;
  }
}
void TRT_GUEST_ABI trt_glGenRenderbuffers(int n, u32* rbos) {
  if (!rbos || n <= 0) return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  for (int i = 0; i < n; ++i) {
    u32 id = c->share->next_rbo++;
    auto& r = c->share->rbos[id];
    r.alive = true;
    r.backing_tex = c->share->next_tex++;
    c->share->texs[r.backing_tex].alive = true;
    rbos[i] = id;
  }
}
void TRT_GUEST_ABI trt_glDeleteRenderbuffers(int n, const u32* rbos) {
  if (!rbos) return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  for (int i = 0; i < n; ++i) {
    auto it = c->share->rbos.find(rbos[i]);
    if (it != c->share->rbos.end()) {
      u32 bt = it->second.backing_tex;
      c->share->rbos.erase(it);
      if (bt && g_gl_hooks_set && g_gl_hooks.delete_texture) {
        g_gl_hooks.delete_texture(bt, g_gl_hooks.user);
      }
    }
  }
}
void TRT_GUEST_ABI trt_glBindRenderbuffer(u32, u32 rbo) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) c->cur_rbo = rbo;
}
void TRT_GUEST_ABI trt_glRenderbufferStorage(u32, u32 internalfmt, int w, int h) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c || !c->cur_rbo) return;
  auto it = c->share->rbos.find(c->cur_rbo);
  if (it == c->share->rbos.end()) return;
  it->second.w = (u32)w; it->second.h = (u32)h;
  it->second.fmt = gl_fmt_to_trt(internalfmt, GL_RGBA_V, GL_UNSIGNED_BYTE_V);
  upload_tex_sub(c, it->second.backing_tex, GL_TEXTURE_2D_V, 0, 0, internalfmt,
                 w, h, 1, GL_RGBA_V, GL_UNSIGNED_BYTE_V, nullptr, false, 0, 0);
}
void TRT_GUEST_ABI trt_glRenderbufferStorageMultisample(u32 t, int, u32 fmt, int w, int h) {
  trt_glRenderbufferStorage(t, fmt, w, h);
}
void TRT_GUEST_ABI trt_glFramebufferRenderbuffer(u32 target, u32 attach, u32, u32 rbo) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  u32 bt = 0;
  if (rbo && c->share->rbos.count(rbo)) bt = c->share->rbos[rbo].backing_tex;
  u32 fbo_id = (target == GL_READ_FRAMEBUFFER_V) ? c->cur_read_fbo : c->cur_draw_fbo;
  if (!fbo_id) return;
  auto& f = c->fbos[fbo_id];
  if (attach >= GL_COLOR_ATTACHMENT0_V && attach < GL_COLOR_ATTACHMENT0_V + 8u) {
    f.color_tex[attach - GL_COLOR_ATTACHMENT0_V] = bt;
  } else if (attach == GL_DEPTH_ATTACHMENT_V || attach == GL_DEPTH_STENCIL_ATTACHMENT_V) {
    f.depth_tex = bt;
    if (attach == GL_DEPTH_STENCIL_ATTACHMENT_V) f.stencil_tex = bt;
  }
  f.dirty = true;
}
u8 TRT_GUEST_ABI trt_glIsFramebuffer(u32 fbo) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  return (c && fbo && c->fbos.count(fbo) && c->fbos[fbo].alive) ? 1 : 0;
}
u8 TRT_GUEST_ABI trt_glIsRenderbuffer(u32 rbo) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  return (c && rbo && c->share->rbos.count(rbo) &&
          c->share->rbos[rbo].alive) ? 1 : 0;
}
void TRT_GUEST_ABI trt_glGetRenderbufferParameteriv(u32, u32 pname,
                                                    int* params) {
  if (!params) return;
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  *params = 0;
  if (!c || !c->cur_rbo || !c->share->rbos.count(c->cur_rbo)) return;
  const auto& r = c->share->rbos[c->cur_rbo];
  switch (pname) {
    case 0x8D42: *params = (int)r.w; break;   // RENDERBUFFER_WIDTH
    case 0x8D43: *params = (int)r.h; break;   // RENDERBUFFER_HEIGHT
    case 0x8D44: *params = 0x8058; break;     // INTERNAL_FORMAT RGBA8
    case 0x8CAB: *params = 0; break;          // SAMPLES
    case 0x8D50: case 0x8D51: case 0x8D52: case 0x8D53:
      *params = 8; break;                     // R/G/B/A_SIZE
    case 0x8D54: *params = 24; break;         // DEPTH_SIZE
    case 0x8D55: *params = 8; break;          // STENCIL_SIZE
    default: *params = 0; break;
  }
}
void TRT_GUEST_ABI trt_glFramebufferTextureLayer(u32 target, u32 attach,
                                                 u32 tex, int level,
                                                 int layer) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  u32 fbo_id = (target == GL_READ_FRAMEBUFFER_V) ? c->cur_read_fbo
                                                 : c->cur_draw_fbo;
  if (!fbo_id) return;
  auto& f = c->fbos[fbo_id];
  if (attach >= GL_COLOR_ATTACHMENT0_V &&
      attach < GL_COLOR_ATTACHMENT0_V + 8u) {
    u32 slot = attach - GL_COLOR_ATTACHMENT0_V;
    f.color_tex[slot] = tex;
    f.color_mip[slot] = (u32)std::max(0, level);
    f.color_layer[slot] = (u32)std::max(0, layer);
    if (slot + 1 > f.draw_buf_count) f.draw_buf_count = slot + 1;
  } else if (attach == GL_DEPTH_ATTACHMENT_V ||
             attach == GL_DEPTH_STENCIL_ATTACHMENT_V) {
    f.depth_tex = tex;
    if (attach == GL_DEPTH_STENCIL_ATTACHMENT_V) f.stencil_tex = tex;
  } else if (attach == GL_STENCIL_ATTACHMENT_V) {
    f.stencil_tex = tex;
  }
  f.dirty = true;
}
void TRT_GUEST_ABI trt_glFramebufferTexture1D(u32 target, u32 attach, u32,
                                              u32 tex, int level) {
  trt_glFramebufferTextureLayer(target, attach, tex, level, 0);
}
void TRT_GUEST_ABI trt_glFramebufferTexture3D(u32 target, u32 attach, u32,
                                              u32 tex, int level, int zoffset) {
  trt_glFramebufferTextureLayer(target, attach, tex, level, zoffset);
}
// The transfer hooks use tightly packed RGBA8 rows, independent of client
// pixel store state. Don't overwrite unrelated texels via a stale CPU mirror.
void TRT_GUEST_ABI trt_glBlitFramebuffer(int sx0, int sy0, int sx1, int sy1,
                                         int dx0, int dy0, int dx1, int dy1,
                                         u32 mask, u32 filter) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  if (filter != 0x2600 && filter != 0x2601) { set_gl_err(c, GL_INVALID_ENUM_V); return; }
  if (mask & ~0x4500u) { set_gl_err(c, GL_INVALID_VALUE_V); return; }
  if (!mask) return;
  if (mask != 0x4000u) { set_gl_err(c, GL_INVALID_OPERATION_V); return; }
  const i64 sw = (i64)sx1 - sx0, sh = (i64)sy1 - sy0;
  const i64 dw = (i64)dx1 - dx0, dh = (i64)dy1 - dy0;
  if (!sw || !sh || !dw || !dh) return;
  if (sw < -16384 || sw > 16384 || sh < -16384 || sh > 16384 ||
      dw < -16384 || dw > 16384 || dh < -16384 || dh > 16384) {
    set_gl_err(c, GL_OUT_OF_MEMORY_V); return;
  }
  auto supported = [&](u32 id) {
    if (!id) return true;
    auto it = c->fbos.find(id);
    return it != c->fbos.end() && it->second.color_tex[0] &&
           !it->second.color_mip[0] && !it->second.color_layer[0];
  };
  if (!supported(c->cur_read_fbo) || !supported(c->cur_draw_fbo)) {
    set_gl_err(c, GL_INVALID_FRAMEBUFFER_OPERATION_V); return;
  }
  if (!g_gl_hooks_set || !g_gl_hooks.read_pixels || !g_gl_hooks.write_pixels) {
    set_gl_err(c, GL_INVALID_OPERATION_V); return;
  }
  const int asw = (int)(sw < 0 ? -sw : sw), ash = (int)(sh < 0 ? -sh : sh);
  const int adw = (int)(dw < 0 ? -dw : dw), adh = (int)(dh < 0 ? -dh : dh);
  if (asw * ash > 16777216 || adw * adh > 16777216) {
    set_gl_err(c, GL_OUT_OF_MEMORY_V); return;
  }
  std::vector<u8> src, dst;
  try {
    src.resize((size_t)asw * ash * 4);
    dst.resize((size_t)adw * adh * 4);
  } catch (const std::bad_alloc&) {
    set_gl_err(c, GL_OUT_OF_MEMORY_V); return;
  }
  if (!g_gl_hooks.read_pixels(c->cur_read_fbo, std::min(sx0, sx1),
                               std::min(sy0, sy1), asw, ash, src.data(), g_gl_hooks.user)) {
    set_gl_err(c, GL_INVALID_OPERATION_V); return;
  }
  const bool linear = filter == 0x2601;  // GL_LINEAR
  for (int y = 0; y < adh; ++y) {
    float fy = ((float)y + 0.5f) * (float)ash / (float)adh - 0.5f;
    if (sh < 0) fy = (float)(ash - 1) - fy;
    if (dh < 0) fy = (float)(ash - 1) - fy;
    for (int x = 0; x < adw; ++x) {
      float fx = ((float)x + 0.5f) * (float)asw / (float)adw - 0.5f;
      if (sw < 0) fx = (float)(asw - 1) - fx;
      if (dw < 0) fx = (float)(asw - 1) - fx;
      u8* out = dst.data() + ((size_t)y * adw + x) * 4;
      if (!linear) {
        int ix = (int)(fx + 0.5f), iy = (int)(fy + 0.5f);
        ix = std::max(0, std::min(asw - 1, ix));
        iy = std::max(0, std::min(ash - 1, iy));
        memcpy(out, src.data() + ((size_t)iy * asw + ix) * 4, 4);
      } else {
        float cx = std::max(0.0f, std::min((float)(asw - 1), fx));
        float cy = std::max(0.0f, std::min((float)(ash - 1), fy));
        const int x0 = (int)cx, y0 = (int)cy;
        const int x1 = std::min(asw - 1, x0 + 1), y1 = std::min(ash - 1, y0 + 1);
        const float wx = cx - (float)x0, wy = cy - (float)y0;
        for (int ch = 0; ch < 4; ++ch) {
          const float v00 = src[((size_t)y0 * asw + x0) * 4 + ch];
          const float v10 = src[((size_t)y0 * asw + x1) * 4 + ch];
          const float v01 = src[((size_t)y1 * asw + x0) * 4 + ch];
          const float v11 = src[((size_t)y1 * asw + x1) * 4 + ch];
          const float top = v00 + (v10 - v00) * wx;
          const float bot = v01 + (v11 - v01) * wx;
          out[ch] = (u8)(top + (bot - top) * wy + 0.5f);
        }
      }
    }
  }
  if (!g_gl_hooks.write_pixels(c->cur_draw_fbo, std::min(dx0, dx1), std::min(dy0, dy1),
                               adw, adh, dst.data(), g_gl_hooks.user))
    set_gl_err(c, GL_INVALID_OPERATION_V);
}

void TRT_GUEST_ABI trt_glBindImageTexture(u32 unit, u32 tex, int, u8, int, u32, u32) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) if (unit < 8u) c->bound_image[unit] = tex;
}
void TRT_GUEST_ABI trt_glMemoryBarrier(u32) {}
void TRT_GUEST_ABI trt_glDispatchCompute(u32 gx, u32 gy, u32 gz) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  auto it = c->share->progs.find(c->cur_prog);
  if (c->cur_prog == 0 || it == c->share->progs.end() || !it->second.linked ||
      !it->second.cs_res.ok) {
    set_gl_err(c, GL_INVALID_OPERATION_V);
    return;
  }
  if (g_gl_hooks_set && g_gl_hooks.dispatch_compute) {
    trt_gl_sampler_slot texs[16] = {};
    trt_gl_ubo_slot ubos[14] = {};
    u32 tc = 0, uc = 0;
    for (const auto& u : it->second.uniforms) {
      if (u.is_sampler && u.cs_tex >= 0 && u.cs_tex < 16) {
        u32 unit = (u32)std::max(0, std::min(31, u.sampler_unit));
        texs[u.cs_tex].gl_tex = c->bound_tex_2d[unit];
        tc = std::max(tc, (u32)u.cs_tex + 1u);
      }
    }
    for (const auto& ub : it->second.ubos) {
      if (ub.slot < 14 && ub.block_binding < 16 && c->ubo_binds[ub.block_binding].buf) {
        const auto& b = c->ubo_binds[ub.block_binding];
        auto bit = c->share->bufs.find(b.buf);
        if (bit != c->share->bufs.end()) sync_buf_to_host(b.buf, bit->second);
        ubos[ub.slot] = {b.buf, b.off, b.sz};
        uc = std::max(uc, ub.slot + 1u);
      }
    }
    g_gl_hooks.dispatch_compute(
        c->cur_prog, gx, gy, gz,
        it->second.cs_cb0.data(), (u32)it->second.cs_cb0.size(),
        texs, tc, ubos, uc, c->bound_image, 8, g_gl_hooks.user);
  }
}

void* TRT_GUEST_ABI trt_glFenceSync(u32, u32) { return (void*)(uintptr_t)0x51510001u; }
void TRT_GUEST_ABI trt_glDeleteSync(void*) {}
u32 TRT_GUEST_ABI trt_glClientWaitSync(void*, u32, u64) { return GL_ALREADY_SIGNALED_V; }
void TRT_GUEST_ABI trt_glWaitSync(void*, u32, u64) {}
void TRT_GUEST_ABI trt_glGetSynciv(void*, u32 pname, int, int* len, int* val) {
  if (val) *val = (pname == GL_SYNC_STATUS_V) ? (int)GL_SIGNALED_V : 0;
  if (len) *len = 1;
}
static u64 gl_monotonic_ns() {
  return (u64)std::chrono::duration_cast<std::chrono::nanoseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}
static bool gl_begin_query_target(u32 target) {
  return target == GL_SAMPLES_PASSED_V || target == GL_ANY_SAMPLES_PASSED_V ||
         target == GL_ANY_SAMPLES_PASSED_CONSERVATIVE_V ||
         target == GL_PRIMITIVES_GENERATED_V ||
         target == GL_TRANSFORM_FEEDBACK_PRIMITIVES_WRITTEN_V ||
         target == GL_TIME_ELAPSED_V;
}
void TRT_GUEST_ABI trt_glGenQueries(int n, u32* ids) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c || !ids) return;
  if (n < 0) { set_gl_err(c, GL_INVALID_VALUE_V); return; }
  for (int i = 0; i < n; ++i) {
    ids[i] = c->next_query++;
    c->queries[ids[i]] = {};
  }
}
void TRT_GUEST_ABI trt_glDeleteQueries(int n, const u32* ids) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c || !ids) return;
  if (n < 0) { set_gl_err(c, GL_INVALID_VALUE_V); return; }
  for (int i = 0; i < n; ++i) {
    auto q = c->queries.find(ids[i]);
    if (q == c->queries.end()) continue;
    if (q->second.active) c->active_queries.erase(q->second.target);
    c->queries.erase(q);
  }
}
u8 TRT_GUEST_ABI trt_glIsQuery(u32 id) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  return c && c->queries.count(id) ? 1 : 0;
}
void TRT_GUEST_ABI trt_glBeginQuery(u32 target, u32 id) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  if (!gl_begin_query_target(target)) { set_gl_err(c, GL_INVALID_ENUM_V); return; }
  if (id == 0 || c->active_queries.count(target)) {
    set_gl_err(c, GL_INVALID_OPERATION_V);
    return;
  }
  auto& q = c->queries[id];
  if (q.active) { set_gl_err(c, GL_INVALID_OPERATION_V); return; }
  q.target = target;
  q.start_ns = gl_monotonic_ns();
  q.result = 0;
  q.active = true;
  q.available = false;
  c->active_queries[target] = id;
}
void TRT_GUEST_ABI trt_glEndQuery(u32 target) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  if (!gl_begin_query_target(target)) { set_gl_err(c, GL_INVALID_ENUM_V); return; }
  auto active = c->active_queries.find(target);
  if (active == c->active_queries.end()) {
    set_gl_err(c, GL_INVALID_OPERATION_V);
    return;
  }
  auto& q = c->queries[active->second];
  // The D3D11 hooks expose no occlusion/primitive counters; those targets
  // report zero counter bits in glGetQueryiv. Timer queries measure the
  // monotonic wall time around the synchronous bridge submissions.
  q.result = target == GL_TIME_ELAPSED_V ? gl_monotonic_ns() - q.start_ns : 0;
  q.active = false;
  q.available = true;
  c->active_queries.erase(active);
}
void TRT_GUEST_ABI trt_glQueryCounter(u32 id, u32 target) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c) return;
  if (target != GL_TIMESTAMP_V) { set_gl_err(c, GL_INVALID_ENUM_V); return; }
  if (id == 0) { set_gl_err(c, GL_INVALID_OPERATION_V); return; }
  auto& q = c->queries[id];
  if (q.active) { set_gl_err(c, GL_INVALID_OPERATION_V); return; }
  q.target = target;
  q.result = gl_monotonic_ns();
  q.available = true;
}
void TRT_GUEST_ABI trt_glGetQueryiv(u32 target, u32 pname, int* params) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (!c || !params) return;
  if (!gl_begin_query_target(target) && target != GL_TIMESTAMP_V) {
    set_gl_err(c, GL_INVALID_ENUM_V);
    return;
  }
  if (pname == GL_CURRENT_QUERY_V) {
    auto it = c->active_queries.find(target);
    *params = it == c->active_queries.end() ? 0 : (int)it->second;
  } else if (pname == GL_QUERY_COUNTER_BITS_V) {
    *params = target == GL_TIME_ELAPSED_V || target == GL_TIMESTAMP_V ? 64 : 0;
  } else {
    set_gl_err(c, GL_INVALID_ENUM_V);
  }
}
static u64 gl_query_object_value(wgl_ctx* c, u32 id, u32 pname) {
  auto it = c->queries.find(id);
  if (pname == GL_QUERY_RESULT_AVAILABLE_V)
    return it == c->queries.end() || it->second.available ? 1 : 0;
  if (pname == GL_QUERY_RESULT_V)
    return it == c->queries.end() ? 0 : it->second.result;
  set_gl_err(c, GL_INVALID_ENUM_V);
  return 0;
}
void TRT_GUEST_ABI trt_glGetQueryObjectiv(u32 q, u32 pname, int* params) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (c && params) *params = (int)gl_query_object_value(c, q, pname);
}
void TRT_GUEST_ABI trt_glGetQueryObjectuiv(u32 q, u32 pname, u32* params) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (c && params) *params = (u32)gl_query_object_value(c, q, pname);
}
void TRT_GUEST_ABI trt_glGetQueryObjecti64v(u32 q, u32 pname, i64* params) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (c && params) *params = (i64)gl_query_object_value(c, q, pname);
}
void TRT_GUEST_ABI trt_glGetQueryObjectui64v(u32 q, u32 pname, u64* params) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  wgl_ctx* c = cur_ctx();
  if (c && params) *params = gl_query_object_value(c, q, pname);
}
void TRT_GUEST_ABI trt_glDebugMessageCallback(void*, void*) {}
void TRT_GUEST_ABI trt_glDebugMessageControl(u32, u32, u32, int, const u32*, u8) {}

// ---- Full procedure lookup table (exports + wglGetProcAddress) -------------
const gl_proc_entry k_all_gl_procs[] = {
    {"wglCreateContext", (void*)&trt_wglCreateContext},
    {"wglCreateLayerContext", (void*)&trt_wglCreateLayerContext},
    {"wglCreateContextAttribsARB", (void*)&trt_wglCreateContextAttribsARB},
    {"wglDeleteContext", (void*)&trt_wglDeleteContext},
    {"wglMakeCurrent", (void*)&trt_wglMakeCurrent},
    {"wglGetCurrentContext", (void*)&trt_wglGetCurrentContext},
    {"wglGetCurrentDC", (void*)&trt_wglGetCurrentDC},
    {"wglShareLists", (void*)&trt_wglShareLists},
    {"wglCopyContext", (void*)&trt_wglCopyContext},
    {"wglUseFontBitmapsA", (void*)&trt_wglUseFontBitmapsA},
    {"wglUseFontBitmapsW", (void*)&trt_wglUseFontBitmapsW},
    {"wglSwapLayerBuffers", (void*)&trt_wglSwapLayerBuffers},
    {"wglSwapBuffers", (void*)&trt_wglSwapBuffers},
    {"wglChoosePixelFormat", (void*)&trt_wglChoosePixelFormat},
    {"wglSetPixelFormat", (void*)&trt_wglSetPixelFormat},
    {"wglGetPixelFormat", (void*)&trt_wglGetPixelFormat},
    {"wglDescribePixelFormat", (void*)&trt_wglDescribePixelFormat},
    {"wglGetExtensionsStringARB", (void*)&trt_wglGetExtensionsStringARB},
    {"wglGetExtensionsStringEXT", (void*)&trt_wglGetExtensionsStringEXT},
    {"wglChoosePixelFormatARB", (void*)&trt_wglChoosePixelFormatARB},
    {"wglGetPixelFormatAttribivARB", (void*)&trt_wglGetPixelFormatAttribivARB},
    {"wglSwapIntervalEXT", (void*)&trt_wglSwapIntervalEXT},
    {"wglGetSwapIntervalEXT", (void*)&trt_wglGetSwapIntervalEXT},
    {"wglGetProcAddress", (void*)&trt_wglGetProcAddress},

    {"glGetError", (void*)&trt_glGetError},
    {"glGetString", (void*)&trt_glGetString},
    {"glGetStringi", (void*)&trt_glGetStringi},
    {"glGetIntegerv", (void*)&trt_glGetIntegerv},
    {"glGetInteger64v", (void*)&trt_glGetInteger64v},
    {"glGetIntegeri_v", (void*)&trt_glGetIntegeri_v},
    {"glGetBooleanv", (void*)&trt_glGetBooleanv},
    {"glGetFloatv", (void*)&trt_glGetFloatv},
    {"glGetDoublev", (void*)&trt_glGetDoublev},
    {"glEnable", (void*)&trt_glEnable},
    {"glDisable", (void*)&trt_glDisable},
    {"glIsEnabled", (void*)&trt_glIsEnabled},
    {"glViewport", (void*)&trt_glViewport},
    {"glScissor", (void*)&trt_glScissor},
    {"glDepthRange", (void*)&trt_glDepthRange},
    {"glDepthRangef", (void*)&trt_glDepthRangef},
    {"glClearColor", (void*)&trt_glClearColor},
    {"glClearAccum", (void*)&trt_glClearAccum},
    {"glClearIndex", (void*)&trt_glClearIndex},
    {"glClipPlane", (void*)&trt_glClipPlane},
    {"glFeedbackBuffer", (void*)&trt_glFeedbackBuffer},
    {"glIndexMask", (void*)&trt_glIndexMask},
    {"glInitNames", (void*)&trt_glInitNames},
    {"glLighti", (void*)&trt_glLighti},
    {"glLineStipple", (void*)&trt_glLineStipple},
    {"glLoadName", (void*)&trt_glLoadName},
    {"glMateriali", (void*)&trt_glMateriali},
    {"glPassThrough", (void*)&trt_glPassThrough},
    {"glPolygonStipple", (void*)&trt_glPolygonStipple},
    {"glPopName", (void*)&trt_glPopName},
    {"glPushName", (void*)&trt_glPushName},
    {"glRenderMode", (void*)&trt_glRenderMode},
    {"glSelectBuffer", (void*)&trt_glSelectBuffer},
    {"glTexGend", (void*)&trt_glTexGend},
    {"glTexGendv", (void*)&trt_glTexGendv},
    {"glTexGenf", (void*)&trt_glTexGenf},
    {"glGetPolygonStipple", (void*)&trt_glGetPolygonStipple},
    {"glGetClipPlane", (void*)&trt_glGetClipPlane},
    {"glClearDepth", (void*)&trt_glClearDepth},
    {"glClearDepthf", (void*)&trt_glClearDepthf},
    {"glClearStencil", (void*)&trt_glClearStencil},
    {"glClear", (void*)&trt_glClear},
    {"glColorMask", (void*)&trt_glColorMask},
    {"glDepthMask", (void*)&trt_glDepthMask},
    {"glDepthFunc", (void*)&trt_glDepthFunc},
    {"glCullFace", (void*)&trt_glCullFace},
    {"glFrontFace", (void*)&trt_glFrontFace},
    {"glPolygonMode", (void*)&trt_glPolygonMode},
    {"glBlendFunc", (void*)&trt_glBlendFunc},
    {"glBlendFuncSeparate", (void*)&trt_glBlendFuncSeparate},
    {"glBlendEquation", (void*)&trt_glBlendEquation},
    {"glBlendEquationSeparate", (void*)&trt_glBlendEquationSeparate},
    {"glBlendColor", (void*)&trt_glBlendColor},
    {"glAlphaFunc", (void*)&trt_glAlphaFunc},
    {"glStencilFunc", (void*)&trt_glStencilFunc},
    {"glStencilMask", (void*)&trt_glStencilMask},
    {"glStencilOp", (void*)&trt_glStencilOp},
    {"glStencilFuncSeparate", (void*)&trt_glStencilFuncSeparate},
    {"glStencilOpSeparate", (void*)&trt_glStencilOpSeparate},
    {"glStencilMaskSeparate", (void*)&trt_glStencilMaskSeparate},
    {"glPixelStorei", (void*)&trt_glPixelStorei},
    {"glPixelStoref", (void*)&trt_glPixelStoref},
    {"glFogf", (void*)&trt_glFogf},
    {"glFogi", (void*)&trt_glFogi},
    {"glFogfv", (void*)&trt_glFogfv},
    {"glLightfv", (void*)&trt_glLightfv},
    {"glLightf", (void*)&trt_glLightf},
    {"glLightModelfv", (void*)&trt_glLightModelfv},
    {"glLightModelf", (void*)&trt_glLightModelf},
    {"glLightModeli", (void*)&trt_glLightModeli},
    {"glMaterialfv", (void*)&trt_glMaterialfv},
    {"glMaterialf", (void*)&trt_glMaterialf},
    {"glReadPixels", (void*)&trt_glReadPixels},
    {"glRectd", (void*)&trt_glRectd},
    {"glRectdv", (void*)&trt_glRectdv},
    {"glRectf", (void*)&trt_glRectf},
    {"glRectfv", (void*)&trt_glRectfv},
    {"glRecti", (void*)&trt_glRecti},
    {"glRectiv", (void*)&trt_glRectiv},
    {"glRects", (void*)&trt_glRects},
    {"glRectsv", (void*)&trt_glRectsv},
    {"glHint", (void*)&trt_glHint},
    {"glFinish", (void*)&trt_glFinish},
    {"glFlush", (void*)&trt_glFlush},
    {"glPolygonOffset", (void*)&trt_glPolygonOffset},
    {"glLineWidth", (void*)&trt_glLineWidth},
    {"glPointSize", (void*)&trt_glPointSize},
    {"glShadeModel", (void*)&trt_glShadeModel},
    {"glReadBuffer", (void*)&trt_glReadBuffer},
    {"glDrawBuffer", (void*)&trt_glDrawBuffer},
    {"glDrawBuffers", (void*)&trt_glDrawBuffers},
    {"glPushAttrib", (void*)&trt_glPushAttrib},
    {"glPopAttrib", (void*)&trt_glPopAttrib},
    {"glPushClientAttrib", (void*)&trt_glPushClientAttrib},
    {"glPopClientAttrib", (void*)&trt_glPopClientAttrib},

    {"glMatrixMode", (void*)&trt_glMatrixMode},
    {"glLoadIdentity", (void*)&trt_glLoadIdentity},
    {"glLoadMatrixf", (void*)&trt_glLoadMatrixf},
    {"glLoadMatrixd", (void*)&trt_glLoadMatrixd},
    {"glMultMatrixf", (void*)&trt_glMultMatrixf},
    {"glMultMatrixd", (void*)&trt_glMultMatrixd},
    {"glLoadTransposeMatrixf", (void*)&trt_glLoadTransposeMatrixf},
    {"glLoadTransposeMatrixd", (void*)&trt_glLoadTransposeMatrixd},
    {"glMultTransposeMatrixf", (void*)&trt_glMultTransposeMatrixf},
    {"glMultTransposeMatrixd", (void*)&trt_glMultTransposeMatrixd},
    {"glPushMatrix", (void*)&trt_glPushMatrix},
    {"glPopMatrix", (void*)&trt_glPopMatrix},
    {"glOrtho", (void*)&trt_glOrtho},
    {"glFrustum", (void*)&trt_glFrustum},
    {"glTranslatef", (void*)&trt_glTranslatef},
    {"glTranslated", (void*)&trt_glTranslated},
    {"glScalef", (void*)&trt_glScalef},
    {"glScaled", (void*)&trt_glScaled},
    {"glRotatef", (void*)&trt_glRotatef},
    {"glRotated", (void*)&trt_glRotated},

    {"glBegin", (void*)&trt_glBegin},
    {"glEnd", (void*)&trt_glEnd},
    {"glVertex2f", (void*)&trt_glVertex2f},
    {"glVertex2i", (void*)&trt_glVertex2i},
    {"glVertex2d", (void*)&trt_glVertex2d},
    {"glVertex2fv", (void*)&trt_glVertex2fv},
    {"glVertex3f", (void*)&trt_glVertex3f},
    {"glVertex3d", (void*)&trt_glVertex3d},
    {"glVertex3fv", (void*)&trt_glVertex3fv},
    {"glVertex4f", (void*)&trt_glVertex4f},
    {"glVertex2dv", (void*)&trt_glVertex2dv},
    {"glVertex2iv", (void*)&trt_glVertex2iv},
    {"glVertex2s", (void*)&trt_glVertex2s},
    {"glVertex2sv", (void*)&trt_glVertex2sv},
    {"glVertex3dv", (void*)&trt_glVertex3dv},
    {"glVertex3i", (void*)&trt_glVertex3i},
    {"glVertex3iv", (void*)&trt_glVertex3iv},
    {"glVertex3s", (void*)&trt_glVertex3s},
    {"glVertex3sv", (void*)&trt_glVertex3sv},
    {"glVertex4d", (void*)&trt_glVertex4d},
    {"glVertex4dv", (void*)&trt_glVertex4dv},
    {"glVertex4i", (void*)&trt_glVertex4i},
    {"glVertex4iv", (void*)&trt_glVertex4iv},
    {"glVertex4s", (void*)&trt_glVertex4s},
    {"glVertex4sv", (void*)&trt_glVertex4sv},
    {"glVertex4fv", (void*)&trt_glVertex4fv},
    {"glNormal3f", (void*)&trt_glNormal3f},
    {"glNormal3fv", (void*)&trt_glNormal3fv},
    {"glNormal3b", (void*)&trt_glNormal3b},
    {"glNormal3bv", (void*)&trt_glNormal3bv},
    {"glNormal3d", (void*)&trt_glNormal3d},
    {"glNormal3dv", (void*)&trt_glNormal3dv},
    {"glNormal3i", (void*)&trt_glNormal3i},
    {"glNormal3iv", (void*)&trt_glNormal3iv},
    {"glNormal3s", (void*)&trt_glNormal3s},
    {"glNormal3sv", (void*)&trt_glNormal3sv},
    {"glColor3f", (void*)&trt_glColor3f},
    {"glColor4f", (void*)&trt_glColor4f},
    {"glColor3fv", (void*)&trt_glColor3fv},
    {"glColor4fv", (void*)&trt_glColor4fv},
    {"glColor3ub", (void*)&trt_glColor3ub},
    {"glColor4ub", (void*)&trt_glColor4ub},
    {"glColor4ubv", (void*)&trt_glColor4ubv},
    {"glColor3ubv", (void*)&trt_glColor3ubv},
    {"glColor3b", (void*)&trt_glColor3b},
    {"glColor3bv", (void*)&trt_glColor3bv},
    {"glColor3d", (void*)&trt_glColor3d},
    {"glColor3dv", (void*)&trt_glColor3dv},
    {"glColor3i", (void*)&trt_glColor3i},
    {"glColor3iv", (void*)&trt_glColor3iv},
    {"glColor3s", (void*)&trt_glColor3s},
    {"glColor3sv", (void*)&trt_glColor3sv},
    {"glColor3ui", (void*)&trt_glColor3ui},
    {"glColor3uiv", (void*)&trt_glColor3uiv},
    {"glColor3us", (void*)&trt_glColor3us},
    {"glColor3usv", (void*)&trt_glColor3usv},
    {"glColor4b", (void*)&trt_glColor4b},
    {"glColor4bv", (void*)&trt_glColor4bv},
    {"glColor4d", (void*)&trt_glColor4d},
    {"glColor4dv", (void*)&trt_glColor4dv},
    {"glColor4i", (void*)&trt_glColor4i},
    {"glColor4iv", (void*)&trt_glColor4iv},
    {"glColor4s", (void*)&trt_glColor4s},
    {"glColor4sv", (void*)&trt_glColor4sv},
    {"glColor4ui", (void*)&trt_glColor4ui},
    {"glColor4uiv", (void*)&trt_glColor4uiv},
    {"glColor4us", (void*)&trt_glColor4us},
    {"glColor4usv", (void*)&trt_glColor4usv},
    {"glTexCoord4f", (void*)&trt_glTexCoord4f},
    {"glTexCoord4fv", (void*)&trt_glTexCoord4fv},
    {"glTexCoord4d", (void*)&trt_glTexCoord4d},
    {"glTexCoord4dv", (void*)&trt_glTexCoord4dv},
    {"glTexCoord4i", (void*)&trt_glTexCoord4i},
    {"glTexCoord4iv", (void*)&trt_glTexCoord4iv},
    {"glTexCoord4s", (void*)&trt_glTexCoord4s},
    {"glTexCoord4sv", (void*)&trt_glTexCoord4sv},
    {"glTexCoord2f", (void*)&trt_glTexCoord2f},
    {"glTexCoord2d", (void*)&trt_glTexCoord2d},
    {"glTexCoord2fv", (void*)&trt_glTexCoord2fv},
    {"glTexCoord1d", (void*)&trt_glTexCoord1d},
    {"glTexCoord1dv", (void*)&trt_glTexCoord1dv},
    {"glTexCoord1f", (void*)&trt_glTexCoord1f},
    {"glTexCoord1fv", (void*)&trt_glTexCoord1fv},
    {"glTexCoord1i", (void*)&trt_glTexCoord1i},
    {"glTexCoord1iv", (void*)&trt_glTexCoord1iv},
    {"glTexCoord1s", (void*)&trt_glTexCoord1s},
    {"glTexCoord1sv", (void*)&trt_glTexCoord1sv},
    {"glTexCoord2dv", (void*)&trt_glTexCoord2dv},
    {"glTexCoord2i", (void*)&trt_glTexCoord2i},
    {"glTexCoord2iv", (void*)&trt_glTexCoord2iv},
    {"glTexCoord2s", (void*)&trt_glTexCoord2s},
    {"glTexCoord2sv", (void*)&trt_glTexCoord2sv},
    {"glTexCoord3d", (void*)&trt_glTexCoord3d},
    {"glTexCoord3dv", (void*)&trt_glTexCoord3dv},
    {"glTexCoord3f", (void*)&trt_glTexCoord3f},
    {"glTexCoord3fv", (void*)&trt_glTexCoord3fv},
    {"glTexCoord3i", (void*)&trt_glTexCoord3i},
    {"glTexCoord3iv", (void*)&trt_glTexCoord3iv},
    {"glTexCoord3s", (void*)&trt_glTexCoord3s},
    {"glTexCoord3sv", (void*)&trt_glTexCoord3sv},
    {"glMultiTexCoord2f", (void*)&trt_glMultiTexCoord2f},
    {"glMultiTexCoord2fARB", (void*)&trt_glMultiTexCoord2f},
    {"glMultiTexCoord4f", (void*)&trt_glMultiTexCoord4f},
    {"glMultiTexCoord4fv", (void*)&trt_glMultiTexCoord4fv},
    {"glMultiTexCoord4d", (void*)&trt_glMultiTexCoord4d},
    {"glMultiTexCoord4dv", (void*)&trt_glMultiTexCoord4dv},
    {"glMultiTexCoord4i", (void*)&trt_glMultiTexCoord4i},
    {"glMultiTexCoord4iv", (void*)&trt_glMultiTexCoord4iv},
    {"glMultiTexCoord4s", (void*)&trt_glMultiTexCoord4s},
    {"glMultiTexCoord4sv", (void*)&trt_glMultiTexCoord4sv},
    {"glIndexf", (void*)&trt_glIndexf},
    {"glIndexfv", (void*)&trt_glIndexfv},
    {"glIndexd", (void*)&trt_glIndexd},
    {"glIndexdv", (void*)&trt_glIndexdv},
    {"glIndexi", (void*)&trt_glIndexi},
    {"glIndexiv", (void*)&trt_glIndexiv},
    {"glIndexs", (void*)&trt_glIndexs},
    {"glIndexsv", (void*)&trt_glIndexsv},
    {"glEdgeFlag", (void*)&trt_glEdgeFlag},
    {"glEdgeFlagv", (void*)&trt_glEdgeFlagv},
    {"glRasterPos2d", (void*)&trt_glRasterPos2d},
    {"glRasterPos2dv", (void*)&trt_glRasterPos2dv},
    {"glRasterPos2f", (void*)&trt_glRasterPos2f},
    {"glRasterPos2fv", (void*)&trt_glRasterPos2fv},
    {"glRasterPos2i", (void*)&trt_glRasterPos2i},
    {"glRasterPos2iv", (void*)&trt_glRasterPos2iv},
    {"glRasterPos2s", (void*)&trt_glRasterPos2s},
    {"glRasterPos2sv", (void*)&trt_glRasterPos2sv},
    {"glRasterPos3d", (void*)&trt_glRasterPos3d},
    {"glRasterPos3dv", (void*)&trt_glRasterPos3dv},
    {"glRasterPos3f", (void*)&trt_glRasterPos3f},
    {"glRasterPos3fv", (void*)&trt_glRasterPos3fv},
    {"glRasterPos3i", (void*)&trt_glRasterPos3i},
    {"glRasterPos3iv", (void*)&trt_glRasterPos3iv},
    {"glRasterPos3s", (void*)&trt_glRasterPos3s},
    {"glRasterPos3sv", (void*)&trt_glRasterPos3sv},
    {"glRasterPos4d", (void*)&trt_glRasterPos4d},
    {"glRasterPos4dv", (void*)&trt_glRasterPos4dv},
    {"glRasterPos4f", (void*)&trt_glRasterPos4f},
    {"glRasterPos4fv", (void*)&trt_glRasterPos4fv},
    {"glRasterPos4i", (void*)&trt_glRasterPos4i},
    {"glRasterPos4iv", (void*)&trt_glRasterPos4iv},
    {"glRasterPos4s", (void*)&trt_glRasterPos4s},
    {"glRasterPos4sv", (void*)&trt_glRasterPos4sv},
    {"glBitmap", (void*)&trt_glBitmap},
    {"glLogicOp", (void*)&trt_glLogicOp},
    {"glFogCoordf", (void*)&trt_glFogCoordf},
    {"glFogCoordfv", (void*)&trt_glFogCoordfv},
    {"glFogCoordd", (void*)&trt_glFogCoordd},
    {"glFogCoorddv", (void*)&trt_glFogCoorddv},
    {"glPointParameterf", (void*)&trt_glPointParameterf},
    {"glPointParameterfv", (void*)&trt_glPointParameterfv},
    {"glPointParameteri", (void*)&trt_glPointParameteri},
    {"glPointParameteriv", (void*)&trt_glPointParameteriv},

    {"glGenLists", (void*)&trt_glGenLists},
    {"glDeleteLists", (void*)&trt_glDeleteLists},
    {"glNewList", (void*)&trt_glNewList},
    {"glEndList", (void*)&trt_glEndList},
    {"glCallList", (void*)&trt_glCallList},
    {"glListBase", (void*)&trt_glListBase},
    {"glCallLists", (void*)&trt_glCallLists},
    {"glIsList", (void*)&trt_glIsList},

    {"glClientActiveTexture", (void*)&trt_glClientActiveTexture},
    {"glClientActiveTextureARB", (void*)&trt_glClientActiveTexture},
    {"glEnableClientState", (void*)&trt_glEnableClientState},
    {"glDisableClientState", (void*)&trt_glDisableClientState},
    {"glVertexPointer", (void*)&trt_glVertexPointer},
    {"glNormalPointer", (void*)&trt_glNormalPointer},
    {"glColorPointer", (void*)&trt_glColorPointer},
    {"glTexCoordPointer", (void*)&trt_glTexCoordPointer},

    {"glDrawArrays", (void*)&trt_glDrawArrays},
    {"glDrawArraysInstanced", (void*)&trt_glDrawArraysInstanced},
    {"glDrawArraysInstancedARB", (void*)&trt_glDrawArraysInstanced},
    {"glDrawElements", (void*)&trt_glDrawElements},
    {"glDrawElementsInstanced", (void*)&trt_glDrawElementsInstanced},
    {"glDrawElementsInstancedARB", (void*)&trt_glDrawElementsInstanced},
    {"glDrawElementsBaseVertex", (void*)&trt_glDrawElementsBaseVertex},
    {"glDrawElementsInstancedBaseVertex", (void*)&trt_glDrawElementsInstancedBaseVertex},
    {"glDrawRangeElements", (void*)&trt_glDrawRangeElements},
    {"glMultiDrawArrays", (void*)&trt_glMultiDrawArrays},
    {"glMultiDrawElements", (void*)&trt_glMultiDrawElements},

    {"glActiveTexture", (void*)&trt_glActiveTexture},
    {"glActiveTextureARB", (void*)&trt_glActiveTexture},
    {"glGenTextures", (void*)&trt_glGenTextures},
    {"glDeleteTextures", (void*)&trt_glDeleteTextures},
    {"glIsTexture", (void*)&trt_glIsTexture},
    {"glBindTexture", (void*)&trt_glBindTexture},
    {"glTexImage2D", (void*)&trt_glTexImage2D},
    {"glTexSubImage1D", (void*)&trt_glTexSubImage1D},
    {"glTexSubImage2D", (void*)&trt_glTexSubImage2D},
    {"glTexImage1D", (void*)&trt_glTexImage1D},
    {"glTexStorage2D", (void*)&trt_glTexStorage2D},
    {"glCompressedTexImage2D", (void*)&trt_glCompressedTexImage2D},
    {"glCompressedTexImage2DARB", (void*)&trt_glCompressedTexImage2D},
    {"glGenerateMipmap", (void*)&trt_glGenerateMipmap},
    {"glGenerateMipmapEXT", (void*)&trt_glGenerateMipmap},
    {"glTexParameteri", (void*)&trt_glTexParameteri},
    {"glTexParameterf", (void*)&trt_glTexParameterf},
    {"glTexParameteriv", (void*)&trt_glTexParameteriv},
    {"glTexParameterfv", (void*)&trt_glTexParameterfv},
    {"glTexEnvi", (void*)&trt_glTexEnvi},
    {"glTexEnvf", (void*)&trt_glTexEnvf},
    {"glTexEnvfv", (void*)&trt_glTexEnvfv},
    {"glFogiv", (void*)&trt_glFogiv},
    {"glLightModeliv", (void*)&trt_glLightModeliv},
    {"glLightiv", (void*)&trt_glLightiv},
    {"glMaterialiv", (void*)&trt_glMaterialiv},
    {"glTexEnviv", (void*)&trt_glTexEnviv},
    {"glTexGeniv", (void*)&trt_glTexGeniv},
    {"glTexGeni", (void*)&trt_glTexGeni},
    {"glTexGenfv", (void*)&trt_glTexGenfv},
    {"glColorMaterial", (void*)&trt_glColorMaterial},
    {"glGetTexParameteriv", (void*)&trt_glGetTexParameteriv},
    {"glGetTexLevelParameteriv", (void*)&trt_glGetTexLevelParameteriv},
    {"glGetTexParameterfv", (void*)&trt_glGetTexParameterfv},
    {"glGetTexLevelParameterfv", (void*)&trt_glGetTexLevelParameterfv},
    {"glAreTexturesResident", (void*)&trt_glAreTexturesResident},
    {"glPrioritizeTextures", (void*)&trt_glPrioritizeTextures},
    {"glCopyTexImage2D", (void*)&trt_glCopyTexImage2D},
    {"glCopyTexSubImage2D", (void*)&trt_glCopyTexSubImage2D},
    {"glGetTexImage", (void*)&trt_glGetTexImage},

    {"glGenSamplers", (void*)&trt_glGenSamplers},
    {"glDeleteSamplers", (void*)&trt_glDeleteSamplers},
    {"glIsSampler", (void*)&trt_glIsSampler},
    {"glBindSampler", (void*)&trt_glBindSampler},
    {"glSamplerParameteri", (void*)&trt_glSamplerParameteri},
    {"glSamplerParameterf", (void*)&trt_glSamplerParameterf},
    {"glSamplerParameteriv", (void*)&trt_glSamplerParameteriv},
    {"glSamplerParameterfv", (void*)&trt_glSamplerParameterfv},
    {"glSamplerParameterIiv", (void*)&trt_glSamplerParameterIiv},
    {"glSamplerParameterIuiv", (void*)&trt_glSamplerParameterIuiv},
    {"glGetSamplerParameteriv", (void*)&trt_glGetSamplerParameteriv},
    {"glGetSamplerParameterfv", (void*)&trt_glGetSamplerParameterfv},
    {"glGetSamplerParameterIiv", (void*)&trt_glGetSamplerParameterIiv},
    {"glGetSamplerParameterIuiv", (void*)&trt_glGetSamplerParameterIuiv},

    {"glGenBuffers", (void*)&trt_glGenBuffers},
    {"glGenBuffersARB", (void*)&trt_glGenBuffers},
    {"glDeleteBuffers", (void*)&trt_glDeleteBuffers},
    {"glDeleteBuffersARB", (void*)&trt_glDeleteBuffers},
    {"glIsBuffer", (void*)&trt_glIsBuffer},
    {"glBindBuffer", (void*)&trt_glBindBuffer},
    {"glBindBufferARB", (void*)&trt_glBindBuffer},
    {"glBindBufferBase", (void*)&trt_glBindBufferBase},
    {"glBindBufferRange", (void*)&trt_glBindBufferRange},
    {"glBufferData", (void*)&trt_glBufferData},
    {"glBufferDataARB", (void*)&trt_glBufferData},
    {"glBufferSubData", (void*)&trt_glBufferSubData},
    {"glBufferSubDataARB", (void*)&trt_glBufferSubData},
    {"glClearBufferSubData", (void*)&trt_glClearBufferSubData},
    {"glGetBufferSubData", (void*)&trt_glGetBufferSubData},
    {"glMapBuffer", (void*)&trt_glMapBuffer},
    {"glMapBufferARB", (void*)&trt_glMapBuffer},
    {"glMapBufferRange", (void*)&trt_glMapBufferRange},
    {"glFlushMappedBufferRange", (void*)&trt_glFlushMappedBufferRange},
    {"glUnmapBuffer", (void*)&trt_glUnmapBuffer},
    {"glUnmapBufferARB", (void*)&trt_glUnmapBuffer},
    {"glGetBufferParameteriv", (void*)&trt_glGetBufferParameteriv},

    {"glGenVertexArrays", (void*)&trt_glGenVertexArrays},
    {"glDeleteVertexArrays", (void*)&trt_glDeleteVertexArrays},
    {"glBindVertexArray", (void*)&trt_glBindVertexArray},
    {"glIsVertexArray", (void*)&trt_glIsVertexArray},
    {"glEnableVertexAttribArray", (void*)&trt_glEnableVertexAttribArray},
    {"glEnableVertexAttribArrayARB", (void*)&trt_glEnableVertexAttribArray},
    {"glDisableVertexAttribArray", (void*)&trt_glDisableVertexAttribArray},
    {"glDisableVertexAttribArrayARB", (void*)&trt_glDisableVertexAttribArray},
    {"glVertexAttribPointer", (void*)&trt_glVertexAttribPointer},
    {"glVertexAttribPointerARB", (void*)&trt_glVertexAttribPointer},
    {"glVertexAttribIPointer", (void*)&trt_glVertexAttribIPointer},
    {"glVertexAttribDivisor", (void*)&trt_glVertexAttribDivisor},
    {"glVertexAttribDivisorARB", (void*)&trt_glVertexAttribDivisor},
    {"glVertexAttribP1ui", (void*)&trt_glVertexAttribP1ui},
    {"glVertexAttribP2ui", (void*)&trt_glVertexAttribP2ui},
    {"glVertexAttribP3ui", (void*)&trt_glVertexAttribP3ui},
    {"glVertexAttribP4ui", (void*)&trt_glVertexAttribP4ui},
    {"glVertexAttribP1uiv", (void*)&trt_glVertexAttribP1uiv},
    {"glVertexAttribP2uiv", (void*)&trt_glVertexAttribP2uiv},
    {"glVertexAttribP3uiv", (void*)&trt_glVertexAttribP3uiv},
    {"glVertexAttribP4uiv", (void*)&trt_glVertexAttribP4uiv},
    {"glVertexAttrib1f", (void*)&trt_glVertexAttrib1f},
    {"glVertexAttrib2f", (void*)&trt_glVertexAttrib2f},
    {"glVertexAttrib3f", (void*)&trt_glVertexAttrib3f},
    {"glVertexAttrib4f", (void*)&trt_glVertexAttrib4f},
    {"glVertexAttrib4fv", (void*)&trt_glVertexAttrib4fv},
    {"glVertexAttrib2sv", (void*)&trt_glVertexAttrib2sv},
    {"glVertexAttrib3d", (void*)&trt_glVertexAttrib3d},
    {"glVertexAttrib3dv", (void*)&trt_glVertexAttrib3dv},
    {"glVertexAttrib3fv", (void*)&trt_glVertexAttrib3fv},
    {"glVertexAttrib3s", (void*)&trt_glVertexAttrib3s},
    {"glVertexAttrib3sv", (void*)&trt_glVertexAttrib3sv},
    {"glVertexAttrib4Nbv", (void*)&trt_glVertexAttrib4Nbv},
    {"glVertexAttrib4Niv", (void*)&trt_glVertexAttrib4Niv},
    {"glVertexAttrib4Nsv", (void*)&trt_glVertexAttrib4Nsv},
    {"glVertexAttrib4Nub", (void*)&trt_glVertexAttrib4Nub},

    {"glCreateShader", (void*)&trt_glCreateShader},
    {"glCreateShaderObjectARB", (void*)&trt_glCreateShader},
    {"glDeleteShader", (void*)&trt_glDeleteShader},
    {"glDeleteObjectARB", (void*)&trt_glDeleteObjectARB},
    {"glShaderSource", (void*)&trt_glShaderSource},
    {"glShaderSourceARB", (void*)&trt_glShaderSource},
    {"glCompileShader", (void*)&trt_glCompileShader},
    {"glCompileShaderARB", (void*)&trt_glCompileShader},
    {"glGetShaderiv", (void*)&trt_glGetShaderiv},
    {"glGetShaderInfoLog", (void*)&trt_glGetShaderInfoLog},
    {"glGetObjectParameterivARB", (void*)&trt_glGetObjectParameterivARB},
    {"glGetInfoLogARB", (void*)&trt_glGetInfoLogARB},
    {"glIsShader", (void*)&trt_glIsShader},

    {"glCreateProgram", (void*)&trt_glCreateProgram},
    {"glCreateProgramObjectARB", (void*)&trt_glCreateProgram},
    {"glDeleteProgram", (void*)&trt_glDeleteProgram},
    {"glAttachShader", (void*)&trt_glAttachShader},
    {"glAttachObjectARB", (void*)&trt_glAttachShader},
    {"glDetachShader", (void*)&trt_glDetachShader},
    {"glBindAttribLocation", (void*)&trt_glBindAttribLocation},
    {"glBindAttribLocationARB", (void*)&trt_glBindAttribLocation},
    {"glBindFragDataLocation", (void*)&trt_glBindFragDataLocation},
    {"glBindFragDataLocationIndexed", (void*)&trt_glBindFragDataLocationIndexed},
    {"glGetFragDataIndex", (void*)&trt_glGetFragDataIndex},
    {"glLinkProgram", (void*)&trt_glLinkProgram},
    {"glLinkProgramARB", (void*)&trt_glLinkProgram},
    {"glValidateProgram", (void*)&trt_glValidateProgram},
    {"glUseProgram", (void*)&trt_glUseProgram},
    {"glUseProgramObjectARB", (void*)&trt_glUseProgram},
    {"glGetProgramiv", (void*)&trt_glGetProgramiv},
    {"glGetProgramInfoLog", (void*)&trt_glGetProgramInfoLog},
    {"glIsProgram", (void*)&trt_glIsProgram},
    {"glGetAttribLocation", (void*)&trt_glGetAttribLocation},
    {"glGetUniformLocation", (void*)&trt_glGetUniformLocation},
    {"glGetUniformLocationARB", (void*)&trt_glGetUniformLocation},
    {"glGetActiveUniform", (void*)&trt_glGetActiveUniform},
    {"glGetActiveAttrib", (void*)&trt_glGetActiveAttrib},
    {"glGetUniformBlockIndex", (void*)&trt_glGetUniformBlockIndex},
    {"glUniformBlockBinding", (void*)&trt_glUniformBlockBinding},

    {"glUniform1i", (void*)&trt_glUniform1i},
    {"glUniform1iARB", (void*)&trt_glUniform1i},
    {"glUniform2i", (void*)&trt_glUniform2i},
    {"glUniform3i", (void*)&trt_glUniform3i},
    {"glUniform4i", (void*)&trt_glUniform4i},
    {"glUniform1iv", (void*)&trt_glUniform1iv},
    {"glUniform1f", (void*)&trt_glUniform1f},
    {"glUniform1fARB", (void*)&trt_glUniform1f},
    {"glUniform2f", (void*)&trt_glUniform2f},
    {"glUniform3f", (void*)&trt_glUniform3f},
    {"glUniform4f", (void*)&trt_glUniform4f},
    {"glUniform1fv", (void*)&trt_glUniform1fv},
    {"glUniform2fv", (void*)&trt_glUniform2fv},
    {"glUniform3fv", (void*)&trt_glUniform3fv},
    {"glUniform4fv", (void*)&trt_glUniform4fv},
    {"glUniformMatrix4fv", (void*)&trt_glUniformMatrix4fv},
    {"glUniformMatrix4fvARB", (void*)&trt_glUniformMatrix4fv},
    {"glUniformMatrix3fv", (void*)&trt_glUniformMatrix3fv},
    {"glUniformMatrix2fv", (void*)&trt_glUniformMatrix2fv},

    {"glGenFramebuffers", (void*)&trt_glGenFramebuffers},
    {"glGenFramebuffersEXT", (void*)&trt_glGenFramebuffers},
    {"glDeleteFramebuffers", (void*)&trt_glDeleteFramebuffers},
    {"glDeleteFramebuffersEXT", (void*)&trt_glDeleteFramebuffers},
    {"glBindFramebuffer", (void*)&trt_glBindFramebuffer},
    {"glBindFramebufferEXT", (void*)&trt_glBindFramebuffer},
    {"glCheckFramebufferStatus", (void*)&trt_glCheckFramebufferStatus},
    {"glCheckFramebufferStatusEXT", (void*)&trt_glCheckFramebufferStatus},
    {"glFramebufferTexture2D", (void*)&trt_glFramebufferTexture2D},
    {"glFramebufferTexture2DEXT", (void*)&trt_glFramebufferTexture2D},
    {"glFramebufferTexture", (void*)&trt_glFramebufferTexture},
    {"glGetFramebufferAttachmentParameteriv", (void*)&trt_glGetFramebufferAttachmentParameteriv},
    {"glGetFramebufferAttachmentParameterivEXT", (void*)&trt_glGetFramebufferAttachmentParameteriv},
    {"glGenRenderbuffers", (void*)&trt_glGenRenderbuffers},
    {"glGenRenderbuffersEXT", (void*)&trt_glGenRenderbuffers},
    {"glDeleteRenderbuffers", (void*)&trt_glDeleteRenderbuffers},
    {"glBindRenderbuffer", (void*)&trt_glBindRenderbuffer},
    {"glBindRenderbufferEXT", (void*)&trt_glBindRenderbuffer},
    {"glRenderbufferStorage", (void*)&trt_glRenderbufferStorage},
    {"glRenderbufferStorageEXT", (void*)&trt_glRenderbufferStorage},
    {"glRenderbufferStorageMultisample", (void*)&trt_glRenderbufferStorageMultisample},
    {"glFramebufferRenderbuffer", (void*)&trt_glFramebufferRenderbuffer},
    {"glFramebufferRenderbufferEXT", (void*)&trt_glFramebufferRenderbuffer},
    {"glBlitFramebuffer", (void*)&trt_glBlitFramebuffer},
    {"glBlitFramebufferEXT", (void*)&trt_glBlitFramebuffer},
    {"glIsFramebuffer", (void*)&trt_glIsFramebuffer},
    {"glIsFramebufferEXT", (void*)&trt_glIsFramebuffer},
    {"glIsRenderbuffer", (void*)&trt_glIsRenderbuffer},
    {"glIsRenderbufferEXT", (void*)&trt_glIsRenderbuffer},
    {"glDeleteRenderbuffersEXT", (void*)&trt_glDeleteRenderbuffers},
    {"glGetRenderbufferParameteriv", (void*)&trt_glGetRenderbufferParameteriv},
    {"glGetRenderbufferParameterivEXT", (void*)&trt_glGetRenderbufferParameteriv},
    {"glFramebufferTextureLayer", (void*)&trt_glFramebufferTextureLayer},
    {"glFramebufferTextureLayerEXT", (void*)&trt_glFramebufferTextureLayer},
    {"glFramebufferTexture1D", (void*)&trt_glFramebufferTexture1D},
    {"glFramebufferTexture1DEXT", (void*)&trt_glFramebufferTexture1D},
    {"glFramebufferTexture3D", (void*)&trt_glFramebufferTexture3D},
    {"glFramebufferTexture3DEXT", (void*)&trt_glFramebufferTexture3D},

    {"glBindImageTexture", (void*)&trt_glBindImageTexture},
    {"glMemoryBarrier", (void*)&trt_glMemoryBarrier},
    {"glDispatchCompute", (void*)&trt_glDispatchCompute},

    {"glFenceSync", (void*)&trt_glFenceSync},
    {"glDeleteSync", (void*)&trt_glDeleteSync},
    {"glClientWaitSync", (void*)&trt_glClientWaitSync},
    {"glWaitSync", (void*)&trt_glWaitSync},
    {"glGetSynciv", (void*)&trt_glGetSynciv},
    {"glGenQueries", (void*)&trt_glGenQueries},
    {"glGenQueriesARB", (void*)&trt_glGenQueries},
    {"glDeleteQueries", (void*)&trt_glDeleteQueries},
    {"glDeleteQueriesARB", (void*)&trt_glDeleteQueries},
    {"glBeginQuery", (void*)&trt_glBeginQuery},
    {"glBeginQueryARB", (void*)&trt_glBeginQuery},
    {"glEndQuery", (void*)&trt_glEndQuery},
    {"glEndQueryARB", (void*)&trt_glEndQuery},
    {"glGetQueryObjectiv", (void*)&trt_glGetQueryObjectiv},
    {"glGetQueryObjectivARB", (void*)&trt_glGetQueryObjectiv},
    {"glGetQueryObjectuiv", (void*)&trt_glGetQueryObjectuiv},
    {"glGetQueryObjectuivARB", (void*)&trt_glGetQueryObjectuiv},
    {"glGetQueryObjecti64v", (void*)&trt_glGetQueryObjecti64v},
    {"glGetQueryObjecti64vARB", (void*)&trt_glGetQueryObjecti64v},
    {"glGetQueryObjectui64v", (void*)&trt_glGetQueryObjectui64v},
    {"glGetQueryObjectui64vARB", (void*)&trt_glGetQueryObjectui64v},
    {"glGetQueryObjectui64vEXT", (void*)&trt_glGetQueryObjectui64v},
    {"glQueryCounter", (void*)&trt_glQueryCounter},
    {"glGetQueryiv", (void*)&trt_glGetQueryiv},
    {"glIsQuery", (void*)&trt_glIsQuery},
    {"glDebugMessageCallback", (void*)&trt_glDebugMessageCallback},
    {"glDebugMessageCallbackARB", (void*)&trt_glDebugMessageCallback},
    {"glDebugMessageControl", (void*)&trt_glDebugMessageControl},

    {"glBlendFuncSeparateEXT", (void*)&trt_glBlendFuncSeparate},
    {"glBlendEquationEXT", (void*)&trt_glBlendEquation},
    {"glBlendEquationSeparateEXT", (void*)&trt_glBlendEquationSeparate},
    {"glBindBufferBaseEXT", (void*)&trt_glBindBufferBase},
    {"glBindBufferRangeEXT", (void*)&trt_glBindBufferRange},
    {"glActiveStencilFaceEXT", (void*)&trt_glHint},
};

const size_t k_all_gl_proc_count = sizeof(k_all_gl_procs) / sizeof(k_all_gl_procs[0]);

}  // namespace

extern "C" {

void* trt_gl_find_proc(const char* name) {
  if (!name || !name[0]) return nullptr;
  for (const auto& proc : k_all_gl_procs) {
    if (strcmp(proc.name, name) == 0) return proc.fn;
  }
  return nullptr;
}

void trt_gl_set_hooks(const trt_gl_hooks* hooks) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (hooks) {
    g_gl_hooks = *hooks;
    g_gl_hooks_set = true;
  } else {
    memset(&g_gl_hooks, 0, sizeof(g_gl_hooks));
    g_gl_hooks_set = false;
  }
}

int trt_gl_render_hooks_present(void) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  return g_gl_hooks_set && g_gl_hooks.draw && g_gl_hooks.swap_buffers;
}

int trt_wgl_swap_buffers(void* hdc) {
  std::lock_guard<std::mutex> lk(g_gl_mu);
  if (wgl_ctx* c = cur_ctx()) {
    c->hdc = hdc ? hdc : c->hdc;
  }
  if (g_gl_hooks_set && g_gl_hooks.swap_buffers) {
    g_gl_hooks.swap_buffers((u64)(uintptr_t)hdc, g_gl_hooks.user);
    return 1;
  }
  return 1;
}


// ---- glu32.dll (Cube World tessellator, Wallpaper Engine, Counter-Strike Source) ----
static const u8* TRT_GUEST_ABI trt_gluErrorString(u32 err) {
  switch (err) {
    case 0: return (const u8*)"no error";
    case 0x0500: return (const u8*)"invalid enumerant";
    case 0x0501: return (const u8*)"invalid value";
    case 0x0502: return (const u8*)"invalid operation";
    case 0x0503: return (const u8*)"stack overflow";
    case 0x0504: return (const u8*)"stack underflow";
    case 0x0505: return (const u8*)"out of memory";
    case 0x0506: return (const u8*)"invalid framebuffer operation";
    default: return (const u8*)"unknown error";
  }
}

static void TRT_GUEST_ABI trt_gluPerspective(double fovy, double aspect,
                                             double znear, double zfar) {
  if (fovy <= 0.0 || aspect == 0.0 || znear == zfar) return;
  const double rad = fovy * 3.14159265358979323846 / 360.0;
  const double s = sin(rad);
  if (s == 0.0) return;
  const double f = cos(rad) / s;
  double m[16] = {};
  m[0] = f / aspect;
  m[5] = f;
  m[10] = (zfar + znear) / (znear - zfar);
  m[11] = -1.0;
  m[14] = (2.0 * zfar * znear) / (znear - zfar);
  trt_glMultMatrixd(m);
}

struct glu_quadric {
  u32 draw_style;
  u32 normals;
  u8 texture;
};

static void* TRT_GUEST_ABI trt_gluNewQuadric(void) {
  auto* q = new (std::nothrow) glu_quadric{0x186ACu, 0x186A0u, 0};
  return q;
}
static void TRT_GUEST_ABI trt_gluDeleteQuadric(void* q) {
  delete static_cast<glu_quadric*>(q);
}
static void TRT_GUEST_ABI trt_gluQuadricDrawStyle(void* q, u32 style) {
  if (q) static_cast<glu_quadric*>(q)->draw_style = style;
}
static void TRT_GUEST_ABI trt_gluQuadricNormals(void* q, u32 normals) {
  if (q) static_cast<glu_quadric*>(q)->normals = normals;
}
static void TRT_GUEST_ABI trt_gluQuadricTexture(void* q, u8 tex) {
  if (q) static_cast<glu_quadric*>(q)->texture = tex;
}
static void TRT_GUEST_ABI trt_gluSphere(void* q, double radius, i32 slices, i32 stacks) {
  (void)q;
  if (radius <= 0.0 || slices < 3 || stacks < 2) return;
  if (slices > 128) slices = 128;
  if (stacks > 128) stacks = 128;
  const double pi = 3.14159265358979323846;
  for (i32 i = 0; i < stacks; ++i) {
    double lat0 = pi * (-0.5 + (double)i / (double)stacks);
    double lat1 = pi * (-0.5 + (double)(i + 1) / (double)stacks);
    double z0 = sin(lat0), zr0 = cos(lat0);
    double z1 = sin(lat1), zr1 = cos(lat1);
    trt_glBegin(0x0005u);  // GL_TRIANGLE_STRIP
    for (i32 j = 0; j <= slices; ++j) {
      double lng = 2.0 * pi * (double)j / (double)slices;
      double x = cos(lng), y = sin(lng);
      trt_glVertex3f((float)(x * zr0 * radius), (float)(y * zr0 * radius), (float)(z0 * radius));
      trt_glVertex3f((float)(x * zr1 * radius), (float)(y * zr1 * radius), (float)(z1 * radius));
    }
    trt_glEnd();
  }
}

// GLU tessellator (Cube World)
struct glu_tess_vert {
  double coords[3];
  void* data;
};
struct glu_tesselator {
  void (TRT_GUEST_ABI *cb_begin)(u32) = nullptr;
  void (TRT_GUEST_ABI *cb_begin_data)(u32, void*) = nullptr;
  void (TRT_GUEST_ABI *cb_vertex)(void*) = nullptr;
  void (TRT_GUEST_ABI *cb_vertex_data)(void*, void*) = nullptr;
  void (TRT_GUEST_ABI *cb_end)(void) = nullptr;
  void (TRT_GUEST_ABI *cb_end_data)(void*) = nullptr;
  void* poly_data = nullptr;
  std::vector<std::vector<glu_tess_vert>> contours;
  bool in_poly = false;
  bool in_contour = false;
};

static void* TRT_GUEST_ABI trt_gluNewTess(void) {
  return new (std::nothrow) glu_tesselator();
}
static void TRT_GUEST_ABI trt_gluDeleteTess(void* t) {
  delete static_cast<glu_tesselator*>(t);
}
static void TRT_GUEST_ABI trt_gluTessProperty(void* /*t*/, u32 /*which*/, double /*val*/) {}
static void TRT_GUEST_ABI trt_gluTessCallback(void* t_ptr, u32 which, void* fn) {
  auto* t = static_cast<glu_tesselator*>(t_ptr);
  if (!t) return;
  switch (which) {
    case 100100u: t->cb_begin = (void (TRT_GUEST_ABI *)(u32))fn; break;
    case 100101u: t->cb_vertex = (void (TRT_GUEST_ABI *)(void*))fn; break;
    case 100102u: t->cb_end = (void (TRT_GUEST_ABI *)(void))fn; break;
    case 100106u: t->cb_begin_data = (void (TRT_GUEST_ABI *)(u32, void*))fn; break;
    case 100107u: t->cb_vertex_data = (void (TRT_GUEST_ABI *)(void*, void*))fn; break;
    case 100108u: t->cb_end_data = (void (TRT_GUEST_ABI *)(void*))fn; break;
    default: break;
  }
}
static void TRT_GUEST_ABI trt_gluTessBeginPolygon(void* t_ptr, void* poly_data) {
  auto* t = static_cast<glu_tesselator*>(t_ptr);
  if (!t) return;
  t->contours.clear();
  t->poly_data = poly_data;
  t->in_poly = true;
  t->in_contour = false;
}
static void TRT_GUEST_ABI trt_gluTessBeginContour(void* t_ptr) {
  auto* t = static_cast<glu_tesselator*>(t_ptr);
  if (!t || !t->in_poly) return;
  t->contours.emplace_back();
  t->in_contour = true;
}
static void TRT_GUEST_ABI trt_gluTessVertex(void* t_ptr, const double* coords, void* data) {
  auto* t = static_cast<glu_tesselator*>(t_ptr);
  if (!t || !t->in_contour || t->contours.empty() || !coords) return;
  if (t->contours.back().size() >= 65536) return;
  glu_tess_vert v;
  v.coords[0] = coords[0]; v.coords[1] = coords[1]; v.coords[2] = coords[2];
  v.data = data;
  t->contours.back().push_back(v);
}
static void TRT_GUEST_ABI trt_gluTessEndContour(void* t_ptr) {
  auto* t = static_cast<glu_tesselator*>(t_ptr);
  if (!t) return;
  t->in_contour = false;
}
static void TRT_GUEST_ABI trt_gluTessEndPolygon(void* t_ptr) {
  auto* t = static_cast<glu_tesselator*>(t_ptr);
  if (!t || !t->in_poly) return;
  t->in_poly = false;
  for (const auto& c : t->contours) {
    if (c.size() < 3) continue;
    if (t->cb_begin_data) t->cb_begin_data(0x0006u, t->poly_data);  // GL_TRIANGLE_FAN
    else if (t->cb_begin) t->cb_begin(0x0006u);
    for (const auto& v : c) {
      if (t->cb_vertex_data) t->cb_vertex_data(v.data, t->poly_data);
      else if (t->cb_vertex) t->cb_vertex(v.data);
    }
    if (t->cb_end_data) t->cb_end_data(t->poly_data);
    else if (t->cb_end) t->cb_end();
  }
  t->contours.clear();
}

int trt_bridge_register_opengl32(void) {
  static std::vector<trt_named_fn> s_reg;
  if (s_reg.empty()) {
    s_reg.reserve(k_all_gl_proc_count);
    for (size_t i = 0; i < k_all_gl_proc_count; ++i) {
      s_reg.push_back({k_all_gl_procs[i].name, k_all_gl_procs[i].fn});
    }
  }
  trt_module_register("opengl32.dll", TRT_ROUTE_BUILTIN, s_reg.data(),
                      (int)s_reg.size());
  static const trt_named_fn k_glu32[] = {
      {"gluErrorString", (void*)&trt_gluErrorString},
      {"gluPerspective", (void*)&trt_gluPerspective},
      {"gluNewQuadric", (void*)&trt_gluNewQuadric},
      {"gluDeleteQuadric", (void*)&trt_gluDeleteQuadric},
      {"gluQuadricDrawStyle", (void*)&trt_gluQuadricDrawStyle},
      {"gluQuadricNormals", (void*)&trt_gluQuadricNormals},
      {"gluQuadricTexture", (void*)&trt_gluQuadricTexture},
      {"gluSphere", (void*)&trt_gluSphere},
      {"gluNewTess", (void*)&trt_gluNewTess},
      {"gluDeleteTess", (void*)&trt_gluDeleteTess},
      {"gluTessProperty", (void*)&trt_gluTessProperty},
      {"gluTessCallback", (void*)&trt_gluTessCallback},
      {"gluTessBeginPolygon", (void*)&trt_gluTessBeginPolygon},
      {"gluTessBeginContour", (void*)&trt_gluTessBeginContour},
      {"gluTessVertex", (void*)&trt_gluTessVertex},
      {"gluTessEndContour", (void*)&trt_gluTessEndContour},
      {"gluTessEndPolygon", (void*)&trt_gluTessEndPolygon},
  };
  trt_module_register("glu32.dll", TRT_ROUTE_BUILTIN, k_glu32,
                      (int)(sizeof(k_glu32) / sizeof(k_glu32[0])));
  return 0;
}

}  // extern "C"

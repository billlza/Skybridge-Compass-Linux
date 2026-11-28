/* Private offscreen EGL context. GTK can present the same RGBA frames on Wayland and X11. */
#include "vector_scenes.h"
#include <EGL/egl.h>
#include <EGL/eglext.h>
#include <GLES3/gl3.h>
#include <math.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

typedef struct {
    EGLDisplay display;
    EGLSurface surface;
    EGLContext context;
    GLuint program, atlas, output, framebuffer, fog_atlas;
    GLint fog_offsets;
    GLint glass_only;
    int fog_revision;
    SbFogStreams fog_streams;
    GLint resolution, time, mode, wind, intensity, quality, reference, flash, glass_count, glass,
        clear_count, zones;
    int width, height;
} SbScene;

/* EGL returns the same display for multiple private contexts. An old worker
   retiring must not terminate the display while a newly mapped window uses it. */
static pthread_mutex_t display_lock = PTHREAD_MUTEX_INITIALIZER;
static EGLDisplay weather_display = EGL_NO_DISPLAY;
static unsigned display_users;
static EGLDisplay acquire_display(void) {
    pthread_mutex_lock(&display_lock);
    if (weather_display == EGL_NO_DISPLAY) {
        EGLDisplay candidate =
            eglGetPlatformDisplay(EGL_PLATFORM_SURFACELESS_MESA, EGL_DEFAULT_DISPLAY, NULL);
        if (candidate != EGL_NO_DISPLAY && eglInitialize(candidate, NULL, NULL)) {
            weather_display = candidate;
        } else {
            PFNEGLQUERYDEVICESEXTPROC enumerate =
                (PFNEGLQUERYDEVICESEXTPROC)eglGetProcAddress("eglQueryDevicesEXT");
            PFNEGLGETPLATFORMDISPLAYEXTPROC platform =
                (PFNEGLGETPLATFORMDISPLAYEXTPROC)eglGetProcAddress("eglGetPlatformDisplayEXT");
            EGLDeviceEXT devices[16];
            EGLint count = 0;
            if (enumerate && platform && enumerate(16, devices, &count)) {
                for (EGLint i = 0; i < count; i++) {
                    candidate = platform(EGL_PLATFORM_DEVICE_EXT, devices[i], NULL);
                    if (candidate != EGL_NO_DISPLAY && eglInitialize(candidate, NULL, NULL)) {
                        weather_display = candidate;
                        break;
                    }
                }
            }
        }
    }
    EGLDisplay result = weather_display;
    if (result != EGL_NO_DISPLAY)
        display_users++;
    pthread_mutex_unlock(&display_lock);
    return result;
}
static void release_display(void) {
    pthread_mutex_lock(&display_lock);
    if (--display_users == 0) {
        eglTerminate(weather_display);
        weather_display = EGL_NO_DISPLAY;
    }
    pthread_mutex_unlock(&display_lock);
}

void sb_scene_destroy(SbScene *s) {
    if (!s)
        return;
    if (eglGetCurrentContext() == s->context && s->context != EGL_NO_CONTEXT) {
        glDeleteFramebuffers(1, &s->framebuffer);
        glDeleteTextures(1, &s->output);
        glDeleteTextures(1, &s->atlas);
        glDeleteTextures(1, &s->fog_atlas);
        glDeleteProgram(s->program);
        eglMakeCurrent(s->display, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
    }
    if (s->display != EGL_NO_DISPLAY) {
        if (s->surface != EGL_NO_SURFACE)
            eglDestroySurface(s->display, s->surface);
        if (s->context != EGL_NO_CONTEXT)
            eglDestroyContext(s->display, s->context);
        release_display();
    }
    free(s);
}

static GLuint compile_shader(GLenum kind, const char *source, GLint len, char *error, int cap) {
    GLuint shader = glCreateShader(kind);
    glShaderSource(shader, 1, &source, &len);
    glCompileShader(shader);
    GLint ok = 0;
    glGetShaderiv(shader, GL_COMPILE_STATUS, &ok);
    if (!ok) {
        glGetShaderInfoLog(shader, cap, NULL, error);
        glDeleteShader(shader);
        return 0;
    }
    return shader;
}

SbScene *sb_scene_create(const char *src, int length, const uint8_t *atlas, char *error, int cap) {
    SbScene *s = calloc(1, sizeof(*s));
    if (!s) {
        snprintf(error, cap, "Out of memory");
        return NULL;
    }
    s->display = acquire_display();
    EGLint found;
    EGLConfig config;
    const EGLint opts[] = {EGL_SURFACE_TYPE, EGL_PBUFFER_BIT, EGL_RENDERABLE_TYPE,
                           EGL_OPENGL_ES3_BIT, EGL_NONE};
    const EGLint context_opts[] = {EGL_CONTEXT_CLIENT_VERSION, 3, EGL_NONE};
    const EGLint surface_opts[] = {EGL_WIDTH, 1, EGL_HEIGHT, 1, EGL_NONE};
    if (s->display == EGL_NO_DISPLAY || !eglBindAPI(EGL_OPENGL_ES_API) ||
        !eglChooseConfig(s->display, opts, &config, 1, &found) || found != 1)
        goto egl_failure;
    s->context = eglCreateContext(s->display, config, EGL_NO_CONTEXT, context_opts);
    s->surface = eglCreatePbufferSurface(s->display, config, surface_opts);
    if (s->context == EGL_NO_CONTEXT || s->surface == EGL_NO_SURFACE ||
        !eglMakeCurrent(s->display, s->surface, s->surface, s->context))
        goto egl_failure;
    const char vertex[] =
        "#version 300 es\nvoid main(){vec2 "
        "p=vec2((gl_VertexID<<1)&2,gl_VertexID&2);gl_Position=vec4(p*2.-1.,0.,1.);}";
    GLuint vs = compile_shader(GL_VERTEX_SHADER, vertex, sizeof(vertex) - 1, error, cap);
    if (!vs)
        goto fail;
    GLuint fs = compile_shader(GL_FRAGMENT_SHADER, src, length, error, cap);
    if (!fs) {
        glDeleteShader(vs);
        goto fail;
    }
    s->program = glCreateProgram();
    glAttachShader(s->program, vs);
    glAttachShader(s->program, fs);
    glLinkProgram(s->program);
    glDeleteShader(vs);
    glDeleteShader(fs);
    GLint linked = 0;
    glGetProgramiv(s->program, GL_LINK_STATUS, &linked);
    if (!linked) {
        glGetProgramInfoLog(s->program, cap, NULL, error);
        goto fail;
    }
    glUseProgram(s->program);
    glGenTextures(1, &s->atlas);
    glBindTexture(GL_TEXTURE_2D, s->atlas);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA8, 528, 528, 0, GL_RGBA, GL_UNSIGNED_BYTE, atlas);
    glUniform1i(glGetUniformLocation(s->program, "cloudNoise"), 0);
    glGenTextures(1, &s->fog_atlas);
    glActiveTexture(GL_TEXTURE1);
    glBindTexture(GL_TEXTURE_2D, s->fog_atlas);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    glTexImage2D(GL_TEXTURE_2D, 0, GL_R8, 512, 428, 0, GL_RED, GL_UNSIGNED_BYTE, NULL);
    glUniform1i(glGetUniformLocation(s->program, "fogLattice"), 1);
    s->fog_offsets = glGetUniformLocation(s->program, "offsets");
    s->fog_revision = -1;
    glActiveTexture(GL_TEXTURE0);
    glGenTextures(1, &s->output);
    glGenFramebuffers(1, &s->framebuffer);
    s->resolution = glGetUniformLocation(s->program, "iResolution");
    s->time = glGetUniformLocation(s->program, "iTime");
    s->mode = glGetUniformLocation(s->program, "weatherMode");
    s->wind = glGetUniformLocation(s->program, "wind");
    s->intensity = glGetUniformLocation(s->program, "intensity");
    s->quality = glGetUniformLocation(s->program, "quality");
    s->reference = glGetUniformLocation(s->program, "rainReferenceHeight");
    s->flash = glGetUniformLocation(s->program, "allowFlash");
    s->glass_only = glGetUniformLocation(s->program, "glassOnly");
    s->glass_count = glGetUniformLocation(s->program, "rainGlassCount");
    s->glass = glGetUniformLocation(s->program, "rainGlass");
    s->clear_count = glGetUniformLocation(s->program, "clearCount");
    s->zones = glGetUniformLocation(s->program, "clearZones");
    if (glGetError() != GL_NO_ERROR) {
        snprintf(error, cap, "Unable to initialize weather textures");
        goto fail;
    }
    return s;
egl_failure:
    snprintf(error, cap, "Offscreen EGL initialization failed (0x%04x)", eglGetError());
fail:
    sb_scene_destroy(s);
    return NULL;
}

/* The CPU supplies the integer lattice because GPU sin() varies across drivers. */
static void fog_tile(uint8_t *data, int x, int y, int side, int origin) {
    for (int row = 0; row < side; row++)
        for (int col = 0; col < side; col++) {
            float dot = fmaf((float)(origin + row), 311.7f, (origin + col) * 127.1f);
            float v = (float)sin((double)dot) * 43758.5453f;
            data[(y + row) * 512 + x + col] = (uint8_t)((v - floorf(v)) * 255.f + .5f);
        }
}
static int update_fog(SbScene *s, float t) {
    int revision = (int)floorf(t * .1f);
    if (revision == s->fog_revision)
        return 1;
    uint8_t *data = calloc(512 * 428, 1);
    if (!data)
        return 0;
    static const int x[] = {438, 388, 388, 290, 290, 0}, y[] = {228, 228, 162, 162, 0, 0};
    float offsets[12];
    for (int i = 0; i < 6; i++) {
        int freq = 1 << i, origin = (revision / (32 / freq)) * 32;
        offsets[2 * i] = (float)(x[i] - origin);
        offsets[2 * i + 1] = (float)(y[i] - origin);
        fog_tile(data, x[i], y[i], 8 * freq + 34, origin);
    }
    fog_tile(data, 0, 290, 128, -12);
    glActiveTexture(GL_TEXTURE1);
    glBindTexture(GL_TEXTURE_2D, s->fog_atlas);
    glTexSubImage2D(GL_TEXTURE_2D, 0, 0, 0, 512, 428, GL_RED, GL_UNSIGNED_BYTE, data);
    free(data);
    glUniform2fv(s->fog_offsets, 6, offsets);
    glActiveTexture(GL_TEXTURE0);
    s->fog_revision = revision;
    return 1;
}

int sb_scene_draw(SbScene *s, int width, int height, int glass_only, const float *params,
                  const float *glass, int ng, const float *zones, int nz, uint8_t *rgba,
                  size_t capacity) {
    if (width < 1 || height < 1 || width > 2048 || height > 2048 || ng < 0 || ng > 12 || nz < 0 ||
        nz > 8 || capacity != (size_t)width * (size_t)height * 4)
        return 0;
    int mode = (int)params[1];
    if (mode == 0 || mode == 3)
        return sb_vector_frame(&s->fog_streams, mode, width, height, params[4], params[0], zones,
                               nz, rgba);
    if (mode == 4 && !update_fog(s, params[0]))
        return 0;
    glBindFramebuffer(GL_FRAMEBUFFER, s->framebuffer);
    if (s->width != width || s->height != height) {
        glBindTexture(GL_TEXTURE_2D, s->output);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
        glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA8, width, height, 0, GL_RGBA, GL_UNSIGNED_BYTE, NULL);
        glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, s->output, 0);
        if (glCheckFramebufferStatus(GL_FRAMEBUFFER) != GL_FRAMEBUFFER_COMPLETE)
            return 0;
        s->width = width;
        s->height = height;
    }
    glBindTexture(GL_TEXTURE_2D, s->atlas);
    glViewport(0, 0, width, height);
    glUniform2f(s->resolution, (float)width, (float)height);
    glUniform1f(s->time, params[0]);
    glUniform1f(s->mode, params[1]);
    glUniform1f(s->wind, params[2]);
    glUniform1f(s->intensity, params[3]);
    glUniform1f(s->reference, params[4]);
    glUniform1f(s->quality, params[5]);
    glUniform1f(s->flash, params[6]);
    glUniform1i(s->glass_only, glass_only);
    glUniform1i(s->glass_count, ng);
    if (ng)
        glUniform4fv(s->glass, ng * 2, glass);
    glUniform1i(s->clear_count, nz);
    if (nz)
        glUniform4fv(s->zones, nz, zones);
    glDrawArrays(GL_TRIANGLES, 0, 3);
    glReadPixels(0, 0, width, height, GL_RGBA, GL_UNSIGNED_BYTE, rgba);
    if (glGetError() != GL_NO_ERROR)
        return 0;
    return mode != 4 || sb_vector_frame(&s->fog_streams, mode, width, height, params[4], params[0],
                                        zones, nz, rgba);
}

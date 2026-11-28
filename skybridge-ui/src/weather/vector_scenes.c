#include "vector_scenes.h"
#include <cairo.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    double r, g, b, a;
} Color;
typedef struct {
    cairo_t *cr;
    double w, h;
} Canvas;
#define C(r, g, b, a) ((Color){r, g, b, a})
#define WHITE(a) C(1.0, 1.0, 1.0, a)
#define TRANSPARENT C(0, 0, 0, 0)
#define PI 3.14159265358979323846

/* Swift's closed Double range uses full-width multiplication and unbiased rejection. */
static uint64_t next(uint64_t *s) {
    *s = *s * UINT64_C(6364136223846793005) + UINT64_C(1442695040888963407);
    return *s;
}
static uint64_t bounded(uint64_t *s, uint64_t bound) {
    uint64_t threshold = (uint64_t)(-bound) % bound;
    for (;;) {
        __uint128_t prod = (__uint128_t)next(s) * bound;
        if ((uint64_t)prod >= threshold)
            return (uint64_t)(prod >> 64);
    }
}
static double range(uint64_t *s, double lo, double hi) {
    return (float)(lo + (hi - lo) * (double)bounded(s, (UINT64_C(1) << 53) + 1) /
                            (double)(UINT64_C(1) << 53));
}
static double clamp01(double x) { return fmin(1., fmax(0., x)); }
static double wrap(double x, double m) { return x - floor(x / m) * m; }
static void color(cairo_t *cr, Color c) { cairo_set_source_rgba(cr, c.r, c.g, c.b, clamp01(c.a)); }
static void stops(cairo_pattern_t *p, const Color *c, int n) {
    /* SwiftUI fades premultiplied colors. Feeding transparent black directly
       to Cairo's straight-color interpolator produces dark rings around snow. */
    for (int i = 0; i < n - 1; i++) {
        double a0 = clamp01(c[i].a), a1 = clamp01(c[i + 1].a);
        for (int j = 0; j <= 8; j++) {
            if (i > 0 && j == 0)
                continue;
            double f = j / 8., u = 1. - f, alpha = u * a0 + f * a1;
            Color col = alpha > 0 ? C((c[i].r * u * a0 + c[i + 1].r * f * a1) / alpha,
                                      (c[i].g * u * a0 + c[i + 1].g * f * a1) / alpha,
                                      (c[i].b * u * a0 + c[i + 1].b * f * a1) / alpha, alpha)
                                  : (a0 > 0 ? c[i] : c[i + 1]);
            cairo_pattern_add_color_stop_rgba(p, (i + f) / (n - 1), col.r, col.g, col.b, alpha);
        }
    }
    cairo_pattern_set_extend(p, CAIRO_EXTEND_PAD);
}
static void rect_gradient(Canvas *v, double y0, double y1, double top, const Color *c, int n) {
    cairo_pattern_t *p = cairo_pattern_create_linear(0, y0, 0, y1);
    stops(p, c, n);
    cairo_set_source(v->cr, p);
    cairo_rectangle(v->cr, 0, top, v->w, v->h - top);
    cairo_fill(v->cr);
    cairo_pattern_destroy(p);
}
static void oval_path(cairo_t *cr, double x, double y, double rx, double ry) {
    cairo_save(cr);
    cairo_translate(cr, x, y);
    cairo_scale(cr, rx, ry);
    cairo_new_sub_path(cr);
    cairo_arc(cr, 0, 0, 1, 0, 2 * PI);
    cairo_restore(cr);
}
static void radial(Canvas *v, double x, double y, double rx, double ry, double radius,
                   const Color *c, int n, double alpha) {
    cairo_pattern_t *p = cairo_pattern_create_radial(x, y, 0, x, y, radius);
    stops(p, c, n);
    cairo_save(v->cr);
    oval_path(v->cr, x, y, rx, ry);
    cairo_clip(v->cr);
    cairo_set_source(v->cr, p);
    cairo_paint_with_alpha(v->cr, clamp01(alpha));
    cairo_restore(v->cr);
    cairo_pattern_destroy(p);
}
static Color spot_color(double hue) {
    Color c = WHITE(1);
    double *channels[] = {&c.r, &c.g, &c.b};
    for (int j = 0; j < 3; j++) {
        double ramp =
            clamp01(fabs(wrap(hue / 360. + (double)((3 - j) % 3) / 3., 1.) * 6. - 3.) - 1.);
        *channels[j] = .7 + .3 * ramp;
    }
    return c;
}
/* Accumulate the three low-alpha light layers before the first 8-bit write.
   Quantizing each radial draw individually loses the desktop scene's faint colors. */
static int paint_light_spots(Canvas *v, const double spots[15][5], double time) {
    double scale = 1., dy = 0.;
    cairo_user_to_device_distance(v->cr, &scale, &dy);
    int width = (int)lround(v->w * scale), height = (int)lround(v->h * scale);
    cairo_surface_t *surface = cairo_image_surface_create(CAIRO_FORMAT_ARGB32, width, height);
    if (cairo_surface_status(surface) != CAIRO_STATUS_SUCCESS) {
        cairo_surface_destroy(surface);
        return 0;
    }
    uint8_t *buf = cairo_image_surface_get_data(surface);
    int stride = cairo_image_surface_get_stride(surface);
    Color tints[15];
    double powers[15];
    for (int i = 0; i < 15; i++) {
        tints[i] = spot_color(spots[i][4] + time * 10.);
        powers[i] = spots[i][3] * (.7 + .3 * sin(i * .5 + time * .8));
    }
    for (int y = 0; y < height; y++)
        for (int x = 0; x < width; x++) {
            double red = 0, green = 0, blue = 0, alpha = 0;
            for (int i = 0; i < 15; i++) {
                double dx = (x + .5) / scale - spots[i][0] * v->w,
                       dy = (y + .5) / scale - spots[i][1] * v->h;
                double d2 = dx * dx + dy * dy;
                if (d2 > spots[i][2] * spots[i][2] * .81)
                    continue;
                double distance = sqrt(d2);
                for (int l = 0; l < 3; l++) {
                    double diameter = spots[i][2] * (1. + l * .4);
                    if (distance > diameter * .5)
                        continue;
                    double pos = distance / (diameter * .6) * 3., a;
                    Color c = tints[i];
                    if (pos < 1.)
                        a = .8 - .4 * pos;
                    else if (pos < 2.) {
                        double f = pos - 1.;
                        c.r += f * (1. - c.r);
                        c.g += f * (1. - c.g);
                        c.b += f * (1. - c.b);
                        a = .4 - .2 * f;
                    } else {
                        c = WHITE(1);
                        c.r = c.g = c.b = 3. - pos;
                        a = .2 * (3. - pos);
                    }
                    double k = powers[i] / (l + 1);
                    a *= k * k;
                    red = c.r * a + red * (1. - a);
                    green = c.g * a + green * (1. - a);
                    blue = c.b * a + blue * (1. - a);
                    alpha = a + alpha * (1. - a);
                }
            }
            ((uint32_t *)(buf + stride * y))[x] =
                ((uint32_t)lround(alpha * 255) << 24) | ((uint32_t)lround(red * 255) << 16) |
                ((uint32_t)lround(green * 255) << 8) | (uint32_t)lround(blue * 255);
        }
    cairo_surface_mark_dirty(surface);
    cairo_surface_set_device_scale(surface, scale, scale);
    cairo_set_source_surface(v->cr, surface, 0, 0);
    cairo_paint(v->cr);
    cairo_surface_destroy(surface);
    return 1;
}
static int clear_scene(Canvas *v, double t) {
    cairo_t *cr = v->cr;
    uint64_t rng = 0x534b59;
    double spots[15][5];
    const Color sky[] = {C(.4, .6, .9, .6), C(.6, .8, 1, .6), C(.9, .95, .98, .6),
                         C(1, .98, .9, .6)};
    rect_gradient(v, 0, v->h, 0, sky, 4);
    cairo_push_group(cr);
    for (int i = 0; i < 15; i++) {
        spots[i][0] = range(&rng, 0, 1);
        spots[i][1] = range(&rng, 0, 1);
        spots[i][2] = range(&rng, 80, 200);
        spots[i][3] = range(&rng, .15, .35);
        spots[i][4] = range(&rng, 0, 360);
        range(&rng, -5, 5);
        range(&rng, -5, 5);
    }
    for (int i = 0; i < 20; i++) {
        double x = range(&rng, 0, 1) * v->w, y = range(&rng, 0, 1) * v->h,
               width = range(&rng, 100, 300);
        double angle = range(&rng, 0, 360), k = range(&rng, .1, .25);
        Color rays[] = {WHITE(0), WHITE(k * .5), C(.196, .678, .902, k * .3),
                        C(.196, .678, .902, 0)};
        cairo_save(cr);
        cairo_rotate(cr, angle * PI / 180.);
        radial(v, x + sin(i * .3 + t * .5) * 20 + width / 2, y + width * .15, width / 2,
               width * .15, width / 2, rays, 4, k);
        cairo_restore(cr);
    }
    int spots_drawn = paint_light_spots(v, spots, t);
    for (int layer = 0; layer < 3; layer++)
        for (int i = 0; i < (layer == 1 ? 40 : 30); i++) {
            double x = range(&rng, 0, 1) * v->w, y = range(&rng, 0, 1) * v->h;
            double radius = range(&rng, 2, 8) / 2, k = range(&rng, .3, .7) * .6;
            range(&rng, -3, 3);
            range(&rng, -3, 3);
            double blur = 1. + layer * .5;
            Color glow[] = {WHITE(.8 * k / blur), C(.196, .678, .902, .4 * k / blur),
                            C(.196, .678, .902, 0)};
            radial(v, x, y, radius * blur, radius * blur, radius * blur, glow, 3, 1.);
        }
    double k = (sin(t * .3) * .1 + .15) *
               (.95 + fmax(-.1, fmin(.1, sin(t * 2.4) * .5 + sin(t * 3.8 + 1.2) * .3)));
    Color sun[] = {WHITE(k * .4), C(1, 1, 0, k * .3), C(1, .584, 0, k * .2), C(1, .584, 0, 0)};
    Color bounce[] = {C(.196, .678, .902, k * .3), C(0, 0, 1, k * .2), C(0, 0, 1, 0)};
    radial(v, v->w * .75, v->h * .2, 300, 300, 400, sun, 4, k);
    radial(v, v->w * .3, v->h * .6, 150, 150, 200, bounce, 3, k * .5);
    cairo_pop_group_to_source(cr);
    cairo_paint(cr);
    return spots_drawn;
}
static void crystal(Canvas *v, double size, int shape, double alpha, int front) {
    cairo_t *cr = v->cr;
    if (!shape) {
        oval_path(cr, 0, 0, size / 2, size / 2);
        color(cr, WHITE(alpha));
        cairo_fill(cr);
        return;
    }
    int premium = shape == 2 && front;
    for (int detail = 0; detail <= (premium ? 1 : 0); detail++) {
        for (int arm = 0; arm < 6; arm++) {
            double a = arm * PI / 3, x = cos(a) * size, y = sin(a) * size;
            if (!detail) {
                cairo_move_to(cr, 0, 0);
                cairo_line_to(cr, x, y);
            }
            if (premium != detail)
                continue;
            int count = shape == 1 ? 1 : (premium ? 4 : 3);
            for (int j = 1; j <= count; j++) {
                double frac = shape == 1 ? .6 : (double)j / (count + 1), bx = x * frac,
                       by = y * frac;
                double length = size * (shape == 1 ? .3
                                                   : (premium ? .28 * (1. - frac * .25)
                                                              : .25 * (1. - frac * .3)));
                for (int sign = 1; sign >= -1; sign -= 2) {
                    double angle = a + sign * (premium ? PI / 3.5 : PI / 4),
                           dx = cos(angle) * length, dy = sin(angle) * length;
                    cairo_move_to(cr, bx, by);
                    cairo_line_to(cr, bx + dx, by + dy);
                    if (premium && sign == 1 && j <= 2) {
                        double sx = bx + dx * .6, sy = by + dy * .6;
                        cairo_move_to(cr, sx, sy);
                        cairo_line_to(cr, sx + cos(a + PI / 2) * length * .4,
                                      sy + sin(a + PI / 2) * length * .4);
                    }
                }
            }
        }
        color(cr, WHITE(alpha * (detail ? .9 : 1.)));
        cairo_set_line_width(cr, detail ? 1. : (shape == 1 ? 1.5 : (premium ? 1.8 : 1.3)));
        cairo_stroke(cr);
    }
    if (shape == 1) {
        oval_path(cr, 0, 0, size * .15, size * .15);
        color(cr, WHITE(alpha));
        cairo_fill(cr);
    } else
        for (int k = 0; k < (premium ? 2 : 1); k++) {
            double r = size * (premium ? (k == 0 ? .24 : .14) : .18);
            for (int i = 0; i < 6; i++) {
                double a = i * PI / 3 + (premium && k == 0 ? PI / 6 : 0);
                if (i == 0)
                    cairo_move_to(cr, r * cos(a), r * sin(a));
                else
                    cairo_line_to(cr, r * cos(a), r * sin(a));
            }
            cairo_close_path(cr);
            color(cr, WHITE(alpha * (premium ? (k == 0 ? .6 : 1.) : .9)));
            cairo_fill(cr);
        }
}
static void snow_scene(Canvas *v, double t, const float *zones, int nz) {
    cairo_t *cr = v->cr;
    uint64_t rng = 0x534e4f57;
    const Color sky[] = {C(.75, .8, .88, 1), C(.82, .85, .9, 1), C(.88, .9, .93, 1),
                         C(.92, .93, .95, 1)};
    const Color sun[] = {WHITE(.25), C(1, .98, .95, .15), TRANSPARENT};
    const Color cloud[] = {C(.7, .73, .78, .3), TRANSPARENT},
                fog[] = {TRANSPARENT, C(.9, .92, .95, .12), C(.85, .88, .92, .2)};
    rect_gradient(v, 0, v->h, 0, sky, 4);
    radial(v, v->w * (.3 + .05 * sin(t * .02)), v->h * .15, 150, 100, 180, sun, 3, 1.);
    for (int i = 0; i < 3; i++) {
        double w = v->w * (.3 + i * .1);
        radial(v, v->w * (i * .4 + fmod(t * .01, 1.2)), v->h * (.1 + i * .08), w / 2, w * .2, w / 2,
               cloud, 2, 1.);
    }
    rect_gradient(v, v->h * .4, v->h, 0, fog, 3);
    const Color patch[] = {WHITE(.08), TRANSPARENT};
    for (int i = 0; i < 5; i++) {
        double phase = t * .05 + i * 1.2, w = v->w * (.25 + sin(phase * .7) * .1);
        radial(v, v->w * fmod(sin(phase) * .3 + .5 + i * .15, 1.2), v->h * (.6 + i * .08), w / 2,
               w * .3, w / 2, patch, 2, 1.);
    }
    double wind = sin(t * .3) * 100 + cos(t * .15) * 30,
           noise = (sin(t * .33) + sin(t * .19 + .8)) * .5;
    double sway = .8 + .4 * clamp01((noise * .5 + .5) * fmin(1., fabs(wind) / 150.));
    for (int plane = 0; plane < 3; plane++)
        for (int i = 0; i < (plane == 0 ? 80 : plane == 1 ? 60 : 35); i++) {
            double x = range(&rng, 0, 1), y = range(&rng, -.2, 1),
                   vmax = plane == 0   ? 10
                          : plane == 1 ? 15
                                       : 25;
            double vx = range(&rng, -vmax, vmax),
                   vy = range(&rng, 20 + 10 * plane, 50 + 20 * plane);
            range(&rng, .8, 1.2);
            double angle = range(&rng, 0, 360),
                   spin = range(&rng, -30 - 20 * plane, 30 + 20 * plane);
            double size = range(&rng,
                                plane == 0   ? 2
                                : plane == 1 ? 5
                                             : 10,
                                plane == 0   ? 5
                                : plane == 1 ? 10
                                             : 18);
            int shape = plane == 0   ? 3
                        : plane == 1 ? (int)bounded(&rng, 3)
                                     : (int)bounded(&rng, 2) + 1;
            double alpha = range(&rng,
                                 plane == 0   ? .2
                                 : plane == 1 ? .5
                                              : .75,
                                 plane == 0   ? .4
                                 : plane == 1 ? .7
                                              : .95);
            double phase = range(&rng, 0, 2 * PI);
            if (plane != 2)
                range(&rng, plane == 0 ? 3 : 1, plane == 0 ? 6 : 2);
            double glow = range(&rng,
                                plane == 0   ? .3
                                : plane == 1 ? .2
                                             : .4,
                                plane == 0   ? .6
                                : plane == 1 ? .4
                                             : .7);
            double z = 1. - plane * .2;
            x = v->w * (wrap(x + (vx + wind * z * .08) * t / 800 +
                                 sin(t * 2 + phase) * .018 * sway * z + .1,
                             1.2) -
                        .1);
            y = v->h * (wrap(y + vy * z * t / 800 + .15, 1.3) - .15);
            for (int j = 0; j < nz; j++) {
                const float *f = zones + 4 * j;
                double dx = x - f[0] * v->w, dy = y - f[1] * v->h, rr = f[2] * v->h,
                       dd = dx * dx + dy * dy;
                if (dd > .01 && dd < rr * rr) {
                    double k = rr * f[3] * (1. - dd / (rr * rr)) * .18 / sqrt(dd);
                    x += dx * k;
                    y += dy * k;
                }
            }
            double radius = size * (plane == 0 ? 1.5 : plane == 1 ? 1. : 1.25);
            if (x + radius < 0 || x - radius > v->w || y + radius < 0 || y - radius > v->h)
                continue;
            cairo_save(cr);
            cairo_translate(cr, x, y);
            cairo_rotate(cr, (angle + spin * t) * PI / 180);
            Color lights[] = {WHITE(alpha * glow *
                                    (plane == 0   ? 1.
                                     : plane == 1 ? .4
                                                  : .6)),
                              plane == 2 ? C(.9, .95, 1, alpha * .3) : WHITE(alpha * .2),
                              TRANSPARENT};
            if (plane == 1)
                lights[1] = TRANSPARENT;
            radial(v, 0, 0, radius, radius, radius, lights, plane == 1 ? 2 : 3, 1.);
            if (plane)
                crystal(v, size, shape, alpha, plane == 2);
            cairo_restore(cr);
        }
    const double ground = .88 * v->h;
    const Color ground_colors[] = {C(.95, .97, 1, .7), WHITE(.85), C(.9, .92, .95, .9)};
    rect_gradient(v, ground, v->h, ground, ground_colors, 3);
    for (int i = 0; i < 20; i++) {
        double x = range(&rng, 0, 1) * v->w, w = range(&rng, 50, 120), h = range(&rng, 10, 25),
               opacity = range(&rng, .6, .9);
        for (int shadow = 1; shadow >= 0; shadow--) {
            cairo_save(cr);
            cairo_translate(cr, x + 3 * shadow, ground + 2 * shadow);
            cairo_move_to(cr, -w / 2, 0);
            cairo_curve_to(cr, -w / 6, -h * 2 / 3, w / 6, -h * 2 / 3, w / 2, 0);
            cairo_close_path(cr);
            if (shadow) {
                color(cr, C(0, 0, 0, .1));
                cairo_fill(cr);
            } else {
                const Color pile[] = {WHITE(opacity * 1.1), C(.95, .97, 1, opacity)};
                cairo_pattern_t *p = cairo_pattern_create_linear(0, -h, 0, 0);
                stops(p, pile, 2);
                cairo_set_source(cr, p);
                cairo_fill(cr);
                cairo_pattern_destroy(p);
                oval_path(cr, 0, -.75 * h, w * .15, h * .15);
                color(cr, WHITE(.4));
                cairo_fill(cr);
            }
            cairo_restore(cr);
        }
    }
    const Color cold[] = {C(.85, .9, 1, .15), TRANSPARENT},
                warm[] = {TRANSPARENT, C(1, .95, .9, .1)};
    cairo_push_group(cr);
    rect_gradient(v, 0, v->h / 2, 0, cold, 2);
    rect_gradient(v, v->h / 2, v->h, 0, warm, 2);
    color(cr, C(.9, .93, 1, .08));
    cairo_paint(cr);
    cairo_pop_group_to_source(cr);
    cairo_set_operator(cr, CAIRO_OPERATOR_OVERLAY);
    cairo_paint_with_alpha(cr, .3);
    cairo_set_operator(cr, CAIRO_OPERATOR_OVER);
    const Color shade[] = {TRANSPARENT, TRANSPARENT, C(.3, .35, .45, .06), C(.2, .25, .35, .14)};
    cairo_pattern_t *p = cairo_pattern_create_radial(v->w / 2, v->h / 2, fmin(v->w, v->h) * .35,
                                                     v->w / 2, v->h / 2, fmax(v->w, v->h) * .75);
    stops(p, shade, 4);
    cairo_set_source(cr, p);
    cairo_paint(cr);
    cairo_pattern_destroy(p);
}
static float fog_rand(uint64_t *s) { return (float)(next(s) >> 33) / 4294967295.f; }
typedef struct {
    int p[512];
} Noise;
static void init_noise(Noise *n, uint64_t seed) {
    for (int i = 0; i < 256; i++)
        n->p[i] = i;
    for (int i = 255; i > 0; i--) {
        int j = (int)(fog_rand(&seed) * (i + 1)), tmp = n->p[i];
        n->p[i] = n->p[j];
        n->p[j] = tmp;
    }
    memcpy(n->p + 256, n->p, 256 * sizeof(n->p[0]));
}
static float fade(float x) { return x * x * x * (x * (x * 6 - 15) + 10); }
static float mixf(float a, float b, float t) { return a + t * (b - a); }
static float grad(int h, float x, float y, float z) {
    int n = h & 15;
    float u = n < 8 ? x : y, v = n < 4 ? y : (n == 12 || n == 14 ? x : z);
    return ((n & 1) ? -u : u) + ((n & 2) ? -v : v);
}
static float perlin(const Noise *n, float x, float y, float z) {
    int X = (int)floorf(x) & 255, Y = (int)floorf(y) & 255, Z = (int)floorf(z) & 255;
    x -= floorf(x);
    y -= floorf(y);
    z -= floorf(z);
    float u = fade(x), v = fade(y), w = fade(z);
    const int *p = n->p;
    int a = p[X] + Y, b = p[X + 1] + Y, aa = p[a] + Z, ab = p[a + 1] + Z, ba = p[b] + Z,
        bb = p[b + 1] + Z;
    float front = mixf(mixf(grad(p[aa], x, y, z), grad(p[ba], x - 1, y, z), u),
                       mixf(grad(p[ab], x, y - 1, z), grad(p[bb], x - 1, y - 1, z), u), v);
    float back =
        mixf(mixf(grad(p[aa + 1], x, y, z - 1), grad(p[ba + 1], x - 1, y, z - 1), u),
             mixf(grad(p[ab + 1], x, y - 1, z - 1), grad(p[bb + 1], x - 1, y - 1, z - 1), u), v);
    return (mixf(front, back, w) + 1) * .5f;
}
static float fbm(const Noise *n, float x, float y, float z, int octaves) {
    float sum = 0, weights = 0, amp = 1;
    for (int i = 0; i < octaves; i++) {
        sum += amp * perlin(n, x, y, z);
        weights += amp;
        amp *= .5f;
        x *= 2;
        y *= 2;
        z *= 2;
    }
    return sum / weights;
}
typedef struct {
    float x, y, z, size, vx, vy, phase;
} FogParticle;
static int sort_depth(const void *a, const void *b) {
    float x = ((const FogParticle *)a)->z, y = ((const FogParticle *)b)->z;
    return (x > y) - (x < y);
}
static void fog_scene(SbFogStreams *streams, Canvas *v, float t, const float *zones, int nz) {
    Noise density, particle_noise;
    init_noise(&density, 777);
    init_noise(&particle_noise, 988);
    cairo_t *cr = v->cr;
    // Each cell is one 64-step volume integral, matching the desktop's 32-by-32 density field.
    cairo_save(cr);
    cairo_set_antialias(cr, CAIRO_ANTIALIAS_NONE);
    for (int row = 0; row < 32; row++)
        for (int col = 0; col < 32; col++) {
            float x = ((float)col / 32 * 2000 - 1000) * .01f + t * .5f,
                  y = (float)row / 32 * 1000 * .01f + t * .3f, integrated = 0.f;
            for (int step = 0; step < 64; step++) {
                float n = fbm(&density, x, y, step * (200.f / 64) * .01f, 6);
                integrated += fmaxf(0.f, n - .4f) * .6f * (1.f - integrated);
                if (integrated > .99f)
                    break;
            }
            double a = integrated * (.5 + row / 64.) * .4;
            for (int j = 0; j < nz; j++) {
                const float *z = zones + 4 * j;
                double dist =
                    hypot(((col + .5) / 32. - z[0]) * v->w, ((row + .5) / 32. - z[1]) * v->h);
                a *= fmin(1., dist / fmax(12., z[2] * v->h * z[3]));
            }
            cairo_rectangle(cr, col * v->w / 32, row * v->h / 32, v->w / 32, v->h / 32);
            color(cr, WHITE(a));
            cairo_fill(cr);
        }
    cairo_restore(cr);
    FogParticle particles[150];
    uint64_t rng = 888;
    for (int i = 0; i < 150; i++) {
        FogParticle *p = &particles[i];
        p->x = fog_rand(&rng) * 2000 - 1000;
        p->y = fog_rand(&rng) * 1500;
        p->z = fog_rand(&rng) * 500;
        p->size = 100 + fog_rand(&rng) * 200;
        fog_rand(&rng);
        p->vx = (fog_rand(&rng) * 2 - 1) * .3f;
        p->vy = (fog_rand(&rng) * .5f - .25f) * .3f;
        p->phase = fog_rand(&rng) * 100;
    }
    qsort(particles, 150, sizeof(*particles), sort_depth);
    for (int i = 0; i < 150; i++) {
        FogParticle p = particles[i];
        p.x = (float)(wrap(p.x + p.vx * t * 60. + 1000., 2000.) - 1000.);
        p.y += p.vy * t * 60;
        double scale = 100. / (p.z + 100), x = v->w / 2 + p.x * scale, y = p.y * scale,
               r = p.size * scale / 2;
        if (x + r < 0 || x - r > v->w || y + r < 0 || y - r > v->h)
            continue;
        double d = .15 + .25 * fbm(&particle_noise, p.x * .01f + t * .2f, p.y * .01f + t * .15f,
                                   p.phase, 3);
        double a = d * .6 * fmax(0., 1. - (p.z + 100) / 600.);
        Color glow[] = {WHITE(a), WHITE(a / 2), TRANSPARENT};
        radial(v, x, y, r, r, r, glow, 3, 1.);
    }
    /* Retain only the live ten-second stream history. Work per frame is bounded
       even when the dashboard stays open for days. */
    if (!streams->initialized || t < streams->last_time) {
        memset(streams, 0, sizeof(*streams));
        streams->initialized = 1;
        streams->rng = 666;
    }
    double remaining = fmin(10., fmax(0., t - streams->last_time));
    streams->last_time = t;
    while (remaining > 1e-6) {
        double dt = fmin(1. / 60., remaining);
        remaining -= dt;
        streams->spawn_age += dt;
        if (streams->spawn_age > .5 && streams->count < 20) {
            streams->spawn_age = 0.;
            SbFogStream *line = &streams->streams[streams->count++];
            double start = fog_rand(&streams->rng) * v->h;
            line->count = (int)(5 + fog_rand(&streams->rng) * 10);
            line->age = 0;
            for (int i = 0; i < line->count; i++) {
                line->x[i] = (float)(i * 20 - 100);
                line->y[i] = (float)(start + fog_rand(&streams->rng) * 40 - 20);
            }
            line->alpha = .1f + fog_rand(&streams->rng) * .2f;
        }
        for (int k = 0; k < streams->count;) {
            SbFogStream *line = &streams->streams[k];
            line->age += (float)dt;
            if (line->age > 10 || line->x[0] > v->w + 100) {
                memmove(line, line + 1, (size_t)(--streams->count - k) * sizeof(*line));
                continue;
            }
            for (int i = 0; i < line->count; i++) {
                line->x[i] += (float)(30 * dt);
                line->y[i] += (float)(sin(line->x[i] * .01) * 20 * dt);
            }
            k++;
        }
    }
    for (int k = 0; k < streams->count; k++) {
        SbFogStream *line = &streams->streams[k];
        for (int i = 0; i < line->count; i++) {
            if (i == 0)
                cairo_move_to(cr, line->x[i], line->y[i]);
            else
                cairo_line_to(cr, line->x[i], line->y[i]);
        }
        color(cr, WHITE(line->alpha * (1. - line->age / 10.)));
        cairo_set_line_width(cr, 2);
        cairo_stroke(cr);
    }
}
int sb_vector_frame(SbFogStreams *streams, int mode, int w, int h, float logical_height, float t,
                    const float *zones, int count, uint8_t *rgba) {
    if (w < 1 || h < 1 || w > 2048 || h > 2048 || logical_height <= 0 || !isfinite(t))
        return 0;
    cairo_surface_t *surface = cairo_image_surface_create(CAIRO_FORMAT_ARGB32, w, h);
    if (cairo_surface_status(surface) != CAIRO_STATUS_SUCCESS) {
        cairo_surface_destroy(surface);
        return 0;
    }
    uint8_t *data = cairo_image_surface_get_data(surface);
    int stride = cairo_image_surface_get_stride(surface);
    if (mode == 4) { /* Composite density over the native shader's straight RGBA backdrop. */
        for (int y = 0; y < h; y++)
            for (int x = 0; x < w; x++) {
                const uint8_t *s = rgba + 4 * (y * w + x);
                uint32_t a = s[3];
                ((uint32_t *)(data + y * stride))[x] =
                    (a << 24) | (((s[0] * a + 127) / 255) << 16) | (((s[1] * a + 127) / 255) << 8) |
                    ((s[2] * a + 127) / 255);
            }
        cairo_surface_mark_dirty(surface);
    }
    cairo_t *cr = cairo_create(surface);
    double scale = h / logical_height;
    cairo_scale(cr, scale, scale);
    cairo_set_line_cap(cr, CAIRO_LINE_CAP_ROUND);
    Canvas v = {cr, w / scale, logical_height};
    int completed = 1;
    if (mode == 0)
        completed = clear_scene(&v, t);
    else if (mode == 3)
        snow_scene(&v, t, zones, count);
    else
        fog_scene(streams, &v, t, zones, count);
    cairo_surface_flush(surface);
    int ok = completed && cairo_status(cr) == CAIRO_STATUS_SUCCESS &&
             cairo_surface_status(surface) == CAIRO_STATUS_SUCCESS;
    if (ok)
        for (int y = 0; y < h; y++)
            for (int x = 0; x < w; x++) {
                uint32_t color = ((uint32_t *)(data + y * stride))[x], a = color >> 24;
                uint8_t *dst = rgba + 4 * (y * w + x);
                dst[3] = a;
                for (int k = 0; k < 3; k++)
                    dst[k] = a ? (uint8_t)((((color >> (16 - 8 * k)) & 255) * 255 + a / 2) / a) : 0;
            }
    cairo_destroy(cr);
    cairo_surface_destroy(surface);
    return ok;
}

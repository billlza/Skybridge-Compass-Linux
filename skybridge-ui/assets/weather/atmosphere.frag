#version 300 es
precision highp float;
precision highp int;
out vec4 outColor;
vec3 toLinearSrgb(vec3 c) { return mix(c/12.92, pow((c+0.055)/1.055,vec3(2.4)), greaterThan(c,vec3(0.04045))); }
vec3 fromLinearSrgb(vec3 c) { return mix(12.92*c, 1.055*pow(max(c,vec3(0.0)),vec3(1.0/2.4))-0.055, greaterThan(c,vec3(0.0031308))); }
// Camera, density integration, rain, wet glass and aerosol fields follow the shipping weather renderers.
uniform vec2 iResolution;
uniform float iTime;
uniform float weatherMode;
uniform float quality;
uniform float intensity;
uniform float wind;
uniform float allowFlash;
uniform float rainReferenceHeight;

uniform int clearCount;
uniform vec4 clearZones[8];
float weatherRainClearMask(vec2 uv, vec2 resolution) {
    float mask = 1.0;
    for (int i = 0; i < 8; ++i) {
        if (i >= clearCount) break;
        vec4 z = clearZones[i];
        float dist = length((uv - z.xy) * vec2(resolution.x / resolution.y, 1.0));
        mask *= 1.0 - (1.0 - smoothstep(0.0, z.z, dist)) * z.w;
    }
    return mask;
}
uniform int rainGlassCount;
uniform int glassOnly;
uniform vec4 rainGlass[24];
uniform sampler2D cloudNoise;

float cl01(float x) {
    return clamp(x, 0.0, 1.0);
}

vec2 cloudSliceOrigin(float z) {
    return vec2(mod(z, 8.0), floor(z / 8.0)) * 66.0 + vec2(1.5);
}
vec3 cloudVolume(vec3 p) {
    vec3 voxel = fract(p) * 64.0;
    float slice = floor(voxel.z);
    vec3 lower = texture(cloudNoise, (cloudSliceOrigin(slice) + voxel.xy) / 528.0).rgb;
    vec3 upper = texture(cloudNoise, (cloudSliceOrigin(mod(slice+1.0,64.0)) + voxel.xy) / 528.0).rgb;
    return mix(lower, upper, fract(voxel.z));
}
float cloudDensity(vec3 p, float detail) {
    vec3 field = cloudVolume(p * 0.22);
    float shape = field.r * 0.60 + field.b * 0.40;
    float body = shape - 0.445;
    float erosion = 0.5;
    if (detail > 0.65) {
        erosion = cloudVolume(p * 0.63 + vec3(0.17, 0.31, 0.73)).g;
    }
    body -= (1.0 - erosion) * 0.15 * (1.0 - smoothstep(0.0, 0.20, body));
    float base = smoothstep(0.0, 0.10, p.y);
    float top = 1.0 - smoothstep(0.48, 0.90, p.y);
    return max(body, 0.0) * 20.0 * base * top;
}

vec3 cloudViewRay(vec2 uv) {
    // A fixed vertical field of view preserves the volume's proportions on wide screens.
    float aspect = iResolution.x / max(iResolution.y, 1.0);
    vec3 forward = normalize(vec3(0.0, 0.65, 1.0));
    vec3 cameraUp = vec3(0.0, forward.z, -forward.y);
    vec2 film = vec2((uv.x - 0.5) * aspect, 0.5 - uv.y);
    return normalize(forward + vec3(film.x, 0.0, 0.0) + cameraUp * film.y);
}

vec4 cloudySky(vec2 uv, float t, float amp, float windAmt) {
    vec3 ray = cloudViewRay(uv);
    vec3 sun = normalize(vec3(0.65, 0.62, 0.44));
    float sunlight = pow(cl01(dot(ray, sun)), 18.0);
    vec3 sky = mix(vec3(0.12, 0.23, 0.36), vec3(0.38, 0.49, 0.58), cl01(uv.y * 1.1));
    sky += vec3(0.20, 0.17, 0.11) * sunlight;
    sky = vec3(toLinearSrgb(vec3(sky)));

    float start = 2.4 / ray.y;
    float end = min(3.3 / ray.y, 24.0);
    float steps = quality > 0.65 ? 48.0 : 24.0;
    float stepSize = (end - start) / steps;
    // Stratified, screen-stable offsets break up visible march planes without temporal flicker.
    float jitter = fract(52.9829189 * fract(dot(floor(uv * iResolution), vec2(0.06711056, 0.00583715))));
    // Translate one continuous volume. Never wrap individual clouds across a screen edge.
    vec3 drift = vec3(-t * mix(0.012, 0.035, windAmt), 0.0, -t * 0.004);
    float transmittance = 1.0;
    vec3 radiance = vec3(0.0);
    for (int i = 0; i < 48; i += 1) {
        if (float(i) >= steps || start >= end) break;
        float distance = start + (float(i) + jitter) * stepSize;
        vec3 p = ray * distance + vec3(2.8, -2.4, 1.4) + drift;
        float density = cloudDensity(p, quality);
        if (density > 0.001) {
            // Beer-Lambert extinction gives an opaque belly and translucent thin edges.
            float nearDensity = cloudDensity(p + sun * 0.14, quality);
            float shadow = nearDensity * 0.65;
            shadow += cloudDensity(p + sun * 0.55, 0.0) * 0.35;
            float direct = exp(-shadow * 1.4);
            float ambient = mix(0.48, 0.78, smoothstep(0.0, 0.9, p.y));
            vec3 light = vec3(0.32, 0.40, 0.50) * ambient;
            light += vec3(toLinearSrgb(vec3(0.98, 0.94, 0.85))) * direct * 0.58;
            light += vec3(0.065, 0.075, 0.085) * (1.0 - exp(-density * 1.4));
            light += vec3(0.15, 0.14, 0.12) * cl01((density - nearDensity) * 0.45);
            float aerial = 1.0 - exp(-distance * 0.055);
            light = mix(light, sky, aerial);
            float opacity = 1.0 - exp(-density * stepSize * mix(1.8, 2.8, amp));
            radiance += transmittance * opacity * light;
            transmittance *= 1.0 - opacity;
            if (transmittance < 0.015) break;
        }
    }
    vec3 color = vec3(fromLinearSrgb(vec3(radiance + transmittance * sky)));
    // Keep the navigation and body text on a quiet, deep-blue atmospheric foreground.
    float foreground = smoothstep(0.38, 1.0, uv.y);
    color = mix(color, vec3(0.035, 0.065, 0.115), foreground * 0.94);
    float vignette = 1.0 - 0.14 * pow(abs(uv.x - 0.5) * 2.0, 2.0);
    return vec4(color * vignette, 1.0);
}

float rainHash(vec2 p) {
    vec3 q = fract(vec3(p.x, p.y, p.x) * 0.1031);
    q += dot(q, q.yzx + vec3(33.33, 33.33, 33.33));
    return fract((q.x + q.y) * q.z);
}

float rainNoise(vec2 p) {
    vec2 cell = floor(p);
    vec2 f = fract(p);
    f = f * f * (3.0 - 2.0 * f);
    return mix(mix(rainHash(cell), rainHash(cell + vec2(1.0, 0.0)), f.x),
               mix(rainHash(cell + vec2(0.0, 1.0)), rainHash(cell + vec2(1.0, 1.0)), f.x), f.y);
}

float rainCloudField(vec2 p) {
    float value = rainNoise(p) * 0.56;
    value += rainNoise(p * 2.03 + vec2(7.1, 2.7)) * 0.28;
    value += rainNoise(p * 4.11 + vec2(13.7, 9.2)) * 0.16;
    return value;
}

vec3 rainToLinear(vec3 c) {
    return mix(c / 12.92, pow((c + 0.055) / 1.055, vec3(2.4, 2.4, 2.4)), step(0.04045, c));
}

vec3 rainToDisplay(vec3 c) {
    c = max(c, vec3(0.0, 0.0, 0.0));
    return mix(c * 12.92, 1.055 * pow(c, vec3(0.4166667, 0.4166667, 0.4166667)) - 0.055,
               step(0.0031308, c));
}

vec3 rainSky(vec2 p, float t, float storm) {
    float horizon = smoothstep(-0.32, 0.38, p.y);
    float cloud = rainCloudField(vec2(p.x * 2.0 + t * 0.007, p.y * 2.8 - t * 0.004));
    float veil = rainNoise(p * vec2(0.8, 3.1) + vec2(t * 0.004, 1.7));
    float light = exp(-pow((p.x - 0.24) * 2.6, 2.0) - pow((p.y + 0.10) * 3.2, 2.0));
    vec3 color = mix(rainToLinear(vec3(0.12, 0.17, 0.20)),
                       rainToLinear(vec3(0.29, 0.34, 0.35)), horizon);
    color *= mix(0.48, 1.12, smoothstep(0.18, 0.80, cloud));
    color += rainToLinear(vec3(0.28, 0.29, 0.27)) * light * veil * 0.55;
    return color * mix(1.0, 0.68, storm);
}

float rainStreak(vec2 p, float t, vec2 gridSize, float speed, float slant,
                 float shutter, float width, float pixel, float seed) {
    vec2 velocity = vec2(slant, speed);
    // Align the cell columns with the velocity, so a long exposure never clips
    // against a vertical cell boundary. Time only advects the falling axis.
    vec2 grid = vec2(p.x - p.y * slant / speed, p.y - speed * t) * gridSize +
                  vec2(seed, seed * 0.37);
    // Independent column phases remove synchronized rows while retaining terminal velocity.
    grid.y += rainHash(vec2(floor(grid.x), seed + 83.1)) * 17.0;
    vec2 cell = floor(grid);
    float choice = rainHash(cell + vec2(seed, 4.7));
    vec2 center = vec2(0.24 + rainHash(cell) * 0.52,
                          0.42 + rainHash(cell + vec2(9.2, 7.6)) * 0.48);
    vec2 offset = (fract(grid) - center) / gridSize;
    offset.x += offset.y * slant / speed;
    vec2 direction = normalize(velocity);
    float along = dot(offset, direction);
    float across = abs(dot(offset, vec2(direction.y, -direction.x)));
    float streakLength = length(velocity) * shutter * mix(0.72, 1.25, choice);
    float radius = width * mix(0.65, 1.2, choice);
    // Prefilter a subpixel filament instead of switching a hard edge on and off.
    // Preserve its integrated brightness as the footprint crosses pixel centers.
    float sigma = max(pixel, width * 2.0);
    float body = exp(-0.5 * across * across / (sigma * sigma)) * radius / sigma;
    float tail = smoothstep(-streakLength, -streakLength * 0.10, along);
    float head = 1.0 - smoothstep(-pixel, pixel, along);
    float exposure = mix(0.35, 1.0, choice) * step(0.18, choice);
    return body * tail * head * exposure;
}

vec2 rainWaterWaves(vec2 p, float t) {
    vec2 cell = floor(p);
    vec2 f = fract(p);
    float waves = 0.0;
    float impacts = 0.0;
    for (int y = -1; y <= 1; y += 1) {
        for (int x = -1; x <= 1; x += 1) {
            vec2 neighbor = vec2(float(x), float(y));
            float seed = rainHash(cell + neighbor);
            float age = fract(t * 0.65 + seed * 11.3);
            vec2 center = neighbor + vec2(0.2 + seed * 0.6,
                0.2 + rainHash(cell + neighbor + vec2(9.4, 3.2)) * 0.6);
            float distance = length(f - center);
            float envelope = smoothstep(0.0, 0.05, age) * (1.0 - smoothstep(0.65, 1.0, age));
            float ringDistance = distance - age * 0.95;
            waves += cos(ringDistance * 48.0) * exp(-abs(ringDistance) * 24.0) * envelope * exp(-age * 2.2);
            impacts += exp(-distance * distance * 850.0) * (1.0 - smoothstep(0.0, 0.12, age));
        }
    }
    return vec2(waves, impacts);
}

vec4 cinematicRain(vec2 uv, vec2 viewport, float time, float intensity,
                      float wind, float quality, float storm, float allowFlash,
                      float disperse, vec2 flowOffset) {
    float aspect = viewport.x / max(viewport.y, 1.0);
    vec2 p = (uv - 0.5) * vec2(aspect, 1.0);
    float pixel = 1.0 / max(viewport.y, 1.0);
    vec3 color = rainSky(p, time, storm);
    float fog = exp(-pow((p.y - 0.20) * 5.2, 2.0));
    color = mix(color, rainToLinear(vec3(0.26, 0.30, 0.31)), fog * intensity * 0.22);

    float water = smoothstep(0.75, 0.79, uv.y);
    if (water > 0.0) {
        float depth = max(uv.y - 0.71, 0.03);
        vec2 plane = vec2(p.x / depth * 2.8, 1.6 / depth);
        vec2 waves = rainWaterWaves(plane, time);
        float shimmer = rainNoise(plane * 1.8 + vec2(time * 0.17, time * 0.06));
        vec2 reflection = vec2(p.x + waves.x * 0.004,
                                   0.24 - (uv.y - 0.77) * 1.7 + shimmer * 0.009);
        vec3 reflected = rainSky(reflection, time, storm);
        float fresnel = mix(0.72, 0.30, smoothstep(0.77, 1.0, uv.y));
        vec3 waterColor = mix(rainToLinear(vec3(0.035, 0.060, 0.075)), reflected, fresnel);
        waterColor += rainToLinear(vec3(0.31, 0.36, 0.38)) *
                      (max(waves.x, 0.0) * 0.30 + waves.y * 0.60) * intensity;
        color = mix(color, waterColor, water);
    }

    float slant = 0.11 + wind * 0.32 + sin(time * 0.11) * 0.012;
    slant *= mix(1.0, 1.45, storm);
    vec2 rainPosition = p + flowOffset * vec2(aspect, 1.0);
    float streaks = rainStreak(rainPosition, time, vec2(110.0, 13.0), 0.48, slant * 0.45,
                               0.035, pixel * 0.20, pixel * 0.70, 7.0) * 0.15;
    streaks += rainStreak(rainPosition, time, vec2(64.0, 8.0), 0.87, slant * 0.72,
                          0.035, pixel * 0.27, pixel * 0.70, 19.0) * 0.29;
    streaks += rainStreak(rainPosition, time, vec2(31.0, 4.0), 1.38, slant,
                          0.045, pixel * 0.36, pixel * 0.75, 31.0) * 0.42;
    if (quality > 0.65) {
        streaks += rainStreak(rainPosition, time, vec2(15.0, 2.0), 1.91, slant * 1.30,
                              0.045, pixel * 0.48, pixel * 1.10, 47.0) * 0.18;
    }
    streaks *= intensity * mix(0.80, 1.30, storm) * disperse;
    color += rainToLinear(vec3(0.67, 0.72, 0.76)) * streaks;
    float flashPhase = fract(time / 13.0);
    float flash = exp(-pow((flashPhase - 0.72) * 220.0, 2.0)) +
                  exp(-pow((flashPhase - 0.728) * 330.0, 2.0)) * 0.45;
    color += rainToLinear(vec3(0.20, 0.23, 0.26)) * flash * storm * allowFlash;
    float vignette = 1.0 - smoothstep(0.35, 1.15, length(p * vec2(0.60, 0.85))) * 0.24;
    color *= vignette;
    return vec4(clamp(rainToDisplay(color), 0.0, 1.0), 1.0);
}

vec4 rainBead(vec2 offset, float radius, float elongation) {
    vec2 q = offset / vec2(radius, radius * elongation);
    float d = length(q);
    float coverage = 1.0 - smoothstep(0.84, 1.08, d);
    float rim = exp(-pow((d - 0.83) * 10.0, 2.0));
    float highlight = exp(-dot(q + vec2(0.30, 0.36), q + vec2(0.30, 0.36)) * 20.0);
    float caustic = exp(-pow(q.x * 2.5, 2.0) - pow((q.y - 0.55) * 7.0, 2.0));
    vec3 color = mix(vec3(0.11, 0.16, 0.18), vec3(0.90, 0.95, 0.96),
                       clamp(highlight + caustic * 0.55 + rim * 0.28, 0.0, 1.0));
    return vec4(color, coverage * min(0.24 + rim * 0.40 + highlight * 0.65, 1.0));
}

vec4 rainWetGlass(vec2 uv, vec2 viewport, float time, vec4 region,
                    float cornerRadius, float intensity) {
    if (region.z <= 0.0 || region.w <= 0.0) return vec4(0.0, 0.0, 0.0, 0.0);
    vec2 local = (uv - region.xy) * viewport;
    vec2 extent = region.zw * viewport;
    float radiusScale = max(viewport.y / 900.0, 0.40);
    float margin = 14.0 * radiusScale;
    if (local.x < -margin || local.y < -margin || local.x > extent.x + margin || local.y > extent.y + margin) {
        return vec4(0.0, 0.0, 0.0, 0.0);
    }
    float seed = rainHash(region.xy * 127.0 + region.zw * 53.0);
    float corner = cornerRadius * viewport.y;
    vec4 result = vec4(0.0, 0.0, 0.0, 0.0);
    if (local.x > corner && local.x < extent.x - corner && abs(local.y) < margin) {
        float spacing = 43.0 * radiusScale;
        float cell = floor(local.x / spacing);
        float variation = rainHash(vec2(cell, seed * 71.0));
        float age = fract(time * 0.019 + variation);
        float radius = (1.4 + age * 2.8) * radiusScale;
        vec2 center = vec2((cell + 0.2 + variation * 0.6) * spacing, radius * 0.25);
        result = rainBead(local - center, radius, 1.10 + age * 0.40);
        result.w *= smoothstep(0.0, 0.06, age) * (1.0 - smoothstep(0.92, 1.0, age));
    }
    float edge = local.x < extent.x * 0.5 ? 0.0 : extent.x;
    if (abs(local.x - edge) < margin && local.y > corner && local.y < extent.y - corner) {
        float spacing = 82.0 * radiusScale;
        float cell = floor(local.y / spacing);
        float variation = rainHash(vec2(cell + edge * 0.13, seed * 97.0));
        float age = fract(time * (0.022 + variation * 0.016) + variation * 7.0);
        float radius = (2.0 + variation * 2.2) * radiusScale;
        vec2 center = vec2(edge + (edge == 0.0 ? -0.25 : 0.25) * radius,
                               (cell + 0.12 + age * 0.73) * spacing);
        vec4 bead = rainBead(local - center, radius, 1.35 + age * 0.95);
        bead.w *= smoothstep(0.0, 0.08, age) * (1.0 - smoothstep(0.87, 1.0, age));
        if (bead.w > result.w) result = bead;
    }
    // Water gathers under the lower lip, stretches, then detaches under gravity.
    if (local.x > corner && local.x < extent.x - corner && abs(local.y - extent.y) < margin) {
        float spacing = 97.0 * radiusScale;
        float cell = floor(local.x / spacing);
        float variation = rainHash(vec2(cell + 17.0, seed * 63.0));
        float age = fract(time * 0.028 + variation * 5.0);
        float radius = (1.5 + sqrt(age) * 2.1) * radiusScale;
        float falling = max(age - 0.80, 0.0);
        vec2 center = vec2((cell + 0.2 + variation * 0.6) * spacing,
                               extent.y + radius * 0.25 + falling * falling * 220.0 * radiusScale);
        vec4 bead = rainBead(local - center, radius, 1.15 + age * 0.85);
        bead.w *= smoothstep(0.0, 0.08, age) * (1.0 - smoothstep(0.88, 1.0, age));
        if (bead.w > result.w) result = bead;
    }
    result.w *= intensity;
    return result;
}

vec4 rainApplyWetGlass(vec4 background, vec4 wet) {
    return vec4(rainToDisplay(mix(rainToLinear(background.rgb), rainToLinear(wet.rgb), wet.w)), background.w);
}

vec4 rainySky(vec2 uv, float t, float amp, float windAmt, float storm) {
    vec2 reference = rainReferenceHeight > 0.0 ? iResolution * (rainReferenceHeight / iResolution.y) : iResolution;
    float cleared = weatherRainClearMask(uv, iResolution);
    if(glassOnly==0) return cinematicRain(uv, reference, t, amp, windAmt, quality, storm, allowFlash, cleared, vec2(0.0));
    vec4 result=vec4(0.0);
    for(int index=0;index<12;index++) {
        if(index>=rainGlassCount) break;
        vec4 wet=rainWetGlass(uv,reference,t,rainGlass[index*2],rainGlass[index*2+1].x,amp*cleared);
        result=vec4(wet.rgb*wet.a,wet.a)+result*(1.0-wet.a);
    }
    return result.a>0.0 ? vec4(result.rgb/result.a,result.a) : vec4(0.0);
}

float hazeHash(vec3 p) {
    p = fract(p * 0.1031);
    float hashOffset = dot(p, p.zyx + vec3(31.32, 31.32, 31.32));
    p += vec3(hashOffset, hashOffset, hashOffset);
    return fract((p.x + p.y) * p.z);
}

float hazeNoise(vec3 p) {
    vec3 cell = floor(p);
    vec3 f = fract(p);
    f = f * f * (3.0 - 2.0 * f);
    float nearPlane = mix(
        mix(hazeHash(cell), hazeHash(cell + vec3(1.0, 0.0, 0.0)), f.x),
        mix(hazeHash(cell + vec3(0.0, 1.0, 0.0)), hazeHash(cell + vec3(1.0, 1.0, 0.0)), f.x), f.y);
    float farPlane = mix(
        mix(hazeHash(cell + vec3(0.0, 0.0, 1.0)), hazeHash(cell + vec3(1.0, 0.0, 1.0)), f.x),
        mix(hazeHash(cell + vec3(0.0, 1.0, 1.0)), hazeHash(cell + vec3(1.0, 1.0, 1.0)), f.x), f.y);
    return mix(nearPlane, farPlane, f.z);
}

vec3 hazeToLinear(vec3 color) {
    return mix(color / 12.92, pow((color + 0.055) / 1.055, vec3(2.4, 2.4, 2.4)), step(vec3(0.04045, 0.04045, 0.04045), color));
}

vec3 hazeToDisplay(vec3 color) {
    color = max(color, vec3(0.0, 0.0, 0.0));
    return mix(color * 12.92, 1.055 * pow(color, vec3(1.0 / 2.4, 1.0 / 2.4, 1.0 / 2.4)) - 0.055, step(vec3(0.0031308, 0.0031308, 0.0031308), color));
}

vec3 hazeViewRay(vec2 uv, vec2 viewport) {
    return normalize(vec3((uv.x - 0.5) * viewport.x / viewport.y, 0.61 - uv.y, 1.5));
}

float hazeTerrainHeight(float x, float seed) {
    float broad = hazeNoise(vec3(x * 0.46, seed, 0.7));
    float detail = hazeNoise(vec3(x * 1.31, seed + 8.3, 0.2));
    float ridge = abs(hazeNoise(vec3(x * 3.7, seed + 21.4, 1.3)) - 0.5);
    return broad * 0.62 + detail * 0.26 + ridge * 0.24;
}

vec4 cinematicHaze(vec2 uv, vec2 viewport, float time, float intensity, float wind,
                     float quality, vec3 tint, float grainAmount, vec2 flowOffset) {
    float amount = clamp(intensity, 0.0, 1.0);
    vec3 ray = hazeViewRay(uv, viewport);
    vec3 sunDirection = normalize(vec3(0.10, 0.41, 1.5));
    float alignment = max(dot(ray, sunDirection), 0.0);
    float halo = exp((alignment - 1.0) * 46.0);
    float sunDisc = smoothstep(0.999975, 0.999991, alignment);

    // Dense aerosols mute blue light first. The distant sun shares the scattering direction.
    vec3 warmLight = hazeToLinear(mix(vec3(0.93, 0.84, 0.69), tint, 0.22));
    vec3 upperSky = hazeToLinear(vec3(0.25, 0.32, 0.38));
    vec3 horizon = hazeToLinear(mix(vec3(0.60, 0.57, 0.50), tint, 0.25));
    vec3 sky = mix(upperSky, horizon, smoothstep(0.03, 0.64, uv.y));
    sky += warmLight * (halo * 0.23 + sunDisc * 1.4);

    // Quiet distant terrain gives the aerosol a measurable depth reference. Each ridge
    // terminates the same atmosphere ray at its actual distance; no screen-space fog blobs.
    float rayLength = 18.0;
    for (int ridgeIndex = 0; ridgeIndex < 3; ridgeIndex += 1) {
        float ridge = float(ridgeIndex);
        float planeDepth = 16.0 - ridge * 5.0;
        float hitDistance = planeDepth / ray.z;
        float x = ray.x * hitDistance;
        float height = hazeTerrainHeight(x, 4.7 + ridge * 13.3) * (2.1 - ridge * 0.38) - ridge * 0.40;
        float y = 1.1 + ray.y * hitDistance;
        float coverage = 1.0 - smoothstep(-0.025, 0.025, y - height);
        vec3 terrain = hazeToLinear(mix(vec3(0.20, 0.27, 0.31), vec3(0.085, 0.13, 0.17), ridge * 0.5));
        float surfaceDetail = hazeNoise(vec3(x * 3.8, y * 5.1, 9.0 + ridge));
        terrain *= mix(0.76, 1.15, surfaceDetail);
        sky = mix(sky, terrain, coverage);
        rayLength = mix(rayLength, hitDistance, coverage);
    }

    vec3 transmittance = vec3(1.0, 1.0, 1.0);
    vec3 scatteredLight = vec3(0.0, 0.0, 0.0);
    float g = 0.68;
    float phase = (1.0 - g * g) / (12.5663706 * pow(1.0 + g * g - 2.0 * g * alignment, 1.5));
    vec3 drift = vec3(time * (0.018 + clamp(wind, 0.0, 1.0) * 0.038), 0.0, time * 0.009);
    drift += vec3(flowOffset.x * 4.0, -flowOffset.y * 4.0, 0.0);
    float stepLength = rayLength / (quality > 0.65 ? 24.0 : 12.0);
    for (int stepIndex = 0; stepIndex < 24; stepIndex += 1) {
        if (quality <= 0.65 && stepIndex >= 12) break;
        float distance = (float(stepIndex) + 0.5) * stepLength;
        vec3 position = vec3(0.0, 1.1, 0.0) + ray * distance;
        float field = hazeNoise(position * vec3(0.38, 0.55, 0.31) + drift);
        float layer = exp(-max(position.y - 0.2, 0.0) * 0.36);
        float density = mix(0.045, 0.24, amount) * layer * mix(0.62, 1.38, field);
        vec3 extinction = density * vec3(0.78, 0.95, 1.22);
        vec3 segment = exp(-extinction * stepLength);
        vec3 lightPosition = position + sunDirection * max((7.0 - position.y) / sunDirection.y, 0.0);
        float lightVeil = hazeNoise(lightPosition * vec3(0.30, 0.19, 0.30) + drift * 0.42);
        float sunVisibility = exp(-density * (2.5 + distance * 0.22) - smoothstep(0.32, 0.76, lightVeil) * 2.0);
        vec3 ambient = hazeToLinear(vec3(0.37, 0.40, 0.43));
        vec3 lighting = ambient * 0.42 + warmLight * phase * sunVisibility * 2.0;
        scatteredLight += transmittance * (vec3(1.0, 1.0, 1.0) - segment) * lighting;
        transmittance *= segment;
    }

    vec3 color = sky * transmittance + scatteredLight;
    // A quiet foreground preserves the existing dashboard's light text and controls.
    color = mix(color, hazeToLinear(vec3(0.065, 0.085, 0.12)), smoothstep(0.57, 1.0, uv.y) * 0.91);
    vec2 edge = vec2((uv.x - 0.5) * viewport.x / viewport.y, uv.y - 0.46);
    color *= 1.0 - 0.10 * smoothstep(0.2, 0.95, length(edge));
    float grain = (hazeNoise(vec3(uv * viewport * 0.52, time * 0.4)) - 0.5) * 0.003;
    float grainOffset = grain * grainAmount * quality;
    color = hazeToDisplay(color) + vec3(grainOffset, grainOffset, grainOffset);
    return vec4(clamp(color, vec3(0.0, 0.0, 0.0), vec3(1.0, 1.0, 1.0)), 1.0);
}



            
            
            
            uniform sampler2D fogLattice;
            uniform vec2 offsets[6];
            float fogNoise(vec2 p, vec2 offset) {
                vec2 f = fract(p);
                vec2 curve = f * f * (3.0 - 2.0 * f);
                return texture(fogLattice, (offset + floor(p) + curve + .5)/vec2(512.,428.)).r;
            }
            vec4 fogVolume(vec2 xy) {
                vec4 pointer = clearCount > 0 ? clearZones[clearCount-1] : vec4(0.);
                float time = iTime;
                vec2 uv = xy / iResolution, p = uv * 8.0 + time * .1;
                float base = 0.0, fine = 0.0, weight = .5;
                for (int i=0; i<6; ++i) {
                    float n = fogNoise(p,offsets[i]);
                    if (i < 5) base += n * weight;
                    if (i > 0) fine += n * weight * 2.0;
                    p *= 2.0; weight *= .5;
                }
                p = uv * 6.0 + vec2(sin(time * .2),cos(time * .15)) * .5;
                float flow = 0.0;
                weight = .5;
                for (int i=0; i<5; ++i) {
                    flow += weight * fogNoise(p, vec2(12,302));
                    p *= 2.0; weight *= .5;
                }
                float haze = .7 * base + .3 * fine + .4 * flow;
                float alpha = haze * .8;
                if (pointer.z > 0.0) {
                    vec2 diff = uv - pointer.xy;
                    float influence = pow(clamp(1.0-length(diff)/pointer.z, 0.0, 1.0), 2.0);
                    alpha *= 1.0 - influence * pointer.w;
                    if (influence > .1) alpha += sin(atan(diff.y,diff.x)*8.0 + time*4.0)*influence*.06;
                }
                alpha = clamp(alpha,0.0,.9);
                vec3 color = vec3(.8,.85,.9) + haze*vec3(.1,.05,.15);
                return vec4(min(color,vec3(1.0)),alpha);
            }
void main() {
    // Readback rows are copied in GL order, making the first row the logical top.
    vec2 uv=gl_FragCoord.xy/iResolution;
    float amp=clamp(intensity,.28,1.), w=clamp(wind,0.,1.);
    if(weatherMode < 1.5) outColor=cloudySky(uv,iTime,amp,w);
    else if(weatherMode < 2.5) outColor=rainySky(uv,iTime,amp,w,0.);
    else if(weatherMode < 4.5) outColor=fogVolume(gl_FragCoord.xy);
    else if(weatherMode < 5.5) outColor=cinematicHaze(uv,iResolution,iTime,intensity,w,quality,vec3(.78,.72,.58),1.,vec2(0.));
    else outColor=rainySky(uv,iTime,amp,w,1.);
}

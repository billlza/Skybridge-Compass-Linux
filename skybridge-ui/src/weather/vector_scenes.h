#ifndef SB_VECTOR_SCENES_H
#define SB_VECTOR_SCENES_H
#include <stdint.h>
typedef struct {
    float x[15], y[15], alpha, age;
    int count;
} SbFogStream;
typedef struct {
    SbFogStream streams[20];
    uint64_t rng;
    double last_time, spawn_age;
    int count, initialized;
} SbFogStreams;
/* RGBA8 output in top-down rows. The logical viewport is measured in desktop points. */
int sb_vector_frame(SbFogStreams *streams, int mode, int w, int h, float logical_height, float t,
                    const float *zones, int count, uint8_t *rgba);
#endif

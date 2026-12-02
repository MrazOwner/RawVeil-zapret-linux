#include <stddef.h>

#include "dataphase.h"

void rv_dataphase_init(rv_dataphase *state, int enabled, unsigned slow_kbps,
                       unsigned long long min_bytes)
{
    if (state == NULL) {
        return;
    }
    state->enabled = enabled;
    state->slow_kbps = slow_kbps;
    state->min_bytes = min_bytes;
    state->seen_bytes = 0;
    state->window_start = 0;
    state->bad_windows = 0;
    state->escalations = 0;
    state->last_kbps = 0;
}

unsigned rv_dataphase_last_kbps(const rv_dataphase *state)
{
    return state == NULL ? 0 : state->last_kbps;
}

rv_dataphase_action rv_dataphase_observe(rv_dataphase *state,
                                         unsigned long long total_bytes,
                                         long now)
{
    unsigned long long delta;
    long elapsed;
    unsigned kbps;

    if (state == NULL || !state->enabled) {
        return RV_DATAPHASE_NONE;
    }
    if (state->window_start == 0) {
        /* First sample: start the window, nothing to judge yet. */
        state->window_start = now;
        state->seen_bytes = total_bytes;
        return RV_DATAPHASE_NONE;
    }
    elapsed = now - state->window_start;
    if (elapsed < RV_DATAPHASE_WINDOW_SEC) {
        return RV_DATAPHASE_NONE;
    }
    delta = total_bytes > state->seen_bytes ? total_bytes - state->seen_bytes
                                            : 0;
    state->seen_bytes = total_bytes;
    state->window_start = now;
    kbps = (unsigned)((delta * 8ull) / ((unsigned long long)elapsed * 1000ull));
    state->last_kbps = kbps;

    /* Ignore the ramp-up: small flows never trigger escalation. */
    if (total_bytes < state->min_bytes) {
        state->bad_windows = 0;
        return RV_DATAPHASE_NONE;
    }
    if (kbps >= state->slow_kbps) {
        state->bad_windows = 0;
        return RV_DATAPHASE_NONE;
    }
    state->bad_windows++;
    if (state->bad_windows < RV_DATAPHASE_BAD_WINDOWS) {
        return RV_DATAPHASE_NONE;
    }
    state->bad_windows = 0;
    if (state->escalations == 0) {
        state->escalations = 1;
        return RV_DATAPHASE_TIGHTEN;
    }
    if (state->escalations == 1) {
        state->escalations = 2;
        return RV_DATAPHASE_STAGE;
    }
    return RV_DATAPHASE_DONE;
}

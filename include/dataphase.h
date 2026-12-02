#ifndef RV_DATAPHASE_H
#define RV_DATAPHASE_H

/*
 * Data-phase degradation detector.
 *
 * Success is not "ServerHello arrived": after the handshake some DPI start
 * throttling the stream.  This module watches the byte counter of a flow and
 * reports an escalation when the rate stays below the threshold, so the engine
 * can first tighten wssize and then switch to a data-phase stage.
 *
 * It is deliberately free of engine/config dependencies: unit-testable and
 * cheap to wire in later.
 */
#define RV_DATAPHASE_WINDOW_SEC 1
#define RV_DATAPHASE_BAD_WINDOWS 2

typedef enum rv_dataphase_action {
    RV_DATAPHASE_NONE = 0,    /* nothing to do                                  */
    RV_DATAPHASE_TIGHTEN = 1, /* first step: shrink the receive window          */
    RV_DATAPHASE_STAGE = 2,   /* second step: apply a data-phase desync stage   */
    RV_DATAPHASE_DONE = 3     /* already escalated twice: leave the flow alone  */
} rv_dataphase_action;

typedef struct rv_dataphase {
    int enabled;
    unsigned slow_kbps;
    unsigned long long min_bytes;
    unsigned long long seen_bytes; /* counter value at the last window boundary */
    long window_start;
    int bad_windows;
    int escalations;
    unsigned last_kbps;   /* rate of the last completed window          */
} rv_dataphase;

void rv_dataphase_init(rv_dataphase *state, int enabled, unsigned slow_kbps,
                       unsigned long long min_bytes);

/*
 * Feeds a cumulative byte counter for the flow.  Returns the escalation the
 * caller should perform; at most one action is ever returned per window.
 */
rv_dataphase_action rv_dataphase_observe(rv_dataphase *state,
                                         unsigned long long total_bytes,
                                         long now);

/* kbit/s measured over the last completed window (0 when no window yet). */
unsigned rv_dataphase_last_kbps(const rv_dataphase *state);

#endif /* RV_DATAPHASE_H */

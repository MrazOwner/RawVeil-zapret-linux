#include "dataphase.h"

#include <stdio.h>

static int failures;

static void check(int condition, const char *name)
{
    if (condition) {
        printf("ok:   %s\n", name);
    } else {
        printf("FAIL: %s\n", name);
        failures++;
    }
}

int main(void)
{
    rv_dataphase st;

    /* disabled: never escalates */
    rv_dataphase_init(&st, 0, 32, 200000);
    check(rv_dataphase_observe(&st, 1000000, 10) == RV_DATAPHASE_NONE,
          "disabled: first sample ignored");
    check(rv_dataphase_observe(&st, 1001000, 20) == RV_DATAPHASE_NONE,
          "disabled: slow window ignored");

    /* fast flow never escalates */
    rv_dataphase_init(&st, 1, 32, 200000);
    check(rv_dataphase_observe(&st, 0, 100) == RV_DATAPHASE_NONE,
          "fast: window opened");
    check(rv_dataphase_observe(&st, 5000000, 101) == RV_DATAPHASE_NONE,
          "fast: 40 Mbit/s is fine");
    check(rv_dataphase_last_kbps(&st) == 40000, "fast: rate reported");

    /* slow small flow: below min_bytes, no escalation */
    rv_dataphase_init(&st, 1, 32, 200000);
    (void)rv_dataphase_observe(&st, 0, 200);
    check(rv_dataphase_observe(&st, 1000, 201) == RV_DATAPHASE_NONE,
          "small flow: ramp-up is not throttling");
    check(rv_dataphase_observe(&st, 2000, 202) == RV_DATAPHASE_NONE,
          "small flow: still no escalation");

    /* slow large flow: tighten after two bad windows, then data stage */
    rv_dataphase_init(&st, 1, 32, 200000);
    (void)rv_dataphase_observe(&st, 0, 300);
    check(rv_dataphase_observe(&st, 500000, 301) == RV_DATAPHASE_NONE,
          "slow: burst fills min_bytes without escalating");
    check(rv_dataphase_observe(&st, 500500, 302) == RV_DATAPHASE_NONE,
          "slow: first bad window is only observed");
    check(rv_dataphase_observe(&st, 501000, 303) == RV_DATAPHASE_TIGHTEN,
          "slow: two bad windows -> tighten wssize");
    check(rv_dataphase_observe(&st, 501500, 304) == RV_DATAPHASE_NONE,
          "slow: one bad window again");
    check(rv_dataphase_observe(&st, 502000, 305) == RV_DATAPHASE_STAGE,
          "slow: still slow -> data-phase stage");
    check(rv_dataphase_observe(&st, 502500, 306) == RV_DATAPHASE_NONE,
          "slow: no further action after two escalations");
    check(rv_dataphase_observe(&st, 503000, 307) == RV_DATAPHASE_DONE,
          "slow: escalation budget exhausted");

    /* recovery resets the streak */
    rv_dataphase_init(&st, 1, 32, 200000);
    (void)rv_dataphase_observe(&st, 0, 400);
    check(rv_dataphase_observe(&st, 500000, 401) == RV_DATAPHASE_NONE,
          "recovery: burst window");
    check(rv_dataphase_observe(&st, 500500, 402) == RV_DATAPHASE_NONE,
          "recovery: bad window");
    check(rv_dataphase_observe(&st, 5500500, 403) == RV_DATAPHASE_NONE,
          "recovery: fast window clears the streak");
    check(rv_dataphase_observe(&st, 5501000, 404) == RV_DATAPHASE_NONE,
          "recovery: one bad window is not enough");

    printf("%s (%d failure(s))\n", failures == 0 ? "PASS" : "FAIL", failures);
    return failures == 0 ? 0 : 1;
}

/* Emit-order permutation of the split plan (reverse/rotate/custom). */
#include "actions_internal.h"

#include <stdio.h>
#include <string.h>

static int failures;

static void check(int cond, const char *name)
{
    if (cond) {
        printf("ok:   %s\n", name);
    } else {
        printf("FAIL: %s\n", name);
        failures++;
    }
}

static int plan_order(const rv_tcp_plan *plan, size_t idx)
{
    return idx < plan->count ? (int)plan->logical[idx] : -1;
}

int main(void)
{
    rv_compiled_profile p;
    rv_tcp_plan plan;

    memset(&p, 0, sizeof(p));
    p.segments = 3;

    /* normal order */
    check(build_tcp_plan(&p, 1, 100, &plan) == 0 && plan.count == 3,
          "plan: three segments built");
    check(plan_order(&plan, 0) == 0 && plan_order(&plan, 1) == 1 &&
              plan_order(&plan, 2) == 2,
          "plan: default order is 0,1,2");

    /* reverse */
    p.split_reverse = 1;
    check(build_tcp_plan(&p, 1, 100, &plan) == 0, "plan: reverse built");
    check(plan_order(&plan, 0) == 2 && plan_order(&plan, 1) == 1 &&
              plan_order(&plan, 2) == 0,
          "plan: reverse is 2,1,0");

    /* rotate: 1,2,0 */
    p.split_reverse = 0;
    p.split_order[0] = 1;
    p.split_order[1] = 2;
    p.split_order[2] = 0;
    p.split_order_len = 3;
    check(build_tcp_plan(&p, 1, 100, &plan) == 0, "plan: rotate built");
    check(plan_order(&plan, 0) == 1 && plan_order(&plan, 1) == 2 &&
              plan_order(&plan, 2) == 0,
          "plan: rotate is 1,2,0");

    /* custom: 2,0,1 */
    p.split_order[0] = 2;
    p.split_order[1] = 0;
    p.split_order[2] = 1;
    check(build_tcp_plan(&p, 1, 100, &plan) == 0, "plan: custom built");
    check(plan_order(&plan, 0) == 2 && plan_order(&plan, 1) == 0 &&
              plan_order(&plan, 2) == 1,
          "plan: custom is 2,0,1");

    /* four segments, custom 3,1,0,2 */
    p.segments = 4;
    p.split_order[0] = 3;
    p.split_order[1] = 1;
    p.split_order[2] = 0;
    p.split_order[3] = 2;
    p.split_order_len = 4;
    check(build_tcp_plan(&p, 1, 100, &plan) == 0 && plan.count == 4,
          "plan: four segments built");
    check(plan_order(&plan, 0) == 3 && plan_order(&plan, 1) == 1 &&
              plan_order(&plan, 2) == 0 && plan_order(&plan, 3) == 2,
          "plan: custom is 3,1,0,2");

    /* psh/ack modifiers are carried into the plan */
    p.psh_mode = 1;
    p.ack_mode = 3;
    p.ack_delta = 7;
    p.badseq_delta = 50;
    check(build_tcp_plan(&p, 1, 100, &plan) == 0 && plan.psh_mode == 1 &&
              plan.ack_mode == 3 && plan.ack_delta == 7 &&
              plan.badseq_delta == 50,
          "plan: psh/ack/badseq carried over");

    printf("%s (%d failure(s))\n", failures == 0 ? "PASS" : "FAIL", failures);
    return failures == 0 ? 0 : 1;
}

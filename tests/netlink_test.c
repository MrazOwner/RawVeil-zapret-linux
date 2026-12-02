#include "netlink.h"

#include <net/if.h>
#include <stdio.h>
#include <string.h>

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

/* Does /proc/net/route list a default route on a non-loopback interface? */
static int proc_has_v4_default(void)
{
    FILE *fp;
    char line[512];
    int found = 0;

    fp = fopen("/proc/net/route", "r");
    if (fp == NULL) {
        return 0;
    }
    if (fgets(line, sizeof(line), fp) == NULL) {
        fclose(fp);
        return 0;
    }
    while (fgets(line, sizeof(line), fp) != NULL) {
        char name[32];
        unsigned long dest;
        unsigned long gateway;
        unsigned long flags;
        unsigned long metric;
        unsigned long mask;

        if (sscanf(line, "%31s %lx %lx %lx %*u %*u %lu %lx", name, &dest,
                   &gateway, &flags, &metric, &mask) != 6) {
            continue;
        }
        if (dest == 0 && mask == 0 && (flags & 0x1u) != 0 &&
            strcmp(name, "lo") != 0) {
            found = 1;
            break;
        }
    }
    fclose(fp);
    return found;
}

int main(void)
{
    char ifname[16];
    char err[256];
    int rc;

    memset(ifname, 0, sizeof(ifname));
    memset(err, 0, sizeof(err));
    rc = rv_default_interface(ifname, sizeof(ifname), err, sizeof(err));
    printf("default interface: '%s' (%s)\n", ifname,
           rc == 0 ? "found" : err);
    if (rc < 0) {
        if (proc_has_v4_default()) {
            /*
             * Regression guard: the previous implementation probed 0.0.0.0,
             * got the local 0.0.0.0/lo route back and reported "no default
             * route" even though one existed.
             */
            check(0, "default route exists but rv_default_interface failed");
        } else {
            printf("SKIP: no default route in this environment\n");
        }
    } else {
        check(ifname[0] != '\0', "interface name is not empty");
        check(strcmp(ifname, "lo") != 0, "default interface is not loopback");
        check(if_nametoindex(ifname) != 0, "interface index is resolvable");
    }
    if (failures != 0) {
        printf("%d netlink test(s) failed\n", failures);
        return 1;
    }
    printf("all netlink tests passed\n");
    return 0;
}
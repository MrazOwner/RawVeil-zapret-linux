#ifndef RV_NETLINK_H
#define RV_NETLINK_H

#include <stddef.h>

/*
 * Resolve the interface carrying the default route. Tries IPv4 first, then
 * IPv6. Returns 0 on success, -1 when no default route/interface is found.
 */
int rv_default_interface(char *ifname, size_t ifname_len,
                         char *err, size_t errlen);

#endif /* RV_NETLINK_H */

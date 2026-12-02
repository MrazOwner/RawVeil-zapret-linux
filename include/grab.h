#ifndef RV_GRAB_H
#define RV_GRAB_H

/*
 * `rawveil grab-hello <domain> -o <file.bin> [--connect-ip <IP>] [--port N]`
 *
 * Captures the first TLS ClientHello record that OpenSSL sends for <domain>
 * and stores it as a raw blob usable with --fake-blob.  It uses memory BIOs,
 * so no real connection is required: the command works offline, does not need
 * root and does not talk to the daemon.
 *
 * argc/argv point at the arguments *after* "grab-hello".
 * Returns 0 on success, non-zero on error.
 */
int rv_grab_hello_main(int argc, char **argv);

#endif /* RV_GRAB_H */

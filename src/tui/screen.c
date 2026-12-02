#include "screen.h"

#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>

#define MAX_ROWS 256
#define MAX_COLS 512

static char g_cells[MAX_ROWS][MAX_COLS];
static unsigned char g_attrs[MAX_ROWS][MAX_COLS];
static int g_w = 80;
static int g_h = 24;
static unsigned g_attr;
static int g_pair_fg[16];
static int g_timeout_ms;
static int g_colors = 1;
static struct termios g_saved;
static int g_raw;

static void update_size(void)
{
    struct winsize ws;

    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_row > 0 &&
        ws.ws_col > 0) {
        g_h = ws.ws_row;
        g_w = ws.ws_col;
    }
    if (g_h > MAX_ROWS) {
        g_h = MAX_ROWS;
    }
    if (g_w > MAX_COLS) {
        g_w = MAX_COLS;
    }
}

int initscr(void)
{
    struct termios t;

    if (tcgetattr(STDIN_FILENO, &g_saved) != 0) {
        return -1;
    }
    t = g_saved;
    t.c_lflag &= (tcflag_t)~(ECHO | ICANON);
    t.c_cc[VMIN] = 0;
    t.c_cc[VTIME] = 0;
    if (tcsetattr(STDIN_FILENO, TCSANOW, &t) == 0) {
        g_raw = 1;
    }
    fputs("\x1b[?1049h\x1b[?25l\x1b[2J", stdout);
    fflush(stdout);
    update_size();
    return 0;
}

void endwin(void)
{
    fputs("\x1b[0m\x1b[?25h\x1b[?1049l", stdout);
    fflush(stdout);
    if (g_raw) {
        tcsetattr(STDIN_FILENO, TCSANOW, &g_saved);
        g_raw = 0;
    }
}

void cbreak(void) { }
void noecho(void) { }
void keypad(void *win, int on) { (void)win; (void)on; }
void curs_set(int mode) { (void)mode; }
void timeout(int ms) { g_timeout_ms = ms; }

int start_color(void) { g_colors = 1; return 0; }
int use_default_colors(void) { return 0; }
int has_colors(void) { return g_colors; }

int init_pair(short pair, short fg, short bg)
{
    (void)bg;
    if (pair >= 0 && pair < (short)(sizeof(g_pair_fg) / sizeof(g_pair_fg[0]))) {
        g_pair_fg[pair] = fg;
    }
    return 0;
}

int getmaxx(void *win) { (void)win; return g_w; }
int getmaxy(void *win) { (void)win; return g_h; }

void erase(void)
{
    for (int y = 0; y < g_h; y++) {
        memset(g_cells[y], ' ', (size_t)g_w);
        memset(g_attrs[y], 0, (size_t)g_w);
    }
}

static void put(int y, int x, char ch, unsigned attr)
{
    if (y < 0 || y >= g_h || x < 0 || x >= g_w) {
        return;
    }
    g_cells[y][x] = ch;
    g_attrs[y][x] = (unsigned char)attr;
}

void mvhline(int y, int x, int ch, int n)
{
    for (int i = 0; i < n; i++) {
        put(y, x + i, (char)ch, g_attr);
    }
}

void mvaddch(int y, int x, unsigned int ch)
{
    put(y, x, (char)(ch & 0xffu), g_attr);
}

void mvaddnstr(int y, int x, const char *s, int n)
{
    int i = 0;

    if (s == NULL) {
        return;
    }
    while (s[i] != '\0' && (n < 0 || i < n)) {
        put(y, x + i, s[i], g_attr);
        i++;
    }
}

void mvaddstr(int y, int x, const char *s)
{
    mvaddnstr(y, x, s, -1);
}

void attron(unsigned int attr) { g_attr |= attr; }
void attroff(unsigned int attr) { g_attr &= ~attr; }

void refresh(void)
{
    char out[8192];
    size_t used = 0;

    update_size();
    out[used++] = '\x1b';
    out[used++] = '[';
    out[used++] = 'H';
    for (int y = 0; y < g_h; y++) {
        unsigned prev = 0xffffu;

        for (int x = 0; x < g_w; x++) {
            unsigned a = g_attrs[y][x];

            if (a != prev) {
                int pair = (int)((a >> 3) & 0x0f);
                int fg = g_pair_fg[pair];
                int n = snprintf(out + used, sizeof(out) - used,
                                 "\x1b[0%s%s%s%sm", (a & A_BOLD) ? ";1" : "",
                                 (a & A_DIM) ? ";2" : "",
                                 (a & A_REVERSE) ? ";7" : "",
                                 fg > 0 ? "" : "");
                if (n > 0 && (size_t)n < sizeof(out) - used) {
                    used += (size_t)n;
                }
                if (fg > 0 && used + 16 < sizeof(out)) {
                    n = snprintf(out + used, sizeof(out) - used,
                                 "\x1b[38;5;%dm", fg);
                    if (n > 0) {
                        used += (size_t)n;
                    }
                }
                prev = a;
            }
            if (used + 2 < sizeof(out)) {
                out[used++] = g_cells[y][x];
            }
            if (used >= sizeof(out) - 2) {
                fwrite(out, 1, used, stdout);
                used = 0;
            }
        }
        if (used + 1 < sizeof(out)) {
            out[used++] = '\r';
            out[used++] = '\n';
        }
        if (used >= sizeof(out) - 2) {
            fwrite(out, 1, used, stdout);
            used = 0;
        }
    }
    if (used > 0) {
        fwrite(out, 1, used, stdout);
    }
    fputs("\x1b[0m", stdout);
    fflush(stdout);
}

int getch(void)
{
    struct pollfd pfd;
    unsigned char buf[8];
    ssize_t n;

    pfd.fd = STDIN_FILENO;
    pfd.events = POLLIN;
    if (poll(&pfd, 1, g_timeout_ms) <= 0) {
        return ERR;
    }
    n = read(STDIN_FILENO, buf, sizeof(buf));
    if (n <= 0) {
        return ERR;
    }
    if (n >= 3 && buf[0] == 0x1b && buf[1] == '[') {
        if (buf[2] == 'A') {
            return KEY_UP;
        }
        if (buf[2] == 'B') {
            return KEY_DOWN;
        }
        if (buf[2] == 'C') {
            return KEY_RIGHT;
        }
        if (buf[2] == 'D') {
            return KEY_LEFT;
        }
        return ERR;
    }
    if (buf[0] == 0x1b) {
        return 0x1b;
    }
    return (int)buf[0];
}

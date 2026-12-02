/*
 * rv-tui - single-screen control panel for RawVeil (btop-like layout).
 *
 * Pure viewer + supervisor: reads pid/stats/sni-cache/log files, and can
 * start or stop the daemon through the rawveil CLI.  No engine code here.
 */
#include <ctype.h>
#include <dirent.h>
#include <locale.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "screen.h"

#define MAX_METRICS 256
#define MAX_SNI 128
#define LOG_LINES 512
#define LOG_LEN 240
#define MAX_GROUPS 8
#define MAX_FILES 200

static char g_stats_path[256] = "/var/lib/rawveil/rawveil.stats";
static char g_cache_path[256] = "/var/lib/rawveil/sni_cache.json";
static char g_pid_path[256] = "/run/rawveil/rawveil.pid";
static char g_log_path[256] = "/var/log/rawveil.log";
static char g_etc[192] = "etc";
static char g_bin[256] = "rawveil";
static char g_running_cfg[300];
static char g_status[200];
static int g_pid;
static int g_running;
static char g_clock[16] = "--:--:--";

static struct { char key[40]; unsigned long long value; } g_metrics[MAX_METRICS];
static int g_metric_count;
static struct { char sni[128]; char profile[64]; } g_sni[MAX_SNI];
static int g_sni_count;

static char g_log[LOG_LINES][LOG_LEN];
static int g_log_count;
static int g_log_scroll;

typedef struct {
    char name[32];
    int count;
    char files[MAX_FILES][96];
} cfg_group;

static cfg_group g_groups[MAX_GROUPS];
static int g_group_count;
static int g_group_sel;
static int g_file_sel;
static int g_focus; /* 0 = configs, 1 = logs */
static int g_owns_daemon;   /* we started it, so we stop it on exit */
static volatile sig_atomic_t g_quit;

static const char *g_theme_names[] = { "green", "amber", "blue", "mono" };
static short g_theme_colors[4][4] = {
    { COLOR_GREEN, COLOR_GREEN, COLOR_RED, COLOR_BLUE },
    { COLOR_YELLOW, COLOR_GREEN, COLOR_RED, COLOR_BLUE },
    { COLOR_CYAN, COLOR_GREEN, COLOR_RED, COLOR_MAGENTA },
    { COLOR_WHITE, COLOR_WHITE, COLOR_WHITE, COLOR_WHITE },
};
static int g_theme;

static void on_signal(int sig)
{
    (void)sig;
    g_quit = 1; /* the main loop restores the terminal and stops the daemon */
}

static int read_file(const char *path, char *buf, size_t size)
{
    FILE *fp = fopen(path, "r");
    size_t n;

    if (fp == NULL) {
        return -1;
    }
    n = fread(buf, 1, size - 1, fp);
    fclose(fp);
    buf[n] = '\0';
    return (int)n;
}

static void trim(char *s)
{
    char *end;

    while (*s == ' ' || *s == '\t') {
        memmove(s, s + 1, strlen(s));
    }
    end = s + strlen(s);
    while (end > s && (end[-1] == ' ' || end[-1] == '\t' ||
                       end[-1] == '\r' || end[-1] == '\n')) {
        *--end = '\0';
    }
}

static unsigned long long to_number(const char *s)
{
    unsigned long long v = 0;

    while (*s != '\0') {
        if (*s >= '0' && *s <= '9') {
            v = v * 10ull + (unsigned long long)(*s - '0');
        }
        s++;
    }
    return v;
}

static void parse_stats(const char *buf)
{
    const char *line = buf;

    g_metric_count = 0;
    while (*line != '\0' && g_metric_count < MAX_METRICS) {
        const char *eol = strchr(line, '\n');
        size_t len = eol != NULL ? (size_t)(eol - line) : strlen(line);
        char tmp[256];
        char *sep;

        if (len > 0 && len < sizeof(tmp)) {
            memcpy(tmp, line, len);
            tmp[len] = '\0';
            trim(tmp);
            sep = strpbrk(tmp, ":=\t");
            if (sep == NULL) {
                sep = strchr(tmp, ' ');
            }
            if (sep != NULL) {
                size_t kl;

                *sep++ = '\0';
                trim(tmp);
                trim(sep);
                if (tmp[0] != '\0' && isdigit((unsigned char)sep[0])) {
                    kl = strlen(tmp);
                    if (kl >= sizeof(g_metrics[0].key)) {
                        kl = sizeof(g_metrics[0].key) - 1;
                    }
                    memcpy(g_metrics[g_metric_count].key, tmp, kl);
                    g_metrics[g_metric_count].key[kl] = '\0';
                    g_metrics[g_metric_count].value = to_number(sep);
                    g_metric_count++;
                }
            }
        }
        if (eol == NULL) {
            break;
        }
        line = eol + 1;
    }
}

static void parse_cache(const char *buf)
{
    const char *p = buf;

    g_sni_count = 0;
    while ((p = strstr(p, "\"sni\"")) != NULL && g_sni_count < MAX_SNI) {
        const char *q = strchr(p, ':');
        const char *close;
        size_t n;

        if (q == NULL) {
            break;
        }
        q++;
        while (*q == ' ' || *q == '"') {
            q++;
        }
        close = strchr(q, '"');
        if (close == NULL) {
            break;
        }
        n = (size_t)(close - q);
        if (n >= sizeof(g_sni[0].sni)) {
            n = sizeof(g_sni[0].sni) - 1;
        }
        memcpy(g_sni[g_sni_count].sni, q, n);
        g_sni[g_sni_count].sni[n] = '\0';
        g_sni[g_sni_count].profile[0] = '\0';
        p = close;
        q = strstr(p, "\"profile\"");
        if (q != NULL) {
            const char *brace = strchr(p, '}');

            if (brace == NULL || q < brace) {
                q = strchr(q, ':');
                if (q != NULL) {
                    q++;
                    while (*q == ' ' || *q == '"') {
                        q++;
                    }
                    close = strchr(q, '"');
                    if (close != NULL) {
                        n = (size_t)(close - q);
                        if (n >= sizeof(g_sni[0].profile)) {
                            n = sizeof(g_sni[0].profile) - 1;
                        }
                        memcpy(g_sni[g_sni_count].profile, q, n);
                        g_sni[g_sni_count].profile[n] = '\0';
                    }
                }
            }
        }
        g_sni_count++;
    }
}


/* Take file paths from the daemon config instead of guessing. */
static void paths_from_config(void)
{
    static const char *cands[] = { "/etc/rawveil/rawveil.conf",
                                   "etc/rawveil.conf",
                                   "etc/best/../rawveil.conf" };
    const char *env = getenv("RV_CONF");
    char buf[65536];
    const char *path = NULL;

    if (env != NULL && read_file(env, buf, sizeof(buf)) > 0) {
        path = env;
    }
    for (size_t i = 0; path == NULL && i < sizeof(cands) / sizeof(cands[0]);
         i++) {
        if (read_file(cands[i], buf, sizeof(buf)) > 0) {
            path = cands[i];
        }
    }
    if (path == NULL) {
        return;
    }
    {
        char *line = buf;

        while (line != NULL && *line != '\0') {
            char *eol = strchr(line, '\n');
            char *eq;

            if (eol != NULL) {
                *eol = '\0';
            }
            trim(line);
            if (*line != '#' && (eq = strchr(line, '=')) != NULL) {
                *eq++ = '\0';
                trim(line);
                trim(eq);
                if (strcmp(line, "stats_file") == 0) {
                    snprintf(g_stats_path, sizeof(g_stats_path), "%s", eq);
                } else if (strcmp(line, "pid_file") == 0) {
                    snprintf(g_pid_path, sizeof(g_pid_path), "%s", eq);
                } else if (strcmp(line, "sni_cache_file") == 0) {
                    snprintf(g_cache_path, sizeof(g_cache_path), "%s", eq);
                } else if (strcmp(line, "log_file") == 0) {
                    snprintf(g_log_path, sizeof(g_log_path), "%s", eq);
                }
            }
            line = eol != NULL ? eol + 1 : NULL;
        }
    }
}

static void read_pid(void)
{
    char buf[64];

    g_running = 0;
    g_pid = 0;
    if (read_file(g_pid_path, buf, sizeof(buf)) <= 0) {
        return;
    }
    g_pid = (int)to_number(buf);
    if (g_pid > 0 && kill((pid_t)g_pid, 0) == 0) {
        g_running = 1;
    }
}

static void probe_running_cfg(void)
{
    char path[64];
    static char buf[4096];
    char *p;
    size_t n;
    FILE *fp;

    g_running_cfg[0] = '\0';
    read_pid();
    if (!g_running) {
        return;
    }
    snprintf(path, sizeof(path), "/proc/%d/cmdline", g_pid);
    fp = fopen(path, "r");
    if (fp == NULL) {
        return;
    }
    n = fread(buf, 1, sizeof(buf) - 1, fp);
    fclose(fp);
    buf[n] = '\0';
    for (p = buf; p < buf + n; p += strlen(p) + 1) {
        if (strcmp(p, "--config") == 0 && p + strlen(p) + 1 < buf + n) {
            snprintf(g_running_cfg, sizeof(g_running_cfg), "%s",
                     p + strlen(p) + 1);
            return;
        }
    }
}

static void refresh_data(void)
{
    static char buf[262144];
    struct stat st;
    time_t now = time(NULL);
    struct tm *tm_now = localtime(&now);

    if (tm_now != NULL) {
        snprintf(g_clock, sizeof(g_clock), "%02d:%02d:%02d", tm_now->tm_hour,
                 tm_now->tm_min, tm_now->tm_sec);
    }
    probe_running_cfg();
    if (g_running) {
        (void)kill((pid_t)g_pid, SIGUSR1);
        usleep(80000);
    }
    if (read_file(g_stats_path, buf, sizeof(buf)) > 0) {
        parse_stats(buf);
    } else {
        g_metric_count = 0;
    }
    if (read_file(g_cache_path, buf, sizeof(buf)) > 0) {
        parse_cache(buf);
    } else {
        g_sni_count = 0;
    }
    (void)st;
}

static unsigned long long metric_num(const char *needle)
{
    int i;

    for (i = 0; i < g_metric_count; i++) {
        if (strstr(g_metrics[i].key, needle) != NULL) {
            return g_metrics[i].value;
        }
    }
    return 0;
}

static void log_load(void)
{
    static char buf[262144];
    char *line;
    char *save = NULL;
    int i = 0;

    if (read_file(g_log_path, buf, sizeof(buf)) <= 0) {
        FILE *pipe = popen("journalctl -n 200 --no-pager -q -t rawveil 2>/dev/null",
                           "r");
        size_t n = 0;

        g_log_count = 0;
        if (pipe == NULL) {
            return;
        }
        n = fread(buf, 1, sizeof(buf) - 1, pipe);
        pclose(pipe);
        buf[n] = '\0';
        if (n == 0) {
            return;
        }
    }
    for (line = strtok_r(buf, "\n", &save); line != NULL;
         line = strtok_r(NULL, "\n", &save)) {
        /* The TUI asks for a snapshot every second; those log lines would
         * flood the panel, so they never reach the buffer. */
        if (strstr(line, "statistics (signal)") != NULL ||
            strstr(line, "statistics: outgoing") != NULL) {
            continue;
        }
        trim(line);
        if (line[0] == '\0' || strncmp(line, "--", 2) == 0) {
            continue;
        }
        snprintf(g_log[i % LOG_LINES], LOG_LEN, "%s", line);
        i++;
    }
    g_log_count = i < LOG_LINES ? i : LOG_LINES;
}

static const char *log_line(int index)
{
    return g_log[index % LOG_LINES];
}

static void theme_apply(void)
{
    if (!has_colors()) {
        return;
    }
    init_pair(1, g_theme_colors[g_theme][0], -1);
    init_pair(2, g_theme_colors[g_theme][1], -1);
    init_pair(3, g_theme_colors[g_theme][2], -1);
    init_pair(4, g_theme_colors[g_theme][3], -1);
}

static void theme_load(const char *path)
{
    FILE *fp = fopen(path, "r");
    char line[128];

    if (fp == NULL) {
        return;
    }
    while (fgets(line, sizeof(line), fp) != NULL) {
        char *eq = strchr(line, '=');

        if (eq == NULL) {
            continue;
        }
        *eq++ = '\0';
        trim(line);
        trim(eq);
        if (strcmp(line, "theme") == 0) {
            for (size_t i = 0; i < 4; i++) {
                if (strcasecmp(eq, g_theme_names[i]) == 0) {
                    g_theme = (int)i;
                }
            }
        }
    }
    fclose(fp);
}

static void configs_scan(void)
{
    static const char *names[] = { "best", "variants", "presets", "matrix",
                                   "archive" };

    g_group_count = 0;
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        char dir[256];
        DIR *d;
        struct dirent *ent;

        snprintf(dir, sizeof(dir), "%s/%s", g_etc, names[i]);
        d = opendir(dir);
        if (d == NULL) {
            continue;
        }
        snprintf(g_groups[g_group_count].name,
                 sizeof(g_groups[0].name), "%s", names[i]);
        g_groups[g_group_count].count = 0;
        while ((ent = readdir(d)) != NULL) {
            size_t len = strlen(ent->d_name);

            if (len < 6 || strcmp(ent->d_name + len - 5, ".conf") != 0) {
                continue;
            }
            if (g_groups[g_group_count].count >= MAX_FILES) {
                break;
            }
            snprintf(g_groups[g_group_count].files[
                         g_groups[g_group_count].count],
                     sizeof(g_groups[0].files[0]), "%s", ent->d_name);
            g_groups[g_group_count].count++;
        }
        closedir(d);
        g_group_count++;
    }
    if (g_group_sel >= g_group_count) {
        g_group_sel = 0;
    }
    g_file_sel = 0;
}

static void configs_apply(void)
{
    char cmd[900];
    char path[320];

    if (g_group_count == 0) {
        return;
    }
    snprintf(path, sizeof(path), "%s/%s/%s", g_etc,
             g_groups[g_group_sel].name,
             g_groups[g_group_sel].files[g_file_sel]);
    snprintf(cmd, sizeof(cmd),
             "%s off --pid-file '%s' >/dev/null 2>&1; "
             "%s on --config '%s' --pid-file '%s' --dns-doh >/dev/null 2>&1",
             g_bin, g_pid_path, g_bin, path, g_pid_path);
    if (system(cmd) == 0) {
        g_owns_daemon = 1;
        snprintf(g_status, sizeof(g_status), "started %s", path);
    } else {
        snprintf(g_status, sizeof(g_status), "failed: %s", path);
    }
}

#define PAIR_ACCENT 1
#define PAIR_OK 2
#define PAIR_ERR 3

static void panel(int y, int x, int h, int w, const char *title)
{
    if (h < 3 || w < 6) {
        return;
    }
    attron(A_DIM);
    mvhline(y, x, ACS_HLINE, w);
    mvhline(y + h - 1, x, ACS_HLINE, w);
    for (int i = 1; i < h - 1; i++) {
        mvaddch(y + i, x, ACS_VLINE);
        mvaddch(y + i, x + w - 1, ACS_VLINE);
    }
    mvaddch(y, x, ACS_ULCORNER);
    mvaddch(y, x + w - 1, ACS_URCORNER);
    mvaddch(y + h - 1, x, ACS_LLCORNER);
    mvaddch(y + h - 1, x + w - 1, ACS_LRCORNER);
    attroff(A_DIM);
    if (title != NULL) {
        attron(A_BOLD | COLOR_PAIR(PAIR_ACCENT));
        mvaddnstr(y, x + 2, title, w - 4);
        attroff(A_BOLD | COLOR_PAIR(PAIR_ACCENT));
    }
}

static void draw_all(void)
{
    int rows = getmaxy(stdscr);
    int cols = getmaxx(stdscr);
    int content = rows - 2;
    int left_w = cols * 34 / 100;   /* narrow: numbers only */
    int logs_h = content * 46 / 100;
    int upper_h = content - logs_h;
    int ctr_h = 7;                  /* counters: 2 columns x 4 rows */
    int y;
    int i;
    char v[64];
    cfg_group *grp = g_group_count > 0 ? &g_groups[g_group_sel] : NULL;

    erase();

    attron(A_REVERSE);
    mvhline(0, 0, ' ', cols);
    attroff(A_REVERSE);
    attron(A_REVERSE | A_BOLD | COLOR_PAIR(PAIR_ACCENT));
    mvaddnstr(0, 1, " RawVeil ", 10);
    attroff(A_REVERSE | A_BOLD | COLOR_PAIR(PAIR_ACCENT));
    attron(A_REVERSE);
    mvaddnstr(0, 11, g_running ? " ON " : " OFF ", 5);
    if (g_pid > 0) {
        snprintf(v, sizeof(v), " pid %d", g_pid);
        mvaddnstr(0, 16, v, 14);
    }
    snprintf(v, sizeof(v), " %s", g_running_cfg[0] ? g_running_cfg : "-");
    mvaddnstr(0, 30, v, cols - 40 > 0 ? cols - 40 : 0);
    mvaddnstr(0, cols - 9, g_clock, 8);
    attroff(A_REVERSE);

    if (rows < 14 || cols < 72) {
        mvaddnstr(1, 1, "terminal too small - need at least 72x14", cols - 2);
        refresh();
        return;
    }

    /* counters: compact two-column block, no wasted space */
    panel(1, 0, ctr_h, left_w, " counters ");
    {
        const char *labels[] = { "packets", "strategy", "bypass", "stages",
                                 "rst", "timeouts", "errors", "verified" };
        const char *ndl[] = { "packet", "strateg", "bypass", "stage", "rst",
                              "timeout", "error", "verif" };
        int cell = (left_w - 3) / 2;

        for (i = 0; i < 8; i++) {
            int cy = 2 + (i % 4) * 1;
            int cx = 1 + (i / 4) * cell;

            attron(A_DIM);
            mvaddnstr(cy, cx, labels[i], cell - 9);
            attroff(A_DIM);
            snprintf(v, sizeof(v), "%-8llu", metric_num(ndl[i]));
            attron(A_BOLD);
            mvaddnstr(cy, cx + cell - 9, v, 9);
            attroff(A_BOLD);
        }
    }

    /* verified SNI: fills the rest of the left column */
    panel(1 + ctr_h, 0, upper_h - ctr_h, left_w, " verified sni ");
    {
        int w = left_w - 3;

        y = 2 + ctr_h;
        for (i = 0; i < g_sni_count && y < upper_h - 1; i++, y++) {
            mvaddnstr(y, 1, g_sni[i].sni, w);
            attron(A_DIM);
            mvaddnstr(y, 1 + w / 2, g_sni[i].profile, w - w / 2);
            attroff(A_DIM);
        }
        if (g_sni_count == 0) {
            mvaddnstr(2 + ctr_h, 1, "no verified flows yet", w);
        }
    }

    /* configs: folder row on top, files under it */
    panel(1, left_w, upper_h, cols - left_w, " configs ");
    {
        int x = left_w + 1;
        int w = cols - left_w - 2;
        int vis = upper_h - 4;
        int first = 0;
        int fx = x;

        y = 2;
        for (i = 0; i < g_group_count; i++) {
            int gw = (int)strlen(g_groups[i].name) + 3;

            if (fx + gw >= x + w) {
                break;
            }
            if (i == g_group_sel) {
                attron(A_BOLD | A_REVERSE);
            } else {
                attron(A_DIM);
            }
            snprintf(v, sizeof(v), "[%s]", g_groups[i].name);
            mvaddnstr(y, fx, v, gw);
            if (i == g_group_sel) {
                attroff(A_BOLD | A_REVERSE);
            } else {
                attroff(A_DIM);
            }
            fx += gw;
        }
        attron(A_DIM);
        mvhline(y + 1, x, ACS_HLINE, w);
        attroff(A_DIM);
        y += 2;

        if (g_file_sel >= vis) {
            first = g_file_sel - vis + 1;
        }
        if (grp != NULL) {
            for (i = first; i < grp->count && y < 1 + upper_h - 1; i++, y++) {
                int running = 0;

                if (g_running_cfg[0] != '\0') {
                    char want[340];

                    snprintf(want, sizeof(want), "%s/%s/%s", g_etc,
                             grp->name, grp->files[i]);
                    running = strcmp(want, g_running_cfg) == 0;
                }
                if (i == g_file_sel && g_focus == 0) {
                    attron(A_REVERSE);
                }
                mvaddnstr(y, x, grp->files[i], w - 2);
                if (i == g_file_sel && g_focus == 0) {
                    attroff(A_REVERSE);
                }
                if (running) {
                    attron(A_BOLD | COLOR_PAIR(PAIR_OK));
                    mvaddch(y, cols - 2, '*');
                    attroff(A_BOLD | COLOR_PAIR(PAIR_OK));
                }
            }
        }
    }

    /* logs: the biggest panel, lines wrapped instead of cut */
    panel(1 + upper_h, 0, logs_h, cols, " logs ");
    {
        int w = cols - 3; /* never touch the right border */
        int vis = logs_h - 2;
        int shown = 0;
        int idx = g_log_count - 1 - g_log_scroll;

        y = 2 + upper_h;
        while (idx >= 0 && shown < vis) {
            const char *l = log_line(idx);
            size_t len = strlen(l);
            size_t off = 0;

            do {
                size_t chunk = len - off;

                if (chunk > (size_t)w) {
                    chunk = (size_t)w;
                }
                if (strstr(l, "error") != NULL) {
                    attron(COLOR_PAIR(PAIR_ERR));
                } else if (strstr(l, "verified") != NULL) {
                    attron(COLOR_PAIR(PAIR_OK));
                } else if (strstr(l, "bypass") != NULL) {
                    attron(A_DIM);
                }
                mvaddnstr(y, 1, l + off, (int)chunk);
                attroff(COLOR_PAIR(PAIR_ERR) | COLOR_PAIR(PAIR_OK) | A_DIM);
                y++;
                shown++;
                off += chunk;
            } while (off < len && shown < vis);
            idx--;
        }
        if (g_log_count == 0) {
            mvaddnstr(2 + upper_h, 1,
                      "no log lines: pass --log PATH, use a log_file in the "
                      "daemon config, or run the daemon in the foreground",
                      cols - 3);
        }
        panel(1 + upper_h, 0, logs_h, cols, " logs ");
    }

    attron(A_REVERSE);
    mvhline(rows - 1, 0, ' ', cols);
    if (g_status[0] != '\0') {
        snprintf(v, sizeof(v), " %s ", g_status);
        mvaddnstr(rows - 1, 1, v, cols - 2);
    } else {
        mvaddnstr(rows - 1, 1,
                  " s start/stop  x stop  enter apply  up/down file  "
                  "left/right folder  tab focus  t theme  q quit ",
                  cols - 2);
    }
    attroff(A_REVERSE);
    refresh();
}

static void usage(const char *argv0)
{
    fprintf(stderr,
            "usage: %s [--stats PATH] [--cache PATH] [--pid PATH] "
            "[--log PATH] [--config NAME] [--theme NAME]\n",
            argv0);
}

int main(int argc, char **argv)
{
    char conf[256];
    const char *home = getenv("HOME");
    const char *etc_env = getenv("RV_ETC");
    const char *slash;
    int ch;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        const char *val = i + 1 < argc ? argv[i + 1] : NULL;

        if (strcmp(a, "--version") == 0) {
            printf("rv-tui 2.0 (single-screen, ansi renderer, no ncurses)\n");
            return 0;
        }
        if ((strcmp(a, "--stats") == 0 || strcmp(a, "--cache") == 0 ||
             strcmp(a, "--pid") == 0 || strcmp(a, "--log") == 0 ||
             strcmp(a, "--theme") == 0 || strcmp(a, "--config") == 0) &&
            val != NULL) {
            if (strcmp(a, "--stats") == 0) {
                snprintf(g_stats_path, sizeof(g_stats_path), "%s", val);
            } else if (strcmp(a, "--cache") == 0) {
                snprintf(g_cache_path, sizeof(g_cache_path), "%s", val);
            } else if (strcmp(a, "--pid") == 0) {
                snprintf(g_pid_path, sizeof(g_pid_path), "%s", val);
            } else if (strcmp(a, "--log") == 0) {
                snprintf(g_log_path, sizeof(g_log_path), "%s", val);
            } else if (strcmp(a, "--theme") == 0) {
                for (int k = 0; k < 4; k++) {
                    if (strcasecmp(val, g_theme_names[k]) == 0) {
                        g_theme = k;
                    }
                }
            }
            i++;
            continue;
        }
        usage(argv[0]);
        return 2;
    }

    if (home != NULL) {
        snprintf(conf, sizeof(conf), "%s/.config/rawveil/tui.conf", home);
    } else {
        snprintf(conf, sizeof(conf), "/etc/rawveil/tui.conf");
    }
    theme_load(conf);

    if (etc_env != NULL) {
        snprintf(g_etc, sizeof(g_etc), "%s", etc_env);
    }
    slash = strrchr(argv[0], '/');
    if (slash != NULL) {
        size_t n = (size_t)(slash - argv[0]);

        if (n < sizeof(g_bin) - 10) {
            memcpy(g_bin, argv[0], n);
            g_bin[n] = '\0';
            strncat(g_bin, "/rawveil", sizeof(g_bin) - n - 1);
        }
    }

    if (!isatty(STDIN_FILENO)) {
        fprintf(stderr, "rv-tui: stdin is not a terminal\n");
        return 1;
    }
    setlocale(LC_ALL, "");
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    if (initscr() != 0) {
        fprintf(stderr, "rv-tui: cannot initialise terminal\n");
        return 1;
    }
    cbreak();
    noecho();
    timeout(1000);
    start_color();
    theme_apply();

    paths_from_config();
    probe_running_cfg();
    g_owns_daemon = 0; /* a daemon that was already up is not ours */
    configs_scan();
    log_load();

    for (;;) {
        refresh_data();
        log_load();
        draw_all();
        ch = getch();
        if (g_quit) {
            break;
        }
        if (ch == 'q' || ch == 'Q') {
            break;
        }
        switch (ch) {
        case 't':
            g_theme = (g_theme + 1) % 4;
            theme_apply();
            break;
        case 'r':
            configs_scan();
            g_status[0] = '\0';
            break;
        case 's':
        case 'S':
            if (g_running) {
                char cmd[400];

                snprintf(cmd, sizeof(cmd),
                         "(timeout 5 %s off --pid-file '%s' >/dev/null 2>&1 "
                         "&) ; true", g_bin, g_pid_path);
                (void)system(cmd);
                g_owns_daemon = 0;
                snprintf(g_status, sizeof(g_status), "daemon stopped");
            } else {
                configs_apply();
            }
            break;
        case 'x':
        case 'X':
            if (g_running) {
                char cmd[400];

                snprintf(cmd, sizeof(cmd),
                         "(timeout 5 %s off --pid-file '%s' >/dev/null 2>&1 "
                         "&) ; true", g_bin, g_pid_path);
                (void)system(cmd);
                g_owns_daemon = 0;
                snprintf(g_status, sizeof(g_status), "daemon stopped");
            }
            break;
        case '\t':
            g_focus = g_focus == 0 ? 1 : 0;
            break;
        case KEY_UP:
            if (g_focus == 1) {
                g_log_scroll++;
            } else if (g_file_sel > 0) {
                g_file_sel--;
            }
            break;
        case KEY_DOWN:
            if (g_focus == 1) {
                if (g_log_scroll > 0) {
                    g_log_scroll--;
                }
            } else if (g_group_count > 0 &&
                       g_file_sel + 1 < g_groups[g_group_sel].count) {
                g_file_sel++;
            }
            break;
        case '[':
        case KEY_LEFT:
            if (g_group_sel > 0) {
                g_group_sel--;
                g_file_sel = 0;
            }
            break;
        case ']':
        case KEY_RIGHT:
            if (g_group_sel + 1 < g_group_count) {
                g_group_sel++;
                g_file_sel = 0;
            }
            break;
        case '\n':
        case '\r':
            if (g_focus == 0 && g_group_count > 0 &&
                g_groups[g_group_sel].count > 0) {
                configs_apply();
            }
            break;
        default:
            break;
        }
    }

    endwin();
    if (g_owns_daemon) {
        char cmd[512];

        /* Never block the exit on the daemon: stop it in the background and
         * give it at most 5 seconds. */
        snprintf(cmd, sizeof(cmd),
                 "(timeout 5 %s off >/dev/null 2>&1 &) ; true", g_bin);
        (void)system(cmd);
    }
    fflush(stdout);
    _exit(0);
}

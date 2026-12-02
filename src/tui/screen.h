/*
 * Minimal terminal layer: exactly the subset of the ncurses API that rv-tui
 * uses, implemented with termios + ANSI escapes.  No external libraries, so
 * the binary runs anywhere (Arch ships ncursesw only, which pulls libtinfow).
 */
#ifndef RV_TUI_SCREEN_H
#define RV_TUI_SCREEN_H

#include <stddef.h>

#define A_BOLD 0x01
#define A_DIM 0x02
#define A_REVERSE 0x04
#define COLOR_PAIR(n) (((n) & 0x0f) << 3)

#define COLOR_BLACK 0
#define COLOR_RED 1
#define COLOR_GREEN 2
#define COLOR_YELLOW 3
#define COLOR_BLUE 4
#define COLOR_MAGENTA 5
#define COLOR_CYAN 6
#define COLOR_WHITE 7

#define ACS_HLINE '-'
#define ACS_RTEE '+'
#define ACS_VLINE '|'
#define ACS_ULCORNER '+'
#define ACS_URCORNER '+'
#define ACS_LLCORNER '+'
#define ACS_LRCORNER '+'
#define ACS_CKBOARD ':'

#define KEY_UP 0x101
#define KEY_DOWN 0x102
#define KEY_RESIZE 0x103
#define KEY_LEFT 0x104
#define KEY_RIGHT 0x105
#define ERR (-1)
#define TRUE 1
#define FALSE 0

int initscr(void);
void endwin(void);
void cbreak(void);
void noecho(void);
void keypad(void *win, int on);
void curs_set(int mode);
void timeout(int ms);
int start_color(void);
int use_default_colors(void);
int has_colors(void);
int init_pair(short pair, short fg, short bg);
int getmaxx(void *win);
int getmaxy(void *win);
void erase(void);
void mvhline(int y, int x, int ch, int n);
void mvaddch(int y, int x, unsigned int ch);
void mvaddnstr(int y, int x, const char *s, int n);
void mvaddstr(int y, int x, const char *s);
void attron(unsigned int attr);
void attroff(unsigned int attr);
void refresh(void);
int getch(void);

#define stdscr ((void *)0)

#endif

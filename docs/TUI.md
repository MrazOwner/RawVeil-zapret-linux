# rv-tui

Minimal goaccess-style dashboard. Separate binary, no engine code, no linking
with the daemon: it reads the pid/stats/SNI-cache/log files and asks the running
daemon for a fresh snapshot with `SIGUSR1`.

No ncurses dependency: `src/tui/screen.c` implements the small printf-style
subset used by the UI on top of termios + ANSI escapes, so the binary starts on
any distro (Arch ships only ncursesw, whose wide terminfo pulls libtinfow).

```sh
make tui                    # builds build/rv-tui (no external libraries)
sudo ./build/rv-tui         # root = can refresh the snapshot of the daemon
./build/rv-tui --stats PATH --cache PATH --pid PATH --config best.conf
```

Keys: `q` quit, `r` refresh (also automatic every second).

Data sources (all already produced by the daemon):

| File | Used for |
|---|---|
| `[global] pid_file` | daemon ON/OFF, PID, uptime |
| `[global] stats_file` | counters (packets, strategy, bypass, rst, timeout, errors, verified) |
| `[global] sni_cache_file` | verified SNI table with the winning profile |

Layout mirrors goaccess: a top block of key/value metrics, then a `[[ count ]]
bar` section, then a table with the flows, then a footer with the keys.

## Colours

```ini
# ~/.config/rawveil/tui.conf
theme = green   # green | amber | blue | mono
accent = 6      # ANSI colour number for headers and rules
```

`t` cycles themes at runtime; `--theme amber` overrides the file.

## Views

`1` dashboard (counters, bars, verified SNI) - `2` logs (colour-coded,
`up/down` to scroll) - `q` quit.

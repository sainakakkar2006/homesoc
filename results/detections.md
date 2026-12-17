# homesoc results

Generated 2026-12-16 19:08 PST. Only replay results and counts are here. Nothing that names a process, file or setting on my Mac is published.

## macOS rules

**9 of 9 synthetic attacks caught. 0 false alarms across 4 harmless comparisons** (the baseline against itself, and against 3 later real snapshot(s) of the same Mac).

Synthetic means each attack is a record added to a copy of a real snapshot. Nothing on the Mac was changed.

| Replay | Kind | Expected | Fired | Result |
|---|---|---|---|---|
| `stealer-launch-agent` | attack | M1, M2, M3 | M1, M2, M3 | caught |
| `process-from-hidden-folder` | attack | M4 | M4 | caught |
| `fake-password-dialog` | attack | M5 | M5 | caught |
| `fake-password-dialog-jxa` | attack | M5 | M5 | caught |
| `upload-from-user-tmpdir` | attack | M7 | M7 | caught |
| `stage-browser-data` | attack | M6 | M6 | caught |
| `upload-archive` | attack | M7 | M7 | caught |
| `new-listener` | attack | M8 | M8 | caught |
| `shell-file-download-and-run` | attack | M10, M9 | M10, M9 | caught |
| `same-machine-again` | benign | none | none | quiet |
| `real-snapshot-1` | benign | none | none | quiet |
| `real-snapshot-2` | benign | none | none | quiet |
| `real-snapshot-3` | benign | none | none | quiet |

| Rule | What it catches |
|---|---|
| M1 | new launch item |
| M2 | new or changed launch item that is unsigned, ad-hoc signed or missing its program |
| M3 | launch item runs a program from a user-writable or hidden folder |
| M4 | process running from a user-writable or hidden folder |
| M5 | osascript showing a password dialog |
| M6 | browser, keychain or wallet files staged into an archive in a temp folder |
| M7 | curl uploading a file from a temp folder |
| M8 | new process listening on a non-loopback address |
| M9 | shell startup file changed |
| M10 | shell startup file has a download-and-run line |

## Linux rules (real replays in a disposable VM, auditd)

**7 of 7 attacks caught. 0 false alarms in 3 harmless replays.** 100 audit events.

| Replay | Kind | Expected | Fired | Result |
|---|---|---|---|---|
| `script-reads-cloud-creds` | attack | L1 | L1 | caught |
| `tmp-binary-reads-ssh-key` | attack | L1, L2 | L1, L2 | caught |
| `browser-db-copied-to-tmp` | attack | L1 | L1 | caught |
| `exec-from-dev-shm` | attack | L2 | L2 | caught |
| `systemd-user-persistence` | attack | L3 | L3 | caught |
| `bashrc-download-and-run` | attack | L3 | L3 | caught |
| `renamed-reader-evasion` | attack | L1 | L1 | caught |
| `ssh-keygen-fingerprint` | benign | none | none | quiet |
| `git-status` | benign | none | none | quiet |
| `write-notes-file` | benign | none | none | quiet |

| Rule | What it catches |
|---|---|
| L1 | secret file read by a program that has no reason to read it |
| L2 | program executed from a temp folder |
| L3 | write to a persistence location (shell startup, systemd user unit, cron) |

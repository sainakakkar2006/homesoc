# homesoc

<!-- BADGES:START -->
<p align="center">
  <img src="https://img.shields.io/badge/python-3.10%2B-blue" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/macOS%20replays-9%2F9-brightgreen" alt="macOS replays 9 of 9">
  <img src="https://img.shields.io/badge/Linux%20replays-7%2F7-brightgreen" alt="Linux replays 7 of 7">
  <img src="https://img.shields.io/badge/license-MIT-green" alt="MIT license">
</p>
<!-- BADGES:END -->

Author: Saina Kakkar

### Project Description

My laptop holds my SSH keys and cloud credentials. macOS infostealers like AMOS go after exactly those: they show a fake password dialog, copy browser and keychain files into an archive in `/tmp`, upload it with curl, and add a LaunchAgent so they come back. I wanted a small detection setup for my own machine where every rule is tested against the behavior it is meant to catch, and where I count when it fires wrongly.

homesoc has two halves:

- **macOS, read-only.** It takes snapshots of launch items (with their code signatures), running processes, network sockets, shell startup files, and the permissions and encryption of local key and credential files. No sudo, no new permissions, nothing written outside its own `state/` folder. Ten rules compare a new snapshot with a baseline.
- **Linux, in a disposable VM.** auditd watches a throwaway user's fake secrets, every exec, and common persistence locations. Three rules read the audit log.

Results, from replays only (counts, no data about my Mac):

| | Attacks caught | False alarms |
|---|---|---|
| macOS rules (synthetic replays on a real snapshot) | 9 of 9 | 0 in 4 harmless comparisons |
| Linux rules (real replays in a VM) | 7 of 7 | 0 in 3 harmless replays |

Full tables: [results/detections.md](results/detections.md).

### How it works

```mermaid
flowchart LR
  mac[Mac: collect.py, read-only] --> snap[snapshot JSON in state/]
  snap --> det[detect.py: M1 to M10 against the baseline]
  snap --> rep[replay.py: add attack records to a copy]
  rep --> det
  vm[Lima VM: linux/lab.sh as root] --> au[auditd rules + replays as user victim]
  au --> log[audit.log + replay time windows]
  log --> aud[audit.py: L1 to L3]
  det --> out[results/detections.md, counts only]
  aud --> out
```

| Rule | What it catches |
|---|---|
| M1 | new launch item |
| M2 | new or changed launch item that is unsigned, ad-hoc signed or missing its program |
| M3 | launch item that runs a program from a user-writable or hidden folder |
| M4 | process running from a user-writable or hidden folder |
| M5 | osascript showing a password dialog (AppleScript or JavaScript for Automation) |
| M6 | browser, keychain or wallet files staged into an archive in a temp folder |
| M7 | curl uploading a file from a temp folder, including the per-user `$TMPDIR` |
| M8 | new process listening on a non-loopback address |
| M9 | shell startup file changed |
| M10 | shell startup file gained a download-and-run line |
| L1 | secret file read by a program not on the allowlist (matched by full path) |
| L2 | program executed from `/tmp`, `/dev/shm`, `/var/tmp` or `/run/user` |
| L3 | write to a shell startup file or a systemd user unit |

`homesoc check` also prints hygiene findings, such as an SSH key with no passphrase or a credential file other users can read. Those stay on the Mac and are never published.

### Setup

1. `make baseline` (read-only snapshot of this Mac)
2. `make check` any time after (alerts and hygiene, printed locally)
3. `make linux` (needs a Lima VM; I use the one from [vmleash](https://github.com/sainakakkar2006/vmleash). The lab installs auditd, creates a user `victim` with fake keys, and removes its audit rules when done)
4. `make report`

### Where I decide

homesoc only reports. It never deletes a launch item, kills a process or changes a permission. When `check` prints an alert, I look at it and decide.

### Verify

- `make test` runs 25 tests with no Mac or VM: codesign and lsof parsing, risky shell lines, key encryption on real generated keys, every macOS rule including the quiet cases (an app update rewriting its plist, a loopback listener), the audit log parser on an excerpt of a real lab run, and the renamed-binary case below.
- `make linux` and `make report` rebuild the tables in `results/detections.md`.

### Limits

- **The macOS attacks are synthetic.** They are records added to a snapshot, shaped like what published AMOS write-ups describe. They prove the rules do what I meant on my real data, not that they catch a real stealer. I did not run malware.
- **Snapshots, not a live feed.** A process that starts and exits between two snapshots is invisible. Real-time process and file events on macOS need Endpoint Security, which needs entitlements or Full Disk Access. I chose not to grant anything.
- **Without sudo, lsof only sees my own processes**, so a listener run by root is missed.
- **The false-alarm count is small.** Four harmless comparisons taken minutes apart is a start. A real rate needs snapshots across days of normal use.
- **The rules are easy to dodge for someone who has read them**: a different temp path, an archive tool I did not list, or a launch item signed with a stolen certificate. Detection rules always trail the attacker. These are written down so I can test changes against them.

### Additional Notes

I could have stopped at writing rules, but rules you never test are a guess. Both halves found holes in my first versions:

- **The renamed reader.** My first L1 rule allowed known programs by process name. I added a replay that copies `cat` to `~/.local/bin/ssh` and reads the key with it. The process name is `ssh`, so the rule let it through. L1 now matches the full executable path from the audit record, and a test keeps it that way.
- **The JavaScript dialog and the other temp folder.** My first M5 only matched AppleScript's `display dialog`, and M7 only knew `/tmp`. Two replays, a JXA `displayDialog(..., {hiddenAnswer: true})` and an upload from `/var/folders/.../T/`, both got through. Both rules cover those now.

Each of those started as a MISSED row in the results table before I fixed it.

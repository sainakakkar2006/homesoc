"""Linux side: parse auditd's raw log and apply three rules.

The lab installs watch rules tagged with keys:
  homesoc_secret   read of SSH keys, cloud credentials, browser profile files
  homesoc_exec     every execve (filtered in code for temp folders)
  homesoc_persist  writes to shell startup files, systemd user units, cron

auditd writes one event as several lines (SYSCALL, EXECVE, CWD, PATH...)
that share an id like msg=audit(1734400000.123:456). parse() groups them.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_MSG = re.compile(r"msg=audit\((\d+\.\d+):(\d+)\)")
_KV = re.compile(r'(\w+)=("([^"]*)"|\S+)')

# Allowed readers are full executable paths, not process names: a renamed
# copy of cat called "ssh" has comm "ssh" but its own path.
SECRET_READERS = {
    "/usr/bin/ssh", "/usr/bin/ssh-add", "/usr/bin/ssh-keygen", "/usr/bin/ssh-agent",
    "/usr/bin/git", "/usr/lib/git-core/git", "/usr/bin/gpg", "/usr/local/bin/aws",
}
TEMP_DIRS = ("/tmp/", "/dev/shm/", "/var/tmp/", "/run/user/")


@dataclass
class Event:
    id: str
    time: float
    syscall: dict = field(default_factory=dict)
    paths: list[str] = field(default_factory=list)
    argv: list[str] = field(default_factory=list)

    @property
    def key(self) -> str:
        return self.syscall.get("key", "").strip('"')

    @property
    def exe(self) -> str:
        return self.syscall.get("exe", "")

    @property
    def comm(self) -> str:
        return self.syscall.get("comm", "")


def _fields(line: str) -> dict[str, str]:
    out = {}
    for m in _KV.finditer(line):
        k, raw, quoted = m.group(1), m.group(2), m.group(3)
        out[k] = quoted if quoted is not None else raw
    return out


def _unhex(v: str) -> str:
    if re.fullmatch(r"[0-9A-Fa-f]+", v or "") and len(v) % 2 == 0 and len(v) >= 2:
        try:
            return bytes.fromhex(v).decode(errors="replace")
        except ValueError:
            return v
    return v


def parse(text: str) -> list[Event]:
    events: dict[str, Event] = {}
    order = []
    for line in text.splitlines():
        m = _MSG.search(line)
        if not m:
            continue
        eid = m.group(2)
        ev = events.get(eid)
        if ev is None:
            ev = events[eid] = Event(eid, float(m.group(1)))
            order.append(eid)
        typ = line.split(" ", 1)[0].removeprefix("type=")
        f = _fields(line)
        if typ == "SYSCALL":
            ev.syscall = f
        elif typ == "PATH" and "name" in f:
            ev.paths.append(_unhex(f["name"]))
        elif typ == "EXECVE":
            argc = int(f.get("argc", "0") or 0)
            ev.argv = [_unhex(f.get(f"a{i}", "")) for i in range(argc)]
    return [events[e] for e in order]


@dataclass(frozen=True)
class LinuxAlert:
    rule: str
    reason: str
    subject: str


LRULES = {
    "L1": "secret file read by a program that has no reason to read it",
    "L2": "program executed from a temp folder",
    "L3": "write to a persistence location (shell startup, systemd user unit, cron)",
}


def detect(events: list[Event], readers: set[str] = SECRET_READERS) -> list[LinuxAlert]:
    alerts = []
    for e in events:
        if e.key == "homesoc_secret" and e.exe not in readers:
            target = next((p for p in e.paths if p and not p.endswith("/")), "?")
            alerts.append(LinuxAlert("L1", LRULES["L1"], f"{e.comm} ({e.exe}) read {target}"))
        elif e.key == "homesoc_exec" and e.exe.startswith(TEMP_DIRS):
            alerts.append(LinuxAlert("L2", LRULES["L2"], e.exe))
        elif e.key == "homesoc_persist" and e.syscall.get("success") == "yes":
            target = next((p for p in reversed(e.paths) if p), "?")
            alerts.append(LinuxAlert("L3", LRULES["L3"], f"{e.comm} wrote {target}"))
    seen, unique = set(), []
    for a in alerts:
        if (a.rule, a.subject) not in seen:
            seen.add((a.rule, a.subject))
            unique.append(a)
    return unique

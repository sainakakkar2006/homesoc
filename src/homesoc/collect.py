"""Read-only collectors for macOS. No sudo, no new permissions, nothing
written outside homesoc's own state folder.

Each collector returns plain data. A snapshot is one dict of all of them,
saved as JSON, so detections can compare two snapshots later.
"""

from __future__ import annotations

import base64
import hashlib
import os
import plistlib
import re
import stat
import subprocess
import time
from pathlib import Path

HOME = Path.home()
LAUNCH_DIRS = [HOME / "Library/LaunchAgents", Path("/Library/LaunchAgents"), Path("/Library/LaunchDaemons")]
SHELL_FILES = [".zshrc", ".zprofile", ".zshenv", ".zlogin", ".bash_profile", ".bashrc", ".profile"]
SECRET_FILES = [".aws/credentials", ".netrc", ".config/gh/hosts.yml", ".docker/config.json", ".kube/config", ".npmrc", ".pypirc"]


def _run(*cmd: str, timeout: int = 20) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return ""


def _sha(path: Path) -> str | None:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


# ------------------------------------------------------------------ signing

_sig_cache: dict[str, dict] = {}


def signature(path: str) -> dict:
    """What codesign says about a binary: signed by a team, ad-hoc, Apple, or unsigned."""
    if path in _sig_cache:
        return _sig_cache[path]
    if not path or not os.path.exists(path):
        info = {"status": "missing"}
    else:
        out = subprocess.run(["codesign", "-dv", "--verbose=2", path], capture_output=True, text=True).stderr
        info = parse_codesign(out)
    _sig_cache[path] = info
    return info


def parse_codesign(text: str) -> dict:
    if "code object is not signed" in text:
        return {"status": "unsigned"}
    authorities = re.findall(r"^Authority=(.+)$", text, re.M)
    team = re.search(r"^TeamIdentifier=(.+)$", text, re.M)
    if "Signature=adhoc" in text:
        return {"status": "adhoc"}
    if any(a.startswith("Software Signing") for a in authorities) or (authorities and "Apple" in authorities[-1] and not team):
        return {"status": "apple", "authority": authorities[0] if authorities else None}
    if authorities:
        return {"status": "team", "authority": authorities[0], "team": team.group(1) if team else None}
    return {"status": "unknown"}


# ------------------------------------------------------------------ collectors

def launch_items() -> list[dict]:
    items = []
    for d in LAUNCH_DIRS:
        if not d.is_dir():
            continue
        for f in sorted(d.glob("*.plist")):
            entry = {"file": str(f), "scope": "user" if str(f).startswith(str(HOME)) else "system", "sha256": _sha(f)}
            try:
                with open(f, "rb") as fh:
                    pl = plistlib.load(fh)
            except Exception as e:
                entry["error"] = type(e).__name__
                items.append(entry)
                continue
            args = pl.get("ProgramArguments") or []
            program = pl.get("Program") or (args[0] if args else None)
            entry.update(label=pl.get("Label"), program=program, args=[str(a) for a in args][:8],
                         run_at_load=bool(pl.get("RunAtLoad")), keep_alive=bool(pl.get("KeepAlive")))
            entry["signature"] = signature(program) if program else {"status": "none"}
            items.append(entry)
    return items


def processes() -> list[dict]:
    out = _run("ps", "-axo", "pid=,ppid=,user=,comm=")
    args_out = _run("ps", "-axww", "-o", "pid=,args=")
    args = {}
    for line in args_out.splitlines():
        parts = line.strip().split(None, 1)
        if parts and parts[0].isdigit():
            args[int(parts[0])] = parts[1] if len(parts) > 1 else ""
    procs = []
    for line in out.splitlines():
        parts = line.strip().split(None, 3)
        if len(parts) < 4 or not parts[0].isdigit():
            continue
        pid, ppid, user, comm = int(parts[0]), int(parts[1]), parts[2], parts[3]
        procs.append({"pid": pid, "ppid": ppid, "user": user, "exe": comm, "args": args.get(pid, "")[:400]})
    return procs


def sockets() -> list[dict]:
    """TCP sockets of this user's processes (lsof sees only your own without sudo)."""
    out = _run("lsof", "-nP", "-iTCP", "-sTCP:LISTEN,ESTABLISHED", "-F", "pcnT")
    return parse_lsof(out)


def parse_lsof(text: str) -> list[dict]:
    socks, pid, cmd = [], None, None
    cur: dict | None = None
    for line in text.splitlines():
        if not line:
            continue
        tag, val = line[0], line[1:]
        if tag == "p":
            pid = int(val)
        elif tag == "c":
            cmd = val
        elif tag == "n":
            cur = {"pid": pid, "command": cmd, "name": val}
            socks.append(cur)
        elif tag == "T" and cur is not None and val.startswith("ST="):
            cur["state"] = val[3:]
    for s in socks:
        if "->" in s["name"]:
            s["local"], s["remote"] = s["name"].split("->", 1)
        else:
            s["local"], s["remote"] = s["name"], None
    return socks


def shell_files() -> list[dict]:
    files = []
    for name in SHELL_FILES:
        p = HOME / name
        if p.is_file():
            try:
                text = p.read_text(errors="replace")
            except OSError:
                continue
            files.append({"file": str(p), "sha256": _sha(p), "risky_lines": risky_lines(text)})
    return files


RISKY = [
    (re.compile(r"(curl|wget)[^|\n]*\|\s*(ba|z)?sh\b"), "download piped into a shell"),
    (re.compile(r"base64\s+(-d|--decode|-D)[^|\n]*\|\s*(ba|z)?sh\b"), "decoded text piped into a shell"),
    (re.compile(r"osascript\s+-e"), "AppleScript run from a shell file"),
    (re.compile(r"\beval\s+\"?\$\((curl|wget)"), "eval of downloaded text"),
]


def risky_lines(text: str) -> list[str]:
    hits = []
    for line in text.splitlines():
        for rx, why in RISKY:
            if rx.search(line):
                hits.append(why)
    return sorted(set(hits))


def secret_hygiene() -> list[dict]:
    """Permissions and encryption of local credential files. Reads key
    headers only to tell encrypted from unencrypted; never stores contents."""
    found = []
    ssh = HOME / ".ssh"
    if ssh.is_dir():
        for f in sorted(ssh.iterdir()):
            if f.is_file() and not f.name.endswith(".pub") and f.name not in ("known_hosts", "known_hosts.old", "config", "authorized_keys"):
                kind = key_encryption(f)
                if kind is None:
                    continue
                found.append({"file": f"~/.ssh/{f.name}", "type": "ssh private key", "encrypted": kind == "encrypted",
                              "mode": oct(f.stat().st_mode & 0o777)})
    for rel in SECRET_FILES:
        p = HOME / rel
        if p.is_file():
            mode = p.stat().st_mode
            found.append({"file": f"~/{rel}", "type": "credential file", "mode": oct(mode & 0o777),
                          "readable_by_others": bool(mode & (stat.S_IRGRP | stat.S_IROTH))})
    return found


def key_encryption(path: Path) -> str | None:
    """'encrypted', 'unencrypted', or None when the file is not a private key."""
    try:
        head = path.read_text(errors="ignore")[:4000]
    except OSError:
        return None
    if "BEGIN OPENSSH PRIVATE KEY" in head:
        body = "".join(l for l in head.splitlines() if l and not l.startswith("-----"))
        try:
            raw = base64.b64decode(body + "==="[: (4 - len(body) % 4) % 4])
        except Exception:
            return "unencrypted"
        # "openssh-key-v1\0", then a length-prefixed cipher name ("none" when unencrypted)
        if raw.startswith(b"openssh-key-v1\x00") and len(raw) > 19:
            n = int.from_bytes(raw[15:19], "big")
            return "unencrypted" if raw[19:19 + n] == b"none" else "encrypted"
        return "unencrypted"
    if "PRIVATE KEY-----" in head:
        return "encrypted" if ("ENCRYPTED" in head or "Proc-Type: 4,ENCRYPTED" in head) else "unencrypted"
    return None


def snapshot() -> dict:
    t0 = time.time()
    snap = {
        "taken": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "host": "macos",
        "launch_items": launch_items(),
        "processes": processes(),
        "sockets": sockets(),
        "shell_files": shell_files(),
        "secret_hygiene": secret_hygiene(),
    }
    snap["seconds"] = round(time.time() - t0, 1)
    return snap

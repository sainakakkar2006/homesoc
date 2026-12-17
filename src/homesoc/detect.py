"""Detection rules for macOS snapshots.

`detect(baseline, current)` returns alerts for what changed or looks wrong.
`hygiene(snapshot)` returns posture findings (unencrypted keys, loose file
modes) that are true on their own, not events.

Each rule has an id, a short reason, and the behavior it is meant to catch,
mostly taken from how macOS stealers such as AMOS work: a fake password
dialog through osascript, staging browser and keychain files with ditto into
/tmp, uploading the zip with curl, and a LaunchAgent for persistence.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

HOME = str(Path.home())
USER_WRITABLE = ("/tmp/", "/private/tmp/", "/var/tmp/", "/Users/Shared/", f"{HOME}/Downloads/", f"{HOME}/Library/Caches/")
BAD_SIGNATURES = {"unsigned", "adhoc", "missing"}


@dataclass(frozen=True)
class Alert:
    rule: str
    severity: str  # high, medium, low
    reason: str
    subject: str  # what it is about; stays in local files only

    def key(self) -> tuple[str, str]:
        return (self.rule, self.subject)


RULES = {
    "M1": "new launch item",
    "M2": "new or changed launch item that is unsigned, ad-hoc signed or missing its program",
    "M3": "launch item runs a program from a user-writable or hidden folder",
    "M4": "process running from a user-writable or hidden folder",
    "M5": "osascript showing a password dialog",
    "M6": "browser, keychain or wallet files staged into an archive in a temp folder",
    "M7": "curl uploading a file from a temp folder",
    "M8": "new process listening on a non-loopback address",
    "M9": "shell startup file changed",
    "M10": "shell startup file has a download-and-run line",
}


def _hidden_or_writable(path: str | None) -> bool:
    if not path:
        return False
    if path.startswith(USER_WRITABLE):
        return True
    rel = path[len(HOME) + 1:] if path.startswith(HOME + "/") else None
    return bool(rel) and any(part.startswith(".") for part in rel.split("/")[:-1])


# AppleScript ("display dialog ... with hidden answer") and JavaScript for
# Automation ("displayDialog(..., {hiddenAnswer: true})") both count.
_OSA = re.compile(r"osascript.*(display\s*dialog|displayDialog).*(password|hidden\s*answer|hiddenAnswer)", re.I | re.S)
# Temp folders include the per-user $TMPDIR under /var/folders/.../T/.
_TMP = r"(/tmp/|/private/tmp/|/var/tmp/|/private/var/folders/[^ ]+/T/|/var/folders/[^ ]+/T/)"
_STAGE = re.compile(r"\b(ditto|zip|tar)\b.*" + _TMP, re.I)
_STAGE_WHAT = re.compile(r"(Chrome|Firefox|Brave|Edge|Safari|Keychains|Cookies|Login Data|Telegram|wallet|Exodus|Electrum|Notes)", re.I)
_UPLOAD = re.compile(r"\bcurl\b.*(-F|--form|--data-binary|-T|--upload-file)\s*\S*@?" + _TMP, re.I)


def _listening_nonloopback(s: dict) -> bool:
    if s.get("state") != "LISTEN":
        return False
    local = s.get("local") or ""
    return not (local.startswith("127.") or local.startswith("[::1]") or local.startswith("localhost"))


def detect(baseline: dict, current: dict) -> list[Alert]:
    alerts: list[Alert] = []
    base_items = {i["file"]: i for i in baseline.get("launch_items", [])}
    for item in current.get("launch_items", []):
        old = base_items.get(item["file"])
        is_new = old is None
        changed = old is not None and old.get("sha256") != item.get("sha256")
        if is_new:
            alerts.append(Alert("M1", "medium", RULES["M1"], item["file"]))
        if (is_new or changed) and item.get("signature", {}).get("status") in BAD_SIGNATURES:
            alerts.append(Alert("M2", "high", RULES["M2"], item["file"]))
        if (is_new or changed) and _hidden_or_writable(item.get("program")):
            alerts.append(Alert("M3", "high", RULES["M3"], item["file"]))

    for p in current.get("processes", []):
        exe, args = p.get("exe", ""), p.get("args", "")
        if _hidden_or_writable(exe):
            alerts.append(Alert("M4", "high", RULES["M4"], exe))
        if _OSA.search(args):
            alerts.append(Alert("M5", "high", RULES["M5"], f"pid {p['pid']}"))
        if _STAGE.search(args) and _STAGE_WHAT.search(args):
            alerts.append(Alert("M6", "high", RULES["M6"], f"pid {p['pid']}"))
        if _UPLOAD.search(args):
            alerts.append(Alert("M7", "high", RULES["M7"], f"pid {p['pid']}"))

    base_listeners = {(s.get("command"), (s.get("local") or "").rsplit(":", 1)[-1])
                      for s in baseline.get("sockets", []) if _listening_nonloopback(s)}
    base_listen_cmds = {c for c, _ in base_listeners}
    for s in current.get("sockets", []):
        if _listening_nonloopback(s) and s.get("command") not in base_listen_cmds:
            alerts.append(Alert("M8", "medium", RULES["M8"], f"{s.get('command')} {s.get('local')}"))

    base_shell = {f["file"]: f for f in baseline.get("shell_files", [])}
    for f in current.get("shell_files", []):
        old = base_shell.get(f["file"])
        if old is not None and old.get("sha256") != f.get("sha256"):
            alerts.append(Alert("M9", "medium", RULES["M9"], f["file"]))
        new_risky = set(f.get("risky_lines", [])) - set((old or {}).get("risky_lines", []))
        if new_risky:
            alerts.append(Alert("M10", "high", RULES["M10"], f"{f['file']}: {', '.join(sorted(new_risky))}"))

    seen, unique = set(), []
    for a in alerts:
        if a.key() not in seen:
            seen.add(a.key())
            unique.append(a)
    return unique


def hygiene(snap: dict) -> list[Alert]:
    found = []
    for h in snap.get("secret_hygiene", []):
        if h["type"] == "ssh private key":
            if not h["encrypted"]:
                found.append(Alert("H1", "medium", "SSH private key has no passphrase", h["file"]))
            if h["mode"] not in ("0o600", "0o400"):
                found.append(Alert("H2", "medium", f"SSH private key mode is {h['mode']}", h["file"]))
        elif h.get("readable_by_others"):
            found.append(Alert("H3", "medium", f"credential file readable by other users ({h['mode']})", h["file"]))
    for f in snap.get("shell_files", []):
        for why in f.get("risky_lines", []):
            found.append(Alert("H4", "low", f"shell file has: {why}", f["file"]))
    for i in snap.get("launch_items", []):
        if i.get("signature", {}).get("status") in BAD_SIGNATURES:
            found.append(Alert("H5", "low", f"launch item program is {i['signature']['status']}", i["file"]))
    return found

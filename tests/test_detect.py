import copy
from pathlib import Path

from homesoc import detect

HOME = str(Path.home())


def base_snapshot():
    return {
        "taken": "2026-12-16T19:00:00-0800",
        "launch_items": [{"file": f"{HOME}/Library/LaunchAgents/com.example.sync.plist", "sha256": "a" * 64,
                          "program": "/Applications/Sync.app/Contents/MacOS/sync", "signature": {"status": "team"}}],
        "processes": [{"pid": 10, "ppid": 1, "user": "me", "exe": "/usr/sbin/cfprefsd", "args": "cfprefsd agent"}],
        "sockets": [{"pid": 20, "command": "rapportd", "local": "*:49152", "remote": None, "state": "LISTEN"}],
        "shell_files": [{"file": f"{HOME}/.zshrc", "sha256": "b" * 64, "risky_lines": []}],
        "secret_hygiene": [],
    }




def test_identical_snapshots_are_quiet():
    b = base_snapshot()
    assert detect.detect(b, copy.deepcopy(b)) == []


def test_changed_signed_launch_item_is_quiet():
    b = base_snapshot()
    c = copy.deepcopy(b)
    c["launch_items"][0]["sha256"] = "c" * 64  # an app update rewrote its plist
    assert detect.detect(b, c) == []


def test_new_listener_on_loopback_is_quiet():
    b = base_snapshot()
    c = copy.deepcopy(b)
    c["sockets"].append({"pid": 30, "command": "node", "local": "127.0.0.1:3000", "remote": None, "state": "LISTEN"})
    assert detect.detect(b, c) == []


def test_existing_listener_new_port_is_quiet():
    b = base_snapshot()
    c = copy.deepcopy(b)
    c["sockets"].append({"pid": 20, "command": "rapportd", "local": "*:49153", "remote": None, "state": "LISTEN"})
    assert detect.detect(b, c) == []


def test_hidden_folder_helper():
    assert detect._hidden_or_writable(f"{HOME}/Library/Application Support/.x/run")
    assert detect._hidden_or_writable("/tmp/x")
    assert detect._hidden_or_writable("/Users/Shared/x")
    assert not detect._hidden_or_writable("/Applications/Safari.app/Contents/MacOS/Safari")
    assert not detect._hidden_or_writable(f"{HOME}/.zshrc")  # a dotfile itself is not a hidden folder


def test_shell_change_and_risky_line():
    b = base_snapshot()
    c = copy.deepcopy(b)
    c["shell_files"][0].update(sha256="d" * 64, risky_lines=["download piped into a shell"])
    assert {a.rule for a in detect.detect(b, c)} == {"M9", "M10"}


def test_alerts_are_deduplicated():
    b = base_snapshot()
    c = copy.deepcopy(b)
    p = {"pid": 5, "ppid": 1, "user": "me", "exe": "/tmp/x", "args": "/tmp/x"}
    c["processes"] += [p, dict(p)]
    assert [a.rule for a in detect.detect(b, c)] == ["M4"]


def test_hygiene():
    s = base_snapshot()
    s["secret_hygiene"] = [
        {"file": "~/.ssh/id_ed25519", "type": "ssh private key", "encrypted": False, "mode": "0o644"},
        {"file": "~/.aws/credentials", "type": "credential file", "mode": "0o644", "readable_by_others": True},
    ]
    assert {h.rule for h in detect.hygiene(s)} == {"H1", "H2", "H3"}

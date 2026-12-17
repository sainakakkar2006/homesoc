import copy
import json
from pathlib import Path

from homesoc import audit, replay
from test_detect import base_snapshot

FIX = Path(__file__).parent / "fixtures"


def test_mac_replays_all_caught_and_benign_quiet():
    results = replay.score_mac(base_snapshot(), [copy.deepcopy(base_snapshot())])
    t = replay.totals(results)
    assert t["caught"] == t["attacks"] == 9
    assert t["false_alarms"] == 0

def test_audit_parse_fixture():
    events = audit.parse((FIX / "audit.log").read_text())
    assert len(events) == 8
    first = events[0]
    assert first.key == "homesoc_secret" and first.comm == "python3"
    assert "/home/victim/.aws/credentials" in first.paths


def test_audit_unhex_paths():
    line = ('type=SYSCALL msg=audit(1.5:7): arch=c00000b7 syscall=56 success=yes exe="/tmp/a" comm="a" key="homesoc_secret"\n'
            'type=PATH msg=audit(1.5:7): item=0 name=2F686F6D652F762F4C6F67696E2044617461 inode=1')
    e = audit.parse(line)[0]
    assert e.paths == ["/home/v/Login Data"]


def test_audit_rules_on_fixture():
    rules = [(a.rule, a.subject) for a in audit.detect(audit.parse((FIX / "audit.log").read_text()))]
    names = {r for r, _ in rules}
    assert names == {"L1", "L2", "L3"}
    assert not any("git" in s and r == "L2" for r, s in rules)


def test_renamed_reader_is_not_trusted():
    line = ('type=SYSCALL msg=audit(2.0:9): syscall=56 success=yes comm="ssh" exe="/home/victim/.local/bin/ssh" key="homesoc_secret"\n'
            'type=PATH msg=audit(2.0:9): item=0 name="/home/victim/.ssh/id_ed25519"')
    assert [a.rule for a in audit.detect(audit.parse(line))] == ["L1"]
    real = line.replace('exe="/home/victim/.local/bin/ssh"', 'exe="/usr/bin/ssh-keygen"')
    assert audit.detect(audit.parse(real)) == []


def test_failed_persist_write_is_ignored():
    line = 'type=SYSCALL msg=audit(3.0:1): success=no comm="bash" exe="/usr/bin/bash" key="homesoc_persist"'
    assert audit.detect(audit.parse(line)) == []


def test_score_linux_windows(tmp_path):
    shutil_src = (FIX / "audit.log").read_text()
    (tmp_path / "audit.log").write_text(shutil_src)
    times = [e.time for e in audit.parse(shutil_src)]
    (tmp_path / "replays.json").write_text(json.dumps([
        {"name": "all", "kind": "attack", "start": min(times) - 1, "end": max(times) + 1, "exit": 0},
        {"name": "write-notes-file", "kind": "benign", "start": max(times) + 5, "end": max(times) + 6, "exit": 0},
    ]))
    results, n = replay.score_linux(tmp_path)
    assert n == 8
    assert results[0].fired == {"L1", "L2", "L3"}
    assert results[1].fired == set()

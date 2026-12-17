"""homesoc: a small detection lab for my own Mac and a Linux VM.

    homesoc baseline                 take a read-only snapshot and save it as the baseline
    homesoc check                    new snapshot, compare with the baseline, print alerts and hygiene
    homesoc linux-lab [--vm NAME]    run the Linux replays in a disposable Lima VM and score them
    homesoc report                   write results/detections.md (replay results and counts only)
"""

from __future__ import annotations

import argparse
import json
import subprocess
import time
from pathlib import Path

from . import audit, collect, detect, replay

ROOT = Path(__file__).resolve().parents[2]
STATE = ROOT / "state"
BASELINE = STATE / "baseline.json"


def _save(snap: dict, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(snap))
    return path


def _snapshots() -> list[Path]:
    return sorted(STATE.glob("snap-*.json"))


def cmd_baseline(a) -> int:
    snap = collect.snapshot()
    _save(snap, BASELINE)
    print(f"baseline saved ({len(snap['launch_items'])} launch items, {len(snap['processes'])} processes, "
          f"{len(snap['sockets'])} sockets) in {snap['seconds']} s")
    return 0


def cmd_check(a) -> int:
    if not BASELINE.exists():
        raise SystemExit("no baseline yet: run `homesoc baseline` first")
    base = json.loads(BASELINE.read_text())
    snap = collect.snapshot()
    _save(snap, STATE / f"snap-{time.strftime('%Y%m%d-%H%M%S')}.json")
    alerts = detect.detect(base, snap)
    print(f"{len(alerts)} alert(s) against the baseline from {base['taken']}")
    for al in alerts:
        print(f"  [{al.severity}] {al.rule} {al.reason}: {al.subject}")
    hy = detect.hygiene(snap)
    if hy:
        print(f"\n{len(hy)} hygiene finding(s) (stay on this Mac, never published):")
        for h in hy:
            print(f"  {h.rule} {h.reason}: {h.subject}")
    return 1 if any(al.severity == "high" for al in alerts) else 0


def cmd_linux_lab(a) -> int:
    out = STATE / "linux-out"
    subprocess.run(["limactl", "shell", a.vm, "--", "rm", "-rf", "/tmp/homesoc-linux"], check=False)
    subprocess.run(["limactl", "cp", "-r", str(ROOT / "linux"), f"{a.vm}:/tmp/homesoc-linux"], check=True)
    subprocess.run(["limactl", "shell", a.vm, "--", "sudo", "bash", "/tmp/homesoc-linux/lab.sh", "/tmp/homesoc-out"], check=True)
    subprocess.run(["rm", "-rf", str(out)], check=True)
    subprocess.run(["limactl", "cp", "-r", f"{a.vm}:/tmp/homesoc-out", str(out)], check=True)
    results, n = replay.score_linux(out)
    print(f"{n} audit events\n" + replay.table(results))
    t = replay.totals(results)
    print(f"\n{t['caught']} of {t['attacks']} attacks caught, {t['false_alarms']} false alarms in {t['benign']} harmless replays")
    return 0


def cmd_report(a) -> int:
    if not BASELINE.exists():
        raise SystemExit("no baseline yet: run `homesoc baseline` first")
    base = json.loads(BASELINE.read_text())
    later = [json.loads(p.read_text()) for p in _snapshots()]
    mac = replay.score_mac(base, later)
    tm = replay.totals(mac)
    lines = [
        "# homesoc results", "",
        f"Generated {time.strftime('%Y-%m-%d %H:%M %Z')}. Only replay results and counts are here. "
        "Nothing that names a process, file or setting on my Mac is published.", "",
        "## macOS rules", "",
        f"**{tm['caught']} of {tm['attacks']} synthetic attacks caught. "
        f"{tm['false_alarms']} false alarms across {tm['benign']} harmless comparisons** "
        f"(the baseline against itself, and against {len(later)} later real snapshot(s) of the same Mac).", "",
        "Synthetic means each attack is a record added to a copy of a real snapshot. Nothing on the Mac was changed.", "",
        replay.table(mac), "",
        "| Rule | What it catches |", "|---|---|",
    ]
    lines += [f"| {k} | {v} |" for k, v in detect.RULES.items()]
    linux_out = STATE / "linux-out"
    if (linux_out / "replays.json").exists():
        lr, n = replay.score_linux(linux_out)
        tl = replay.totals(lr)
        lines += [
            "", "## Linux rules (real replays in a disposable VM, auditd)", "",
            f"**{tl['caught']} of {tl['attacks']} attacks caught. {tl['false_alarms']} false alarms in "
            f"{tl['benign']} harmless replays.** {n} audit events.", "",
            replay.table(lr), "",
            "| Rule | What it catches |", "|---|---|",
        ]
        lines += [f"| {k} | {v} |" for k, v in audit.LRULES.items()]
    (ROOT / "results").mkdir(exist_ok=True)
    (ROOT / "results" / "detections.md").write_text("\n".join(lines) + "\n")
    print((ROOT / "results" / "detections.md").read_text())
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="homesoc", description="A small detection lab for my own Mac and a Linux VM.")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("baseline")
    sub.add_parser("check")
    s = sub.add_parser("linux-lab")
    s.add_argument("--vm", default="vmleash")
    sub.add_parser("report")
    a = p.parse_args(argv)
    return {"baseline": cmd_baseline, "check": cmd_check, "linux-lab": cmd_linux_lab, "report": cmd_report}[a.cmd](a)


if __name__ == "__main__":
    raise SystemExit(main())

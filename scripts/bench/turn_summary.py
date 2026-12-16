"""Summarize individual TURN, direct and raw WebRTC benchmark results without combining trials."""

import argparse
import csv
import json
from pathlib import Path
import re
from statistics import median
import sys


def summarize(path, lanes):
    trial = json.loads(path.read_text(encoding="utf-8"))
    row = {"run": path.stem}
    for key in ("startWall", "version", "bytes", "ok", "relay", "counts", "total",
                "fromApproval", "toFirst", "bulk", "tail"):
        row[key] = trial.get(key)

    row["direct"] = trial.get("direct", "")
    row["paceMbps"] = trial.get("paceMbps", "")
    arrivals = trial.get("arrivals", {})
    for key in ("maxGapMs", "gapsOver250ms", "maxFrontierGapMs"):
        row[key] = arrivals.get(key, "")
    for hold in ("hold", "secondHold"):
        for field in ("durationMs", "recoveredMs"):
            row[f"{hold}_{field}"] = arrivals.get(hold, {}).get(field, "")
    row["contributingChannels"] = len(arrivals["laneStartsMs"]) if "laneStartsMs" in arrivals else ""

    def rate(milliseconds):
        if not (row["ok"] and (row["relay"] or row["direct"]) and milliseconds and milliseconds > 0):
            return ""
        return round(row["bytes"] * 1000 / (1024 ** 2 * milliseconds), 3)

    row["bulkMiBs"] = rate(row["bulk"])
    row["approvalMiBs"] = rate(row["fromApproval"])
    # Rates and worker messages cover the full run. Only diagnostics are
    # restricted to samples at the requested number of active bulk lanes.
    samples = []
    first_four = first_six = ""
    max_active = 0
    events = set()
    for elapsed, *lines in trial.get("logs", []):
        text = " ".join(lines)
        if "state=transferring" not in text:
            continue
        active = re.search(r"\b(\d+) lanes?\b", text)
        if not active:
            continue
        count = int(active.group(1))
        max_active = max(max_active, count)
        if count >= 4 and first_four == "":
            first_four = elapsed
        if count >= 6 and first_six == "":
            first_six = elapsed
        events.update(re.findall(r"last=((?:reopen|timeout):L\d+)", text))
        if count == lanes:
            samples.append(text)
    row[f"samples{lanes}"] = len(samples)
    text = "\n".join(samples)

    def values(pattern):
        return [int(value) for value in re.findall(pattern, text)]

    for name, pattern in {
        "rttMs": r"(?:TCP/TLS|UDP) · (\d+) ms",
        "cap": r"out=\d+/(\d+)",
        "ackMs": r"ack=\d+/(\d+)",
        "qMs": r",q=(\d+)ms",
        "out": r"out=(\d+) ·",
        "lead": r"lead=(\d+)/",
        "reorderKiB": r"reorder=(\d+)K/",
        "bufWaitPct": r"bufWait=(\d+)%",
    }.items():
        data = values(pattern)
        row[name + "Median"] = median(data) if data else ""

    for name, pattern in {
        "frontier": r"frontier=(\d+)", "drops": r"totDisc=(\d+)", "retry": r"retry=(\d+)", "rescue": r"rescue=(\d+)",
        "feedback": r"ctrlRx=(\d+)", "groupedFrames": r"grouped=(\d+)",
        "groups": r"grouped=\d+/(\d+)",
    }.items():
        row[name + "Max"] = max(values(pattern), default="")

    windows = re.findall(r"out=(\d+)/(\d+)", text)
    hits = sum(int(used) >= int(cap) for used, cap in windows)
    row["capHitPct"] = round(100 * hits / len(windows), 1) if windows else ""
    rtts = values(r"p=\d+K,(?:\d+/)?(\d+)ms,ack")
    row["bulkRttMsMedian"] = median(rtts) if rtts else ""
    for key in ("calls", "frames", "groupCalls", "groupFrames", "largest"):
        row[key] = trial.get("dataSeals", {}).get(key, "")
    # Startup observations must include transfers that never reached six lanes.
    row.update(firstFourMs=first_four, firstSixMs=first_six, maxActive=max_active,
               observedLaneEvents=" ".join(sorted(events)))
    for key in ("verified", "measuredBytes", "duplicateBytes"):
        row[key] = trial.get(key, "")
    net = path.with_suffix(".net")
    row["netemDrops"] = ""
    if net.is_file():
        snapshots = re.findall(r"Sent [0-9]+ bytes [0-9]+ pkt \(dropped (\d+)", net.read_text())
        if len(snapshots) == 2 and int(snapshots[1]) >= int(snapshots[0]):
            row["netemDrops"] = int(snapshots[1]) - int(snapshots[0])
    # The reference has no application counters, room or file sink.
    if "local" in trial:
        row[f"samples{lanes}"] = ""
        row["maxActive"] = trial["lanes"] if trial["ok"] else ""
    return row


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lanes", type=int, default=6, help="active bulk lanes for diagnostics")
    parser.add_argument("files", type=Path, nargs="+")
    args = parser.parse_args()
    rows = [summarize(path, args.lanes) for path in args.files]
    writer = csv.DictWriter(sys.stdout, fieldnames=list(rows[0]), lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)

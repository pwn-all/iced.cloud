#!/usr/bin/env python3
"""Render the transfer figures from the checked-in measurements using Python 3."""
from pathlib import Path
from statistics import median
from xml.sax.saxutils import escape
import csv
import math

ROOT = Path(__file__).resolve().parents[2] / "docs/architecture"
INK, MUTED, MINT, BLUE, LINE = "#102a43", "#4b627a", "#007e73", "#4261c7", "#d1dde8"
SERVICES = ("FilePizza", "iced.cloud", "Send", "Wormhole")


def read(name):
    with (ROOT / name).open(encoding="utf-8") as src:
        return list(csv.DictReader(src))


class Chart:
    def __init__(self, height, title, note):
        self.items = [
            f'<svg xmlns="http://www.w3.org/2000/svg" width="960" height="{height}" '
            f'viewBox="0 0 960 {height}" role="img" aria-labelledby="title desc">',
            f'<title id="title">{escape(title)}</title><desc id="desc">{escape(note)}</desc>',
            '<style>text{font-family:Inter,Arial,sans-serif;font-variant-numeric:tabular-nums}</style>',
            '<rect width="100%" height="100%" rx="22" fill="#f5f9fc"/>',
        ]
        self.label(32, 42, title, 25, INK, 700)
        self.label(32, 70, note, 16, MUTED)

    def label(self, x, y, value, size=17, fill=INK, weight=400, anchor="start"):
        self.items.append(
            f'<text x="{x}" y="{y}" font-size="{size}" fill="{fill}" '
            f'font-weight="{weight}" text-anchor="{anchor}">{escape(str(value))}</text>'
        )

    def rect(self, x, y, w, h, fill, radius):
        self.items.append(
            f'<rect x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{h}" '
            f'rx="{radius}" fill="{fill}"/>'
        )

    def dot(self, x, y, radius, fill):
        self.items.append(
            f'<circle cx="{x:.1f}" cy="{y}" r="{radius}" fill="{fill}" stroke="#fff" stroke-width="1.5"/>'
        )

    def save(self, name):
        (ROOT / "charts" / name).write_text("\n".join(self.items + ["</svg>", ""]), encoding="utf-8")


def routes():
    verified = [r for r in read("transfers-500MiB.csv") if r["status"] == "PASS"]
    soak = read("soak-500MiB.csv")
    assert len(verified) == 12 and len(soak) == 20
    for row in verified + soak:
        assert row["sha256Match"] == "True" and int(row["bytes"]) == 500 * 1024**2
        assert abs(float(row["avgMiBs"]) - 500 / float(row["seconds"])) <= 0.005
    rows = [r for r in verified if r["sender"] + r["receiver"] == "BC"]
    chart = Chart(282, "500 MiB  /  One file, three routes",
                  "Germany to Germany   ·   Median throughput across verified transfers   ·   Higher is faster")
    for i, (route, label) in enumerate([
        ("Direct P2P · UDP", "Direct UDP"),
        ("TURN TCP DE", "TURN via Germany"),
        ("TURN TCP/TLS USA", "TURN via US"),
    ]):
        group = [r for r in rows if r["route"] == route]
        speed = median(500 / float(r["seconds"]) for r in group)
        y = 117 + 50 * i
        chart.label(32, y, label, 19, INK, 600)
        chart.rect(249, y - 16, 420, 18, "#e0e9f2", 9)
        chart.rect(249, y - 16, 420 * speed / 15, 18, MINT, 9)
        chart.label(835, y, f"{speed:.2f} MiB/s", 21, INK, 700, "end")
        chart.label(925, y, f"n = {len(group)}", 16, MUTED, 400, "end")
    chart.label(32, 258, "15 Dec 2026    /    Chromium with iPhone profile    /    German TURN used TCP, US TURN used TCP or TLS.", 15, MUTED)
    chart.save("routes.svg")


def validate(rows):
    for row in rows:
        assert row["service"] in SERVICES and row["status"] in ("verified", "timeout", "stopped")
        if row["status"] != "verified":
            assert not row["elapsedMs"]
            continue
        assert float(row["senderWebPingMs"]) > 0 and float(row["receiverWebPingMs"]) > 0
        if row["service"] in ("Wormhole", "Send"):
            assert float(row["senderStoragePingMs"]) > 0 and float(row["receiverStoragePingMs"]) > 0
        stages = [int(row[key]) for key in ("linkMs", "handoffMs", "openMs", "requestToSaveMs")]
        assert min(stages) >= 0
        duration = sum(stages)
        assert duration == int(row["elapsedMs"]) and duration > 0
        if row["profile"] == "control":
            if row["service"] in ("iced.cloud", "FilePizza"):
                assert row["ice"] == "direct" and row["iceRttMs"]
            for field in ("senderWebPingMs", "receiverWebPingMs", "senderStoragePingMs",
                          "receiverStoragePingMs", "iceRttMs"):
                if row[field]:
                    assert 162 <= float(row[field]) <= 198, (field, row[field], row["service"])


def values(rows, service, profile, size):
    return sorted(int(r["elapsedMs"]) / 1000 for r in rows if r["service"] == service
                  and r["profile"] == profile and r["status"] == "verified" and int(r["bytes"]) == size)


def check_samples(rows):
    for service in SERVICES:
        for profile in ("control", "DE-BR", "BR-DE"):
            small = values(rows, service, profile, 204800)
            assert len(small) == 5, (profile, service, small)
            large = [r for r in rows if r["service"] == service and r["profile"] == profile
                     and int(r["bytes"]) == 104857600]
            assert sum(r["status"] == "verified" for r in large) == 1, (profile, service)


def control(rows):
    chart = Chart(403, "200 KiB  /  Controlled latency",
                  "Target RTT 180 ms   ·   File selection to saved download   ·   Lower is faster")
    samples = [values(rows, s, "control", 204800) for s in SERVICES]
    step = max(1, math.ceil(max(map(max, samples)) / 5))
    scale = 530 / (step * 5)
    for i in range(6):
        x = 174 + 106 * i
        chart.rect(x, 120, 1, 213, LINE, 0)
        chart.label(x, 109, f"{i * step} s", 15, MUTED, 400, "middle")
    chart.label(814, 109, "Median", 15, MUTED, 600, "end")
    chart.label(926, 109, "Verified", 15, MUTED, 600, "end")
    for i, (name, sample) in enumerate(zip(SERVICES, samples)):
        y = 145 + 53 * i
        chart.label(32, y + 6, name, 19, INK, 600)
        pos = [174 + v * scale for v in sample]
        chart.rect(pos[0], y - 2, pos[-1] - pos[0], 4, "#79c2bc", 2)
        for x, offset in zip(pos, (-16, -8, 0, 8, 16)):
            chart.dot(x, y + offset, 4.5, "#007e73")
        chart.dot(174 + median(sample) * scale, y, 7, INK)
        chart.label(814, y + 6, f"{median(sample):.2f} s", 19, INK, 700, "end")
        chart.label(926, y + 6, f"{len(sample)}/5", 18, MUTED, 400, "end")
    chart.dot(40, 369, 8, INK)
    chart.label(56, 375, "Median", 16, MUTED)
    chart.dot(167, 369, 5, MINT)
    chart.label(182, 375, "Individual run", 16, MUTED)
    chart.label(926, 375, "Simulated delay   /   15 Dec 2026", 16, MUTED, 400, "end")
    chart.save("control.svg")


def stages(rows):
    chart = Chart(370, "100 MiB  /  Controlled latency",
                  "Target RTT 180 ms   ·   One trial per service   ·   Selection to saved download")
    colors = ("#304a66", "#e2a13b", "#8096ed", MINT)
    for x, label, color in zip((40, 245, 424, 634),
                               ("Create link", "Pass link", "Open to request", "Request to saved file"), colors):
        chart.dot(x, 108, 7, color)
        chart.label(x + 15, 114, label, 17, INK, 600)
    samples = {r["service"]: r for r in rows if r["profile"] == "control"
               and int(r["bytes"]) == 104857600 and r["status"] == "verified"}
    scale = 620 / max((int(r["elapsedMs"]) for r in samples.values()), default=1)
    for i, service in enumerate(SERVICES):
        y = 166 + 53 * i
        chart.label(32, y + 6, service, 19, INK, 600)
        if service not in samples:
            chart.label(926, y + 6, "No result", 17, MUTED, 400, "end")
            continue
        row = samples[service]
        x = 175
        for key, color in zip(("linkMs", "handoffMs", "openMs", "requestToSaveMs"), colors):
            width = int(row[key]) * scale
            chart.rect(x, y - 10, width, 20, color, 0)
            x += width
        chart.label(926, y + 6, f'{int(row["elapsedMs"]) / 1000:.2f} s', 19, INK, 700, "end")
    chart.save("stages.svg")


def directions(rows, size):
    small = size == 204800
    title = "200 KiB  /  Median of five transfers" if small else "100 MiB  /  One transfer each way"
    chart = Chart(408, title, "Public deployments   ·   Natural network paths   ·   Different server distances")
    chart.dot(40, 107, 7, MINT)
    chart.label(58, 113, "Germany → Brazil", 17, MINT, 600)
    chart.dot(290, 107, 7, BLUE)
    chart.label(308, 113, "Brazil → Germany", 17, BLUE, 600)
    chart.label(926, 113, "Elapsed seconds", 16, MUTED, 600, "end")
    series = [[values(rows, s, p, size) for p in ("DE-BR", "BR-DE")] for s in SERVICES]
    scale = 628 / max((median(q) for pair in series for q in pair if q), default=1)
    for i, (name, pair) in enumerate(zip(SERVICES, series)):
        y = 163 + i * 64
        chart.label(32, y + 6, name, 19, INK, 600)
        for k, sample in enumerate(pair):
            line = y - 11 + k * 23
            color = (MINT, BLUE)[k]
            if sample:
                duration = median(sample)
                chart.rect(175, line - 6, duration * scale, 12, color, 6)
                chart.label(926, line + 6, f"{duration:.2f} s", 17, color, 700, "end")
            else:
                chart.label(926, line + 6, "No result", 17, MUTED, 400, "end")
    chart.save("directions.svg" if small else "large.svg")


def direct_large(rows):
    public = {r["service"]: r for r in rows
              if r["series"] == "matched-large" and r["build"] == "public"}
    assert set(public) == {"FilePizza", "iced.cloud", "PairDrop", "WebWormhole"}
    chart = Chart(371, "500 MiB  /  Direct transfer between browsers",
                  "Public sites   ·   180 ms to each site, 2 ms between clients   ·   One attempt per service")
    chart.dot(40, 105, 7, BLUE)
    chart.label(57, 111, "Start to WebRTC connection", 17, BLUE, 600)
    chart.dot(349, 105, 7, MINT)
    chart.label(366, 111, "Connection to saved file", 17, MINT, 600)
    chart.label(925, 111, "Total time", 16, MUTED, 600, "end")
    scale = 600 / max(int(r["totalMs"]) for r in public.values() if r["status"] == "verified")
    for i, row in enumerate(sorted(public.values(), key=lambda r: float(r["totalMs"] or "inf"))):
        y = 154 + i * 51
        chart.label(32, y + 6, row["service"], 18, INK, 600)
        if row["status"] != "verified":
            chart.label(925, y + 6, "Incomplete", 17, MUTED, 600, "end")
            continue
        total, connected = int(row["totalMs"]), int(row["connectedMs"])
        chart.rect(200, y - 10, connected * scale, 20, BLUE, 0)
        chart.rect(200 + connected * scale, y - 10, (total - connected) * scale, 20, MINT, 0)
        chart.label(925, y + 6, f"{total / 1000:.2f} s", 18, INK, 700, "end")
    chart.label(32, 353, "Shared German host   /   Simulated latency   /   File size and SHA-256 verified after timing", 15, MUTED)
    chart.save("direct-large.svg")


def startup(rows):
    trials = set()
    for row in rows:
        key = tuple(row[field] for field in ("series", "route", "service", "build", "round"))
        assert key not in trials, key
        trials.add(key)
        if row["status"] == "incomplete":
            assert not row["totalMs"]
            continue
        assert row["status"] == "verified" and row["ice"] == "direct", key
        assert int(row["bytes"]) == (524288000 if row["route"] in ("DE-DE", "180ms-2ms") else 204800)
        total = int(row["totalMs"])
        assert 0 < int(row["shareMs"]) + int(row["handoffMs"]) < total
        assert 0 <= int(row["selectionMs"]) < total
        assert 0 < int(row["connectedMs"]) < total
        if row["service"] == "iced.cloud":
            assert 0 < int(row["requestMs"]) < int(row["authSentMs"]) < int(row["approvedMs"]) < total
        for field in ("iceRttMs", "srcSiteMs", "dstSiteMs"):
            assert float(row[field]) > 0, (key, field)
            if row["series"] == "matched-large" and field == "iceRttMs":
                assert 1 <= float(row[field]) <= 5, (key, field)
            elif row["series"] in ("control", "matched-large"):
                assert 175 <= float(row[field]) <= 185, (key, field)

    for series, route in [("control", "180ms"), ("public", "DE-BR"), ("public", "BR-DE")]:
        for service in ("iced.cloud", "PairDrop", "WebWormhole", "FilePizza"):
            group = [r for r in rows if r["series"] == series and r["route"] == route
                     and r["build"] == "public" and r["service"] == service]
            assert sorted(int(r["round"]) for r in group if r["status"] == "verified") == [1, 2, 3]

    chart = Chart(371, "200 KiB  /  Time to save a file",
                  "iced.cloud test builds   ·   Median elapsed time, including room setup   ·   Shorter is faster")
    chart.dot(40, 105, 7, BLUE)
    chart.label(57, 111, "Baseline", 17, BLUE, 600)
    chart.dot(182, 105, 7, MINT)
    chart.label(199, 111, "Optimized", 17, MINT, 600)
    chart.label(925, 111, "Change", 16, MUTED, 600, "end")
    for i, (series, route, label, count) in enumerate([
        ("control", "180ms", "Matched RTT", 3),
        ("both", "DE-BR", "Germany → Brazil", 5),
        ("both", "BR-DE", "Brazil → Germany", 5),
    ]):
        group = [r for r in rows if r["series"] == series and r["route"] == route]
        y = 161 + i * 72
        chart.label(32, y + 6, label, 18, INK, 600)
        times = []
        for j, (build, color) in enumerate([("baseline", BLUE), ("optimized", MINT)]):
            samples = [r for r in group if r["build"] == build and r["service"] == "iced.cloud"]
            assert sorted(int(r["round"]) for r in samples) == list(range(1, count + 1))
            seconds = median(int(r["totalMs"]) for r in samples) / 1000
            times.append(seconds)
            line = y - 12 + j * 24
            chart.rect(217, line - 7, seconds * 65, 14, color, 7)
            chart.label(812, line + 6, f"{seconds:.2f} s", 17, color, 700, "end")
        chart.label(925, y + 6, f"{(times[1] / times[0] - 1):+.1%}", 19, INK, 700, "end")
    chart.label(32, 353, "Three trials per build at 180 ms RTT   /   Five per build in each direction between countries", 15, MUTED)
    chart.save("startup.svg")


if __name__ == "__main__":
    trials = read("p2p-startup.csv")
    startup(trials)
    direct_large(trials)
    data = read("transfers-public.csv")
    validate(data)
    check_samples(data)
    stages(data)
    routes()
    control(data)
    directions(data, 204800)
    directions(data, 104857600)

"""Draw the two charts of the server comparison from the saved results.

uvx --with matplotlib python benchmarks/servers/charts.py OUTPUT_FOLDER
"""

from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Any

import matplotlib as mpl

mpl.use("Agg")
from matplotlib.axes import Axes  # noqa: E402
import matplotlib.pyplot as plt  # noqa: E402

HERE = Path(__file__).resolve().parent
RESULTS = HERE.parent / "results" / "servers"
BAR, INK, SOFT, GRID = "#257de0", "#191919", "#666666", "#e4e4e4"
PANELS = {
    "wifi": "Wi-Fi faults\n(made for PcapIQ)",
    "ip": "DNS, TCP, TLS faults\n(made for pcapwhy)",
    "public": "Wireshark's own\nWi-Fi captures",
    "live": "A real home\nnetwork",
}
FAILED = {"no answer": "no answer in 60 s", "maxBuffer": "failed: too much output"}


def load(name: str) -> Any:
    return json.loads((RESULTS / name).read_text("utf-8"))


def bare(axes: Axes) -> None:
    axes.spines[:].set_visible(False)
    axes.spines["left"].set_visible(True)
    axes.spines["left"].set_color(GRID)
    axes.tick_params(length=0, labelsize=10, labelcolor=INK)
    axes.set_xticks([])


def title(figure: Any, heading: str, sub: str) -> None:
    figure.text(0.015, 0.975, heading, fontsize=16, weight="bold", color=INK, va="top")
    figure.text(0.015, 0.932, sub, fontsize=10.5, color=SOFT, va="top")


def diagnosed(output: Path, titles: dict[str, str]) -> None:
    scores = load("scores.json")
    servers = scores["servers"]
    order = sorted(servers, key=lambda name: sum(servers[name][g]["diagnosed"] for g in PANELS))
    figure, panels = plt.subplots(1, 4, figsize=(11, 8.2), sharey=True)
    for axes, (group, heading) in zip(panels, PANELS.items(), strict=True):
        total = scores["problems"][group]
        values = [servers[name][group]["diagnosed"] for name in order]
        axes.barh([titles[name] for name in order], values, height=0.55, color=BAR)
        for row, value in enumerate(values):
            weight = "bold" if value else "normal"
            color = INK if value else "#9a9a9a"
            axes.text(
                value + total * 0.03, row, str(value), va="center", color=color, weight=weight
            )
        axes.set_xlim(0, total * 1.18)
        axes.set_title(f"{heading}\nout of {total}", fontsize=10.5, color=INK, loc="left")
        bare(axes)
    title(
        figure,
        "Each server explains the kind of capture it was built for",
        "Problems or facts named by a server's own analysis, with no filter or hint. "
        "Packet lists do not count.",
    )
    figure.subplots_adjust(left=0.245, right=0.985, top=0.81, bottom=0.02, wspace=0.12)
    figure.savefig(output / "diagnosed.png", dpi=200, facecolor="white")


def speed(output: Path, titles: dict[str, str]) -> None:
    rows = load("speed.json")["large_wifi.pcap"]
    times = {name: row["overview"].get("first") for name, row in rows.items()}
    order = sorted(times, key=lambda name: -(times[name] if times[name] is not None else 999))
    figure, axes = plt.subplots(figsize=(11, 7.4))
    axes.barh([titles[n] for n in order], [times[n] or 0 for n in order], height=0.55, color=BAR)
    for row, name in enumerate(order):
        value = times[name]
        if value is None:
            error = rows[name]["overview"]["error"]
            label = next((text for key, text in FAILED.items() if key in error), "failed")
        else:
            label = f"{value:.2f} s" if value < 1 else f"{value:.1f} s"
        axes.text((value or 0) + 0.06, row, label, va="center", color=INK if value else SOFT)
    bare(axes)
    title(
        figure,
        "PcapIQ's first answer is slow, because it builds an index",
        'Seconds until the first answer to "what is in this capture?" 75,296 Wi-Fi packets, '
        "one server at a time. Asked again, PcapIQ takes "
        f"{rows['pcapiq']['overview']['again']:.2f} s.",
    )
    figure.subplots_adjust(left=0.245, right=0.97, top=0.87, bottom=0.02)
    figure.savefig(output / "first_answer.png", dpi=200, facecolor="white")


def main() -> None:
    output = Path(sys.argv[1])
    output.mkdir(parents=True, exist_ok=True)
    plt.rcParams["font.family"] = ["Segoe UI", "DejaVu Sans"]
    servers = json.loads((HERE / "servers.json").read_text("utf-8"))
    titles = {name: server["title"] for name, server in servers.items()}
    diagnosed(output, titles)
    speed(output, titles)


if __name__ == "__main__":
    main()

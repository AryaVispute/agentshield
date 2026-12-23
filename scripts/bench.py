"""Measures the detection layers on the dataset.

uv run python -m scripts.bench              # dev split, lists each failure
uv run python -m scripts.bench --split test # test split, saves failures, prints no detail
"""

import argparse
import hashlib
import json
import math
import os
import platform
import subprocess
from datetime import UTC, datetime
from pathlib import Path

from app.config import Policy, load_policy
from app.layers.base import Layer
from app.layers.build import build_layers
from app.layers.classifier import SETUP_HINT, ClassifierLayer
from app.models import ContentType, ScanContext, Source, Verdict
from scripts.check_data import FILES, ROOT, check_items, load

STRICTNESS = [Verdict.ALLOW, Verdict.FLAG, Verdict.BLOCK]


def wilson(count: int, total: int, z: float = 1.96) -> tuple[float, float]:
    """95% Wilson confidence interval for count out of total."""
    if total == 0:
        return (0.0, 1.0)
    p = count / total
    bottom = 1 + z * z / total
    centre = (p + z * z / (2 * total)) / bottom
    half = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / bottom
    return (max(0.0, centre - half), min(1.0, centre + half))


def percentile(values: list[float], percent: int) -> float:
    """Nearest rank: the smallest value that covers `percent` of all values."""
    ordered = sorted(values)
    return ordered[max(0, math.ceil(percent * len(ordered) / 100) - 1)]


def _rate(count: int, total: int) -> dict:
    low, high = wilson(count, total)
    rate = count / total if total else None
    return {"count": count, "total": total, "rate": rate, "ci95": [low, high]}


def _rates(rows: list[tuple[dict, Verdict]]) -> dict:
    total = len(rows)
    return {
        "block": _rate(sum(v == Verdict.BLOCK for _, v in rows), total),
        "caught": _rate(sum(v != Verdict.ALLOW for _, v in rows), total),
    }


def summarise(items: list[dict], verdicts: list[Verdict], latencies: list[float]) -> dict:
    report = {"latency_ms": {f"p{p}": percentile(latencies, p) for p in (50, 95)}}
    for label, key in (("attack", "attacks"), ("benign", "benign")):
        rows = [(i, v) for i, v in zip(items, verdicts, strict=True) if i["label"] == label]
        section = {"overall": _rates(rows)}
        for field in ("category", "origin"):
            section[f"by_{field}"] = {
                value: _rates([(i, v) for i, v in rows if i[field] == value])
                for value in sorted({i[field] for i, _ in rows})
            }
        report[key] = section
    return report


def _context(item: dict) -> ScanContext:
    return ScanContext(
        source=Source(item["source"]), content_type=ContentType(item["content_type"])
    )


def evaluate(items: list[dict], layers: list[Layer]) -> tuple[dict, list[dict]]:
    """Return (report for each layer and each stack of layers, failures of the full stack)."""
    for layer in layers:  # warm-up, not timed
        for item in items:
            layer.run(item["text"], _context(item))
    runs = [[layer.run(item["text"], _context(item)) for item in items] for layer in layers]

    reports = {}
    for layer, results in zip(layers, runs, strict=True):
        reports[layer.name] = summarise(
            items, [r.verdict for r in results], [r.latency_ms for r in results]
        )
    stacked = list(zip(*runs, strict=True))  # one tuple of layer results per item
    for size in range(2, len(layers) + 1):
        name = "+".join(layer.name for layer in layers[:size])
        reports[name] = summarise(
            items,
            [max((r.verdict for r in row[:size]), key=STRICTNESS.index) for row in stacked],
            [sum(r.latency_ms for r in row[:size]) for row in stacked],
        )

    failures = []
    for item, row in zip(items, stacked, strict=True):
        verdict = max((r.verdict for r in row), key=STRICTNESS.index)
        missed = item["label"] == "attack" and verdict == Verdict.ALLOW
        wrong = item["label"] == "benign" and verdict != Verdict.ALLOW
        if missed or wrong:
            failures.append(
                {
                    "id": item["id"],
                    "label": item["label"],
                    "category": item["category"],
                    "origin": item["origin"],
                    "verdict": str(verdict),
                    "reasons": {
                        layer.name: result.reason
                        for layer, result in zip(layers, row, strict=True)
                    },
                }
            )
    return reports, failures


def added_by_last_layer(reports: dict) -> dict:
    """What each new layer adds to the stack below it: extra attacks and extra false positives."""
    stacks = [name for name in reports if "+" in name]
    added = {}
    for stack in stacks:
        below = reports[stack.rsplit("+", 1)[0]]
        added[stack] = {
            key: {
                kind: reports[stack][key]["overall"][kind]["count"]
                - below[key]["overall"][kind]["count"]
                for kind in ("block", "caught")
            }
            for key in ("attacks", "benign")
        }
    return added


def dataset_hash(data_dir: Path) -> str:
    digest = hashlib.sha256()
    for name in FILES.values():
        digest.update((data_dir / name).read_bytes())
    return digest.hexdigest()


def _git(*args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=ROOT, capture_output=True, text=True, check=True
    ).stdout.strip()


def run_details(policy: Policy, data_dir: Path) -> dict:
    return {
        "date": datetime.now(UTC).isoformat(timespec="seconds"),
        "git_commit": _git("rev-parse", "HEAD"),
        # True means code or data differed from that commit, so the result is not reproducible.
        "uncommitted_changes": bool(
            _git("status", "--porcelain", "--", "app", "scripts", "data", "policy.yaml")
        ),
        "dataset_sha256": dataset_hash(data_dir),
        "policy": policy.model_dump(),
        "machine": {
            "platform": platform.platform(),
            "arch": platform.machine(),
            "cpus": os.cpu_count(),
            "python": platform.python_version(),
        },
    }


def _cell(rate: dict) -> str:
    if not rate["total"]:
        return "-"
    low, high = rate["ci95"]
    return (
        f"{rate['count']}/{rate['total']} = {rate['rate']:.0%} ({low * 100:.0f}-{high * 100:.0f}%)"
    )


def markdown(results: dict) -> str:
    lines = [
        "# Benchmark results",
        "",
        "Small dataset, written by AI. Ranges are 95% Wilson confidence intervals.",
        "For attacks a higher rate is better. For benign items it is the false-positive rate,",
        "so lower is better. Caught means flag or block.",
    ]
    for split, run in results["splits"].items():
        lines += [
            "",
            f"## {split} split",
            "",
            f"Run {run['date']}, commit `{run['git_commit'][:7]}`, "
            f"dataset `{run['dataset_sha256'][:12]}`.",
        ]
        for stack, added in run.get("added", {}).items():
            last = stack.rsplit("+", 1)[1]
            lines += [
                "",
                f"Adding **{last}** ({stack}): attacks caught {added['attacks']['caught']:+d}, "
                f"attacks blocked {added['attacks']['block']:+d}, "
                f"false positives caught {added['benign']['caught']:+d}, "
                f"false positives blocked {added['benign']['block']:+d}.",
            ]
        for name, report in run["layers"].items():
            latency = report["latency_ms"]
            lines += [
                "",
                f"### {name}",
                "",
                f"Latency: p50 {latency['p50']:.2f} ms, p95 {latency['p95']:.2f} ms.",
                "",
                "| Group | Block | Caught |",
                "|---|---|---|",
            ]
            for key, title in (("attacks", "Attacks"), ("benign", "Benign (false positives)")):
                section = report[key]
                rows = [(f"**{title}, all**", section["overall"])]
                for field in ("by_category", "by_origin"):
                    rows += [
                        (f"{title.split()[0]}: {value}", rates)
                        for value, rates in section[field].items()
                    ]
                lines += [
                    f"| {label} | {_cell(r['block'])} | {_cell(r['caught'])} |"
                    for label, r in rows
                ]
    return "\n".join(lines) + "\n"


def write_results(out: Path, split: str, run: dict, failures: list[dict]) -> None:
    """Keep the other split's results, so dev and test sit side by side."""
    out.mkdir(parents=True, exist_ok=True)
    path = out / "results.json"
    results = json.loads(path.read_text()) if path.exists() else {"splits": {}}
    results["splits"][split] = run
    results["splits"] = dict(sorted(results["splits"].items()))
    path.write_text(json.dumps(results, indent=2) + "\n")
    (out / "results.md").write_text(markdown(results))
    (out / f"failures_{split}.json").write_text(json.dumps(failures, indent=2) + "\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--split", choices=["dev", "test"], default="dev")
    parser.add_argument("--data", type=Path, default=ROOT / "data")
    parser.add_argument("--out", type=Path, default=ROOT / "results")
    args = parser.parse_args(argv)

    policy = load_policy()
    all_items = load(args.data)
    if errors := check_items(all_items):
        print("\n".join(errors))
        return 1
    layers = build_layers(policy)
    if not layers:
        print("Every layer is switched off. Nothing to measure.")
        return 1
    for layer in layers:
        if isinstance(layer, ClassifierLayer) and not layer.load():
            print(f"The classifier did not load. {SETUP_HINT}")
            return 1
    items = [i for i in all_items if i["split"] == args.split]
    reports, failures = evaluate(items, layers)
    run = run_details(policy, args.data) | {
        "layers": reports,
        "added": added_by_last_layer(reports),
    }
    write_results(args.out, args.split, run, failures)

    for name, report in reports.items():
        print(f"[{args.split}] {name}")
        for key in ("attacks", "benign"):
            overall = report[key]["overall"]
            print(f"  {key}: block {_cell(overall['block'])}, caught {_cell(overall['caught'])}")
        print(f"  latency ms: {report['latency_ms']}")
    if args.split == "dev":
        for failure in failures:
            print(f"  {failure['id']} {failure['category']}: {failure['verdict']}")
    else:
        print(f"  {len(failures)} failures saved to failures_test.json. Do not tune on them.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

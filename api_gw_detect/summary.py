"""Markdown coverage summary for the detection catalog."""

from __future__ import annotations

from pathlib import Path

import yaml

SEVERITY_ORDER = ["critical", "high", "medium", "low"]


def load_catalog(root: Path) -> list[dict]:
    entries: list[dict] = []
    for path in sorted((root / "catalog" / "detections").glob("*.yaml")):
        with path.open("r", encoding="utf-8") as handle:
            data = yaml.safe_load(handle) or {}
        for entry in data.get("detections", []):
            item = dict(entry)
            item["_file"] = path.name
            entries.append(item)
    return entries


def build_summary(root: Path) -> str:
    entries = load_catalog(root)
    domains: dict[str, list[dict]] = {}
    for entry in entries:
        domains.setdefault(str(entry.get("domain")), []).append(entry)

    lines = ["# Detection Coverage Summary", ""]
    lines.append(f"Detections: {len(entries)}")
    linked = sum(1 for e in entries if e.get("sigma_rule"))
    lines.append(f"Detections linked to a Sigma rule: {linked}")
    lines.append("")
    lines.append("## By domain and severity")
    lines.append("")
    header = "| Domain | " + " | ".join(s.capitalize() for s in SEVERITY_ORDER) + " | Sigma | Total |"
    lines.append(header)
    lines.append("| --- |" + " ---: |" * (len(SEVERITY_ORDER) + 2))
    totals = {s: 0 for s in SEVERITY_ORDER}
    total_sigma = 0
    for domain in sorted(domains):
        items = domains[domain]
        counts = {s: sum(1 for e in items if e.get("severity") == s) for s in SEVERITY_ORDER}
        sigma = sum(1 for e in items if e.get("sigma_rule"))
        for s in SEVERITY_ORDER:
            totals[s] += counts[s]
        total_sigma += sigma
        row = f"| {domain} | " + " | ".join(str(counts[s]) for s in SEVERITY_ORDER)
        lines.append(row + f" | {sigma} | {len(items)} |")
    row = "| **Total** | " + " | ".join(str(totals[s]) for s in SEVERITY_ORDER)
    lines.append(row + f" | {total_sigma} | {len(entries)} |")
    lines.append("")
    lines.append("## By OWASP API Security category")
    lines.append("")
    lines.append("| Category | Detections |")
    lines.append("| --- | ---: |")
    categories: dict[str, int] = {}
    for entry in entries:
        cat = str(entry.get("owasp_api"))
        categories[cat] = categories.get(cat, 0) + 1
    for cat in sorted(categories):
        lines.append(f"| {cat} | {categories[cat]} |")
    lines.append("")
    return "\n".join(lines)

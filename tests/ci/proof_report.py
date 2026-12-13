"""Report GNATprove statistics once per grouped shard, excluding its warmup calls."""
import argparse
import json
from pathlib import Path
import re

COLUMNS = ("Total", "Flow", "Provers", "Justified", "Unproved")


def parse(text):
    rows = {}
    summary = text.split("SPARK Analysis results", 1)[-1]
    for line in summary.splitlines():
        line = re.sub(r"\([^()]*\)", "", line)
        m = re.fullmatch(r"(.+?)\s{2,}((?:\d+|\.)(?:\s+(?:\d+|\.)){4})\s*", line)
        if m:
            name, cells = m.groups()
            values = [0 if x == "." else int(x) for x in cells.split()]
            if name in rows or values[0] != sum(values[1:]):
                raise ValueError(f"Invalid category {name}")
            rows[name] = values
            if name == "Total":
                break
    total = rows.pop("Total")
    if total != [sum(column) for column in zip(*rows.values())] or any(total[-2:]):
        raise ValueError("Incomplete or non-clean proof summary")
    if not {"Run-time Checks", "Non-Aliasing", "Functional Contracts"} <= rows.keys():
        raise ValueError("Missing proof categories")
    return rows, int(re.search(r"Analyzed (\d+) units?\b", summary).group(1))


def boundary():
    result = {}
    for p in sorted(Path("src").rglob("*.ad[bs]")):
        source = re.sub(r"--[^\n]*", "", p.read_text())
        off = bool(re.search(r"pragma\s+SPARK_Mode\s*\(Off\)", source, re.I))
        imports = re.findall(r'External_Name\s*=>\s*"([^"]+)"', source, re.I)
        if off or imports:
            result[str(p)] = dict(spark_off=off, symbols=sorted(set(imports)),
                                  lemmas=re.findall(r"procedure\s+(Lemma_\w+)", source, re.I))
    return result


def aggregate(shards):
    units = [u for shard in shards for u in shard["units"]]
    sources = {p.stem for p in Path("src").rglob("*.ad[bs]")}
    if len(units) != len(sources) or {Path(u).stem for u in units} != sources:
        raise ValueError("Missing or overlapping shard units")
    totals = {}
    for shard in shards:
        for name, counts in shard["rows"].items():
            prior = totals.setdefault(name, [0] * len(COLUMNS))
            totals[name] = [a + b for a, b in zip(prior, counts)]
    totals["Total"] = [sum(column) for column in zip(*totals.values())]
    return dict(columns=COLUMNS, units=len(units), counts=totals, shards=shards, boundary=boundary())


def render(report):
    print(f"## GNATprove results for {report['units']} requested units\n")
    print("| Category | " + " | ".join(COLUMNS) + " |\n|---|---:|---:|---:|---:|---:|")
    for name, counts in report["counts"].items():
        print("|", name, "|", " | ".join(map(str, counts)), "|")
    print("\n| Shard | Unit loop (s) | Grouped rerun (s) |\n|---|---:|---:|")
    for s in sorted(report["shards"], key=lambda shard: shard["name"]):
        print(f"| {s['name']} | {s['loop_s']} | {s['rerun_s']} |")
    print("\nBoth phases may reuse cached results. Only grouped runs contribute checks.")
    print("\n### Trusted code and assumptions\n")
    skipped = sum(len(shard["skipped"]) for shard in report["shards"])
    print(f"GNATprove reported {skipped} skipped entries. See `verification.json` for details.\n")
    print("Counts cover generated obligations. Contract completeness, C, OpenSSL, the OS and")
    print("subprojects excluded by `--no-subprojects` require separate assurance. Source inventory\n")
    for path, b in report["boundary"].items():
        print(f"- `{path}` • SPARK off present = {b['spark_off']}, "
              f"{len(b['symbols'])} external names, {len(b['lemmas'])} lemma bodies")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--shard", nargs=4, metavar=("NAME", "UNITS", "LOOP_SECONDS", "RERUN_SECONDS"))
    parser.add_argument("--input", type=Path, default=Path("obj/gnatprove/gnatprove.out"))
    args = parser.parse_args()
    if args.shard:
        name, requested, loop, rerun = args.shard
        raw = args.input.read_text()
        rows, n = parse(raw)
        if n != len(requested.split()):
            raise ValueError("Unexpected unit count")
        data = dict(name=name, units=requested.split(), rows=rows, loop_s=int(loop), rerun_s=int(rerun))
        data["skipped"] = [s.strip() for s in raw.splitlines() if "skipped;" in s]
        Path(f"proof-{name}.json").write_text(json.dumps(data, indent=2))
    else:
        report = aggregate([json.loads(p.read_text()) for p in sorted(Path("proofs").glob("proof-*.json"))])
        Path("verification.json").write_text(json.dumps(report, indent=2))
        render(report)

"""Command line interface."""
from __future__ import annotations

import argparse
import csv
import json
import sys
import time
from collections import Counter
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from .scanner import PortResult, is_local_target, parse_ports, resolve, scan


def write_report(path: Path, target: str, address: str, results: list[PortResult]) -> None:
    """Write JSON, or CSV when the file name ends in .csv."""
    rows = [asdict(result) for result in results]
    if path.suffix.lower() == ".csv":
        with path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, ["port", "state", "service", "banner"])
            writer.writeheader()
            for row in rows:
                # A leading quote stops spreadsheets from running a banner as a formula.
                if row["banner"][:1] in ("=", "+", "-", "@"):
                    row["banner"] = "'" + row["banner"]
                writer.writerow(row)
        return
    report = {
        "target": target,
        "address": address,
        "finished": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "results": rows,
    }
    path.write_text(json.dumps(report, indent=2), encoding="utf-8")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="portscan", description="TCP port scanner for authorized testing")
    parser.add_argument("target", help="host name or IP address")
    parser.add_argument("-p", "--ports", default="1-1024", help="for example 22,80,8000-8010 (default 1-1024)")
    parser.add_argument("-t", "--timeout", type=float, default=1.0, help="seconds per connection (default 1)")
    parser.add_argument("-w", "--workers", type=int, default=100, help="parallel connections, 1-500 (default 100)")
    parser.add_argument("-b", "--banner", action="store_true", help="read service banners")
    parser.add_argument("-o", "--output", type=Path, help="write a .json or .csv report")
    parser.add_argument(
        "--authorized", action="store_true", help="confirm you have permission to scan a public address"
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.timeout <= 0:
        parser.error("--timeout must be greater than 0")
    if not 1 <= args.workers <= 500:
        parser.error("--workers must be between 1 and 500")
    try:
        ports = parse_ports(args.ports)
        address = resolve(args.target)
    except ValueError as exc:
        parser.error(str(exc))
    if not is_local_target(address) and not args.authorized:
        parser.error(f"{address} is a public address. Scan it only with written permission, then add --authorized")

    print(f"Scanning {args.target} ({address}), {len(ports)} port(s)")
    start = time.perf_counter()
    results = scan(address, ports, args.timeout, args.workers, args.banner)
    open_ports = [result for result in results if result.state == "open"]
    if open_ports:
        print(f"\n{'PORT':<8}{'SERVICE':<14}BANNER")
    for result in open_ports:
        print(f"{result.port:<8}{result.service:<14}{result.banner}")
    counts = Counter(result.state for result in results)
    summary = ", ".join(f"{count} {state}" for state, count in sorted(counts.items()))
    print(f"\n{summary} in {time.perf_counter() - start:.2f}s")
    if args.output:
        try:
            write_report(args.output, args.target, address, results)
        except OSError as exc:
            print(f"Could not write the report: {exc}", file=sys.stderr)
            return 1
        print(f"Report saved to {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

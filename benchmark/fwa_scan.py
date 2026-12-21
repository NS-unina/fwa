#!/usr/bin/env python3
"""Run fwa for the records of a scan input (manifest.json written by wbe).

For each record the driver runs fwa's pipeline through its command line (fwa_record_scan): the baseline,
then each target fuzzed alone with the payloads of the record's classes (fwa_payloads), out-of-band ones
through an interactsh-client (fwa_oast). It writes one JSON result per record, run.json and
detections.jsonl to the output folder.
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from importlib.metadata import version
from pathlib import Path
from typing import Any

from fwa.utils.helper import fwa_default_analyzers_path

from fwa_cli import LOCATION_OPTIONS, FwaError
from fwa_oast import INTERACTSH_CLIENT_POLL_SECONDS, OAST_PLACEHOLDER, OastSettings
from fwa_payloads import get_payloads_of_types, load_classes
from fwa_record_scan import FuzzOptions, scan_record

# Per-record cost counters summed in run.json.
COST_COUNTS = ("payloads_sent", "http_requests")
# One line per detection: request_id, parameter, location, vulnerability, request_index, seconds, note.
DETECTIONS_FILE = "detections.jsonl"


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def parse_arguments(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--manifest", type=Path, required=True, help="manifest.json written by wbe")
    parser.add_argument("--output", type=Path, required=True, help="folder for one JSON result per record, run.json "
                                                                   "and detections.jsonl")
    parser.add_argument("--payloads", type=Path, required=True, help="fwa payloads.csv")
    parser.add_argument("--classes", type=Path, required=True, help="classes.json")
    parser.add_argument("--interactsh-server", help="Interactsh server URL of the out-of-band payloads (e.g. http://oast.lab)")
    parser.add_argument("--interactsh-token", help="auth token of a protected Interactsh server")
    parser.add_argument("--upstream-proxy", help="HTTP proxy of the target traffic (e.g. the OYE engine)")
    parser.add_argument("--interactsh-poll-seconds", type=int, default=INTERACTSH_CLIENT_POLL_SECONDS,
                        help=f"interactsh-client polling period (its default {INTERACTSH_CLIENT_POLL_SECONDS})")
    parser.add_argument("--early-stop", action="store_true",
                        help="stop fuzzing a target for a class once fwa's online oracle detects it (fwa fuzz --early-stop)")
    parser.add_argument("--simple-payloads-first", action="store_true",
                        help="send in-band, then time-based, then out-of-band payloads, by Level (fwa fuzz --simple-payloads-first)")
    arguments = parser.parse_args(argv)

    if arguments.interactsh_token and not arguments.interactsh_server:
        parser.error("--interactsh-token requires --interactsh-server")
    return arguments


def use_upstream_proxy(proxy: str) -> None:
    """fwa's recording mitmdump reads its options from ~/.mitmproxy/config.yaml (mitmproxy 9: mode is a list)."""
    mitmproxy_config = Path.home() / ".mitmproxy" / "config.yaml"
    mitmproxy_config.parent.mkdir(parents=True, exist_ok=True)
    mitmproxy_config.write_text(f"mode:\n  - upstream:{proxy}\n", encoding="utf-8")


def check_records(records: list[dict[str, Any]], classes: dict[str, dict[str, Any]], payload_file: Path,
                  oast: OastSettings | None) -> None:
    """Every class has an fwa configuration, every location an fwa option, every out-of-band payload a server."""
    without_configuration = sorted({vulnerability for record in records for vulnerability in record["classes"]}
                                   - set(classes))
    if without_configuration:
        raise FwaError(f"no fwa class configuration for vulnerabilities {without_configuration}")

    unknown_locations = sorted({target["location"] for record in records for target in record["targets"]}
                               - set(LOCATION_OPTIONS))
    if unknown_locations:
        raise FwaError(f"fwa cannot fuzz locations {unknown_locations}")

    out_of_band = sorted({vulnerability for record in records for vulnerability in record["classes"]
                          if any(OAST_PLACEHOLDER in row["Payload"]
                                 for row in get_payloads_of_types(payload_file, classes[vulnerability]["payload_types"]))})
    if out_of_band and oast is None:
        raise FwaError(f"classes {out_of_band} have out-of-band payloads and need --interactsh-server")


def describe_fwa(payload_file: Path, classes: dict[str, dict[str, Any]], oast: OastSettings | None,
                 fuzz_options: FuzzOptions) -> dict[str, Any]:
    """The versions, payloads and options of the run, for run.json."""
    phantomjs = subprocess.run(["phantomjs", "--version"], capture_output=True, text=True, check=True).stdout.strip()
    return {
        "fwa_version": version("fwa"),
        "mitmproxy_version": version("mitmproxy"),
        "phantomjs_version": phantomjs,
        "interactsh_client_version": os.environ.get("INTERACTSH_CLIENT_VERSION"),
        "interactsh_server": oast.server if oast else None,
        "interactsh_poll_seconds": oast.poll_seconds if oast else None,
        "payloads": payload_file.name,
        "payloads_sha256": hashlib.sha256(payload_file.read_bytes()).hexdigest(),
        "early_stop": fuzz_options.early_stop,
        "simple_payloads_first": fuzz_options.simple_payloads_first,
        "analyzers": sorted(path.name for path in Path(fwa_default_analyzers_path()).glob("*.py")),
        "classes": classes,
    }


def print_progress(number: int, total: int, record: dict[str, Any], result: dict[str, Any]) -> None:
    cost = result["cost"]
    targets = " ".join(f"{target['parameter']}@{target['location']}:observations={target['observations']}/{result['payloads']}"
                       f",detected={sorted({detection['vulnerability'] for detection in target['detections']})}"
                       for target in result["targets"])
    print(f"[{number}/{total}] {result['status']} payloads={cost['payloads_sent']} requests={cost['http_requests']} "
          f"time={cost['duration_seconds']:.1f}s {record['policy']} {record['identifier'].split('|')[3]} {targets}",
          flush=True)


def main(argv: list[str] | None = None) -> int:
    arguments = parse_arguments(argv)
    if arguments.upstream_proxy:
        use_upstream_proxy(arguments.upstream_proxy)
    oast = None
    if arguments.interactsh_server:
        oast = OastSettings(arguments.interactsh_server, arguments.interactsh_token, arguments.interactsh_poll_seconds)
    fuzz_options = FuzzOptions(arguments.early_stop, arguments.simple_payloads_first)

    manifest = json.loads(arguments.manifest.read_text(encoding="utf-8"))
    if manifest.get("tool") != "fwa":
        raise FwaError(f"{arguments.manifest} is a manifest for {manifest.get('tool')!r}, not fwa")
    records = [record for record in manifest["records"] if "input" in record]
    unsupported = [record for record in manifest["records"] if "input" not in record]
    classes = load_classes(arguments.classes)
    check_records(records, classes, arguments.payloads, oast)

    started = time.monotonic()
    run = {"started": now(), "tool": "fwa", "manifest": str(arguments.manifest), "strategy": manifest.get("strategy"),
           "logged_in": manifest.get("logged_in", []), **describe_fwa(arguments.payloads, classes, oast, fuzz_options)}
    arguments.output.mkdir(parents=True, exist_ok=True)

    results, detections = [], []
    for number, record in enumerate(records, start=1):
        result = scan_record(record, arguments.manifest.parent, arguments.payloads, classes, arguments.output, oast,
                             fuzz_options)
        result_file = Path(record["input"]).stem + ".json"
        (arguments.output / result_file).write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n",
                                                    encoding="utf-8")

        targets = result["targets"]
        results.append({"result": result_file, "status": result["status"],
                        "detections": sum(len(target["detections"]) for target in targets),
                        "unobserved_payloads": sum(len(target["unobserved_payloads"]) for target in targets),
                        "skipped_payloads": sum(len(target["early_stop"]["skipped_payloads"]) for target in targets
                                                if target["early_stop"]),
                        "cost": result["cost"]})
        detections += result["detections"]
        print_progress(number, len(records), record, result)

    run.update({"finished": now(), "duration_seconds": round(time.monotonic() - started, 3),
                "cost": {key: sum(result["cost"][key] for result in results) for key in COST_COUNTS},
                "results": results, "unsupported": unsupported})
    (arguments.output / "run.json").write_text(json.dumps(run, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (arguments.output / DETECTIONS_FILE).write_text("".join(json.dumps(detection) + "\n" for detection in detections),
                                                    encoding="utf-8")

    not_attacked = sum(result["status"] == "not_attacked" for result in results)
    incomplete = sum(result["unobserved_payloads"] > 0 for result in results)
    print(f"fwa: scanned={len(results) - not_attacked} not_attacked={not_attacked} "
          f"with_unobserved_payloads={incomplete} unsupported={len(unsupported)}")
    return 1 if not_attacked else 0


if __name__ == "__main__":
    sys.exit(main())

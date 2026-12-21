"""Scanning one record with fwa's own pipeline, through its command line.

1. fwa record + fwa replay: the record's request goes through fwa's recording proxy and becomes the
   baseline session, with a real response;
2. for each target, fwa fuzz --param: fuzz only that parameter, with the payloads of the record's classes;
3. fwa analyze and fwa oracle: the observations and the verdict of each class's rule.

With --simple-payloads-first, fwa sends in-band, then time-based, then out-of-band payloads, by Level within
each. With --early-stop, fwa fuzz analyzes each response at once and stops fuzzing a target for a class once
its rule detects it (early_stop.json: the stops and the payloads not sent); every stop must also be a
detection of the offline analyze + oracle.

A target's detections are the verdicts of the classes' rules on that parameter's observations; the evidence
of a detection is the request of its payload. fwa's artifacts of a record are kept in <output>/<stem>/, those
of its i-th target in <output>/<stem>/target-<i>/.
"""

import json
import os
import shutil
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

from fwa.utils import har as fwa_har
from fwa.utils.helper import FWA_PREFIX, fwa_session_path
from fwa.utils.net import wait_for_port

from fwa_cli import LOCATION_OPTIONS, MITM_HOST, MITM_PORT, PROXY_TIMEOUT_SECONDS, FwaError, run_fwa, wait_proxy_stopped
from fwa_oast import INTERACTIONS_ENV, OAST_PLACEHOLDER, OastClient, OastSettings, insert_oast_domains
from fwa_payloads import get_payloads_of_types, read_csv, write_payloads


@dataclass(frozen=True)
class FuzzOptions:
    """The fwa fuzz options that choose the order and the number of payloads sent."""

    early_stop: bool
    simple_payloads_first: bool

    def as_fwa_arguments(self) -> list[str]:
        arguments = []
        if self.early_stop:
            arguments.append("--early-stop")
        if self.simple_payloads_first:
            arguments.append("--simple-payloads-first")
        return arguments


@dataclass(frozen=True)
class RecordScan:
    """What the targets of a record share."""

    stem: str
    payloads: list[dict[str, str]]
    payload_csv: Path
    # The oracle rule of each class of the record: rule -> class.
    class_of_rule: dict[str, str]
    log: Path
    started_epoch: float
    oast: OastSettings | None
    fuzz_options: FuzzOptions


def read_har_entries(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        raise FwaError(f"fwa did not write the session {path}")
    return json.loads(path.read_text(encoding="utf-8"))["log"]["entries"]


def find_payload_requests(fuzz_har: Path, payloads: list[dict[str, str]], name: str, first_request_index: int,
                          started_epoch: float) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]], int]:
    """Find the requests of the payloads fuzzed into parameter name.

    fwa fuzz sends with one thread, so the HAR order is the send order. Returns, by payload value, its
    request_index in the record (first_request_index for the first fuzz request) and the seconds from the
    record's start to its response; the requests and response time of each payload type; and the number
    of requests whose payload fwa does not attribute to name.
    """
    payload_requests: dict[str, dict[str, Any]] = {}
    by_type: dict[str, dict[str, Any]] = {}
    entries = fwa_har.get_fuzz_entries(str(fuzz_har), payloads)

    for position, entry in enumerate(entries):
        payload = entry["payload"]
        if not payload or payload["name"] != name:
            continue
        if payload["value"] in payload_requests:
            raise FwaError(f"{fuzz_har}: payload {payload['value']!r} was sent more than once")

        responded = datetime.fromisoformat(entry["startedDateTime"]).timestamp() + entry["time"] / 1000
        payload_requests[payload["value"]] = {"request_index": first_request_index + position,
                                              "seconds": round(responded - started_epoch, 3)}
        type_counts = by_type.setdefault(payload["type"], {"requests": 0, "response_seconds": 0.0})
        type_counts["requests"] += 1
        type_counts["response_seconds"] += entry["time"] / 1000

    for type_counts in by_type.values():
        type_counts["response_seconds"] = round(type_counts["response_seconds"], 3)
    return payload_requests, dict(sorted(by_type.items())), len(entries) - len(payload_requests)


def read_early_stop(path: Path, name: str) -> dict[str, list[dict[str, Any]]]:
    """The stops and the skipped payloads of parameter name, from fwa's early_stop.json."""
    if not path.is_file():
        raise FwaError(f"fwa fuzz --early-stop did not write {path}")
    report = json.loads(path.read_text(encoding="utf-8"))

    stops = [{"rule": stop["rule"], "payload": stop["payload"], "payload_type": stop["payload_type"]}
             for stop in report["stops"] if stop["parameter"] == name]
    skipped = [{"rule": skip["rule"], "payload": skip["payload"], "payload_type": skip["payload_type"]}
               for skip in report["skipped"] if skip["parameter"] == name]
    return {"stops": stops, "skipped_payloads": skipped}


def get_target_detections(folder: Path, name: str, class_of_rule: dict[str, str],
                          payload_requests: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """The verdicts of the classes' rules on parameter name (vulnerabilities.csv), with their payload's request.
    fwa reports them after the whole fuzzing, when analyze and oracle run."""
    detections = []
    for row in read_csv(folder / "vulnerabilities.csv"):
        if row["vulnerability"] not in class_of_rule or row["fuzzed_param"] != name or row["is_present"] != "True":
            continue
        if row["payload"] not in payload_requests:
            raise FwaError(f"{folder}: detection payload {row['payload']!r} has no request in fuzz.har")
        detections.append({"vulnerability": class_of_rule[row["vulnerability"]], "rule": row["vulnerability"],
                           "payload": row["payload"], "payload_type": row["payload_type"],
                           **payload_requests[row["payload"]]})
    return detections


def check_stops_are_detections(early_stop: dict[str, Any] | None, detections: list[dict[str, Any]], folder: Path,
                               name: str) -> None:
    """The online oracle analyzes the same recorded entries as the offline one: every stop is a detection."""
    if early_stop is None:
        return
    for stop in early_stop["stops"]:
        if not any(detection["rule"] == stop["rule"] and detection["payload"] == stop["payload"]
                   for detection in detections):
            raise FwaError(f"{folder}: fwa fuzz --early-stop stopped {name} for {stop['rule']} at payload "
                           f"{stop['payload']!r}, which fwa oracle does not detect")


def get_unobserved_payloads(payloads: list[dict[str, str]], observations: list[dict[str, str]],
                            early_stop: dict[str, Any] | None) -> list[str]:
    """The payloads sent (not skipped by the early stop) of which fwa recorded no observation."""
    observed = {row["payload"] for row in observations}
    skipped = {skip["payload"] for skip in early_stop["skipped_payloads"]} if early_stop else set()
    # Cookie values are recorded URL-encoded, query and body values decoded.
    return [row["Payload"] for row in payloads
            if row["Payload"] not in observed and quote(row["Payload"]) not in observed and row["Payload"] not in skipped]


def fuzz_target(scan: RecordScan, target: dict[str, Any], folder: Path, first_request_index: int) -> dict[str, Any]:
    """Fuzz one target of the baseline session and read its oracle verdicts in folder."""
    folder.mkdir()
    name = target["fwa_parameter"]  # fwa names a path segment by its index
    payloads, payload_csv = scan.payloads, scan.payload_csv

    oast_client = None
    oast_payload_count = sum(OAST_PLACEHOLDER in row["Payload"] for row in payloads)
    if oast_payload_count:
        if scan.oast is None:
            raise FwaError(f"{scan.stem}: {oast_payload_count} out-of-band payloads need --interactsh-server")
        oast_client = OastClient(scan.oast, oast_payload_count, folder, scan.log)
        payloads = insert_oast_domains(payloads, oast_client.domains)
        payload_csv = folder / "payloads.csv"
        write_payloads(payload_csv, payloads)

    run_fwa(["fuzz", scan.stem, "--payload-file", str(payload_csv), LOCATION_OPTIONS[target["location"]],
             "--param", name, *scan.fuzz_options.as_fwa_arguments()], folder, scan.log)
    wait_proxy_stopped()
    sessions = Path(fwa_session_path())
    fuzz_session = f"{FWA_PREFIX}{scan.stem}"
    fuzz_entries = read_har_entries(sessions / f"{fuzz_session}.har")

    oast_report = None
    environment = None
    if oast_client:
        oast_report = oast_client.finish()
        environment = {**os.environ, INTERACTIONS_ENV: str(oast_client.interactions)}

    # Observations and oracle verdicts, written in folder.
    run_fwa(["analyze", scan.stem, fuzz_session, str(payload_csv)], folder, scan.log, environment)
    run_fwa(["oracle", "observations.csv"], folder, scan.log)
    shutil.move(str(sessions / f"{fuzz_session}.har"), str(folder / "fuzz.har"))

    payload_requests, by_type, unattributed = find_payload_requests(folder / "fuzz.har", payloads, name,
                                                                    first_request_index, scan.started_epoch)
    observations = [row for row in read_csv(folder / "observations.csv") if row["fuzzed_param"] == name]
    early_stop = read_early_stop(folder / "early_stop.json", name) if scan.fuzz_options.early_stop else None
    detections = get_target_detections(folder, name, scan.class_of_rule, payload_requests)
    check_stops_are_detections(early_stop, detections, folder, name)

    return {
        "parameter": target["parameter"],
        "location": target["location"],
        "fuzz_requests": len(fuzz_entries),
        "fuzz_by_payload_type": by_type,
        "unattributed_fuzz_requests": unattributed,
        "observations": len(observations),
        "unobserved_payloads": get_unobserved_payloads(payloads, observations, early_stop),
        # No observation of the parameter: the parameter was not tested.
        "status": "scanned" if observations else "not_attacked",
        "detections": detections,
        # Out-of-band payloads, interactions polled and the wait after the fuzzing.
        "oast": oast_report,
        # With --early-stop: the online detections that stopped a class, and the payloads not sent.
        "early_stop": early_stop,
        "artifacts": f"{scan.stem}/{folder.name}",
    }


def record_baseline(stem: str, request_har: Path, folder: Path, log: Path) -> list[dict[str, Any]]:
    """Replay the record's request through fwa's recording proxy: the baseline session stem, with one entry."""
    sessions = Path(fwa_session_path())
    shutil.copyfile(request_har, sessions / f"{stem}-request.har")

    run_fwa(["record", "*", stem, "--quiet", "--background"], folder, log)
    wait_for_port(MITM_HOST, MITM_PORT, PROXY_TIMEOUT_SECONDS)
    run_fwa(["replay", f"{stem}-request", "--proxy", f"http://{MITM_HOST}:{MITM_PORT}"], folder, log)
    run_fwa(["stop-record"], folder, log)
    wait_proxy_stopped()

    baseline = read_har_entries(sessions / f"{stem}.har")
    if len(baseline) != 1:
        raise FwaError(f"{stem}: the baseline session has {len(baseline)} entries, expected 1")
    return baseline


def get_cost_by_class(targets: list[dict[str, Any]], configurations: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """The fuzz requests, summed response times and early-stop skipped payloads of the payload types of each class."""
    class_of_type = {payload_type: vulnerability for vulnerability, configuration in configurations.items()
                     for payload_type in configuration["payload_types"]}
    cost = {vulnerability: {"payloads_sent": 0, "seconds": 0.0, "skipped_payloads": 0}
            for vulnerability in sorted(configurations)}

    for target in targets:
        for payload_type, counts in target["fuzz_by_payload_type"].items():
            cost[class_of_type[payload_type]]["payloads_sent"] += counts["requests"]
            cost[class_of_type[payload_type]]["seconds"] += counts["response_seconds"]
        if target["early_stop"]:
            for skip in target["early_stop"]["skipped_payloads"]:
                cost[class_of_type[skip["payload_type"]]]["skipped_payloads"] += 1

    for class_cost in cost.values():
        class_cost["seconds"] = round(class_cost["seconds"], 3)
    return cost


def get_record_detections(record: dict[str, Any], targets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The record's detections in the format of detections.jsonl."""
    return [{"request_id": record["request_id"], "parameter": target["parameter"], "location": target["location"],
             "vulnerability": detection["vulnerability"], "request_index": detection["request_index"],
             "seconds": detection["seconds"], "note": None}
            for target in targets for detection in target["detections"]]


def scan_record(record: dict[str, Any], inputs_dir: Path, payload_file: Path, classes: dict[str, dict[str, Any]],
                output_dir: Path, oast: OastSettings | None, fuzz_options: FuzzOptions) -> dict[str, Any]:
    started_epoch = time.time()
    started = time.monotonic()
    stem = Path(record["input"]).stem
    folder = output_dir / stem
    if folder.exists():
        shutil.rmtree(folder)
    folder.mkdir(parents=True)
    log = folder / "fwa.log"
    sessions = Path(fwa_session_path())
    sessions.mkdir(parents=True, exist_ok=True)

    configurations = {vulnerability: classes[vulnerability] for vulnerability in record["classes"]}
    payload_types = sorted({payload_type for configuration in configurations.values()
                            for payload_type in configuration["payload_types"]})
    payloads = get_payloads_of_types(payload_file, payload_types)
    write_payloads(folder / "payloads.csv", payloads)

    baseline = record_baseline(stem, inputs_dir / record["input"], folder, log)

    scan = RecordScan(stem=stem, payloads=payloads, payload_csv=folder / "payloads.csv",
                      class_of_rule={configuration["rule"]: vulnerability
                                     for vulnerability, configuration in configurations.items()},
                      log=log, started_epoch=started_epoch, oast=oast, fuzz_options=fuzz_options)
    # Request 1 is the baseline; the targets are fuzzed one after the other.
    targets = []
    for index, target in enumerate(record["targets"]):
        first_request_index = 1 + len(baseline) + sum(done["fuzz_requests"] for done in targets)
        targets.append(fuzz_target(scan, target, folder / f"target-{index:02d}", first_request_index))

    shutil.move(str(sessions / f"{stem}-request.har"), str(folder / "request.har"))
    shutil.move(str(sessions / f"{stem}.har"), str(folder / "baseline.har"))

    response = baseline[0]["response"]
    fuzz_requests = sum(target["fuzz_requests"] for target in targets)
    return {
        "record": record,
        "classes": configurations,
        "payloads": len(payloads),
        "baseline_response": {"status": response["status"], "size": response["content"]["size"],
                              "time_ms": baseline[0]["time"]},
        # A record with an untested target did not test all its parameters.
        "status": "scanned" if all(target["status"] == "scanned" for target in targets) else "not_attacked",
        # Requests recorded by fwa's proxy (those that got a response): payloads_sent the fuzz requests,
        # http_requests also the baseline; the duration includes analyze and oracle.
        "cost": {"payloads_sent": fuzz_requests, "http_requests": len(baseline) + fuzz_requests,
                 "duration_seconds": round(time.monotonic() - started, 3),
                 "by_class": get_cost_by_class(targets, configurations)},
        "targets": targets,
        "detections": get_record_detections(record, targets),
        "artifacts": stem,
    }

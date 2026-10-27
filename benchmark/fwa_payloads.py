"""The payloads of a record's classes, from payloads.csv and classes.json.

classes.json gives each class the payloads.csv types fuzzed for it and the oracle rule whose verdict counts.
"""

import csv
import json
from pathlib import Path
from typing import Any

from fwa_cli import FwaError


def load_classes(path: Path) -> dict[str, dict[str, Any]]:
    return json.loads(path.read_text(encoding="utf-8"))["classes"]


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as csv_file:
        return list(csv.DictReader(csv_file))


def get_payloads_of_types(payload_file: Path, payload_types: list[str]) -> list[dict[str, str]]:
    """The rows of payloads.csv of the given types; every type must have rows."""
    rows = [{key.strip(): value for key, value in row.items()} for row in read_csv(payload_file)]
    selected = [row for row in rows if row["Type"] in payload_types]

    missing = sorted(set(payload_types) - {row["Type"] for row in selected})
    if missing:
        raise FwaError(f"{payload_file} has no payloads of type {missing}")
    return selected


def write_payloads(path: Path, rows: list[dict[str, str]]) -> None:
    with path.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=["Payload", "Type", "Level"], lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)

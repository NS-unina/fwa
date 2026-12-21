"""Out-of-band payloads: an interactsh-client per target, and one payload domain per payload.

The out-of-band payloads of payloads.csv (types *_OAST) carry a placeholder. Before a target is fuzzed,
each one gets its own Interactsh domain, so an interaction names the request that caused it.
"""

import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fwa_cli import STOP_TIMEOUT_SECONDS, FwaError

OAST_PLACEHOLDER = "{oast}"
# Read by fwa/analyzers/oast_interaction.py: the interactions of the target's payload domains.
INTERACTIONS_ENV = "FWA_OAST_INTERACTIONS"
OAST_START_TIMEOUT_SECONDS = 60
# interactsh-client's own default polling period.
INTERACTSH_CLIENT_POLL_SECONDS = 5


@dataclass(frozen=True)
class OastSettings:
    """The Interactsh server the out-of-band payloads point to."""

    server: str
    token: str | None
    poll_seconds: int


def insert_oast_domains(payloads: list[dict[str, str]], domains: list[str]) -> list[dict[str, str]]:
    """The payloads with each placeholder replaced by its own domain, in order."""
    next_domain = iter(domains)
    result = []
    for row in payloads:
        if OAST_PLACEHOLDER in row["Payload"]:
            row = {**row, "Payload": row["Payload"].replace(OAST_PLACEHOLDER, next(next_domain))}
        result.append(row)
    return result


class OastClient:
    """An interactsh-client for one target: count payload domains, their interactions written in folder.

    The client polls the server every poll_seconds; finish waits two periods after the fuzzing, so an
    interaction made by the last request is polled, then stops the client.
    """

    def __init__(self, settings: OastSettings, count: int, folder: Path, log: Path) -> None:
        self.settings = settings
        self.interactions = folder / "oast-interactions.jsonl"
        self.interactions.touch()
        domains_file = folder / "oast-payloads.txt"

        command = ["interactsh-client", "-s", settings.server, "-n", str(count), "-json", "-o", str(self.interactions),
                   "-ps", "-psf", str(domains_file), "-pi", str(settings.poll_seconds)]
        if settings.token:
            command += ["-t", settings.token]
        with log.open("a", encoding="utf-8") as log_file:
            log_file.write(f"$ {' '.join(command)}\n")
            log_file.flush()
            self.process = subprocess.Popen(command, stdout=log_file, stderr=subprocess.STDOUT)

        self.domains = self.wait_for_domains(domains_file, count, log)

    def wait_for_domains(self, domains_file: Path, count: int, log: Path) -> list[str]:
        """Wait until the client has registered count domains at the server."""
        deadline = time.monotonic() + OAST_START_TIMEOUT_SECONDS
        while not (domains_file.is_file() and len(domains_file.read_text(encoding="utf-8").split()) >= count):
            if self.process.poll() is not None:
                raise FwaError(f"interactsh-client exited with {self.process.returncode} before registering; see {log}")
            if time.monotonic() > deadline:
                self.process.terminate()
                raise FwaError(f"interactsh-client did not register {count} payloads at {self.settings.server} "
                               f"within {OAST_START_TIMEOUT_SECONDS}s; see {log}")
            time.sleep(0.2)
        return domains_file.read_text(encoding="utf-8").split()[:count]

    def finish(self) -> dict[str, Any]:
        wait_seconds = 2 * self.settings.poll_seconds
        time.sleep(wait_seconds)
        self.process.terminate()
        self.process.wait(timeout=STOP_TIMEOUT_SECONDS)

        interactions = [line for line in self.interactions.read_text(encoding="utf-8").splitlines() if line.strip()]
        return {"payloads": len(self.domains), "interactions": len(interactions), "wait_seconds": wait_seconds}

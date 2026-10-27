"""Running fwa's command line, and waiting for its recording proxy (mitmdump) to stop."""

import subprocess
import time
from pathlib import Path

# fwa fuzz option selecting each parameter location.
LOCATION_OPTIONS = {"query": "--querystring", "post": "--body", "cookie": "--cookies", "header": "--headers",
                    "json": "--json", "xml": "--xml", "path": "--path"}
MITM_HOST, MITM_PORT = "127.0.0.1", 8080
PROXY_TIMEOUT_SECONDS = 60
STOP_TIMEOUT_SECONDS = 120


class FwaError(RuntimeError):
    """An fwa step failed or produced an unusable result."""


def run_fwa(arguments: list[str], folder: Path, log: Path, environment: dict[str, str] | None = None) -> None:
    """Run `fwa <arguments>` in folder, appending its output to log; fail with the log's tail if it fails."""
    with log.open("a", encoding="utf-8") as log_file:
        log_file.write(f"$ fwa {' '.join(arguments)}\n")
        log_file.flush()
        completed = subprocess.run(["fwa", *arguments], cwd=folder, stdout=log_file, stderr=subprocess.STDOUT,
                                   env=environment)

    if completed.returncode != 0:
        last_lines = "".join(log.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)[-30:])
        raise FwaError(f"fwa {arguments[0]} exited with {completed.returncode}; last lines of {log}:\n{last_lines}")


def wait_proxy_stopped() -> None:
    """fwa stops its recording proxy without waiting; the session's HAR is written when mitmdump exits."""
    deadline = time.monotonic() + STOP_TIMEOUT_SECONDS
    while subprocess.run(["pgrep", "-f", "mitmdump"], stdout=subprocess.DEVNULL).returncode == 0:
        if time.monotonic() > deadline:
            raise FwaError(f"mitmdump still running {STOP_TIMEOUT_SECONDS}s after fwa stopped it")
        time.sleep(0.2)

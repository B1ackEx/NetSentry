import json
import subprocess  # nosec B404
import threading
from pathlib import Path

ENGINE = Path(__file__).resolve().parents[2] / "cpp-engine/build/netsentry-scan"


SCAN_LOCK = threading.Lock()  # one scan at a time


class EngineError(Exception):
    pass


def run_scan(target, ports, banners=False):
    # An argument list with no shell prevents command injection
    command = [str(ENGINE), "--target", target, "--ports", ports]
    if banners:
        command.append("--banners")
    try:
        with SCAN_LOCK:
            done = subprocess.run(command, capture_output=True, text=True,  # nosec B603
                                  timeout=120)
        if done.returncode:
            raise EngineError(done.stderr.strip() or "Scan engine failed.")
        return json.loads(done.stdout)
    except (OSError, subprocess.TimeoutExpired, ValueError) as error:
        raise EngineError(str(error))

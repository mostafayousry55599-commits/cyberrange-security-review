






from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass, field

from security_agent.schema import Finding


@dataclass
class ScanResult:
    scanner: str
    findings: list[Finding] = field(default_factory=list)
    ran: bool = True
    error: str | None = None  


def tool_available(name: str) -> bool:
    return shutil.which(name) is not None


def run_tool(cmd: list[str], cwd: str, timeout: int = 180) -> tuple[int, str, str]:



    try:
        proc = subprocess.run(
            cmd, cwd=cwd, capture_output=True,
            encoding="utf-8", errors="replace",
            timeout=timeout, check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except FileNotFoundError:
        return 127, "", f"{cmd[0]}: not found"
    except subprocess.TimeoutExpired:
        return 124, "", f"{cmd[0]}: timed out after {timeout}s"

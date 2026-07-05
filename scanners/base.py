"""
Base scanner class
"""
import subprocess
import time
import shlex
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class ScanResult:
    tool: str
    target: str
    command: str
    output: str
    raw_output: str
    duration: float
    success: bool
    error: Optional[str] = None
    parsed_data: dict = field(default_factory=dict)


class BaseScanner:
    def __init__(self, tool_path: str, timeout: int = 600):
        self.tool_path = tool_path
        self.timeout = timeout

    def _run(self, args: str, target: str = "") -> ScanResult:
        cmd = f"{self.tool_path} {args}"
        start = time.time()
        try:
            result = subprocess.run(
                shlex.split(cmd),
                capture_output=True,
                text=True,
                timeout=self.timeout,
            )
            duration = time.time() - start
            output = result.stdout + result.stderr
            return ScanResult(
                tool=self.tool_path,
                target=target,
                command=cmd,
                output=output,
                raw_output=result.stdout,
                duration=duration,
                success=result.returncode == 0,
                error=None if result.returncode == 0 else f"Exit code: {result.returncode}",
            )
        except subprocess.TimeoutExpired:
            return ScanResult(
                tool=self.tool_path,
                target=target,
                command=cmd,
                output="",
                raw_output="",
                duration=time.time() - start,
                success=False,
                error="Scan timed out",
            )
        except FileNotFoundError:
            return ScanResult(
                tool=self.tool_path,
                target=target,
                command=cmd,
                output="",
                raw_output="",
                duration=time.time() - start,
                success=False,
                error=f"Tool not found: {self.tool_path}",
            )
        except Exception as e:
            return ScanResult(
                tool=self.tool_path,
                target=target,
                command=cmd,
                output="",
                raw_output="",
                duration=time.time() - start,
                success=False,
                error=str(e),
            )

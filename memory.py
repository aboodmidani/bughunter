"""
BugHunter Memory - Persistent memory system for the agent
Stores scan results, findings, and learned techniques across sessions
"""
import json
import os
import tempfile
import time
from pathlib import Path
from dataclasses import dataclass, field, asdict
from typing import Optional


MEMORY_DIR = Path.home() / ".config" / "bughunter" / "memory"


@dataclass
class SessionMemory:
    target: str
    timestamp: str
    tools_ran: list[str] = field(default_factory=list)
    findings_summary: dict = field(default_factory=dict)
    waf_detected: str = ""
    waf_evidence: list[str] = field(default_factory=list)
    profile_used: str = "normal"
    scan_count: int = 0
    total_findings: int = 0
    key_findings: list[dict] = field(default_factory=list)
    workflow_results: dict = field(default_factory=dict)
    notes: str = ""


class AgentMemory:
    def __init__(self):
        self.sessions: list[SessionMemory] = []
        self.current_session: Optional[SessionMemory] = None
        self.learned_techniques: dict = {}
        self._load()

    def _load(self):
        MEMORY_DIR.mkdir(parents=True, exist_ok=True)
        sessions_file = MEMORY_DIR / "sessions.json"
        if sessions_file.exists():
            try:
                data = json.loads(sessions_file.read_text())
                sessions = []
                for s in data.get("sessions", []):
                    try:
                        sessions.append(SessionMemory(**s))
                    except (TypeError, KeyError):
                        continue
                self.sessions = sessions
            except (json.JSONDecodeError, OSError):
                self.sessions = []

        techniques_file = MEMORY_DIR / "techniques.json"
        if techniques_file.exists():
            try:
                raw = json.loads(techniques_file.read_text())
                if isinstance(raw, dict):
                    self.learned_techniques = raw
                else:
                    self.learned_techniques = {}
            except (json.JSONDecodeError, OSError):
                self.learned_techniques = {}

    def _atomic_write(self, filepath: Path, data: dict):
        dir_path = filepath.parent
        dir_path.mkdir(parents=True, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(dir=str(dir_path), suffix=".tmp")
        try:
            with os.fdopen(fd, "w") as f:
                json.dump(data, f, indent=2)
            os.replace(tmp_path, filepath)
        except Exception:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise

    def save(self):
        MEMORY_DIR.mkdir(parents=True, exist_ok=True)
        sessions_file = MEMORY_DIR / "sessions.json"
        data = {
            "sessions": [asdict(s) for s in self.sessions[-50:]],
            "last_updated": time.strftime("%Y-%m-%d %H:%M:%S"),
        }
        self._atomic_write(sessions_file, data)

        techniques_file = MEMORY_DIR / "techniques.json"
        self._atomic_write(techniques_file, self.learned_techniques)

    def start_session(self, target: str, profile: str = "normal"):
        self.current_session = SessionMemory(
            target=target,
            timestamp=time.strftime("%Y-%m-%d %H:%M:%S"),
            profile_used=profile,
        )

    def record_tool_run(self, tool_name: str, result_summary: str = ""):
        if self.current_session:
            if tool_name not in self.current_session.tools_ran:
                self.current_session.tools_ran.append(tool_name)
            self.current_session.scan_count += 1

    def record_findings(self, findings: list[dict], total: int):
        if self.current_session:
            self.current_session.total_findings = total
            for f in findings[:20]:
                self.current_session.key_findings.append({
                    "title": f.get("title", ""),
                    "severity": f.get("severity", ""),
                    "target": f.get("target", ""),
                })

    def record_waf(self, waf_name: str, evidence: list[str]):
        if self.current_session:
            self.current_session.waf_detected = waf_name
            self.current_session.waf_evidence = evidence

    def record_workflow(self, workflow_name: str, steps: list[str], summary: str):
        if self.current_session:
            self.current_session.workflow_results[workflow_name] = {
                "steps": steps,
                "summary": summary,
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            }

    def end_session(self):
        if self.current_session:
            self.sessions.append(self.current_session)
            self.current_session = None
            self.save()

    def get_target_history(self, target: str) -> list[SessionMemory]:
        return [s for s in self.sessions if s.target == target]

    def get_last_session(self, target: str = None) -> Optional[SessionMemory]:
        if target:
            sessions = [s for s in self.sessions if s.target == target]
            return sessions[-1] if sessions else None
        return self.sessions[-1] if self.sessions else None

    def get_tools_already_ran(self, target: str = None) -> list[str]:
        if self.current_session:
            return self.current_session.tools_ran
        if target:
            sessions = [s for s in self.sessions if s.target == target]
            if sessions:
                return sessions[-1].tools_ran
        return []

    def get_context_for_llm(self, target: str = None) -> str:
        lines = []

        if self.current_session:
            lines.append(f"=== CURRENT SESSION: {self.current_session.target} ===")
            lines.append(f"Profile: {self.current_session.profile_used}")
            if self.current_session.waf_detected:
                lines.append(f"WAF: {self.current_session.waf_detected}")
            if self.current_session.tools_ran:
                lines.append(f"Tools already ran: {', '.join(self.current_session.tools_ran)}")
            if self.current_session.workflow_results:
                lines.append("Workflow results:")
                for wf_name, wf_data in self.current_session.workflow_results.items():
                    lines.append(f"  - {wf_name}: {wf_data.get('summary', 'N/A')[:200]}")

        history = self.get_target_history(target) if target else []
        if history:
            lines.append(f"\n=== PREVIOUS SESSIONS ({len(history)} total) ===")
            for session in history[-3:]:
                lines.append(f"\nSession: {session.timestamp}")
                lines.append(f"  Tools: {', '.join(session.tools_ran[:10])}")
                lines.append(f"  Findings: {session.total_findings}")
                if session.key_findings:
                    for f in session.key_findings[:5]:
                        lines.append(f"    - [{f['severity']}] {f['title']}: {f['target']}")

        if self.learned_techniques:
            lines.append(f"\n=== LEARNED TECHNIQUES ({len(self.learned_techniques)}) ===")
            for name, tech in list(self.learned_techniques.items())[:10]:
                lines.append(f"  - {name}: {tech.get('success_count', 0)} successes, reliability: {tech.get('reliability', 0):.1%}")

        return "\n".join(lines) if lines else "No memory data available."

    def has_ran_tool(self, tool_name: str, target: str = None) -> bool:
        tools = self.get_tools_already_ran(target)
        return tool_name in tools

    def should_skip_tool(self, tool_name: str, target: str = None) -> bool:
        skip_tools = {"waf_detect", "waf"}
        if tool_name in skip_tools:
            return False  # Always allow WAF detection
        return self.has_ran_tool(tool_name, target)

"""
Reporter Module - Generates reports from findings
"""
import json
import os
import re
import tempfile
from datetime import datetime
from pathlib import Path
from analyzer import Finding, Analyzer
from config import RESULTS_DIR


class Reporter:
    def __init__(self, analyzer: Analyzer, target: str):
        self.analyzer = analyzer
        self.target = re.sub(r'[^a-zA-Z0-9._-]', '_', target)
        self.timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    def _atomic_write(self, filepath: Path, content: str):
        fd, tmp_path = tempfile.mkstemp(dir=str(filepath.parent), suffix=".tmp")
        try:
            with os.fdopen(fd, "w") as f:
                f.write(content)
            os.replace(tmp_path, filepath)
        except Exception:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise

    def save_json(self) -> Path:
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        filename = RESULTS_DIR / f"{self.target}_{self.timestamp}.json"

        report = {
            "target": self.target,
            "timestamp": datetime.now().isoformat(),
            "summary": self.analyzer.get_summary(),
            "findings": [
                {
                    "title": f.title,
                    "severity": f.severity,
                    "score": f.score,
                    "description": f.description,
                    "target": f.target,
                    "evidence": f.evidence,
                    "tool": f.tool,
                    "remediation": f.remediation,
                    "references": f.references,
                    "cve_ids": f.cve_ids,
                    "tags": f.tags,
                }
                for f in self.analyzer.findings
            ],
        }

        self._atomic_write(filename, json.dumps(report, indent=2, ensure_ascii=False))
        return filename

    def save_markdown(self) -> Path:
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        filename = RESULTS_DIR / f"{self.target}_{self.timestamp}.md"

        lines = [
            f"# BugHunter Report: {self.target}",
            f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            "",
            "## Summary",
            "",
        ]

        summary = self.analyzer.get_summary()
        lines.append(f"- **Total Findings:** {summary['total_findings']}")
        for sev, count in summary.get("by_severity", {}).items():
            lines.append(f"- **{sev.upper()}:** {count}")
        lines.append("")

        lines.append("## Findings by Severity\n")

        for severity in ["critical", "high", "medium", "low", "info"]:
            severity_findings = [f for f in self.analyzer.findings if f.severity == severity]
            if not severity_findings:
                continue
            lines.append(f"### {severity.upper()} ({len(severity_findings)})\n")
            for f in severity_findings:
                lines.append(f"#### {f.title}")
                lines.append(f"- **Target:** {f.target}")
                lines.append(f"- **Tool:** {f.tool}")
                lines.append(f"- **Evidence:** {f.evidence}")
                if f.description:
                    lines.append(f"- **Description:** {f.description}")
                if f.cve_ids:
                    lines.append(f"- **CVEs:** {', '.join(f.cve_ids)}")
                if f.references:
                    lines.append(f"- **References:** {', '.join(f.references[:5])}")
                lines.append("")

        self._atomic_write(filename, "\n".join(lines))
        return filename

    def print_summary(self) -> str:
        summary = self.analyzer.get_summary()
        lines = [
            "",
            "=" * 60,
            f"  BugHunter Report: {self.target}",
            "=" * 60,
            f"  Total Findings: {summary['total_findings']}",
        ]

        for sev in ["critical", "high", "medium", "low", "info"]:
            count = summary.get("by_severity", {}).get(sev, 0)
            if count > 0:
                icon = {"critical": "!!!", "high": "!!", "medium": "!", "low": ".", "info": "i"}.get(sev, "?")
                lines.append(f"  [{icon}] {sev.upper()}: {count}")

        lines.append("")
        lines.append("  Top Findings:")
        for i, f in enumerate(summary.get("top_findings", [])[:5], 1):
            lines.append(f"  {i}. [{f['severity'].upper()}] {f['title']}")
            lines.append(f"     Target: {f['target']}")

        lines.append("=" * 60)
        return "\n".join(lines)

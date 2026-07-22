"""
Adaptive Scanner - Self-learning module that tries new strategies and remembers what works
"""
import json
import os
import re
import time
import httpx
import subprocess
import shlex
from pathlib import Path
from dataclasses import dataclass, field


REGISTRY_PATH = Path.home() / ".config" / "bughunter" / "techniques.json"


@dataclass
class Technique:
    name: str
    category: str
    method: str
    payload: str
    success_count: int = 0
    fail_count: int = 0
    last_success: str = ""
    targets: list[str] = field(default_factory=list)
    notes: str = ""

    @property
    def reliability(self) -> float:
        total = self.success_count + self.fail_count
        return self.success_count / total if total > 0 else 0.0


class TechniqueRegistry:
    def __init__(self):
        self.techniques: dict[str, Technique] = {}
        self._load()

    def _load(self):
        if REGISTRY_PATH.exists():
            try:
                data = json.loads(REGISTRY_PATH.read_text())
                for name, tech in data.items():
                    self.techniques[name] = Technique(**tech)
            except Exception:
                pass

    def _save(self):
        REGISTRY_PATH.parent.mkdir(parents=True, exist_ok=True)
        data = {}
        for name, tech in self.techniques.items():
            data[name] = {
                "name": tech.name,
                "category": tech.category,
                "method": tech.method,
                "payload": tech.payload,
                "success_count": tech.success_count,
                "fail_count": tech.fail_count,
                "last_success": tech.last_success,
                "targets": tech.targets,
                "notes": tech.notes,
            }
        REGISTRY_PATH.write_text(json.dumps(data, indent=2))

    def record_success(self, name: str, category: str, method: str, payload: str, target: str, notes: str = ""):
        if name not in self.techniques:
            self.techniques[name] = Technique(
                name=name, category=category, method=method, payload=payload,
            )
        tech = self.techniques[name]
        tech.success_count += 1
        tech.last_success = time.strftime("%Y-%m-%d %H:%M:%S")
        if target not in tech.targets:
            tech.targets.append(target)
        if notes:
            tech.notes = notes
        self._save()

    def record_failure(self, name: str, category: str, method: str, payload: str):
        if name not in self.techniques:
            self.techniques[name] = Technique(
                name=name, category=category, method=method, payload=payload,
            )
        self.techniques[name].fail_count += 1
        self._save()

    def get_best_techniques(self, category: str = None, min_reliability: float = 0.3) -> list[Technique]:
        techs = list(self.techniques.values())
        if category:
            techs = [t for t in techs if t.category == category]
        techs = [t for t in techs if t.reliability >= min_reliability]
        techs.sort(key=lambda t: (t.reliability, t.success_count), reverse=True)
        return techs

    def get_all_categories(self) -> list[str]:
        return list(set(t.category for t in self.techniques.values()))


HEADERS = {
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
}


class AdaptiveScanner:
    def __init__(self, timeout: int = 15):
        self.timeout = timeout
        self.registry = TechniqueRegistry()

    def _curl(self, url: str, method: str = "GET", headers: dict = None, data: str = None) -> tuple[int, str]:
        cmd_parts = ["curl", "-s", "--max-time", str(self.timeout)]
        for k, v in (headers if headers is not None else HEADERS).items():
            cmd_parts.extend(["-H", f"{k}: {v}"])
        if data:
            cmd_parts.extend(["-d", data])
        cmd_parts.extend(["-X", method, "-w", "BH_BUG_HUNTER_STATUS=%{http_code}", url])
        try:
            result = subprocess.run(cmd_parts, capture_output=True, text=True, timeout=self.timeout + 5)
            output = result.stdout
            marker = "BH_BUG_HUNTER_STATUS="
            idx = output.rfind(marker)
            if idx == -1:
                return 0, output
            status_part = output[idx + len(marker):].strip()
            try:
                status = int(status_part.split()[0] if status_part.split() else status_part)
            except ValueError:
                return 0, output
            body = output[:idx].rstrip("\n")
            return status, body
        except Exception:
            return 0, ""

    def try_nuclei_with_bypass(self, target: str, template: str = "", nuclei_path: str = "nuclei") -> dict:
        best_headers = self.registry.get_best_techniques(category="header_bypass", min_reliability=0.5)

        nuclei_base = [nuclei_path, "-u", target, "-silent"]
        if template:
            nuclei_base += ["-t", template]

        try:
            result = subprocess.run(nuclei_base, capture_output=True, text=True, timeout=120)
            if result.returncode == 0 and result.stdout.strip():
                return {"success": True, "output": result.stdout, "bypass": "none"}
        except Exception:
            pass

        if best_headers:
            for tech in best_headers[:3]:
                try:
                    headers = json.loads(tech.payload) if tech.payload.startswith("{") else {}
                    header_args = []
                    for k, v in headers.items():
                        header_args += ["-H", f"{k}: {v}"]
                    if not header_args:
                        header_args = ["-H", tech.payload]
                    cmd_list = nuclei_base + header_args
                    result = subprocess.run(cmd_list, capture_output=True, text=True, timeout=120)
                    if result.returncode == 0 and result.stdout.strip():
                        self.registry.record_success(
                            f"nuclei_bypass_{tech.name}", "nuclei_bypass", "nuclei", tech.payload, target
                        )
                        return {"success": True, "output": result.stdout, "bypass": tech.name}
                except Exception:
                    continue

        return {"success": False, "output": "", "bypass": ""}

    def try_custom_request(self, target: str, path: str = "/") -> dict:
        url = f"https://{target}{path}" if not target.startswith("http") else f"{target}{path}"

        techniques = [
            ("default", HEADERS),
            ("x_forwarded_for", {**HEADERS, "X-Forwarded-For": "127.0.0.1"}),
            ("x_real_ip", {**HEADERS, "X-Real-IP": "1.1.1.1"}),
            ("x_originating", {**HEADERS, "X-Originating-IP": "8.8.8.8"}),
            ("referer_bypass", {**HEADERS, "Referer": "https://google.com"}),
            ("x_forwarded_host", {**HEADERS, "X-Forwarded-Host": "localhost"}),
            ("custom_ua", {**HEADERS, "User-Agent": "python-requests/2.31.0"}),
        ]

        for name, headers in techniques:
            try:
                status, body = self._curl(url, headers=headers)
                if status == 200:
                    self.registry.record_success(
                        f"header_{name}", "header_bypass", "curl",
                        json.dumps(headers), target, f"Status {status}, Length {len(body)}"
                    )
                    return {"success": True, "status": status, "length": len(body), "technique": name}
                elif status == 403:
                    self.registry.record_failure(
                        f"header_{name}", "header_bypass", "curl", json.dumps(headers)
                    )
                elif status > 0:
                    self.registry.record_failure(
                        f"header_{name}", "header_bypass", "curl", json.dumps(headers)
                    )
            except Exception:
                self.registry.record_failure(
                    f"header_{name}", "header_bypass", "curl", json.dumps(headers)
                )

        return {"success": False, "status": 0, "length": 0, "technique": ""}

    def try_path_traversal(self, target: str) -> dict:
        url = f"https://{target}" if not target.startswith("http") else target

        paths = [
            "/robots.txt", "/sitemap.xml", "/.well-known/security.txt",
            "/.env", "/.git/config", "/.htaccess", "/web.config",
            "/backup.zip", "/backup.sql", "/dump.sql", "/db.sql",
            "/admin", "/admin/", "/login", "/wp-admin/",
            "/.DS_Store", "/Thumbs.db", "/config.php.bak",
            "/api/", "/api/v1/", "/graphql", "/swagger/",
            "/debug/", "/console/", "/phpinfo.php",
            "/server-status", "/server-info",
            "/.svn/entries", "/.svn/wc.db",
            "/wp-config.php.bak", "/wp-config.php.old",
            "/.bash_history", "/.ssh/authorized_keys",
            "/actuator", "/actuator/env", "/actuator/health",
        ]

        found = []
        for path in paths:
            try:
                status, body = self._curl(f"{url}{path}")
                if status == 200 and len(body) > 50:
                    found.append({"path": path, "status": status, "length": len(body)})
                    self.registry.record_success(
                        f"path_{path}", "path_discovery", "curl", path, target,
                        f"Status {status}, Length {len(body)}"
                    )
                elif status in (301, 302, 303, 307, 308):
                    found.append({"path": path, "status": status, "length": 0, "redirect": True})
            except Exception:
                pass

        return {"found": found, "total": len(found)}

    def try_subdomain_takeover(self, target: str) -> dict:
        cnames = {
            "amazonaws.com": "AWS S3",
            "herokuapp.com": "Heroku",
            "github.io": "GitHub Pages",
            "gitlab.io": "GitLab Pages",
            "azurewebsites.net": "Azure",
            "cloudapp.azure.com": "Azure",
            "trafficmanager.net": "Azure",
            "blob.core.windows.net": "Azure",
            "googleapis.com": "Google",
            "firebaseapp.com": "Firebase",
            "netlify.app": "Netlify",
            "vercel.app": "Vercel",
            "surge.sh": "Surge",
            "bitbucket.io": "Bitbucket",
            "readme.io": "Readme",
            "ghost.io": "Ghost",
            "shopify.com": "Shopify",
            "squarespace.com": "Squarespace",
            "wordpress.com": "WordPress",
        }

        try:
            result = subprocess.run(["dig", "+short", target], capture_output=True, text=True, timeout=10)
            records = result.stdout.strip().split("\n")

            for record in records:
                matched_cname = None
                matched_provider = None
                for cname, provider in cnames.items():
                    if cname in record:
                        matched_cname = cname
                        matched_provider = provider
                        break

                if matched_cname:
                    candidate_provider = matched_provider
                    fallback_urls = [
                        f"https://{target}",
                        f"http://{target}",
                    ]
                    service_active = False
                    service_status = 0
                    for fb_url in fallback_urls:
                        status, _ = self._curl(fb_url, headers=HEADERS)
                        if status > 0:
                            service_status = status
                            service_active = status < 400
                            if status in (404, 410):
                                service_active = False
                                break
                            elif status in (200, 301, 302):
                                service_active = True
                                break

                    if not service_active and record:
                        return {
                            "vulnerable": True,
                            "provider": candidate_provider,
                            "cname": record,
                            "subdomain": target,
                            "status_code": service_status,
                        }
                    return {
                        "vulnerable": False,
                        "provider": candidate_provider,
                        "cname": record,
                        "subdomain": target,
                        "status_code": service_status,
                        "note": "CNAME points to provider but service still active",
                    }
        except Exception:
            pass

        return {"vulnerable": False, "provider": "", "cname": "", "subdomain": target, "status_code": 0}

    def analyze_and_learn(self, scan_results: list) -> dict:
        learnings = {
            "new_techniques": [],
            "improved_techniques": [],
            "failed_techniques": [],
        }

        for result in scan_results:
            if not result.get("success", False):
                continue

            output = result.get("output", "")
            target = result.get("target", "")
            output_lower = output.lower()

            if "blocked" in output_lower or re.search(r"\b403\b", output):
                continue

            if re.search(r"\bvuln\w*|\bcritical\b|\bexploit\w*", output_lower):
                technique = result.get("technique", "unknown")
                self.registry.record_success(
                    f"learned_{technique}", "learned", "adaptive", output[:200], target,
                    "Discovered through adaptive scanning"
                )
                learnings["new_techniques"].append(technique)

        return learnings

    def get_recommended_strategy(self, target: str, waf_detected: bool = False) -> dict:
        strategy = {
            "target": target,
            "waf_detected": waf_detected,
            "techniques_to_try": [],
            "skip_tools": [],
        }

        if waf_detected:
            best_bypasses = self.registry.get_best_techniques(category="header_bypass", min_reliability=0.5)
            strategy["techniques_to_try"] = [
                {"name": t.name, "payload": t.payload, "reliability": t.reliability}
                for t in best_bypasses[:5]
            ]

        best_paths = self.registry.get_best_techniques(category="path_discovery", min_reliability=0.3)
        strategy["paths_to_check"] = [
            {"path": t.payload, "reliability": t.reliability}
            for t in best_paths[:10]
        ]

        return strategy

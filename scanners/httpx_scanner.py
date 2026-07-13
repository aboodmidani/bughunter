"""
HTTPX Scanner Module - Web probing and technology detection
"""
import json
import os
import shlex
from scanners.base import BaseScanner, ScanResult


class HttpxScanner(BaseScanner):
    def probe(self, target: str, extra_args: str = "") -> ScanResult:
        safe_target = shlex.quote(target)
        args = f"-u {safe_target} -json -silent -status-code -title -tech-detect -follow-redirects {extra_args}"
        result = self._run(args, target=target)
        if result.success:
            result.parsed_data = self._parse_output(result.raw_output)
        return result

    def probe_list(self, targets_file: str, extra_args: str = "") -> ScanResult:
        safe_file = shlex.quote(targets_file)
        args = f"-l {safe_file} -json -silent -status-code -title -tech-detect -follow-redirects {extra_args}"
        result = self._run(args, target=targets_file)
        if result.success:
            result.parsed_data = self._parse_output(result.raw_output)
        return result

    def full_probe(self, target: str) -> ScanResult:
        safe_target = shlex.quote(target)
        args = (f"-u {safe_target} -json -silent -status-code -title -tech-detect "
                f"-follow-redirects -content-length -content-type -web-server "
                f"-cdn -ipv4 -ipv6 -extract-title")
        result = self._run(args, target=target)
        if result.success:
            result.parsed_data = self._parse_output(result.raw_output)
        return result

    def screenshot(self, target: str, output_dir: str = "/tmp/bughunter_screenshots") -> ScanResult:
        safe_dir = os.path.basename(output_dir)
        safe_target = shlex.quote(target)
        args = f"-u {safe_target} -silent -screenshot -o /tmp/{safe_dir}"
        return self._run(args, target=target)

    def _parse_output(self, output: str) -> dict:
        parsed = {
            "alive_hosts": [],
            "technologies": [],
            "status_codes": {},
            "web_servers": [],
            "cdn_info": [],
            "total_probes": 0,
        }

        for line in output.strip().split("\n"):
            if not line.strip():
                continue
            try:
                data = json.loads(line)
                host_info = {
                    "url": data.get("url", ""),
                    "status_code": data.get("status_code", 0),
                    "title": data.get("title", ""),
                    "tech": data.get("tech", []),
                    "webserver": data.get("webserver", ""),
                    "content_type": data.get("content_type", ""),
                    "content_length": data.get("content_length", 0),
                    "cdn": data.get("cdn", ""),
                    "host": data.get("host", ""),
                    "ip": data.get("ip", ""),
                }
                parsed["alive_hosts"].append(host_info)
                parsed["technologies"].extend(host_info["tech"])

                code = str(host_info["status_code"])
                parsed["status_codes"][code] = parsed["status_codes"].get(code, 0) + 1

                if host_info["webserver"]:
                    parsed["web_servers"].append(host_info["webserver"])
                if host_info["cdn"]:
                    parsed["cdn_info"].append(host_info["cdn"])

            except json.JSONDecodeError:
                if line.startswith("http"):
                    parsed["alive_hosts"].append({"url": line})

        parsed["technologies"] = list(set(parsed["technologies"]))
        parsed["web_servers"] = list(set(parsed["web_servers"]))
        parsed["total_probes"] = len(parsed["alive_hosts"])
        return parsed

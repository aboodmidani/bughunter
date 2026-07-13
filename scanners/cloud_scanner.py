"""
Cloud Bucket Enumeration Scanner
Checks for open S3, Azure, and GCP storage buckets via HTTP
"""
import httpx
from dataclasses import dataclass, field


def _extract_org_name(domain: str) -> str:
    try:
        import tldextract
        extracted = tldextract.extract(domain)
        return extracted.domain or domain.split(".")[0]
    except ImportError:
        parts = domain.split(".")
        if len(parts) >= 2:
            return parts[-2]
        return parts[0]


@dataclass
class CloudFinding:
    provider: str
    bucket_name: str
    url: str
    status: str
    severity: str


@dataclass
class CloudResult:
    findings: list[CloudFinding] = field(default_factory=list)
    total_found: int = 0


HEADERS = {
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
}


class CloudBucketScanner:
    def __init__(self, timeout: int = 15):
        self.timeout = timeout

    def _generate_bucket_names(self, domain: str) -> list[str]:
        org_name = _extract_org_name(domain)
        names = [
            org_name,
            f"{org_name}-assets",
            f"{org_name}-backup",
            f"{org_name}-uploads",
            f"{org_name}-data",
            f"{org_name}-logs",
            f"{org_name}-staging",
            f"{org_name}-dev",
            f"{org_name}-prod",
            f"{org_name}-public",
            f"{org_name}-media",
            f"{org_name}-static",
            f"{org_name}-cdn",
            f"{org_name}-images",
            f"{org_name}-files",
            f"{org_name}-storage",
            f"{org_name}-www",
            f"{org_name}-web",
        ]
        return list(dict.fromkeys(names))

    def _check_s3(self, bucket: str, client: httpx.Client) -> CloudFinding | None:
        url = f"https://{bucket}.s3.amazonaws.com"
        try:
            head_resp = client.head(url, timeout=5)
            if head_resp.status_code == 200:
                resp = client.get(url, timeout=5, params={"list-type": "2", "max-keys": "1"})
                if resp.status_code == 200:
                    is_listed = "<ListBucketResult" in resp.text[:1000]
                    return CloudFinding(
                        provider="AWS S3",
                        bucket_name=bucket,
                        url=url,
                        status="listed" if is_listed else "exists",
                        severity="critical" if is_listed else "medium",
                    )
        except Exception:
            pass
        return None

    def _check_azure(self, bucket: str, client: httpx.Client) -> CloudFinding | None:
        url = f"https://{bucket}.blob.core.windows.net"
        try:
            head_resp = client.head(url, timeout=5)
            if head_resp.status_code == 200:
                return CloudFinding(
                    provider="Azure Blob",
                    bucket_name=bucket,
                    url=url,
                    status="accessible",
                    severity="medium",
                )
        except Exception:
            pass
        return None

    def _check_gcp(self, bucket: str, client: httpx.Client) -> CloudFinding | None:
        url = f"https://storage.googleapis.com/{bucket}"
        try:
            head_resp = client.head(url, timeout=5)
            if head_resp.status_code == 200:
                resp = client.get(url, timeout=5)
                if resp.status_code == 200:
                    is_listed = "<ListBucketResult" in resp.text[:1000]
                    return CloudFinding(
                        provider="GCP Storage",
                        bucket_name=bucket,
                        url=url,
                        status="listed" if is_listed else "exists",
                        severity="critical" if is_listed else "medium",
                    )
        except Exception:
            pass
        return None

    def scan(self, domain: str) -> CloudResult:
        result = CloudResult()
        bucket_names = self._generate_bucket_names(domain)

        with httpx.Client(timeout=self.timeout, follow_redirects=True, headers=HEADERS) as client:
            for bucket in bucket_names:
                s3 = self._check_s3(bucket, client)
                if s3:
                    result.findings.append(s3)

                az = self._check_azure(bucket, client)
                if az:
                    result.findings.append(az)

                gcp = self._check_gcp(bucket, client)
                if gcp:
                    result.findings.append(gcp)

        result.total_found = len(result.findings)
        return result

"""
Real external threat-intel hash lookups — MalwareBazaar (abuse.ch) + VirusTotal.

Takes a real file hash (SHA-256/SHA-1/MD5 — e.g. from FILEEE's FIM log, or the
GUI's Files-page hash tool) and asks two independent, real third-party
databases whether it's a KNOWN malware sample. Never fabricates a result:
each call returns exactly what the service said, including "not found",
which for a clean file on this machine is the expected, correct answer —
not a failure of this feature.

Both services now require a free API key just to query (no more anonymous
lookups), so both keys are optional here — a caller with only one configured
still gets a real result from that one, with the other clearly marked as
not configured rather than silently skipped.
"""

from __future__ import annotations

from dataclasses import dataclass

import httpx

_MALWAREBAZAAR_URL = "https://mb-api.abuse.ch/api/v1/"
_VIRUSTOTAL_FILE_URL = "https://www.virustotal.com/api/v3/files/{hash}"
_VIRUSTOTAL_IP_URL = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"
_TIMEOUT_S = 15.0


@dataclass
class ServiceResult:
    service: str
    configured: bool
    found: bool = False
    verdict: str = ""  # human-readable summary
    detail: dict | None = None
    error: str | None = None


async def check_malwarebazaar(file_hash: str, auth_key: str | None) -> ServiceResult:
    if not auth_key:
        return ServiceResult(service="MalwareBazaar", configured=False, error="No Auth-Key configured.")

    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT_S) as client:
            response = await client.post(
                _MALWAREBAZAAR_URL,
                headers={"Auth-Key": auth_key},
                data={"query": "get_info", "hash": file_hash},
            )
        if response.status_code != 200:
            return ServiceResult(
                service="MalwareBazaar", configured=True,
                error=f"HTTP {response.status_code} from MalwareBazaar.",
            )
        body = response.json()
        status = body.get("query_status")
        if status == "ok" and body.get("data"):
            sample = body["data"][0]
            family = sample.get("signature") or "unclassified"
            first_seen = sample.get("first_seen") or "unknown date"
            return ServiceResult(
                service="MalwareBazaar", configured=True, found=True,
                verdict=f"KNOWN MALWARE — family/signature: {family}, first seen {first_seen}.",
                detail=sample,
            )
        return ServiceResult(
            service="MalwareBazaar", configured=True, found=False,
            verdict="Not found in MalwareBazaar's database.",
        )
    except httpx.RequestError as e:
        return ServiceResult(service="MalwareBazaar", configured=True, error=f"Network error: {str(e)[:150]}")
    except Exception as e:  # noqa: BLE001 — surfaced, not swallowed
        return ServiceResult(service="MalwareBazaar", configured=True, error=f"Unexpected error: {str(e)[:150]}")


async def check_virustotal(file_hash: str, api_key: str | None) -> ServiceResult:
    if not api_key:
        return ServiceResult(service="VirusTotal", configured=False, error="No API key configured.")

    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT_S) as client:
            response = await client.get(
                _VIRUSTOTAL_FILE_URL.format(hash=file_hash),
                headers={"x-apikey": api_key},
            )
        if response.status_code == 404:
            return ServiceResult(
                service="VirusTotal", configured=True, found=False,
                verdict="Not found in VirusTotal's database (no antivirus vendor has seen this file before).",
            )
        if response.status_code != 200:
            return ServiceResult(
                service="VirusTotal", configured=True,
                error=f"HTTP {response.status_code} from VirusTotal.",
            )
        body = response.json()
        attrs = body.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        total = sum(stats.values()) if stats else 0
        verdict = (
            f"{malicious} of {total} antivirus engines flag this as MALICIOUS"
            + (f", {suspicious} more as suspicious" if suspicious else "") + "."
            if total else "File known to VirusTotal, but no analysis stats were returned."
        )
        return ServiceResult(
            service="VirusTotal", configured=True, found=malicious > 0 or suspicious > 0,
            verdict=verdict, detail=stats,
        )
    except httpx.RequestError as e:
        return ServiceResult(service="VirusTotal", configured=True, error=f"Network error: {str(e)[:150]}")
    except Exception as e:  # noqa: BLE001
        return ServiceResult(service="VirusTotal", configured=True, error=f"Unexpected error: {str(e)[:150]}")


async def check_virustotal_ip(ip_address: str, api_key: str | None) -> ServiceResult:
    """Real IP-reputation check — same VirusTotal key as the file lookup above, different
    endpoint. A destination IP a correlated incident actually talked to, checked against
    VirusTotal's own aggregated vendor reputation for that address."""
    if not api_key:
        return ServiceResult(service="VirusTotal (IP)", configured=False, error="No API key configured.")

    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT_S) as client:
            response = await client.get(
                _VIRUSTOTAL_IP_URL.format(ip=ip_address),
                headers={"x-apikey": api_key},
            )
        if response.status_code == 404:
            return ServiceResult(
                service="VirusTotal (IP)", configured=True, found=False,
                verdict="Not found in VirusTotal's database.",
            )
        if response.status_code != 200:
            return ServiceResult(
                service="VirusTotal (IP)", configured=True,
                error=f"HTTP {response.status_code} from VirusTotal.",
            )
        body = response.json()
        attrs = body.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        total = sum(stats.values()) if stats else 0
        verdict = (
            f"{malicious} of {total} vendors flag this IP as MALICIOUS"
            + (f", {suspicious} more as suspicious" if suspicious else "") + "."
            if total else "IP known to VirusTotal, but no analysis stats were returned."
        )
        return ServiceResult(
            service="VirusTotal (IP)", configured=True, found=malicious > 0 or suspicious > 0,
            verdict=verdict, detail=stats,
        )
    except httpx.RequestError as e:
        return ServiceResult(service="VirusTotal (IP)", configured=True, error=f"Network error: {str(e)[:150]}")
    except Exception as e:  # noqa: BLE001
        return ServiceResult(service="VirusTotal (IP)", configured=True, error=f"Unexpected error: {str(e)[:150]}")

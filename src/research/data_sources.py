"""Small, cache-first download helpers for public research inputs."""
from __future__ import annotations
import hashlib
import http.client
import json
import csv
import gzip
import time
import urllib.error
import urllib.parse
import urllib.request
import sys
from pathlib import Path

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_REPOSITORY = "https://github.com/empiricalsec/epss_scores"
NVD_HISTORY_URL = "https://services.nvd.nist.gov/rest/json/cvehistory/2.0"

EPSS_MODEL_STARTS = {
    "v1": "2021-04-14", "v2": "2022-02-04", "v3": "2023-03-07",
    "v4": "2025-03-17", "v5": "2026-06-15",
}


def epss_archive_url(day: str) -> str:
    year = day[:4]
    name = f"epss_scores-{day}.csv.gz"
    return f"https://raw.githubusercontent.com/empiricalsec/epss_scores/main/{year}/{name}"


def parse_epss_gzip(path: Path, day: str) -> dict[str, dict[str, object]]:
    """Parse a dated FIRST archive CSV, including its model-version comment."""
    version = None
    for candidate, start in EPSS_MODEL_STARTS.items():
        if day >= start:
            version = candidate
    if version is None:
        raise ValueError(f"No EPSS model version is defined for {day}")
    with gzip.open(path, "rt", encoding="utf-8", newline="") as handle:
        lines = (line for line in handle if not line.startswith("#"))
        reader = csv.DictReader(lines)
        if not {"cve", "epss"}.issubset(reader.fieldnames or []):
            raise ValueError("EPSS archive must contain cve and epss columns")
        return {row["cve"]: {"date": day, "epss": float(row["epss"]), "model_version": version}
                for row in reader if row.get("cve") and row.get("epss")}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def fetch(url: str, destination: Path, timeout: int = 60) -> Path:
    """Download only when absent; never silently overwrite a preserved snapshot."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        return destination
    request = urllib.request.Request(url, headers={"User-Agent": "CyberTwinResearch/1.0"})
    temporary = destination.with_suffix(destination.suffix + ".part")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response, temporary.open("wb") as output:
            output.write(response.read())
        temporary.replace(destination)
    finally:
        temporary.unlink(missing_ok=True)
    return destination


def load_kev(path: Path) -> dict[str, str]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    rows = payload.get("vulnerabilities")
    if not isinstance(rows, list):
        raise ValueError("KEV feed missing vulnerabilities array")
    result = {}
    for row in rows:
        cve_id, date_added = row.get("cveID"), row.get("dateAdded")
        if cve_id and date_added:
            result[cve_id] = date_added
    return result


def _fetch_nvd_page(cve_ids: list[str], start_index: int, api_key: str | None,
                    timeout: int = 120, attempts: int = 5) -> dict:
    query = urllib.parse.urlencode({"cveIds": ",".join(cve_ids),
                                    "startIndex": str(start_index),
                                    "resultsPerPage": "2000"})
    headers = {"User-Agent": "CyberTwinResearch/1.0", "Accept": "application/json"}
    if api_key:
        headers["apiKey"] = api_key
    request = urllib.request.Request(f"{NVD_HISTORY_URL}?{query}", headers=headers)
    for attempt in range(attempts):
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code not in (429, 500, 502, 503, 504) or attempt + 1 == attempts:
                raise
        except (urllib.error.URLError, TimeoutError, http.client.HTTPException,
                ConnectionError, json.JSONDecodeError):
            if attempt + 1 == attempts:
                raise
        time.sleep(min(60, 2 ** attempt * 2))
    raise RuntimeError("NVD request retry loop ended unexpectedly")


def fetch_nvd_history(cve_ids: list[str], cache_dir: Path,
                      api_key: str | None = None, timeout: int = 120) -> tuple[dict[str, list[dict]], list[Path]]:
    """Fetch and cache CVE history in resumable, API-sized batches of 100 IDs."""
    import re

    unique_ids = set(cve_ids)
    invalid = sorted(item for item in unique_ids
                     if not isinstance(item, str) or not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,19}", item))
    if invalid:
        raise ValueError(f"Invalid CVE identifiers supplied: {invalid[:5]}")
    valid_ids = sorted(unique_ids)
    cache_dir.mkdir(parents=True, exist_ok=True)
    request_interval = 0.7 if api_key else 6.2
    cache_paths: list[Path] = []
    history: dict[str, list[dict]] = {}
    total_batches = (len(valid_ids) + 99) // 100

    for offset in range(0, len(valid_ids), 100):
        batch = valid_ids[offset:offset + 100]
        digest = hashlib.sha256(",".join(batch).encode("ascii")).hexdigest()[:16]
        cache_path = cache_dir / f"nvd_history_{digest}.json"
        if cache_path.exists():
            payload = json.loads(cache_path.read_text(encoding="utf-8"))
        else:
            pages = []
            start_index = 0
            while True:
                page = _fetch_nvd_page(batch, start_index, api_key, timeout)
                pages.append(page)
                total = int(page.get("totalResults", len(page.get("cveChanges", []))))
                page_size = int(page.get("resultsPerPage", len(page.get("cveChanges", []))))
                if page_size == 0 or start_index + page_size >= total:
                    break
                start_index += page_size
                time.sleep(request_interval)
            payload = {"source_url": NVD_HISTORY_URL, "requested_cve_ids": batch,
                       "pages": pages}
            temporary = cache_path.with_suffix(".json.part")
            temporary.write_text(json.dumps(payload), encoding="utf-8")
            temporary.replace(cache_path)
            # NVD's published limits are rolling-window limits. Stay below both.
            time.sleep(request_interval)
        cache_paths.append(cache_path)
        completed_batches = len(cache_paths)
        if completed_batches % 50 == 0 or completed_batches == total_batches:
            print(f"NVD history progress: {completed_batches:,}/{total_batches:,} batches complete.",
                  file=sys.stderr, flush=True)
        pages = payload.get("pages", [])
        for page in pages:
            for item in page.get("cveChanges", []):
                change = item.get("change", item)
                cve_id = change.get("cveId")
                if cve_id:
                    history.setdefault(cve_id, []).append(change)
    return history, cache_paths


def cvss_v3_base_score(vector: str) -> float | None:
    """Calculate CVSS v3.0/v3.1 base score from an NVD change-history vector."""
    import math

    raw = vector.split("CVSS:", 1)[-1]
    if raw.startswith(("3.0/", "3.1/")):
        raw = raw.split("/", 1)[1]
    metrics = dict(piece.split(":", 1) for piece in raw.split("/") if ":" in piece)
    required = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
    if any(key not in metrics for key in required):
        return None
    av = {"N": .85, "A": .62, "L": .55, "P": .2}.get(metrics["AV"])
    ac = {"L": .77, "H": .44}.get(metrics["AC"])
    ui = {"N": .85, "R": .62}.get(metrics["UI"])
    impact_value = {"H": .56, "L": .22, "N": 0.0}
    confidentiality = impact_value.get(metrics["C"])
    integrity = impact_value.get(metrics["I"])
    availability = impact_value.get(metrics["A"])
    scope = metrics["S"]
    privilege = ({"N": .85, "L": .62, "H": .27} if scope == "U" else
                 {"N": .85, "L": .68, "H": .50} if scope == "C" else {})
    pr = privilege.get(metrics["PR"])
    if None in (av, ac, ui, pr, confidentiality, integrity, availability) or scope not in {"U", "C"}:
        return None
    isc = 1 - (1 - confidentiality) * (1 - integrity) * (1 - availability)
    impact = 6.42 * isc if scope == "U" else 7.52 * (isc - .029) - 3.25 * (isc - .02) ** 15
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * av * ac * pr * ui
    base = min(impact + exploitability, 10) if scope == "U" else min(1.08 * (impact + exploitability), 10)
    return math.ceil(base * 10 - 1e-12) / 10


def cvss_events_from_history(history: dict[str, list[dict]]) -> dict[str, list[dict]]:
    """Extract only explicit CVSS v3 score changes; ambiguous vector data is omitted."""
    import re

    events: dict[str, list[dict]] = {}
    for cve_id, changes in history.items():
        for change in changes:
            created = change.get("created")
            if not created:
                continue
            for detail in change.get("details", []):
                kind = str(detail.get("type", "")).lower()
                if "cvss v3.0" not in kind and "cvss v3.1" not in kind:
                    continue
                action = str(detail.get("action", "")).lower()
                if action == "removed":
                    events.setdefault(cve_id, []).append({"date": created[:10], "timestamp": created,
                                                          "cvss": None,
                                                          "version": "3.0" if "3.0" in kind else "3.1"})
                    continue
                value = detail.get("newValue")
                if not isinstance(value, str):
                    continue
                match = re.search(r"(?:CVSS:3\.[01]/)?AV:[A-Z]/AC:[A-Z]/PR:[A-Z]/UI:[A-Z]/S:[A-Z]/C:[A-Z]/I:[A-Z]/A:[A-Z]", value)
                if not match:
                    continue
                score = cvss_v3_base_score(match.group(0))
                if score is not None:
                    vector_metrics = dict(part.split(":", 1) for part in match.group(0).split("/") if ":" in part)
                    events.setdefault(cve_id, []).append({"date": created[:10], "timestamp": created,
                                                          "cvss": score,
                                                          "cvss_vector": vector_metrics,
                                                          "version": "3.0" if "3.0" in kind else "3.1"})
    for cve_id in events:
        events[cve_id].sort(key=lambda event: (event["date"], event["timestamp"]))
    return events

"""Create a provenance manifest for a generated evaluation run."""
from __future__ import annotations
import hashlib, json, platform
from datetime import datetime, timezone
from pathlib import Path
from .data_sources import sha256_file, CISA_KEV_URL, NVD_HISTORY_URL, epss_archive_url


def write_manifest(input_paths, output_paths, config, destination: Path) -> Path:
    def describe(paths):
        items=[]
        for path in paths:
            path=Path(path)
            item={"path": str(path), "sha256": sha256_file(path)}
            name=path.name
            if name == "known_exploited_vulnerabilities.json": item["source_url"]=CISA_KEV_URL
            elif name.startswith("epss_scores-") and name.endswith(".csv.gz"):
                day=name[len("epss_scores-"):-len(".csv.gz")]; item["source_url"]=epss_archive_url(day)
            elif name.startswith("nvd_history_") or name == "cvss_history.json":
                item["source_url"]=NVD_HISTORY_URL
            items.append(item)
        return items
    manifest = {"created_utc": datetime.now(timezone.utc).isoformat(),
        "python": platform.python_version(), "config": config,
        "inputs": describe(input_paths), "outputs": describe(output_paths)}
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
    return destination

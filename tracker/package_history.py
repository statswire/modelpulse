"""Offline package version catch-up and first-seen history."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import pathlib
import sqlite3
from typing import Iterable
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _timestamp(value: str) -> str:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc).isoformat()
    except (TypeError, ValueError):
        return ""


def build_package_history(releases: Iterable[dict]) -> dict:
    packages = {}
    for release in releases:
        if not isinstance(release, dict):
            continue
        name = str(release.get("name") or "").strip()
        version = str(release.get("version") or "").strip()
        if not name or not version:
            continue
        record = packages.setdefault(name, {"name": name, "versions": []})
        published = _timestamp(str(release.get("published_at") or ""))
        candidate = {
            "version": version,
            "published_at": published,
            "source_url": release.get("source_url"),
            "digest": release.get("digest"),
            "digest_algorithm": release.get("digest_algorithm"),
        }
        prior = {(r["version"], r["published_at"], r["digest"]) for r in record["versions"]}
        key = (candidate["version"], candidate["published_at"], candidate["digest"])
        if key not in prior:
            record["versions"].append(candidate)
    for record in packages.values():
        record["versions"].sort(key=lambda r: (r["published_at"], r["version"]))
        record["earliest_version"] = record["versions"][0] if record["versions"] else None
    return {"mode": "observation_only", "packages": [packages[k] for k in sorted(packages)]}


def append_releases(path: pathlib.Path, releases: Iterable[dict]) -> dict:
    path.parent.mkdir(parents=True, exist_ok=True)
    existing = []
    if path.exists():
        payload = json.loads(path.read_text(encoding="utf-8"))
        existing = payload.get("releases") or []
    keys = {(r.get("name"), r.get("version"), r.get("digest"), r.get("published_at")) for r in existing}
    for release in releases:
        key = (release.get("name"), release.get("version"), release.get("digest"), release.get("published_at"))
        if key not in keys:
            existing.append(release)
            keys.add(key)
    payload = {"mode": "observation_only", "releases": existing,
               "packages": build_package_history(existing)["packages"]}
    path.write_text(json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2), encoding="utf-8")
    return payload


def fetch_public_releases(limit_per_package: int = 20) -> list[dict]:
    """Fetch immutable public package metadata; no package code is downloaded or executed."""
    sources = {
        "openai-python": ("https://pypi.org/pypi/openai/json", "pypi"),
        "anthropic-python": ("https://pypi.org/pypi/anthropic/json", "pypi"),
        "openai-node": ("https://registry.npmjs.org/openai", "npm"),
        "anthropic-node": ("https://registry.npmjs.org/@anthropic-ai/sdk", "npm"),
    }
    releases = []
    for name, (url, kind) in sources.items():
        request = urllib.request.Request(url, headers={"User-Agent": "ModelPulse-PackageHistory/1.0",
                                                       "Accept": "application/json"})
        with urllib.request.urlopen(request, timeout=20) as response:
            if response.status != 200:
                continue
            manifest = json.loads(response.read(8 << 20).decode("utf-8", "replace"))
        if kind == "pypi":
            project = manifest.get("info") or {}
            releases_meta = manifest.get("releases") or {}
            for version in sorted(releases_meta, reverse=True)[:limit_per_package]:
                dist = releases_meta[version]
                if not isinstance(dist, list) or not dist:
                    continue
                newest = max(dist, key=lambda r: str(r.get("upload_time_iso_8601") or ""))
                digest = newest.get("digests") or {}
                releases.append({
                    "name": name, "version": version,
                    "published_at": newest.get("upload_time_iso_8601"),
                    "digest": digest.get("sha256"),
                    "digest_algorithm": "sha256" if digest.get("sha256") else None,
                    "source_url": url,
                })
        else:
            time_map = manifest.get("time") or {}
            versions = manifest.get("versions") or {}
            valid = [(v, time_map.get(v)) for v in reversed(list(versions))
                     if v in time_map and time_map.get(v)]
            for version, published in sorted(valid, key=lambda r: r[1], reverse=True)[:limit_per_package]:
                dist = (manifest.get("dist-tags") or {})
                tarball = ""
                if version in versions:
                    tarball = (versions[version].get("dist") or {}).get("tarball", "")
                releases.append({
                    "name": name, "version": version, "published_at": published,
                    "digest": None, "digest_algorithm": None,
                    "source_url": tarball or url,
                })
    return releases


def main() -> int:
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=pathlib.Path,
                        default=ROOT / "docs" / "data" / "package-history.json")
    args = parser.parse_args()
    releases = fetch_public_releases()
    payload = append_releases(args.output, releases)
    print(json.dumps({"mode": payload["mode"], "packages": len(payload["packages"]),
                      "releases": len(payload["releases"])}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

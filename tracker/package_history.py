"""Offline package version catch-up, SDK identifier extraction, and first-seen history."""

from __future__ import annotations

import ast
import base64
from datetime import datetime, timezone
import json
import pathlib
import re
from typing import Callable, Iterable, Sequence
from urllib.parse import urlsplit
import urllib.request

from tracker.intelligence import archive_members, verify_digest

ROOT = pathlib.Path(__file__).resolve().parent.parent

PUBLIC_PACKAGES = {
    "openai-python": ("https://pypi.org/pypi/openai/json", "pypi"),
    "anthropic-python": ("https://pypi.org/pypi/anthropic/json", "pypi"),
    "google-genai-python": ("https://pypi.org/pypi/google-genai/json", "pypi"),
    "xai-sdk-python": ("https://pypi.org/pypi/xai-sdk/json", "pypi"),
    "mistralai-python": ("https://pypi.org/pypi/mistralai/json", "pypi"),
    "openai-node": ("https://registry.npmjs.org/openai", "npm"),
    "anthropic-node": ("https://registry.npmjs.org/@anthropic-ai/sdk", "npm"),
    "google-genai-node": ("https://registry.npmjs.org/@google/genai", "npm"),
    "mistralai-node": ("https://registry.npmjs.org/@mistralai/mistralai", "npm"),
}

ARCHIVE_HOSTS = {"files.pythonhosted.org", "registry.npmjs.org"}

_MEMBER_SUFFIXES: dict[str, tuple[str, ...]] = {
    "openai-python": (
        "types/shared/chat_model.py",
        "types/shared/responses_model.py",
        "types/shared/reasoning_effort.py",
    ),
    "anthropic-python": ("types/model_param.py",),
    "google-genai-python": ("google/genai/types.py", "types/interactions/thinkinglevel.py"),
    "xai-sdk-python": ("xai_sdk/proto/v6/models_pb2.py",),
    "mistralai-python": ("mistralai/models/",),
    "openai-node": ("resources/shared.d.ts", "resources/shared.ts"),
    "anthropic-node": ("resources/messages/messages.d.ts", "resources/messages/messages.ts"),
    "google-genai-node": ("dist/vertex_internal/index.d.ts", "dist/node/index.d.ts"),
    "mistralai-node": ("models/components/",),
}

_SAFE_MODEL_RE = re.compile(
    r"""['"`]((?:gpt|o[134]|chatgpt|claude|gemini|grok|mistral|ministral|magistral|pixtral|codestral|devstral|voxtral)-[a-z0-9][a-z0-9._:-]{1,90})['"`]"""
)


def _timestamp(value: str) -> str:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc).isoformat()
    except (TypeError, ValueError):
        return ""


def _parse_npm_digest(dist: dict) -> tuple[str | None, str | None]:
    integrity = str(dist.get("integrity") or "").strip()
    if "-" in integrity:
        algo, encoded = integrity.split("-", 1)
        algo_l = algo.lower()
        if algo_l in {"sha512", "sha256", "sha1"}:
            try:
                return base64.b64decode(encoded, validate=True).hex(), algo_l
            except Exception:
                pass
    shasum = str(dist.get("shasum") or "").strip().lower()
    if re.fullmatch(r"[a-f0-9]{40}", shasum):
        return shasum, "sha1"
    return None, None


def _extract_python_literals(body: bytes) -> set[str]:
    found: set[str] = set()
    try:
        tree = ast.parse(body)
    except SyntaxError:
        tree = None
    if tree is not None:
        for node in ast.walk(tree):
            if isinstance(node, ast.Subscript) and ast.unparse(node.value).split(".")[-1] == "Literal":
                for item in ast.walk(node.slice):
                    if isinstance(item, ast.Constant) and isinstance(item.value, str) and item.value.strip():
                        found.add(item.value.strip())
    text = body.decode("utf-8", "replace")
    tl_m = re.search(r"class\s+ThinkingLevel\b[\s\S]{0,1200}?(?=\nclass\s|\Z)", text)
    if tl_m:
        for val in re.findall(r"""=\s*['"]([A-Z0-9_]+)['"]""", tl_m.group(0)):
            found.add(f"ThinkingLevel:{val}")
    for m in _SAFE_MODEL_RE.finditer(text):
        found.add(m.group(1))
    return found


def _extract_ts_literals(name: str, body: bytes) -> set[str]:
    text = body.decode("utf-8", "replace")
    found: set[str] = set()
    if name == "anthropic-node":
        m = re.search(r"export\s+type\s+Model\s*=\s*([\s\S]*?);", text)
        if m:
            for lit in re.findall(r"""['"]([a-zA-Z0-9][a-zA-Z0-9_./:-]{1,90})['"]""", m.group(1)):
                if lit != "string":
                    found.add(lit)
    elif name == "openai-node":
        for sym in ("ChatModel", "ResponsesModel", "ReasoningEffort"):
            m = re.search(rf"export\s+type\s+{sym}\s*=\s*([\s\S]*?);", text)
            if m:
                for lit in re.findall(r"""['"]([a-zA-Z0-9][a-zA-Z0-9_./:-]{1,90})['"]""", m.group(1)):
                    if lit != "string":
                        prefix = "ReasoningEffort:" if sym == "ReasoningEffort" else ""
                        found.add(prefix + lit)
    elif name == "google-genai-node":
        m = re.search(r"enum\s+ThinkingLevel\s*\{([\s\S]*?)\}", text)
        if m:
            for val in re.findall(r"""=\s*['"]([A-Z0-9_]+)['"]""", m.group(1)):
                found.add(f"ThinkingLevel:{val}")
        for m2 in _SAFE_MODEL_RE.finditer(text):
            found.add(m2.group(1))
    else:
        for m2 in _SAFE_MODEL_RE.finditer(text):
            found.add(m2.group(1))
    return found


def extract_identifiers_from_archive(
    name: str,
    archive_url: str,
    payload: bytes,
    *,
    expected_digest: str | None = None,
    digest_algorithm: str | None = None,
) -> list[str]:
    """Safely extract SDK model/reasoning identifiers from a package tarball without executing code."""
    if expected_digest and digest_algorithm in {"sha256", "sha512", "sha1"}:
        verify_digest(payload, expected_digest, digest_algorithm)
    suffixes = _MEMBER_SUFFIXES.get(name, ())
    if not suffixes:
        return []
    found: set[str] = set()
    # archive_members with empty member_suffixes filters by code extension; filter paths carefully in loop
    for member_path, body in archive_members(
        payload,
        archive_url,
        download_limit=24 << 20,
        expanded_limit=160 << 20,
        member_limit=8 << 20,
        member_suffixes=suffixes if not any(s.endswith("/") for s in suffixes) else (),
    ):
        norm = member_path.replace("\\", "/")
        if any(s.endswith("/") for s in suffixes) and not any(s in norm for s in suffixes):
            continue
        if norm.endswith(".py"):
            found.update(_extract_python_literals(body))
        elif norm.endswith((".ts", ".d.ts", ".js")):
            found.update(_extract_ts_literals(name, body))
    return sorted(found)


def compute_identifier_first_seen(releases: Iterable[dict]) -> dict[str, dict]:
    """Compute chronological earliest appearance (published_at, version, digest) per identifier."""
    ordered = sorted(
        (r for r in releases if isinstance(r, dict) and r.get("name") and r.get("version")),
        key=lambda r: (_timestamp(str(r.get("published_at") or "")) or "9999", str(r.get("version") or "")),
    )
    first_seen: dict[str, dict] = {}
    for rel in ordered:
        for ident in rel.get("identifiers") or []:
            if not isinstance(ident, str) or not ident.strip():
                continue
            if ident in first_seen:
                continue
            first_seen[ident] = {
                "identifier": ident,
                "package": rel.get("name"),
                "first_appeared_at": _timestamp(str(rel.get("published_at") or "")) or None,
                "first_appeared_version": rel.get("version"),
                "first_appeared_digest": rel.get("digest"),
                "first_appeared_digest_algorithm": rel.get("digest_algorithm"),
                "source_url": rel.get("archive_url") or rel.get("source_url"),
            }
    return {k: first_seen[k] for k in sorted(first_seen)}


def bisect_package_versions(
    releases: Sequence[dict],
    target_identifier: str,
    inspector: Callable[[dict], Iterable[str]],
) -> dict | None:
    """Binary-search chronologically sorted releases to find earliest introduction version in O(log N) probes."""
    ordered = sorted(
        (r for r in releases if isinstance(r, dict)),
        key=lambda r: (_timestamp(str(r.get("published_at") or "")) or "9999", str(r.get("version") or "")),
    )
    if not ordered:
        return None
    cache: dict[int, set[str]] = {}

    def contains(idx: int) -> bool:
        if idx not in cache:
            rel = ordered[idx]
            vals = rel.get("identifiers") if rel.get("identifiers_inspected") else inspector(rel)
            cache[idx] = set(vals or ())
        return target_identifier in cache[idx]

    if not contains(len(ordered) - 1):
        return None
    lo, hi = 0, len(ordered) - 1
    while lo < hi:
        mid = (lo + hi) // 2
        if contains(mid):
            hi = mid
        else:
            lo = mid + 1
    return ordered[lo]


def build_package_history(releases: Iterable[dict]) -> dict:
    packages = {}
    materialized = []
    for release in releases:
        if not isinstance(release, dict):
            continue
        name = str(release.get("name") or "").strip()
        version = str(release.get("version") or "").strip()
        if not name or not version:
            continue
        materialized.append(release)
        record = packages.setdefault(name, {"name": name, "versions": []})
        published = _timestamp(str(release.get("published_at") or ""))
        candidate = {
            "version": version,
            "published_at": published,
            "source_url": release.get("source_url"),
            "digest": release.get("digest"),
            "digest_algorithm": release.get("digest_algorithm"),
        }
        if release.get("archive_url"):
            candidate["archive_url"] = release.get("archive_url")
        if release.get("identifiers"):
            candidate["identifiers_count"] = len(release["identifiers"])
        prior = {(r["version"], r["published_at"], r["digest"]) for r in record["versions"]}
        key = (candidate["version"], candidate["published_at"], candidate["digest"])
        if key not in prior:
            record["versions"].append(candidate)
    for record in packages.values():
        record["versions"].sort(key=lambda r: (r["published_at"], r["version"]))
        record["earliest_version"] = record["versions"][0] if record["versions"] else None
    return {
        "mode": "observation_only",
        "packages": [packages[k] for k in sorted(packages)],
        "identifier_first_seen": compute_identifier_first_seen(materialized),
    }


def append_releases(path: pathlib.Path, releases: Iterable[dict]) -> dict:
    path.parent.mkdir(parents=True, exist_ok=True)
    existing: list[dict] = []
    if path.exists():
        payload = json.loads(path.read_text(encoding="utf-8"))
        existing = payload.get("releases") or []
    by_exact = {
        (r.get("name"), r.get("version"), r.get("digest"), r.get("published_at")): idx
        for idx, r in enumerate(existing)
    }
    by_nv = {
        (r.get("name"), r.get("version")): idx
        for idx, r in enumerate(existing)
    }
    for release in releases:
        key = (release.get("name"), release.get("version"), release.get("digest"), release.get("published_at"))
        nv = (release.get("name"), release.get("version"))
        if key in by_exact:
            cur = existing[by_exact[key]]
            if release.get("identifiers_inspected") and not cur.get("identifiers_inspected"):
                cur["identifiers"] = list(release.get("identifiers") or [])
                cur["identifiers_inspected"] = True
            if release.get("archive_url") and not cur.get("archive_url"):
                cur["archive_url"] = release["archive_url"]
        elif nv in by_nv and not existing[by_nv[nv]].get("digest") and release.get("digest"):
            # Upgrade legacy digest-less npm records cleanly without creating duplicates
            idx = by_nv[nv]
            merged = {**existing[idx], **release}
            existing[idx] = merged
            by_exact[(merged.get("name"), merged.get("version"), merged.get("digest"), merged.get("published_at"))] = idx
        else:
            existing.append(release)
            by_exact[key] = len(existing) - 1
            by_nv[nv] = len(existing) - 1
    history = build_package_history(existing)
    payload = {
        "mode": "observation_only",
        "releases": existing,
        "packages": history["packages"],
        "identifier_first_seen": history["identifier_first_seen"],
    }
    path.write_text(json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2), encoding="utf-8")
    return payload


def fetch_public_releases(limit_per_package: int = 25) -> list[dict]:
    """Fetch immutable public package metadata; no package code is downloaded or executed."""
    releases = []
    for name, (url, kind) in PUBLIC_PACKAGES.items():
        request = urllib.request.Request(url, headers={"User-Agent": "ModelPulse-PackageHistory/1.0",
                                                       "Accept": "application/json"})
        with urllib.request.urlopen(request, timeout=20) as response:
            if response.status != 200:
                continue
            manifest = json.loads(response.read(16 << 20).decode("utf-8", "replace"))
        if kind == "pypi":
            releases_meta = manifest.get("releases") or {}
            version_rows = []
            for version, dist in releases_meta.items():
                if not isinstance(dist, list) or not dist:
                    continue
                valid_dists = [d for d in dist if not d.get("yanked")] or dist
                sdists = [d for d in valid_dists if d.get("packagetype") == "sdist"]
                chosen = max(sdists or valid_dists, key=lambda r: str(r.get("upload_time_iso_8601") or ""))
                version_rows.append((str(chosen.get("upload_time_iso_8601") or ""), version, chosen))
            for uploaded, version, chosen in sorted(version_rows, key=lambda r: (r[0], r[1]), reverse=True)[:limit_per_package]:
                digest = chosen.get("digests") or {}
                entry = {
                    "name": name, "version": version,
                    "published_at": uploaded,
                    "digest": digest.get("sha256"),
                    "digest_algorithm": "sha256" if digest.get("sha256") else None,
                    "source_url": url,
                }
                if chosen.get("url"):
                    entry["archive_url"] = chosen["url"]
                releases.append(entry)
        else:
            time_map = manifest.get("time") or {}
            versions = manifest.get("versions") or {}
            valid = [(v, time_map.get(v)) for v in reversed(list(versions))
                     if v in time_map and time_map.get(v)]
            for version, published in sorted(valid, key=lambda r: r[1], reverse=True)[:limit_per_package]:
                ver_obj = versions.get(version) or {}
                dist = ver_obj.get("dist") or {}
                tarball = dist.get("tarball", "")
                dig, dig_algo = _parse_npm_digest(dist)
                entry = {
                    "name": name, "version": version, "published_at": published,
                    "digest": dig, "digest_algorithm": dig_algo,
                    "source_url": tarball or url,
                }
                if tarball:
                    entry["archive_url"] = tarball
                releases.append(entry)
    return releases


def _download_verified_archive(archive_url: str) -> bytes:
    parsed = urlsplit(archive_url)
    if parsed.scheme != "https" or parsed.netloc not in ARCHIVE_HOSTS:
        raise ValueError("Unexpected package archive origin")
    req = urllib.request.Request(archive_url, headers={"User-Agent": "ModelPulse-PackageHistory/1.0"})
    with urllib.request.urlopen(req, timeout=25) as resp:
        if resp.status != 200:
            raise ValueError(f"HTTP {resp.status}")
        data = resp.read((24 << 20) + 1)
        if len(data) > (24 << 20):
            raise ValueError("Package archive size exceeded")
        return data


def inspect_unprocessed_archives(
    path: pathlib.Path,
    *,
    max_archives: int = 8,
    downloader: Callable[[str], bytes] = _download_verified_archive,
) -> int:
    """Safely extract SDK model identifiers from up to `max_archives` uninspected releases."""
    if max_archives <= 0 or not path.exists():
        return 0
    payload = json.loads(path.read_text(encoding="utf-8"))
    releases = payload.get("releases") or []
    candidates = [
        r for r in releases
        if not r.get("identifiers_inspected")
        and r.get("name") in _MEMBER_SUFFIXES
        and (r.get("archive_url") or (str(r.get("source_url") or "").endswith((".tgz", ".tar.gz"))))
    ]
    candidates.sort(key=lambda r: (_timestamp(str(r.get("published_at") or "")), str(r.get("version") or "")), reverse=True)
    inspected = 0
    for rel in candidates[:max_archives]:
        a_url = str(rel.get("archive_url") or rel.get("source_url") or "")
        if not a_url:
            continue
        try:
            raw = downloader(a_url)
            rel["identifiers"] = extract_identifiers_from_archive(
                str(rel["name"]),
                a_url,
                raw,
                expected_digest=rel.get("digest"),
                digest_algorithm=rel.get("digest_algorithm"),
            )
            rel["identifiers_inspected"] = True
            inspected += 1
        except Exception:
            continue
    if inspected:
        history = build_package_history(releases)
        out = {
            "mode": "observation_only",
            "releases": releases,
            "packages": history["packages"],
            "identifier_first_seen": history["identifier_first_seen"],
        }
        path.write_text(json.dumps(out, ensure_ascii=False, sort_keys=True, indent=2), encoding="utf-8")
    return inspected


def main() -> int:
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=pathlib.Path,
                        default=ROOT / "docs" / "data" / "package-history.json")
    parser.add_argument("--limit", type=int, default=25)
    parser.add_argument("--inspect-archives", action="store_true")
    parser.add_argument("--max-archives", type=int, default=8)
    args = parser.parse_args()
    releases = fetch_public_releases(limit_per_package=args.limit)
    payload = append_releases(args.output, releases)
    inspected = 0
    if args.inspect_archives:
        inspected = inspect_unprocessed_archives(args.output, max_archives=args.max_archives)
        payload = json.loads(args.output.read_text(encoding="utf-8"))
    print(json.dumps({
        "mode": payload["mode"],
        "packages": len(payload["packages"]),
        "releases": len(payload["releases"]),
        "inspected_archives": inspected,
        "first_seen_identifiers": len(payload.get("identifier_first_seen") or {}),
    }))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

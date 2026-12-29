"""Deterministic unit tests for IMP-07, IMP-10, IMP-11, and IMP-12 scanners."""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import tempfile
from typing import Any, Callable, Dict, List, Optional, Tuple
import unittest
import zipfile

from tracker.antigravity_extensions import (
    ECLIPSE_COMPOSITE_URL,
    JETBRAINS_PLUGIN_IDS,
    JETBRAINS_UPDATES_URL_TMPL,
    OPENVSX_API_URL,
    SOURCE_ECLIPSE,
    SOURCE_OPENVSX,
    SOURCE_VISUAL_STUDIO,
    SOURCE_VSCODE,
    VISUAL_STUDIO_EXTENSION_ID,
    VSCODE_EXTENSION_ID,
    VS_MARKETPLACE_QUERY_URL,
    AntigravityEclipseScanner,
    AntigravityExtensionsScanner,
    AntigravityJetBrainsScanner,
)
from tracker.antigravity_web import (
    ANTIGRAVITY_WEB_URL,
    SOURCE_ANTIGRAVITY_WEB,
    AntigravityWebScanner,
    extract_boq_shell_metadata,
)

REQUIRED_HEALTH_FIELDS = (
    "last_attempted_check",
    "last_successful_check",
    "last_meaningful_change",
    "current_observed_version",
    "last_successfully_processed_version",
    "consecutive_failures",
    "error_category",
    "coverage_completeness",
    "baseline_age_seconds",
    "health_status",
)


# ---------------------------------------------------------------------------
# Minimal Protobuf Wire Encoder (builds valid FileDescriptorProto bytes)
# ---------------------------------------------------------------------------


def _varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _ld(field_num: int, payload: bytes) -> bytes:
    return _varint((field_num << 3) | 2) + _varint(len(payload)) + payload


def _str_f(field_num: int, val: str) -> bytes:
    return _ld(field_num, val.encode("utf-8"))


def _int_f(field_num: int, val: int) -> bytes:
    return _varint((field_num << 3) | 0) + _varint(val)


def _make_file_descriptor_b64(
    filename: str,
    package: str,
    messages: Dict[str, List[Tuple[str, int, int]]],
    enums: Optional[Dict[str, List[Tuple[str, int]]]] = None,
) -> str:
    """Encode a real FileDescriptorProto as base64 for `fileDesc("...")`."""
    buf = bytearray()
    buf += _str_f(1, filename)
    if package:
        buf += _str_f(2, package)
    for mname, fields in messages.items():
        mbuf = bytearray()
        mbuf += _str_f(1, mname)
        for fname, fnum, ftype in fields:
            fbuf = _str_f(1, fname) + _int_f(3, fnum) + _int_f(5, ftype)
            mbuf += _ld(2, bytes(fbuf))
        buf += _ld(4, bytes(mbuf))
    for ename, vals in (enums or {}).items():
        ebuf = bytearray()
        ebuf += _str_f(1, ename)
        for vname, vnum in vals:
            vbuf = _str_f(1, vname) + _int_f(2, vnum)
            ebuf += _ld(2, bytes(vbuf))
        buf += _ld(5, bytes(ebuf))
    return base64.b64encode(bytes(buf)).decode("ascii")


def _make_zip(entries: Dict[str, bytes]) -> bytes:
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries.items():
            zf.writestr(name, content)
    return bio.getvalue()


@dataclass
class _FakeResp:
    status: int = 200
    body: bytes = b""
    headers: Dict[str, str] = field(default_factory=dict)
    etag: str = ""
    last_modified: str = ""
    not_modified: bool = False
    truncated: bool = False
    error: str = ""
    error_category: str = ""
    final_url: str = ""


class _FakeFetcher:
    def __init__(
        self,
        handler: Callable[[str, Optional[str], Optional[str], Optional[Dict[str, str]]], _FakeResp],
    ) -> None:
        self.handler = handler
        self.calls: List[Tuple[str, Optional[str], Optional[str], Dict[str, str]]] = []

    def get_conditional(
        self,
        url: str,
        *,
        etag: Optional[str] = None,
        last_modified: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
        expected_fallback_statuses: Optional[Any] = None,
    ) -> _FakeResp:
        hdrs = dict(headers or {})
        self.calls.append((url, etag, last_modified, hdrs))
        resp = self.handler(url, etag, last_modified, hdrs)
        if not resp.final_url:
            resp.final_url = url
        return resp


def _vs_payload(ext_id: str, version: str, asset_url: str, updated: str = "2026-12-03T20:37:32Z") -> bytes:
    pub, name = ext_id.split(".", 1)
    asset_type = (
        "Microsoft.VisualStudio.Ide.Payload"
        if name == "GoogleAntigravity"
        else "Microsoft.VisualStudio.Services.VSIXPackage"
    )
    return json.dumps(
        {
            "results": [
                {
                    "extensions": [
                        {
                            "publisher": {"publisherName": pub},
                            "extensionName": name,
                            "versions": [
                                {
                                    "version": version,
                                    "lastUpdated": updated,
                                    "assetUri": asset_url.rsplit("/", 1)[0],
                                    "files": [{"assetType": asset_type, "source": asset_url}],
                                }
                            ],
                        }
                    ]
                }
            ]
        }
    ).encode("utf-8")


def _openvsx_payload(
    version: str,
    dl_url: str,
    *,
    sha_url: str = "",
    timestamp: str = "2026-12-03T20:28:05Z",
    size: int = 1024,
) -> bytes:
    files = {"download": dl_url}
    if sha_url:
        files["sha256"] = sha_url
    return json.dumps(
        {
            "namespace": "Google",
            "name": "google-antigravity",
            "version": version,
            "timestamp": timestamp,
            "files": files,
            "downloadSizes": {"universal": size},
            "allVersions": {"latest": "https://open-vsx.org/api/Google/google-antigravity/latest", version: dl_url},
        }
    ).encode("utf-8")


def _make_vscode_vsix(
    version: str,
    *,
    commands: List[str],
    settings: List[str],
    changelog: str,
    js_extra: str = "",
    proto_b64: str = "",
) -> bytes:
    pkg = {
        "name": "google-antigravity",
        "displayName": "Google Antigravity",
        "publisher": "Google",
        "version": version,
        "engines": {"vscode": "^1.90.0"},
        "contributes": {
            "commands": [{"command": c, "title": c} for c in commands],
            "configuration": {"properties": {s: {"type": "string"} for s in settings}},
        },
    }
    js_code = ""
    if proto_b64:
        js_code += f'const d = fileDesc("{proto_b64}");\n'
    js_code += js_extra
    return _make_zip(
        {
            "extension/package.json": json.dumps(pkg).encode("utf-8"),
            "extension/CHANGELOG.md": changelog.encode("utf-8"),
            "extension/dist/extension.js": js_code.encode("utf-8"),
            "extension.vsixmanifest": b"<PackageManifest><Metadata><DisplayName>AG</DisplayName></Metadata></PackageManifest>",
        }
    )


def _make_vs_vsix(version: str, dll_strings: List[str]) -> bytes:
    dll = b"MZ" + b"\x00" * 16 + b"".join(s.encode("utf-16-le") + b"\x00\x00" for s in dll_strings)
    return _make_zip(
        {
            "Antigravity.VisualStudio.dll": dll,
            "extension.vsixmanifest": f"<PackageManifest Version='{version}'/>".encode("utf-8"),
        }
    )


def _make_boq_html(cfb2h: str, bundle_url: str, *, escaped: bool = False) -> bytes:
    url_txt = bundle_url.replace("/", r"\/") if escaped else bundle_url
    return (
        f'<!doctype html><html><head><script>window.WIZ={{"cfb2h":"{cfb2h}"}};</script>'
        f'<script src="{url_txt}"></script>'
        f'<script src="https://www.gstatic.com/_/mss/boq-jetski/_/js/k=x/exm=_b/m=SIH86"></script>'
        f"</head><body>Public</body></html>"
    ).encode("utf-8")


# ---------------------------------------------------------------------------
# IMP-07 Tests
# ---------------------------------------------------------------------------


class TestAntigravityExtensionsScanner(unittest.TestCase):
    def _assert_health_10_fields(self, health: Dict[str, Any]) -> None:
        for f in REQUIRED_HEALTH_FIELDS:
            self.assertIn(f, health, f"Missing required health field: {f}")

    def test_silent_seed_and_cross_marketplace_sha256_dedupe_same_cycle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "ext_state.json"
            p1 = _make_file_descriptor_b64(
                "third_party/jetski/config.proto",
                "exa.config_pb",
                {"UserConfig": [("plugins", 1, 9)]},
                {"ModelTier": [("MODEL_TIER_FLASH", 1)]},
            )
            vsix_v1 = _make_vscode_vsix(
                "1.14.0",
                commands=["antigravity.start"],
                settings=["antigravity.mode"],
                changelog="# 1.14.0\nInitial",
                proto_b64=p1,
            )
            vs_v1 = _make_vs_vsix("1.0.261130.0", ["Antigravity.Start"])

            vsc_url_1 = "https://Google.gallerycdn.vsassets.io/extensions/google/google-antigravity/1.14.0/Microsoft.VisualStudio.Services.VSIXPackage"
            ovx_url_1 = "https://open-vsx.org/api/Google/google-antigravity/1.14.0/file/Google.google-antigravity-1.14.0.vsix"
            vs_url_1 = "https://Google.gallerycdn.vsassets.io/extensions/google/googleantigravity/1.0.261130.0/Microsoft.VisualStudio.Ide.Payload"

            cur = {
                "vsc_meta": _vs_payload(VSCODE_EXTENSION_ID, "1.14.0", vsc_url_1),
                "ovx_meta": _openvsx_payload("1.14.0", ovx_url_1, size=len(vsix_v1)),
                "vs_meta": _vs_payload(VISUAL_STUDIO_EXTENSION_ID, "1.0.261130.0", vs_url_1),
                "blobs": {vsc_url_1: vsix_v1, ovx_url_1: vsix_v1, vs_url_1: vs_v1},
                "ovx_etag": '"ovx-1"',
            }

            def post_fn(url: str, payload: Dict[str, Any]) -> _FakeResp:
                eid = payload["filters"][0]["criteria"][0]["value"]
                body = cur["vsc_meta"] if eid == VSCODE_EXTENSION_ID else cur["vs_meta"]
                return _FakeResp(status=200, body=body)

            def get_fn(url: str, etag: Optional[str], lmod: Optional[str], hdrs: Optional[Dict[str, str]]) -> _FakeResp:
                if url == OPENVSX_API_URL:
                    if etag == cur["ovx_etag"]:
                        return _FakeResp(status=304, not_modified=True, etag=etag)
                    return _FakeResp(status=200, body=cur["ovx_meta"], etag=cur["ovx_etag"])
                blob = cur["blobs"].get(url)
                if blob is None:
                    return _FakeResp(status=404)
                return _FakeResp(status=200, body=blob, headers={"Content-Length": str(len(blob))})

            t0 = datetime(2026, 12, 29, 12, 0, tzinfo=timezone.utc)
            scanner = AntigravityExtensionsScanner(
                state_path=state_path,
                fetcher=_FakeFetcher(get_fn),
                post_fn=post_fn,
                now_fn=lambda: t0,
            )
            # First run: silent historical baseline seeding -> 0 cards!
            cards1 = scanner.scan()
            self.assertEqual(cards1, [])
            for src in (SOURCE_VSCODE, SOURCE_OPENVSX, SOURCE_VISUAL_STUDIO):
                self._assert_health_10_fields(scanner.last_health[src])
                self.assertEqual(scanner.last_health[src]["health_status"], "healthy")

            # Unchanged run: OpenVSX gets 304, VS Code & VS skip VSIX downloads
            fetcher2 = _FakeFetcher(get_fn)
            scanner.fetcher = fetcher2
            cards2 = scanner.scan()
            self.assertEqual(cards2, [])
            dl_calls = [u for (u, _, _, _) in fetcher2.calls if u != OPENVSX_API_URL]
            self.assertEqual(dl_calls, [])

            # Bump VS Code + OpenVSX to 1.15.0 with BYTE-IDENTICAL VSIX -> EXACTLY ONE card!
            p2 = _make_file_descriptor_b64(
                "third_party/jetski/config.proto",
                "exa.config_pb",
                {
                    "UserConfig": [("plugins", 1, 9)],
                    "ModelFallbackPolicy": [("fallback_tier", 1, 9)],
                },
                {"ModelTier": [("MODEL_TIER_FLASH", 1), ("MODEL_PLACEHOLDER_M99", 2)]},
            )
            vsix_v2 = _make_vscode_vsix(
                "1.15.0",
                commands=["antigravity.start", "antigravity.runAgent"],
                settings=["antigravity.mode", "antigravity.agentTimeout"],
                changelog="# 1.15.0\nAdded agent command",
                js_extra=(
                    'const u = "https://antigravity-cli-auto-updater-974169037036.us-central1.run.app/releases";\n'
                    'const flag = "enable_agent_streaming";\n'
                    'const arch = "Gemma4AudioModel";\n'
                ),
                proto_b64=p2,
            )
            vsc_url_2 = "https://Google.gallerycdn.vsassets.io/extensions/google/google-antigravity/1.15.0/Microsoft.VisualStudio.Services.VSIXPackage"
            ovx_url_2 = "https://open-vsx.org/api/Google/google-antigravity/1.15.0/file/Google.google-antigravity-1.15.0.vsix"
            cur["vsc_meta"] = _vs_payload(VSCODE_EXTENSION_ID, "1.15.0", vsc_url_2, "2026-12-30T10:00:00Z")
            cur["ovx_meta"] = _openvsx_payload("1.15.0", ovx_url_2, timestamp="2026-12-30T10:05:00Z", size=len(vsix_v2))
            cur["ovx_etag"] = '"ovx-2"'
            cur["blobs"][vsc_url_2] = vsix_v2
            cur["blobs"][ovx_url_2] = vsix_v2

            cards3 = scanner.scan()
            self.assertEqual(len(cards3), 1)
            card = cards3[0]
            self.assertEqual(card["marketplaces"], ["openvsx", "vscode_marketplace"])
            self.assertEqual(card["provenance"]["marketplaces"], ["openvsx", "vscode_marketplace"])
            self.assertFalse(card["is_metadata_only_change"])
            self.assertIn("antigravity.runAgent", card["diff"]["field_diffs"]["commands"]["added"])
            self.assertIn("antigravity.agentTimeout", card["diff"]["field_diffs"]["settings"]["added"])
            self.assertIn("enable_agent_streaming", card["diff"]["field_diffs"]["feature_flags"]["added"])
            self.assertIn("MODEL_PLACEHOLDER_M99", card["diff"]["field_diffs"]["model_enums"]["added"])
            self.assertFalse(card["should_alert_new_model"])

            # Cross-cycle SHA-256 dedupe + Visual Studio UTF-16LE DLL extraction + sidecar zero-download
            import hashlib

            vsix_v3 = _make_vscode_vsix(
                "1.16.0",
                commands=["antigravity.start"],
                settings=["antigravity.mode"],
                changelog="# 1.16.0\nSidecar test",
            )
            v3_sha = hashlib.sha256(vsix_v3).hexdigest()
            vsc_url_3 = "https://Google.gallerycdn.vsassets.io/extensions/google/google-antigravity/1.16.0/Microsoft.VisualStudio.Services.VSIXPackage"
            ovx_url_3 = "https://open-vsx.org/api/Google/google-antigravity/1.16.0/file/Google.google-antigravity-1.16.0.vsix"
            ovx_sha_3 = "https://open-vsx.org/api/Google/google-antigravity/1.16.0/file/Google.google-antigravity-1.16.0.sha256"
            vs_v2 = _make_vs_vsix(
                "1.0.261230.0",
                [
                    "enable_vs_agent_mode",
                    "MODEL_PLACEHOLDER_M77",
                    "https://antigravity-cli-auto-updater-974169037036.us-central1.run.app/releases",
                ],
            )
            vs_url_2 = "https://Google.gallerycdn.vsassets.io/extensions/google/googleantigravity/1.0.261230.0/Microsoft.VisualStudio.Ide.Payload"

            # First cycle: OpenVSX publishes 1.16.0 (VS Code still on 1.15.0) & VS updates DLL
            cur["ovx_meta"] = _openvsx_payload(
                "1.16.0", ovx_url_3, sha_url=ovx_sha_3, timestamp="2026-12-31T08:00:00Z", size=len(vsix_v3)
            )
            cur["ovx_etag"] = '"ovx-3"'
            cur["vs_meta"] = _vs_payload(VISUAL_STUDIO_EXTENSION_ID, "1.0.261230.0", vs_url_2, "2026-12-31T08:00:00Z")
            cur["blobs"][ovx_url_3] = vsix_v3
            cur["blobs"][ovx_sha_3] = f"{v3_sha}  Google.google-antigravity-1.16.0.vsix".encode("utf-8")
            cur["blobs"][vs_url_2] = vs_v2

            cards4 = scanner.scan()
            self.assertEqual(len(cards4), 2)
            vs_card = [c for c in cards4 if c["source"] == SOURCE_VISUAL_STUDIO][0]
            self.assertIn("MODEL_PLACEHOLDER_M77", vs_card["diff"]["field_diffs"]["model_enums"]["added"])
            self.assertIn("enable_vs_agent_mode", vs_card["diff"]["field_diffs"]["feature_flags"]["added"])
            self.assertTrue(len(vs_card["diff"]["field_diffs"].get("utf16_highlights", {}).get("added", [])) >= 1)

            # Next cycle: VS Code catches up with identical VSIX -> ZERO duplicate card!
            cur["vsc_meta"] = _vs_payload(VSCODE_EXTENSION_ID, "1.16.0", vsc_url_3, "2026-12-31T09:00:00Z")
            cur["blobs"][vsc_url_3] = vsix_v3
            cards5 = scanner.scan()
            self.assertEqual(cards5, [])
            saved = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(
                saved["sha256_provenance"][v3_sha]["marketplaces"],
                ["openvsx", "vscode_marketplace"],
            )

            # Sidecar zero-download check: new OpenVSX version pointing to existing sha256 skips .vsix download
            ovx_url_3b = "https://open-vsx.org/api/Google/google-antigravity/1.16.1/file/Google.google-antigravity-1.16.1.vsix"
            ovx_sha_3b = "https://open-vsx.org/api/Google/google-antigravity/1.16.1/file/Google.google-antigravity-1.16.1.sha256"
            cur["ovx_meta"] = _openvsx_payload(
                "1.16.1", ovx_url_3b, sha_url=ovx_sha_3b, timestamp="2026-12-31T10:00:00Z", size=len(vsix_v3)
            )
            cur["ovx_etag"] = '"ovx-3b"'
            cur["blobs"][ovx_sha_3b] = v3_sha.encode("utf-8")
            fetcher_sc = _FakeFetcher(get_fn)
            scanner.fetcher = fetcher_sc
            cards_sc = scanner.scan()
            self.assertEqual(cards_sc, [])
            self.assertNotIn(ovx_url_3b, [u for (u, _, _, _) in fetcher_sc.calls])

    def test_failures_preserve_baseline_and_isolate_sources(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "ext_state.json"
            vsc_url = "https://Google.gallerycdn.vsassets.io/extensions/google/google-antigravity/1.14.0/Microsoft.VisualStudio.Services.VSIXPackage"
            ovx_url = "https://open-vsx.org/api/Google/google-antigravity/1.14.0/file/Google.google-antigravity-1.14.0.vsix"
            vs_url = "https://Google.gallerycdn.vsassets.io/extensions/google/googleantigravity/1.0.261130.0/Microsoft.VisualStudio.Ide.Payload"
            vsix = _make_vscode_vsix("1.14.0", commands=["a"], settings=[], changelog="# 1.14.0")
            vs_vsix = _make_vs_vsix("1.0.261130.0", ["Antigravity.Start"])

            def ok_post(url: str, payload: Dict[str, Any]) -> _FakeResp:
                eid = payload["filters"][0]["criteria"][0]["value"]
                return _FakeResp(
                    status=200,
                    body=_vs_payload(eid, "1.14.0" if eid == VSCODE_EXTENSION_ID else "1.0.261130.0", vsc_url if eid == VSCODE_EXTENSION_ID else vs_url),
                )

            def ok_get(url: str, etag: Optional[str], lmod: Optional[str], hdrs: Optional[Dict[str, str]]) -> _FakeResp:
                if url == OPENVSX_API_URL:
                    return _FakeResp(status=200, body=_openvsx_payload("1.14.0", ovx_url), etag='"e1"')
                return _FakeResp(status=200, body=vs_vsix if url == vs_url else vsix)

            scanner = AntigravityExtensionsScanner(
                state_path=state_path, fetcher=_FakeFetcher(ok_get), post_fn=ok_post
            )
            self.assertEqual(scanner.scan(), [])
            before = json.loads(state_path.read_text(encoding="utf-8"))

            # Malformed JSON on VS Code, truncated VSIX on OpenVSX, network error on Visual Studio
            def bad_post(url: str, payload: Dict[str, Any]) -> _FakeResp:
                eid = payload["filters"][0]["criteria"][0]["value"]
                if eid == VSCODE_EXTENSION_ID:
                    return _FakeResp(status=200, body=b"{not valid json")
                raise ConnectionError("network reset")

            def bad_get(url: str, etag: Optional[str], lmod: Optional[str], hdrs: Optional[Dict[str, str]]) -> _FakeResp:
                if url == OPENVSX_API_URL:
                    return _FakeResp(
                        status=200,
                        body=_openvsx_payload("1.15.0", ovx_url + ".new", timestamp="2026-12-30T01:00:00Z"),
                        etag='"e2-must-not-save"',
                    )
                return _FakeResp(status=200, body=vsix[:20], headers={"Content-Length": str(len(vsix))})

            scanner.fetcher = _FakeFetcher(bad_get)
            scanner.post_fn = bad_post
            self.assertEqual(scanner.scan(), [])

            after = json.loads(state_path.read_text(encoding="utf-8"))
            for src in (SOURCE_VSCODE, SOURCE_OPENVSX, SOURCE_VISUAL_STUDIO):
                self.assertEqual(
                    after["sources"][src]["last_successfully_processed_version"],
                    before["sources"][src]["last_successfully_processed_version"],
                )
                self.assertEqual(after["sources"][src]["consecutive_failures"], 1)
                self.assertIn(after["sources"][src]["health"]["health_status"], ("degraded", "unavailable"))
            # OpenVSX ETag must NOT advance when VSIX download was truncated!
            self.assertEqual(after["sources"][SOURCE_OPENVSX]["etag"], '"e1"')

            # Zip-slip member rejected cleanly without advancing baseline
            evil_vsix = _make_zip({"../../evil.txt": b"nope", "extension/package.json": b'{"version":"1.99.0"}'})
            scanner.fetcher = _FakeFetcher(
                lambda u, e, l, h: _FakeResp(status=200, body=_openvsx_payload("1.99.0", ovx_url + ".evil", timestamp="2026-12-31T00:00:00Z"))
                if u == OPENVSX_API_URL
                else _FakeResp(status=200, body=evil_vsix)
            )
            scanner.post_fn = ok_post
            self.assertEqual(scanner.scan(), [])
            after2 = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(after2["sources"][SOURCE_OPENVSX]["last_successfully_processed_version"], "1.14.0")


# ---------------------------------------------------------------------------
# IMP-10 Tests
# ---------------------------------------------------------------------------


class TestAntigravityJetBrainsScanner(unittest.TestCase):
    def _jb_zip(self, version: str, *, include_extra: bool = False) -> bytes:
        proto = _make_file_descriptor_b64(
            "frontend/agent.proto",
            "jb.agent",
            {"AgentState": [("status", 1, 9)]},
        )
        frontend_zip = _make_zip(
            {
                "app.js": (
                    f'fileDesc("{proto}"); '
                    + ('const flag = "enable_jb_frontend_stream";' if include_extra else "")
                ).encode("utf-8")
            }
        )
        plugin_xml = (
            f'<idea-plugin><id>fleet.ai.agent.antigravity</id><version>{version}</version>'
            f'<actions><action id="Antigravity.Open"/>'
            + ('<action id="Antigravity.RunDiff"/>' if include_extra else "")
            + "</actions></idea-plugin>"
        ).encode("utf-8")
        cls_bytes = b"\xca\xfe\xba\xbe" + b"https://dl.google.com/agy-extensions/releases/" + b"\x00"
        inner_jar = _make_zip({"META-INF/plugin.xml": plugin_xml, "com/google/Agy.class": cls_bytes})
        return _make_zip({"lib/antigravity.jar": inner_jar, "lib/frontend.zip": frontend_zip})

    def test_seed_nested_zip_frontend_zip_304_and_truncation_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "jb_state.json"
            z1_35302 = self._jb_zip("262.1102.17", include_extra=False)
            z1_35301 = _make_zip({"META-INF/plugin.xml": b"<idea-plugin><id>cloud</id></idea-plugin>"})
            u35302_url = JETBRAINS_UPDATES_URL_TMPL.format(pid="35302")
            u35301_url = JETBRAINS_UPDATES_URL_TMPL.format(pid="35301")

            state_map: Dict[str, Any] = {
                "35302_meta": json.dumps(
                    [{"id": 1225197, "version": "262.1102.17", "file": "35302/1225197/ag-262.1102.17.zip", "cdate": "1795153389000", "size": len(z1_35302)}]
                ).encode("utf-8"),
                "35301_meta": json.dumps(
                    [{"id": 1225167, "version": "262.1102.17", "file": "35301/1225167/cs-262.1102.17.zip", "cdate": "1795153384000", "size": len(z1_35301)}]
                ).encode("utf-8"),
                "35302_etag": '"jb1"',
                "blobs": {
                    "https://plugins.jetbrains.com/files/35302/1225197/ag-262.1102.17.zip": z1_35302,
                    "https://plugins.jetbrains.com/files/35301/1225167/cs-262.1102.17.zip": z1_35301,
                },
            }

            def handler(url: str, etag: Optional[str], lmod: Optional[str], hdrs: Optional[Dict[str, str]]) -> _FakeResp:
                if url == u35302_url:
                    if etag == state_map["35302_etag"]:
                        return _FakeResp(status=304, not_modified=True, etag=etag)
                    return _FakeResp(status=200, body=state_map["35302_meta"], etag=state_map["35302_etag"])
                if url == u35301_url:
                    return _FakeResp(status=200, body=state_map["35301_meta"], etag='"cs1"')
                blob = state_map["blobs"].get(url)
                if blob is None:
                    return _FakeResp(status=404)
                return _FakeResp(status=200, body=blob, headers={"Content-Length": str(len(blob))})

            t0 = datetime(2026, 12, 29, 10, 0, tzinfo=timezone.utc)
            scanner = AntigravityJetBrainsScanner(
                state_path=state_path, fetcher=_FakeFetcher(handler), now_fn=lambda: t0
            )
            # Silent seed
            self.assertEqual(scanner.scan(), [])
            for pid in JETBRAINS_PLUGIN_IDS:
                self.assertEqual(scanner.last_health[f"antigravity_jetbrains_{pid}"]["health_status"], "healthy")

            # Respect interval skips calls completely
            f_skip = _FakeFetcher(handler)
            scanner.fetcher = f_skip
            scanner.now_fn = lambda: t0 + timedelta(seconds=60)
            self.assertEqual(scanner.scan(respect_interval=True), [])
            self.assertEqual(f_skip.calls, [])

            # Advance past interval -> 304 skips ZIP download
            f_304 = _FakeFetcher(handler)
            scanner.fetcher = f_304
            scanner.now_fn = lambda: t0 + timedelta(hours=7)
            self.assertEqual(scanner.scan(respect_interval=True), [])
            self.assertFalse(any(u.endswith(".zip") for (u, _, _, _) in f_304.calls))

            # Truncated download fails safely and preserves baseline + ETag
            z2 = self._jb_zip("262.1200.01", include_extra=True)
            state_map["35302_meta"] = json.dumps(
                [{"id": 1226000, "version": "262.1200.01", "file": "35302/1226000/ag-262.1200.01.zip", "cdate": "1795999999000", "size": len(z2)}]
            ).encode("utf-8")
            state_map["35302_etag"] = '"jb2"'
            state_map["blobs"]["https://plugins.jetbrains.com/files/35302/1226000/ag-262.1200.01.zip"] = z2[: len(z2) // 2]
            self.assertEqual(scanner.scan(), [])
            saved = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(saved["sources"]["antigravity_jetbrains_35302"]["last_successfully_processed_version"], "262.1102.17#1225197")
            self.assertEqual(saved["sources"]["antigravity_jetbrains_35302"]["etag"], '"jb1"')

            # Retry with full ZIP succeeds and inspects nested JAR + frontend.zip
            state_map["blobs"]["https://plugins.jetbrains.com/files/35302/1226000/ag-262.1200.01.zip"] = z2
            cards = scanner.scan()
            self.assertEqual(len(cards), 1)
            card = cards[0]
            self.assertIn("lib/antigravity.jar", card["snapshot_summary"]["nested_archives"])
            self.assertIn("lib/frontend.zip", card["snapshot_summary"]["nested_archives"])
            self.assertIn("Antigravity.RunDiff", card["diff"]["field_diffs"]["commands"]["added"])
            self.assertIn("enable_jb_frontend_stream", card["diff"]["field_diffs"]["feature_flags"]["added"])
            self.assertTrue(
                any("dl.google.com/agy-extensions/releases" in u for u in card["snapshot_summary"]["backend_urls"])
            )

            # Malformed JSON & path traversal rejected safely
            state_map["35302_meta"] = b"{bad-json"
            state_map["35302_etag"] = '"jb3"'
            self.assertEqual(scanner.scan(), [])
            self.assertEqual(
                scanner.last_health["antigravity_jetbrains_35302"]["error_category"], "parse_error"
            )
            state_map["35302_meta"] = json.dumps(
                [{"id": 1226001, "version": "262.1200.02", "file": "../escape.zip", "cdate": "1796000000000", "size": 10}]
            ).encode("utf-8")
            self.assertEqual(scanner.scan(), [])
            self.assertEqual(
                json.loads(state_path.read_text(encoding="utf-8"))["sources"]["antigravity_jetbrains_35302"]["last_successfully_processed_version"],
                "262.1200.01#1226000",
            )


# ---------------------------------------------------------------------------
# IMP-11 Tests
# ---------------------------------------------------------------------------


class TestAntigravityEclipseScanner(unittest.TestCase):
    def test_poll_interval_guard(self) -> None:
        with self.assertRaises(ValueError):
            AntigravityEclipseScanner(poll_interval_seconds=3600)

    def test_composite_redirect_content_jar_fallback_and_errors(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "eclipse_state.json"

            comp_v1 = (
                "<?xml version='1.0' encoding='UTF-8'?>"
                "<repository name='AG' type='Composite' version='1.0.0'>"
                "<properties size='1'><property name='p2.timestamp' value='1797008939000'/></properties>"
                "<children size='1'><child location='../antigravity_eclipse_extension_20261130_00_RC01'/></children>"
                "</repository>"
            ).encode("utf-8")
            content_v1 = (
                "<?xml version='1.0' encoding='UTF-8'?>"
                "<repository name='AG' type='Local' version='1'>"
                "<properties size='1'><property name='p2.timestamp' value='1796936534000'/></properties>"
                "<units size='1'><unit id='com.google.agy.eclipse' version='1.2.1.v20261130-00-RC01'/></units>"
                "</repository>"
            ).encode("utf-8")
            artifacts_v1 = (
                "<?xml version='1.0' encoding='UTF-8'?>"
                "<repository name='AG' version='1'>"
                "<artifacts size='1'><artifact classifier='osgi.bundle' id='com.google.agy.eclipse' version='1.2.1.v20261130-00-RC01'/></artifacts>"
                "</repository>"
            ).encode("utf-8")
            jar_v1 = _make_zip(
                {
                    "META-INF/MANIFEST.MF": b"Bundle-SymbolicName: com.google.agy.eclipse\nBundle-Version: 1.2.1.v20261130-00-RC01\n",
                    "AgyDownloader.class": b"https://antigravity-cli-auto-updater-974169037036.us-central1.run.app/releases",
                }
            )

            base_rc1 = "https://dl.google.com/agy-extensions/eclipse/releases/antigravity_eclipse_extension_20261130_00_RC01/"
            base_rc2 = "https://dl.google.com/agy-extensions/eclipse/releases/antigravity_eclipse_extension_20261230_00_RC02/"
            cur: Dict[str, Any] = {
                "comp": comp_v1,
                "comp_etag": '"ec-1"',
                "files": {
                    f"{base_rc1}content.xml": content_v1,
                    f"{base_rc1}artifacts.xml": artifacts_v1,
                    f"{base_rc1}plugins/com.google.agy.eclipse_1.2.1.v20261130-00-RC01.jar": jar_v1,
                },
            }

            def handler(url: str, etag: Optional[str], lmod: Optional[str], hdrs: Optional[Dict[str, str]]) -> _FakeResp:
                if url == ECLIPSE_COMPOSITE_URL:
                    if etag == cur["comp_etag"]:
                        return _FakeResp(status=304, not_modified=True, etag=etag)
                    return _FakeResp(status=200, body=cur["comp"], etag=cur["comp_etag"])
                blob = cur["files"].get(url)
                if blob is None:
                    return _FakeResp(status=404)
                return _FakeResp(status=200, body=blob, headers={"Content-Length": str(len(blob))})

            t0 = datetime(2026, 12, 29, 0, 0, tzinfo=timezone.utc)
            scanner = AntigravityEclipseScanner(
                state_path=state_path, fetcher=_FakeFetcher(handler), now_fn=lambda: t0
            )
            # Silent baseline seed
            self.assertEqual(scanner.scan(), [])
            self.assertEqual(scanner.last_health[SOURCE_ECLIPSE]["health_status"], "healthy")

            # Unchanged composite returns 304 -> zero child fetches
            f_304 = _FakeFetcher(handler)
            scanner.fetcher = f_304
            self.assertEqual(scanner.scan(), [])
            self.assertEqual(len(f_304.calls), 1)

            # New RC02 dir where child content.xml fails -> preserves composite ETag & baseline!
            comp_v2 = (
                "<?xml version='1.0' encoding='UTF-8'?>"
                "<repository name='AG' type='Composite' version='1.0.0'>"
                "<properties size='1'><property name='p2.timestamp' value='1799000000000'/></properties>"
                "<children size='1'><child location='../antigravity_eclipse_extension_20261230_00_RC02'/></children>"
                "</repository>"
            ).encode("utf-8")
            cur["comp"] = comp_v2
            cur["comp_etag"] = '"ec-2"'
            self.assertEqual(scanner.scan(), [])
            saved = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(saved["sources"][SOURCE_ECLIPSE]["etag"], '"ec-1"')
            self.assertEqual(saved["sources"][SOURCE_ECLIPSE]["snapshot"]["rc_dir"], "antigravity_eclipse_extension_20261130_00_RC01")

            # Now serve content.jar (content.xml stays 404 to test fallback!) + updated JAR
            content_v2 = (
                "<?xml version='1.0' encoding='UTF-8'?>"
                "<repository name='AG' type='Local' version='1'>"
                "<properties size='1'><property name='p2.timestamp' value='1799000000000'/></properties>"
                "<units size='1'><unit id='com.google.agy.eclipse' version='1.3.0.v20261230-00-RC02'/></units>"
                "</repository>"
            ).encode("utf-8")
            artifacts_v2 = (
                "<?xml version='1.0' encoding='UTF-8'?>"
                "<repository name='AG' version='1'>"
                "<artifacts size='1'><artifact classifier='osgi.bundle' id='com.google.agy.eclipse' version='1.3.0.v20261230-00-RC02'/></artifacts>"
                "</repository>"
            ).encode("utf-8")
            jar_v2 = _make_zip(
                {
                    "META-INF/MANIFEST.MF": b"Bundle-SymbolicName: com.google.agy.eclipse\nBundle-Version: 1.3.0.v20261230-00-RC02\n",
                    "AgyDownloader.class": b"enable_eclipse_rc2_mode https://antigravity-cli-auto-updater-974169037036.us-central1.run.app/releases",
                }
            )
            cur["files"][f"{base_rc2}content.jar"] = _make_zip({"content.xml": content_v2})
            cur["files"][f"{base_rc2}artifacts.xml"] = artifacts_v2
            cur["files"][f"{base_rc2}plugins/com.google.agy.eclipse_1.3.0.v20261230-00-RC02.jar"] = jar_v2

            cards = scanner.scan()
            self.assertEqual(len(cards), 1)
            self.assertEqual(cards[0]["rc_dir"], "antigravity_eclipse_extension_20261230_00_RC02")
            self.assertEqual(cards[0]["new_version"], "1.3.0.v20261230-00-RC02")
            self.assertIn("enable_eclipse_rc2_mode", cards[0]["diff"]["field_diffs"]["feature_flags"]["added"])

            # Unsafe XML DTD entity rejected safely
            cur["comp"] = b"<!DOCTYPE foo [<!ENTITY xxe 'bad'>]><repository/>"
            cur["comp_etag"] = '"ec-3"'
            self.assertEqual(scanner.scan(), [])
            self.assertEqual(scanner.last_health[SOURCE_ECLIPSE]["error_category"], "parse_error")


# ---------------------------------------------------------------------------
# IMP-12 Tests
# ---------------------------------------------------------------------------


class TestAntigravityWebScanner(unittest.TestCase):
    def test_auth_boundaries_rejected(self) -> None:
        with self.assertRaises(ValueError):
            AntigravityWebScanner(shell_url="https://antigravity.google.com/app/private")
        with self.assertRaises(ValueError):
            AntigravityWebScanner(shell_url="https://accounts.google.com/")

    def test_extract_boq_shell_metadata_plain_and_escaped(self) -> None:
        url = "https://www.gstatic.com/_/mss/boq-jetski/_/js/k=boq-jetski.GoogleAntigravity.en_US.abc/d=1/excm=_b/m=_b"
        meta = extract_boq_shell_metadata(_make_boq_html("boq_antigravity-external-web_20261222.01_p0", url, escaped=True))
        self.assertEqual(meta["cfb2h"], "boq_antigravity-external-web_20261222.01_p0")
        self.assertEqual(meta["bundle_url"], url)
        # Passive Sign-In hyperlink on public landing shell must NOT trigger auth gate
        html_with_signin_link = (
            f'<html><head><script>W={{"cfb2h":"boq_antigravity-external-web_20261222.01_p0"}};</script>'
            f'<script src="{url}"></script></head>'
            f'<body><a aria-label="Sign in" href="https://accounts.google.com/ServiceLogin?passive=1209600">Sign in</a></body></html>'
        ).encode("utf-8")
        meta2 = extract_boq_shell_metadata(html_with_signin_link)
        self.assertEqual(meta2["cfb2h"], "boq_antigravity-external-web_20261222.01_p0")
        # Actual login form gate MUST be detected and rejected
        with self.assertRaises(ValueError):
            extract_boq_shell_metadata(b"<html><form action='https://accounts.google.com/ServiceLogin'></form></html>")

    def test_seed_skip_diff_staged_labeling_and_failure_preservation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "web_state.json"
            url_1 = "https://www.gstatic.com/_/mss/boq-jetski/_/js/k=boq-jetski.GoogleAntigravity.en_US.v1/d=1/excm=_b/m=_b"
            url_2 = "https://www.gstatic.com/_/mss/boq-jetski/_/js/k=boq-jetski.GoogleAntigravity.en_US.v2/d=1/excm=_b/m=_b"
            url_3 = "https://www.gstatic.com/_/mss/boq-jetski/_/js/k=boq-jetski.GoogleAntigravity.en_US.v3/d=1/excm=_b/m=_b"

            p1 = _make_file_descriptor_b64(
                "third_party/jetski/config_pb/config.proto",
                "exa.config_pb",
                {"UserConfig": [("plugins", 1, 9)]},
                {"ModelEnum": [("MODEL_TIER_FLASH", 1)]},
            )
            bundle_1 = f'fileDesc("{p1}");\n'.encode("utf-8")

            p2 = _make_file_descriptor_b64(
                "third_party/jetski/config_pb/config.proto",
                "exa.config_pb",
                {
                    "UserConfig": [("plugins", 1, 9), ("workspace_label", 2, 9)],
                    "RemoteAgentModelFallbackPolicy": [("quota_fallback_threshold_percent", 1, 5)],
                },
                {
                    "ModelEnum": [
                        ("MODEL_TIER_FLASH", 1),
                        ("MODEL_PLACEHOLDER_M123", 2),
                    ]
                },
            )
            bundle_2 = (
                f'fileDesc("{p2}");\n'
                'const flag = "enable_web_staged_panel";\n'
                'const m = "gemini-9-preview";\n'
            ).encode("utf-8")

            cur: Dict[str, Any] = {
                "html": _make_boq_html("boq_antigravity-external-web_20261222.01_p0", url_1),
                "html_etag": '"h1"',
                "bundles": {url_1: bundle_1, url_2: bundle_2, url_3: bundle_2},
                "force_shell": None,
                "force_bundle": None,
            }

            def handler(url: str, etag: Optional[str], lmod: Optional[str], hdrs: Optional[Dict[str, str]]) -> _FakeResp:
                # Guarantee zero auth headers are ever sent
                for forbidden in ("authorization", "cookie", "x-api-key"):
                    assert forbidden not in {k.lower() for k in (hdrs or {})}
                if url == ANTIGRAVITY_WEB_URL:
                    if cur["force_shell"] is not None:
                        return cur["force_shell"]
                    if etag == cur["html_etag"]:
                        return _FakeResp(status=304, not_modified=True, etag=etag)
                    return _FakeResp(status=200, body=cur["html"], etag=cur["html_etag"])
                if cur["force_bundle"] is not None:
                    return cur["force_bundle"]
                blob = cur["bundles"].get(url)
                if blob is None:
                    return _FakeResp(status=404)
                return _FakeResp(status=200, body=blob, headers={"Content-Length": str(len(blob))})

            t0 = datetime(2026, 12, 29, 8, 0, tzinfo=timezone.utc)
            scanner = AntigravityWebScanner(
                state_path=state_path, fetcher=_FakeFetcher(handler), now_fn=lambda: t0
            )
            # 1) Silent baseline seed
            self.assertEqual(scanner.scan(), [])
            health = scanner.last_health[SOURCE_ANTIGRAVITY_WEB]
            for f in REQUIRED_HEALTH_FIELDS:
                self.assertIn(f, health)
            self.assertEqual(health["health_status"], "healthy")

            # 2) HTTP 304 skips m=_b completely
            f_304 = _FakeFetcher(handler)
            scanner.fetcher = f_304
            self.assertEqual(scanner.scan(), [])
            self.assertEqual([u for (u, _, _, _) in f_304.calls], [ANTIGRAVITY_WEB_URL])

            # 3) HTTP 200 HTML with unchanged cfb2h & URL skips downloading/parsing m=_b!
            cur["html_etag"] = '"h1-new-etag-same-build"'
            f_same = _FakeFetcher(handler)
            scanner.fetcher = f_same
            self.assertEqual(scanner.scan(), [])
            self.assertEqual([u for (u, _, _, _) in f_same.calls], [ANTIGRAVITY_WEB_URL])

            # 4) Changed cfb2h with truncated m=_b preserves prior baseline & ETag!
            cur["html"] = _make_boq_html("boq_antigravity-external-web_20261229.01_p0", url_2)
            cur["html_etag"] = '"h2"'
            cur["force_bundle"] = _FakeResp(
                status=200, body=bundle_2[:30], headers={"Content-Length": str(len(bundle_2))}
            )
            self.assertEqual(scanner.scan(), [])
            saved_fail = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(saved_fail["sources"][SOURCE_ANTIGRAVITY_WEB]["cfb2h"], "boq_antigravity-external-web_20261222.01_p0")
            self.assertEqual(saved_fail["sources"][SOURCE_ANTIGRAVITY_WEB]["etag"], '"h1-new-etag-same-build"')

            # 5) Changed cfb2h with HTML error page returned for m=_b also preserves baseline
            cur["force_bundle"] = _FakeResp(status=200, body=b"<!doctype html><html>error</html>")
            self.assertEqual(scanner.scan(), [])
            self.assertEqual(
                scanner.last_health[SOURCE_ANTIGRAVITY_WEB]["error_category"], "parse_error"
            )

            # 6) Auth redirect on shell stops cleanly without advancing baseline
            cur["force_bundle"] = None
            cur["force_shell"] = _FakeResp(
                status=200,
                body=b"<html>signin</html>",
                final_url="https://accounts.google.com/ServiceLogin?continue=https://antigravity.google.com/",
            )
            self.assertEqual(scanner.scan(), [])
            self.assertEqual(
                scanner.last_health[SOURCE_ANTIGRAVITY_WEB]["error_category"], "auth_redirect"
            )
            self.assertEqual(scanner.last_health[SOURCE_ANTIGRAVITY_WEB]["health_status"], "unavailable")

            # 7) Valid full m=_b succeeds: emits diff with explicit public_interface vs staged_development_reference + A5 caveat
            cur["force_shell"] = None
            cards = scanner.scan()
            self.assertEqual(len(cards), 1)
            card = cards[0]
            self.assertTrue(card["schema_only"])
            self.assertIn("A5", card["runtime_caveat"])
            self.assertFalse(card["is_metadata_only_change"])
            pub_ids = [r["identifier"] for r in card["reference_scopes"]["public_interface"]]
            staged_ids = [r["identifier"] for r in card["reference_scopes"]["staged_development_reference"]]
            self.assertTrue(any("workspace_label" in x or "RemoteAgent" in x for x in pub_ids + staged_ids))
            self.assertTrue(any("MODEL_PLACEHOLDER_M123" in x for x in staged_ids))
            self.assertTrue(any("RemoteAgentModelFallbackPolicy" in x for x in staged_ids))

            # 8) Metadata-only cfb2h bump (identical schema) tagged metadata_only_update
            cur["html"] = _make_boq_html("boq_antigravity-external-web_20261230.01_p0", url_3)
            cur["html_etag"] = '"h3"'
            cards_meta = scanner.scan()
            self.assertEqual(len(cards_meta), 1)
            self.assertTrue(cards_meta[0]["is_metadata_only_change"])
            self.assertEqual(cards_meta[0]["findings"][0]["classification"], "metadata_only_update")


# ---------------------------------------------------------------------------
# Wave 2 Hardening Tests (Cache, Legacy Migration, Fallbacks, Health Clamping)
# ---------------------------------------------------------------------------


def _make_large_proto_js(prefix: str, count: int = 80) -> bytes:
    """Create a large JS bundle with many valid FileDescriptorProto blobs."""
    parts: List[str] = []
    for i in range(count):
        fields = [(f"field_{j}_descriptor_name", j + 1, 9) for j in range(12)]
        enums = {f"Enum_{i}": [(f"MODEL_ENUM_{i}_{k}", k) for k in range(10)]}
        b64 = _make_file_descriptor_b64(
            f"third_party/jetski/{prefix}_{i}.proto",
            f"exa.{prefix}_{i}",
            {f"Message_{i}": fields},
            enums,
        )
        parts.append(f'fileDesc("{b64}");')
    return "\n".join(parts).encode("utf-8")


class TestWave2Hardening(unittest.TestCase):
    def test_ext_state_compact_under_250kb_and_cache_resilience(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            state_path = td_path / "ext_state.json"
            large_js = _make_large_proto_js("ext_big", count=80).decode("utf-8")
            vsix_v1 = _make_vscode_vsix(
                "1.14.0",
                commands=[f"antigravity.cmd{i}" for i in range(60)],
                settings=[f"antigravity.set{i}" for i in range(30)],
                changelog="# 1.14.0\nLarge AST",
                js_extra=large_js,
            )
            vs_v1 = _make_vs_vsix("1.0.261130.0", ["Antigravity.Start"])
            vsc_url = "https://Google.gallerycdn.vsassets.io/extensions/google/google-antigravity/1.14.0/Microsoft.VisualStudio.Services.VSIXPackage"
            ovx_url = "https://open-vsx.org/api/Google/google-antigravity/1.14.0/file/Google.google-antigravity-1.14.0.vsix"
            vs_url = "https://Google.gallerycdn.vsassets.io/extensions/google/googleantigravity/1.0.261130.0/Microsoft.VisualStudio.Ide.Payload"

            cur: Dict[str, Any] = {
                "vsc_ver": "1.14.0",
                "ovx_ver": "1.14.0",
                "vsc_url": vsc_url,
                "ovx_url": ovx_url,
                "ovx_ts": "2026-12-03T20:28:05Z",
                "ovx_etag": '"ovx-h1"',
                "blobs": {vsc_url: vsix_v1, ovx_url: vsix_v1, vs_url: vs_v1},
                "force_ovx_304": False,
                "force_ovx_vsix": None,
                "pause_vsc": False,
            }

            def post_fn(url: str, payload: Dict[str, Any]) -> _FakeResp:
                eid = payload["filters"][0]["criteria"][0]["value"]
                if eid == VSCODE_EXTENSION_ID:
                    if cur["pause_vsc"]:
                        return _FakeResp(status=503, error="paused_for_test")
                    return _FakeResp(status=200, body=_vs_payload(eid, cur["vsc_ver"], cur["vsc_url"]))
                return _FakeResp(status=200, body=_vs_payload(eid, "1.0.261130.0", vs_url))

            def get_fn(url: str, etag: Optional[str], lmod: Optional[str], hdrs: Optional[Dict[str, str]]) -> _FakeResp:
                if url == OPENVSX_API_URL:
                    if cur["force_ovx_304"]:
                        return _FakeResp(status=304, not_modified=True, etag=etag or "")
                    return _FakeResp(
                        status=200,
                        body=_openvsx_payload(cur["ovx_ver"], cur["ovx_url"], timestamp=cur["ovx_ts"]),
                        etag=cur["ovx_etag"],
                    )
                if url == cur["ovx_url"] and cur["force_ovx_vsix"] is not None:
                    return cur["force_ovx_vsix"]
                blob = cur["blobs"].get(url)
                if blob is None:
                    return _FakeResp(status=404)
                return _FakeResp(status=200, body=blob, headers={"Content-Length": str(len(blob))})

            t0 = datetime(2026, 12, 29, 12, 0, tzinfo=timezone.utc)
            scanner = AntigravityExtensionsScanner(
                state_path=state_path, fetcher=_FakeFetcher(get_fn), post_fn=post_fn, now_fn=lambda: t0
            )
            self.assertEqual(scanner.scan(), [])

            # State JSON must be compact (< 250 KB) with compressed `.cache/artifacts/*.json.gz`
            state_size = state_path.stat().st_size
            self.assertLess(state_size, 250_000, f"ext_state.json too large: {state_size} B")
            saved = json.loads(state_path.read_text(encoding="utf-8"))
            ast_ptr = saved["sources"][SOURCE_OPENVSX]["ast_cache_sha256"]
            self.assertTrue(ast_ptr)
            self.assertNotIn("protos", saved["sources"][SOURCE_OPENVSX]["snapshot"])
            for prov in saved["sha256_provenance"].values():
                self.assertNotIn("snapshot", prov)
                self.assertTrue(prov["ast_cache_sha256"])

            gz_path = td_path / ".cache" / "artifacts" / ast_ptr[:2] / f"{ast_ptr}.json.gz"
            self.assertTrue(gz_path.is_file())

            # 1) Cache eviction (delete .json.gz) on 304 -> degraded, coverage <= 0.5, no crash!
            gz_path.unlink()
            cur["pause_vsc"] = True
            cur["force_ovx_304"] = True
            self.assertEqual(scanner.scan(), [])
            h_evict = scanner.last_health[SOURCE_OPENVSX]
            self.assertEqual(h_evict["health_status"], "degraded")
            self.assertLessEqual(h_evict["coverage_completeness"], 0.5)
            self.assertTrue(h_evict["metadata_check_ok"])
            self.assertTrue(h_evict["deep_inspection_required"])
            self.assertFalse(h_evict["deep_inspection_ok"])
            self.assertIn("deep_inspection_failed", h_evict["anomalies"])
            self.assertEqual(h_evict["error_category"], "cache_missing")

            # 2) Auto-heal on unchanged 200 -> re-fetches VSIX, recreates .json.gz, 0 alerts, healthy!
            cur["force_ovx_304"] = False
            self.assertEqual(scanner.scan(), [])
            self.assertTrue(gz_path.is_file())
            self.assertEqual(scanner.last_health[SOURCE_OPENVSX]["health_status"], "healthy")
            self.assertEqual(scanner.last_health[SOURCE_OPENVSX]["coverage_completeness"], 1.0)

            # 3) Corrupted cache on 304 -> degraded, error_category == cache_corrupted, no crash!
            gz_path.write_bytes(b"corrupt-not-gzip-data")
            cur["force_ovx_304"] = True
            self.assertEqual(scanner.scan(), [])
            h_corr = scanner.last_health[SOURCE_OPENVSX]
            self.assertEqual(h_corr["health_status"], "degraded")
            self.assertLessEqual(h_corr["coverage_completeness"], 0.5)
            self.assertEqual(h_corr["error_category"], "cache_corrupted")
            self.assertIn("deep_inspection_failed", h_corr["anomalies"])

            # 4) Corrupted cache on version bump -> rebuilds baseline safely, NO bogus added commands!
            cur["force_ovx_304"] = False
            cur["pause_vsc"] = False
            vsix_v2 = _make_vscode_vsix(
                "1.15.0",
                commands=[f"antigravity.cmd{i}" for i in range(61)],
                settings=[f"antigravity.set{i}" for i in range(30)],
                changelog="# 1.15.0",
                js_extra=large_js,
            )
            ovx_url_2 = "https://open-vsx.org/api/Google/google-antigravity/1.15.0/file/Google.google-antigravity-1.15.0.vsix"
            cur["ovx_ver"] = "1.15.0"
            cur["ovx_url"] = ovx_url_2
            cur["ovx_ts"] = "2026-12-30T08:00:00Z"
            cur["ovx_etag"] = '"ovx-h2"'
            cur["blobs"][ovx_url_2] = vsix_v2
            cards_rebuilt = scanner.scan()
            self.assertEqual(len(cards_rebuilt), 1)
            self.assertTrue(cards_rebuilt[0].get("cache_rebuilt"))
            self.assertEqual(cards_rebuilt[0].get("baseline_cache_status"), "corrupted")
            self.assertEqual(cards_rebuilt[0]["diff"]["field_diffs"], {})
            h_rebuilt = scanner.last_health[SOURCE_OPENVSX]
            self.assertEqual(h_rebuilt["health_status"], "degraded")
            self.assertLessEqual(h_rebuilt["coverage_completeness"], 0.5)
            self.assertFalse(h_rebuilt["deep_inspection_ok"])
            self.assertIn("deep_inspection_failed", h_rebuilt["anomalies"])

            # 5) Metadata 200 + deep VSIX failure -> degraded, <=0.5, baseline NOT advanced!
            ovx_url_3 = "https://open-vsx.org/api/Google/google-antigravity/1.16.0/file/Google.google-antigravity-1.16.0.vsix"
            cur["ovx_ver"] = "1.16.0"
            cur["ovx_url"] = ovx_url_3
            cur["ovx_ts"] = "2026-12-31T08:00:00Z"
            cur["ovx_etag"] = '"ovx-h3"'
            cur["force_ovx_vsix"] = _FakeResp(status=500, error="server_error")
            self.assertEqual(scanner.scan(), [])
            h_deep_fail = scanner.last_health[SOURCE_OPENVSX]
            self.assertTrue(h_deep_fail["metadata_check_ok"])
            self.assertTrue(h_deep_fail["deep_inspection_required"])
            self.assertFalse(h_deep_fail["deep_inspection_ok"])
            self.assertNotEqual(h_deep_fail["health_status"], "healthy")
            self.assertLessEqual(h_deep_fail["coverage_completeness"], 0.5)
            self.assertIn("deep_inspection_failed", h_deep_fail["anomalies"])
            saved_after = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(saved_after["sources"][SOURCE_OPENVSX]["last_successfully_processed_version"], "1.15.0")

    def test_ext_legacy_inline_ast_migration_preserves_dedupe_and_diff(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            state_path = td_path / "ext_state.json"
            import hashlib

            vsix_v1 = _make_vscode_vsix(
                "1.14.0",
                commands=["antigravity.base"],
                settings=["antigravity.opt"],
                changelog="# 1.14.0",
                js_extra=_make_large_proto_js("legacy", count=60).decode("utf-8"),
            )
            v1_sha = hashlib.sha256(vsix_v1).hexdigest()
            from tracker.antigravity_extensions import _inspect_zip_recursive

            full_v1 = _inspect_zip_recursive(vsix_v1, archive_name="Google.google-antigravity-1.14.0.vsix", version="1.14.0")
            legacy_state = {
                "sources": {
                    SOURCE_OPENVSX: {
                        "last_attempted_check": "2026-12-20T00:00:00Z",
                        "last_successful_check": "2026-12-20T00:00:00Z",
                        "last_meaningful_change": "2026-12-20T00:00:00Z",
                        "current_observed_version": "1.14.0",
                        "last_successfully_processed_version": "1.14.0",
                        "consecutive_failures": 0,
                        "error_category": "",
                        "coverage_completeness": 1.0,
                        "etag": '"leg-1"',
                        "last_modified": "",
                        "last_sha256": v1_sha,
                        "last_timestamp": "2026-12-20T00:00:00Z",
                        "snapshot": full_v1,
                        "health": {},
                        "baseline_seeded": True,
                    },
                    SOURCE_VSCODE: {
                        "last_attempted_check": "2026-12-20T00:00:00Z",
                        "last_successful_check": "2026-12-20T00:00:00Z",
                        "last_meaningful_change": "2026-12-20T00:00:00Z",
                        "current_observed_version": "1.14.0",
                        "last_successfully_processed_version": "1.14.0",
                        "consecutive_failures": 0,
                        "error_category": "",
                        "coverage_completeness": 1.0,
                        "etag": "",
                        "last_modified": "",
                        "last_sha256": v1_sha,
                        "last_timestamp": "2026-12-20T00:00:00Z",
                        "snapshot": full_v1,
                        "health": {},
                        "baseline_seeded": True,
                    },
                },
                "sha256_provenance": {
                    v1_sha: {
                        "first_seen_at": "2026-12-19T00:00:00Z",
                        "first_seen_marketplace": "openvsx",
                        "marketplaces": ["openvsx"],
                        "versions": {"openvsx": "1.14.0"},
                        "extension_id": "Google.google-antigravity",
                        "snapshot": full_v1,
                    }
                },
                "correlator": {},
            }
            state_path.write_text(json.dumps(legacy_state), encoding="utf-8")
            legacy_size = state_path.stat().st_size
            self.assertGreater(legacy_size, 50_000)

            # Bump OpenVSX to 1.15.0 adding ONE command; VS Code still 1.14.0 (deduped!)
            vsix_v2 = _make_vscode_vsix(
                "1.15.0",
                commands=["antigravity.base", "antigravity.newAfterMigration"],
                settings=["antigravity.opt"],
                changelog="# 1.15.0",
                js_extra=_make_large_proto_js("legacy", count=60).decode("utf-8"),
            )
            ovx_url_2 = "https://open-vsx.org/api/Google/google-antigravity/1.15.0/file/Google.google-antigravity-1.15.0.vsix"
            vsc_url_1 = "https://Google.gallerycdn.vsassets.io/extensions/google/google-antigravity/1.14.0/Microsoft.VisualStudio.Services.VSIXPackage"
            vs_url_1 = "https://Google.gallerycdn.vsassets.io/extensions/google/googleantigravity/1.0.261130.0/Microsoft.VisualStudio.Ide.Payload"

            def post_fn(url: str, payload: Dict[str, Any]) -> _FakeResp:
                eid = payload["filters"][0]["criteria"][0]["value"]
                if eid == VSCODE_EXTENSION_ID:
                    return _FakeResp(status=200, body=_vs_payload(eid, "1.14.0", vsc_url_1, "2026-12-20T00:00:00Z"))
                return _FakeResp(status=503, error="skip_vs")

            def get_fn(url: str, etag: Optional[str], lmod: Optional[str], hdrs: Optional[Dict[str, str]]) -> _FakeResp:
                if url == OPENVSX_API_URL:
                    return _FakeResp(
                        status=200,
                        body=_openvsx_payload("1.15.0", ovx_url_2, timestamp="2026-12-30T00:00:00Z"),
                        etag='"leg-2"',
                    )
                if url == ovx_url_2:
                    return _FakeResp(status=200, body=vsix_v2)
                return _FakeResp(status=404)

            scanner = AntigravityExtensionsScanner(
                state_path=state_path, fetcher=_FakeFetcher(get_fn), post_fn=post_fn
            )
            cards = scanner.scan()
            self.assertEqual(len(cards), 1)
            self.assertEqual(
                cards[0]["diff"]["field_diffs"]["commands"]["added"],
                ["antigravity.newAfterMigration"],
            )
            migrated = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertLess(state_path.stat().st_size, 250_000)
            self.assertLess(state_path.stat().st_size, legacy_size // 5)
            # Legacy first_seen_at preserved verbatim!
            self.assertEqual(migrated["sha256_provenance"][v1_sha]["first_seen_at"], "2026-12-19T00:00:00Z")
            self.assertNotIn("snapshot", migrated["sha256_provenance"][v1_sha])
            self.assertNotIn("protos", migrated["sources"][SOURCE_OPENVSX]["snapshot"])

    def test_web_state_compact_legacy_migration_and_cache_resilience(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            state_path = td_path / "web_state.json"
            url_1 = "https://www.gstatic.com/_/mss/boq-jetski/_/js/k=boq-jetski.GoogleAntigravity.en_US.w1/d=1/excm=_b/m=_b"
            url_2 = "https://www.gstatic.com/_/mss/boq-jetski/_/js/k=boq-jetski.GoogleAntigravity.en_US.w2/d=1/excm=_b/m=_b"
            bundle_1 = _make_large_proto_js("webbig", count=80)
            bundle_2 = bundle_1 + b'\nconst f = "enable_web_migrated_flag";\n'

            # Seed legacy inline-AST web_state.json directly
            from tracker.antigravity_web import _extract_web_bundle_snapshot

            full_web_1 = _extract_web_bundle_snapshot(
                bundle_1, cfb2h="boq_antigravity-external-web_20261220.01_p0", bundle_url=url_1
            )
            legacy_web = {
                "sources": {
                    SOURCE_ANTIGRAVITY_WEB: {
                        "last_attempted_check": "2026-12-20T00:00:00Z",
                        "last_successful_check": "2026-12-20T00:00:00Z",
                        "last_meaningful_change": "2026-12-20T00:00:00Z",
                        "current_observed_version": "boq_antigravity-external-web_20261220.01_p0",
                        "last_successfully_processed_version": "boq_antigravity-external-web_20261220.01_p0",
                        "consecutive_failures": 0,
                        "error_category": "",
                        "coverage_completeness": 1.0,
                        "etag": '"wh1"',
                        "last_modified": "",
                        "cfb2h": "boq_antigravity-external-web_20261220.01_p0",
                        "bundle_url": url_1,
                        "bundle_sha256": full_web_1["bundle_sha256"],
                        "bundle_bytes": len(bundle_1),
                        "snapshot": full_web_1,
                        "health": {},
                        "baseline_seeded": True,
                    }
                }
            }
            state_path.write_text(json.dumps(legacy_web), encoding="utf-8")
            legacy_sz = state_path.stat().st_size
            self.assertGreater(legacy_sz, 100_000)

            cur: Dict[str, Any] = {
                "html": _make_boq_html("boq_antigravity-external-web_20261229.01_p0", url_2),
                "etag": '"wh2"',
                "bundle": bundle_2,
                "force_304": False,
                "force_bundle": None,
            }

            def handler(url: str, etag: Optional[str], lmod: Optional[str], hdrs: Optional[Dict[str, str]]) -> _FakeResp:
                if url == ANTIGRAVITY_WEB_URL:
                    if cur["force_304"]:
                        return _FakeResp(status=304, not_modified=True, etag=etag or "")
                    return _FakeResp(status=200, body=cur["html"], etag=cur["etag"])
                if cur["force_bundle"] is not None:
                    return cur["force_bundle"]
                return _FakeResp(status=200, body=cur["bundle"], headers={"Content-Length": str(len(cur["bundle"]))})

            scanner = AntigravityWebScanner(state_path=state_path, fetcher=_FakeFetcher(handler))
            cards = scanner.scan()
            self.assertEqual(len(cards), 1)
            self.assertIn(
                "enable_web_migrated_flag",
                cards[0]["diff"]["field_diffs"]["feature_flags"]["added"],
            )
            self.assertLess(state_path.stat().st_size, 250_000)
            self.assertLess(state_path.stat().st_size, legacy_sz // 10)
            saved = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertNotIn("protos", saved["sources"][SOURCE_ANTIGRAVITY_WEB]["snapshot"])
            ast_ptr = saved["sources"][SOURCE_ANTIGRAVITY_WEB]["ast_cache_sha256"]
            gz_path = td_path / ".cache" / "artifacts" / ast_ptr[:2] / f"{ast_ptr}.json.gz"
            self.assertTrue(gz_path.is_file())

            # Evicted cache on 304 -> degraded, <=0.5, no crash
            gz_path.unlink()
            cur["force_304"] = True
            self.assertEqual(scanner.scan(), [])
            hw = scanner.last_health[SOURCE_ANTIGRAVITY_WEB]
            self.assertEqual(hw["health_status"], "degraded")
            self.assertLessEqual(hw["coverage_completeness"], 0.5)
            self.assertTrue(hw["metadata_check_ok"])
            self.assertTrue(hw["deep_inspection_required"])
            self.assertFalse(hw["deep_inspection_ok"])
            self.assertIn("deep_inspection_failed", hw["anomalies"])

            # Auto-heal on unchanged 200 -> re-downloads m=_b, 0 alerts, healthy
            cur["force_304"] = False
            self.assertEqual(scanner.scan(), [])
            self.assertTrue(gz_path.is_file())
            self.assertEqual(scanner.last_health[SOURCE_ANTIGRAVITY_WEB]["health_status"], "healthy")

            # Corrupted cache on 304 -> degraded cache_corrupted
            gz_path.write_bytes(b"bad-gz")
            cur["force_304"] = True
            self.assertEqual(scanner.scan(), [])
            self.assertEqual(scanner.last_health[SOURCE_ANTIGRAVITY_WEB]["error_category"], "cache_corrupted")

            # Metadata 200 + truncated m=_b -> degraded, <=0.5, baseline preserved
            cur["force_304"] = False
            cur["html"] = _make_boq_html("boq_antigravity-external-web_20261231.01_p0", url_2)
            cur["etag"] = '"wh3"'
            cur["force_bundle"] = _FakeResp(status=200, body=bundle_2[:10], headers={"Content-Length": str(len(bundle_2))})
            self.assertEqual(scanner.scan(), [])
            hf = scanner.last_health[SOURCE_ANTIGRAVITY_WEB]
            self.assertTrue(hf["metadata_check_ok"])
            self.assertTrue(hf["deep_inspection_required"])
            self.assertFalse(hf["deep_inspection_ok"])
            self.assertNotEqual(hf["health_status"], "healthy")
            self.assertLessEqual(hf["coverage_completeness"], 0.5)
            self.assertIn("deep_inspection_failed", hf["anomalies"])
            saved_f = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(
                saved_f["sources"][SOURCE_ANTIGRAVITY_WEB]["last_successfully_processed_version"],
                "boq_antigravity-external-web_20261229.01_p0",
            )

    def test_eclipse_404_fallback_uses_real_conditional_fetcher_zero_errors(self) -> None:
        from unittest import mock
        import urllib.error
        from tracker.artifact_extractor import ConditionalFetcher, MetricsRecorder

        comp_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            "<repository name='AG' type='Composite' version='1.0.0'>"
            "<properties size='1'><property name='p2.timestamp' value='1797008939000'/></properties>"
            "<children size='1'><child location='../antigravity_eclipse_extension_20261130_00_RC01'/></children>"
            "</repository>"
        ).encode("utf-8")
        content_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            "<repository name='AG' type='Local' version='1'>"
            "<properties size='1'><property name='p2.timestamp' value='1796936534000'/></properties>"
            "<units size='1'><unit id='com.google.agy.eclipse' version='1.2.1.v20261130-00-RC01'/></units>"
            "</repository>"
        ).encode("utf-8")
        artifacts_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            "<repository name='AG' version='1'>"
            "<artifacts size='1'><artifact classifier='osgi.bundle' id='com.google.agy.eclipse' version='1.2.1.v20261130-00-RC01'/></artifacts>"
            "</repository>"
        ).encode("utf-8")
        base_rc1 = "https://dl.google.com/agy-extensions/eclipse/releases/antigravity_eclipse_extension_20261130_00_RC01/"
        jar_v1 = _make_zip({"META-INF/MANIFEST.MF": b"Bundle-Version: 1.2.1.v20261130-00-RC01\n"})
        content_jar = _make_zip({"content.xml": content_xml})

        class _UrlResp:
            def __init__(self, data: bytes, url: str) -> None:
                self._bio = io.BytesIO(data)
                self.status = 200
                self.url = url
                self.headers = {"Content-Length": str(len(data))}

            def read(self, amt: int = -1) -> bytes:
                return self._bio.read() if amt is None or amt < 0 else self._bio.read(amt)

            def __enter__(self) -> "_UrlResp":
                return self

            def __exit__(self, *args: Any) -> None:
                return None

        routes: Dict[str, Any] = {
            ECLIPSE_COMPOSITE_URL: comp_xml,
            f"{base_rc1}content.jar": content_jar,
            f"{base_rc1}artifacts.xml": artifacts_xml,
            f"{base_rc1}plugins/com.google.agy.eclipse_1.2.1.v20261130-00-RC01.jar": jar_v1,
        }

        def fake_urlopen(req: Any, timeout: float = 20.0, context: Any = None) -> _UrlResp:
            u = req.full_url if hasattr(req, "full_url") else str(req)
            if u not in routes:
                raise urllib.error.HTTPError(u, 404, "Not Found", hdrs={}, fp=io.BytesIO(b""))
            return _UrlResp(routes[u], u)

        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "eclipse_state.json"
            metrics = MetricsRecorder()
            fetcher = ConditionalFetcher(timeout=10.0, max_retries=1, metrics=metrics)
            scanner = AntigravityEclipseScanner(
                state_path=state_path, fetcher=fetcher, metrics=metrics
            )
            with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
                self.assertEqual(scanner.scan(), [])
            self.assertEqual(metrics.errors, 0)
            self.assertEqual(metrics.fallback_events, 1)
            h = scanner.last_health[SOURCE_ECLIPSE]
            self.assertEqual(h["health_status"], "healthy")
            self.assertEqual(h["fallback_events"], 1)
            self.assertTrue(h["metadata_check_ok"])
            self.assertTrue(h["deep_inspection_ok"])
            self.assertTrue(h["deep_inspection_required"])
            self.assertLess(state_path.stat().st_size, 250_000)

            # Metadata 200 + plugin JAR HTTP 500 -> degraded, <=0.5, baseline NOT advanced!
            def fail_jar_urlopen(req: Any, timeout: float = 20.0, context: Any = None) -> _UrlResp:
                u = req.full_url if hasattr(req, "full_url") else str(req)
                if u.endswith(".jar") and "plugins/" in u:
                    raise urllib.error.HTTPError(u, 500, "Server Error", hdrs={}, fp=io.BytesIO(b""))
                if u == ECLIPSE_COMPOSITE_URL:
                    return _UrlResp(
                        comp_xml.replace(b"1797008939000", b"1798000000000"), u
                    )
                if u not in routes:
                    raise urllib.error.HTTPError(u, 404, "Not Found", hdrs={}, fp=io.BytesIO(b""))
                return _UrlResp(routes[u], u)

            with mock.patch("urllib.request.urlopen", side_effect=fail_jar_urlopen):
                self.assertEqual(scanner.scan(), [])
            hf = scanner.last_health[SOURCE_ECLIPSE]
            self.assertTrue(hf["metadata_check_ok"])
            self.assertTrue(hf["deep_inspection_required"])
            self.assertFalse(hf["deep_inspection_ok"])
            self.assertNotEqual(hf["health_status"], "healthy")
            self.assertLessEqual(hf["coverage_completeness"], 0.5)
            self.assertIn("deep_inspection_failed", hf["anomalies"])
            saved = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(saved["sources"][SOURCE_ECLIPSE]["snapshot"]["p2_timestamp"], "1797008939000")

    def test_eclipse_404_with_content_length_falls_back_to_content_and_artifacts_jar(self) -> None:
        from unittest import mock
        import urllib.error
        from tracker.artifact_extractor import ConditionalFetcher, MetricsRecorder

        comp_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            "<repository name='AG' type='Composite' version='1.0.0'>"
            "<properties size='1'><property name='p2.timestamp' value='1797008939000'/></properties>"
            "<children size='1'><child location='../antigravity_eclipse_extension_20261130_00_RC01'/></children>"
            "</repository>"
        ).encode("utf-8")
        content_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            "<repository name='AG' type='Local' version='1'>"
            "<properties size='1'><property name='p2.timestamp' value='1796936534000'/></properties>"
            "<units size='1'><unit id='com.google.agy.eclipse' version='1.2.1.v20261130-00-RC01'/></units>"
            "</repository>"
        ).encode("utf-8")
        artifacts_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            "<repository name='AG' version='1'>"
            "<artifacts size='1'><artifact classifier='osgi.bundle' id='com.google.agy.eclipse' version='1.2.1.v20261130-00-RC01'/></artifacts>"
            "</repository>"
        ).encode("utf-8")
        base_rc1 = "https://dl.google.com/agy-extensions/eclipse/releases/antigravity_eclipse_extension_20261130_00_RC01/"
        jar_v1 = _make_zip({"META-INF/MANIFEST.MF": b"Bundle-Version: 1.2.1.v20261130-00-RC01\n"})
        content_jar = _make_zip({"content.xml": content_xml})
        artifacts_jar = _make_zip({"artifacts.xml": artifacts_xml})

        class _UrlResp:
            def __init__(self, data: bytes, url: str) -> None:
                self._bio = io.BytesIO(data)
                self.status = 200
                self.url = url
                self.headers = {"Content-Length": str(len(data))}

            def read(self, amt: int = -1) -> bytes:
                return self._bio.read() if amt is None or amt < 0 else self._bio.read(amt)

            def __enter__(self) -> "_UrlResp":
                return self

            def __exit__(self, *args: Any) -> None:
                return None

        # Mimic live Google 404 responses that include Content-Length: 1621
        routes_ok: Dict[str, bytes] = {
            ECLIPSE_COMPOSITE_URL: comp_xml,
            f"{base_rc1}content.jar": content_jar,
            f"{base_rc1}artifacts.jar": artifacts_jar,
            f"{base_rc1}plugins/com.google.agy.eclipse_1.2.1.v20261130-00-RC01.jar": jar_v1,
        }

        def urlopen_ok(req: Any, timeout: float = 20.0, context: Any = None) -> _UrlResp:
            u = req.full_url if hasattr(req, "full_url") else str(req)
            if u not in routes_ok:
                raise urllib.error.HTTPError(
                    u, 404, "Not Found", hdrs={"Content-Length": "1621"}, fp=io.BytesIO(b"")
                )
            return _UrlResp(routes_ok[u], u)

        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "eclipse_state.json"
            metrics = MetricsRecorder()
            fetcher = ConditionalFetcher(timeout=10.0, max_retries=1, metrics=metrics)
            scanner = AntigravityEclipseScanner(
                state_path=state_path, fetcher=fetcher, metrics=metrics
            )
            with mock.patch("urllib.request.urlopen", side_effect=urlopen_ok):
                self.assertEqual(scanner.scan(), [])
            self.assertEqual(metrics.errors, 0)
            self.assertEqual(metrics.fallback_events, 2)  # content.xml + artifacts.xml
            h = scanner.last_health[SOURCE_ECLIPSE]
            self.assertEqual(h["health_status"], "healthy")
            self.assertEqual(h["fallback_events"], 2)
            self.assertTrue(h["metadata_check_ok"])
            self.assertTrue(h["deep_inspection_ok"])

        # Failure path: content.xml returns 404 w/ Content-Length: 1621 AND content.jar 500
        # -> health["fallback_events"] MUST still report >= 1!
        def urlopen_fail_jar(req: Any, timeout: float = 20.0, context: Any = None) -> _UrlResp:
            u = req.full_url if hasattr(req, "full_url") else str(req)
            if u == ECLIPSE_COMPOSITE_URL:
                return _UrlResp(comp_xml, u)
            if u.endswith("content.xml"):
                raise urllib.error.HTTPError(
                    u, 404, "Not Found", hdrs={"Content-Length": "1621"}, fp=io.BytesIO(b"")
                )
            raise urllib.error.HTTPError(u, 500, "Server Error", hdrs={}, fp=io.BytesIO(b""))

        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "eclipse_fail_state.json"
            metrics2 = MetricsRecorder()
            fetcher2 = ConditionalFetcher(timeout=10.0, max_retries=1, metrics=metrics2)
            scanner2 = AntigravityEclipseScanner(
                state_path=state_path, fetcher=fetcher2, metrics=metrics2
            )
            with mock.patch("urllib.request.urlopen", side_effect=urlopen_fail_jar):
                self.assertEqual(scanner2.scan(), [])
            self.assertGreaterEqual(metrics2.fallback_events, 1)
            hf = scanner2.last_health[SOURCE_ECLIPSE]
            self.assertEqual(hf["error_category"], "child_fetch_error")
            self.assertGreaterEqual(hf["fallback_events"], 1)
            self.assertEqual(hf["health_status"], "degraded")
            self.assertLessEqual(hf["coverage_completeness"], 0.5)

    def test_jetbrains_metadata_ok_deep_fail_clamping(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "jb_state.json"
            u35302 = JETBRAINS_UPDATES_URL_TMPL.format(pid="35302")
            z1 = _make_zip({"META-INF/plugin.xml": b"<idea-plugin><id>ag</id></idea-plugin>"})
            def handler(url: str, etag: Optional[str], lmod: Optional[str], hdrs: Optional[Dict[str, str]]) -> _FakeResp:
                if url == u35302:
                    return _FakeResp(
                        status=200,
                        body=json.dumps(
                            [{"id": 1225197, "version": "262.1102.17", "file": "35302/1225197/ag.zip", "cdate": "1795153389000", "size": len(z1)}]
                        ).encode("utf-8"),
                    )
                if url.endswith("ag.zip"):
                    return _FakeResp(status=200, body=z1[:10], headers={"Content-Length": str(len(z1))})
                return _FakeResp(status=404)

            scanner = AntigravityJetBrainsScanner(
                plugin_ids={"35302": "fleet.ai.agent.antigravity"},
                state_path=state_path,
                fetcher=_FakeFetcher(handler),
            )
            self.assertEqual(scanner.scan(), [])
            h = scanner.last_health["antigravity_jetbrains_35302"]
            self.assertTrue(h["metadata_check_ok"])
            self.assertTrue(h["deep_inspection_required"])
            self.assertFalse(h["deep_inspection_ok"])
            self.assertNotEqual(h["health_status"], "healthy")
            self.assertLessEqual(h["coverage_completeness"], 0.5)
            self.assertIn("deep_inspection_failed", h["anomalies"])
            saved = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(saved["sources"]["antigravity_jetbrains_35302"]["last_successfully_processed_version"], "")


if __name__ == "__main__":
    unittest.main()

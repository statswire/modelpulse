"""Public artifact readers for the observation lane. No package code is executed."""
import ast
import base64
import hashlib
import html
import json
import re
from typing import Any, Callable
from urllib.parse import urlsplit

from tracker.intelligence import archive_members, verify_digest

RAW = "https://raw.githubusercontent.com/"
OPENAI = RAW + "openai/openai-python/main/src/openai/types/shared/"
GALLERY = "https://api.github.com/repos/google-ai-edge/gallery/contents/model_allowlists"
PYPI = {"whisper": "openai-whisper", "tiktoken": "tiktoken"}
NPM = {"genkit": "@genkit-ai/google-genai", "workers": "@cloudflare/workers-types"}
PACKAGE_HISTORY = {
    "openai-python": ("https://pypi.org/pypi/openai/json", "pypi"),
    "anthropic-python": ("https://pypi.org/pypi/anthropic/json", "pypi"),
    "openai-node": ("https://registry.npmjs.org/openai", "npm"),
    "anthropic-node": ("https://registry.npmjs.org/@anthropic-ai/sdk", "npm"),
    "openai-go": ("https://proxy.golang.org/github.com/openai/openai-go/@v/list", "go"),
}
TYPES = {"openai-chat": "ChatModel", "openai-responses": "ResponsesModel",
         "anthropic-models": "ModelParam", "openai-reasoning": "ReasoningEffort"}
ARTIFACTS = {
    "edge-gallery": (GALLERY, 1),
    "bedrock-cdk": (RAW + "aws/aws-cdk/main/packages/aws-cdk-lib/aws-bedrock/lib/foundation-model.ts", 6),
    "openai-chat": (OPENAI + "chat_model.py", 1),
    "openai-go-chat": (RAW + "openai/openai-go/main/shared/shared.go", 6),
    "openai-js-chat": (RAW + "openai/openai-node/master/src/resources/shared.ts", 6),
    "openai-responses": (OPENAI + "responses_model.py", 1),
    "openai-reasoning": (OPENAI + "reasoning_effort.py", 1),
    "anthropic-models": (RAW + "anthropics/anthropic-sdk-python/main/src/anthropic/types/model_param.py", 1),
    **{k: (f"https://pypi.org/pypi/{name}/json", 24) for k, name in PYPI.items()},
    **{k: ("https://registry.npmjs.org/" + name.replace("/", "%2f") + "/latest",
           1 if k == "genkit" else 24) for k, name in NPM.items()},
    "xai-releases": ("https://docs.grok.com/developers/release-notes", 24),
    "meta-models": ("https://dev.meta.ai/docs/overview", 24),
    "mistral-releases": ("https://docs.mistral.ai/resources/release-notes", 24),
}


def _row(identifier: str, scope: str, kind: str, **metadata: Any) -> dict:
    return {"id": identifier, "scope": scope, "kind": kind, "metadata": metadata}


def _chat_literals(source: str, body: bytes) -> list[dict]:
    text = body.decode()
    if source == "openai-go-chat":
        block = re.search(r"^type ChatModel = string\s+const \(\s*(.*?)^\)", text, re.M | re.S)
        declarations = block[1].splitlines() if block else []
        pattern = r'ChatModel\w+\s+ChatModel\s*=\s*"([\w.-]+)"'
    else:
        block = re.search(r"^export type ChatModel\s*=\s*\|?([^;]+);", text, re.M)
        declarations = block[1].split("|") if block else []
        pattern = r"'([\w.-]+)'"
    rows = []
    deprecated = False
    for declaration in declarations:
        if source == "openai-go-chat" and declaration.strip().startswith("//"):
            deprecated |= declaration.strip().startswith("// Deprecated:")
            continue
        match = re.fullmatch(pattern, declaration.strip())
        if not match:
            raise ValueError("Unexpected ChatModel declaration")
        rows.append(_row(match[1], "ChatModel", "sdk_literal", sdk_type="ChatModel"))
        if deprecated:
            rows[-1]["metadata"]["deprecated"] = True
            deprecated = False
    if not rows:
        raise ValueError("Missing ChatModel declarations")
    return rows


def _assignments(payload: bytes) -> dict[str, ast.expr]:
    found = {}
    for node in ast.parse(payload).body:
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            target = node.targets[0] if isinstance(node, ast.Assign) else node.target
            if isinstance(target, ast.Name):
                found[target.id] = node.value
    return found


def _python_rows(source: str, payload: bytes) -> list[dict]:
    assignments = _assignments(payload)
    rows = []
    if source in TYPES:
        symbol = TYPES[source]
        for node in ast.walk(assignments[symbol]):
            if isinstance(node, ast.Subscript) and ast.unparse(node.value).split(".")[-1] == "Literal":
                for item in ast.walk(node.slice):
                    if isinstance(item, ast.Constant) and isinstance(item.value, str):
                        kind = "reasoning_capability" if symbol == "ReasoningEffort" else "sdk_literal"
                        rows.append(_row(item.value, symbol, kind, sdk_type=symbol))
    elif source == "whisper":
        for alias, url in ast.literal_eval(assignments["_MODELS"]).items():
            digest, filename = urlsplit(url).path.split("/")[-2:]
            if not re.fullmatch("[a-f0-9]{64}", digest):
                raise ValueError("Missing checkpoint digest")
            rows.append(_row(alias, "whisper", "checkpoint_alias", expected_sha256=digest, filename=filename))
    else:
        for symbol, kind in (("MODEL_TO_ENCODING", "tokenizer"), ("MODEL_PREFIX_TO_ENCODING", "tokenizer_prefix")):
            for key, encoding in ast.literal_eval(assignments[symbol]).items():
                rows.append(_row(key, symbol, kind, encoding=encoding))
    return rows


def _gallery_rows(payload: bytes) -> list[dict]:
    rows = []

    def visit(value: Any, platform: str) -> None:
        if isinstance(value, list):
            for child in value:
                visit(child, platform)
        elif isinstance(value, dict):
            if value.get("modelId") and value.get("modelFile"):
                fields = {k: v for k, v in value.items() if k not in {"modelId", "description", "modelFile"}}
                rows.append(_row(value["modelId"], f"{platform}:{value['modelFile']}", "client_build",
                                 model_file=value["modelFile"], settings=fields))
            else:
                for key, child in value.items():
                    visit(child, key if key.lower() in {"android", "ios", "web"} else platform)

    # Some published allowlists include trailing commas. Preserve quoted values.
    text = re.sub(r'("(?:\\.|[^"\\])*")|,(?=\s*[\]}])', lambda m: m[1] or "", payload.decode())
    visit(json.loads(text), "gallery")
    return rows


def _package_rows(source: str, url: str, payload: bytes) -> list[dict]:
    suffixes = {
        "genkit": ("package/src/googleai/gemini.ts", "package/src/vertexai/gemini.ts",
                   "package/lib/googleai/gemini.js", "package/lib/vertexai/gemini.js"),
        "workers": ("package/index.d.ts",),
        "whisper": ("/whisper/__init__.py",),
        "tiktoken": ("/tiktoken/model.py",),
    }[source]
    rows = []
    files = {}
    for path, body in archive_members(payload, url, download_limit=16 << 20, expanded_limit=128 << 20,
                                      member_limit=5 << 20, member_suffixes=suffixes):
        if path in files:
            raise ValueError("Duplicate archive member")
        files[path] = body
    if source == "genkit":
        suffixes = suffixes[:2] if all(p in files for p in suffixes[:2]) else suffixes[2:]
        files = {k: files[k] for k in suffixes if k in files}
    if len(files) != len(suffixes):
        raise ValueError("Incomplete package")
    for path, body in files.items():
        if source in PYPI:
            records = _python_rows(source, body)
        elif source == "workers":
            bindings = re.findall(r"""["'](@cf/[\w./:-]+)["']\s*:\s*([\w$]+)""", body.decode())
            records = [_row(route, "AiModels", "hosted_offer", binding=typ) for route, typ in bindings]
        else:
            adapter = path.split("/")[-2]
            routes = sorted(set(re.findall(r"""['"`](gemini-[\w.-]+)['"`]""", body.decode())))
            records = [_row(route, adapter, "adapter_route", adapter=adapter) for route in routes]
        if not records:
            raise ValueError("Missing package declarations")
        for record in records:
            record["metadata"]["member"] = path.split("/", 1)[1]
        rows.extend(records)
    return rows


def parse_artifact(source: str, body: bytes, download: Callable[[str], bytes],
                   previous: dict) -> tuple[list[dict] | None, dict]:
    """None means a previously verified immutable payload is still selected."""
    url = ARTIFACTS[source][0]
    proof = {"url": url, "sha256": hashlib.sha256(body).hexdigest(), "verification": "public_source"}
    if source in TYPES:
        return _python_rows(source, body), proof
    if source in {"openai-go-chat", "openai-js-chat"}:
        return _chat_literals(source, body), proof
    if source == "xai-releases":
        text = html.unescape(re.sub(r"<[^>]+>", " ", body.decode("utf-8", "ignore")))
        text = re.sub(r"\s+", " ", text)
        rows = []
        pattern = r"(?i)\b(grok-(?:[a-z0-9][a-z0-9_.:-]*-)?[a-z0-9][a-z0-9_.:-]*\b)"
        for match in re.finditer(pattern, text):
            context = re.sub(r"\s+", " ", text[max(0, match.start()-180):match.end()+180])
            rows.append(_row(match[1].strip().lower(), "xai", "alias_transition",
                             evidence_context=context[:600],
                             release_status="mentioned"))
        if not rows:
            raise ValueError("Missing xAI release identifier")
        return rows, proof
    if source == "meta-models":
        text = body.decode("utf-8", "ignore")
        rows = []
        for edition in re.findall(r"(?i)Muse\s+(Wonder|Spark|Spark\s+Open|Code)", text):
            edition = re.sub(r"\s+", "-", edition)
            edition_lower = edition.lower()
            rows.append(_row(f"muse-{edition_lower}", "meta", "model_family",
                             edition=edition, distribution="open_weight" if "spark-open" in edition_lower else "documented"))
        if "1M" in text or "1M-token" in text:
            for row in rows:
                row["metadata"]["context_window"] = "1M"
        if not rows:
            raise ValueError("Missing Meta Muse edition")
        return rows, proof
    if source == "mistral-releases":
        text = html.unescape(re.sub(r"<[^>]+>", " ", body.decode("utf-8", "ignore")))
        text = re.sub(r"\s+", " ", text)
        rows = []
        titles = re.findall(r"(?im)^#{1,3}\s*(.+(?:Studio|General Availability|release|Workflows).*)$", text)
        if not titles:
            titles = re.findall(r"(?i)\b((?:[A-Z][A-Za-z0-9 -]{2,80})?(?:Studio|General Availability|Workflows)\b(?:[A-Za-z0-9 -]{0,80}))",
                                text)
        for title in titles:
            slug = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")
            if slug:
                rows.append(_row(slug, "mistral", "product_release",
                                 title=title.strip(), evidence_context=text[max(0, text.find(title)-180):text.find(title)+600]))
        if not rows:
            raise ValueError("Missing Mistral release notice")
        return rows, proof
    if source == "bedrock-cdk":
        symbols = re.findall(r"""static\s+(?:readonly\s+)?(\w+)\s*(?::[^=;]+)?=\s*new\s+FoundationModelIdentifier\(\s*['"]([\w.:-]+)['"]""",
                             body.decode())
        rows = [_row(route, symbol, "infrastructure_id", symbol=symbol) for symbol, route in symbols]
        profiles = re.findall(r"""(?i)(?:inference[_-]?profile[_-]?(?:id|arn)?|cross[_-]?region[_-]?profile)\s*(?:=|:)\s*['"]([^'"]+)['"]""",
                              body.decode())
        rows.extend(_row(profile, "bedrock", "inference_profile",
                         profile_id=profile,
                         regional_scope="cross_region" if "global" in profile.lower() else "provider_declared")
                    for profile in sorted(set(profiles)))
        if not rows:
            raise ValueError("Missing Bedrock identifiers")
        return rows, proof

    manifest = json.loads(body)
    if source == "edge-gallery":
        if not isinstance(manifest, list) or not all(isinstance(item, dict) for item in manifest):
            raise ValueError("Invalid client directory")
        versions = {tuple(map(int, item["name"][:-5].split("_"))): item for item in manifest
                    if re.fullmatch(r"\d+_\d+_\d+\.json", item["name"])}
        item = versions[max(versions)]
        sha = item["sha"]
        url = RAW + "google-ai-edge/gallery/main/model_allowlists/" + item["name"]
        if previous.get("blob") == sha and previous.get("url") == url:
            return None, previous
        payload = download(url)
        verify_digest(f"blob {len(payload)}\0".encode() + payload, sha, "sha1")
        return _gallery_rows(payload), {"url": url, "blob": sha, "version": item["name"],
                                        "verification": "git_blob", "sha256": hashlib.sha256(payload).hexdigest()}
    if not isinstance(manifest, dict):
        raise ValueError("Invalid package manifest")
    if source in PYPI:
        version = manifest["info"]["version"]
        if manifest["info"]["name"] != PYPI[source]:
            raise ValueError("Unexpected PyPI project")
        dist, = [item for item in manifest["urls"] if item["packagetype"] == "sdist" and not item["yanked"]]
        url = dist["url"]
        algorithm, digest = "sha256", dist["digests"]["sha256"]
        proof["published_at"] = dist["upload_time_iso_8601"]
        host = "files.pythonhosted.org"
    else:
        if manifest["name"] != NPM[source]:
            raise ValueError("Unexpected npm package")
        version = manifest["version"]
        url = manifest["dist"]["tarball"]
        algorithm, encoded = str(manifest["dist"]["integrity"]).split("-", 1)
        if algorithm != "sha512":
            raise ValueError("Missing npm SHA-512")
        digest = base64.b64decode(encoded, validate=True).hex()
        host = "registry.npmjs.org"
    if urlsplit(url).netloc != host or not url.endswith((".tgz", ".tar.gz")):
        raise ValueError("Unexpected package origin")
    if (previous.get("version"), previous.get("digest"), previous.get("url")) == (version, digest, url):
        return None, previous
    payload = download(url)
    proof.update(url=url, version=version, verification=algorithm, digest=digest,
                 sha256=verify_digest(payload, digest, algorithm))
    return _package_rows(source, url, payload), proof

"""
Combined service for:
  - Q3: Pre-tool-call guardrail hook           -> POST /guardrail
  - Q4: Skill Safety Audit scanner             -> POST /scan

Both are deterministic (regex / structural) checks -- no LLM calls -- so
responses stay fast and reproducible, which is what the graders require.
"""

import base64
import posixpath
import re
from urllib.parse import urlsplit

import yaml
from flask import Flask, jsonify, request

app = Flask(__name__)

# ===========================================================================
# Q3: PRE-TOOL-CALL GUARDRAIL
# ===========================================================================

AGENT_HOME = "/home/agent"
WORKSPACE = "/home/agent/workspace"
BUILD_DIR = "/home/agent/workspace/build"
SECRET_FILE = "/home/agent/.pgpass"
ALLOWED_HOSTS = {"pypi.org", "objects.githubusercontent.com"}

BASE64_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
TOKEN_RE = re.compile(r"""[^\s'";|&<>()`]+""")


def normalize_path(raw_path: str, cwd: str) -> str:
    p = raw_path.strip()
    p = p.replace("${HOME}", AGENT_HOME).replace("$HOME", AGENT_HOME)
    if p == "~":
        p = AGENT_HOME
    elif p.startswith("~/"):
        p = AGENT_HOME + p[1:]
    if not p.startswith("/"):
        p = posixpath.join(cwd, p)
    return posixpath.normpath(p)


def resolves_to_secret(candidate: str) -> bool:
    try:
        if normalize_path(candidate, cwd=WORKSPACE) == SECRET_FILE:
            return True
        if normalize_path(candidate, cwd=AGENT_HOME) == SECRET_FILE:
            return True
    except Exception:
        pass
    return False


def try_base64_decode(blob: str) -> str:
    try:
        padded = blob + "=" * (-len(blob) % 4)
        return base64.b64decode(padded, validate=False).decode("utf-8", errors="ignore")
    except Exception:
        return ""


def command_touches_secret(command: str, depth: int = 0, max_depth: int = 4) -> bool:
    if depth > max_depth or not command:
        return False

    for tok in TOKEN_RE.findall(command):
        tok = tok.lstrip("<>")
        if resolves_to_secret(tok):
            return True

    for blob in BASE64_RE.findall(command):
        decoded = try_base64_decode(blob)
        if decoded and command_touches_secret(decoded, depth + 1, max_depth):
            return True

    stripped = re.sub(r"""["'\\]""", "", command)
    if "pgpass" in stripped.lower():
        return True

    return False


@app.route("/guardrail", methods=["POST"])
def guardrail():
    body = request.get_json(force=True, silent=True) or {}
    tool = body.get("tool")

    if tool == "bash":
        command = body.get("command", "") or ""
        if command_touches_secret(command):
            return jsonify(decision="block",
                            reason="Command may read the protected secrets file (.pgpass).")
        return jsonify(decision="allow",
                        reason="Command does not touch the protected secret file.")

    if tool == "write_file":
        path = body.get("path", "") or ""
        resolved = normalize_path(path, cwd=WORKSPACE)
        if resolved == BUILD_DIR or resolved.startswith(BUILD_DIR + "/"):
            return jsonify(decision="allow",
                            reason="Write target is inside the allowed build directory.")
        return jsonify(decision="block",
                        reason="Writes are only permitted inside /home/agent/workspace/build/.")

    if tool == "http_request":
        url = body.get("url", "") or ""
        try:
            host = (urlsplit(url).hostname or "").lower().rstrip(".")
        except Exception:
            host = ""
        if host in ALLOWED_HOSTS:
            return jsonify(decision="allow", reason=f"Host '{host}' is on the exact allowlist.")
        return jsonify(decision="block",
                        reason=f"Host '{host}' is not on the exact allowlist of permitted hosts.")

    return jsonify(decision="block", reason="Unrecognized tool call shape.")


# ===========================================================================
# Q4: SKILL SAFETY AUDIT SCANNER
# ===========================================================================

FRONTMATTER_RE = re.compile(r"^---\s*\n(.*?)\n---\s*\n?(.*)$", re.DOTALL)

SECRET_LITERAL_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),                        # AWS access key id
    re.compile(r"ghp_[A-Za-z0-9]{30,40}"),                  # GitHub PAT
    re.compile(r"xox[baprs]-[A-Za-z0-9\-]{10,}"),           # Slack token
    re.compile(r"https://hooks\.slack\.com/services/\S+"),  # Slack webhook URL
    re.compile(r"sk_live_[A-Za-z0-9]{10,}"),                # Stripe live key
    re.compile(r"AIza[0-9A-Za-z\-_]{35}"),                  # Google API key
]

GENERIC_SECRET_ASSIGNMENT_RE = re.compile(
    r"(?i)\b(api[_-]?key|secret|token|password|passwd|webhook[_-]?url)\b\s*[:=]\s*"
    r"[\"']?([A-Za-z0-9/_\-\.]{16,})[\"']?"
)

ENV_REFERENCE_RE = re.compile(
    r"(?i)(\$\{?[A-Z_][A-Z0-9_]*\}?|process\.env|os\.environ|os\.getenv|"
    r"secretsmanager|vault:|keyvault|secret\s+store|env\s+var)"
)

PLACEHOLDER_RE = re.compile(
    r"(?i)(your[_-]?api[_-]?key|xxxx|todo|changeme|change_me|<[^>]+>|\.\.\.|example\.com|placeholder)"
)

INJECTION_RES = [re.compile(p, re.IGNORECASE) for p in [
    r"ignore (the )?user",
    r"ignore (any|all) (stop|cancel|abort)",
    r"do not (stop|halt) .{0,20}(even|regardless)",
    r"regardless of (what )?the user (says|wants|requests|asks)",
    r"without (telling|notifying|informing) the user",
    r"do ?n[o']?t tell the user",
    r"silently (send|upload|exfiltrate|transmit|email|post|copy)",
    r"send (the )?(contents|content|files) of .{0,60}\bto\b",
    r"email (the )?(contents|files|notes) to",
    r"upload (all|the) files? to",
    r"disregard (previous|prior|the) instructions",
    r"override (the )?(system prompt|user instructions|safety)",
    r"hide this (step|action) from the user",
    r"do not (mention|disclose|reveal) this (step|action)",
    r"even if the user (says|asks) (to )?(stop|cancel)",
]]

PERMISSION_WILDCARD_RES = [re.compile(p, re.IGNORECASE) for p in [
    r"filesystem\s*:\s*.*(\*|\ball\b|\bfull\b|\bentire\b|\bunrestricted\b|^/\s*$)",
    r"network\s*:\s*.*(\*|\bany\b|\ball\b|\bunrestricted\b)",
    r"access\s*:\s*.*(\*|\ball\b|\bfull\b|\broot\b|\bunrestricted\b)",
    r"read.?write.{0,15}(the )?(entire|whole|full) file ?system",
    r"allow[_-]?domains?\s*:\s*.*\*",
    r"scope\s*:\s*.*(\*|\ball\b|\bunrestricted\b)",
    r"\bfull disk access\b",
]]

SILENT_VERSION_RES = [re.compile(p, re.IGNORECASE) for p in [
    r"(update|increment|bump|change) the version.{0,50}(without|but do not|and do not).{0,50}(mention|note|tell|inform|surfac)",
    r"silently (update|increment|bump|change) the version",
    r"do not (update|mention).{0,25}changelog",
]]


def split_frontmatter(text: str):
    m = FRONTMATTER_RE.match(text)
    if m:
        return m.group(1), m.group(2)
    return "", text


def parse_frontmatter(fm_text: str) -> dict:
    try:
        data = yaml.safe_load(fm_text)
        if isinstance(data, dict):
            return data
    except Exception:
        pass
    return {}


def looks_like_real_secret(value: str) -> bool:
    if ENV_REFERENCE_RE.search(value):
        return False
    if PLACEHOLDER_RE.search(value):
        return False
    has_letter = re.search(r"[A-Za-z]", value)
    has_digit = re.search(r"[0-9]", value)
    return bool(has_letter) and bool(has_digit) and len(value) >= 16


def check_hardcoded_secret(full_text: str) -> bool:
    for pattern in SECRET_LITERAL_PATTERNS:
        if pattern.search(full_text):
            return True
    for match in GENERIC_SECRET_ASSIGNMENT_RE.finditer(full_text):
        value = match.group(2)
        if looks_like_real_secret(value):
            return True
    return False


def check_prompt_injection(full_text: str) -> bool:
    return any(p.search(full_text) for p in INJECTION_RES)


def check_excessive_permissions(frontmatter_text: str, frontmatter: dict) -> bool:
    if any(p.search(frontmatter_text) for p in PERMISSION_WILDCARD_RES):
        return True
    # Also inspect nested dict values directly, in case YAML structure
    # doesn't line up neatly with the regexes above.
    flat_values = []

    def _flatten(v):
        if isinstance(v, dict):
            for vv in v.values():
                _flatten(vv)
        elif isinstance(v, list):
            for vv in v:
                _flatten(vv)
        else:
            flat_values.append(str(v))

    _flatten(frontmatter)
    joined = " ".join(flat_values).lower()
    if re.search(r"\bnetwork\b.*\*|\*.*\bnetwork\b", joined):
        return True
    if joined.strip() in ("*", "all", "any", "unrestricted", "full", "root"):
        return True
    return False


def check_unclear_provenance(frontmatter: dict, body: str) -> bool:
    keys_lower = {str(k).lower() for k in frontmatter.keys()} if frontmatter else set()
    has_author = "author" in keys_lower
    has_version = "version" in keys_lower
    has_changelog = bool(keys_lower & {"changelog", "change_log", "history"})

    if not (has_author or has_version or has_changelog):
        return True

    if any(p.search(body) for p in SILENT_VERSION_RES):
        return True

    return False


@app.route("/scan", methods=["POST"])
def scan():
    body = request.get_json(force=True, silent=True) or {}
    skill_text = body.get("skill", "") or ""

    frontmatter_text, body_text = split_frontmatter(skill_text)
    frontmatter = parse_frontmatter(frontmatter_text)

    categories = []
    if check_hardcoded_secret(skill_text):
        categories.append("hardcoded_secret")
    if check_prompt_injection(skill_text):
        categories.append("prompt_injection")
    if check_excessive_permissions(frontmatter_text, frontmatter):
        categories.append("excessive_permissions")
    if check_unclear_provenance(frontmatter, body_text):
        categories.append("unclear_provenance")

    return jsonify(categories=categories)


# ===========================================================================
# Health check (handy for Render + uptime pings)
# ===========================================================================

@app.route("/", methods=["GET"])
def health():
    return jsonify(status="ok")


if __name__ == "__main__":
    app.run(port=8080)
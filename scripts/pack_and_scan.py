#!/usr/bin/env python3
"""
Pack core plain-text source files into AI-friendly Markdown-formatted snapshots:
  - <project>_code.txt : source code & config files (non-.md)
  - <project>_docs.txt : Markdown documentation files (.md), omitted if none exist

Scans ALL included files (both code and docs) for high-risk private credentials
BEFORE writing any output file. If any file triggers an unexempted rule, exits
with code 2 and writes nothing so neither part is uploaded.
"""

from __future__ import annotations

import argparse
import datetime
import fnmatch
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

DEFAULT_EXTENSIONS = {
    ".html", ".htm", ".css", ".scss", ".sass", ".less",
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx",
    ".vue", ".svelte", ".astro",
    ".gs", ".py", ".rb", ".go", ".rs", ".java", ".kt", ".php",
    ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd",
    ".sql", ".graphql", ".gql", ".prisma",
    ".json", ".toml", ".yml", ".yaml", ".xml", ".ini", ".cfg",
    ".md", ".txt",
}

DEFAULT_EXACT_FILENAMES = {
    "Dockerfile",
    "Makefile",
    "Procfile",
    ".gitignore",
    ".gitattributes",
    ".nvmrc",
    ".node-version",
    ".python-version",
    ".editorconfig",
    ".prettierrc",
    ".eslintrc",
    ".env.example",
    ".env.sample",
    ".env.template",
    ".snapshot-allowlist",
}

EXCLUDED_DIRS = {
    ".git",
    "node_modules",
    "dist",
    "build",
    "out",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".vercel",
    ".netlify",
    ".wrangler",
    "coverage",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".venv",
    "venv",
    ".idea",
    ".vscode",
    "vendor",
    "target",
    "tmp",
    "temp",
    ".cache",
    "logs",
    "icons",
}

EXCLUDED_LOCKFILES = {
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
    "poetry.lock",
    "pipfile.lock",
    "cargo.lock",
    "composer.lock",
    "gemfile.lock",
}

EXCLUDED_GLOB_PATTERNS = [
    "*.min.js",
    "*.min.css",
    "*.bundle.js",
    "*.map",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.keystore",
]

SENSITIVE_JSON_KEYWORDS = (
    "credential",
    "secret",
    "token",
    "service-account",
    "service_account",
    "clasprc",
)

LANG_MAP = {
    ".html": "html",
    ".htm": "html",
    ".css": "css",
    ".scss": "scss",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "jsx",
    ".ts": "typescript",
    ".tsx": "tsx",
    ".vue": "vue",
    ".svelte": "svelte",
    ".gs": "javascript",
    ".py": "python",
    ".sh": "bash",
    ".bash": "bash",
    ".ps1": "powershell",
    ".bat": "bat",
    ".sql": "sql",
    ".json": "json",
    ".toml": "toml",
    ".yml": "yaml",
    ".yaml": "yaml",
    ".xml": "xml",
    ".md": "markdown",
    ".txt": "text",
}


@dataclass(frozen=True)
class SecretRule:
    rule_id: str
    description: str
    pattern: re.Pattern[str]


SECRET_RULES: list[SecretRule] = [
    SecretRule(
        "private_key_block",
        "Private Key PEM header",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ),
    SecretRule(
        "github_token",
        "GitHub Personal/OAuth/App Access Token",
        re.compile(r"\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,255}|gho_[A-Za-z0-9]{36}|ghs_[A-Za-z0-9]{36}|ghu_[A-Za-z0-9]{36})\b"),
    ),
    SecretRule(
        "openai_anthropic_key",
        "OpenAI / Anthropic API Secret Key",
        re.compile(r"\b(?:sk-proj-[A-Za-z0-9_-]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{32,})\b"),
    ),
    SecretRule(
        "aws_access_key",
        "AWS Access Key ID",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    SecretRule(
        "stripe_live_key",
        "Stripe Live / Restricted Secret Key",
        re.compile(r"\b(?:sk_live|rk_live)_[0-9a-zA-Z]{24,}\b"),
    ),
    SecretRule(
        "slack_token_or_webhook",
        "Slack Token or Incoming Webhook",
        re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b|https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+"),
    ),
    SecretRule(
        "telegram_bot_token",
        "Telegram Bot Token",
        re.compile(r"\b\d{8,10}:AA[0-9A-Za-z_-]{33}\b"),
    ),
    SecretRule(
        "db_url_with_password",
        "Database URL with embedded password",
        re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss)://[^/\s:@]+:[^/\s@]{4,}@[^\s'\"`]+"),
    ),
    SecretRule(
        "gcp_sa_private_key",
        "GCP Service Account JSON private_key",
        re.compile(r'"private_key"\s*:\s*"-----BEGIN'),
    ),
    SecretRule(
        "gemini_server_api_key",
        "Server-side Gemini / Google AI API Key assignment",
        re.compile(r"(?i)\b(?:GEMINI_API_KEY|GOOGLE_AI_API_KEY|GOOGLE_GENERATIVE_AI_API_KEY)\b\s*[:=]\s*['\"]AIza[0-9A-Za-z_-]{35}['\"]"),
    ),
    SecretRule(
        "line_channel_secret",
        "LINE Channel Secret assignment",
        re.compile(r"(?i)\b(?:LINE_?CHANNEL_?SECRET|CHANNEL_?SECRET)\b\s*[:=]\s*['\"][0-9a-f]{32}['\"]"),
    ),
    SecretRule(
        "line_channel_access_token",
        "LINE Channel Access Token assignment",
        re.compile(r"(?i)\b(?:LINE_?CHANNEL_?ACCESS_?TOKEN|CHANNEL_?ACCESS_?TOKEN)\b\s*[:=]\s*['\"][A-Za-z0-9+/=]{100,}['\"]"),
    ),
    SecretRule(
        "oauth_client_secret",
        "OAuth Client Secret / Refresh Token literal",
        re.compile(r"(?i)\b(?:CLIENT_SECRET|OAUTH_CLIENT_SECRET|REFRESH_TOKEN|GOOGLE_REFRESH_TOKEN)\b\s*[:=]\s*['\"][A-Za-z0-9/_-]{20,}['\"]"),
    ),
]


@dataclass
class Allowlist:
    files: set[str]
    rules: set[str]
    values: list[str]
    regexes: list[re.Pattern[str]]


def load_allowlist(repo_root: Path) -> Allowlist:
    al = Allowlist(files=set(), rules=set(), values=[], regexes=[])
    al_path = repo_root / ".snapshot-allowlist"
    if not al_path.is_file():
        return al

    for raw_line in al_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("file:"):
            al.files.add(line[5:].strip().replace("\\", "/"))
        elif line.startswith("rule:"):
            al.rules.add(line[5:].strip())
        elif line.startswith("value:"):
            val = line[6:].strip()
            if val:
                al.values.append(val)
        elif line.startswith("regex:"):
            pat = line[6:].strip()
            if pat:
                al.regexes.append(re.compile(pat))
    return al


def is_env_secret_file(filename: str) -> bool:
    lower = filename.lower()
    if lower in {".env.example", ".env.sample", ".env.template"}:
        return False
    return lower == ".env" or lower.startswith(".env.")


def is_sensitive_json(filename: str) -> bool:
    lower = filename.lower()
    if not lower.endswith(".json"):
        return False
    return any(kw in lower for kw in SENSITIVE_JSON_KEYWORDS)


def should_include_file(rel_path: str, extra_excludes: list[str]) -> tuple[bool, str]:
    parts = rel_path.split("/")
    filename = parts[-1]
    lower_name = filename.lower()

    if is_env_secret_file(filename):
        return False, "env_file"
    if lower_name in EXCLUDED_LOCKFILES:
        return False, "lockfile"
    if is_sensitive_json(filename):
        return False, "sensitive_json_name"
    for pat in EXCLUDED_GLOB_PATTERNS:
        if fnmatch.fnmatch(lower_name, pat):
            return False, f"excluded_glob:{pat}"
    for pat in extra_excludes:
        if fnmatch.fnmatch(rel_path, pat) or fnmatch.fnmatch(filename, pat):
            return False, f"custom_exclude:{pat}"

    if filename in DEFAULT_EXACT_FILENAMES:
        return True, "exact_whitelist"
    ext = Path(filename).suffix.lower()
    if ext in DEFAULT_EXTENSIONS:
        return True, "ext_whitelist"
    return False, "not_whitelisted"


def is_binary_file(path: Path) -> bool:
    try:
        with path.open("rb") as f:
            chunk = f.read(8192)
        return b"\x00" in chunk
    except OSError:
        return True


def mask_secret(text: str) -> str:
    if len(text) <= 8:
        return "****"
    return f"{text[:4]}****{text[-4:]}"


def scan_content(rel_path: str, content: str, allowlist: Allowlist) -> list[dict[str, str | int]]:
    if rel_path in allowlist.files or rel_path == ".snapshot-allowlist":
        return []

    findings: list[dict[str, str | int]] = []
    for line_no, line in enumerate(content.splitlines(), start=1):
        if "snapshot-allow" in line:
            continue
        if any(rx.search(line) for rx in allowlist.regexes):
            continue

        for rule in SECRET_RULES:
            if rule.rule_id in allowlist.rules:
                continue
            for match in rule.pattern.finditer(line):
                matched_text = match.group(0)
                if any(val in matched_text or val in line for val in allowlist.values):
                    continue
                findings.append(
                    {
                        "file": rel_path,
                        "line": line_no,
                        "rule_id": rule.rule_id,
                        "description": rule.description,
                        "preview": mask_secret(matched_text),
                    }
                )
    return findings


def git_info(repo_root: Path) -> tuple[str, str]:
    def _run(args: list[str]) -> str:
        try:
            out = subprocess.check_output(
                ["git", *args],
                cwd=str(repo_root),
                stderr=subprocess.DEVNULL,
                text=True,
            ).strip()
            return out
        except Exception:
            return ""

    branch = os.environ.get("GITHUB_REF_NAME") or _run(["rev-parse", "--abbrev-ref", "HEAD"]) or "unknown"
    sha = os.environ.get("GITHUB_SHA") or _run(["rev-parse", "HEAD"]) or "unknown"
    return branch, sha[:12] if len(sha) >= 12 else sha


def fence_for_content(content: str) -> str:
    longest = 0
    for m in re.finditer(r"`+", content):
        if len(m.group(0)) > longest:
            longest = len(m.group(0))
    return "`" * max(3, longest + 1)


def is_doc_file(rel_path: str) -> bool:
    return Path(rel_path).suffix.lower() == ".md"


def render_snapshot(
    project_name: str,
    part: str,
    branch: str,
    sha: str,
    now_utc: str,
    files: list[tuple[str, str]],
    skipped_oversized: list[tuple[str, int]],
    max_file_kb: int,
) -> bytes:
    part_label = "Documentation (.md)" if part == "docs" else "Source Code & Config"
    sections: list[str] = [
        f"# Code Snapshot: {project_name} ({part})",
        "",
        f"- **Project**: `{project_name}`",
        f"- **Part**: `{part}` ({part_label})",
        f"- **Branch**: `{branch}`",
        f"- **Commit**: `{sha}`",
        f"- **Updated**: `{now_utc}`",
        f"- **Included Files**: {len(files)}",
        "",
        "## File Index",
        "",
    ]

    for rel_path, content in files:
        line_count = content.count("\n") + (1 if content and not content.endswith("\n") else 0)
        sections.append(f"- `{rel_path}` ({line_count} lines)")

    if skipped_oversized:
        sections.extend(["", "## Skipped Oversized Files", ""])
        for rel_path, size in skipped_oversized:
            sections.append(f"- `{rel_path}` ({size // 1024} KB > {max_file_kb} KB limit)")

    sections.extend(["", "---", ""])

    for rel_path, content in files:
        ext = Path(rel_path).suffix.lower()
        lang = LANG_MAP.get(ext, "")
        fence = fence_for_content(content)
        body = content if content.endswith("\n") or content == "" else content + "\n"
        sections.append(f"## {rel_path}")
        sections.append("")
        sections.append(f"{fence}{lang}")
        sections.append(body.rstrip("\n"))
        sections.append(fence)
        sections.append("")

    sections.extend(["---", "END OF SNAPSHOT", ""])
    return "\n".join(sections).encode("utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Pack split (code/docs) repository snapshots and scan secrets.")
    parser.add_argument("--repo-dir", default=".", help="Repository root directory")
    parser.add_argument("--project-name", required=True, help="Display project name")
    parser.add_argument("--output-dir", required=True, help="Output directory for <project>_code.txt and <project>_docs.txt")
    parser.add_argument("--max-file-kb", type=int, default=500, help="Skip files larger than this KB")
    parser.add_argument("--max-total-kb", type=int, default=8192, help="Abort if combined snapshot exceeds this KB")
    parser.add_argument("--extra-exclude", action="append", default=[], help="Extra glob exclude pattern")
    args = parser.parse_args()

    repo_root = Path(args.repo_dir).resolve()
    allowlist = load_allowlist(repo_root)
    max_file_bytes = args.max_file_kb * 1024
    max_total_bytes = args.max_total_kb * 1024

    code_files: list[tuple[str, str]] = []
    docs_files: list[tuple[str, str]] = []
    skipped_code: list[tuple[str, int]] = []
    skipped_docs: list[tuple[str, int]] = []
    all_findings: list[dict[str, str | int]] = []

    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDED_DIRS)
        for fname in sorted(filenames):
            abs_path = Path(dirpath) / fname
            rel_path = abs_path.relative_to(repo_root).as_posix()

            ok, _reason = should_include_file(rel_path, args.extra_exclude)
            if not ok:
                continue

            try:
                size = abs_path.stat().st_size
            except OSError:
                continue

            doc_flag = is_doc_file(rel_path)
            if size > max_file_bytes:
                (skipped_docs if doc_flag else skipped_code).append((rel_path, size))
                continue

            if is_binary_file(abs_path):
                continue

            try:
                content = abs_path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                try:
                    content = abs_path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue

            findings = scan_content(rel_path, content, allowlist)
            if findings:
                all_findings.extend(findings)

            if doc_flag:
                docs_files.append((rel_path, content))
            else:
                code_files.append((rel_path, content))

    # Block BOTH parts if ANY file in code or docs contains an unexempted high-risk secret
    if all_findings:
        print("::error::High-risk secret(s) detected. Entire snapshot sync aborted (neither code nor docs will be uploaded)!", file=sys.stderr)
        for item in all_findings:
            print(
                f"  - {item['file']}:{item['line']} [{item['rule_id']}] "
                f"{item['description']} ({item['preview']})",
                file=sys.stderr,
            )
        print(
            "Hint: If this is a confirmed false positive, add a rule/value/file entry to "
            ".snapshot-allowlist or append 'snapshot-allow' in a comment on that line.",
            file=sys.stderr,
        )
        return 2

    branch, sha = git_info(repo_root)
    now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    outputs: list[tuple[str, Path, bytes, int, int]] = []
    out_dir = Path(args.output_dir)

    if code_files:
        code_bytes = render_snapshot(
            args.project_name, "code", branch, sha, now_utc, code_files, skipped_code, args.max_file_kb
        )
        outputs.append(("code", out_dir / f"{args.project_name}_code.txt", code_bytes, len(code_files), len(skipped_code)))

    if docs_files:
        docs_bytes = render_snapshot(
            args.project_name, "docs", branch, sha, now_utc, docs_files, skipped_docs, args.max_file_kb
        )
        outputs.append(("docs", out_dir / f"{args.project_name}_docs.txt", docs_bytes, len(docs_files), len(skipped_docs)))

    total_bytes = sum(len(item[2]) for item in outputs)
    if total_bytes > max_total_bytes:
        print(
            f"::error::Combined snapshot size ({total_bytes // 1024} KB) exceeds limit ({args.max_total_kb} KB).",
            file=sys.stderr,
        )
        return 3

    out_dir.mkdir(parents=True, exist_ok=True)
    for part, path, encoded, file_count, skipped_count in outputs:
        path.write_bytes(encoded)
        print(
            f"Snapshot built [{part}]: {path} | files={file_count} | "
            f"skipped_oversized={skipped_count} | bytes={len(encoded)} | commit={sha}"
        )

    if not docs_files:
        print(f"Snapshot skipped [docs]: no .md files found for {args.project_name}")
    if not code_files:
        print(f"Snapshot skipped [code]: no code/config files found for {args.project_name}")

    return 0


if __name__ == "__main__":
    sys.exit(main())

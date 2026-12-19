#!/usr/bin/env python3
"""
Upload a generated snapshot file to the GAS Web App bridge.
Sends project_id and token in the POST JSON body, follows HTTP 302 redirect
(POST -> GET as required by Google Apps Script), and strictly validates the
returned JSON payload for an explicit success flag.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path


def upload_snapshot(endpoint: str, project_id: str, token: str, snapshot_path: Path, timeout: int = 60) -> dict:
    content = snapshot_path.read_text(encoding="utf-8")
    payload = json.dumps(
        {
            "project_id": project_id,
            "token": token,
            "content": content,
        },
        ensure_ascii=False,
    ).encode("utf-8")

    req = urllib.request.Request(
        endpoint,
        data=payload,
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "Accept": "application/json",
        },
        method="POST",
    )

    try:
        # urllib's default HTTPRedirectHandler converts 302 POST -> GET,
        # which is the exact sequence GAS Web App uses to return JSON output.
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = resp.status
            raw_body = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        err_body = e.read().decode("utf-8", errors="replace")[:500]
        raise RuntimeError(f"HTTP {e.code} from GAS endpoint: {err_body}") from e
    except urllib.error.URLError as e:
        raise RuntimeError(f"Network error contacting GAS endpoint: {e.reason}") from e

    if status != 200:
        raise RuntimeError(f"Unexpected HTTP status {status}: {raw_body[:500]}")

    try:
        data = json.loads(raw_body)
    except json.JSONDecodeError as e:
        snippet = raw_body[:300].replace("\n", " ")
        raise RuntimeError(
            f"GAS endpoint did not return valid JSON (check Web App deployment access='Anyone'): {snippet}"
        ) from e

    if not isinstance(data, dict) or data.get("ok") is not True:
        err_msg = data.get("error") if isinstance(data, dict) else str(data)
        raise RuntimeError(f"GAS bridge rejected upload: {err_msg}")

    if not data.get("file_id"):
        raise RuntimeError(f"GAS response missing file_id: {data}")

    return data


def main() -> int:
    parser = argparse.ArgumentParser(description="Upload snapshot to GAS Web App bridge.")
    parser.add_argument("--project-id", required=True, help="Registered project ID in GAS")
    parser.add_argument("--snapshot-file", required=True, help="Path to generated snapshot file")
    parser.add_argument("--timeout", type=int, default=60, help="HTTP timeout in seconds")
    args = parser.parse_args()

    endpoint = os.environ.get("SNAPSHOT_ENDPOINT", "").strip()
    token = os.environ.get("SNAPSHOT_TOKEN", "").strip()

    if not endpoint:
        print("::error::Missing SNAPSHOT_ENDPOINT secret.", file=sys.stderr)
        return 1
    if not token:
        print("::error::Missing SNAPSHOT_TOKEN secret.", file=sys.stderr)
        return 1

    snapshot_path = Path(args.snapshot_file)
    if not snapshot_path.is_file():
        print(f"::error::Snapshot file not found: {snapshot_path}", file=sys.stderr)
        return 1

    try:
        result = upload_snapshot(
            endpoint=endpoint,
            project_id=args.project_id,
            token=token,
            snapshot_path=snapshot_path,
            timeout=args.timeout,
        )
    except RuntimeError as e:
        print(f"::error::{e}", file=sys.stderr)
        return 1

    print(
        f"Upload succeeded: project={result.get('project_id')} | "
        f"action={result.get('action')} | file_name={result.get('file_name')} | "
        f"file_id={result.get('file_id')} | bytes={result.get('bytes')}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""
from_katana.py - Run Katana crawler and parse its output.

Supports multiple modes (crawl, js, seed), custom flags, and output parsing.
"""

import subprocess
import json
import tempfile
from pathlib import Path
from typing import List, Optional, Dict, Any


def run_katana(
    seed: Optional[str] = None,
    flags: Optional[List[str]] = None,
    mode: str = "crawl",
    output: Optional[str] = None,
) -> List[str]:
    """Run Katana crawler and return discovered URLs."""
    if output is None:
        output = tempfile.mktemp(suffix=".txt")

    cmd = ["katana"]

    if mode == "crawl":
        cmd.extend(["-d", "3"])
    elif mode == "js":
        cmd.extend(["-js"])
    elif mode == "seed":
        cmd.extend(["-u", seed or "https://example.com"])

    if seed:
        cmd.extend(["-u", seed])

    if flags:
        cmd.extend(flags)

    cmd.extend(["-o", output])

    try:
        subprocess.run(cmd, check=True, capture_output=True)
    except subprocess.CalledProcessError as e:
        print(f"Katana error: {e.stderr.decode()}")
        return []

    return parse_katana_output(output)


def parse_katana_output(output_path: str) -> List[str]:
    """Parse Katana output file (txt, json, or ndjson)."""
    path = Path(output_path)
    urls = []

    if not path.exists():
        return urls

    content = path.read_text(encoding="utf-8")
    lines = content.strip().split("\n")

    for line in lines:
        if not line:
            continue

        # Try to parse as JSON (for NDJSON or -json flag)
        if line.startswith("{"):
            try:
                data = json.loads(line)
                if isinstance(data, dict):
                    url = data.get("url", "")
                    if url:
                        urls.append(url)
                elif isinstance(data, list):
                    for item in data:
                        if isinstance(item, dict):
                            url = item.get("url", "")
                            if url:
                                urls.append(url)
            except json.JSONDecodeError:
                urls.append(line)
        else:
            urls.append(line)

    return urls

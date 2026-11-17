#!/usr/bin/env python3
"""Render the local LibreChat runtime configuration.

The checked-in ``librechat.yaml`` contains environment placeholders and the
SPIFFE certificate placeholder. LibreChat consumes a rendered file mounted by
``docker-compose.librechat-demo.yml``. This script replaces the placeholders
from the root ``.env`` and the generated ``spire/certs/llm-agent.crt``.

The output is git-ignored and contains local secrets. It is written with mode
0600.
"""

from __future__ import annotations

import os
import re
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEMPLATE = ROOT / "librechat.yaml"
OUTPUT = ROOT / "librechat.runtime.yaml"
CERT = ROOT / "spire" / "certs" / "llm-agent.crt"
ENV_FILE = ROOT / ".env"

PLACEHOLDER = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def load_env() -> dict[str, str]:
    values: dict[str, str] = {}
    if not ENV_FILE.exists():
        raise SystemExit(f"Missing {ENV_FILE}; copy .env.example and fill it first.")
    for line in ENV_FILE.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value
    return values


def main() -> None:
    if not TEMPLATE.exists():
        raise SystemExit(f"Missing template: {TEMPLATE}")
    if not CERT.exists():
        raise SystemExit(f"Missing SPIFFE certificate: {CERT}. Run generate_certs.py first.")
    env = load_env()
    text = TEMPLATE.read_text()
    cert_pem = CERT.read_text().strip()
    env["SPIFFE_LLM_CERT"] = urllib.parse.quote(cert_pem, safe="")

    def replace(match: re.Match[str]) -> str:
        key = match.group(1)
        if key == "SPIFFE_LLM_CERT":
            return env[key]
        value = env.get(key)
        if value is None:
            # Leave unrelated placeholders for LibreChat to resolve, but those
            # used by this deployment should exist in .env.
            return match.group(0)
        return value

    rendered = PLACEHOLDER.sub(replace, text)
    remaining = [
        match.group(1)
        for match in PLACEHOLDER.finditer(rendered)
        if match.group(1) not in {"SPIFFE_LLM_CERT"}
    ]
    important = {
        "RUNTIME_SHIELD_MCP_CLIENT_ID",
        "RUNTIME_SHIELD_MCP_CLIENT_SECRET",
        "RUNTIME_SHIELD_GATEWAY_API_KEY",
    }
    missing = sorted(important.intersection(remaining))
    if missing:
        raise SystemExit(
            "Missing values for LibreChat runtime placeholders: " + ", ".join(missing)
        )

    OUTPUT.write_text(rendered)
    os.chmod(OUTPUT, 0o600)
    print(f"Rendered {OUTPUT} from {TEMPLATE} and {CERT}")


if __name__ == "__main__":
    main()

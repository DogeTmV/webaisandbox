"""One-time secret & config generator for Web AI Sandbox Relay.

Generates:
  - relay/.env   (stores ONLY SHA-256 hashes + HMAC cookie secret)
  - worker/.env  (stores plaintext Wall Password + Device Token for outbound auth)
  - workspace/README.txt (safe dummy file for first test)
"""
from __future__ import annotations

import argparse
import hashlib
import os
import secrets
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _chmod_600(path: Path) -> None:
    if os.name == "posix":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def generate_configs(
    root: Path = ROOT,
    relay_url: str = "http://127.0.0.1:8000",
    cookie_secure: bool = False,
    force: bool = False,
) -> dict[str, str]:
    relay_env = root / "relay" / ".env"
    worker_env = root / "worker" / ".env"
    if not force and (relay_env.exists() or worker_env.exists()):
        raise FileExistsError("relay/.env or worker/.env already exists. Re-run with --force to rotate ALL secrets.")

    wall_password = secrets.token_urlsafe(36)   # Exact 48 URL-safe chars (288 bits entropy)
    device_token = secrets.token_urlsafe(36)    # Exact 48 URL-safe chars (288 bits entropy)
    cookie_secret = secrets.token_hex(32)       # 256-bit HMAC cookie signer key

    relay_env.parent.mkdir(parents=True, exist_ok=True)
    worker_env.parent.mkdir(parents=True, exist_ok=True)
    (root / "workspace").mkdir(parents=True, exist_ok=True)

    relay_env.write_text(
        "\n".join([
            "# Relay Server Config - stores HASHES ONLY (no plaintext passwords)",
            f"WALL_PASSWORD_HASH={sha256_hex(wall_password)}",
            f"DEVICE_TOKEN_HASH={sha256_hex(device_token)}",
            f"COOKIE_SECRET={cookie_secret}",
            f"COOKIE_SECURE={'true' if cookie_secure else 'false'}",
            "TRUST_PROXY=false",
            "ENABLE_KEY_MIRROR=true",
            "RELAY_DB_PATH=relay/relay_state.db",
            "",
        ]),
        encoding="utf-8",
    )

    worker_env.write_text(
        "\n".join([
            "# Local PC Worker Config - keep private!",
            f"RELAY_URL={relay_url}",
            f"WALL_PASSWORD={wall_password}",
            f"DEVICE_TOKEN={device_token}",
            f"WORKSPACE_DIR={str((root / 'workspace').resolve())}",
            "CONTAINER_RUNTIME=docker",
            "SANDBOX_IMAGE=web-ai-sandbox:latest",
            "CONTAINER_UID_GID=1000:1000",
            "CONTAINER_TIMEOUT_SECONDS=25",
            "POLL_INTERVAL_SECONDS=2.0",
            "ENABLE_OLLAMA_AUDITOR=true",
            "OLLAMA_URL=http://127.0.0.1:11434",
            "OLLAMA_MODEL=qwen2.5-coder:3b",
            "TRUST_AUDITOR_ALLOW=false",
            "",
        ]),
        encoding="utf-8",
    )

    _chmod_600(relay_env)
    _chmod_600(worker_env)

    return {
        "wall_password": wall_password,
        "device_token": device_token,
        "relay_env": str(relay_env),
        "worker_env": str(worker_env),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate relay/.env and worker/.env secrets.")
    parser.add_argument("--relay-url", default="http://127.0.0.1:8000", help="Public HTTPS URL of relay (or localhost for testing).")
    parser.add_argument("--cookie-secure", action="store_true", help="Set COOKIE_SECURE=true (required for HTTPS deployments).")
    parser.add_argument("--force", action="store_true", help="Overwrite existing .env files and rotate secrets.")
    args = parser.parse_args()

    result = generate_configs(ROOT, relay_url=args.relay_url, cookie_secure=args.cookie_secure, force=args.force)
    print("\n" + "=" * 72)
    print("SECRETS GENERATED SUCCESSFULLY")
    print("=" * 72)
    print(f"relay/.env  -> {result['relay_env']} (hashes only)")
    print(f"worker/.env -> {result['worker_env']} (keep private!)")
    print()
    print("48-Char Outer Wall Password (save to your password manager, NEVER share with Web AI):")
    print(f"  {result['wall_password']}")
    print("=" * 72 + "\n")


if __name__ == "__main__":
    main()

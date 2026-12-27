# Web AI Sandbox Relay

A zero-inbound, defense-in-depth relay letting a Web AI (or browser extension / connector) run sandboxed coding tasks on your PC without burning IDE agent credits.

## Architecture (6 Layers)

| Layer | File | Role |
|---|---|---|
| **Layer 1 — Outer Gate** | `relay/server.py`, `relay/core.py` | 48-char URL-safe random wall password (SHA-256 hash stored, constant-time compare, per-IP rate limit, `HttpOnly`/`SameSite=Strict` cookie) |
| **Layer 2 — Rotating Keys** | `relay/core.py` | Random expanding-quota chain (`10 -> 20 -> 30 -> 40 = 100` hard cap), retired-key reuse kills the whole session, single-use `command_id` nonces, 10–60s TTL |
| **Layer 3 — Relay Queue** | `relay/server.py`, `relay/core.py` | Outbound-only PC polling with separate `X-Device-Token` + 24 KB output truncation + SQLite WAL persistence |
| **Layer 4 — Policy & Auditor** | `worker/policy.py`, `worker/worker.py` | `4a` deterministic hard rules, `4b` stateless Ollama local LLM auditor (zero memory, strict JSON, fail-closed), `4c` local PC terminal approval |
| **Layer 5 — Docker Sandbox** | `sandbox/Dockerfile`, `worker/worker.py` | Disposable container with `--network=none`, `--read-only`, `--tmpfs /tmp:rw,nosuid,nodev,noexec,size=128m`, `--cap-drop=ALL`, `no-new-privileges`, UID `1000:1000`, 1 GB RAM / 1 CPU / 128 PIDs, timeout auto-kill, `./workspace` bind mount only |
| **Layer 6 — Export Airlock** | `scripts/audit_export.py` | Static scanner for `package.json` hooks, `requirements.txt` URLs, `eval`/`exec`/`subprocess`, symlinks, and outbound URLs before host run or publish |

## Quick Local Test (All on 1 PC)

```bash
# 1. Create virtualenv & install deps
python -m venv .venv
source .venv/bin/activate        # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r relay/requirements.txt -r worker/requirements.txt

# 2. Generate 48-char wall password + device token + cookie secret
python scripts/setup.py

# 3. Verify all security tests pass
python -m unittest tests/test_security.py -v

# 4. Build locked-down Docker sandbox image (set INSTALL_NODE=1 to include Node/npm)
bash sandbox/build_sandbox.sh    # Windows PS: .\sandbox\build_sandbox.ps1

# 5. Terminal A — start the relay
uvicorn relay.server:app --host 127.0.0.1 --port 8000

# 6. Terminal B — mint Gen 1 key, then start outbound worker
python worker/worker.py mint
python worker/worker.py run
```

Open `http://127.0.0.1:8000`, unlock with your 48-character wall password, paste your Gen 1 key, and test `ls -la`.

## Going Public Safely (HTTPS via Cloudflare Tunnel)

1. Run `python scripts/setup.py --relay-url https://relay.yourdomain.com --cookie-secure --force` (or flip `COOKIE_SECURE=true` and `TRUST_PROXY=true` in `relay/.env`).
2. Keep `uvicorn` bound strictly to `127.0.0.1:8000` (or run `docker compose -f deploy/docker-compose.relay.yml up -d --build`).
3. Point `cloudflared tunnel` at `http://127.0.0.1:8000` so TLS terminates at Cloudflare and zero ports are opened on your router.
4. Update `RELAY_URL` in `worker/.env` to `https://relay.yourdomain.com` and run `python worker/worker.py mint` + `run`.

## Operational Notes

- **Linux UID permissions:** If `id -u` on your Linux host isn't `1000`, set `CONTAINER_UID_GID=$(id -u):$(id -g)` in `worker/.env` (root `0:0` is hard-refused).
- **Optional Ollama auditor:** Install Ollama and pull a small coder model (`ollama pull qwen2.5-coder:3b`). If Ollama isn't running, Layer 4b automatically **fails closed** to local manual approval (`ASK_HUMAN`). Set `ENABLE_OLLAMA_AUDITOR=false` to skip the HTTP call.
- **No plaintext secrets on Web AI:** Never paste your 48-char Wall Password or Device Token into any AI chat prompt — only the active rotating session key!
- **Before running/publishing anything built in `./workspace`:** Run `python scripts/audit_export.py` and review every `HIGH` item plus `git diff`.

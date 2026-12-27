#!/usr/bin/env bash
set -euo pipefail
RUNTIME="${CONTAINER_RUNTIME:-docker}"
INSTALL_NODE="${INSTALL_NODE:-0}"
echo "Building web-ai-sandbox:latest using ${RUNTIME} (INSTALL_NODE=${INSTALL_NODE})..."
"${RUNTIME}" build --build-arg "INSTALL_NODE=${INSTALL_NODE}" -t web-ai-sandbox:latest -f sandbox/Dockerfile sandbox
echo "Done. Sandbox image web-ai-sandbox:latest is ready."

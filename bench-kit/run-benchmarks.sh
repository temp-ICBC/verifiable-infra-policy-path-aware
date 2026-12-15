#!/usr/bin/env bash
# Replay the public proofs and recorded experiments without generating new keys.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ ! -x .venv/bin/python3 || ! -d circuits/node_modules ]]; then
    echo 'Run bash bench-kit/setup.sh first.' >&2
    exit 1
fi
export PATH="$PWD/.venv/bin:$PWD/circuits/node_modules/.bin:$PATH"
export PYTHONDONTWRITEBYTECODE=1

demo() {
    echo 'Checking the named committee and compact election audits'
    python3 -m committee.compact_demo
    echo 'Checking first success and exhaustion'
    python3 -m committee.first --verify committee/recorded/first/choice
    python3 -m committee.first --verify committee/recorded/first/empty
}

checkpoints() {
    echo 'Eight draws, 15 transcripts and 10,000 beacon replays'
    python3 -m committee.checkpoint_bench_report committee/recorded/checkpoint
    echo 'Twelve draws, nine transcripts and 10,000 beacon replays'
    python3 -m committee.checkpoint12 --verify committee/recorded/checkpoint12
    python3 bench-kit/summary.py
}

case "${1:-all}" in
    demo) demo ;;
    checkpoints) checkpoints ;;
    all)
        echo 'Checking the policy models, election proofs and scaling results'
        sh committee/check.sh
        python3 circuits/decision-timing.py --verify
        checkpoints
        ;;
    *)
        echo 'Usage: bash bench-kit/run-benchmarks.sh [demo|checkpoints|all]' >&2
        exit 2
        ;;
esac
echo 'Replay completed.'

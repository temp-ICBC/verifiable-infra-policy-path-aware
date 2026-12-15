#!/bin/sh
# Run from any directory after installing the dependencies in circuits/.
set -eu
cd "$(dirname "$0")/.."
if ! (cd circuits && node -e 'for (const p of ["snarkjs","circomlibjs"]) require.resolve(p)' 2>/dev/null); then
    # Some development environments have installed snarkjs as a global CLI.
    NODE_PATH="${NODE_PATH:+$NODE_PATH:}$(npm root -g)"
    export NODE_PATH
fi
python3 -B -m unittest discover -s committee
python3 -B -m unittest discover -s policy
python3 -B -m unittest discover -s integration
node circuits/registration.test.cjs
python3 -B -m committee.compact_demo
python3 -B -m committee.selection_study --verify
python3 -B -m committee.operator_study --verify
python3 -B -m committee.quiet_bench committee/recorded/quiet
python3 -B -m committee.first --verify committee/recorded/first/repeated
python3 -B -m committee.first --verify committee/recorded/first/backup
python3 -B -m committee.first --verify committee/recorded/first/voting --vote-bps 4000
python3 -B -m committee.direct_boundaries --verify committee/recorded/direct/boundaries \
    --keys committee/recorded/direct/keys
python3 -B -m committee.menu_study --verify
python3 -B circuits/scale.py --only check
node circuits/scale.cjs check circuits/recorded-scale/*.json
python3 -B -m committee.direct_evaluation --verify committee/recorded/direct
python3 -B -m committee.direct_controls --verify committee/recorded/direct/controls \
    --keys committee/recorded/direct/keys
for chain in ethereum solana sui; do
    python3 -B -m committee.audit --direct --chain "$chain" --at 1796051909 \
        --keys committee/recorded/direct/keys --pins "committee/recorded/direct/$chain/pins.json" \
        --receipt "committee/recorded/direct/$chain/receipt.json"
    python3 -B -m committee.audit --chain "$chain" --at 1796051909 \
        --keys committee/recorded/keys --pins "committee/recorded/$chain/pins.json" \
        --receipt "committee/recorded/$chain/receipt.json"
    python3 -B -m committee.demo --chain "$chain" --keys committee/recorded/keys \
        --verify "committee/recorded/$chain" --require-diversity
done
python3 -B -m committee.audit --direct --chain ethereum --at 1796051909 \
    --max-members-per-as 3 --keys committee/recorded/direct/keys \
    --pins committee/recorded/direct/member-limit/pins.json \
    --receipt committee/recorded/direct/member-limit/receipt.json
for variant in member-limit disjoint vote-limit; do
    case "$variant" in
        member-limit) set -- --max-members-per-as 3 ;;
        disjoint) set -- --disjoint-only ;;
        vote-limit) set -- --max-vote-bps 5000 ;;
    esac
    python3 -B -m committee.audit --chain ethereum --at 1796051909 "$@" \
        --keys committee/recorded/keys --pins "committee/recorded/$variant/pins.json" \
        --receipt "committee/recorded/$variant/receipt.json"
    python3 -B -m committee.demo --chain ethereum --keys committee/recorded/keys "$@" \
        --verify "committee/recorded/$variant" --require-diversity
done
python3 -B -m experiments.as_policy_family
python3 -B -m committee.failover --verify committee/recorded/failover
python3 -B -m committee.combined --keys committee/recorded/keys --verify committee/recorded/combined
python3 -B -m committee.check_results
python3 -B -m committee.controls --keys committee/recorded/keys \
    --unbound-keys committee/recorded/unbound/keys --verify committee/recorded/controls

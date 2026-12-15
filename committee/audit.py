"""Public verification of a direct or baseline result without private paths or openings."""

import argparse
from pathlib import Path

from .chains import example, normalize
from .demo import load
from .service import verify_lab
from .selection import chosen_policy, policy_options


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    checkpoint = parser.add_mutually_exclusive_group(required=True)
    checkpoint.add_argument("--chain", choices=["ethereum", "solana", "sui"],
                            help="reconstruct a synthetic laboratory checkpoint")
    checkpoint.add_argument("--snapshot", type=Path, help="independently authenticated chain export")
    parser.add_argument("--at", type=int, required=True, help="verifier's audit time in Unix seconds")
    parser.add_argument("--keys", type=Path, required=True, help="trusted verification key directory")
    parser.add_argument("--pins", type=Path, required=True,
                        help="independent trusted configuration, pinned log or certificate, and beacon")
    parser.add_argument("--receipt", type=Path, required=True, help="untrusted submitted receipt")
    parser.add_argument("--direct", action="store_true",
                        help="require validator-signed log entries and the v6 position-bound proof")
    policy_options(parser)
    args = parser.parse_args()
    snapshot = normalize(example(args.chain) if args.chain else load(args.snapshot))
    if args.direct:
        from .direct import verify_direct
        verify_direct(snapshot, load(args.pins), load(args.receipt), args.at, args.keys,
                      policy=chosen_policy(args))
        print("Verified the signed validator log, software quote and committee policy proof.")
        return
    verify_lab(snapshot, load(args.pins), load(args.receipt), args.at, args.keys,
               policy=chosen_policy(args))
    print("Verified the application commitment and the committee policy proof.")


if __name__ == "__main__":
    main()

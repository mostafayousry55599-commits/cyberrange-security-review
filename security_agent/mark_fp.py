










from __future__ import annotations

import argparse

from security_agent import fp_store


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--id", required=True, help="finding id (fingerprint) from report.json")
    parser.add_argument("--by", required=True, help="reviewer's name/handle")
    parser.add_argument("--reason", required=True)
    parser.add_argument("--scope", default="exact-match", choices=["exact-match", "rule-wide"])
    parser.add_argument("--path", default=fp_store.DEFAULT_PATH)
    args = parser.parse_args()

    fp_store.mark_false_positive(args.id, args.by, args.reason, args.scope, args.path)
    print(f"Recorded {args.id} as a human-approved false positive in {args.path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

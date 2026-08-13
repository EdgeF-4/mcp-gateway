#!/usr/bin/env python3
"""Print the SHA-256 digest of an API key for use in config.json.

The gateway never stores raw API keys, only their SHA-256 digests. Generate a
strong random key, hand the key to the client, and put the digest in the config:

    python3 scripts/hash_key.py "the-raw-key"

To generate a fresh random key and its digest at once:

    python3 scripts/hash_key.py --generate
"""

import argparse
import hashlib
import secrets
import sys


class ActionableArgumentParser(argparse.ArgumentParser):
    """Keep command-line syntax failures actionable."""

    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(
            2,
            f"{self.prog}: error: {message}. Next: run "
            "'python3 scripts/hash_key.py --help', correct the arguments, "
            "then retry.\n",
        )


def main(argv=None):
    parser = ActionableArgumentParser(description="Hash an API key for config.json.")
    parser.add_argument("key", nargs="?", help="the raw API key to hash")
    parser.add_argument(
        "--generate",
        action="store_true",
        help="generate a random key and print both the key and its digest",
    )
    args = parser.parse_args(argv)

    if args.generate:
        key = secrets.token_urlsafe(32)
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
        print(f"key:    {key}")
        print(f"sha256: {digest}")
        return 0

    if not args.key:
        parser.print_usage(sys.stderr)
        print(
            "error: no key was provided. Next: rerun with a raw key argument, "
            "or run 'python3 scripts/hash_key.py --generate' to create one.",
            file=sys.stderr,
        )
        return 2

    print(hashlib.sha256(args.key.encode("utf-8")).hexdigest())
    return 0


if __name__ == "__main__":
    sys.exit(main())

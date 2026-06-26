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


def main(argv=None):
    parser = argparse.ArgumentParser(description="Hash an API key for config.json.")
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
        print("error: provide a key or use --generate", file=sys.stderr)
        return 2

    print(hashlib.sha256(args.key.encode("utf-8")).hexdigest())
    return 0


if __name__ == "__main__":
    sys.exit(main())

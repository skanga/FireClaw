#!/usr/bin/env sh
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"

java "$SCRIPT_DIR/ValidateProxyJdk.java" "$@"

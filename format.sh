#!/bin/sh
set -e

# Stale cache entries can hide unformatted files. Start with an empty cache, as
# older versions of Black do not support --no-cache.
BLACK_CACHE_DIR=$(mktemp -d)
export BLACK_CACHE_DIR
trap 'rm -rf "$BLACK_CACHE_DIR"' EXIT

python -m black .
clang-format -i --style=file src/*.c src/*.h

#!/bin/sh
# Start the native temporary instance for this checkout. Use --preview explicitly for port 19000.
set -eu
exec python3 -B dev/local.py start "$@"

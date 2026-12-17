#!/bin/sh
set -eu

if [ "$#" -eq 0 ]; then
    exec /usr/local/bin/tangguard
fi
exec /usr/local/bin/tangguardctl "$@"

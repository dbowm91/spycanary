#!/bin/sh
set -eu
cd "$(dirname "$0")"
for role in baseline candidate; do
    variant=0
    if [ "$role" = candidate ]; then variant=1; fi
    /usr/bin/gcc -O0 -fcf-protection=none -fno-builtin -fno-pie -no-pie -fno-stack-protector \
        -DCANDIDATE="$variant" subject.c -o "$role"
done
chmod 0555 baseline candidate
sha256sum baseline candidate > artifacts.sha256

#!/bin/sh
set -eu
cd "$(dirname "$0")"
mkdir -p bin
flags="-O0 -fno-builtin -fno-pie -no-pie -fno-stack-protector -fcf-protection=none"
for name in r1_left r1_right r2_left r2_right r3 r4; do
    gcc $flags "sources/$name.c" -o "bin/$name"
done
gcc $flags sources/r5_main.c sources/r5_a.c sources/r5_b.c -o bin/r5
head -c 64 bin/r1_left > bin/r6
chmod a-x bin/*

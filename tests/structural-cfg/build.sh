#!/bin/sh
set -eu
cd "$(dirname "$0")"
mkdir bin
for name in a_base a_candidate b_base b_candidate c_unreachable d_indirect e_crossjump f_midjump f2_midjump; do
    /usr/bin/gcc -O0 -fcf-protection=none -fno-builtin -fno-pie -no-pie -fno-stack-protector \
        "sources/$name.c" -o "bin/$name"
done
chmod a-x bin/*

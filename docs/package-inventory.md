# Offline package inventory

Run privately, against an immutable regular file:

```sh
python3 pipeline/package_inventory.py deb application.deb
python3 pipeline/package_inventory.py tar archive.tar
python3 pipeline/package_inventory.py asar application.asar
```

The deliberately narrow profile reads Debian ar format 2.0 with one
data.tar or data.tar.gz member, checks gzip end/trailer and size, and
validates USTAR headers, checksums, regular members, directories and zero
padding. Control archive members are inventoried as opaque bytes. GNU/PAX,
link/special members, other compression (including xz and zstd), unpacked
ASAR files and links are rejected rather than silently skipped. ASAR uses
the Electron Pickle framing and bounded JSON file tree, with exact
same-span/same-metadata aliases represented as distinct logical records
sharing one physical ID/hash/entropy calculation. Other nonempty overlaps
are rejected. Nested .asar members are inspected once per physical span.
Non-package files remain opaque.

Offsets refer to the immediate parent bytes; decoded gzip TAR gets a new
parent identity without a fabricated physical offset. SHA-256 and entropy
describe bytes, not malignity, authenticity or runtime reachability.
ASAR integrity metadata is not verified. Nothing is extracted to disk,
executed, sent to a network, or used as a signature or scoring rule.

Input cap 64 MiB, aggregate expanded cap 32 MiB, cumulative byte work
cap 128 MiB, 4096 entry operations, ASAR header 1 MiB, container depth 4,
ASAR directory depth 32, names 1024 characters, cooperative ten-second
inspection deadline. No partial success is emitted on refusal; the
deadline is checked between operations, not preemption. File open is not
race-free; use a physically addressed immutable private file. This is a
private diagnostic, not a change to public scan reports or dashboard.

#include <stdio.h>
#define APP __attribute__((section("spycanary_text"),noinline,used,aligned(1)))

static APP void repeat_leaf(void) {
    (void)puts("tile");
    (void)putchar('.');
}
APP void tile_entry(void) {
    repeat_leaf();
}

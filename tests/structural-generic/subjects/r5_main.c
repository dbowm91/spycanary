#define APP __attribute__((section("spycanary_text"),noinline,used,aligned(1)))
APP void brick_entry(void);
APP void tile_entry(void);
APP int main(void) {
    brick_entry();
    tile_entry();
    return 0;
}

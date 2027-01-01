#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
#define APP __attribute__((section("spycanary_text"),noinline,used,aligned(1)))

static APP void tally_leaf(void) {
    char letter;
    int fd = open("/dev/null", O_RDONLY);
    (void)read(fd, &letter, 1);
    (void)close(fd);
}
static APP void caption_leaf(void) {
    (void)puts("sample-alpha");
    (void)putchar('.');
}
APP int main(void) {
    tally_leaf();
    caption_leaf();
    return 0;
}

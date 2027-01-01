#include <fcntl.h>
#include <unistd.h>
#define APP __attribute__((section("spycanary_text"),noinline,used,aligned(1)))

static APP void repeat_leaf(void) {
    char letter;
    int fd = open("/dev/null", O_RDONLY);
    (void)read(fd, &letter, 1);
    (void)close(fd);
}
APP void brick_entry(void) {
    repeat_leaf();
}

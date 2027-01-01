#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
#define APP __attribute__((section("spycanary_text"),noinline,used,aligned(1)))

static APP void shelf_read(void) {
    char letter;
    int fd = open("/dev/null", O_RDONLY);
    (void)read(fd, &letter, 1);
    (void)close(fd);
}
static APP void shelf_note(void) {
    (void)puts("shelf");
    (void)putchar('.');
}
APP int main(void) {
    void (*volatile next)(void) = shelf_read;
    next();
    shelf_note();
    return 0;
}

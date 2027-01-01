#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
#define APP __attribute__((section("spycanary_text"),noinline,used,aligned(1)))

static APP void drawer_read(void) {
    char letter;
    int fd = open("/dev/null", O_RDONLY);
    (void)read(fd, &letter, 1);
    (void)close(fd);
}
static APP void drawer_note(void) {
    (void)puts("drawer");
    (void)putchar('.');
}
APP int main(int argc, char **argv) {
    (void)argv;
    if (argc > 1) {
        drawer_read();
    } else {
        drawer_note();
    }
    return 0;
}

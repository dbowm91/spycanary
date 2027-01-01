#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
#define APP __attribute__((section("spycanary_text"),noinline,used,aligned(1)))

static APP void parcel_open(void) {
    char letter;
    int fd = open("/dev/null", O_RDONLY);
    (void)read(fd, &letter, 1);
    (void)read(fd, &letter, 1);
    (void)close(fd);
}
static APP void parcel_mark(void) {
    (void)putchar(':');
}
static APP void parcel_say(void) {
    (void)puts("sample-beta");
    parcel_mark();
    (void)puts("sample-gamma");
}
APP int main(void) {
    parcel_open();
    parcel_open();
    parcel_say();
    return 0;
}

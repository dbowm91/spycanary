#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/socket.h>
#define APP __attribute__((section("spycanary_text"),noinline,used,aligned(1)))

static APP void folio_copy(void) {
    char letter;
    int fd = open("/dev/null", O_RDONLY);
    (void)read(fd, &letter, 1);
    (void)close(fd);
}
static APP void folio_note(void) {
    (void)puts("folio-left");
    (void)putchar('!');
}
/* This unreachable helper retains the linked socket/connect imports. */
static APP void folio_unused_socket(void) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    (void)connect(fd, (const struct sockaddr *)0, 0);
    (void)close(fd);
}
APP int main(void) {
    folio_copy();
    folio_note();
    return 0;
}

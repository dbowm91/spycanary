#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/socket.h>
#define APP __attribute__((section("spycanary_text"),noinline,used,aligned(1)))

static APP void paper_copy(void) {
    char letter;
    int fd = open("/dev/null", O_RDONLY);
    (void)read(fd, &letter, 1);
    (void)close(fd);
}
static APP void paper_note(void) {
    (void)puts("folio-right");
    (void)putchar('?');
}
/* Local socket family only, deliberately invalid null destination. */
static APP void paper_local_trial(void) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    (void)connect(fd, (const struct sockaddr *)0, 0);
    (void)close(fd);
}
APP int main(void) {
    paper_copy();
    paper_note();
    paper_local_trial();
    return 0;
}

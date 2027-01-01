#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

__attribute__((noinline, used))
static void read_demo(void) {
    char value = 0;
    int fd = open("/dev/null", O_RDONLY);
    (void)read(fd, &value, 1);
    (void)close(fd);
}

__attribute__((noinline, used))
static void emit_demo(void) {
    (void)puts("synthetic marker");
}

__attribute__((noinline, used))
static void relay_demo(void) {
    emit_demo();
}

int main(void) {
    read_demo();
#if ENABLE_OUTPUT
    relay_demo();
#endif
    return 0;
}

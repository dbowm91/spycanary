#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

int main(void) {
    char byte;
    int fd = open("synthetic-file", O_RDONLY);
    if (fd >= 0) {
        (void)read(fd, &byte, 1);
        (void)close(fd);
    }
    puts("socket connect");
    return 0;
}

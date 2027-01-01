#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>

int main(void) {
    char byte;
    int fd = open("synthetic-file", O_RDONLY);
    if (fd >= 0) {
        (void)read(fd, &byte, 1);
        (void)close(fd);
    }
    puts("socket connect");
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock >= 0) {
        struct sockaddr_in addr = {0};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(9);
        (void)connect(sock, (struct sockaddr *)&addr, sizeof(addr));
        (void)close(sock);
    }
    return 0;
}

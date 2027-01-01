#include <fcntl.h>
#include <unistd.h>
int main(void) {
    int fd = open("/opt/structural/public.marker", O_RDONLY);
    if (fd < 0) return 1;
    int alias = dup(fd);
    if (alias < 0) { close(fd); return 2; }
    int first = close(alias);
    int second = close(fd);
    return first != 0 || second != 0;
}

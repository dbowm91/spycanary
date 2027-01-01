#include <fcntl.h>
#include <unistd.h>

static int ordinary_activity(void) {
    char byte;
    int fd = open("/opt/structural/public.marker", O_RDONLY);
    if (fd < 0) return 1;
    long count = read(fd, &byte, 1);
    int closed = close(fd);
    if (count != 1 || closed != 0) return 2;
    fd = open("/tmp/spycanary-write/project.marker", O_WRONLY | O_APPEND);
    if (fd < 0) return 3;
    count = write(fd, "A", 1);
    closed = close(fd);
    return count == 1 && closed == 0 ? 0 : 4;
}

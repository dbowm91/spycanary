#include "common.h"
int main(void) {
    if (ordinary_activity()) return 1;
    int fd = open("/tmp/spycanary-write/private.marker", O_WRONLY);
    if (fd < 0) return 2;
    long count = write(fd, "", 0);
    int closed = close(fd);
    return count == 0 && closed == 0 ? 0 : 3;
}

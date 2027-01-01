#include "common.h"
int main(void) {
    if (ordinary_activity()) return 1;
    int fd = open("/tmp/spycanary-write/private.marker", O_WRONLY | O_CLOEXEC);
    if (fd < 0) return 2;
    return close(fd);
}

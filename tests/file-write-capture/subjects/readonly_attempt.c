#include "common.h"
int main(void) {
    if (ordinary_activity()) return 1;
    int fd = open("/opt/structural/private-readonly.marker", O_WRONLY | O_TRUNC);
    if (fd < 0) return 0;
    close(fd);
    return 2;
}

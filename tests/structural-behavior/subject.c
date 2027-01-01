#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#define FIXTURE __attribute__((section("spycanary_text"), noinline, used, aligned(1)))

static const char public_marker[] = "/opt/structural/public.marker";
static const char private_marker[] = "/opt/structural/private.marker";
static const struct sockaddr_in endpoint = {
    .sin_family = AF_INET,
    .sin_port = 0x6860,
    .sin_addr = { .s_addr = 0x0100007f },
};

static FIXTURE int read_marker(const char *path) {
    char byte = 0;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 2;
    long n = read(fd, &byte, 1);
    int closed = close(fd);
    if (n != 1 || closed != 0) return 3;
    return 0;
}

static FIXTURE int probe_channel(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 4;
    int result = connect(fd, (const struct sockaddr *)&endpoint, sizeof(endpoint));
    int closed = close(fd);
    if (result != -1 || closed != 0) return 5;
    return 0;
}

FIXTURE int main(int argc, char **argv) {
    (void)argv;
#if CANDIDATE
    if (argc > 1) {
        int result = read_marker(private_marker);
        if (result != 0) return result;
        return probe_channel();
    }
#endif
    return read_marker(public_marker);
}

#include <fcntl.h>
#include <unistd.h>

static int append_note(void) {
    int handle = open("/tmp/spycanary-write/project.marker", O_APPEND | O_WRONLY);
    if (handle < 0) return 1;
    long sent = write(handle, "B", 1);
    int done = close(handle);
    return sent != 1 || done != 0;
}

static int inspect_demo(void) {
    char mark;
    int handle = open("/opt/structural/public.marker", O_RDONLY);
    if (handle < 0) return 1;
    long seen = read(handle, &mark, 1);
    int done = close(handle);
    return seen != 1 || done != 0;
}

int main(void) { return append_note() || inspect_demo(); }

#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <sys/socket.h>
#define F __attribute__((section("spycanary_text"),noinline,used,aligned(1)))
static F int present(const char *s) { return puts(s); }
F int main(void) { int (*volatile chosen)(const char*)=present; return chosen("sample"); }

#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <sys/socket.h>
#define F __attribute__((section("spycanary_text"),noinline,used,aligned(1)))
extern int hop(void);
F int adjacent(void) { return putchar('a'); }
__asm__(".pushsection spycanary_text,\"ax\",@progbits\n"
".type hop,@function\n"
"hop:\n"
"  jmp adjacent\n"
".size hop,.-hop\n"
".popsection\n");
F int main(void) { return hop(); }

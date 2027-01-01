#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <sys/socket.h>
#define F __attribute__((section("spycanary_text"),noinline,used,aligned(1)))
static F void morning(int v) { if(v>3) puts("wide"); else putchar('k'); }
F int main(int argc,char **argv) { (void)argv; morning(argc); return 0; }

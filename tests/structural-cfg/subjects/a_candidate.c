#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <sys/socket.h>
#define F __attribute__((section("spycanary_text"),noinline,used,aligned(1)))
static F int station(void) { int fd=open("/dev/null",O_RDONLY); char b=0; read(fd,&b,1); return close(fd); }
static F void horizon(int v) { if(v>1) { puts("day"); station(); } else putchar('n'); }
F int main(int argc,char **argv) { (void)argv; horizon(argc); return 0; }

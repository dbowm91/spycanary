#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <sys/socket.h>
#define F __attribute__((section("spycanary_text"),noinline,used,aligned(1)))
static F void print_large(void) { puts("large"); puts("again"); }
static F void print_small(void) { putchar('s'); }
static F void range(int v) { if(v<=3) print_small(); else print_large(); }
F int main(int argc,char **argv) { (void)argv; range(argc); return 0; }

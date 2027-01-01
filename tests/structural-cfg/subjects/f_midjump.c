#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <sys/socket.h>
#define F __attribute__((section("spycanary_text"),noinline,used,aligned(1)))
extern int fractured(int);
__asm__(".pushsection spycanary_text,\"ax\",@progbits\n"
".type fractured,@function\n"
"fractured:\n"
"  test %edi,%edi\n"
"  jne 1f+1\n"
"1: mov $17,%eax\n"
"  ret\n"
".size fractured,.-fractured\n"
".popsection\n");
F int main(int argc,char **argv) { (void)argv; return fractured(argc); }

#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <sys/socket.h>
#define F __attribute__((section("spycanary_text"),noinline,used,aligned(1)))
extern int map(void);
__asm__(".pushsection spycanary_text,\"ax\",@progbits\n"
".type map,@function\n"
"map:\n"
"  jmp 2f\n"
"  sub $8,%rsp\n"
"  lea .Ldev(%rip),%rdi\n"
"  xor %esi,%esi\n"
"  xor %eax,%eax\n"
"  call open@PLT\n"
"  add $8,%rsp\n"
"2: xor %eax,%eax\n"
"  ret\n"
".size map,.-map\n"
".popsection\n"
".pushsection .rodata\n"
".Ldev: .asciz \"/dev/null\"\n"
".popsection\n");
F int main(void) { puts("map"); return map(); }

#include <stdio.h>
#define F __attribute__((section("spycanary_text"),noinline,used,aligned(1)))
extern int fracture_two(int);
__asm__(".pushsection spycanary_text,\"ax\",@progbits\n"
".type fracture_two,@function\n"
"fracture_two:\n"
"  test %edi,%edi\n"
"  jne 1f+1\n"
"1: mov $23,%eax\n"
"  ret\n"
".size fracture_two,.-fracture_two\n"
".popsection\n");
F int main(int argc,char **argv) { (void)argv; puts("boundary"); return fracture_two(argc); }

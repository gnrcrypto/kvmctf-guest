#include <stdio.h>
#include <stdint.h>
int main(void) {
    uint64_t rax=100, rbx=0, rcx=0, rdx=0, rsi=0, rdi=0;
    asm volatile("vmcall" : "+a"(rax), "+b"(rbx), "+c"(rcx), "+d"(rdx), "+S"(rsi), "+D"(rdi) :: "memory", "cc");
    printf("hc100 zeros:   rax=%llx\n", (unsigned long long)rax);
    rax=100; rbx=0xffffffff82820c60ULL; rcx=0xffffffff82d817a0ULL; rdx=0;
    asm volatile("vmcall" : "+a"(rax), "+b"(rbx), "+c"(rcx), "+d"(rdx) :: "memory", "cc");
    printf("hc100 addrs:   rax=%llx\n", (unsigned long long)rax);
    rax=0; rbx=0; rcx=0; rdx=0;
    asm volatile("vmcall" : "+a"(rax), "+b"(rbx), "+c"(rcx), "+d"(rdx) :: "memory", "cc");
    printf("hc0 probe:     rax=%llx\n", (unsigned long long)rax);
    return 0;
}

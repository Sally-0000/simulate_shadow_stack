#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <stdarg.h>
#include <sys/mman.h>
#include <string.h>

#define FUNC_ENTRY() do { \
    void *__ret_addr = __builtin_return_address(0); \
    shadow_stack_push(__ret_addr); \
} while(0)

#define FUNC_EXIT() do { \
    void *__ret_addr = __builtin_return_address(0); \
    shadow_stack_check(__ret_addr); \
} while(0)

#define PROTECTED_FUNC_BEGIN() FUNC_ENTRY()
#define PROTECTED_FUNC_END() FUNC_EXIT()

void *shadow_stack;
void **ssp;
void **sbp;

void shadow_stack_init() {
    shadow_stack = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (shadow_stack == MAP_FAILED) {
        perror("[system]Shadow stack init failed");
        exit(1);
    }
    sbp = (void **)((char *)shadow_stack + 4096);
    ssp = sbp;
    printf("[system]Shadow stack protection enabled\n");
    printf("Shadow stack created:\n");
    printf("  Base address: %p\n", shadow_stack);
    printf("  Stack base (high): %p\n", sbp);
    printf("  Stack top (current): %p\n", ssp);
    printf("  Stack size: 4096 bytes\n");
}

void shadow_stack_push(void *ret_addr) {
    if (ssp <= (void **)shadow_stack) {
        printf("[system]Shadow stack overflow!\n");
        exit(1);
    }
    ssp--;
    *ssp = ret_addr;
}

void shadow_stack_check(void *curr_addr) {
    if (ssp >= sbp) {
        printf("[system]Shadow stack underflow!\n");
        exit(1);
    }
    
    void *saved_addr = *ssp;
    ssp++;
    
    if (curr_addr != saved_addr) {
        printf("[system]SECURITY ALERT: Return address tampering detected!\n");
        printf("Expected: %p\n", saved_addr);
        printf("Found: %p\n", curr_addr);
        printf("Possible ROP/JOP attack blocked!\n");
        exit(1);
    }
}

void vulnerable_function() {
    PROTECTED_FUNC_BEGIN();
    char buffer[16];
    gets(buffer);
    PROTECTED_FUNC_END();
}

int main() {
    shadow_stack_init();
    PROTECTED_FUNC_BEGIN();
    vulnerable_function();
    PROTECTED_FUNC_END();
    return 0;
}
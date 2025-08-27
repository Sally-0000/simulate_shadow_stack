#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <stdarg.h>
#include <sys/mman.h>
#include <string.h>

// 声明gets函数
char *gets(char *s);

// Shadow stack runtime
void *shadow_stack;
void **ssp;
void **sbp;
int shadow_stack_enabled = 0;

__attribute__((constructor)) void shadow_stack_init()
{
    shadow_stack = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (shadow_stack == MAP_FAILED)
    {
        perror("[system]Shadow stack init failed");
        exit(1);
    }
    sbp = (void **)((char *)shadow_stack + 4096);
    ssp = sbp;
    shadow_stack_enabled = 1;
    printf("[system]Auto Shadow stack protection enabled\n");
    printf("Shadow stack created:\n");
    printf("  Base address: %p\n", shadow_stack);
    printf("  Stack base (high): %p\n", sbp);
    printf("  Stack top (current): %p\n", ssp);
    printf("  Stack size: 4096 bytes\n");
}

__attribute__((destructor)) void shadow_stack_cleanup()
{
    if (shadow_stack_enabled)
    {
        munmap(shadow_stack, 4096);
        printf("[system]Shadow stack protection disabled\n");
    }
}

void __shadow_stack_push(void *ret_addr)
{
    if (!shadow_stack_enabled)
        return;

    if (ssp <= (void **)shadow_stack)
    {
        printf("[system]Shadow stack overflow!\n");
        exit(1);
    }
    ssp--;
    *ssp = ret_addr;
}

void __shadow_stack_check(void *curr_addr)
{
    if (!shadow_stack_enabled)
        return;

    if (ssp >= sbp)
    {
        printf("[system]Shadow stack underflow!\n");
        exit(1);
    }

    void *saved_addr = *ssp;
    ssp++;

    if (curr_addr != saved_addr)
    {
        printf("[system]SECURITY ALERT: Return address tampering detected!\n");
        printf("Expected: %p\n", saved_addr);
        printf("Found: %p\n", curr_addr);
        printf("Possible ROP/JOP attack blocked!\n");
        exit(1);
    }
}

// 编译器会自动插入这些调用
__attribute__((no_instrument_function)) void __cyg_profile_func_enter(void *this_fn, void *call_site)
{
    // 确保影子栈已初始化
    if (!shadow_stack_enabled)
    {
        return;
    }

    // 对于main函数，call_site可能为NULL或无效
    if (call_site == NULL || call_site == (void *)0x1)
    {
        printf("[debug] Skipping main function entry (call_site: %p)\n", call_site);
        return;
    }

    printf("[debug] Function enter: this_fn=%p, call_site=%p\n", this_fn, call_site);
    __shadow_stack_push(call_site);
}

__attribute__((no_instrument_function)) void __cyg_profile_func_exit(void *this_fn, void *call_site)
{
    // 确保影子栈已初始化
    if (!shadow_stack_enabled)
    {
        return;
    }

    // 对于main函数，call_site可能为NULL或无效
    if (call_site == NULL || call_site == (void *)0x1)
    {
        printf("[debug] Skipping main function exit (call_site: %p)\n", call_site);
        return;
    }

    printf("[debug] Function exit: this_fn=%p, call_site=%p\n", this_fn, call_site);
    __shadow_stack_check(call_site);
}

void vulnerable_function()
{
    char buffer[16];
    gets(buffer);
    printf("Input received: %s\n", buffer);
}

int main()
{
    printf("Starting main function\n");
    vulnerable_function();
    printf("Returning from main\n");
    return 0;
}

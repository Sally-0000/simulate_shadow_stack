#include <sys/mman.h>
#include <unistd.h>
#include <stdlib.h>
#include <fcntl.h>

char *gets(char *s);

// Shadow stack runtime
void *shadow_stack;
void **ssp;
void **sbp;
int shadow_stack_enabled = 0;
static int in_hook = 0;

static size_t safe_strlen(const char *s)
{
    size_t len = 0;
    while (s[len])
        len++;
    return len;
}

static void safe_write(const char *msg)
{
    write(STDERR_FILENO, msg, safe_strlen(msg));
}

static inline void write_in(unsigned long value)
{
    __asm__ volatile("movq %0, %%fs:0x48" : : "r"(value));
}

static inline unsigned long read_in()
{
    unsigned long key;
    __asm__ volatile("movq %%fs:0x48, %0" : "=r"(key));
    return key;
}

unsigned long read_urandom_key()
{
    int fd;
    unsigned long key = 0;
    ssize_t bytes_read;
    fd = open("/dev/urandom", O_RDONLY);
    if (fd == -1)
    {
        safe_write("[ERROR] 无法打开/dev/urandom\n");
        exit(-1);
    }
    bytes_read = read(fd, &key, sizeof(key));
    if (bytes_read != sizeof(key))
    {
        safe_write("[WARNING] key读取出错\n");
        exit(-1);
    }
    close(fd);
    return key;
}

unsigned long generate_and_store_shadow_key()
{
    static int initialized = 0;
    if (!initialized)
    {
        unsigned long key = read_urandom_key();
        write_in(key);
        unsigned long stored_key = read_in();
        if (stored_key != key)
        {
            safe_write("[ERROR] 密钥验证失败\n");
            exit(-1);
        }
        initialized = 1;

#ifndef SHADOW_SILENT
        // safe_write("[system] 加密密钥已生成\n");
#endif
    }
    return read_in();
}

__attribute__((constructor)) void shadow_stack_init()
{
    if (shadow_stack_enabled)
        return;

    generate_and_store_shadow_key();

    shadow_stack = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (shadow_stack == MAP_FAILED)
    {
        safe_write("[system] Shadow stack init failed\n");
        exit(1);
    }
    sbp = (void **)((char *)shadow_stack + 4096);
    ssp = sbp;
    shadow_stack_enabled = 1;

#ifndef SHADOW_SILENT
    safe_write("[system] Shadow stack protection was enabled \n");
#endif
}

__attribute__((destructor)) void shadow_stack_cleanup()
{
    if (shadow_stack_enabled)
    {
        shadow_stack_enabled = 0;
        if (read_in())
        {
            write_in(0);
        }

        if (shadow_stack != NULL)
        {
            munmap(shadow_stack, 4096);
            shadow_stack = NULL;
        }
    }
}

void __fshadow_stack_push_encrypted(void *ret_addr)
{
    if (!shadow_stack_enabled || shadow_stack == NULL || !read_in())
        return;

    if (ssp <= (void **)shadow_stack)
    {
        safe_write("[system] Shadow stack overflow!\n");
        exit(1);
    }

    void *encrypted_addr = (void *)((unsigned long)ret_addr ^ read_in());
    ssp--;
    *ssp = encrypted_addr;

#ifdef SHADOW_DEBUG
    safe_write("[DEBUG] 加密返回地址并推入影子栈\n");
#endif
}

void __fshadow_stack_check_encrypted(void *curr_addr)
{
    if (!shadow_stack_enabled || shadow_stack == NULL || !read_in())
        return;

    if (ssp >= sbp)
    {
        return;
    }

    void *encrypted_addr = *ssp;
    void *decrypted_addr = (void *)((unsigned long)encrypted_addr ^ read_in());
    ssp++;

#ifdef SHADOW_DEBUG
    safe_write("[DEBUG] 解密并检查返回地址\n");
#endif

    if (curr_addr != decrypted_addr)
    {
        safe_write("\n=== SHADOW STACK SECURITY ALERT ===\n");
        safe_write("Return address tampering detected!\n");
        safe_write("Simulate shadow stack detected attack!\n");
        safe_write("Possible ROP/JOP attack blocked!\n");
        safe_write("Process terminated for security.\n");
        safe_write("==========================================\n");
        _exit(1);
    }
}

void __fshadow_stack_push(void *ret_addr)
{
    __fshadow_stack_push_encrypted(ret_addr);
}

void __fshadow_stack_check(void *curr_addr)
{
    __fshadow_stack_check_encrypted(curr_addr);
}

__attribute__((no_instrument_function)) void __cyg_profile_func_enter(void *this_fn, void *call_site)
{
    if (!shadow_stack_enabled || in_hook)
        return;

    in_hook = 1;

#ifdef SHADOW_DEBUG
    if (call_site != NULL && call_site != (void *)0x1)
    {
        safe_write("[DEBUG] Function enter - pushing encrypted address to shadow stack\n");
    }
    else
    {
        safe_write("[DEBUG] Function enter - skipping (invalid call_site)\n");
    }
#endif

    if (call_site != NULL && call_site != (void *)0x1 && shadow_stack != NULL)
    {
        __fshadow_stack_push_encrypted(call_site);
    }

    in_hook = 0;
}

__attribute__((no_instrument_function)) void __cyg_profile_func_exit(void *this_fn, void *call_site)
{
    if (!shadow_stack_enabled || in_hook)
        return;

    in_hook = 1; // 设置标志，防止递归

#ifdef SHADOW_DEBUG
    if (call_site != NULL && call_site != (void *)0x1)
    {
        safe_write("[DEBUG] Function exit - checking encrypted shadow stack\n");
    }
    else
    {
        safe_write("[DEBUG] Function exit - skipping (invalid call_site)\n");
    }
#endif

    if (call_site != NULL && call_site != (void *)0x1 && shadow_stack != NULL)
    {
        __fshadow_stack_check_encrypted(call_site);
    }

    in_hook = 0;
}
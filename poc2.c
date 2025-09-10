#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/mman.h>
#include <fcntl.h>

char *gets(char *s);

// Shadow stack runtime
void *shadow_stack;
void **ssp;
void **sbp;
static int in_hook = 0; // 防止递归调用

// 简单的strlen实现，避免调用库函数
static size_t safe_strlen(const char *s)
{
    size_t len = 0;
    while (s[len])
        len++;
    return len;
}

// 安全的写入函数，避免调用被插桩的库函数
static void safe_write(const char *msg)
{
    write(STDERR_FILENO, msg, safe_strlen(msg));
}

static inline void write_fs_48(unsigned long value)
{
    __asm__ volatile("movq %0, %%fs:0x48" : : "r"(value));
}

static inline unsigned long read_fs_48()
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
        safe_write("[WARNING]key读取出错\n");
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
        write_fs_48(key);
        unsigned long stored_key = read_fs_48();
        if (stored_key != key)
        {
            exit(-1);
        }
        initialized = 1;
    }

    return read_fs_48();
}

// 恢复FS:0x48原始值的清理函数
__attribute__((destructor)) void restore_fs_original_value()
{
    if (read_fs_48())
    {
        write_fs_48(0);
        if (shadow_stack != NULL)
        {
            munmap(shadow_stack, 4096);
            shadow_stack = NULL;
        }
    }
}

__attribute__((constructor)) void shadow_stack_init()
{
    if (read_fs_48()) // 已经初始化过了
        return;

    generate_and_store_shadow_key();

    shadow_stack = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (shadow_stack == MAP_FAILED)
    {
        safe_write("[system]Shadow stack init failed\n");
        exit(1);
    }
    sbp = (void **)((char *)shadow_stack + 4096);
    ssp = sbp;
}

void __fshadow_stack_push_encrypted(void *ret_addr)
{
    if (!read_fs_48() || shadow_stack == NULL)
        return;

    if (ssp <= (void **)shadow_stack)
    {
        safe_write("[system]Shadow stack overflow!\n");
        exit(1);
    }
    void *encrypted_addr = (void *)((unsigned long)ret_addr ^ read_fs_48());
    ssp--;
    *ssp = encrypted_addr;
}

void __fshadow_stack_check_encrypted(void *curr_addr)
{
    if (!read_fs_48() || shadow_stack == NULL)
        return;

    // 如果影子栈为空，直接返回而不报错（可能是程序正常退出）
    if (ssp >= sbp)
    {
        return; // 静默处理空栈情况
    }

    void *encrypted_addr = *ssp;
    void *decrypted_addr = (void *)((unsigned long)encrypted_addr ^ read_fs_48());
    ssp++;

    if (curr_addr != decrypted_addr)
    {
        safe_write("\n=== FS:0x48 SHADOW STACK SECURITY ALERT ===\n");
        safe_write("Return address tampering detected!\n");
        safe_write("FS:0x48-based encryption detected attack!\n");
        safe_write("Possible ROP/JOP attack blocked!\n");
        safe_write("Process terminated for security.\n");
        safe_write("==========================================\n");
        _exit(1);
    }
}

#define PROTECTED_FUNC_BEGIN()                          \
    do                                                  \
    {                                                   \
        void *__ret_addr = __builtin_return_address(0); \
        __fshadow_stack_push_encrypted(__ret_addr);     \
    } while (0)

#define PROTECTED_FUNC_END()                            \
    do                                                  \
    {                                                   \
        void *__ret_addr = __builtin_return_address(0); \
        __fshadow_stack_check_encrypted(__ret_addr);    \
    } while (0)



    
void vulnerable_function()
{
    PROTECTED_FUNC_BEGIN();
    char buffer[16];
    printf("输入数据: ");
    gets(buffer);
    printf("您输入的是: %s\n", buffer);
    PROTECTED_FUNC_END();
}

int main()
{
    PROTECTED_FUNC_BEGIN();
    vulnerable_function();
    PROTECTED_FUNC_END();
    return 0;
}

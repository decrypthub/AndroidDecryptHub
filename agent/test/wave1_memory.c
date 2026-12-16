// Focused Linux-host tests; run via wave1_safety.py (no agent/shared build).
#include <assert.h>
#include <stdint.h>
#include <pthread.h>
#include <signal.h>
#include <sys/mman.h>
#include <fcntl.h>
#include "agent_internal.h"

static char response[20000];
int send_line(int fd, const char *s) { (void)fd; snprintf(response, sizeof(response), "%s", s); return 0; }
void send_oom(int fd, const char *id, const char *op) { (void)fd; (void)id; (void)op; abort(); }
static pthread_barrier_t acquired, released;
static unsigned char sample = 0xa5;
static int raw_ok;
static void *borrower(void *unused) {
    (void)unused;
    int fd = adh_mem_fd();
    pthread_barrier_wait(&acquired);
    pthread_barrier_wait(&released);
    unsigned char byte = 0;
    raw_ok = fd >= 0 && pread(fd, &byte, 1, (off_t)(uintptr_t)&sample) == 1 && byte == sample;
    adh_mem_fd_release();
    return NULL;
}
static void handler(int sig) { (void)sig; }
int main(int argc, char **argv) {
    assert(argc == 2);
    if (!strcmp(argv[1], "fd-race")) {
        pthread_barrier_init(&acquired, NULL, 2); pthread_barrier_init(&released, NULL, 2);
        pthread_t thread; assert(!pthread_create(&thread, NULL, borrower, NULL));
        pthread_barrier_wait(&acquired);
        unsigned char byte = 0;
        assert(adh_mem_pread(&byte, 1, (uintptr_t)&sample) == 1 && byte == sample);
        adh_mem_fd_release();  // must not close the OTHER thread's borrowed fd
        int reuse = open("/dev/zero", O_RDONLY); assert(reuse >= 0);
        pthread_barrier_wait(&released); pthread_join(thread, NULL); close(reuse);
        printf("fd-race raw borrower retained=%d\n", raw_ok);
        return raw_ok ? 0 : 1;
    }
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    unsigned char *p;
    if (!strcmp(argv[1], "sigbus-checked") || !strcmp(argv[1], "sigbus-command")) {
        char path[] = "/tmp/adh-wave1-map-XXXXXX";
        int fd = mkstemp(path); assert(fd >= 0); unlink(path);
        assert(!ftruncate(fd, (off_t)page));
        p = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0); assert(p != MAP_FAILED);
        assert(!ftruncate(fd, 0)); close(fd);
        if (!strcmp(argv[1], "sigbus-checked")) {
            int ok = adh_mem_write_checked((uintptr_t)p, &sample, 1);
            printf("sigbus checked=%d (expected 0)\n", ok); return ok ? 1 : 0;
        }
        char address[32]; snprintf(address, sizeof(address), "%llx", (unsigned long long)(uintptr_t)p);
        cmd_write(-1, "fixture", address, "a5", 0);
        puts(response); return strstr(response, "\"ok\":false") ? 0 : 1;
    }
    if (!strcmp(argv[1], "guard")) {
        struct sigaction action = {0}, after = {0}; action.sa_handler = handler;
        sigemptyset(&action.sa_mask); assert(!sigaction(SIGSEGV, &action, NULL)); assert(!sigaction(SIGBUS, &action, NULL));
        p = mmap(NULL, page, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); assert(p != MAP_FAILED);
        unsigned char byte;
        assert(adh_mem_read_in_region(&byte, 1, (uintptr_t)p, (uintptr_t)p + page) == -1);
        assert(!sigaction(SIGSEGV, NULL, &after) && after.sa_handler == handler);
        assert(!sigaction(SIGBUS, NULL, &after) && after.sa_handler == handler);
        munmap(p, page); puts("guard restored both signal handlers"); return 0;
    }
    assert(!strcmp(argv[1], "rwx"));
    p = mmap(NULL, page, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); assert(p != MAP_FAILED);
    assert(adh_mem_write_checked((uintptr_t)p, &sample, 1) && p[0] == sample);
    char address[32]; snprintf(address, sizeof(address), "%llx", (unsigned long long)(uintptr_t)p);
    cmd_write(-1, "fixture", address, "11", 0);
    assert(strstr(response, "\"ok\":true") && p[0] == 0x11); puts(response);
    assert(!mprotect(p, page, PROT_READ | PROT_EXEC));
    cmd_write(-1, "fixture", address, "22", 1);
    assert(strstr(response, "\"ok\":true") && p[0] == 0x22);
    char perms[5]; assert(adh_mem_region_of((uintptr_t)p, perms, NULL, NULL) && perms[1] != 'w');
    puts(response); munmap(p, page); return 0;
}

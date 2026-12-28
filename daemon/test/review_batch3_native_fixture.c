/* Regression fixture for code-review batch 3 native fixes.
 * Includes the shipping fixture helpers/transport so the compiled units are the
 * real agent sources (mem_read.c, mem.c, runtime_local.c, runtime_control.cpp,
 * io.c, util.c, capture.c), not copies. */
#define __wrap_adh_command_dispatch fixture_prior_wrap
#define main prior_runtime_fixture_main
#include "runtime_local_native_fixture.c"
#undef main
#undef __wrap_adh_command_dispatch

#include <signal.h>
#include <sys/mman.h>
#include <time.h>

#include "bootstrap/runtime_control.h"

/* H2: simulate a handler whose deterministic response exceeds the capture limit.
 * The real dispatcher is still used for every ordinary command. */
int __wrap_adh_command_dispatch(int fd, const char *line) {
    if (line && strstr(line, "\"h2_oversize\":true")) {
        size_t payload_len = ADH_RUNTIME_LOCAL_MAX_OUT + 16;
        char *huge = (char *)malloc(payload_len + 64);
        assert(huge);
        int p = snprintf(huge, payload_len + 64,
                         "{\"t\":\"cmdResult\",\"id\":\"x\",\"op\":\"fixture\",\"ok\":true,\"pad\":\"");
        assert(p > 0 && (size_t)p < payload_len);
        memset(huge + p, 'A', payload_len - (size_t)p - 2);
        huge[payload_len - 2] = '"';
        huge[payload_len - 1] = '}';
        huge[payload_len] = 0;
        (void)send_line(fd, huge);   /* capture sink rejects oversize deterministically */
        free(huge);
        return 0;
    }
    return fixture_prior_wrap(fd, line);
}

/* ---- H1: target-thread-safe memory reads/writes never swap signal handlers ---- */
static volatile sig_atomic_t b3_faults;
static void b3_fault_handler(int sig, siginfo_t *info, void *ctx) {
    (void)sig; (void)info; (void)ctx;
    b3_faults++;
}
static unsigned char b3_valid[256];
static void *b3_unmapped;
static void b3_check_custom_handlers(void) {
    struct sigaction segv_now, bus_now;
    assert(sigaction(SIGSEGV, NULL, &segv_now) == 0);
    assert(sigaction(SIGBUS, NULL, &bus_now) == 0);
    assert(segv_now.sa_sigaction == b3_fault_handler);
    assert(bus_now.sa_sigaction == b3_fault_handler);
    assert((segv_now.sa_flags & SA_SIGINFO) != 0);
    assert((bus_now.sa_flags & SA_SIGINFO) != 0);
    assert(b3_faults == 0);
}
struct b3_reader_arg { int ok; };
static void *b3_reader_thread(void *arg) {
    struct b3_reader_arg *a = (struct b3_reader_arg *)arg;
    unsigned char buf[64];
    for (int i = 0; i < 200; i++) {
        memset(buf, 0, sizeof(buf));
        assert(adh_mem_read_safe(buf, 32, (unsigned long long)(uintptr_t)b3_valid) == 32);
        for (int k = 0; k < 32; k++) assert(buf[k] == (unsigned char)(k + 1));
        assert(adh_mem_read_safe(buf, 32, (unsigned long long)(uintptr_t)b3_unmapped) <= 0);
        assert(adh_mem_read_direct(buf, 16, (unsigned long long)(uintptr_t)b3_valid) == 16);
    }
    a->ok = 1;
    return NULL;
}
static void b3_mem_safe(void) {
    for (int i = 0; i < (int)sizeof(b3_valid); i++) b3_valid[i] = (unsigned char)(i + 1);
    b3_unmapped = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(b3_unmapped != MAP_FAILED);

    struct sigaction act;
    memset(&act, 0, sizeof(act));
    act.sa_sigaction = b3_fault_handler;
    act.sa_flags = SA_SIGINFO;
    sigemptyset(&act.sa_mask);
    struct sigaction segv_old, bus_old;
    assert(sigaction(SIGSEGV, &act, &segv_old) == 0);
    assert(sigaction(SIGBUS, &act, &bus_old) == 0);

    unsigned char out[64];
    memset(out, 0, sizeof(out));
    assert(adh_mem_read_safe(out, 64, (unsigned long long)(uintptr_t)b3_valid) == 64);
    for (int i = 0; i < 64; i++) assert(out[i] == (unsigned char)(i + 1));
    assert(adh_mem_read_safe(out, 16, (unsigned long long)(uintptr_t)b3_unmapped) == -1);
    assert(adh_mem_read_direct(out, 16, (unsigned long long)(uintptr_t)b3_unmapped) == -1);
    assert(adh_mem_read_safe(out, 16, 16) == -1);          /* below page 0 guard */

    /* write_checked: writable stack succeeds; PROT_NONE/unmapped refuses cleanly. */
    unsigned char target[8] = {0};
    const unsigned char value[3] = {0x5a, 0x5b, 0x5c};
    assert(adh_mem_write_checked((unsigned long long)(uintptr_t)target, value, sizeof(value)) == 1);
    assert(target[0] == 0x5a && target[1] == 0x5b && target[2] == 0x5c && target[3] == 0);
    assert(adh_mem_write_checked((unsigned long long)(uintptr_t)b3_unmapped, value, sizeof(value)) == 0);
    assert(adh_mem_write_safe((unsigned long long)(uintptr_t)b3_unmapped, value, sizeof(value)) <= 0);
    void *ro = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(ro != MAP_FAILED);
    assert(adh_mem_write_checked((unsigned long long)(uintptr_t)ro, value, sizeof(value)) == 0);

    /* Concurrent target threads calling the safe readers must not change dispositions. */
    pthread_t threads[4];
    struct b3_reader_arg args[4] = {{0},{0},{0},{0}};
    for (int i = 0; i < 4; i++) assert(pthread_create(&threads[i], NULL, b3_reader_thread, &args[i]) == 0);
    for (int i = 0; i < 4; i++) {
        assert(pthread_join(threads[i], NULL) == 0);
        assert(args[i].ok == 1);
    }
    b3_check_custom_handlers();
    assert(sigaction(SIGSEGV, &segv_old, NULL) == 0);
    assert(sigaction(SIGBUS, &bus_old, NULL) == 0);
    assert(adh_mem_read_safe(out, 16, (unsigned long long)(uintptr_t)b3_valid) == 16);
    munmap(ro, 4096);
    munmap(b3_unmapped, 4096);
    puts("PASS production target-thread safe readers/writers do not swap SIGSEGV/SIGBUS handlers");
}

/* ---- M27 nested controller args + H2 deterministic oversize handling ---- */
static char b3_resp[ADH_RUNTIME_LOCAL_MAX_OUT + 1];
static char b3_cid[65], b3_epoch[24], b3_token[65], b3_version[24], b3_resource_version[24];
static void b3_request(int fd, const char *op, const char *extra) {
    char line[16384];
    int n = snprintf(line, sizeof(line), "{\"t\":\"cmd\",\"id\":\"b3\",\"op\":\"%s\",\"target\":%s%s}",
                     op, target, extra ? extra : "");
    assert(n > 0 && (size_t)n < sizeof(line));
    request_frame(fd, FRAME_JSON, line, (size_t)n);
    receive_json(fd, b3_resp, sizeof(b3_resp));
}
static void b3_proof(char *out, size_t cap) {
    int n = snprintf(out, cap,
                     ",\"principalId\":\"principal-A\",\"controllerId\":\"%s\",\"epoch\":\"%s\",\"leaseToken\":\"%s\"",
                     b3_cid, b3_epoch, b3_token);
    assert(n > 0 && (size_t)n < cap);
}
static void b3_claim(int fd) {
    b3_request(fd, "controller_status", ",\"principalId\":\"principal-A\"");
    assert(strstr(b3_resp, "\"ok\":true"));
    assert(json_get_str(b3_resp, "controllerVersion", b3_version, sizeof(b3_version)));
    char fields[1024];
    snprintf(fields, sizeof(fields),
             ",\"principalId\":\"principal-A\",\"expectedControllerVersion\":\"%s\",\"operationId\":\"claim-A\",\"leaseMs\":60000",
             b3_version);
    b3_request(fd, "controller_acquire", fields);
    assert(strstr(b3_resp, "leaseToken"));
    assert(json_get_str(b3_resp, "controllerId", b3_cid, sizeof(b3_cid)));
    assert(json_get_str(b3_resp, "epoch", b3_epoch, sizeof(b3_epoch)));
    assert(json_get_str(b3_resp, "leaseToken", b3_token, sizeof(b3_token)));
    assert(json_get_str(b3_resp, "controllerVersion", b3_version, sizeof(b3_version)));
    assert(json_get_str(b3_resp, "resourceVersion", b3_resource_version, sizeof(b3_resource_version)));
}
static void b3_dispatch(int fd, const char *command, unsigned seq, const char *operation) {
    char proof[512], fields[2048], hash[65];
    b3_proof(proof, sizeof(proof));
    adh_controller_hash(command, strlen(command), hash);
    snprintf(fields, sizeof(fields),
             "%s,\"operationId\":\"%s\",\"operationSeq\":\"%u\",\"intentFingerprint\":\"%s\",\"command\":%s",
             proof, operation, seq, hash, command);
    b3_request(fd, "controller_dispatch", fields);
}
static void b3_local_controller(void) {
    assert(adh_runtime_local_start() == 0);
    assert(adh_runtime_local_socket_name(listener_name, sizeof(listener_name)) == 0);
    int fd = session();
    b3_claim(fd);

    /* M27: nested object in command.args must be refused before legacy flattening/dispatch. */
    const char *nested =
        "{\"op\":\"write\",\"args\":{\"addr\":\"0\",\"hex\":\"42\",\"nested\":{\"action\":\"write\"}}}";
    b3_dispatch(fd, nested, 1, "nested-reject");
    assert(strstr(b3_resp, "INVALID_ARGUMENT"));
    assert(!strstr(b3_resp, "\"state\":\"succeeded\""));

    /* Sequenced effect still works at seq 1 (rejected nested request never dispatched). */
    unsigned char byte = 0x10;
    char write_cmd[512];
    snprintf(write_cmd, sizeof(write_cmd),
             "{\"op\":\"write\",\"args\":{\"addr\":\"0x%llx\",\"hex\":\"42\"}}",
             (unsigned long long)(uintptr_t)&byte);
    b3_dispatch(fd, write_cmd, 1, "scalar-write");
    assert(strstr(b3_resp, "\"state\":\"succeeded\""));
    assert(byte == 0x42);

    /* H2: deterministic oversized handler reply is a partial/RESPONSE_TOO_LARGE error, never
     * unknown, and does not quarantine the controller lease. */
    const char *oversize =
        "{\"op\":\"write\",\"args\":{\"addr\":\"0\",\"hex\":\"42\",\"h2_oversize\":true}}";
    b3_dispatch(fd, oversize, 2, "oversize-effect");
    assert(strstr(b3_resp, "RESPONSE_TOO_LARGE"));
    assert(strstr(b3_resp, "\"truncated\":true"));
    assert(strstr(b3_resp, "\"state\":\"partial\""));
    assert(!strstr(b3_resp, "\"state\":\"unknown\""));
    b3_request(fd, "controller_status", ",\"principalId\":\"principal-A\"");
    assert(strstr(b3_resp, "\"unknown\":false"));
    assert(strstr(b3_resp, "\"state\":\"active\""));

    /* Non-effect oversize (controlled read without operation metadata) returns deterministic
     * truncated error instead of RESULT_UNAVAILABLE. */
    const char *read_oversize =
        "{\"op\":\"frame_echo\",\"args\":{\"tail\":\"x\",\"h2_oversize\":true}}";
    char read_proof[512], read_fields[2048];
    b3_proof(read_proof, sizeof(read_proof));
    snprintf(read_fields, sizeof(read_fields), "%s,\"command\":%s", read_proof, read_oversize);
    b3_request(fd, "controller_dispatch", read_fields);
    assert(strstr(b3_resp, "RESPONSE_TOO_LARGE"));
    assert(strstr(b3_resp, "\"truncated\":true"));
    assert(!strstr(b3_resp, "RESULT_UNAVAILABLE"));

    /* Lease/effect path remains usable after the deterministic oversize refusal. */
    byte = 0x20;
    b3_dispatch(fd, write_cmd, 4, "write-after-oversize");
    assert(strstr(b3_resp, "\"state\":\"succeeded\""));
    assert(byte == 0x42);
    close(fd);
    puts("PASS production nested controller args rejected and oversized handler reply stays deterministic non-unknown");
}

int main(int argc, char **argv) {
    assert(argc == 2);
    signal(SIGPIPE, SIG_IGN);
    if (!strcmp(argv[1], "mem-safe")) b3_mem_safe();
    else if (!strcmp(argv[1], "local-controller")) b3_local_controller();
    else { fprintf(stderr, "unknown fixture mode: %s\n", argv[1]); return 2; }
    return 0;
}

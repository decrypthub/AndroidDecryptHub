/* Real capture.c + real java_crypto.cpp: JNI table is the only reporter adapter.
 * Delays inside JNI copies, not a replacement producer/authorization model. */
#define ADH_CONTROLLER_NATIVE_NO_MAIN 1
#include "runtime_controller_native_fixture.c"
#include "hook/java_crypto.h"
#include "hook/capture_slots.h"

extern void adh_fixture_java_catalog(void);
void adh_capture_got_state(void *w, struct AdhCaptureSlotState *out) {
    (void)w;
    memset(out, 0, sizeof(*out));
}

static pthread_mutex_t copy_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t copy_cond = PTHREAD_COND_INITIALIZER;
static int copy_wait, copy_entered;

static const char *blocked_chars(JNIEnv *env, jstring value, jboolean *copy) {
    (void)env;
    (void)copy;
    pthread_mutex_lock(&copy_lock);
    if (copy_wait) {
        copy_entered = 1;
        pthread_cond_broadcast(&copy_cond);
        while (copy_wait) pthread_cond_wait(&copy_cond, &copy_lock);
    }
    pthread_mutex_unlock(&copy_lock);
    return (const char *)value;
}

static const struct JNINativeInterface blocked_table = {
    .GetArrayLength = java_len,
    .GetByteArrayRegion = java_region,
    .GetStringUTFChars = blocked_chars,
    .ReleaseStringUTFChars = java_release,
};

static void *java_report(void *arg) {
    (void)arg;
    JNIEnv env = &blocked_table;
    struct JavaBytes in = {1, {65}}, out = {1, {66}};
    adh_capture_java_origin(&env, (jstring)"SHA-256", (jstring)"digest", NULL, NULL,
                            (jbyteArray)&in, (jbyteArray)&out, "fixture.digest([B)", 7, 0);
    return NULL;
}

static unsigned long long head(int fd) {
    char *r = events_response(fd, "0", 8), n[24];
    assert(json_get_str(r, "headSeq", n, sizeof(n)));
    free(r);
    return strtoull(n, NULL, 10);
}

static void assert_legacy_java_count(long long expected_count) {
#ifdef ADH_AGENT_LEGACY_TCP
    char *d = legacy_drain();
    assert(json_get_num(d, "jcount") == expected_count);
    assert(json_get_num(d, "jdropped") == 0);
    free(d);
#else
    (void)expected_count;
#endif
}

static void start_java(int fd, unsigned seq, const char *id, int settle) {
    dispatch(fd, "{\"op\":\"java_capture\",\"args\":{\"action\":\"start\"}}", seq, id, "\"state\":\"succeeded\"");
    if (settle) {
        for (int i = 0; i < 12000 && !adh_java_crypto_finished(); i++) usleep(1000);
        assert(adh_java_crypto_finished());
    }
    assert(adh_java_crypto_running());
}

static void renew_short(int fd) {
    char p[512], fields[1024];
    proof(p, sizeof(p));
    snprintf(fields, sizeof(fields), "%s,\"leaseMs\":1000,\"operationId\":\"short-renew\",\"operationSeq\":\"1\"", p);
    control_request(fd, "controller_renew", fields, "\"ok\":true");
}

static void revoke_java(int fd) {
    char p[512], fields[1024];
    proof(p, sizeof(p));
    snprintf(fields, sizeof(fields), "%s,\"operationId\":\"release-java\",\"expectedControllerVersion\":\"%s\",\"cleanup\":\"owned-only\"", p, version);
    control_request(fd, "controller_revoke", fields, "\"cleanupComplete\":true");
}

static void broker_death_mode(void) {
    int ready_pipe[2], exit_pipe[2];
    assert(!pipe(ready_pipe) && !pipe(exit_pipe));
    pid_t broker = fork();
    assert(broker >= 0);
    if (!broker) {
        close(ready_pipe[0]);
        close(exit_pipe[1]);
        int fd = control_open();
        claim(fd, 60000);
        dispatch(fd, "{\"op\":\"java_capture\",\"args\":{\"action\":\"start\"}}", 1, "java-broker-start", "\"state\":\"succeeded\"");
        close(fd);
        unsigned char ok = 1;
        assert(write(ready_pipe[1], &ok, 1) == 1);
        close(ready_pipe[1]);
        assert(read_full(exit_pipe[0], &ok, 1) == 0);
        close(exit_pipe[0]);
        _exit(0);
    }
    close(ready_pipe[1]);
    close(exit_pipe[0]);
    unsigned char sig = 0;
    assert(read_full(ready_pipe[0], &sig, 1) == 0 && sig == 1);
    close(ready_pipe[0]);
    for (int i = 0; i < 12000 && !adh_java_crypto_finished(); i++) usleep(1000);
    assert(adh_java_crypto_finished());
    assert(adh_java_crypto_running());

    int fd = control_open();
    unsigned long long before = head(fd);
    close(fd);
    assert(before == 0);

    copy_wait = 1;
    copy_entered = 0;
    pthread_t thread;
    assert(!pthread_create(&thread, NULL, java_report, NULL));
    pthread_mutex_lock(&copy_lock);
    while (!copy_entered) pthread_cond_wait(&copy_cond, &copy_lock);
    pthread_mutex_unlock(&copy_lock);

    sig = 1;
    assert(write(exit_pipe[1], &sig, 1) == 1);
    close(exit_pipe[1]);
    int status = 0;
    assert(waitpid(broker, &status, 0) == broker && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    /* No control/status traffic after broker death; let liveness fence expire the epoch. */
    usleep(150000);
    assert(!adh_java_crypto_running());

    pthread_mutex_lock(&copy_lock);
    copy_wait = 0;
    pthread_cond_broadcast(&copy_cond);
    pthread_mutex_unlock(&copy_lock);
    pthread_join(thread, NULL);

    fd = control_open();
    unsigned long long after = head(fd);
    assert(after == before);
    assert_legacy_java_count(0);
    close(fd);
    puts("PASS production java-publication-broker-death rejects in-flight JNI reporter after silent broker exit");
}

int main(int argc, char **argv) {
    assert(argc == 2);
    signal(SIGPIPE, SIG_IGN);
    assert(getuid() == 0);
    adh_fixture_java_catalog();
    assert(!adh_runtime_local_start());
    assert(!adh_runtime_local_socket_name(listener_name, sizeof(listener_name)));
    if (!strcmp(argv[1], "java-publication-broker-death")) {
        broker_death_mode();
        return 0;
    }

    int fd = control_open();
    claim(fd, 60000);
    start_java(fd, 1, "java-start", 1);
    close(fd);
    fd = control_open();
    unsigned long long before = head(fd);
    assert(before == 0);
    if (!strcmp(argv[1], "java-publication-expiry")) renew_short(fd);

    copy_wait = 1;
    copy_entered = 0;
    pthread_t thread;
    assert(!pthread_create(&thread, NULL, java_report, NULL));
    pthread_mutex_lock(&copy_lock);
    while (!copy_entered) pthread_cond_wait(&copy_cond, &copy_lock);
    pthread_mutex_unlock(&copy_lock);

    if (!strcmp(argv[1], "java-publication-expiry")) {
        usleep(1100000);
        assert(!adh_java_crypto_running());
    } else if (!strcmp(argv[1], "java-publication-generation")) {
        dispatch(fd, "{\"op\":\"java_capture\",\"args\":{\"action\":\"stop\"}}", 2, "java-stop", "\"state\":\"succeeded\"");
        start_java(fd, 3, "java-restart", 0);
    } else if (!strcmp(argv[1], "java-publication-owner")) {
        revoke_java(fd);
        claim(fd, 60000);
        start_java(fd, 1, "java-new-owner", 0);
    } else {
        assert(0);
    }

    pthread_mutex_lock(&copy_lock);
    copy_wait = 0;
    pthread_cond_broadcast(&copy_cond);
    pthread_mutex_unlock(&copy_lock);
    pthread_join(thread, NULL);

    close(fd);
    fd = control_open();
    unsigned long long after = head(fd);
    assert(after == before);
    assert_legacy_java_count(0);
    if (strcmp(argv[1], "java-publication-expiry")) {
        java_report(NULL);
        assert(head(fd) == before + 1);
        assert_legacy_java_count(1);
    }
    close(fd);
    printf("PASS production %s rejects old in-flight JNI reporter at publication, fresh authorization still emits\n", argv[1]);
    return 0;
}

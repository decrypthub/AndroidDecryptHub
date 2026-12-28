// io.c — bounded handler result framing and local single-writer output. One send lock so a
// future drain thread and the command-response path never interleave bytes on the same fd.
#include "agent_internal.h"
#include <pthread.h>
#include <fcntl.h>
#include <errno.h>
#include <poll.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>

int send_all(int fd, const char *s, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, s + off, len - off);
        if (w <= 0) return -1;
        off += (size_t)w;
    }
    return 0;
}

// ---- wire framing (v2.0, WS-D) --------------------------------------------
// Every message is [u32 len BE][u8 type][payload of len bytes]. Replaces the old
// NDJSON + 8192-byte single-line reader. Control/events/cmd/cmdResult all ride as
// FRAME_JSON (payload = one JSON object). Binary/bulk types are reserved for later
// (WS-C capture batch, chunked dump).
static pthread_mutex_t g_send_lock = PTHREAD_MUTEX_INITIALIZER;
static __thread int g_capture_fd = -1, g_capture_failed, g_capture_seen, g_capture_oversized;
static __thread size_t g_capture_limit, g_capture_length;
static __thread char *g_capture_payload;
void adh_frame_capture_begin(int fd, size_t limit) {
    free(g_capture_payload); g_capture_payload=NULL;
    g_capture_fd=fd;g_capture_limit=limit;g_capture_length=0;
    g_capture_failed=0;g_capture_seen=0;g_capture_oversized=0;
}
int adh_frame_capture_end(char **payload, size_t *length) {
    int failed=g_capture_failed;
    *payload=g_capture_payload;*length=g_capture_length;
    g_capture_payload=NULL;g_capture_fd=-1;g_capture_length=0;
    return failed?-1:0;
}
int adh_frame_capture_oversized(void) { return g_capture_oversized; }

// The opt-in local control stream has exactly one writer, never a capture
// producer. Its bounds and error state are scoped to that connection/thread,
// NOT to all sockets: a stalled legacy Host must not starve local results.
static __thread int g_single_fd = -1;
static __thread size_t g_single_max;
static __thread int g_single_timeout_ms;
static __thread int g_single_failed;

void adh_frame_single_writer_begin(int fd, size_t max_out, int timeout_ms) {
    g_single_fd = fd;
    g_single_max = max_out;
    g_single_timeout_ms = timeout_ms;
    g_single_failed = 0;
}
int adh_frame_single_writer_end(void) {
    int failed = g_single_failed;
    g_single_fd = -1;
    return failed ? -1 : 0;
}
static int send_single(int fd, const char *data, size_t size, long long deadline) {
    size_t off = 0;
    while (off < size) {
        long long left = deadline - now_ns();
        if (left <= 0) return -1;
        struct pollfd p = { .fd = fd, .events = POLLOUT };
        int rc = poll(&p, 1, (int)((left + 999999) / 1000000));
        if (rc < 0 && errno == EINTR) continue;
        if (rc <= 0 || !(p.revents & POLLOUT)) return -1;
        ssize_t n = send(fd, data + off, size - off, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

int send_frame(int fd, unsigned char type, const char *payload, size_t len) {
    if(fd==g_capture_fd) {
        if (len > g_capture_limit) g_capture_oversized = 1;
        if(g_capture_failed||g_capture_seen||type!=FRAME_JSON||len>g_capture_limit||memchr(payload,0,len)) {
            g_capture_failed=1;return -1;
        }
        g_capture_seen=1;g_capture_payload=malloc(len+1);
        if(!g_capture_payload){g_capture_failed=1;return -1;}
        memcpy(g_capture_payload,payload,len);g_capture_payload[len]=0;g_capture_length=len;
        return 0;
    }
    if (fd == g_single_fd &&
        (g_single_failed || type != FRAME_JSON || len > g_single_max)) {
        g_single_failed = 1;
        shutdown(fd, SHUT_RDWR);
        return -1;
    }
    unsigned char hdr[5];
    hdr[0] = (unsigned char)(len >> 24); hdr[1] = (unsigned char)(len >> 16);
    hdr[2] = (unsigned char)(len >> 8);  hdr[3] = (unsigned char)(len & 0xff);
    hdr[4] = type;
    if (fd == g_single_fd) {
        long long deadline = now_ns() + (long long)g_single_timeout_ms * 1000000;
        int rc = send_single(fd, (const char *)hdr, sizeof(hdr), deadline);
        if (rc == 0 && len) rc = send_single(fd, payload, len, deadline);
        if (rc != 0) { g_single_failed = 1; shutdown(fd, SHUT_RDWR); }
        return rc;
    }
    pthread_mutex_lock(&g_send_lock);
    int rc = send_all(fd, (const char *)hdr, 5);
    if (rc == 0 && len) rc = send_all(fd, payload, len);
    pthread_mutex_unlock(&g_send_lock);
    return rc;
}
// Callers pass a NUL-terminated JSON string (some end in '\n' — harmless inside a framed
// payload, the daemon's JSON.parse ignores it).
int send_line(int fd, const char *s) { return send_frame(fd, FRAME_JSON, s, strlen(s)); }

// Fail-loud OOM reply: a command that can't allocate its response buffer must tell the
// daemon (ok:false) instead of vanishing — a silent return looks like a 10s timeout there.
void send_oom(int fd, const char *idj, const char *op) {
    char e[160]; snprintf(e, sizeof(e), "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"%s\",\"ok\":false,\"error\":\"oom\"}\n", idj, op);
    send_line(fd, e);
}

// Read exactly n bytes into buf; 0 = ok, -1 = EOF/error.
int read_full(int fd, unsigned char *buf, size_t n) {
    size_t off = 0;
    while (off < n) {
        ssize_t r = read(fd, buf + off, n - off);
        if (r <= 0) return -1;
        off += (size_t)r;
    }
    return 0;
}

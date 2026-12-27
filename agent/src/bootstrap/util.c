// util.c — small stateless helpers shared across the agent: JSON escaping/extraction for our
// own controlled protocol, base64, Android system-property reads, /proc/self/cmdline, hex
// decode, and a monotonic nanosecond clock. No globals, no target knowledge.
#include "agent_internal.h"
#include <sys/syscall.h>
#include <sys/system_properties.h>
#include <errno.h>
#include <time.h>

static int g_agent_log_verbose = -1;

int adh_agent_log_verbose(void) {
    int v = __atomic_load_n(&g_agent_log_verbose, __ATOMIC_RELAXED);
    if (v >= 0) return v;
    char buf[PROP_VALUE_MAX] = {0};
    int on = (__system_property_get("debug.rt.verbose", buf) > 0 && buf[0] == '1') ? 1 : 0;
    __atomic_store_n(&g_agent_log_verbose, on, __ATOMIC_RELAXED);
    return on;
}

void prop(const char *key, char *out, size_t n) {
    out[0] = 0;
    char buf[PROP_VALUE_MAX] = {0};
    if (__system_property_get(key, buf) > 0) { strncpy(out, buf, n - 1); out[n - 1] = 0; }
}

void read_cmdline(char *out, size_t n) {
    out[0] = 0;
    FILE *f = fopen("/proc/self/cmdline", "rb");
    if (!f) { strncpy(out, "unknown", n - 1); return; }
    size_t r = fread(out, 1, n - 1, f);
    fclose(f);
    out[r > 0 ? r : 0] = 0;
}

void json_escape(const char *in, char *out, size_t n) {
    if (!out || !n) return;
    size_t o = 0;
    for (size_t i = 0; in && in[i]; i++) {
        unsigned char c = (unsigned char)in[i];
        char escaped[7];
        const char *s = escaped;
        size_t len = 1;
        escaped[0] = (char)c;
        switch (c) {
            case '"': s = "\\\""; len = 2; break;
            case '\\': s = "\\\\"; len = 2; break;
            case '\b': s = "\\b"; len = 2; break;
            case '\f': s = "\\f"; len = 2; break;
            case '\n': s = "\\n"; len = 2; break;
            case '\r': s = "\\r"; len = 2; break;
            case '\t': s = "\\t"; len = 2; break;
            default:
                if (c < 0x20) { snprintf(escaped, sizeof(escaped), "\\u%04x", c); len = 6; }
                break;
        }
        if (len >= n - o) break;  // never emit half an escape
        memcpy(out + o, s, len);
        o += len;
    }
    out[o] = 0;
}

// Minimal JSON field extractors for our own controlled protocol.
static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int json_get_str(const char *json, const char *key, char *out, size_t n) {
    if (!out || !n) return 0;
    out[0] = 0;
    if (!json || !key) return 0;
    char pat[64]; snprintf(pat, sizeof(pat), "\"%s\":\"", key);
    const char *p = strstr(json, pat);
    if (!p) { out[0] = 0; return 0; }
    p += strlen(pat);
    size_t o = 0;
    while (*p && *p != '"') {
        unsigned cp = (unsigned char)*p++;
        if (cp < 0x20) goto fail;
        if (cp == '\\') {
          if (!*p) goto fail;
          char esc = *p++;
          switch (esc) {
            case '"': cp = '"'; break;
            case '\\': cp = '\\'; break;
            case '/': cp = '/'; break;
            case 'b': cp = '\b'; break;
            case 'f': cp = '\f'; break;
            case 'n': cp = '\n'; break;
            case 'r': cp = '\r'; break;
            case 't': cp = '\t'; break;
            case 'u': {
                cp = 0;
                for (int i = 0; i < 4; i++) {
                    int h = hex_nibble(*p);
                    if (h < 0) goto fail;
                    cp = (cp << 4) | (unsigned)h; p++;
                }
                if (cp >= 0xd800 && cp <= 0xdbff) {
                    if (p[0] != '\\' || p[1] != 'u') goto fail;
                    p += 2;
                    unsigned low = 0;
                    for (int i = 0; i < 4; i++) {
                        int h = hex_nibble(*p);
                        if (h < 0) goto fail;
                        low = (low << 4) | (unsigned)h; p++;
                    }
                    if (low < 0xdc00 || low > 0xdfff) goto fail;
                    cp = 0x10000 + ((cp - 0xd800) << 10) + low - 0xdc00;
                } else if (cp >= 0xdc00 && cp <= 0xdfff) goto fail;
                if (!cp) goto fail;  // C string callers cannot represent embedded NUL
                size_t len = cp < 0x80 ? 1 : cp < 0x800 ? 2 : cp < 0x10000 ? 3 : 4;
                if (len >= n - o) goto fail;
                if (len == 4) out[o++] = (char)(0xf0 | (cp >> 18));
                if (len >= 3) out[o++] = (char)((len == 3 ? 0xe0 : 0x80) | ((cp >> 12) & (len == 3 ? 0x0f : 0x3f)));
                if (len >= 2) out[o++] = (char)((len == 2 ? 0xc0 : 0x80) | ((cp >> 6) & (len == 2 ? 0x1f : 0x3f)));
                out[o++] = (char)((len == 1 ? 0 : 0x80) | (cp & (len == 1 ? 0x7f : 0x3f)));
                continue;
            }
            default: goto fail;
          }
        }
        if (o + 1 >= n) goto fail;
        out[o++] = (char)cp;
    }
    if (*p != '"') goto fail;
    out[o] = 0;
    return 1;
fail:
    out[0] = 0;
    return 0;
}
long long json_get_num(const char *json, const char *key) {
    char pat[64]; snprintf(pat, sizeof(pat), "\"%s\":", key);
    const char *p = strstr(json, pat);
    if (!p) return -1;
    p += strlen(pat);
    return strtoll(p, NULL, 10);
}

static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
size_t b64_encode(const unsigned char *in, size_t len, char *out) {
    size_t o = 0;
    for (size_t i = 0; i < len; i += 3) {
        unsigned v = in[i] << 16;
        if (i + 1 < len) v |= in[i + 1] << 8;
        if (i + 2 < len) v |= in[i + 2];
        out[o++] = B64[(v >> 18) & 63];
        out[o++] = B64[(v >> 12) & 63];
        out[o++] = (i + 1 < len) ? B64[(v >> 6) & 63] : '=';
        out[o++] = (i + 2 < len) ? B64[v & 63] : '=';
    }
    out[o] = 0;
    return o;
}

int hex2bytes(const char *hex, unsigned char *out, int maxlen) {
    if (!hex || !out || maxlen <= 0) return -1;
    size_t slen = strlen(hex);
    if (slen == 0) return 0;
    if ((slen & 1u) != 0 || slen / 2 > (size_t)maxlen) return -1;
    int n = 0;
    for (size_t i = 0; i < slen; i += 2) {
        int hi = hex_nibble(hex[i]);
        int lo = hex_nibble(hex[i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[n++] = (unsigned char)((hi << 4) | lo);
    }
    return n;
}

int adh_raw_clock_gettime(clockid_t clk, struct timespec *ts) {
#if defined(__NR_clock_gettime)
    return (int)syscall(__NR_clock_gettime, clk, ts);
#else
    return clock_gettime(clk, ts);
#endif
}

pid_t adh_raw_getpid(void) {
#if defined(__NR_getpid)
    return (pid_t)syscall(__NR_getpid);
#else
    return getpid();
#endif
}

long long now_ns(void) {
    struct timespec ts; adh_raw_clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

// Parse a comma-separated list of unsigned decimal/0x-hex integer or pointer args.
// Shared by native_call and QBDI trace so both reject malformed input identically.
int adh_parse_u64_csv(const char *csv, unsigned long long *out, int max,
                      int *count_out, char *error, size_t error_size) {
    *count_out = 0;
    if (!csv || !csv[0]) return 1;
    const char *p = csv;
    while (*p && *count_out < max) {
        while (*p == ' ' || *p == '\t' || *p == ',') p++;
        if (!*p) break;
        if (*p == '-') {
            snprintf(error, error_size, "only unsigned integer/pointer args are supported");
            return 0;
        }
        char *end = NULL;
        errno = 0;
        unsigned long long value = strtoull(p, &end, 0);
        if (errno || end == p) {
            snprintf(error, error_size, "invalid integer arg at '%s' (decimal or 0x hex)", p);
            return 0;
        }
        out[(*count_out)++] = value;
        p = end;
        while (*p == ' ' || *p == '\t') p++;
        if (*p && *p != ',') {
            snprintf(error, error_size, "args must be comma-separated");
            return 0;
        }
    }
    if (*p) {
        snprintf(error, error_size, "too many args (max %d)", max);
        return 0;
    }
    return 1;
}

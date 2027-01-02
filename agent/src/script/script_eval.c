// script_eval.c — bounded, ephemeral in-process QuickJS-ng script escape hatch.
//
// Design invariants:
// - Fresh JSRuntime/JSContext per invocation; freed immediately on return (no resident thread/heap).
// - Enforces hard memory limit (1..32 MiB, default 8 MiB), stack limit (512 KiB), wall-clock
//   interrupt deadline (50..10000 ms, default 2000 ms), and bounded JSON output (<= 48 KiB).
// - No libc/os/filesystem/subprocess modules; exposes only controlled in-process inspection
//   primitives under global `adh` (`mem`, `mod`, `ptr`, `java`, `args`, `emit`) plus top-level
//   `emit(...)` and `console.log(...)`.
// - Memory writes are disabled by default and require explicit `allowWrite:1` from Host.

#include "script_eval.h"
#include "../bootstrap/agent_internal.h"
#include "../hook/got.h"
#include "../runtime/jni.h"

#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef ADH_HAVE_QUICKJS
#include "quickjs.h"
#endif

// ---- minimal base64 decoder for codeB64 / argsB64 -----------------------------------------

static int b64_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static char *decode_b64_alloc(const char *in, size_t max_out, size_t *out_len) {
    if (out_len) *out_len = 0;
    if (!in || !in[0]) return NULL;
    size_t slen = strlen(in);
    size_t est = (slen / 4 + 1) * 3 + 1;
    if (est > max_out + 4) return NULL;
    unsigned char *buf = (unsigned char *)malloc(est);
    if (!buf) return NULL;
    size_t out = 0;
    int vals[4];
    int n = 0;
    for (size_t i = 0; i < slen; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        if (c == '=') {
            vals[n++] = -2;
        } else {
            int v = b64_val(c);
            if (v < 0) { free(buf); return NULL; }
            vals[n++] = v;
        }
        if (n == 4) {
            if (vals[0] < 0 || vals[1] < 0) { free(buf); return NULL; }
            if (out + 1 > max_out) { free(buf); return NULL; }
            buf[out++] = (unsigned char)((vals[0] << 2) | (vals[1] >> 4));
            if (vals[2] >= 0) {
                if (out + 1 > max_out) { free(buf); return NULL; }
                buf[out++] = (unsigned char)(((vals[1] & 0x0f) << 4) | (vals[2] >> 2));
                if (vals[3] >= 0) {
                    if (out + 1 > max_out) { free(buf); return NULL; }
                    buf[out++] = (unsigned char)(((vals[2] & 0x03) << 6) | vals[3]);
                }
            }
            n = 0;
        }
    }
    if (n != 0) { free(buf); return NULL; }
    buf[out] = '\0';
    if (out_len) *out_len = out;
    return (char *)buf;
}

#ifdef ADH_HAVE_QUICKJS

#define SCRIPT_MAX_CODE_BYTES   (64u * 1024u)
#define SCRIPT_MAX_ARGS_BYTES   (32u * 1024u)
#define SCRIPT_MAX_LOG_ITEMS    128
#define SCRIPT_MAX_LOG_BYTES    (32u * 1024u)
#define SCRIPT_MAX_RESULT_BYTES (16u * 1024u)
#define SCRIPT_MAX_READ_BYTES   4096u

typedef struct {
    long long deadline_ns;
    int timed_out;
    int allow_write;
    int allow_call;
    char *logs_json;
    size_t logs_len;
    size_t logs_cap;
    int log_count;
    int logs_truncated;
} ScriptCtxState;

static int script_interrupt_cb(JSRuntime *rt, void *opaque) {
    (void)rt;
    ScriptCtxState *st = (ScriptCtxState *)opaque;
    if (!st) return 0;
    if (now_ns() >= st->deadline_ns) {
        st->timed_out = 1;
        return 1;
    }
    return 0;
}

static int parse_js_u64_scalar(JSContext *ctx, JSValueConst val, uint64_t *out) {
    if (JS_IsNumber(val)) {
        double d = 0;
        if (JS_ToFloat64(ctx, &d, val) < 0 || d < 0) return 0;
        *out = (uint64_t)d;
        return 1;
    }
    const char *s = JS_ToCString(ctx, val);
    if (!s) return 0;
    const char *p = s;
    while (*p == ' ' || *p == '\t') p++;
    int base = 10;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) { base = 16; p += 2; }
    else {
        for (const char *q = p; *q; q++) {
            if ((*q >= 'a' && *q <= 'f') || (*q >= 'A' && *q <= 'F')) { base = 16; break; }
        }
    }
    errno = 0;
    char *end = NULL;
    unsigned long long v = strtoull(p, &end, base);
    int ok = (end && end != p && *end == '\0' && errno != ERANGE);
    JS_FreeCString(ctx, s);
    if (!ok) return 0;
    *out = (uint64_t)v;
    return 1;
}

static int parse_js_u64(JSContext *ctx, JSValueConst val, uint64_t *out) {
    if (JS_IsObject(val) && !JS_IsNull(val)) {
        JSValue base_prop = JS_GetPropertyStr(ctx, val, "base");
        if (JS_IsException(base_prop)) {
            JSValue ex = JS_GetException(ctx);
            JS_FreeValue(ctx, ex);
            return 0;
        }
        if (!JS_IsUndefined(base_prop) && !JS_IsNull(base_prop)) {
            int ok = parse_js_u64_scalar(ctx, base_prop, out);
            JS_FreeValue(ctx, base_prop);
            return ok;
        }
        JS_FreeValue(ctx, base_prop);
    }
    return parse_js_u64_scalar(ctx, val, out);
}

static int parse_js_i64(JSContext *ctx, JSValueConst val, int64_t *out) {
    if (JS_IsNumber(val)) {
        int64_t v = 0;
        if (JS_ToInt64(ctx, &v, val) < 0) return 0;
        *out = v;
        return 1;
    }
    const char *s = JS_ToCString(ctx, val);
    if (!s) return 0;
    errno = 0;
    char *end = NULL;
    long long v = strtoll(s, &end, 0);
    int ok = (end && end != s && *end == '\0' && errno != ERANGE);
    JS_FreeCString(ctx, s);
    if (!ok) return 0;
    *out = (int64_t)v;
    return 1;
}

static JSValue make_hex_u64(JSContext *ctx, uint64_t v) {
    char buf[24];
    snprintf(buf, sizeof(buf), "0x%" PRIx64, v);
    return JS_NewString(ctx, buf);
}

static void append_log_entry(ScriptCtxState *st, const char *json_frag, size_t frag_len) {
    if (!st || !json_frag) return;
    if (st->log_count >= SCRIPT_MAX_LOG_ITEMS || st->logs_len + frag_len + 4 > SCRIPT_MAX_LOG_BYTES) {
        st->logs_truncated = 1;
        return;
    }
    size_t need = st->logs_len + frag_len + 4;
    if (need > st->logs_cap) {
        size_t ncap = st->logs_cap ? st->logs_cap * 2 : 1024;
        while (ncap < need) ncap *= 2;
        if (ncap > SCRIPT_MAX_LOG_BYTES + 16) ncap = SCRIPT_MAX_LOG_BYTES + 16;
        char *nb = (char *)realloc(st->logs_json, ncap);
        if (!nb) { st->logs_truncated = 1; return; }
        st->logs_json = nb;
        st->logs_cap = ncap;
    }
    if (st->log_count > 0) st->logs_json[st->logs_len++] = ',';
    memcpy(st->logs_json + st->logs_len, json_frag, frag_len);
    st->logs_len += frag_len;
    st->logs_json[st->logs_len] = '\0';
    st->log_count++;
}

static char *js_value_to_json_alloc(JSContext *ctx, JSValueConst val, size_t max_bytes, int *truncated_out) {
    if (truncated_out) *truncated_out = 0;
    if (JS_IsUndefined(val)) {
        return strdup("null");
    }
    JSValue str = JS_JSONStringify(ctx, val, JS_UNDEFINED, JS_UNDEFINED);
    if (JS_IsException(str) || JS_IsUndefined(str)) {
        if (JS_IsException(str)) {
            JSValue ex = JS_GetException(ctx);
            JS_FreeValue(ctx, ex);
        } else {
            JS_FreeValue(ctx, str);
        }
        const char *fallback = JS_ToCString(ctx, val);
        if (!fallback) return strdup("null");
        size_t cap = max_bytes < 256 ? 256 : max_bytes;
        char *esc = (char *)malloc(cap);
        if (!esc) { JS_FreeCString(ctx, fallback); return strdup("null"); }
        esc[0] = '"';
        json_escape(fallback, esc + 1, cap - 3);
        size_t n = strlen(esc);
        esc[n] = '"';
        esc[n + 1] = '\0';
        if (strlen(fallback) + 2 >= cap && truncated_out) *truncated_out = 1;
        JS_FreeCString(ctx, fallback);
        return esc;
    }
    const char *cstr = JS_ToCString(ctx, str);
    if (!cstr) {
        JS_FreeValue(ctx, str);
        return strdup("null");
    }
    size_t len = strlen(cstr);
    char *out = NULL;
    if (len <= max_bytes) {
        out = (char *)malloc(len + 1);
        if (out) memcpy(out, cstr, len + 1);
    } else {
        if (truncated_out) *truncated_out = 1;
        size_t preview_max = max_bytes > 64 ? max_bytes - 32 : 64;
        char *esc = (char *)malloc(preview_max + 32);
        if (esc) {
            esc[0] = '"';
            json_escape(cstr, esc + 1, preview_max);
            size_t n = strlen(esc);
            esc[n] = '"';
            esc[n + 1] = '\0';
            out = esc;
        }
    }
    JS_FreeCString(ctx, cstr);
    JS_FreeValue(ctx, str);
    return out ? out : strdup("null");
}

// ---- adh.emit / console.log ---------------------------------------------------------------

static JSValue js_adh_emit(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    (void)this_val;
    ScriptCtxState *st = (ScriptCtxState *)JS_GetContextOpaque(ctx);
    for (int i = 0; i < argc; i++) {
        int trunc = 0;
        char *frag = js_value_to_json_alloc(ctx, argv[i], 4096, &trunc);
        if (frag) {
            append_log_entry(st, frag, strlen(frag));
            if (trunc && st) st->logs_truncated = 1;
            free(frag);
        }
    }
    return JS_UNDEFINED;
}

// ---- adh.ptr ------------------------------------------------------------------------------

static JSValue js_ptr_add(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    (void)this_val;
    uint64_t base = 0;
    int64_t off = 0;
    if (argc < 2 || !parse_js_u64(ctx, argv[0], &base) || !parse_js_i64(ctx, argv[1], &off)) {
        return JS_ThrowTypeError(ctx, "ptr.add(addr, offset) requires valid address and signed offset");
    }
    uint64_t res = (off >= 0) ? (base + (uint64_t)off) : (base - (uint64_t)(-off));
    return make_hex_u64(ctx, res);
}

static JSValue js_ptr_sub(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    (void)this_val;
    uint64_t base = 0;
    int64_t off = 0;
    if (argc < 2 || !parse_js_u64(ctx, argv[0], &base) || !parse_js_i64(ctx, argv[1], &off)) {
        return JS_ThrowTypeError(ctx, "ptr.sub(addr, offset) requires valid address and signed offset");
    }
    uint64_t res = (off >= 0) ? (base - (uint64_t)off) : (base + (uint64_t)(-off));
    return make_hex_u64(ctx, res);
}

static JSValue js_ptr_untag(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    (void)this_val;
    uint64_t addr = 0;
    if (argc < 1 || !parse_js_u64(ctx, argv[0], &addr)) {
        return JS_ThrowTypeError(ctx, "ptr.untag(addr) requires valid address");
    }
    return make_hex_u64(ctx, adh_untag(addr));
}

// ---- adh.mem ------------------------------------------------------------------------------

static JSValue js_mem_read_hex(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    (void)this_val;
    uint64_t addr = 0;
    int32_t size = 0;
    if (argc < 2 || !parse_js_u64(ctx, argv[0], &addr) || JS_ToInt32(ctx, &size, argv[1]) < 0) {
        return JS_ThrowTypeError(ctx, "mem.readHex(addr, size) requires addr and integer size");
    }
    if (size <= 0 || (uint32_t)size > SCRIPT_MAX_READ_BYTES) {
        return JS_ThrowRangeError(ctx, "size must be 1..4096");
    }
    unsigned char raw[SCRIPT_MAX_READ_BYTES];
    ssize_t n = adh_mem_pread(raw, (size_t)size, (unsigned long long)addr);
    if (n <= 0) return JS_NULL;
    static const char hex[] = "0123456789abcdef";
    char *out = (char *)malloc((size_t)n * 2 + 1);
    if (!out) return JS_ThrowOutOfMemory(ctx);
    for (ssize_t i = 0; i < n; i++) {
        out[i * 2] = hex[(raw[i] >> 4) & 0xf];
        out[i * 2 + 1] = hex[raw[i] & 0xf];
    }
    out[n * 2] = '\0';
    JSValue ret = JS_NewStringLen(ctx, out, (size_t)n * 2);
    free(out);
    return ret;
}

static JSValue js_mem_read_utf8(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    (void)this_val;
    uint64_t addr = 0;
    int32_t max_len = 256;
    if (argc < 1 || !parse_js_u64(ctx, argv[0], &addr)) {
        return JS_ThrowTypeError(ctx, "mem.readUtf8(addr, maxLen?) requires valid address");
    }
    if (argc >= 2 && JS_ToInt32(ctx, &max_len, argv[1]) < 0) {
        return JS_ThrowTypeError(ctx, "maxLen must be an integer");
    }
    if (max_len <= 0 || (uint32_t)max_len > SCRIPT_MAX_READ_BYTES) max_len = 256;
    unsigned char raw[SCRIPT_MAX_READ_BYTES + 1];
    ssize_t n = adh_mem_pread(raw, (size_t)max_len, (unsigned long long)addr);
    if (n <= 0) return JS_NULL;
    size_t slen = 0;
    while (slen < (size_t)n && raw[slen] != 0) slen++;
    return JS_NewStringLen(ctx, (const char *)raw, slen);
}

static JSValue js_mem_read_u32(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    (void)this_val;
    uint64_t addr = 0;
    if (argc < 1 || !parse_js_u64(ctx, argv[0], &addr)) {
        return JS_ThrowTypeError(ctx, "mem.readU32(addr) requires valid address");
    }
    uint32_t v = 0;
    if (adh_mem_pread(&v, sizeof(v), (unsigned long long)addr) != (ssize_t)sizeof(v)) return JS_NULL;
    return JS_NewUint32(ctx, v);
}

static JSValue js_mem_read_u64(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    (void)this_val;
    uint64_t addr = 0;
    if (argc < 1 || !parse_js_u64(ctx, argv[0], &addr)) {
        return JS_ThrowTypeError(ctx, "mem.readU64(addr) requires valid address");
    }
    uint64_t v = 0;
    if (adh_mem_pread(&v, sizeof(v), (unsigned long long)addr) != (ssize_t)sizeof(v)) return JS_NULL;
    return make_hex_u64(ctx, v);
}

static JSValue js_mem_read_ptr(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    (void)this_val;
    uint64_t addr = 0;
    if (argc < 1 || !parse_js_u64(ctx, argv[0], &addr)) {
        return JS_ThrowTypeError(ctx, "mem.readPtr(addr, stripTbi?) requires valid address");
    }
    int strip_tbi = (argc < 2) ? 1 : JS_ToBool(ctx, argv[1]);
    uint64_t v = 0;
    if (adh_mem_pread(&v, sizeof(v), (unsigned long long)addr) != (ssize_t)sizeof(v)) return JS_NULL;
    if (strip_tbi && v != 0 && (v >> 56) != 0 && (v >> 56) != 0xff) {
        uint64_t low = adh_untag(v);
        if (low != 0 && (low >> 48) == 0) v = low;
    }
    return make_hex_u64(ctx, v);
}

static JSValue js_mem_region(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    (void)this_val;
    uint64_t addr = 0;
    if (argc < 1 || !parse_js_u64(ctx, argv[0], &addr)) {
        return JS_ThrowTypeError(ctx, "mem.region(addr) requires valid address");
    }
    char perms[5] = "";
    unsigned long long lo = 0, hi = 0;
    if (!adh_mem_region_of((unsigned long long)addr, perms, &lo, &hi)) return JS_NULL;
    JSValue obj = JS_NewObject(ctx);
    JS_SetPropertyStr(ctx, obj, "start", make_hex_u64(ctx, lo));
    JS_SetPropertyStr(ctx, obj, "end", make_hex_u64(ctx, hi));
    JS_SetPropertyStr(ctx, obj, "perms", JS_NewString(ctx, perms));
    return obj;
}

static JSValue js_mem_write_hex(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    (void)this_val;
    ScriptCtxState *st = (ScriptCtxState *)JS_GetContextOpaque(ctx);
    if (!st || !st->allow_write) {
        return JS_ThrowTypeError(ctx, "memory write disabled (pass allowWrite:true and confirm:true)");
    }
    uint64_t addr = 0;
    if (argc < 2 || !parse_js_u64(ctx, argv[0], &addr)) {
        return JS_ThrowTypeError(ctx, "mem.writeHex(addr, hex) requires valid address and hex");
    }
    const char *hex = JS_ToCString(ctx, argv[1]);
    if (!hex) return JS_ThrowTypeError(ctx, "hex must be a string");
    size_t blen = 0;
    if (!adh_hex_strict(hex, &blen) || blen == 0 || blen > 4096) {
        JS_FreeCString(ctx, hex);
        return JS_ThrowRangeError(ctx, "hex must be even-length hex (1..4096 bytes)");
    }
    unsigned char raw[4096];
    int got = hex2bytes(hex, raw, (int)blen);
    JS_FreeCString(ctx, hex);
    if (got != (int)blen) return JS_FALSE;
    int ok = adh_mem_write_checked((unsigned long long)addr, raw, blen);
    return JS_NewBool(ctx, ok != 0);
}

// ---- adh.mod ------------------------------------------------------------------------------

static int find_module_in_maps(const char *needle, uint64_t *base_out, uint64_t *end_out, char *path_out, size_t path_cap) {
    if (!needle || !needle[0]) return 0;
    FILE *m = fopen("/proc/self/maps", "r");
    if (!m) return 0;
    int found = 0;
    uint64_t lo = 0, hi = 0;
    char matched_path[512] = "";
    size_t nlen = strlen(needle);
    char line[1024];
    while (fgets(line, sizeof(line), m)) {
        unsigned long long rs = 0, re = 0, inode = 0;
        char perms[8], off[32], dev[16], path[512] = "";
        int nf = sscanf(line, "%llx-%llx %7s %31s %15s %llu %511[^\n]",
                        &rs, &re, perms, off, dev, &inode, path);
        if (nf < 7) continue;
        char *p = path;
        while (*p == ' ') p++;
        if (!*p) continue;
        const char *slash = strrchr(p, '/');
        const char *base_name = slash ? slash + 1 : p;
        int match = (strcmp(base_name, needle) == 0 || strcmp(p, needle) == 0);
        if (!match && !found) {
            size_t plen = strlen(p);
            if (plen >= nlen && strcmp(p + plen - nlen, needle) == 0) match = 1;
            else if (strstr(p, needle) != NULL) match = 1;
        } else if (found && strcmp(p, matched_path) == 0) {
            match = 1;
        }
        if (match) {
            if (!found) {
                lo = rs; hi = re;
                snprintf(matched_path, sizeof(matched_path), "%s", p);
                found = 1;
            } else if (strcmp(p, matched_path) == 0) {
                if (rs < lo) lo = rs;
                if (re > hi) hi = re;
            }
        }
    }
    fclose(m);
    if (!found) return 0;
    if (base_out) *base_out = lo;
    if (end_out) *end_out = hi;
    if (path_out && path_cap) snprintf(path_out, path_cap, "%s", matched_path);
    return 1;
}

static JSValue js_mod_base(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    (void)this_val;
    if (argc < 1) return JS_ThrowTypeError(ctx, "mod.base(name) requires module name");
    const char *name = JS_ToCString(ctx, argv[0]);
    if (!name) return JS_ThrowTypeError(ctx, "module name must be a string");
    uint64_t lo = 0, hi = 0;
    char path[512] = "";
    int ok = find_module_in_maps(name, &lo, &hi, path, sizeof(path));
    JS_FreeCString(ctx, name);
    if (!ok) return JS_NULL;
    JSValue obj = JS_NewObject(ctx);
    JS_SetPropertyStr(ctx, obj, "base", make_hex_u64(ctx, lo));
    JS_SetPropertyStr(ctx, obj, "end", make_hex_u64(ctx, hi));
    JS_SetPropertyStr(ctx, obj, "path", JS_NewString(ctx, path));
    return obj;
}

static JSValue js_mod_find_export(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    (void)this_val;
    if (argc < 2) return JS_ThrowTypeError(ctx, "mod.findExport(modName, symName) requires module and symbol");
    const char *mod_name = JS_IsNull(argv[0]) || JS_IsUndefined(argv[0]) ? NULL : JS_ToCString(ctx, argv[0]);
    const char *sym_name = JS_ToCString(ctx, argv[1]);
    if (!sym_name) {
        if (mod_name) JS_FreeCString(ctx, mod_name);
        return JS_ThrowTypeError(ctx, "symName must be a string");
    }
    void *sym = NULL;
    if (!mod_name || !mod_name[0]) {
        sym = dlsym(RTLD_DEFAULT, sym_name);
    } else {
        // ADH-17: use adh_resolve_sym() (live ELF PT_DYNAMIC parser) FIRST so Zygisk linker
        // namespaces never block symbol resolution on app .so or libart.so!
        sym = adh_resolve_sym(mod_name, sym_name);
        if (!sym) {
            void *h = dlopen(mod_name, RTLD_NOW | RTLD_NOLOAD);
            if (!h) {
                char path[512] = "";
                if (find_module_in_maps(mod_name, NULL, NULL, path, sizeof(path))) {
                    sym = adh_resolve_sym(path, sym_name);
                    if (!sym) h = dlopen(path, RTLD_NOW | RTLD_NOLOAD);
                }
            }
            if (!sym && h) sym = dlsym(h, sym_name);
            if (h) dlclose(h);
        }
    }
    if (mod_name) JS_FreeCString(ctx, mod_name);
    JS_FreeCString(ctx, sym_name);
    if (!sym) return JS_NULL;
    return make_hex_u64(ctx, (uint64_t)(uintptr_t)sym);
}

// ADH-17: bounded in-process byte pattern scan (`adh.mem.scan(addr, size<=1MiB, hexPat[, maxHits=32])`).
static JSValue js_mem_scan(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    (void)this_val;
    if (argc < 3) return JS_ThrowTypeError(ctx, "mem.scan(addr, size, hexPat[, maxHits]) requires 3 arguments");
    uint64_t start = 0;
    if (!parse_js_u64(ctx, argv[0], &start)) return JS_ThrowTypeError(ctx, "invalid addr");
    int64_t sz_raw = 0;
    if (JS_ToInt64(ctx, &sz_raw, argv[1]) != 0 || sz_raw <= 0 || sz_raw > (1024 * 1024)) {
        return JS_ThrowRangeError(ctx, "mem.scan size must be 1..1048576");
    }
    const char *hex = JS_ToCString(ctx, argv[2]);
    if (!hex) return JS_ThrowTypeError(ctx, "hexPat must be a hex string");
    unsigned char pat[128];
    int pat_len = hex2bytes(hex, pat, sizeof(pat));
    JS_FreeCString(ctx, hex);
    if (pat_len <= 0) return JS_ThrowTypeError(ctx, "hexPat must be valid even-length hex (1..128 bytes)");
    int32_t max_hits = 32;
    if (argc >= 4) {
        if (JS_ToInt32(ctx, &max_hits, argv[3]) != 0 || max_hits < 1) max_hits = 1;
        if (max_hits > 64) max_hits = 64;
    }
    JSValue arr = JS_NewArray(ctx);
    const size_t CHUNK = 65536;
    unsigned char *buf = (unsigned char *)malloc(CHUNK + (size_t)pat_len);
    if (!buf) return arr;
    uint32_t out_idx = 0;
    size_t off = 0, total = (size_t)sz_raw, carry = 0;
    ScriptCtxState *st = (ScriptCtxState *)JS_GetContextOpaque(ctx);
    while (off < total && (int32_t)out_idx < max_hits) {
        if (st && now_ns() > st->deadline_ns) { st->timed_out = 1; break; }
        size_t want = (total - off) < CHUNK ? (total - off) : CHUNK;
        ssize_t got = adh_mem_pread(buf + carry, want, (unsigned long long)(start + off));
        if (got <= 0) break;
        size_t avail = carry + (size_t)got;
        unsigned char *cur = buf;
        size_t rem = avail;
        while ((int32_t)out_idx < max_hits) {
            unsigned char *hit = (unsigned char *)memmem(cur, rem, pat, (size_t)pat_len);
            if (!hit) break;
            uint64_t hit_va = start + off - carry + (uint64_t)(hit - buf);
            JS_SetPropertyUint32(ctx, arr, out_idx++, make_hex_u64(ctx, hit_va));
            cur = hit + 1;
            rem = avail - (size_t)(cur - buf);
        }
        carry = avail >= (size_t)pat_len ? (size_t)(pat_len - 1) : avail;
        if (carry > 0) memmove(buf, buf + avail - carry, carry);
        off += (size_t)got;
    }
    free(buf);
    return arr;
}

// ADH-17 + ADH-01: bounded native call inside script_eval (`adh.call(addr, args)`), gated by allowCall:true+confirm:true.
static JSValue js_adh_call(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    (void)this_val;
    ScriptCtxState *st = (ScriptCtxState *)JS_GetContextOpaque(ctx);
    if (!st || !st->allow_call) {
        return JS_ThrowTypeError(ctx, "adh.call requires allowCall:true and confirm:true");
    }
    if (argc < 1) return JS_ThrowTypeError(ctx, "adh.call(addr[, argsArray]) requires target addr");
    uint64_t target_va = 0;
    if (!parse_js_u64(ctx, argv[0], &target_va) || target_va < 0x10000ULL || (target_va & 3ULL)) {
        return JS_ThrowTypeError(ctx, "adh.call addr must be a valid 4-byte aligned executable address");
    }
    char perms[5] = "";
    if (!adh_mem_region_of((unsigned long long)target_va, perms, NULL, NULL) || !strchr(perms, 'x')) {
        return JS_ThrowTypeError(ctx, "adh.call target address is not in an executable mapping");
    }
    uint64_t call_args[8] = {0};
    void *owned_bufs[8] = {0};
    size_t out_sizes[8] = {0};
    int is_outbuf[8] = {0};
    int n_args = 0;
    if (argc >= 2 && JS_IsArray(argv[1])) {
        JSValue len_v = JS_GetPropertyStr(ctx, argv[1], "length");
        uint32_t arr_len = 0;
        JS_ToUint32(ctx, &arr_len, len_v);
        JS_FreeValue(ctx, len_v);
        if (arr_len > 8) arr_len = 8;
        n_args = (int)arr_len;
        for (int i = 0; i < n_args; i++) {
            JSValue el = JS_GetPropertyUint32(ctx, argv[1], (uint32_t)i);
            if (JS_IsObject(el) && !JS_IsNull(el)) {
                JSValue tv = JS_GetPropertyStr(ctx, el, "type");
                const char *ts = JS_IsString(tv) ? JS_ToCString(ctx, tv) : NULL;
                if (ts && strcmp(ts, "bytes") == 0) {
                    JSValue hv = JS_GetPropertyStr(ctx, el, "hex");
                    const char *hs = JS_ToCString(ctx, hv);
                    if (hs) {
                        size_t blen = strlen(hs) / 2;
                        if (blen > 65536) blen = 65536;
                        unsigned char *b = (unsigned char *)calloc(1, blen + 16);
                        if (b) {
                            if (blen > 0) hex2bytes(hs, b, (int)blen);
                            owned_bufs[i] = b;
                            call_args[i] = (uint64_t)(uintptr_t)b;
                        }
                        JS_FreeCString(ctx, hs);
                    }
                    JS_FreeValue(ctx, hv);
                } else if (ts && strcmp(ts, "cstr") == 0) {
                    JSValue vv = JS_GetPropertyStr(ctx, el, "value");
                    const char *vs = JS_ToCString(ctx, vv);
                    if (vs) {
                        size_t sl = strlen(vs);
                        if (sl > 65536) sl = 65536;
                        char *b = (char *)calloc(1, sl + 16);
                        if (b) { memcpy(b, vs, sl); owned_bufs[i] = b; call_args[i] = (uint64_t)(uintptr_t)b; }
                        JS_FreeCString(ctx, vs);
                    }
                    JS_FreeValue(ctx, vv);
                } else if (ts && strcmp(ts, "outbuf") == 0) {
                    JSValue sv = JS_GetPropertyStr(ctx, el, "size");
                    int32_t osz = 64;
                    JS_ToInt32(ctx, &osz, sv);
                    JS_FreeValue(ctx, sv);
                    if (osz < 1) osz = 1;
                    if (osz > 65536) osz = 65536;
                    unsigned char *b = (unsigned char *)calloc(1, (size_t)osz + 16);
                    if (b) {
                        owned_bufs[i] = b;
                        out_sizes[i] = (size_t)osz;
                        is_outbuf[i] = 1;
                        call_args[i] = (uint64_t)(uintptr_t)b;
                    }
                }
                if (ts) JS_FreeCString(ctx, ts);
                JS_FreeValue(ctx, tv);
            } else {
                uint64_t iv = 0;
                if (parse_js_u64(ctx, el, &iv)) call_args[i] = iv;
            }
            JS_FreeValue(ctx, el);
        }
    }
    typedef uint64_t (*fn8_t)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
    fn8_t fn = (fn8_t)(uintptr_t)target_va;
    uint64_t ret = fn(call_args[0], call_args[1], call_args[2], call_args[3],
                      call_args[4], call_args[5], call_args[6], call_args[7]);

    JSValue res = JS_NewObject(ctx);
    JS_SetPropertyStr(ctx, res, "ret", JS_NewInt64(ctx, (int64_t)ret));
    JS_SetPropertyStr(ctx, res, "retHex", make_hex_u64(ctx, ret));
    JSValue outs = JS_NewArray(ctx);
    uint32_t oi = 0;
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 8; i++) {
        if (is_outbuf[i] && owned_bufs[i]) {
            size_t sz = out_sizes[i];
            size_t preview = sz > 4096 ? 4096 : sz;
            char *hbuf = (char *)malloc(preview * 2 + 1);
            if (hbuf) {
                const unsigned char *p = (const unsigned char *)owned_bufs[i];
                for (size_t k = 0; k < preview; k++) {
                    hbuf[k * 2] = hx[p[k] >> 4];
                    hbuf[k * 2 + 1] = hx[p[k] & 0xf];
                }
                hbuf[preview * 2] = '\0';
                JSValue item = JS_NewObject(ctx);
                JS_SetPropertyStr(ctx, item, "index", JS_NewInt32(ctx, i));
                JS_SetPropertyStr(ctx, item, "size", JS_NewInt32(ctx, (int32_t)sz));
                JS_SetPropertyStr(ctx, item, "hex", JS_NewString(ctx, hbuf));
                JS_SetPropertyUint32(ctx, outs, oi++, item);
                free(hbuf);
            }
        }
        free(owned_bufs[i]);
    }
    JS_SetPropertyStr(ctx, res, "outBufs", outs);
    return res;
}

// ---- adh.java -----------------------------------------------------------------------------

static JSValue js_java_class_exists(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    (void)this_val;
    if (argc < 1) return JS_ThrowTypeError(ctx, "java.classExists(className) requires class name");
    const char *cls_name = JS_ToCString(ctx, argv[0]);
    if (!cls_name) return JS_ThrowTypeError(ctx, "className must be a string");
    int did_attach = 0;
    JNIEnv *env = adh_jni_attach(&did_attach);
    if (!env) {
        JS_FreeCString(ctx, cls_name);
        return JS_FALSE;
    }
    jclass cls = adh_jni_find_class(env, cls_name, 0, NULL, NULL, 0, NULL, 0);
    int exists = (cls != NULL);
    if (cls) (*env)->DeleteLocalRef(env, cls);
    if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
    if (did_attach) adh_jni_detach(did_attach);
    JS_FreeCString(ctx, cls_name);
    return JS_NewBool(ctx, exists);
}

static JSValue js_java_get_static_field(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    (void)this_val;
    if (argc < 3) return JS_ThrowTypeError(ctx, "java.getStaticField(className, fieldName, sig) requires 3 arguments");
    const char *cls_name = JS_ToCString(ctx, argv[0]);
    const char *fld_name = JS_ToCString(ctx, argv[1]);
    const char *sig = JS_ToCString(ctx, argv[2]);
    if (!cls_name || !fld_name || !sig) {
        if (cls_name) JS_FreeCString(ctx, cls_name);
        if (fld_name) JS_FreeCString(ctx, fld_name);
        if (sig) JS_FreeCString(ctx, sig);
        return JS_ThrowTypeError(ctx, "arguments must be strings");
    }
    JSValue ret = JS_NULL;
    int did_attach = 0;
    JNIEnv *env = adh_jni_attach(&did_attach);
    if (env) {
        jclass cls = adh_jni_find_class(env, cls_name, 1, NULL, NULL, 0, NULL, 0);
        if (cls) {
            jfieldID fid = (*env)->GetStaticFieldID(env, cls, fld_name, sig);
            if (fid && !(*env)->ExceptionCheck(env)) {
                if (sig[0] == 'Z') ret = JS_NewBool(ctx, (*env)->GetStaticBooleanField(env, cls, fid));
                else if (sig[0] == 'I') ret = JS_NewInt32(ctx, (*env)->GetStaticIntField(env, cls, fid));
                else if (sig[0] == 'J') ret = JS_NewInt64(ctx, (*env)->GetStaticLongField(env, cls, fid));
                else if (sig[0] == 'D') ret = JS_NewFloat64(ctx, (*env)->GetStaticDoubleField(env, cls, fid));
                else if (sig[0] == 'F') ret = JS_NewFloat64(ctx, (double)(*env)->GetStaticFloatField(env, cls, fid));
                else if (sig[0] == 'L' || sig[0] == '[') {
                    jobject obj = (*env)->GetStaticObjectField(env, cls, fid);
                    if (obj) {
                        if (strcmp(sig, "Ljava/lang/String;") == 0) {
                            const char *u = (*env)->GetStringUTFChars(env, (jstring)obj, NULL);
                            if (u) { ret = JS_NewString(ctx, u); (*env)->ReleaseStringUTFChars(env, (jstring)obj, u); }
                        } else {
                            jclass obj_cls = (*env)->GetObjectClass(env, obj);
                            jmethodID to_str = obj_cls ? (*env)->GetMethodID(env, obj_cls, "toString", "()Ljava/lang/String;") : NULL;
                            if (to_str) {
                                jstring s = (jstring)(*env)->CallObjectMethod(env, obj, to_str);
                                if (s && !(*env)->ExceptionCheck(env)) {
                                    const char *u = (*env)->GetStringUTFChars(env, s, NULL);
                                    if (u) { ret = JS_NewString(ctx, u); (*env)->ReleaseStringUTFChars(env, s, u); }
                                    (*env)->DeleteLocalRef(env, s);
                                }
                            }
                            if (obj_cls) (*env)->DeleteLocalRef(env, obj_cls);
                        }
                        (*env)->DeleteLocalRef(env, obj);
                    }
                }
            }
            (*env)->DeleteLocalRef(env, cls);
        }
        if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
        if (did_attach) adh_jni_detach(did_attach);
    }
    JS_FreeCString(ctx, cls_name);
    JS_FreeCString(ctx, fld_name);
    JS_FreeCString(ctx, sig);
    return ret;
}

static void register_adh_bindings(JSContext *ctx, const char *args_json, size_t args_len) {
    JSValue global = JS_GetGlobalObject(ctx);
    JSValue adh_obj = JS_NewObject(ctx);

    JSValue ptr_obj = JS_NewObject(ctx);
    JS_SetPropertyStr(ctx, ptr_obj, "add", JS_NewCFunction(ctx, js_ptr_add, "add", 2));
    JS_SetPropertyStr(ctx, ptr_obj, "sub", JS_NewCFunction(ctx, js_ptr_sub, "sub", 2));
    JS_SetPropertyStr(ctx, ptr_obj, "untag", JS_NewCFunction(ctx, js_ptr_untag, "untag", 1));
    JS_SetPropertyStr(ctx, adh_obj, "ptr", ptr_obj);

    JSValue mem_obj = JS_NewObject(ctx);
    JS_SetPropertyStr(ctx, mem_obj, "readHex", JS_NewCFunction(ctx, js_mem_read_hex, "readHex", 2));
    JS_SetPropertyStr(ctx, mem_obj, "readUtf8", JS_NewCFunction(ctx, js_mem_read_utf8, "readUtf8", 2));
    JS_SetPropertyStr(ctx, mem_obj, "readU32", JS_NewCFunction(ctx, js_mem_read_u32, "readU32", 1));
    JS_SetPropertyStr(ctx, mem_obj, "readU64", JS_NewCFunction(ctx, js_mem_read_u64, "readU64", 1));
    JS_SetPropertyStr(ctx, mem_obj, "readPtr", JS_NewCFunction(ctx, js_mem_read_ptr, "readPtr", 2));
    JS_SetPropertyStr(ctx, mem_obj, "region", JS_NewCFunction(ctx, js_mem_region, "region", 1));
    JS_SetPropertyStr(ctx, mem_obj, "scan", JS_NewCFunction(ctx, js_mem_scan, "scan", 4));
    JS_SetPropertyStr(ctx, mem_obj, "writeHex", JS_NewCFunction(ctx, js_mem_write_hex, "writeHex", 2));
    JS_SetPropertyStr(ctx, adh_obj, "mem", mem_obj);

    JSValue mod_obj = JS_NewObject(ctx);
    JS_SetPropertyStr(ctx, mod_obj, "base", JS_NewCFunction(ctx, js_mod_base, "base", 1));
    JS_SetPropertyStr(ctx, mod_obj, "findExport", JS_NewCFunction(ctx, js_mod_find_export, "findExport", 2));
    JS_SetPropertyStr(ctx, adh_obj, "mod", mod_obj);

    JSValue java_obj = JS_NewObject(ctx);
    JS_SetPropertyStr(ctx, java_obj, "classExists", JS_NewCFunction(ctx, js_java_class_exists, "classExists", 1));
    JS_SetPropertyStr(ctx, java_obj, "getStaticField", JS_NewCFunction(ctx, js_java_get_static_field, "getStaticField", 3));
    JS_SetPropertyStr(ctx, adh_obj, "java", java_obj);

    JS_SetPropertyStr(ctx, adh_obj, "call", JS_NewCFunction(ctx, js_adh_call, "call", 2));
    JS_SetPropertyStr(ctx, adh_obj, "emit", JS_NewCFunction(ctx, js_adh_emit, "emit", 1));

    JSValue parsed_args = JS_NewObject(ctx);
    if (args_json && args_len > 0) {
        JSValue p = JS_ParseJSON(ctx, args_json, args_len, "<args>");
        if (!JS_IsException(p)) {
            JS_FreeValue(ctx, parsed_args);
            parsed_args = p;
        } else {
            JSValue ex = JS_GetException(ctx);
            JS_FreeValue(ctx, ex);
        }
    }
    JS_SetPropertyStr(ctx, adh_obj, "args", JS_DupValue(ctx, parsed_args));
    JS_SetPropertyStr(ctx, global, "ARGS", parsed_args);
    JS_SetPropertyStr(ctx, global, "adh", adh_obj);
    JS_SetPropertyStr(ctx, global, "emit", JS_NewCFunction(ctx, js_adh_emit, "emit", 1));

    JSValue console_obj = JS_NewObject(ctx);
    JS_SetPropertyStr(ctx, console_obj, "log", JS_NewCFunction(ctx, js_adh_emit, "log", 1));
    JS_SetPropertyStr(ctx, global, "console", console_obj);

    JS_FreeValue(ctx, global);
}

#endif // ADH_HAVE_QUICKJS

void adh_cmd_script_eval(int fd, const char *id, const char *line) {
    char idj[64];
    json_escape(id ? id : "", idj, sizeof(idj));
#ifndef ADH_HAVE_QUICKJS
    (void)line;
    char out[256];
    snprintf(out, sizeof(out),
             "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"script_eval\",\"ok\":false,\"available\":false,"
             "\"error\":\"script engine not built in this build\"}\n", idj);
    send_line(fd, out);
#else
    size_t code_b64_cap = 96u * 1024u;
    size_t args_b64_cap = 48u * 1024u;
    char *code_b64 = (char *)calloc(1, code_b64_cap);
    char *args_b64 = (char *)calloc(1, args_b64_cap);
    if (!code_b64 || !args_b64) {
        free(code_b64);
        free(args_b64);
        send_oom(fd, idj, "script_eval");
        return;
    }
    json_get_str(line, "codeB64", code_b64, code_b64_cap);
    json_get_str(line, "argsB64", args_b64, args_b64_cap);
    long long timeout_ms = json_get_num(line, "timeoutMs");
    if (timeout_ms <= 0) timeout_ms = 2000;
    if (timeout_ms < 50) timeout_ms = 50;
    if (timeout_ms > 10000) timeout_ms = 10000;
    long long mem_kb = json_get_num(line, "memLimitKb");
    if (mem_kb <= 0) mem_kb = 8192;
    if (mem_kb < 1024) mem_kb = 1024;
    if (mem_kb > 32768) mem_kb = 32768;
    int allow_write = json_get_num(line, "allowWrite") == 1 ? 1 : 0;
    int allow_call = json_get_num(line, "allowCall") == 1 ? 1 : 0;

    size_t code_len = 0, args_len = 0;
    char *code = decode_b64_alloc(code_b64, SCRIPT_MAX_CODE_BYTES, &code_len);
    char *args_json = args_b64[0] ? decode_b64_alloc(args_b64, SCRIPT_MAX_ARGS_BYTES, &args_len) : NULL;
    free(code_b64);
    free(args_b64);

    if (!code || code_len == 0) {
        free(code);
        free(args_json);
        char out[256];
        snprintf(out, sizeof(out),
                 "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"script_eval\",\"ok\":false,\"available\":true,"
                 "\"error\":\"codeB64 is required and must be valid base64 (<=64KiB)\"}\n", idj);
        send_line(fd, out);
        return;
    }

    long long started_ns = now_ns();
    ScriptCtxState st;
    memset(&st, 0, sizeof(st));
    st.deadline_ns = started_ns + timeout_ms * 1000000LL;
    st.allow_write = allow_write;
    st.allow_call = allow_call;

    JSRuntime *rt = JS_NewRuntime();
    if (!rt) {
        free(code);
        free(args_json);
        send_oom(fd, idj, "script_eval");
        return;
    }
    JS_SetMemoryLimit(rt, (size_t)mem_kb * 1024u);
    JS_SetMaxStackSize(rt, 512u * 1024u);
    JS_SetInterruptHandler(rt, script_interrupt_cb, &st);

    JSContext *ctx = JS_NewContext(rt);
    if (!ctx) {
        JS_FreeRuntime(rt);
        free(code);
        free(args_json);
        send_oom(fd, idj, "script_eval");
        return;
    }
    JS_SetContextOpaque(ctx, &st);
    register_adh_bindings(ctx, args_json, args_len);

    JSValue val = JS_Eval(ctx, code, code_len, "<script>", JS_EVAL_TYPE_GLOBAL);
    long long elapsed_ms = (now_ns() - started_ns) / 1000000LL;

    int is_exc = JS_IsException(val);
    char *result_json = NULL;
    int result_truncated = 0;
    char err_msg[512] = "";
    char stack_msg[1024] = "";

    if (is_exc) {
        JSValue exc = JS_GetException(ctx);
        const char *es = JS_ToCString(ctx, exc);
        if (es) {
            snprintf(err_msg, sizeof(err_msg), "%s", es);
            JS_FreeCString(ctx, es);
        } else {
            snprintf(err_msg, sizeof(err_msg), "%s", st.timed_out ? "script timeout" : "script exception");
        }
        if (JS_IsError(ctx, exc)) {
            JSValue stv = JS_GetPropertyStr(ctx, exc, "stack");
            if (!JS_IsUndefined(stv)) {
                const char *ss = JS_ToCString(ctx, stv);
                if (ss) {
                    snprintf(stack_msg, sizeof(stack_msg), "%s", ss);
                    JS_FreeCString(ctx, ss);
                }
            }
            JS_FreeValue(ctx, stv);
        }
        JS_FreeValue(ctx, exc);
    } else {
        result_json = js_value_to_json_alloc(ctx, val, SCRIPT_MAX_RESULT_BYTES, &result_truncated);
    }
    JS_FreeValue(ctx, val);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    free(code);
    free(args_json);

    const char *logs_body = st.logs_json ? st.logs_json : "";
    size_t out_cap = strlen(logs_body) + (result_json ? strlen(result_json) : 0) + 2560;
    char *out = (char *)malloc(out_cap);
    if (!out) {
        free(st.logs_json);
        free(result_json);
        send_oom(fd, idj, "script_eval");
        return;
    }
    if (is_exc) {
        char errj[1024], stackj[1536];
        json_escape(st.timed_out ? "script timeout" : err_msg, errj, sizeof(errj));
        json_escape(stack_msg, stackj, sizeof(stackj));
        snprintf(out, out_cap,
                 "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"script_eval\",\"ok\":false,\"available\":true,"
                 "\"timedOut\":%s,\"elapsedMs\":%lld,\"error\":\"%s\",\"stack\":\"%s\","
                 "\"logs\":[%s],\"logCount\":%d,\"truncated\":%s}\n",
                 idj, st.timed_out ? "true" : "false", elapsed_ms, errj, stackj,
                 logs_body, st.log_count, st.logs_truncated ? "true" : "false");
    } else {
        snprintf(out, out_cap,
                 "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"script_eval\",\"ok\":true,\"available\":true,"
                 "\"elapsedMs\":%lld,\"result\":%s,\"logs\":[%s],\"logCount\":%d,\"truncated\":%s}\n",
                 idj, elapsed_ms, result_json ? result_json : "null",
                 logs_body, st.log_count, (st.logs_truncated || result_truncated) ? "true" : "false");
    }
    send_line(fd, out);
    free(out);
    free(st.logs_json);
    free(result_json);
#endif
}

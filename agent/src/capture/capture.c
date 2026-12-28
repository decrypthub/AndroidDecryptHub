// Runtime capture policy, wrappers, bounded buffers, and focused probe commands.
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "capture.h"
#include "../bootstrap/runtime_control.h"
#include "capture_methods.h"
#include "../bootstrap/agent_internal.h"
#include "../hook/got.h"
#include "../runtime/jni.h"

#include "../runtime/jni_env_hooks.h"
#include "../hook/java_crypto.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <jni.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stddef.h>
#include <limits.h>
#include <sys/system_properties.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

// ---- crypto plaintext capture (thread-safe; wrapper runs on the app's crypto thread) ----
#define CAP_BYTES 16384
// Java crypto keeps its own bounded rich records; this native ring is for TLS/system/file.
#define CAP_KEY 64
#define CAP_IV  32
struct CapRec {
    char func[24]; int inl; int n; int tid; long long ts_ns;
    unsigned long long conn;   // SSL* for SSL_read/SSL_write; 0 for every other capture
    char path[240];            // absolute path for open/read/write; empty otherwise
    int func_len, path_len, func_truncated, path_truncated, func_invalid, path_invalid;
    int nkey; int niv; unsigned char key[CAP_KEY]; unsigned char iv[CAP_IV];
    unsigned char data[CAP_BYTES];
};
/* Built-in GOT wrappers belong to one immutable capture installation. Never
 * recover their authority from the dispatch thread's current/global owner at
 * publication: an old read/property callback can outlive stop/start or retain.
 * Writers are serialized control effects; target hits only use bounded atomic
 * loads and the controller's lock-free published epoch/deadline (no wait).
 * Odd generations are an update in progress, zero/exhaustion fail closed. */
struct CapturePermit { uint64_t epoch, generation; int enabled, bootstrap; };
static uint64_t g_native_capture_epoch, g_native_capture_generation;
static int g_native_capture_enabled;
static int g_native_capture_bootstrap;
static int capture_permit_valid(const struct CapturePermit *p) {
    if (!p) return 1; /* Independent producers have their own lifecycle gate. */
    if (!p->enabled || !p->generation || (p->generation & 1)) return 0;
    if (!p->epoch && (!p->bootstrap || !__atomic_load_n(&g_native_capture_bootstrap,__ATOMIC_ACQUIRE))) return 0;
    uint64_t generation=__atomic_load_n(&g_native_capture_generation,__ATOMIC_ACQUIRE);
    if (generation!=p->generation || !__atomic_load_n(&g_native_capture_enabled,__ATOMIC_RELAXED) ||
        __atomic_load_n(&g_native_capture_epoch,__ATOMIC_RELAXED)!=p->epoch ||
        !adh_controller_epoch_active(p->epoch)) return 0;
    return __atomic_load_n(&g_native_capture_generation,__ATOMIC_ACQUIRE)==generation;
}
static struct CapturePermit capture_permit_snapshot(void) {
    struct CapturePermit p;
    p.generation=__atomic_load_n(&g_native_capture_generation,__ATOMIC_ACQUIRE);
    p.epoch=__atomic_load_n(&g_native_capture_epoch,__ATOMIC_RELAXED);
    p.enabled=__atomic_load_n(&g_native_capture_enabled,__ATOMIC_RELAXED);
    p.bootstrap=__atomic_load_n(&g_native_capture_bootstrap,__ATOMIC_ACQUIRE);
    if (!capture_permit_valid(&p)) p.enabled=0;
    return p;
}
static void capture_permit_set(uint64_t epoch, int enabled) {
    if (epoch || !enabled) __atomic_store_n(&g_native_capture_bootstrap,0,__ATOMIC_RELEASE);
    uint64_t generation=__atomic_load_n(&g_native_capture_generation,__ATOMIC_RELAXED);
    __atomic_store_n(&g_native_capture_enabled,0,__ATOMIC_RELEASE);
    if (generation>UINT64_MAX-2 || (generation & 1)) return;
    __atomic_store_n(&g_native_capture_generation,generation+1,__ATOMIC_RELEASE);
    __atomic_store_n(&g_native_capture_epoch,epoch,__ATOMIC_RELAXED);
    __atomic_store_n(&g_native_capture_bootstrap,enabled && !epoch,__ATOMIC_RELEASE);
    __atomic_store_n(&g_native_capture_enabled,!!enabled,__ATOMIC_RELAXED);
    __atomic_store_n(&g_native_capture_generation,generation+2,__ATOMIC_RELEASE);
}
static void capture_permit_stop_owned(uint64_t epoch) {
    __atomic_store_n(&g_native_capture_bootstrap,0,__ATOMIC_RELEASE);
    if (__atomic_load_n(&g_native_capture_epoch,__ATOMIC_ACQUIRE)==epoch) capture_permit_set(epoch,0);
}
// Decode/encode bounded text once at publication, not byte-truncate UTF-8 and
// hope a client decoder silently repairs it. JNI strings use Modified UTF-8.
static uint32_t capture_text_decode(const unsigned char *p, int mutf8, size_t *used, int *invalid) {
    unsigned c=p[0]; *used=1; *invalid=0;
    if (c<0x80) return c;
    if (mutf8 && c==0xc0 && p[1]==0x80) { *used=2; return 0; }
    int n=c>=0xc2&&c<=0xdf?2:c>=0xe0&&c<=0xef?3:c>=0xf0&&c<=0xf4?4:0;
    if (!n) { *invalid=1; return 0xfffd; }
    uint32_t cp=c&((1u<<(7-n))-1);
    for (int i=1;i<n;i++) {
        if (!p[i] || (p[i]&0xc0)!=0x80) { *used=(size_t)i; *invalid=1; return 0xfffd; }
        cp=(cp<<6)|(p[i]&0x3f);
    }
    *used=(size_t)n;
    if ((n==2&&cp<0x80)||(n==3&&cp<0x800)||(n==4&&cp<0x10000)||cp>0x10ffff) { *invalid=1; return 0xfffd; }
    if (cp>=0xd800 && cp<=0xdfff) {
        if (mutf8 && cp<=0xdbff && p[3]==0xed && p[4]>=0xb0 && p[4]<=0xbf && p[5]>=0x80 && p[5]<=0xbf) {
            uint32_t low=((p[4]&0x3f)<<6)|(p[5]&0x3f);
            *used=6; return 0x10000+((cp-0xd800)<<10)+(low-0xc00);
        }
        *invalid=1; return 0xfffd;
    }
    return cp;
}
int adh_capture_text_copy(char *out, size_t cap, const char *in, int mutf8, int *truncated, int *invalid) {
    size_t length=0; *truncated=0; *invalid=0;
    if (!cap) { *truncated=in&&*in; return 0; }
    const unsigned char *p=(const unsigned char *)(in?in:"");
    while (*p) {
        size_t used; int bad; uint32_t cp=capture_text_decode(p,mutf8,&used,&bad);
        int bytes=cp<0x80?1:cp<0x800?2:cp<0x10000?3:4;
        *invalid|=bad;
        if ((size_t)bytes>cap-1-length) { *truncated=1; break; }
        if (bytes==1) out[length++]=(char)cp;
        else {
            if (bytes==2) out[length++]=(char)(0xc0|(cp>>6));
            else if (bytes==3) { out[length++]=(char)(0xe0|(cp>>12)); out[length++]=(char)(0x80|((cp>>6)&0x3f)); }
            else { out[length++]=(char)(0xf0|(cp>>18)); out[length++]=(char)(0x80|((cp>>12)&0x3f)); out[length++]=(char)(0x80|((cp>>6)&0x3f)); }
            out[length++]=(char)(0x80|(cp&0x3f));
        }
        p+=used;
    }
    out[length]=0; return (int)length;
}
int adh_capture_text_json(char *out, size_t cap, const char *in, size_t length) {
    static const char hex[]="0123456789abcdef"; size_t n=0;
    for (size_t i=0;i<length;i++) {
        unsigned char c=(unsigned char)in[i]; size_t need=c<32?6:c=='"'||c=='\\'?2:1;
        if (n>=cap || need>=cap-n) { if (cap) out[0]=0; return -1; }
        if (c<32) { out[n++]='\\';out[n++]='u';out[n++]='0';out[n++]='0';out[n++]=hex[c>>4];out[n++]=hex[c&15]; }
        else { if (need==2) out[n++]='\\'; out[n++]=(char)c; }
    }
    if (!cap) return -1;
    out[n]=0;return (int)n;
}
#define JCAP_KEY 64
#define JCAP_IV 32
#define JCAP_DATA 1024
#define JCAP_ORIGIN 256
#define JCAP_RECORD_RESERVE 12000
#if (2 * (3 * JCAP_DATA + JCAP_KEY + JCAP_IV) + 6 * JCAP_ORIGIN + 1024) > JCAP_RECORD_RESERVE
#error "Java record serializer reserve must cover all bounded fields"
#endif
struct JCapRec {
    char algo[56], op[16]; int tid; long long ts_ns;
    int nkey, niv, nin, nout, naad;
    int key_total, iv_total, in_total, out_total, aad_total;
    int origin_hook_id, origin_truncated, input_known, input_present;
    struct AdhJcaEvidence chain;
    char origin[JCAP_ORIGIN];
    int algo_len, op_len, origin_len, algo_truncated, op_truncated, algo_invalid, op_invalid, origin_invalid;
    unsigned char key[JCAP_KEY], iv[JCAP_IV], in[JCAP_DATA], out[JCAP_DATA], aad[JCAP_DATA];
};
_Static_assert(sizeof(struct JCapRec)<=4096,"bounded rich JCA record exceeds 4KiB budget");
#ifdef ADH_HAVE_LSPLANT
typedef struct AdhJavaCapturePermit JavaReportPermit;
static int java_report_permit_valid(const JavaReportPermit *p) {
    return adh_java_crypto_permit_valid(p);
}
#else
typedef struct { struct CapturePermit native; int bootstrap; } JavaReportPermit;
static int java_report_permit_valid(const JavaReportPermit *p) {
    if (!p) return 0;
    if (p->bootstrap) return __atomic_load_n(&g_native_capture_generation,__ATOMIC_ACQUIRE)==0 && adh_controller_epoch_active(0);
    return capture_permit_valid(&p->native);
}
#endif
#ifdef ADH_AGENT_LOCAL_RUNTIME
// Compiled opt-in only; lazily mmap-allocated on first capture/event write so idle
// injected processes pay zero static 5MiB .bss footprint. No producer malloc or JSON.
struct LocalEvent {
    unsigned long long seq;
    int kind;
    union { struct CapRec native; struct JCapRec java; } record;
};
struct LocalEventsArena {
    struct LocalEvent slots[ADH_BULK_EVENTS_CAPACITY];
    /* Scratch is protected by the same TRY lock. An expiry during target reads
     * discards scratch, never overwrites a retained historical slot. */
    struct CapRec native_pending;
};
_Static_assert(sizeof(((struct LocalEventsArena *)0)->slots)<=5*1024*1024,"retained journal exceeds 5MiB budget");
static struct LocalEventsArena *g_events_arena;
static pthread_mutex_t g_events_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_events_write, g_events_count;
static unsigned long long g_events_seq, g_events_busy, g_events_overwritten, g_events_published;
static int g_events_exhausted;
static struct LocalEventsArena *events_arena_ensure_locked(void) {
    struct LocalEventsArena *arena = __atomic_load_n(&g_events_arena, __ATOMIC_RELAXED);
    if (arena) return arena;
    void *mem = mmap(NULL, sizeof(struct LocalEventsArena), PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) return NULL;
    arena = (struct LocalEventsArena *)mem;
    __atomic_store_n(&g_events_arena, arena, __ATOMIC_RELEASE);
    return arena;
}
static void events_arena_preallocate(void) {
    if (__atomic_load_n(&g_events_arena, __ATOMIC_ACQUIRE)) return;
    pthread_mutex_lock(&g_events_lock);
    (void)events_arena_ensure_locked();
    pthread_mutex_unlock(&g_events_lock);
}
size_t adh_capture_events_allocated_bytes(void) {
    return __atomic_load_n(&g_events_arena, __ATOMIC_ACQUIRE) ? sizeof(struct LocalEventsArena) : 0;
}
static unsigned long long events_next_seq(void) {
    // Lock-free atomic allocation also covers a producer rejected by trylock.
    // Saturation poisons the channel rather than wrapping a cursor to zero.
    unsigned long long old=__atomic_load_n(&g_events_seq,__ATOMIC_RELAXED);
    for (;;) {
        if (old == ULLONG_MAX) { __atomic_store_n(&g_events_exhausted,1,__ATOMIC_RELAXED); return 0; }
        if (__atomic_compare_exchange_n(&g_events_seq,&old,old+1,1,__ATOMIC_RELAXED,__ATOMIC_RELAXED)) return old+1;
    }
}
static void events_publish(void) {
    g_events_write=(g_events_write+1)%ADH_BULK_EVENTS_CAPACITY;
    g_events_published++;
    if (g_events_count < ADH_BULK_EVENTS_CAPACITY) g_events_count++;
    else g_events_overwritten++;
    pthread_mutex_unlock(&g_events_lock);
}
static void events_native(const char *func, const unsigned char *in, int inl,
                          const unsigned char *key, int nkey, const unsigned char *iv, int niv,
                          unsigned long long conn, const char *path, long long ts,
                          const struct CapturePermit *permit) {
    if (!capture_permit_valid(permit)) return;
    if (pthread_mutex_trylock(&g_events_lock)) {
        if (capture_permit_valid(permit) && events_next_seq()) __atomic_add_fetch(&g_events_busy,1,__ATOMIC_RELAXED);
        return;
    }
    if (!capture_permit_valid(permit)) { pthread_mutex_unlock(&g_events_lock); return; }
    struct LocalEventsArena *arena = events_arena_ensure_locked();
    if (!arena) { pthread_mutex_unlock(&g_events_lock); return; }
    struct CapRec *r=&arena->native_pending;
    r->func_len=adh_capture_text_copy(r->func,sizeof(r->func),func,0,&r->func_truncated,&r->func_invalid);
    r->inl=inl; r->n=inl<CAP_BYTES?inl:CAP_BYTES; r->tid=(int)gettid(); r->ts_ns=ts; r->conn=conn;
    r->path_len=adh_capture_text_copy(r->path,sizeof(r->path),path,0,&r->path_truncated,&r->path_invalid);
    r->nkey=key&&nkey>0?(nkey<CAP_KEY?nkey:CAP_KEY):0;
    r->niv=iv&&niv>0?(niv<CAP_IV?niv:CAP_IV):0;
    if (r->nkey) memcpy(r->key,key,(size_t)r->nkey);
    if (r->niv) memcpy(r->iv,iv,(size_t)r->niv);
    // Target-thread-safe copy: process_vm_readv/self-mem only, never a process signal-handler swap.
    // An unreadable target buffer fails this capture event cleanly instead of faulting the target.
    ssize_t copied=adh_mem_read_safe(r->data,(size_t)r->n,(unsigned long long)(uintptr_t)in);
    if (copied <= 0) { pthread_mutex_unlock(&g_events_lock); return; }
    r->n=(int)copied;
    if (!capture_permit_valid(permit)) { pthread_mutex_unlock(&g_events_lock); return; }
    unsigned long long seq=events_next_seq();
    if (!seq) { pthread_mutex_unlock(&g_events_lock); return; }
    struct LocalEvent *event=&arena->slots[g_events_write]; event->seq=seq; event->kind=0;
    memcpy(&event->record.native,r,offsetof(struct CapRec,data)+(size_t)r->n);
    events_publish();
}
static void events_java(const struct JCapRec *r, const JavaReportPermit *permit) {
    if (!java_report_permit_valid(permit)) return;
    if (pthread_mutex_trylock(&g_events_lock)) {
        if (java_report_permit_valid(permit) && events_next_seq()) __atomic_add_fetch(&g_events_busy,1,__ATOMIC_RELAXED);
        return;
    }
    if (!java_report_permit_valid(permit)) { pthread_mutex_unlock(&g_events_lock); return; }
    struct LocalEventsArena *arena = events_arena_ensure_locked();
    if (!arena) { pthread_mutex_unlock(&g_events_lock); return; }
    // Retained seq is allocated INSIDE the publication lock after rechecking permit.
    unsigned long long seq=events_next_seq();
    if (!seq) { pthread_mutex_unlock(&g_events_lock); return; }
    struct LocalEvent *event=&arena->slots[g_events_write]; event->seq=seq; event->kind=1;
    memcpy(&event->record.java,r,sizeof(*r));
    events_publish();
}
#endif
static void capture_keyed(const char *func, const unsigned char *in, int inl,
                          const unsigned char *key, int nkey, const unsigned char *iv, int niv,
                          unsigned long long conn, const char *path, const struct CapturePermit *permit) {
    if (!capture_permit_valid(permit) || inl <= 0 || !in) return;
    // Runs on the target's own crypto/TLS thread — must NEVER block or sleep here (any
    // injected latency is an ANR risk and a timing-based anti-debug surface). Count every
    // attempt atomically, then TRY the lock without waiting: if a sender batch or another
    // producer holds it, account a drop and return immediately instead of stalling the target.
    events_native(func,in,inl,key,nkey,iv,niv,conn,path,now_ns(),permit);
}

// Keyless form — every pre-existing caller (digest/TLS/file/sys wrappers, push_text) keeps using it.
static void capture(const char *func, const unsigned char *in, int inl) {
    capture_keyed(func, in, inl, NULL, 0, NULL, 0, 0, NULL, NULL);
}
// TLS records carry the SSL* so the host can concatenate one connection's plaintext.
// The pointer is the same value Conscrypt passes into SSL_read / SSL_write (socket and
// SSLEngine direct paths both end there). It is not a stable id across process restart.
static void capture_conn(const char *func, const unsigned char *in, int inl, const void *ssl, const struct CapturePermit *permit) {
    capture_keyed(func, in, inl, NULL, 0, NULL, 0, (unsigned long long)(uintptr_t)ssl, NULL, permit);
}

static void (*g_reporter_binder)(void);
void adh_capture_set_reporter_binder(void (*binder)(void)) {
    __atomic_store_n(&g_reporter_binder, binder, __ATOMIC_RELEASE);
}
void adh_capture_try_bind_reporter(void) {
    void (*fn)(void) = __atomic_load_n(&g_reporter_binder, __ATOMIC_ACQUIRE);
    if (fn) fn();
}

void adh_capture_push_text(const char *func, const char *text) {
    if (!func || !text) return;
    capture(func, (const unsigned char *)text, (int)strlen(text));
}

void adh_capture_push_blob(const char *func, const char *path, const unsigned char *data, int len) {
    if (!func || !data || len <= 0) return;
    capture_keyed(func, data, len, NULL, 0, NULL, 0, 0, path, NULL);
}
// Append hex without one snprintf per byte. TLS records are up to 16 KiB, so the old
// per-byte snprintf loop dominated drain time and kept the producer-visible lock/window hot.
static size_t emit_hex(char *out, size_t len, size_t cap, const unsigned char *data, int n) {
    static const char h[] = "0123456789abcdef";
    for (int b = 0; b < n && len + 2 <= cap; b++) {
        out[len++] = h[(data[b] >> 4) & 15];
        out[len++] = h[data[b] & 15];
    }
    return len;
}
// Emit one record as a JSON object into (out,len,cap); returns new len. Underflow-safe
// (cap>len?cap-len:0 guards snprintf's would-be-length return that the old loops mishandled).
static size_t emit_caprec(char *out, size_t len, size_t cap, const struct CapRec *r, int first) {
    char funcj[sizeof(r->func)*6+1]; adh_capture_text_json(funcj,sizeof(funcj),r->func,(size_t)r->func_len);
    len += snprintf(out + len, cap > len ? cap - len : 0,
        "%s{\"func\":\"%s\",\"inl\":%d,\"tid\":%d,\"tsNs\":%lld,\"hex\":\"", first ? "" : ",", funcj, r->inl, r->tid, r->ts_ns);
    len = emit_hex(out, len, cap, r->data, r->n);
    len += snprintf(out + len, cap > len ? cap - len : 0, "\"");
    // key/iv are optional and only present for symmetric records whose key was seen at init.
    if (r->nkey > 0) {
        len += snprintf(out + len, cap > len ? cap - len : 0, ",\"key\":\"");
        len = emit_hex(out, len, cap, r->key, r->nkey);
        len += snprintf(out + len, cap > len ? cap - len : 0, "\"");
    }
    if (r->niv > 0) {
        len += snprintf(out + len, cap > len ? cap - len : 0, ",\"iv\":\"");
        len = emit_hex(out, len, cap, r->iv, r->niv);
        len += snprintf(out + len, cap > len ? cap - len : 0, "\"");
    }
    if (r->conn)
        len += snprintf(out + len, cap > len ? cap - len : 0, ",\"conn\":\"0x%llx\"", r->conn);
    if (r->path_len) {
        char esc[sizeof(r->path)*6+1];
        adh_capture_text_json(esc,sizeof(esc),r->path,(size_t)r->path_len);
        len += snprintf(out + len, cap > len ? cap - len : 0, ",\"path\":\"%s\"", esc);
    }
    len += snprintf(out+len,cap>len?cap-len:0,",\"funcTruncated\":%s,\"pathTruncated\":%s,\"funcEncodingInvalid\":%s,\"pathEncodingInvalid\":%s}",
        r->func_truncated?"true":"false",r->path_truncated?"true":"false",r->func_invalid?"true":"false",r->path_invalid?"true":"false");
    return len;
}
static size_t emit_jcaprec(char *out, size_t len, size_t cap, const struct JCapRec *r, int first) {
    char algoj[sizeof(r->algo)*6+1], opj[sizeof(r->op)*6+1], originj[JCAP_ORIGIN * 6 + 1];
    adh_capture_text_json(algoj,sizeof(algoj),r->algo,(size_t)r->algo_len);
    adh_capture_text_json(opj,sizeof(opj),r->op,(size_t)r->op_len);
    adh_capture_text_json(originj,sizeof(originj),r->origin,(size_t)r->origin_len);
    len += snprintf(out + len, cap > len ? cap - len : 0,
        "%s{\"recordSchema\":\"%s\",\"algo\":\"%s\",\"op\":\"%s\",\"tid\":%d,\"tsNs\":%lld", first ? "" : ",", r->chain.flow_id ? "java-rich/4" : "java-rich/2", algoj, opj, r->tid, r->ts_ns);
    if (r->input_known) len += snprintf(out + len, cap > len ? cap - len : 0,
        ",\"inputBytesPresent\":%s,\"inputScope\":\"%s\"", r->input_present ? "true" : "false", r->chain.flow_id ? "jca-update-chain-before-call" : "call-argument-snapshot-after-return");
    len += snprintf(out+len,cap>len?cap-len:0,",\"algoTruncated\":%s,\"opTruncated\":%s,\"algoEncodingInvalid\":%s,\"opEncodingInvalid\":%s,\"javaTargetEncodingInvalid\":%s",
        r->algo_truncated?"true":"false",r->op_truncated?"true":"false",r->algo_invalid?"true":"false",r->op_invalid?"true":"false",r->origin_invalid?"true":"false");
    if(r->chain.flow_id)len+=snprintf(out+len,cap>len?cap-len:0,
        ",\"cryptoObjectId\":\"%llu\",\"cryptoFlowId\":\"%llu\",\"inputTotalBytes\":\"%llu\",\"inputUpdateCount\":%d,\"inputComplete\":%s,\"inputTruncated\":%s,\"inputGap\":%s",
        (unsigned long long)r->chain.object_id,(unsigned long long)r->chain.flow_id,(unsigned long long)r->chain.total,r->chain.updates,
        r->chain.flags&2?"true":"false",r->chain.flags&4||r->chain.total>(uint64_t)r->nin?"true":"false",r->chain.flags&8?"true":"false");
    if(r->chain.flow_id)len+=snprintf(out+len,cap>len?cap-len:0,
        ",\"cryptoFamily\":\"%s\",\"outputTotalBytes\":\"%llu\",\"outputComplete\":%s,\"outputTruncated\":%s,\"outputGap\":%s,\"aadTotalBytes\":\"%llu\",\"aadUpdateCount\":%d,\"aadComplete\":%s,\"aadTruncated\":%s,\"aadGap\":%s,\"initializationObserved\":%s,\"keyBytesPresent\":%s,\"ivBytesPresent\":%s",
        r->chain.family==1?"digest":r->chain.family==2?"mac":"cipher",(unsigned long long)r->chain.output_total,
        r->chain.flags&16?"true":"false",r->chain.flags&32||r->chain.output_total>(uint64_t)r->nout?"true":"false",r->chain.flags&64?"true":"false",
        (unsigned long long)r->chain.aad_total,r->chain.aad_updates,r->chain.flags&128?"true":"false",r->chain.flags&256||r->chain.aad_total>(uint64_t)r->naad?"true":"false",r->chain.flags&512?"true":"false",
        r->chain.flags&1024?"true":"false",r->chain.key_present?"true":"false",r->chain.iv_present?"true":"false");
    if (r->origin_len || r->origin_truncated) len += snprintf(out + len, cap > len ? cap - len : 0,
        ",\"javaTarget\":\"%s\",\"javaHookId\":%d,\"javaTargetTruncated\":%s", originj, r->origin_hook_id, r->origin_truncated ? "true" : "false");
    len += snprintf(out + len, cap > len ? cap - len : 0, ",\"key\":\"");
    len = emit_hex(out, len, cap, r->key, r->nkey);
    len += snprintf(out + len, cap > len ? cap - len : 0, "\",\"iv\":\"");
    len = emit_hex(out, len, cap, r->iv, r->niv);
    len += snprintf(out + len, cap > len ? cap - len : 0, "\",\"in\":\"");
    len = emit_hex(out, len, cap, r->in, r->nin);
    len += snprintf(out + len, cap > len ? cap - len : 0, "\",\"out\":\"");
    len = emit_hex(out, len, cap, r->out, r->nout);
    len += snprintf(out + len, cap > len ? cap - len : 0, "\",\"inl\":%d,\"outl\":%d,\"keyl\":%d,\"ivl\":%d", r->in_total, r->out_total, r->key_total, r->iv_total);
    if(r->chain.flow_id&&r->chain.family==3){len+=snprintf(out+len,cap>len?cap-len:0,",\"aad\":\"");len=emit_hex(out,len,cap,r->aad,r->naad);len+=snprintf(out+len,cap>len?cap-len:0,"\",\"aadl\":%d",r->aad_total);}
    len+=snprintf(out+len,cap>len?cap-len:0,"}");
    return len;
}
#ifdef ADH_AGENT_LOCAL_RUNTIME
struct EventsSnapshot {
    unsigned long long head, busy, overwritten,oldest;
    int count,more;
    struct LocalEvent events[ADH_LOCAL_EVENTS_MAX_PAGE];
};
static void events_error(int fd, const char *id, const char *error) {
    char ij[128], out[384]; json_escape(id,ij,sizeof(ij));
    snprintf(out,sizeof(out),"{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"events_read\",\"ok\":false,\"error\":\"%s\"}",ij,error);
    send_line(fd,out);
}
static int events_u64(const char *s, unsigned long long *out) {
    if (!s || !*s || (s[0]=='0' && s[1])) return 0;
    unsigned long long n=0;
    for (const char *p=s; *p; p++) {
        if (*p<'0'||*p>'9'||n>(ULLONG_MAX-(unsigned)(*p-'0'))/10) return 0;
        n=n*10+(unsigned)(*p-'0');
    }
    *out=n; return 1;
}
static int events_append(char *out, size_t cap, size_t *len, const char *format, ...) {
    if (*len>=cap) return 0;
    va_list args; va_start(args,format); int n=vsnprintf(out+*len,cap-*len,format,args); va_end(args);
    if (n<0 || (size_t)n>=cap-*len) return 0;
    *len+=(size_t)n; return 1;
}
static void events_read_window(int fd, const char *id, const char *after_seq, int limit,
                              int window,size_t budget,const char *stream_id) {
    unsigned long long after;
    if (!events_u64(after_seq,&after) || limit<1 || limit>ADH_LOCAL_EVENTS_MAX_PAGE) { events_error(fd,id,"INVALID_REQUEST"); return; }
    struct EventsSnapshot *s=malloc(sizeof(*s));
    if (!s) { events_error(fd,id,"OOM"); return; }
    if (pthread_mutex_trylock(&g_events_lock)) { free(s); events_error(fd,id,"BUSY"); return; }
    struct LocalEventsArena *arena = __atomic_load_n(&g_events_arena, __ATOMIC_RELAXED);
    int retained = arena ? (g_events_count<window?g_events_count:window) : 0;
    int oldest=(g_events_write-retained+ADH_BULK_EVENTS_CAPACITY)%ADH_BULK_EVENTS_CAPACITY;
    s->oldest=retained?arena->slots[oldest].seq:0;s->count=0;int eligible=0;size_t reserved=4096;
    for(int i=0;i<retained;i++) {
        const struct LocalEvent*r=&arena->slots[(oldest+i)%ADH_BULK_EVENTS_CAPACITY];if(r->seq<=after)continue;eligible++;
        size_t need=r->kind?JCAP_RECORD_RESERVE:((size_t)r->record.native.n*2+4096);
        if(s->count>=limit||need>budget-reserved)continue;
        /* Once a page is full it cannot skip a large record and publish later
         * seqs. The retained prefix defines the exact next cursor. */
        if(s->count!=eligible-1)continue;
        memcpy(&s->events[s->count++],r,sizeof(*r));reserved+=need;
    }
    s->more=s->count<eligible;
    s->overwritten=g_events_published>(unsigned)window?g_events_published-(unsigned)window:0;
    s->busy=__atomic_load_n(&g_events_busy,__ATOMIC_RELAXED);
    s->head=__atomic_load_n(&g_events_seq,__ATOMIC_RELAXED);
    int exhausted=__atomic_load_n(&g_events_exhausted,__ATOMIC_RELAXED);
    pthread_mutex_unlock(&g_events_lock);
    if (exhausted || after>s->head) { free(s); events_error(fd,id,exhausted?"SEQUENCE_EXHAUSTED":"FUTURE_CURSOR"); return; }
    int first=0,take=s->count,more=s->more;
    if(more&&!take){free(s);events_error(fd,id,"RESPONSE_OVERFLOW");return;}
    unsigned long long next=more?s->events[first+take-1].seq:s->head;
    // Eight worst-case native hex payloads fit comfortably below 768KiB. Keep
    // per-record reserve checks BEFORE the legacy serializer (no partial JSON).
    size_t cap=budget, len=0;
    char *out=malloc(cap), ij[128]; json_escape(id,ij,sizeof(ij));
    if (!out) { free(s); events_error(fd,id,"OOM"); return; }
    int ok=events_append(out,cap,&len,"{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"events_read\",\"ok\":true,\"schema\":\"adh.events/1\",\"afterSeq\":\"%llu\",\"nextSeq\":\"%llu\",\"headSeq\":\"%llu\",\"oldestSeq\":\"%llu\",\"records\":[",ij,after,next,s->head,s->oldest);
    for (int i=0;i<take&&ok;i++) {
        struct LocalEvent *r=&s->events[first+i];
        ok=events_append(out,cap,&len,"%s{\"seq\":\"%llu\",\"kind\":\"%s\",\"payload\":",i?",":"",r->seq,r->kind?"java":"native");
        size_t reserve=r->kind?JCAP_RECORD_RESERVE:((size_t)r->record.native.n*2+4096);
        if (!ok || len>=cap || cap-len<reserve) { ok=0; break; }
        len=r->kind?emit_jcaprec(out,len,cap,&r->record.java,1):emit_caprec(out,len,cap,&r->record.native,1);
        if (len>=cap) { ok=0; break; }
        ok=events_append(out,cap,&len,"}");
    }
    if (ok) ok=events_append(out,cap,&len,"],\"gaps\":[");
    unsigned long long cursor=after; int gaps=0;
    for (int i=0;i<take&&ok;i++) {
        unsigned long long seq=s->events[first+i].seq;
        if (seq>cursor+1) ok=events_append(out,cap,&len,"%s{\"fromSeq\":\"%llu\",\"toSeq\":\"%llu\",\"reason\":\"not-retained\"}",gaps++?",":"",cursor+1,seq-1);
        cursor=seq;
    }
    if (ok && cursor<next) ok=events_append(out,cap,&len,"%s{\"fromSeq\":\"%llu\",\"toSeq\":\"%llu\",\"reason\":\"not-retained\"}",gaps++?",":"",cursor+1,next);
    if (ok) ok=events_append(out,cap,&len,"],\"more\":%s,\"dropped\":{\"busy\":\"%llu\",\"overwritten\":\"%llu\"}",more?"true":"false",s->busy,s->overwritten);
    if(ok&&stream_id)ok=events_append(out,cap,&len,",\"streamId\":\"%s\",\"capacity\":%d",stream_id,window);
    if(ok)ok=events_append(out,cap,&len,"}");
    if (!ok) events_error(fd,id,"RESPONSE_OVERFLOW"); else send_line(fd,out);
    free(out); free(s);
}
void adh_cmd_events_read(int fd,const char *id,const char *after,int limit) {
    events_read_window(fd,id,after,limit,ADH_LOCAL_EVENTS_CAPACITY,786432,NULL);
}
void adh_cmd_bulk_events_read(int fd,const char *id,const char *after,int limit,const char *stream) {
    events_read_window(fd,id,after,limit,ADH_BULK_EVENTS_CAPACITY,65536,stream);
}
#endif
// Generic GOT recon: scan every readable non-exec .so region for pointers matching the given
// resolved symbol addresses, report per-module hit counts (candidate hook sites). Shared by the
// crypto and file probes — they differ only in which symbols/libs they resolve. `opname` labels
// the reply. (Replaces two ~95%-identical copies.)
#define GOT_PROBE_MAXFN 8
static void got_probe(int fd, const char *id, const char *opname, const char *names[], void *addrs[], int NF) {
    char idj[64]; json_escape(id, idj, sizeof(idj));
    struct Mod { char name[128]; int cnt[GOT_PROBE_MAXFN]; };
    struct Mod mods[96]; int nmods = 0;
    FILE *m = fopen("/proc/self/maps", "r");
    char line[512];
    while (m && fgets(line, sizeof(line), m)) {
        char sa[32], ea[32], perms[8], off[32], dev[16], path[400] = "";
        unsigned long long inode = 0;
        int nf = sscanf(line, "%31[0-9a-f]-%31[0-9a-f] %7s %31s %15s %llu %399[^\n]", sa, ea, perms, off, dev, &inode, path);
        if (nf < 6 || perms[0] != 'r' || strstr(perms, "x")) continue;
        char *pp = path; while (*pp == ' ') pp++;
        if (!strstr(pp, ".so")) continue;
        const char *base = strrchr(pp, '/'); base = base ? base + 1 : pp;
        unsigned long long s = strtoull(sa, NULL, 16), e = strtoull(ea, NULL, 16);
        if (e <= s || e - s > (64u << 20)) continue;
        int hit[GOT_PROBE_MAXFN] = {0}, any = 0;
        for (unsigned long long a = s; a + 8 <= e; a += 8) {
            void *v = *(void **)a;
            for (int i = 0; i < NF; i++) if (addrs[i] && v == addrs[i]) { hit[i]++; any = 1; }
        }
        if (!any) continue;
        int mi = -1;
        for (int k = 0; k < nmods; k++) if (strcmp(mods[k].name, base) == 0) { mi = k; break; }
        if (mi < 0 && nmods < 96) { mi = nmods++; strncpy(mods[mi].name, base, sizeof(mods[mi].name) - 1); mods[mi].name[sizeof(mods[mi].name)-1]=0; for (int i=0;i<NF;i++) mods[mi].cnt[i]=0; }
        if (mi >= 0) for (int i = 0; i < NF; i++) mods[mi].cnt[i] += hit[i];
    }
    if (m) fclose(m);

    size_t cap = 1 << 14, len = 0; char *out = malloc(cap); if (!out) { send_oom(fd, idj, opname); return; }
    len += snprintf(out + len, cap - len, "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"%s\",\"ok\":true,\"fns\":{", idj, opname);
    // 0x-prefixed like every other address the agent reports (the bare form made the device-side
    // probe check in verify_v87 read a resolved symbol as "not an address").
    for (int i = 0; i < NF; i++) len += snprintf(out + len, cap - len, "%s\"%s\":\"0x%llx\"", i?",":"", names[i], (unsigned long long)addrs[i]);
    len += snprintf(out + len, cap - len, "},\"modules\":[");
    for (int k = 0; k < nmods; k++) {
        len += snprintf(out + len, cap - len, "%s{\"name\":\"%s\"", k?",":"", mods[k].name);
        for (int i = 0; i < NF; i++) if (mods[k].cnt[i]) len += snprintf(out + len, cap - len, ",\"%s\":%d", names[i], mods[k].cnt[i]);
        len += snprintf(out + len, cap - len, "}");
    }
    snprintf(out + len, cap - len, "]}\n");
    send_line(fd, out);
    free(out);
    LOGI("%s: %d modules with GOT refs", opname, nmods);
}

// ---- network TLS-plaintext capture (SSL_read/SSL_write in the JCE provider library) ----
typedef int (*SSL_rw_t)(void *, void *, int);
static SSL_rw_t g_orig_ssl_write = NULL, g_orig_ssl_read = NULL;
extern int adh_capture_got_replace_prepared(const char *,const char *,void *,void *);
static int capture_tls_original(SSL_rw_t *slot,void *value) {
    if(!value) return 0;
    SSL_rw_t expected=NULL;
    return __atomic_compare_exchange_n(slot,&expected,(SSL_rw_t)value,0,__ATOMIC_RELEASE,__ATOMIC_ACQUIRE) || expected==(SSL_rw_t)value;
}
static int capture_tls_named(const char *module,const char *symbol,void *wrapper,SSL_rw_t *original) {
    void *slot=NULL,*value=NULL;
    if (adh_got_unique_slot(module,symbol,&slot,&value)!=1 || !value || value==wrapper) return -1;
    // These resident wrappers can be entered after restore by a paused thread.
    // Do not retarget a published wrapper to a different libssl ABI on restart.
    if(!capture_tls_original(original,value)) return -1;
    return adh_capture_got_replace_prepared(module,symbol,wrapper,value);
}

// HTTP/2 connection frames that carry no request or response: SETTINGS, PING, GOAWAY,
// WINDOW_UPDATE, PRIORITY, RST_STREAM. A record is skipped only when every byte is one or
// more of these frames. HEADERS, DATA, the client preface, and anything that does not
// parse as a whole frame still get captured.
static int tls_control_only(const unsigned char *p, int n) {
    int off = 0;
    if (n < 9) return 0;
    if (n >= 24 && memcmp(p, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24) == 0) return 0;
    while (off + 9 <= n) {
        int len = ((int)p[off] << 16) | ((int)p[off + 1] << 8) | (int)p[off + 2];
        int type = p[off + 3];
        if (len < 0 || len > 16384 || off + 9 + len > n) return 0;
        if (type != 0x2 && type != 0x3 && type != 0x4 && type != 0x6 && type != 0x7 && type != 0x8) return 0;
        off += 9 + len;
    }
    return off == n;
}
static int my_SSL_write(void *ssl, void *buf, int num) {
    struct CapturePermit permit=capture_permit_snapshot();
    SSL_rw_t original=__atomic_load_n(&g_orig_ssl_write,__ATOMIC_ACQUIRE);
    int ret = original(ssl, buf, num);
    int saved_errno = errno;
    if (capture_permit_valid(&permit) && ret > 0 && buf) {
        unsigned char bytes[CAP_BYTES];
        // Non-faulting target-thread copy; unreadable input skips this TLS capture record cleanly.
        ssize_t n=adh_mem_read_safe(bytes,(size_t)(ret<CAP_BYTES?ret:CAP_BYTES),(uintptr_t)buf);
        if (n>0 && !tls_control_only(bytes,(int)n)) capture_conn("SSL_write",bytes,(int)n,ssl,&permit);
    }
    errno=saved_errno;
    return ret;
}
static int my_SSL_read(void *ssl, void *buf, int num) {
    struct CapturePermit permit=capture_permit_snapshot();
    SSL_rw_t original=__atomic_load_n(&g_orig_ssl_read,__ATOMIC_ACQUIRE);
    int ret = original(ssl, buf, num);
    int saved_errno = errno;
    if (capture_permit_valid(&permit) && ret > 0 && buf) {
        unsigned char bytes[CAP_BYTES];
        ssize_t n=adh_mem_read_safe(bytes,(size_t)(ret<CAP_BYTES?ret:CAP_BYTES),(uintptr_t)buf);
        if (n>0 && !tls_control_only(bytes,(int)n)) capture_conn("SSL_read",bytes,(int)n,ssl,&permit);
    }
    errno=saved_errno;
    return ret;
}

// ---- file I/O capture (open/openat/read/write/close via a caller module's GOT) ----
// Which module's GOT actually holds these libc pointers for Java FileInputStream/
// FileOutputStream varies by ART/API level (libopenjdk.so on modern Android) — use
// adh_cmd_file_probe to discover it empirically rather than hardcoding a guess.
typedef int (*open_t)(const char *, int, mode_t);
typedef int (*openat_t)(int, const char *, int, mode_t);
typedef ssize_t (*rw_t)(int, void *, size_t);
static open_t g_orig_open = NULL;
static openat_t g_orig_openat = NULL;
static rw_t g_orig_read = NULL;
static rw_t g_orig_fwrite_sys = NULL;

// arm64 ABI always passes a 3rd arg in a register even when the call site omits it
// (open()/openat() only read it when O_CREAT/O_TMPFILE is set) — always read+forward it.
static size_t capture_safe_path(char *out, size_t size, const char *path) {
    size_t n = 0;
    if (!size) return 0;
    out[0] = 0;
    if (!path) return 0;
    // Read bounded chunks (page-clamped so a string ending at a mapping edge never asks one
    // process_vm_readv/pread call to cross into an unreadable next page), stopping at NUL or the
    // first unreadable byte. This runs on arbitrary target threads inside open/access/stat hooks
    // and uses the non-faulting route only: no per-byte reads and no SIGSEGV/SIGBUS handler swap.
    long pagesz = sysconf(_SC_PAGESIZE);
    if (pagesz <= 0) pagesz = 4096;
    unsigned long long base = (unsigned long long)(uintptr_t)path;
    while (n + 1 < size) {
        if (base > ~0ull - (unsigned long long)n) break;
        unsigned long long cur = base + (unsigned long long)n;
        size_t want = size - 1 - n;
        size_t page_left = (size_t)((unsigned long long)pagesz - (cur % (unsigned long long)pagesz));
        if (want > page_left) want = page_left;
        if (want > 128) want = 128;
        char chunk[129];
        ssize_t got = adh_mem_read_safe(chunk, want, cur);
        if (got <= 0) break;
        for (ssize_t i = 0; i < got && n + 1 < size; i++) {
            if (!chunk[i]) { out[n] = 0; return n; }
            out[n++] = chunk[i];
        }
        if ((size_t)got < want) break;
    }
    out[n] = 0;
    return n;
}
static void io_path(int fd, const char *fallback, char *out, size_t n) {
    char link[32];
    ssize_t got = -1;
    if (n) out[0] = 0;
    if (fd >= 0) {
        snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
        got = readlink(link, out, n - 1);
    }
    if (got > 0) { out[got] = 0; return; }
    if (fallback) capture_safe_path(out,n,fallback);
    else if (fd >= 0) snprintf(out, n, "fd %d", fd);
}
static void capture_io(const char *func, int fd, const char *fallback, const unsigned char *bytes, int n, const struct CapturePermit *permit) {
    // Four-byte lookahead lets the final record crop at a full UTF-8 boundary
    // and report truncation, rather than first splitting a character here.
    char path[244];
    if (!capture_permit_valid(permit) || n <= 0 || !bytes) return;
    io_path(fd, fallback, path, sizeof(path));
    if (strncmp(path, "socket:", 7) == 0) return;
    capture_keyed(func, bytes, n, NULL, 0, NULL, 0, 0, path, permit);
}
static int my_open(const char *pathname, int flags, ...) {
    struct CapturePermit permit=capture_permit_snapshot();
    open_t original=__atomic_load_n(&g_orig_open,__ATOMIC_ACQUIRE);
    va_list ap; va_start(ap, flags); mode_t mode = (mode_t)va_arg(ap, int); va_end(ap);
    int fd = original(pathname, flags, mode);
    int saved_errno=errno;
    if (capture_permit_valid(&permit) && fd >= 0 && pathname) { char path[244]; size_t n=capture_safe_path(path,sizeof(path),pathname); capture_io("open",fd,path,(const unsigned char *)path,(int)n,&permit); }
    errno=saved_errno;
    return fd;
}
static int my_openat(int dirfd, const char *pathname, int flags, ...) {
    struct CapturePermit permit=capture_permit_snapshot();
    openat_t original=__atomic_load_n(&g_orig_openat,__ATOMIC_ACQUIRE);
    va_list ap; va_start(ap, flags); mode_t mode = (mode_t)va_arg(ap, int); va_end(ap);
    int fd = original(dirfd, pathname, flags, mode);
    int saved_errno=errno;
    if (capture_permit_valid(&permit) && fd >= 0 && pathname) { char path[244]; size_t n=capture_safe_path(path,sizeof(path),pathname); capture_io("openat",fd,path,(const unsigned char *)path,(int)n,&permit); }
    errno=saved_errno;
    return fd;
}
static ssize_t my_read(int fd, void *buf, size_t count) {
    struct CapturePermit permit=capture_permit_snapshot();
    rw_t original=__atomic_load_n(&g_orig_read,__ATOMIC_ACQUIRE);
    ssize_t ret = original(fd, buf, count);
    int saved_errno=errno;
    if (ret > 0) capture_io("read", fd, NULL, (const unsigned char *)buf, (int)ret, &permit);
    errno=saved_errno;
    return ret;
}
static ssize_t my_write(int fd, const void *buf, size_t count) {
    struct CapturePermit permit=capture_permit_snapshot();
    rw_t original=__atomic_load_n(&g_orig_fwrite_sys,__ATOMIC_ACQUIRE);
    ssize_t ret=original(fd,(void *)buf,count);
    int saved_errno=errno;
    if (ret>0) capture_io("write",fd,NULL,(const unsigned char *)buf,(int)(ret>CAP_BYTES?CAP_BYTES:ret),&permit);
    errno=saved_errno;
    return ret;
}

// libopenjdk.so imports open/openat/read/write/close (confirmed via dynsym), but Android
// libcore's IoBridge/Posix native layer (the actual path behind java.io.FileInputStream/
// FileOutputStream) issues raw syscall(2) directly instead of calling those named symbols
// — verified empirically (named hooks install cleanly but capture nothing) and statically
// (libopenjdk.so also imports "syscall"). Hook syscall() itself and decode the syscall
// number/args to catch what the named-symbol hooks above structurally cannot.
typedef long (*syscall_t)(long, long, long, long, long, long, long);
static syscall_t g_orig_syscall = NULL;
#ifndef __NR_openat
#define __NR_openat 56
#endif
#ifndef __NR_close
#define __NR_close 57
#endif
#ifndef __NR_read
#define __NR_read 63
#endif
#ifndef __NR_write
#define __NR_write 64
#endif

static long my_syscall(long number, ...) {
    struct CapturePermit permit=capture_permit_snapshot();
    syscall_t original=__atomic_load_n(&g_orig_syscall,__ATOMIC_ACQUIRE);
    va_list ap; va_start(ap, number);
    long a1 = va_arg(ap, long), a2 = va_arg(ap, long), a3 = va_arg(ap, long);
    long a4 = va_arg(ap, long), a5 = va_arg(ap, long), a6 = va_arg(ap, long);
    va_end(ap);
    long ret = original(number, a1, a2, a3, a4, a5, a6);
    int saved_errno=errno;
    if (!capture_permit_valid(&permit)) {errno=saved_errno;return ret;}
    if (number == __NR_openat) {
        const char *path = (const char *)a2;
        if (ret >= 0 && path) { char safe[244]; size_t n=capture_safe_path(safe,sizeof(safe),path); capture_io("openat",(int)ret,safe,(const unsigned char *)safe,(int)n,&permit); }
    } else if (number == __NR_write) {
        if (ret > 0) capture_io("write", (int)a1, NULL, (const unsigned char *)a2, (int)(ret>CAP_BYTES?CAP_BYTES:ret), &permit);
    } else if (number == __NR_read && ret > 0) {
        capture_io("read", (int)a1, NULL, (const unsigned char *)a2, (int)(ret>CAP_BYTES?CAP_BYTES:ret), &permit);
    }
    errno=saved_errno;
    return ret;
}

// The module that actually backs java.io.FileInputStream/FileOutputStream on this device
// is libjavacore.so (libcore's Linux.cpp JNI layer), NOT libopenjdk.so — confirmed via
// readelf --dyn-syms on the pulled libjavacore.so: it imports plain open/close (already
// hooked above, and "open" captures the real path when hooked here), but for read/write it
// imports bionic's FORTIFY_SOURCE-wrapped __read_chk(fd,buf,count,buflen) and
// __write_chk(fd,buf,count,buflen) (a differently-versioned symbol, LIBC_N vs read_chk's
// LIBC) instead of plain read()/write() — confirmed live: __read_chk captures real bytes,
// while plain write/writev (also imported, presumably for some other internal use) never
// fire for FileOutputStream.write().
typedef ssize_t (*read_chk_t)(int, void *, size_t, size_t);
typedef ssize_t (*write_chk_t)(int, const void *, size_t, size_t);
static read_chk_t g_orig_read_chk = NULL;
static write_chk_t g_orig_write_chk = NULL;

static ssize_t my_read_chk(int fd, void *buf, size_t count, size_t buflen) {
    struct CapturePermit permit=capture_permit_snapshot();
    read_chk_t original=__atomic_load_n(&g_orig_read_chk,__ATOMIC_ACQUIRE);
    ssize_t ret = original(fd, buf, count, buflen);
    int saved_errno=errno;
    if (ret > 0) capture_io("read", fd, NULL, (const unsigned char *)buf, (int)ret, &permit);
    errno=saved_errno;
    return ret;
}
static ssize_t my_write_chk(int fd, const void *buf, size_t count, size_t buflen) {
    struct CapturePermit permit=capture_permit_snapshot();
    write_chk_t original=__atomic_load_n(&g_orig_write_chk,__ATOMIC_ACQUIRE);
    ssize_t ret=original(fd,buf,count,buflen);
    int saved_errno=errno;
    if (ret>0) capture_io("write",fd,NULL,(const unsigned char *)buf,(int)(ret>CAP_BYTES?CAP_BYTES:ret),&permit);
    errno=saved_errno;
    return ret;
}

// Recon: for open/openat/read/write/close (libc.so), report which loaded modules'
// GOT holds each pointer (candidate hook sites) — same recon shape as the crypto side,
// which the persistent capture path no longer needs (it scans all modules itself).
// Recon: which modules' GOT holds the libc file-I/O pointers (candidate file hook sites).
void adh_cmd_file_probe(int fd, const char *id) {
    const char *names[] = { "open", "openat", "read", "write", "close" };
    void *addrs[5];
    for (int i = 0; i < 5; i++) addrs[i] = adh_resolve_sym("libc.so", names[i]);
    got_probe(fd, id, "file_probe", names, addrs, 5);
}

// Correlation flow used to live here as a one-shot op (flow_watch). The agent no longer
// knows any target class or a "run()" trigger contract: the persistent capture set
// (capture_start) hooks EVP_CipherUpdate and SSL_write in every module that holds them, and
// the caller triggers the workload through java_call. The daemon joins the two streams by
// tid+ts (daemon/src/flow.ts).

// ---- Java-layer rich capture: an interposing JCE provider (installed by the target/self-test
//      app) reports every Cipher/Mac/MessageDigest op here with algorithm+op+key+iv+input+output.
//      Bound at capture_start via RegisterNatives to the reporter class adhd names (target-agnostic;
//      no sandbox-specific JNI symbol). ----------------------------------------------------------
static int copy_jba(JNIEnv *env, jbyteArray a, unsigned char *dst, int cap, int *total) {
    if (total) *total = 0;
    if (!a) return 0;
    jsize n = (*env)->GetArrayLength(env, a);
    if (n <= 0) return 0;
    if (total) *total = (int)n;
    if (n > cap) n = cap;
    (*env)->GetByteArrayRegion(env, a, 0, n, (jbyte *)dst);
    return (int)n;
}

// nReport implementation. Registered onto the target's reporter class at capture_start
// (adh_capture_register_reporter) — no hardcoded JNI symbol ties the agent to any package.
static void report_java_capture(
        JNIEnv *env, jstring jalgo, jstring jop, jbyteArray jkey, jbyteArray jiv,
        jbyteArray jin, jbyteArray jout, const char *origin, int hook_id, int metadata_known, int origin_truncated, const struct AdhJcaEvidence *chain,jbyteArray jaad) {
#ifdef ADH_HAVE_LSPLANT
    // Self-reporting providers and in-flight Java callbacks obey the same stop gate.
    if (!adh_java_crypto_running()) return;
    JavaReportPermit permit = adh_java_crypto_permit_snapshot();
    if (!java_report_permit_valid(&permit)) return;
#else
    int bootstrap = __atomic_load_n(&g_native_capture_generation, __ATOMIC_ACQUIRE) == 0 && adh_controller_epoch_active(0);
    JavaReportPermit permit = { .native = bootstrap ? (struct CapturePermit){0, 0, 0} : capture_permit_snapshot(), .bootstrap = bootstrap };
    if (!java_report_permit_valid(&permit)) return;
#endif
    // Build the bounded Java record off-lock: the JNI string/array copies can take far longer
    // than the queue append, and this callback runs on the target's crypto thread.
    struct JCapRec rec;
    memset(&rec, 0, sizeof(rec));
    if(chain)rec.chain=*chain;
    rec.input_known = metadata_known;
    rec.input_present = jin != NULL;
    rec.origin_hook_id = hook_id > 0 ? hook_id : 0;
    int origin_cut;
    rec.origin_len=adh_capture_text_copy(rec.origin,sizeof(rec.origin),origin,1,&origin_cut,&rec.origin_invalid);
    rec.origin_truncated=origin_truncated||origin_cut;
    const char *a = jalgo ? (*env)->GetStringUTFChars(env, jalgo, NULL) : NULL;
    const char *o = jop ? (*env)->GetStringUTFChars(env, jop, NULL) : NULL;
    rec.algo_len=adh_capture_text_copy(rec.algo,sizeof(rec.algo),a,1,&rec.algo_truncated,&rec.algo_invalid);
    rec.op_len=adh_capture_text_copy(rec.op,sizeof(rec.op),o,1,&rec.op_truncated,&rec.op_invalid);
    if (a) (*env)->ReleaseStringUTFChars(env, jalgo, a);
    if (o) (*env)->ReleaseStringUTFChars(env, jop, o);
    rec.tid = (int)gettid();
    rec.ts_ns = now_ns();
    rec.nkey = copy_jba(env, jkey, rec.key, JCAP_KEY, &rec.key_total);
    rec.niv  = copy_jba(env, jiv, rec.iv, JCAP_IV, &rec.iv_total);
    rec.nin  = copy_jba(env, jin, rec.in, JCAP_DATA, &rec.in_total);
    rec.nout = copy_jba(env, jout, rec.out, JCAP_DATA, &rec.out_total);
    rec.naad=copy_jba(env,jaad,rec.aad,JCAP_DATA,&rec.aad_total);
    if(chain) {
        rec.in_total=chain->total>2147483647?2147483647:(int)chain->total;
        rec.out_total=chain->output_total>2147483647?2147483647:(int)chain->output_total;
        rec.aad_total=chain->aad_total>2147483647?2147483647:(int)chain->aad_total;
        rec.key_total=chain->key_total;rec.iv_total=chain->iv_total;
    }
#ifdef ADH_AGENT_LOCAL_RUNTIME
    events_java(&rec, &permit);
#endif
}

static void adh_nreport_impl(JNIEnv *env, jclass cls, jstring algo, jstring op,
                              jbyteArray key, jbyteArray iv, jbyteArray in, jbyteArray out) {
    (void)cls;
    report_java_capture(env, algo, op, key, iv, in, out, NULL, 0, 0, 0, NULL, NULL);
}
void adh_capture_java_origin(JNIEnv *env, jstring algo, jstring op, jbyteArray key, jbyteArray iv,
                             jbyteArray in, jbyteArray out, const char *target, int hook_id, int target_truncated) {
    report_java_capture(env, algo, op, key, iv, in, out, target, hook_id, 1, target_truncated, NULL, NULL);
}

void adh_capture_java_chain(JNIEnv *env,jstring algo,jstring op,jbyteArray key,jbyteArray iv,jbyteArray in,jbyteArray out,jbyteArray aad,
    const char *target,int hook_id,int target_truncated,const struct AdhJcaEvidence *evidence) {
    report_java_capture(env,algo,op,key,iv,in,out,target,hook_id,1,target_truncated,evidence,aad);
}

// Register adh_nreport_impl as the target reporter class's `nReport`. Called at capture_start
// with the class name adhd supplies (target-agnostic). Returns 1 on success, 0 if the class is
// absent or registration fails (fail-loud: reported in the capture_start reply, not silent).
int adh_capture_register_reporter(JNIEnv *env, const char *reportClass) {
    if (!reportClass || !reportClass[0]) return 0;
    jclass rc = adh_jni_load_app_class(env, reportClass);
    if (!rc) return 0;
    JNINativeMethod m = { (char *)"nReport", (char *)"(Ljava/lang/String;Ljava/lang/String;[B[B[B[B)V", (void *)adh_nreport_impl };
    int r = (*env)->RegisterNatives(env, rc, &m, 1);
    if (adh_jni_exception_check(env)) adh_jni_exception_clear(env);
    return (r == 0) ? 1 : 0;
}

// ---- anti-analysis / system-info hooks (module V) — defined here (above capture_start)
//      so the persistent capture path can install them. GOT-hook the target's own
//      detection / system-query calls and stream each event into the unified capture() ring.
//      Observe-only: record the call, then forward it. Classification (debug / root / prop)
//      happens on the host from the text below — a path substring check in here used to
//      mis-label ordinary paths and nothing ever read the result.
//      The line is tab-separated key=value. path / name / value are last and may contain
//      spaces; tabs and newlines inside them are flattened so the host can split on tabs.
//      lr is the caller's return address, read BEFORE the original call (that call clobbers LR).
//      TRACEME neutralization has no control surface. ----
static void scrub_field(char *s) {
    for (; s && *s; s++) if (*s == '\t' || *s == '\n' || *s == '\r') *s = ' ';
}
static void cap_text(const char *func, const char *line, const struct CapturePermit *permit) {
    if (!capture_permit_valid(permit) || !func || !line || !line[0]) return;
    capture_keyed(func, (const unsigned char *)line, (int)strlen(line), NULL, 0, NULL, 0, 0, NULL, permit);
}

typedef long (*ptrace_t)(int, void *, void *, void *);
static ptrace_t g_orig_ptrace = NULL;
static long my_ptrace(int req, void *pid, void *addr, void *data) {
    struct CapturePermit permit=capture_permit_snapshot();
    ptrace_t original=__atomic_load_n(&g_orig_ptrace,__ATOMIC_ACQUIRE);
    unsigned long long lr = (unsigned long long)(uintptr_t)__builtin_return_address(0);
    long ret = original(req, pid, addr, data);
    if (!capture_permit_valid(&permit)) return ret;
    char d[160];
    snprintf(d, sizeof(d), "request=%d\tpid=%lld\tret=%ld\tlr=0x%llx%s",
             req, (long long)(intptr_t)pid, ret, lr, req == 0 ? "\tnote=PTRACE_TRACEME" : "");
    cap_text("ptrace", d, &permit);
    return ret;
}
typedef int (*access_t)(const char *, int);
static access_t g_orig_access = NULL;
static int my_access(const char *p, int m) {
    struct CapturePermit permit=capture_permit_snapshot();
    access_t original=__atomic_load_n(&g_orig_access,__ATOMIC_ACQUIRE);
    unsigned long long lr = (unsigned long long)(uintptr_t)__builtin_return_address(0);
    int ret = original(p, m);
    int saved_errno=errno;
    if (capture_permit_valid(&permit) && p) {
        char path[192];
        capture_safe_path(path,sizeof(path),p);
        scrub_field(path);
        char d[280];
        snprintf(d, sizeof(d), "mode=%d\tret=%d\tlr=0x%llx\tpath=%s", m, ret, lr, path);
        cap_text("access", d, &permit);
    }
    errno=saved_errno;
    return ret;
}
typedef int (*faccessat_t)(int, const char *, int, int);
static faccessat_t g_orig_faccessat = NULL;
static int my_faccessat(int dirfd, const char *p, int mode, int flags) {
    struct CapturePermit permit=capture_permit_snapshot();
    faccessat_t original=__atomic_load_n(&g_orig_faccessat,__ATOMIC_ACQUIRE);
    unsigned long long lr = (unsigned long long)(uintptr_t)__builtin_return_address(0);
    int ret = original(dirfd, p, mode, flags);
    int saved_errno=errno;
    if (capture_permit_valid(&permit) && p) {
        char path[192];
        capture_safe_path(path,sizeof(path),p);
        scrub_field(path);
        char d[320];
        snprintf(d, sizeof(d), "dirfd=%d\tmode=%d\tflags=%d\tret=%d\tlr=0x%llx\tpath=%s",
                 dirfd, mode, flags, ret, lr, path);
        cap_text("faccessat", d, &permit);
    }
    errno=saved_errno;
    return ret;
}
typedef int (*prop_t)(const char *, char *);
static prop_t g_orig_prop = NULL;
static int my_prop(const char *name, char *value) {
    struct CapturePermit permit=capture_permit_snapshot();
    prop_t original=__atomic_load_n(&g_orig_prop,__ATOMIC_ACQUIRE);
    unsigned long long lr = (unsigned long long)(uintptr_t)__builtin_return_address(0);
    int ret = original(name, value);
    if (!capture_permit_valid(&permit)) return ret;
    char nb[96], vb[96], d[280];
    snprintf(nb, sizeof(nb), "%s", name ? name : "");
    snprintf(vb, sizeof(vb), "%s", (ret > 0 && value) ? value : "");
    scrub_field(nb);
    scrub_field(vb);
    snprintf(d, sizeof(d), "ret=%d\tlr=0x%llx\tname=%s\tvalue=%s", ret, lr, nb, vb);
    cap_text("sysprop", d, &permit);
    return ret;
}
// __system_property_read_callback delivers the name and value to a callback, synchronously,
// before it returns. The hop lives on this stack frame for that call only.
typedef void (*prop_cb_t)(void *, const char *, const char *, uint32_t);
typedef void (*prop_read_t)(const void *, prop_cb_t, void *);
static prop_read_t g_orig_prop_read = NULL;
struct PropHop { prop_cb_t cb; void *cookie; unsigned long long lr; struct CapturePermit permit; };
static void my_prop_read_cb(void *cookie, const char *name, const char *value, uint32_t serial) {
    struct PropHop *hop = (struct PropHop *)cookie;
    if (!capture_permit_valid(&hop->permit)) {
        if (hop->cb) hop->cb(hop->cookie, name, value, serial);
        return;
    }
    char nb[96], vb[96], d[280];
    snprintf(nb, sizeof(nb), "%s", name ? name : "");
    snprintf(vb, sizeof(vb), "%s", value ? value : "");
    scrub_field(nb);
    scrub_field(vb);
    snprintf(d, sizeof(d), "lr=0x%llx\tname=%s\tvalue=%s", hop->lr, nb, vb);
    cap_text("propread", d, &hop->permit);
    if (hop->cb) hop->cb(hop->cookie, name, value, serial);
}
static void my_prop_read(const void *pi, prop_cb_t cb, void *cookie) {
    struct CapturePermit permit=capture_permit_snapshot();
    prop_read_t original=__atomic_load_n(&g_orig_prop_read,__ATOMIC_ACQUIRE);
    if (!capture_permit_valid(&permit)) { original(pi, cb, cookie); return; }
    unsigned long long lr = (unsigned long long)(uintptr_t)__builtin_return_address(0);
    struct PropHop hop;
    hop.cb = cb;
    hop.cookie = cookie;
    hop.lr = lr;
    hop.permit = permit;
    original(pi, my_prop_read_cb, &hop);
}

// Persistent-hook target modules (from adhd's capture_start params) — remembered so
// capture_stop restores the exact GOT it patched. Empty = that category not installed.
static char g_file_mod[64] = "";
// sysModule is a comma-separated list. Eight is the cap a single capture_start will patch;
// more than that is reported as sysTruncated instead of being silently hooked halfway.
#define SYS_MOD_MAX 8
static char g_sys_mods[SYS_MOD_MAX][64];
static int g_sys_nmods = 0;

static void sys_restore(void) {
    adh_capture_got_restore((void *)my_ptrace);
    adh_capture_got_restore((void *)my_access);
    adh_capture_got_restore((void *)my_faccessat);
    adh_capture_got_restore((void *)my_prop);
    adh_capture_got_restore((void *)my_prop_read);
    g_sys_nmods = 0;
}

static int sys_mods_parse(const char *spec, int *truncated) {
    int extra = 0;
    g_sys_nmods = 0;
    if (truncated) *truncated = 0;
    if (!spec) return 0;
    const char *p = spec;
    while (*p) {
        while (*p == ',' || *p == ' ' || *p == '\t') p++;
        if (!*p) break;
        const char *start = p;
        while (*p && *p != ',') p++;
        int n = (int)(p - start);
        while (n > 0 && (start[n - 1] == ' ' || start[n - 1] == '\t')) n--;
        if (n <= 0) continue;
        if (g_sys_nmods >= SYS_MOD_MAX || n > 63) { extra++; if (g_sys_nmods >= SYS_MOD_MAX) continue; }
        if (n > 63) n = 63;
        memcpy(g_sys_mods[g_sys_nmods], start, (size_t)n);
        g_sys_mods[g_sys_nmods][n] = 0;
        g_sys_nmods++;
    }
    if (truncated) *truncated = extra > 0;
    return g_sys_nmods;
}

static int sys_sum(int acc, int n) {
    if (n > 0) return acc + n;
    return acc;
}
// crypto/TLS caller module whose GOT holds the EVP/SSL pointers. Empty = scan ALL file-backed
// modules (default): catches the JCE provider's Conscrypt AND non-Conscrypt BoringSSL callers
// (cronet's bundled copy, renamed/statically-linked libs). adhd may pass a specific module.
static char g_crypto_mod[64] = "";

// ---- continuous capture: install persistent TLS/system/file hooks, drain accumulated records
//      periodically from adhd (mirrors the ios-decrypt-helper log-store model: hooks
//      stay installed and events stream to the panel, instead of one-shot triggers) ----
static int g_capture_on = 0;

// Policy writes are command-thread-only. Observation callbacks never mutate this catalog.
static uint32_t g_method_selected = ADH_CM_ALL;
static uint32_t g_method_revision = 1;
static uint32_t g_method_effective = 0;
static int g_method_results[ADH_CM_COUNT];
static int g_method_results_initialized = 0;
static void capture_method_results_reset(void) {
    for (int i = 0; i < ADH_CM_COUNT; i++) g_method_results[i] = -2;
    g_method_results_initialized = 1;
}
static int capture_method_wanted(int index) { return !!(g_method_effective & (UINT32_C(1) << index)); }


// Per-package hook policy, delivered by the Zygisk companion (see injector/zygisk/jni/main.cpp's
// `policy` verb) and applied here. ALL ON is the default and reproduces the behaviour before the
// policy existed, so an absent policy changes nothing.
//
// Unchecked means the hooks are NOT INSTALLED, never "installed then filtered": the point is a
// smaller footprint inside the target (a hooked app can notice — measured 2026-10-11, a target
// killed itself with SIGSEGV while our GOT hooks were live).
struct CaptureFamilyFlags { int digest, hmac, symmetric, asymmetric, tls, aead, system; };
// Crypto defaults ON; system detection defaults OFF (Manager opt-in).
static struct CaptureFamilyFlags g_families = { 1, 1, 1, 1, 1, 1, 0 };

void adh_capture_set_families(int digest, int hmac, int symmetric, int asymmetric, int tls, int aead, int system) {
    if ((!!digest != g_families.digest || !!hmac != g_families.hmac || !!symmetric != g_families.symmetric ||
         !!asymmetric != g_families.asymmetric || !!tls != g_families.tls || !!aead != g_families.aead ||
         !!system != g_families.system) && g_method_revision < UINT32_MAX) g_method_revision++;
    g_families.digest = digest ? 1 : 0;
    g_families.hmac = hmac ? 1 : 0;
    g_families.symmetric = symmetric ? 1 : 0;
    g_families.asymmetric = asymmetric ? 1 : 0;
    g_families.tls = tls ? 1 : 0;
    g_families.aead = aead ? 1 : 0;
    g_families.system = system ? 1 : 0;
#ifdef ADH_HAVE_LSPLANT
    adh_java_crypto_set_families((digest ? ADH_CF_DIGEST : 0) | (hmac ? ADH_CF_HMAC : 0) |
        (symmetric ? ADH_CF_SYMMETRIC : 0) | (asymmetric ? ADH_CF_ASYMMETRIC : 0) |
        (tls ? ADH_CF_TLS : 0) | (aead ? ADH_CF_AEAD : 0) | (system ? ADH_CF_SYSTEM : 0));
#endif
}

void adh_capture_get_families(int *digest, int *hmac, int *symmetric, int *asymmetric, int *tls, int *aead, int *system) {
    if (digest) *digest = g_families.digest;
    if (hmac) *hmac = g_families.hmac;
    if (symmetric) *symmetric = g_families.symmetric;
    if (asymmetric) *asymmetric = g_families.asymmetric;
    if (tls) *tls = g_families.tls;
    if (aead) *aead = g_families.aead;
    if (system) *system = g_families.system;
}


static void *capture_method_wrapper(int i) {
    static void *const wrappers[ADH_CM_COUNT] = {
        [ADH_CM_SSL_WRITE] = (void *)my_SSL_write,
        [ADH_CM_SSL_READ] = (void *)my_SSL_read,
        [ADH_CM_OPEN] = (void *)my_open,
        [ADH_CM_OPENAT] = (void *)my_openat,
        [ADH_CM_READ] = (void *)my_read,
        [ADH_CM_WRITE] = (void *)my_write,
        [ADH_CM_SYSCALL] = (void *)my_syscall,
        [ADH_CM_READ_CHK] = (void *)my_read_chk,
        [ADH_CM_WRITE_CHK] = (void *)my_write_chk,
        [ADH_CM_PTRACE] = (void *)my_ptrace,
        [ADH_CM_ACCESS] = (void *)my_access,
        [ADH_CM_FACCESSAT] = (void *)my_faccessat,
        [ADH_CM_PROP_GET] = (void *)my_prop,
        [ADH_CM_PROP_READ] = (void *)my_prop_read,
    };
    return i >= 0 && i < ADH_CM_COUNT ? wrappers[i] : NULL;
}

static uint32_t capture_family_bits(void) {
    return (g_families.digest ? ADH_CF_DIGEST : 0) | (g_families.hmac ? ADH_CF_HMAC : 0) |
        (g_families.symmetric ? ADH_CF_SYMMETRIC : 0) | (g_families.asymmetric ? ADH_CF_ASYMMETRIC : 0) |
        (g_families.tls ? ADH_CF_TLS : 0) | (g_families.aead ? ADH_CF_AEAD : 0) |
        (g_families.system ? ADH_CF_SYSTEM : 0) | ADH_CF_FILE;
}

void adh_capture_switch_state(struct AdhCaptureSwitchState *out) {
    struct CapturePermit permit=capture_permit_snapshot();
    *out=(struct AdhCaptureSwitchState){g_capture_on, capture_permit_valid(&permit), 0, 0};
    for(int i=0;i<ADH_CM_COUNT;i++) {
        struct AdhCaptureSlotState slots;adh_capture_got_state(capture_method_wrapper(i),&slots);
        unsigned families=adh_capture_methods[i].families;
        if(slots.unreadable||slots.changed)out->uncertain_families|=families;
        if(out->authorized&&slots.owned&&!slots.unreadable&&!slots.changed)out->active_families|=families;
    }
}

void adh_cmd_capture_methods(int fd, const char *id, const char *request) {
    char action[16] = "", catalog[32] = "", revision[16] = "", selection[ADH_CM_COUNT + 2] = "";
    const char *error = NULL;
    if (!adh_capture_string_field(request, "action", action, sizeof(action))) error = "INVALID_REQUEST";
    else if (!strcmp(action, "set")) {
        uint32_t bits = 0;
        if (!adh_capture_string_field(request, "catalog", catalog, sizeof(catalog)) ||
            !adh_capture_string_field(request, "revision", revision, sizeof(revision)) ||
            !adh_capture_string_field(request, "selection", selection, sizeof(selection))) error = "INVALID_REQUEST";
        else error = adh_capture_method_validate(catalog, revision, selection, g_method_revision, g_capture_on, &bits);
        if (!error && bits != g_method_selected) { g_method_selected = bits; g_method_revision++; capture_method_results_reset(); }
    } else if (strcmp(action, "status")) error = "INVALID_ACTION";
    if (!g_method_results_initialized) capture_method_results_reset();
    struct CapturePermit permit=capture_permit_snapshot();
    int authorized=capture_permit_valid(&permit);
    uint32_t effective = adh_capture_method_effective(g_method_selected, capture_family_bits());
    char idj[128]; json_escape(id, idj, sizeof(idj));
    char out[16384];
    int n = snprintf(out, sizeof(out), "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"capture_methods\",\"ok\":%s,\"error\":%s%s%s,\"catalog\":\"%s\",\"revision\":\"%u\",\"on\":%s,\"authorized\":%s,\"installationEvidence\":\"live-slot-read\",\"methods\":[",
        idj, error ? "false" : "true", error ? "\"" : "", error ? error : "null", error ? "\"" : "",
        ADH_CAPTURE_CATALOG, g_method_revision, g_capture_on ? "true" : "false", authorized ? "true" : "false");
    for (int i = 0; i < ADH_CM_COUNT && n > 0 && (size_t)n < sizeof(out); i++) {
        const struct AdhCaptureMethod *m = &adh_capture_methods[i];
        struct AdhCaptureSlotState ownership; adh_capture_got_state(capture_method_wrapper(i), &ownership);
        int result = g_method_results[i];
        const char *state = ownership.unreadable ? "ownership-unknown" : ownership.changed ? "ownership-lost" :
            ownership.owned ? (authorized ? "installed" : "inactive-retained") : (g_capture_on && result > 0) ? "not-owned" : result == -2 ? "not-armed" : result == -4 ? "no-module" : result == -1 ? "disabled" :
            result == -3 ? "install-error" : result == 0 ? "not-found" : "installed-at-last-attempt";
        int w = snprintf(out+n, sizeof(out)-(size_t)n, "%s{\"id\":\"native.%s\",\"symbol\":\"%s\",\"families\":%u,\"requested\":%s,\"effective\":%s,\"dependency\":%s,\"state\":\"%s\",\"active\":%s,\"lastAttemptSlots\":%d,\"ownedSlots\":%u,\"changedSlots\":%u,\"unreadableSlots\":%u,\"restoreConflicts\":%u,\"restoreFailures\":%u,\"capacityFailures\":%u,\"requires\":[",
            i ? "," : "", m->symbol, m->symbol, m->families,
            (g_method_selected & (UINT32_C(1)<<i)) ? "true" : "false", (effective & (UINT32_C(1)<<i)) ? "true" : "false",
            ((effective & ~g_method_selected) & (UINT32_C(1)<<i)) ? "true" : "false", state,
            authorized && ownership.owned && !ownership.unreadable && !ownership.changed ? "true" : "false",
            result > 0 ? result : 0, ownership.owned, ownership.changed, ownership.unreadable, ownership.restoreConflicts, ownership.restoreFailures, ownership.capacityFailures);
        if (w < 0 || (size_t)w >= sizeof(out)-(size_t)n) { n = -1; break; } n += w;
        int first = 1;
        for (int j = 0; j < ADH_CM_COUNT; j++) if (m->dependencies & (UINT32_C(1)<<j)) {
            w = snprintf(out+n, sizeof(out)-(size_t)n, "%s\"native.%s\"", first ? "" : ",", adh_capture_methods[j].symbol);
            if (w < 0 || (size_t)w >= sizeof(out)-(size_t)n) { n = -1; break; } n += w; first = 0;
        }
        if (n < 0) break;
        w = snprintf(out+n, sizeof(out)-(size_t)n, "]}");
        if (w < 0 || (size_t)w >= sizeof(out)-(size_t)n) { n = -1; break; } n += w;
    }
    if (n < 0 || (size_t)n + 4 >= sizeof(out)) {
        snprintf(out, sizeof(out), "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"capture_methods\",\"ok\":false,\"error\":\"CATALOG_OVERFLOW\"}", idj);
    } else snprintf(out+n, sizeof(out)-(size_t)n, "]}\n");
    send_line(fd, out);
}

static void copy_jstring(JNIEnv *env, jstring value, char *buf, size_t cap) {
    buf[0] = 0;
    if (!env || !value || cap == 0) return;
    const char *chars = (*env)->GetStringUTFChars(env, value, NULL);
    if (!chars) return;
    snprintf(buf, cap, "%s", chars);
    (*env)->ReleaseStringUTFChars(env, value, chars);
}

void adh_capture_java(JNIEnv *env, jstring algo, jstring op, jbyteArray key, jbyteArray iv, jbyteArray in, jbyteArray out) {
    static int logged = 0;
    if (!__atomic_exchange_n(&logged, 1, __ATOMIC_RELAXED)) {
        char algo_buf[96];
        char op_buf[32];
        copy_jstring(env, algo, algo_buf, sizeof(algo_buf));
        copy_jstring(env, op, op_buf, sizeof(op_buf));
        LOGI("java crypto hit %s %s", algo_buf[0] ? algo_buf : "?", op_buf[0] ? op_buf : "?");
    }
    adh_nreport_impl(env, NULL, algo, op, key, iv, in, out);
}

static void skip_add(char *buf, size_t cap, const char *names) {
    if (strstr(buf, names)) return;
    size_t len = strlen(buf);
    snprintf(buf + len, cap > len ? cap - len : 0, "%s%s", len ? "," : "", names);
}

// There is deliberately NO self-arm here. The per-package policy decides WHICH FAMILIES get
// installed; WHO INSTALLS is still the caller, because the GOT patch target is a module name and
// the agent must not carry one (see the WS-B red line in tools/verify_v87_mcp_operability.sh: the
// name of the app-level JCE/TLS provider module must not appear anywhere under agent/src — it is a
// plain substring scan, so it would catch even a comment that spells it out). The only module we
// could name without a caller is "every file-backed module" — which the settings contract
// explicitly warns against as a default (it hooks framework crypto on the main thread during
// init). So the policy rides the companion → agent hop (adh_agent_set_policy) and is applied by
// whatever install comes next; with no host there is no install, which is the documented honest
// boundary, not an oversight.

static void capture_native_restore(int *results) {
    // Preserve the legacy stop reply shape; retired crypto slots are always zero.
    memset(results, 0, 15 * sizeof(*results));
    if (g_orig_ssl_write) results[1] = adh_capture_got_restore((void *)my_SSL_write);
    if (g_orig_ssl_read) results[2] = adh_capture_got_restore((void *)my_SSL_read);
    // Retry pending slot restoration even after a previous stop cleared its module label.
    adh_capture_got_restore((void *)my_open);
    adh_capture_got_restore((void *)my_openat);
    adh_capture_got_restore((void *)my_read);
    adh_capture_got_restore((void *)my_write);
    adh_capture_got_restore((void *)my_syscall);
    adh_capture_got_restore((void *)my_read_chk);
    adh_capture_got_restore((void *)my_write_chk);
    g_file_mod[0] = 0;
    // restore persistent system/detection hooks
    sys_restore();
}

static int tls_module_name_eq(const char *path, const char *wanted) {
    if (!path || !wanted || !wanted[0]) return 0;
    if (strchr(wanted, '/')) return strcmp(path, wanted) == 0;
    const char *bn = strrchr(path, '/');
    bn = bn ? bn + 1 : path;
    return strcmp(bn, wanted) == 0;
}

static int tls_module_is_provider(const char *module, void *sym_addr) {
    if (!module || !module[0] || !sym_addr) return 0;
    Dl_info dli;
    memset(&dli, 0, sizeof(dli));
    if (dladdr(sym_addr, &dli) && dli.dli_fname && dli.dli_fname[0]) {
        return tls_module_name_eq(dli.dli_fname, module);
    }
    return 0;
}

static int capture_tls_from_provider(const char *provider_mod, const char *symbol, void *wrapper, SSL_rw_t *orig_slot) {
    void *cands[8];
    int n = adh_resolve_sym_all(provider_mod, symbol, cands, 8);
    if (n <= 0) {
        void *fallback = adh_resolve_sym("libssl.so", symbol);
        if (fallback) { cands[0] = fallback; n = 1; }
    }
    for (int i = 0; i < n; i++) {
        if (!capture_tls_original(orig_slot, cands[i])) continue;
        int r = adh_capture_got_replace_excluding("", provider_mod, cands[i], wrapper);
        if (r > 0) return r;
    }
    return 0;
}

void adh_cmd_capture_start(int fd, const char *id, const char *cryptoModule, const char *fileModule, const char *sysModule) {
    char idj[64]; json_escape(id, idj, sizeof(idj));
    if(!adh_controller_install_permitted(adh_controller_current_epoch())) {
        char denied[256];snprintf(denied,sizeof(denied),"{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"capture_start\",\"ok\":false,\"error\":\"CONTROLLER_FENCED\"}",idj);send_line(fd,denied);return;
    }
    if(!adh_controller_resource_allowed("capture",NULL,adh_controller_current_epoch())) {
        char denied[256];snprintf(denied,sizeof(denied),"{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"capture_start\",\"ok\":false,\"error\":\"RESOURCE_OWNERSHIP\"}",idj);send_line(fd,denied);return;
    }
    capture_permit_set(adh_controller_current_epoch(),0);
#ifdef ADH_AGENT_LOCAL_RUNTIME
    events_arena_preallocate();
#endif
    if (g_capture_on) { int previous[17]; capture_native_restore(previous); }
    if (adh_capture_got_pending()) {
        char failed[256]; snprintf(failed, sizeof(failed), "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"capture_start\",\"ok\":false,\"error\":\"RESTORE_INCOMPLETE\",\"pendingSlots\":%u}", idj, adh_capture_got_pending());
        send_line(fd, failed); return;
    }
    capture_method_results_reset();
    g_method_effective = adh_capture_method_effective(g_method_selected, capture_family_bits());
    void *ow = adh_resolve_sym("libssl.so", "SSL_write");
    void *orr = adh_resolve_sym("libssl.so", "SSL_read");
    // Crypto collection is Java-only. Native capture is TLS, file and system only.
    strncpy(g_crypto_mod, (cryptoModule && cryptoModule[0]) ? cryptoModule : "", sizeof(g_crypto_mod)-1);
    g_crypto_mod[sizeof(g_crypto_mod)-1]=0;
    const int on_tls = g_families.tls, on_sys = g_families.system;
    char skipped[160] = "nativeCryptoRetired";
    if (!on_tls) skip_add(skipped, sizeof(skipped), "sslWrite,sslRead");
    if (!on_sys) skip_add(skipped, sizeof(skipped), "sys");
    // Deprecated wire counts remain -1 for older Host consumers; no crypto wrappers exist.
    const int re=-1, rd=-1, rh=-1, rs=-1, rci=-1, rcf=-1;
    const int rpks=-1, rpkv=-1, rpke=-1, rpkd=-1, rdsi=-1, rdvi=-1, rdsf=-1, rdvu=-1, rdvf=-1;
    // A named module often imports SSL_write from its own BoringSSL, not from system
    // libssl.so. Value-match only sees the system address, so the slot looks missing.
    // Name-match and call the pointer that was already in that slot.
    int rw = -1, rr = -1;
    int tls_from_provider = 0;
    if (on_tls && g_crypto_mod[0]) {
        // When the caller names the library that DEFINES/EXPORTS SSL_write/SSL_read (such as
        // "libssl.so"), patching its own internal GOT slot installs a hook that external TLS
        // caller modules never enter. Detect exporter modules and hook all caller GOT slots
        // importing those exported symbols instead of silently producing a 0-hit hook.
        void *mod_ow = adh_resolve_sym(g_crypto_mod, "SSL_write");
        void *mod_orr = adh_resolve_sym(g_crypto_mod, "SSL_read");
        int is_provider = tls_module_is_provider(g_crypto_mod, mod_ow) ||
                          tls_module_is_provider(g_crypto_mod, mod_orr);
        if (is_provider) {
            tls_from_provider = 1;
            rw = capture_method_wanted(ADH_CM_SSL_WRITE)
                ? capture_tls_from_provider(g_crypto_mod, "SSL_write", (void *)my_SSL_write, &g_orig_ssl_write) : -1;
            rr = capture_method_wanted(ADH_CM_SSL_READ)
                ? capture_tls_from_provider(g_crypto_mod, "SSL_read", (void *)my_SSL_read, &g_orig_ssl_read) : -1;
        } else {
            rw = capture_method_wanted(ADH_CM_SSL_WRITE) ? capture_tls_named(g_crypto_mod,"SSL_write",(void *)my_SSL_write,&g_orig_ssl_write) : -1;
            rr = capture_method_wanted(ADH_CM_SSL_READ) ? capture_tls_named(g_crypto_mod,"SSL_read",(void *)my_SSL_read,&g_orig_ssl_read) : -1;
        }
    } else {
        rw = (capture_method_wanted(ADH_CM_SSL_WRITE) && capture_tls_original(&g_orig_ssl_write,ow)) ? adh_capture_got_replace(g_crypto_mod, ow, (void *)my_SSL_write) : -1;
        rr = (capture_method_wanted(ADH_CM_SSL_READ) && capture_tls_original(&g_orig_ssl_read,orr)) ? adh_capture_got_replace(g_crypto_mod, orr, (void *)my_SSL_read) : -1;
    }
    // -- 文件: persistent file-I/O hooks in the module backing java.io (fileModule, from adhd;
    //    empty = skip so the agent never hardcodes a target module). Streams openat paths +
    //    read/write bytes into the same capture() ring (category=file on adhd). --
    int fo=-1, foa=-1, frd=-1, fwr=-1, fsc=-1, frc=-1, fwc=-1;
    if (fileModule && fileModule[0]) {
        strncpy(g_file_mod, fileModule, sizeof(g_file_mod)-1); g_file_mod[sizeof(g_file_mod)-1]=0;
        void *oo=adh_resolve_sym("libc.so","open"),   *ooa=adh_resolve_sym("libc.so","openat");
        void *ord=adh_resolve_sym("libc.so","read"),  *owr=adh_resolve_sym("libc.so","write");
        void *osc=adh_resolve_sym("libc.so","syscall");
        void *orc=adh_resolve_sym("libc.so","__read_chk"), *owv=adh_resolve_sym("libc.so","__write_chk");
        if (oo)  __atomic_store_n(&g_orig_open,(open_t)oo,__ATOMIC_RELEASE);    if (ooa) __atomic_store_n(&g_orig_openat,(openat_t)ooa,__ATOMIC_RELEASE);
        if (ord) __atomic_store_n(&g_orig_read,(rw_t)ord,__ATOMIC_RELEASE);     if (owr) __atomic_store_n(&g_orig_fwrite_sys,(rw_t)owr,__ATOMIC_RELEASE);
        if (osc) __atomic_store_n(&g_orig_syscall,(syscall_t)osc,__ATOMIC_RELEASE);
        if (orc) __atomic_store_n(&g_orig_read_chk,(read_chk_t)orc,__ATOMIC_RELEASE); if (owv) __atomic_store_n(&g_orig_write_chk,(write_chk_t)owv,__ATOMIC_RELEASE);
        fo  = (oo && capture_method_wanted(ADH_CM_OPEN))  ? adh_capture_got_replace(g_file_mod, oo,  (void *)my_open)     : -1;
        foa = (ooa && capture_method_wanted(ADH_CM_OPENAT)) ? adh_capture_got_replace(g_file_mod, ooa, (void *)my_openat)   : -1;
        frd = (ord && capture_method_wanted(ADH_CM_READ)) ? adh_capture_got_replace(g_file_mod, ord, (void *)my_read)     : -1;
        fwr = (owr && capture_method_wanted(ADH_CM_WRITE)) ? adh_capture_got_replace(g_file_mod, owr, (void *)my_write)    : -1;
        fsc = (osc && capture_method_wanted(ADH_CM_SYSCALL)) ? adh_capture_got_replace(g_file_mod, osc, (void *)my_syscall)  : -1;
        frc = (orc && capture_method_wanted(ADH_CM_READ_CHK)) ? adh_capture_got_replace(g_file_mod, orc, (void *)my_read_chk) : -1;
        fwc = (owv && capture_method_wanted(ADH_CM_WRITE_CHK)) ? adh_capture_got_replace(g_file_mod, owv, (void *)my_write_chk): -1;
    }
    // -- 系统: persistent detection/system-query hooks in each module named by sysModule
    //    (comma-separated, up to SYS_MOD_MAX). Observe-only. A repeat start restores the
    //    previous list first so a changed module list cannot leave a slot patched.
    //    Name-based install: these are exactly the calls a target may not have made yet, so
    //    the PLT slot can still be unbound and value-match finds nothing. --
    int sp=-1, sa=-1, sf=-1, sg=-1, sr=-1;
    int sys_truncated = 0;
    sys_restore();
    // Policy gate: Manager "系统检测" off → never patch, even if Host named a sysModule.
    const char *sys_mod_use = (on_sys && sysModule) ? sysModule : "";
    if (sys_mod_use[0]) {
        sys_mods_parse(sys_mod_use, &sys_truncated);
        void *op=adh_resolve_sym("libc.so","ptrace"), *oa=adh_resolve_sym("libc.so","access");
        void *ofa=adh_resolve_sym("libc.so","faccessat");
        void *og=adh_resolve_sym("libc.so","__system_property_get");
        void *ogr=adh_resolve_sym("libc.so","__system_property_read_callback");
        if (op) __atomic_store_n(&g_orig_ptrace,(ptrace_t)op,__ATOMIC_RELEASE);
        if (oa) __atomic_store_n(&g_orig_access,(access_t)oa,__ATOMIC_RELEASE);
        if (ofa) __atomic_store_n(&g_orig_faccessat,(faccessat_t)ofa,__ATOMIC_RELEASE);
        if (og) __atomic_store_n(&g_orig_prop,(prop_t)og,__ATOMIC_RELEASE);
        if (ogr) __atomic_store_n(&g_orig_prop_read,(prop_read_t)ogr,__ATOMIC_RELEASE);
        sp = op ? 0 : -1; sa = oa ? 0 : -1; sf = ofa ? 0 : -1; sg = og ? 0 : -1; sr = ogr ? 0 : -1;
        for (int i = 0; i < g_sys_nmods; i++) {
            const char *m = g_sys_mods[i];
            if (op && capture_method_wanted(ADH_CM_PTRACE)) sp = sys_sum(sp, adh_capture_got_replace_by_name(m, "ptrace", (void *)my_ptrace));
            if (oa && capture_method_wanted(ADH_CM_ACCESS)) sa = sys_sum(sa, adh_capture_got_replace_by_name(m, "access", (void *)my_access));
            if (ofa && capture_method_wanted(ADH_CM_FACCESSAT)) sf = sys_sum(sf, adh_capture_got_replace_by_name(m, "faccessat", (void *)my_faccessat));
            if (og && capture_method_wanted(ADH_CM_PROP_GET)) sg = sys_sum(sg, adh_capture_got_replace_by_name(m, "__system_property_get", (void *)my_prop));
            if (ogr && capture_method_wanted(ADH_CM_PROP_READ)) sr = sys_sum(sr, adh_capture_got_replace_by_name(m, "__system_property_read_callback", (void *)my_prop_read));
        }
    }
    g_method_results[ADH_CM_SSL_WRITE] = !capture_method_wanted(ADH_CM_SSL_WRITE) ? -1 : rw < 0 ? -3 : rw;
    g_method_results[ADH_CM_SSL_READ] = !capture_method_wanted(ADH_CM_SSL_READ) ? -1 : rr < 0 ? -3 : rr;
    g_method_results[ADH_CM_OPEN] = !capture_method_wanted(ADH_CM_OPEN) ? -1 : (!fileModule || !fileModule[0]) ? -4 : fo < 0 ? -3 : fo;
    g_method_results[ADH_CM_OPENAT] = !capture_method_wanted(ADH_CM_OPENAT) ? -1 : (!fileModule || !fileModule[0]) ? -4 : foa < 0 ? -3 : foa;
    g_method_results[ADH_CM_READ] = !capture_method_wanted(ADH_CM_READ) ? -1 : (!fileModule || !fileModule[0]) ? -4 : frd < 0 ? -3 : frd;
    g_method_results[ADH_CM_WRITE] = !capture_method_wanted(ADH_CM_WRITE) ? -1 : (!fileModule || !fileModule[0]) ? -4 : fwr < 0 ? -3 : fwr;
    g_method_results[ADH_CM_SYSCALL] = !capture_method_wanted(ADH_CM_SYSCALL) ? -1 : (!fileModule || !fileModule[0]) ? -4 : fsc < 0 ? -3 : fsc;
    g_method_results[ADH_CM_READ_CHK] = !capture_method_wanted(ADH_CM_READ_CHK) ? -1 : (!fileModule || !fileModule[0]) ? -4 : frc < 0 ? -3 : frc;
    g_method_results[ADH_CM_WRITE_CHK] = !capture_method_wanted(ADH_CM_WRITE_CHK) ? -1 : (!fileModule || !fileModule[0]) ? -4 : fwc < 0 ? -3 : fwc;
    g_method_results[ADH_CM_PTRACE] = !capture_method_wanted(ADH_CM_PTRACE) ? -1 : !g_sys_nmods ? -4 : sp < 0 ? -3 : sp;
    g_method_results[ADH_CM_ACCESS] = !capture_method_wanted(ADH_CM_ACCESS) ? -1 : !g_sys_nmods ? -4 : sa < 0 ? -3 : sa;
    g_method_results[ADH_CM_FACCESSAT] = !capture_method_wanted(ADH_CM_FACCESSAT) ? -1 : !g_sys_nmods ? -4 : sf < 0 ? -3 : sf;
    g_method_results[ADH_CM_PROP_GET] = !capture_method_wanted(ADH_CM_PROP_GET) ? -1 : !g_sys_nmods ? -4 : sg < 0 ? -3 : sg;
    g_method_results[ADH_CM_PROP_READ] = !capture_method_wanted(ADH_CM_PROP_READ) ? -1 : !g_sys_nmods ? -4 : sr < 0 ? -3 : sr;
    g_capture_on = 1;
    adh_controller_resource("capture","native",adh_controller_current_epoch());
    capture_permit_set(adh_controller_current_epoch(),1);
    char cmj[80], fmj[80], smj[640];
    json_escape(g_crypto_mod, cmj, sizeof(cmj));
    json_escape(fileModule ? fileModule : "", fmj, sizeof(fmj));
    json_escape(sys_mod_use, smj, sizeof(smj));
    char out[4096];
    snprintf(out, sizeof(out),
        "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"capture_start\",\"ok\":true,\"cryptoModule\":\"%s\",\"tlsResolvedFromProvider\":%s,\"evp\":%d,\"cipherInit\":%d,\"cipherCtxFree\":%d,\"digest\":%d,\"hmac\":%d,\"digestSign\":%d,\"sslWrite\":%d,\"sslRead\":%d,"
        "\"pkey\":{\"sign\":%d,\"verify\":%d,\"encrypt\":%d,\"decrypt\":%d},"
        "\"digestSignVerify\":{\"signInit\":%d,\"verifyInit\":%d,\"signFinal\":%d,\"verifyUpdate\":%d,\"verifyFinal\":%d},"
        "\"fileModule\":\"%s\",\"file\":{\"open\":%d,\"openat\":%d,\"read\":%d,\"write\":%d,\"syscall\":%d,\"readChk\":%d,\"writeChk\":%d},"
        "\"sysModule\":\"%s\",\"sysModules\":%d,\"sysTruncated\":%s,\"sys\":{\"ptrace\":%d,\"access\":%d,\"faccessat\":%d,\"prop\":%d,\"propread\":%d},"
        "\"skipped\":\"%s\",\"on\":true}\n",
        idj, cmj, tls_from_provider ? "true" : "false", re, rci, rcf, rd, rh, rs, rw, rr,
        rpks, rpkv, rpke, rpkd,
        rdsi, rdvi, rdsf, rdvu, rdvf,
        fmj, fo, foa, frd, fwr, fsc, frc, fwc, smj, g_sys_nmods, sys_truncated ? "true" : "false", sp, sa, sf, sg, sr, skipped);
    // fd < 0 would mean a caller with nobody waiting for the answer; no such caller exists today
    // (the self-arm path that used it was removed — see the note above adh_cmd_capture_start).
    if (fd >= 0) send_line(fd, out);
    LOGI("capture_start: crypto[%s] evp=%d dig=%d hmac=%d dsu=%d sslw=%d sslr=%d dsi=%d dvi=%d dsf=%d dvu=%d dvf=%d | file[%s] oa=%d sc=%d rc=%d wc=%d | sys n=%d p=%d a=%d fa=%d g=%d r=%d",
         g_crypto_mod, re, rd, rh, rs, rw, rr, rdsi, rdvi, rdsf, rdvu, rdvf, g_file_mod, foa, fsc, frc, fwc, g_sys_nmods, sp, sa, sf, sg, sr);
}

// Uninstall the persistent capture hooks and restore the original GOT pointers. Called by
// the capture_stop tool (after it drains the ring) and by the settings toggle. A caller that
// stops capture without draining first throws away whatever the ring still holds — which is
// why the tool drains.
void adh_cmd_capture_stop(int fd, const char *id) {
    char idj[64]; json_escape(id, idj, sizeof(idj));
    if(!adh_controller_resource_allowed("capture",NULL,adh_controller_current_epoch())||
       !adh_controller_resource_allowed("java-capture",NULL,adh_controller_current_epoch())) {
        char denied[256];snprintf(denied,sizeof(denied),"{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"capture_stop\",\"ok\":false,\"error\":\"RESOURCE_OWNERSHIP\"}",idj);send_line(fd,denied);return;
    }
    capture_permit_stop_owned(adh_controller_current_epoch());
    int java_pending = 0;
#ifdef ADH_HAVE_LSPLANT
    java_pending = adh_java_crypto_stop();
#endif
    int restored[15]; capture_native_restore(restored);
    int e = restored[0];
    int w = restored[1];
    int r = restored[2];
    int dg = restored[3];
    int hm = restored[4];
    int ds = restored[5];
    int pks = restored[6];
    int pkv = restored[7];
    int pke = restored[8];
    int pkd = restored[9];
    int dsi = restored[10];
    int dvi = restored[11];
    int dsf = restored[12];
    int dvu = restored[13];
    int dvf = restored[14];
    unsigned pending_slots = adh_capture_got_pending();
    g_capture_on = (pending_slots || java_pending) ? 1 : 0;
    if (!pending_slots) capture_method_results_reset();
    adh_controller_resource_done("capture","native",adh_controller_current_epoch(),!pending_slots&&!java_pending);
    char out[700];
    snprintf(out, sizeof(out), "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"capture_stop\",\"ok\":%s,\"on\":%s,\"pendingSlots\":%u,\"javaPending\":%d,\"restored\":{\"evp\":%d,\"digest\":%d,\"hmac\":%d,\"digestSign\":%d,\"sslWrite\":%d,\"sslRead\":%d,"
        "\"pkeySign\":%d,\"pkeyVerify\":%d,\"pkeyEncrypt\":%d,\"pkeyDecrypt\":%d,"
        "\"digestSignInit\":%d,\"digestVerifyInit\":%d,\"digestSignFinal\":%d,\"digestVerifyUpdate\":%d,\"digestVerifyFinal\":%d}}\n",
        idj, g_capture_on ? "false" : "true", g_capture_on ? "true" : "false", pending_slots, java_pending, e, dg, hm, ds, w, r, pks, pkv, pke, pkd, dsi, dvi, dsf, dvu, dvf);
    send_line(fd, out);
    LOGI("capture_stop: restored evp=%d sslw=%d sslr=%d", e, w, r);
}

// Drain (pop) up to a batch of ring records + rich Java records, and report HONEST WS-C
// stats: seq (total capture attempts), dropped/jdropped (never silent), backlog (still in
// ring), first/last drop ts. adhd streams the records and surfaces dropped>0 as
// complete:false. Buffer grows as needed (the old fixed 64KB could overflow with a full ring).

// The system/detection observation used to have a one-shot op (detect_watch). It is gone:
// capture_start installs the GOT hooks (by name, on every module the caller names) and
// streams them as category=system. The host turns those lines into the detection summary.
// The caller triggers the workload through java_call.
//
// The inline-hook self-test op (inline_crypto_test) is gone too: native_hook mode=inline is
// the tool-level path, and it takes module/symbol from the caller.

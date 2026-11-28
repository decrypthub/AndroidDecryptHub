// Explicitly opted-in, trusted-root, read-only Agent control transport.
// The legacy Host keeps its existing command schemas and capture consumer.
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "runtime_local.h"
#include "agent_internal.h"
#include "agent_cmds_internal.h"
#include "process_identity.h"
#include "runtime_control.h"
#include "../capture/capture.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <time.h>
#include <sys/socket.h>
#include <sys/un.h>
#if defined(__aarch64__)
#define ADH_RUNTIME_ABI "arm64-v8a"
#elif defined(__x86_64__)
#define ADH_RUNTIME_ABI "x86_64"
#else
#define ADH_RUNTIME_ABI "unsupported"
#endif
#ifdef ADH_AGENT_LEGACY_TCP
#define ADH_RUNTIME_LEGACY_JSON "true"
#else
#define ADH_RUNTIME_LEGACY_JSON "false"
#endif

static const char *const READ_OPS[] = {
    "ping", "maps", "read", "list_dir", "read_file"
};
static struct {
    pid_t pid;
    uid_t uid;
    char ticks[24], instance[33], package[512], process[512], socket_name[108],bulk_name[108];
} g_identity;
static pthread_mutex_t g_start_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_started;
static int g_active;
static pthread_mutex_t g_connection_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_connection_done;
static int g_connection_ready;
static int g_bulk_active;
static int start_bulk_listener(void);
static void connection_release(void) {
    pthread_mutex_lock(&g_connection_lock);
    if(g_active>0)g_active--; pthread_cond_broadcast(&g_connection_done);
    pthread_mutex_unlock(&g_connection_lock);
}
static int connection_claim(void) {
    // A client closes its socket before the old serve thread observes EOF. A
    // bounded condition handoff waits for actual cleanup, not a fixed sleep or
    // a replay. An active peer which does not finish is still rejected.
    struct timespec until;
    if (clock_gettime(CLOCK_MONOTONIC,&until)) return -1;
    until.tv_nsec+=250000000;
    if (until.tv_nsec>=1000000000) { until.tv_sec++; until.tv_nsec-=1000000000; }
    pthread_mutex_lock(&g_connection_lock);
    int error=0;
    while (g_active>=ADH_RUNTIME_LOCAL_MAX_CONNECTIONS && !error) error=pthread_cond_timedwait(&g_connection_done,&g_connection_lock,&until);
    int claimed=g_active<ADH_RUNTIME_LOCAL_MAX_CONNECTIONS;
    if (claimed) g_active++;
    pthread_mutex_unlock(&g_connection_lock);
    return claimed?0:-1;
}

// A small strict structural validator, NOT the legacy substring extractor.
// It rejects duplicate keys, non-literal keys, malformed JSON and depth >16.
// Reserved fields are rebuilt FIRST before invoking the existing dispatcher:
// a nested {"op":"write"} cannot trick its substring-based op extraction.
struct value { const char *begin, *end; };
struct member { char key[64]; struct value value; };
struct parser { const char *p, *end; int depth; };
static void space(struct parser *p) {
    while (p->p < p->end && (*p->p == ' ' || *p->p == '\t' || *p->p == '\r' || *p->p == '\n')) p->p++;
}
static int string_end(struct parser *p) {
    if (p->p == p->end || *p->p++ != '"') return 0;
    while (p->p < p->end) {
        unsigned char c = (unsigned char)*p->p++;
        if (c == '"') return 1;
        if (c < 32) return 0;
        if (c == '\\') {
            if (p->p == p->end) return 0;
            c = (unsigned char)*p->p++;
            if (c == 'u') {
                for (int i = 0; i < 4; i++) {
                    if (p->p == p->end) return 0;
                    c = (unsigned char)*p->p++;
                    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return 0;
                }
            } else if (!strchr("\"\\/bfnrt", c)) return 0;
        }
    }
    return 0;
}
static int key(struct parser *p, char out[64]) {
    if (p->p == p->end || *p->p++ != '"') return 0;
    size_t n = 0;
    while (p->p < p->end && *p->p != '"') {
        unsigned char c = (unsigned char)*p->p++;
        if (n == 63 || !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '_')) return 0;
        out[n++] = (char)c;
    }
    if (!n || p->p == p->end) return 0;
    p->p++; out[n] = 0;
    return 1;
}
static int value_end(struct parser *p);
static int object(struct parser *p, struct member *members, size_t cap, size_t *count) {
    if (p->p == p->end || *p->p++ != '{' || ++p->depth > 16) return 0;
    // Each level has a bounded key set; 64KiB input cannot create an unbounded
    // parse table or an unbounded stack. Current read commands need <=8 args.
    struct member scratch[32];
    if (!members) { members = scratch; cap = 32; }
    size_t n = 0;
    space(p);
    if (p->p < p->end && *p->p == '}') { p->p++; p->depth--; if (count) *count = 0; return 1; }
    for (;;) {
        if (n == cap || !key(p, members[n].key)) return 0;
        for (size_t i = 0; i < n; i++) if (!strcmp(members[i].key, members[n].key)) return 0;
        space(p);
        if (p->p == p->end || *p->p++ != ':') return 0;
        space(p); members[n].value.begin = p->p;
        if (!value_end(p)) return 0;
        members[n++].value.end = p->p;
        space(p);
        if (p->p == p->end) return 0;
        char c = *p->p++;
        if (c == '}') break;
        if (c != ',') return 0;
        space(p);
    }
    p->depth--;
    if (count) *count = n;
    return 1;
}
static int value_end(struct parser *p) {
    if (p->p == p->end) return 0;
    char c = *p->p;
    if (c == '"') return string_end(p);
    if (c == '{') return object(p, NULL, 0, NULL);
    if (c == '[') {
        if (++p->depth > 16) return 0;
        p->p++; space(p);
        if (p->p < p->end && *p->p == ']') { p->p++; p->depth--; return 1; }
        for (;;) {
            if (!value_end(p)) return 0;
            space(p);
            if (p->p == p->end) return 0;
            c = *p->p++;
            if (c == ']') break;
            if (c != ',') return 0;
            space(p);
        }
        p->depth--; return 1;
    }
    const char *literal = c == 't' ? "true" : c == 'f' ? "false" : c == 'n' ? "null" : NULL;
    if (literal) {
        size_t n = strlen(literal);
        if ((size_t)(p->end - p->p) < n || memcmp(p->p, literal, n)) return 0;
        p->p += n; return 1;
    }
    if (c == '-') { if (++p->p == p->end) return 0; }
    if (*p->p == '0') p->p++;
    else {
        if (*p->p < '1' || *p->p > '9') return 0;
        do { p->p++; } while (p->p < p->end && *p->p >= '0' && *p->p <= '9');
    }
    if (p->p < p->end && *p->p == '.') {
        p->p++;
        if (p->p == p->end || *p->p < '0' || *p->p > '9') return 0;
        do { p->p++; } while (p->p < p->end && *p->p >= '0' && *p->p <= '9');
    }
    if (p->p < p->end && (*p->p == 'e' || *p->p == 'E')) {
        p->p++;
        if (p->p < p->end && (*p->p == '+' || *p->p == '-')) p->p++;
        if (p->p == p->end || *p->p < '0' || *p->p > '9') return 0;
        do { p->p++; } while (p->p < p->end && *p->p >= '0' && *p->p <= '9');
    }
    return 1;
}
static struct value find(struct member *members, size_t n, const char *name) {
    for (size_t i = 0; i < n; i++) if (!strcmp(members[i].key, name)) return members[i].value;
    return (struct value){NULL, NULL};
}
// Identity and routing strings are literal printable ASCII, without escapes or
// NUL truncation. These names are emitted from the Agent's actual process data.
static int text(struct value v, char *out, size_t cap) {
    if (!v.begin || v.end - v.begin < 2 || *v.begin != '"' || v.end[-1] != '"') return 0;
    size_t n = (size_t)(v.end - v.begin - 2);
    if (n >= cap) return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)v.begin[i + 1];
        if (c < 32 || c > 126 || c == '\\' || c == '"') return 0;
        out[i] = (char)c;
    }
    out[n] = 0; return 1;
}
static int same_text(struct value v, const char *expected) {
    char s[512]; return text(v, s, sizeof(s)) && !strcmp(s, expected);
}
static int same_number(struct value v, unsigned long expected) {
    char s[32]; int n = snprintf(s, sizeof(s), "%lu", expected);
    return v.begin && v.end - v.begin == n && !memcmp(v.begin, s, (size_t)n);
}
static int target_matches(struct value v) {
    if (!v.begin) return 0;
    struct parser p = {v.begin, v.end, 0};
    struct member m[6]; size_t n;
    if (!object(&p, m, 6, &n) || p.p != p.end || n != 6) return 0;
    char ticks[24];
    if (getpid() != g_identity.pid || getuid() != g_identity.uid ||
        !adh_self_starttime_ticks(ticks, sizeof(ticks)) || strcmp(ticks, g_identity.ticks)) return 0;
    return same_text(find(m,n,"package"), g_identity.package) &&
           same_text(find(m,n,"process"), g_identity.process) &&
           same_text(find(m,n,"starttimeTicks"), g_identity.ticks) &&
           same_text(find(m,n,"agentInstanceId"), g_identity.instance) &&
           same_number(find(m,n,"pid"), (unsigned long)g_identity.pid) &&
           same_number(find(m,n,"uid"), (unsigned long)g_identity.uid);
}
static int allowed(const char *op) {
    for (size_t i = 0; i < sizeof(READ_OPS)/sizeof(READ_OPS[0]); i++) if (!strcmp(op, READ_OPS[i])) return 1;
    return 0;
}
static int controller_op(const char *op) {
    return !strcmp(op,"controller_acquire")||!strcmp(op,"controller_status")||
      !strcmp(op,"controller_renew")||!strcmp(op,"controller_revoke")||
      !strcmp(op,"controller_recover")||!strcmp(op,"operation_get")||
      !strcmp(op,"controller_dispatch");
}
static void error_reply(int fd, const char *id, const char *op, const char *error) {
    char ij[128], oj[128], out[512];
    json_escape(id, ij, sizeof(ij)); json_escape(op, oj, sizeof(oj));
    snprintf(out, sizeof(out), "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"%s\",\"ok\":false,\"error\":\"%s\"}", ij, oj, error);
    send_line(fd, out);
}
// Compact whitespace outside strings, preserving parameter bytes and escapes.
static size_t compact(char *out, const char *begin, const char *end) {
    size_t n = 0; int quoted = 0, escaped = 0;
    for (const char *p = begin; p < end; p++) {
        char c = *p;
        if (!quoted && (c == ' ' || c == '\t' || c == '\r' || c == '\n')) continue;
        out[n++] = c;
        if (escaped) escaped = 0;
        else if (quoted && c == '\\') escaped = 1;
        else if (c == '"') quoted = !quoted;
    }
    return n;
}
static int controller_request(int fd,const char *id,const char *op,
                              struct member *m,size_t n,size_t size) {
    char principal[129]="",controller[65]="",epoch[21]="",token[65]="";
    char operation[129]="",seq[21]="",fingerprint[65]="",version[21]="",resource_version[21]="";
    char cleanup[32]="",disposition[32]="";
    struct {const char *name;char *out;size_t cap;} fields[]={
        {"principalId",principal,sizeof(principal)},{"controllerId",controller,sizeof(controller)},
        {"epoch",epoch,sizeof(epoch)},{"leaseToken",token,sizeof(token)},
        {"operationId",operation,sizeof(operation)},{"operationSeq",seq,sizeof(seq)},
        {"intentFingerprint",fingerprint,sizeof(fingerprint)},{"expectedControllerVersion",version,sizeof(version)},
        {"expectedResourceVersion",resource_version,sizeof(resource_version)},
        {"cleanup",cleanup,sizeof(cleanup)},{"disposition",disposition,sizeof(disposition)}
    };
    for(size_t i=0;i<sizeof(fields)/sizeof(fields[0]);i++) {
        struct value v=find(m,n,fields[i].name);
        if(v.begin&&!text(v,fields[i].out,fields[i].cap)){error_reply(fd,id,op,"INVALID_REQUEST");return 0;}
    }
    struct AdhControllerRequest request={.principal_id=principal,.controller_id=controller,.epoch=epoch,.token=token,
        .operation_id=operation,.operation_seq=seq,.fingerprint=fingerprint,.expected_version=version,
        .expected_resource_version=resource_version,
        .cleanup=cleanup,.disposition=disposition,.lease_ms=0,.acknowledge=0};
    struct value lv=find(m,n,"leaseMs"),ack=find(m,n,"acknowledge");
    if(lv.begin) {
        size_t len=(size_t)(lv.end-lv.begin);
        if(!len||len>6||(len>1&&*lv.begin=='0')){error_reply(fd,id,op,"INVALID_LEASE");return 0;}
        for(const char*p=lv.begin;p<lv.end;p++){if(*p<'0'||*p>'9'){error_reply(fd,id,op,"INVALID_LEASE");return 0;}request.lease_ms=request.lease_ms*10+(unsigned)(*p-'0');}
    }
    if(ack.begin){if(ack.end-ack.begin!=4||memcmp(ack.begin,"true",4)){error_reply(fd,id,op,"INVALID_REQUEST");return 0;}request.acknowledge=1;}
    if(strcmp(op,"controller_dispatch"))return adh_controller_control(fd,id,op,&request),0;
    struct value command=find(m,n,"command");
    struct parser p={command.begin,command.end,0};struct member cm[2],args[32];size_t nc=0,na=0;
    char actual[32]="",action[64]="";
    if(!command.begin||!object(&p,cm,2,&nc)||p.p!=p.end||nc!=2||
       !text(find(cm,nc,"op"),actual,sizeof(actual))||!actual[0]){error_reply(fd,id,op,"INVALID_COMMAND");return 0;}
    struct value av=find(cm,nc,"args");p=(struct parser){av.begin,av.end,0};
    if(!av.begin||!object(&p,args,32,&na)||p.p!=p.end){error_reply(fd,id,op,"INVALID_COMMAND");return 0;}
    static const char *const reserved[]={"t","id","op","target","command","principalId","controllerId","epoch","leaseToken","operationId","operationSeq","intentFingerprint","expectedControllerVersion","expectedResourceVersion","leaseMs"};
    for(size_t i=0;i<na;i++)for(size_t j=0;j<sizeof(reserved)/sizeof(reserved[0]);j++)
        if(!strcmp(args[i].key,reserved[j])){error_reply(fd,id,op,"RESERVED_ARGUMENT");return 0;}
    struct value ac=find(args,na,"action"),release=find(args,na,"release");int releases=0;
    if(ac.begin&&!text(ac,action,sizeof(action))){error_reply(fd,id,op,"INVALID_COMMAND");return 0;}
    if(release.begin) {
        char rv[8]="";
        if(release.end-release.begin==4&&!memcmp(release.begin,"true",4))releases=1;
        else if(release.end-release.begin==5&&!memcmp(release.begin,"false",5))releases=0;
        else if(text(release,rv,sizeof(rv))&&(!strcmp(rv,"true")||!strcmp(rv,"false")))releases=!strcmp(rv,"true");
        else{error_reply(fd,id,op,"INVALID_COMMAND");return 0;}
    }
    char *canonical=malloc(size+1),*line=malloc(size+256);
    if(!canonical||!line){free(canonical);free(line);error_reply(fd,id,op,"OOM");return 0;}
    size_t length=compact(canonical,command.begin,command.end);canonical[length]=0;
    char ij[128];json_escape(id,ij,sizeof(ij));size_t used=(size_t)sprintf(line,"{\"t\":\"cmd\",\"id\":\"%s\",\"op\":\"%s\"",ij,actual);
    if(!strcmp(actual,"qbdi_read")&&!release.begin)
        used+=(size_t)sprintf(line+used,",\"release\":\"false\"");
    /* The legacy extractor is substring based. Put execution selectors before
     * arbitrary nested args so nested action/release cannot change purity. */
    for(int pass=0;pass<2;pass++)for(size_t i=0;i<na;i++) {
        int selector=!strcmp(args[i].key,"action")||!strcmp(args[i].key,"release");
        if(selector!=(pass==0))continue;
        used+=(size_t)sprintf(line+used,",\"%s\":",args[i].key);
        used+=compact(line+used,args[i].value.begin,args[i].value.end);
    }
    line[used++]='}';line[used]=0;
    int local_fs=!strcmp(actual,"read_file")||!strcmp(actual,"list_dir");
    if(local_fs)adh_fs_local_scope_begin();
    adh_controller_dispatch(fd,id,actual,action,releases,canonical,line,&request);
    if(local_fs)adh_fs_local_scope_end();
    free(line);free(canonical);return 0;
}
static int dispatch_local(int fd, const char *line, size_t size) {
    struct parser p = {line, line + size, 0};
    struct member m[32]; size_t n;
    char id[64] = "", op[32] = "";
    space(&p);
    if (!object(&p, m, 32, &n)) { error_reply(fd,id,op,"INVALID_REQUEST"); return -1; }
    space(&p);
    if (p.p != p.end || !same_text(find(m,n,"t"), "cmd") ||
        !text(find(m,n,"id"),id,sizeof(id)) || !id[0] ||
        !text(find(m,n,"op"),op,sizeof(op)) || !op[0]) {
        error_reply(fd,id,op,"INVALID_REQUEST"); return -1;
    }
    if (!target_matches(find(m,n,"target"))) { error_reply(fd,id,op,"TARGET_MISMATCH"); return -1; }
    if(controller_op(op))return controller_request(fd,id,op,m,n,size);
    if (!strcmp(op,"events_read")) {
        char after[21]; struct value limit=find(m,n,"limit");
        if (n!=6 || !text(find(m,n,"afterSeq"),after,sizeof(after)) || !limit.begin ||
            limit.end-limit.begin!=1 || *limit.begin<'1' || *limit.begin>'8') {
            error_reply(fd,id,op,"INVALID_REQUEST"); return 0;
        }
        adh_cmd_events_read(fd,id,after,*limit.begin-'0'); return 0;
    }
    if (!allowed(op)) {
        // D06: complex ELF/JNI/full-memory inspection remains on the legacy
        // Host only. Do not advertise or dispatch unbounded local engines.
        int unsupported = !strcmp(op,"got_enum") || !strcmp(op,"search") ||
                          !strcmp(op,"scan_magic") || !strcmp(op,"art_dexfiles");
        error_reply(fd,id,op,unsupported?"UNSUPPORTED_OPERATION":"READ_ONLY"); return 0;
    }
    // Bounded expansion: output removes target and whitespace and adds <=200
    // bytes of fixed reserved fields. Never passes unvalidated raw routing data.
    char *canonical = malloc(size + 256);
    if (!canonical) { error_reply(fd,id,op,"OOM"); return -1; }
    char ij[128]; json_escape(id, ij, sizeof(ij));
    size_t used = (size_t)snprintf(canonical, size + 256, "{\"t\":\"cmd\",\"id\":\"%s\",\"op\":\"%s\"", ij, op);
    for (size_t i = 0; i < n; i++) {
        if (!strcmp(m[i].key,"t") || !strcmp(m[i].key,"id") || !strcmp(m[i].key,"op") || !strcmp(m[i].key,"target")) continue;
        used += (size_t)sprintf(canonical + used, ",\"%s\":", m[i].key);
        used += compact(canonical + used, m[i].value.begin, m[i].value.end);
    }
    canonical[used++] = '}'; canonical[used] = 0;
    int local_fs = !strcmp(op,"read_file") || !strcmp(op,"list_dir");
    if (local_fs) adh_fs_local_scope_begin();
    int rc = adh_command_dispatch(fd, canonical, 1);
    if (local_fs) adh_fs_local_scope_end();
    free(canonical);
    if (rc == ADH_COMMAND_BUSY) { error_reply(fd,id,op,"BUSY"); return 0; }
    return rc;
}
static int read_deadline(int fd, unsigned char *out, size_t n, long long deadline) {
    size_t off = 0;
    while (off < n) {
        long long left = deadline - now_ns();
        if (left <= 0) return -1;
        struct pollfd p = {.fd = fd, .events = POLLIN};
        int rc = poll(&p, 1, (int)((left + 999999) / 1000000));
        if (rc < 0 && errno == EINTR) continue;
        if (rc <= 0 || !(p.revents & POLLIN)) return -1;
        ssize_t r = recv(fd, out + off, n - off, MSG_DONTWAIT);
        if (r < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (r <= 0) return -1;
        off += (size_t)r;
    }
    return 0;
}
static int utf8_valid(const unsigned char *p,size_t n) {
    for(size_t i=0;i<n;) {
        unsigned c=p[i++];if(c<0x80)continue;
        unsigned count=c>=0xc2&&c<=0xdf?1:c>=0xe0&&c<=0xef?2:c>=0xf0&&c<=0xf4?3:0;
        if(!count||count>n-i)return 0;uint32_t cp=c&((1u<<(6-count))-1);
        for(unsigned j=0;j<count;j++){unsigned d=p[i++];if((d&0xc0)!=0x80)return 0;cp=(cp<<6)|(d&0x3f);}
        if((count==1&&cp<0x80)||(count==2&&cp<0x800)||(count==3&&cp<0x10000)||cp>0x10ffff||(cp>=0xd800&&cp<=0xdfff))return 0;
    }return 1;
}
static int hello(int fd) {
    char pj[1024], processj[1024], ops[256] = "", out[8192];
    char *controller_manifest=adh_command_controller_manifest();
    if(!controller_manifest)return -1;
    json_escape(g_identity.package,pj,sizeof(pj)); json_escape(g_identity.process,processj,sizeof(processj));
    size_t used = 0;
    for (size_t i = 0; i < sizeof(READ_OPS)/sizeof(READ_OPS[0]); i++)
        used += (size_t)snprintf(ops + used, sizeof(ops) - used, "%s\"%s\"", i ? "," : "", READ_OPS[i]);
    int n = snprintf(out,sizeof(out),
        "{\"t\":\"runtimeHello\",\"protocol\":\"adh.runtime/1\",\"agentVer\":\"" AGENT_VER "\",\"agentAbi\":\"" ADH_RUNTIME_ABI "\",\"legacyTcp\":" ADH_RUNTIME_LEGACY_JSON ",\"package\":\"%s\",\"process\":\"%s\",\"pid\":%d,\"uid\":%u,"
        "\"starttimeTicks\":\"%s\",\"agentInstanceId\":\"%s\",\"readOps\":[%s],\"limits\":{\"maxRequestBytes\":%u,\"maxResponseBytes\":%u,\"maxControlConnections\":4},"
        "\"events\":{\"protocol\":\"adh.events/1\",\"mode\":\"stateless-cursor\",\"capacity\":16,\"maxPage\":8,\"op\":\"events_read\"},"
        "\"controller\":%s,\"bulk\":{\"protocol\":\"adh.bulk/1\",\"socketName\":\"%s\",\"sources\":[\"events\",\"memory\",\"file\",\"trace\"],\"capacity\":128,\"maxPage\":8,\"maxChunkBytes\":65536}}",
        pj,processj,(int)g_identity.pid,(unsigned)g_identity.uid,g_identity.ticks,g_identity.instance,ops,
        ADH_RUNTIME_LOCAL_MAX_IN,ADH_RUNTIME_LOCAL_MAX_OUT,controller_manifest,g_identity.bulk_name);
    free(controller_manifest);
    return n > 0 && (size_t)n < sizeof(out) ? send_line(fd,out) : -1;
}
static void *serve(void *arg) {
    int fd = (int)(intptr_t)arg;
    struct ucred peer;socklen_t peer_size=sizeof(peer);
    if(getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&peer_size)||peer_size!=sizeof(peer)||adh_controller_peer_begin(peer.pid,peer.uid)) {
        error_reply(fd,"","controller_status","BROKER_IDENTITY_UNAVAILABLE");close(fd);connection_release();return NULL;
    }
    adh_frame_single_writer_begin(fd,ADH_RUNTIME_LOCAL_MAX_OUT,ADH_RUNTIME_LOCAL_TIMEOUT_MS);
    if (hello(fd) == 0) for (;;) {
        long long deadline = now_ns() + (long long)ADH_RUNTIME_LOCAL_TIMEOUT_MS * 1000000;
        unsigned char header[5];
        if (read_deadline(fd,header,sizeof(header),deadline)) break;
        size_t n = ((size_t)header[0]<<24)|((size_t)header[1]<<16)|((size_t)header[2]<<8)|header[3];
        if (header[4] != FRAME_JSON || !n || n > ADH_RUNTIME_LOCAL_MAX_IN) break;
        char *line = malloc(n + 1);
        if (!line) break;
        if (read_deadline(fd,(unsigned char *)line,n,deadline)) { free(line); break; }
        line[n] = 0;
        int rc = memchr(line,0,n)||!utf8_valid((const unsigned char*)line,n) ? -1 : dispatch_local(fd,line,n);
        free(line);
        if (rc < 0) break;
    }
    adh_frame_single_writer_end();
    adh_controller_peer_end();
    shutdown(fd,SHUT_RDWR); close(fd);
    connection_release();
    return NULL;
}
static int bulk_hello(int fd) {
    char package[1024],process[1024],out[3072];json_escape(g_identity.package,package,sizeof(package));json_escape(g_identity.process,process,sizeof(process));
    int n=snprintf(out,sizeof(out),"{\"t\":\"bulkHello\",\"protocol\":\"adh.bulk/1\",\"agentVer\":\"" AGENT_VER "\",\"agentAbi\":\"" ADH_RUNTIME_ABI "\",\"package\":\"%s\",\"process\":\"%s\",\"pid\":%d,\"uid\":%u,\"starttimeTicks\":\"%s\",\"agentInstanceId\":\"%s\",\"streamId\":\"%s\",\"sources\":[\"events\",\"memory\",\"file\",\"trace\"],\"limits\":{\"maxRequestBytes\":65536,\"maxResponseBytes\":98304,\"maxEventPageBytes\":65536,\"maxChunkBytes\":65536,\"maxBulkConnections\":4}}",package,process,(int)g_identity.pid,(unsigned)g_identity.uid,g_identity.ticks,g_identity.instance,g_identity.instance);
    return n>0&&(size_t)n<sizeof(out)?send_line(fd,out):-1;
}
static int decimal_value(struct value value,unsigned long long *out) {
    char text_value[21];if(!text(value,text_value,sizeof(text_value))||!text_value[0]||(text_value[0]=='0'&&text_value[1]))return 0;
    *out=0;for(const char*p=text_value;*p;p++){if(*p<'0'||*p>'9'||*out>(ULLONG_MAX-(unsigned)(*p-'0'))/10)return 0;*out=*out*10+(unsigned)(*p-'0');}return 1;
}
static int small_integer(struct value v,size_t *out,size_t max) {
    if(!v.begin||v.end-v.begin<1||v.end-v.begin>6||(v.end-v.begin>1&&*v.begin=='0'))return 0;*out=0;
    for(const char*p=v.begin;p<v.end;p++){if(*p<'0'||*p>'9')return 0;*out=*out*10+(unsigned)(*p-'0');}return *out>0&&*out<=max;
}
static int bulk_dispatch(int fd,const char*line,size_t size) {
    struct parser p={line,line+size,0};struct member m[16];size_t n=0;char id[64]="",op[32]="";space(&p);
    if(!object(&p,m,16,&n)){error_reply(fd,id,op,"INVALID_REQUEST");return -1;}space(&p);
    if(p.p!=p.end||!same_text(find(m,n,"t"),"cmd")||!text(find(m,n,"id"),id,sizeof(id))||!id[0]||!text(find(m,n,"op"),op,sizeof(op))){error_reply(fd,id,op,"INVALID_REQUEST");return -1;}
    if(!target_matches(find(m,n,"target"))){error_reply(fd,id,op,"TARGET_MISMATCH");return -1;}
    if(!strcmp(op,"events_read")) {
        char after[21];struct value limit=find(m,n,"limit");
        if(n!=6||!text(find(m,n,"afterSeq"),after,sizeof(after))||!limit.begin||limit.end-limit.begin!=1||*limit.begin<'1'||*limit.begin>'8'){error_reply(fd,id,op,"INVALID_REQUEST");return 0;}
        adh_cmd_bulk_events_read(fd,id,after,*limit.begin-'0',g_identity.instance);return 0;
    }
    if(!strcmp(op,"bulk_read")) {
        char source[32]="",addr[40]="";struct value count=find(m,n,"size");size_t amount=0;
        if(!text(find(m,n,"source"),source,sizeof(source))){error_reply(fd,id,op,"INVALID_REQUEST");return 0;}
        if(!strcmp(source,"memory")) {
            if(n!=7||!text(find(m,n,"addr"),addr,sizeof(addr))){error_reply(fd,id,op,"INVALID_REQUEST");return 0;}
            if(!small_integer(count,&amount,65536)){error_reply(fd,id,op,"INVALID_MEMORY_RANGE");return 0;}
            adh_cmd_bulk_memory(fd,id,addr,amount);return 0;
        }
        if(strcmp(source,"file")&&strcmp(source,"trace")){error_reply(fd,id,op,"UNSUPPORTED_SOURCE");return 0;}
        char principal[129],controller[65],epoch_text[21],token[65];unsigned long long epoch_value,offset;
        if(n!=12||!text(find(m,n,"principalId"),principal,sizeof(principal))||!text(find(m,n,"controllerId"),controller,sizeof(controller))||!text(find(m,n,"epoch"),epoch_text,sizeof(epoch_text))||!text(find(m,n,"leaseToken"),token,sizeof(token))||!decimal_value(find(m,n,"epoch"),&epoch_value)||!decimal_value(find(m,n,"offset"),&offset)){error_reply(fd,id,op,"CONTROLLER_PROOF_REQUIRED");return 0;}
        struct AdhControllerRequest proof={.principal_id=principal,.controller_id=controller,.epoch=epoch_text,.token=token};
        if(!adh_controller_proof_valid(&proof)){error_reply(fd,id,op,"CONTROLLER_PROOF_INVALID");return 0;}
        uint64_t previous=adh_controller_context_enter((uint64_t)epoch_value);
        if(!strcmp(source,"file")) {
            char ticket[65];if(!text(find(m,n,"transferId"),ticket,sizeof(ticket))||!small_integer(count,&amount,65536))error_reply(fd,id,op,"INVALID_FILE_RANGE");
            else adh_cmd_bulk_file(fd,id,ticket,offset,amount);
        } else {
            unsigned long long trace;size_t limit;
            if(!decimal_value(find(m,n,"traceId"),&trace)||!small_integer(find(m,n,"limit"),&limit,128))error_reply(fd,id,op,"INVALID_TRACE_RANGE");
            else adh_cmd_bulk_trace(fd,id,trace,offset,(int)limit);
        }
        adh_controller_context_leave(previous);return 0;
    }
    error_reply(fd,id,op,"UNSUPPORTED_OPERATION");return 0;
}
static void *bulk_serve(void *arg) {
    int fd=(int)(intptr_t)arg;adh_frame_single_writer_begin(fd,98304,ADH_RUNTIME_LOCAL_TIMEOUT_MS);
    struct ucred peer;socklen_t peer_size=sizeof(peer);
    if(!getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&peer_size)&&peer_size==sizeof(peer))adh_controller_peer_begin(peer.pid,peer.uid);
    if(!bulk_hello(fd))for(;;) {
        unsigned char header[5];long long deadline=now_ns()+(long long)ADH_RUNTIME_LOCAL_TIMEOUT_MS*1000000;
        if(read_deadline(fd,header,5,deadline))break;
        size_t n=((size_t)header[0]<<24)|((size_t)header[1]<<16)|((size_t)header[2]<<8)|header[3];
        if(header[4]!=FRAME_JSON||!n||n>65536)break;
        char *line=malloc(n+1);if(!line)break;
        if(read_deadline(fd,(unsigned char*)line,n,deadline)){free(line);break;}line[n]=0;
        int rc=memchr(line,0,n)||!utf8_valid((const unsigned char*)line,n)?-1:bulk_dispatch(fd,line,n);free(line);if(rc<0)break;
    }
    adh_frame_single_writer_end();adh_controller_peer_end();shutdown(fd,SHUT_RDWR);close(fd);__atomic_sub_fetch(&g_bulk_active,1,__ATOMIC_RELEASE);return NULL;
}
static void *bulk_accept(void *arg) {
    int listener=(int)(intptr_t)arg;
    for(;;){int fd=accept4(listener,NULL,NULL,SOCK_CLOEXEC);if(fd<0){if(errno==EINTR)continue;break;}
        struct ucred peer;socklen_t length=sizeof(peer);int old=__atomic_load_n(&g_bulk_active,__ATOMIC_RELAXED),claimed=0;
        if(!getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&length)&&length==sizeof(peer)&&peer.uid==0&&peer.pid>0)
            while(old<4){if(__atomic_compare_exchange_n(&g_bulk_active,&old,old+1,0,__ATOMIC_ACQUIRE,__ATOMIC_RELAXED)){claimed=1;break;}}
        if(!claimed){close(fd);continue;}pthread_t thread;
        if(pthread_create(&thread,NULL,bulk_serve,(void*)(intptr_t)fd)){close(fd);__atomic_sub_fetch(&g_bulk_active,1,__ATOMIC_RELEASE);}else pthread_detach(thread);
    }close(listener);return NULL;
}
static int start_bulk_listener(void) {
    struct sockaddr_un address;memset(&address,0,sizeof(address));address.sun_family=AF_UNIX;
    int n=snprintf(g_identity.bulk_name,sizeof(g_identity.bulk_name),"adh.bulk.%d.%s",(int)g_identity.pid,g_identity.ticks);
    if(n<1||(size_t)n>=sizeof(g_identity.bulk_name))return -1;
    memcpy(address.sun_path+1,g_identity.bulk_name,(size_t)n);
    int listener=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);
    if(listener<0)return -1;
    if(bind(listener,(struct sockaddr*)&address,(socklen_t)(offsetof(struct sockaddr_un,sun_path)+1+n))||listen(listener,4)){close(listener);return -1;}
    pthread_t thread;if(pthread_create(&thread,NULL,bulk_accept,(void*)(intptr_t)listener)){close(listener);return -1;}pthread_detach(thread);return 0;
}
static void *accept_connections(void *arg) {
    int listener = (int)(intptr_t)arg;
    for (;;) {
        int fd = accept4(listener,NULL,NULL,SOCK_CLOEXEC);
        if (fd < 0) { if (errno == EINTR) continue; break; }
        struct ucred peer; socklen_t size = sizeof(peer);
        if (getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&size) || size != sizeof(peer) ||
            peer.uid != 0 || peer.pid <= 0 ||
            connection_claim()) {
            close(fd); continue;
        }
        pthread_t thread;
        if (pthread_create(&thread,NULL,serve,(void *)(intptr_t)fd)) {
            close(fd); connection_release();
        } else pthread_detach(thread);
    }
    close(listener);
    return NULL;
}
int adh_runtime_local_socket_name(char *out, size_t cap) {
    if (!out || !cap) return -1;
    char ticks[24];
    if (!adh_self_starttime_ticks(ticks,sizeof(ticks))) return -1;
    int n = snprintf(out,cap,"adh.runtime.%d.%s",(int)getpid(),ticks);
    return n > 0 && (size_t)n < cap ? 0 : -1;
}
static int read_local_process(char *out, size_t cap) {
    // Handover package/nice_name is not the kernel's process identity. Read the
    // real argv[0], and refuse failure/empty/truncation rather than inventing a
    // process name (the legacy read_cmdline helper intentionally has a fallback).
    int fd=open("/proc/self/cmdline",O_RDONLY|O_CLOEXEC);
    if (fd < 0) return 0;
    ssize_t n;
    do { n=read(fd,out,cap); } while (n < 0 && errno == EINTR);
    close(fd);
    return n > 0 && out[0] && memchr(out,0,(size_t)n) != NULL;
}
int adh_runtime_local_start(void) {
    pthread_mutex_lock(&g_start_lock);
    if (g_started) { pthread_mutex_unlock(&g_start_lock); return 0; }
    int listener = -1, random_fd = -1, rc = -1;
    unsigned char random[16];
    g_identity.pid = getpid(); g_identity.uid = getuid();
    if (!adh_self_starttime_ticks(g_identity.ticks,sizeof(g_identity.ticks)) ||
        adh_runtime_local_socket_name(g_identity.socket_name,sizeof(g_identity.socket_name))) goto done;
    random_fd = open("/dev/urandom",O_RDONLY|O_CLOEXEC);
    if (random_fd < 0 || read_full(random_fd,random,sizeof(random))) goto done;
    for (size_t i = 0; i < sizeof(random); i++) snprintf(g_identity.instance+i*2,3,"%02x",random[i]);
    if (!read_local_process(g_identity.process,sizeof(g_identity.process))) goto done;
    snprintf(g_identity.package,sizeof(g_identity.package),"%s",g_identity.process);
    char *colon = strchr(g_identity.package,':'); if (colon) *colon = 0;
    if (!g_identity.package[0]) goto done;
    if (g_package[0]) {
        // Existing Zygisk passes nice_name (possibly "pkg:remote"); the Demo
        // self-loader passes just "pkg". Both must agree with the actual process.
        if (!memchr(g_package,0,sizeof(g_package))) goto done;
        if (strchr(g_package,':')) {
            if (strcmp(g_package,g_identity.process)) goto done;
        } else if (strcmp(g_package,g_identity.package)) goto done;
    }
    if (!g_connection_ready) {
        pthread_condattr_t attr;
        if (pthread_condattr_init(&attr)) goto done;
        int error=pthread_condattr_setclock(&attr,CLOCK_MONOTONIC);
        if (!error) error=pthread_cond_init(&g_connection_done,&attr);
        pthread_condattr_destroy(&attr);
        if (error) goto done;
        g_connection_ready=1;
    }
    struct sockaddr_un address; memset(&address,0,sizeof(address));
    address.sun_family = AF_UNIX;
    size_t length = strlen(g_identity.socket_name);
    if (length + 1 > sizeof(address.sun_path)) goto done;
    memcpy(address.sun_path+1,g_identity.socket_name,length);
    listener = socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);
    if (listener < 0 || bind(listener,(struct sockaddr *)&address,
        (socklen_t)(offsetof(struct sockaddr_un,sun_path)+1+length)) || listen(listener,1)) goto done;
    if(start_bulk_listener())goto done;
    pthread_t thread;
    if (pthread_create(&thread,NULL,accept_connections,(void *)(intptr_t)listener)) goto done;
    pthread_detach(thread); listener = -1; g_started = 1; rc = 0;
done:
    if (listener >= 0) close(listener);
    if (random_fd >= 0) close(random_fd);
    pthread_mutex_unlock(&g_start_lock);
    return rc;
}

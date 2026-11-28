#include "runtime_control.h"
#include "early_wire.h"
#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <poll.h>
#include <sys/syscall.h>
#include <mutex>
#include <string>
#include <unistd.h>
#include <vector>
#include <time.h>
extern "C" {
#include "agent_internal.h"
#include "agent_cmds_internal.h"
}

namespace {
constexpr size_t MAX_OPERATIONS=256, MAX_RESULTS=1024*1024, MAX_RESULT=65536;
constexpr size_t MAX_RESOURCES=512;
struct Op { uint64_t epoch=0, seq=0; std::string id, hash, principal, state, result; };
struct Resource { uint64_t epoch=0, generation=0; std::string kind, key, state; };
struct Peer {
    pid_t pid=0;uid_t uid=0;std::string ticks;int pidfd=-1;
    Peer()=default;
    Peer(const Peer&o):pid(o.pid),uid(o.uid),ticks(o.ticks),pidfd(o.pidfd<0?-1:fcntl(o.pidfd,F_DUPFD_CLOEXEC,0)){}
    Peer&operator=(const Peer&o){if(this!=&o){if(pidfd>=0)close(pidfd);pid=o.pid;uid=o.uid;ticks=o.ticks;pidfd=o.pidfd<0?-1:fcntl(o.pidfd,F_DUPFD_CLOEXEC,0);}return*this;}
    ~Peer(){if(pidfd>=0)close(pidfd);}
};
struct Owner {
    enum Kind { NONE, DEVICE, LEGACY, BOOTSTRAP } kind=NONE;
    std::string principal, id, token, claim_id, state="idle";
    Peer peer;
    uint64_t epoch=0, expires=0, high_water=0, renew_seq=0, legacy_generation=0;
    std::string renew_id;
    uint32_t renew_ms=0;
    uint64_t renew_deadline=0;
    bool fenced=false;
};
std::mutex lock;
Owner owner;
std::vector<Op> operations;
std::vector<Resource> resources;
uint64_t next_epoch=0, version=0, resource_generation=0, legacy_generation=0;
unsigned inflight=0, async_jobs=0;
bool unknown_effect=false, cleanup_running=false;
std::atomic<uint64_t> published_epoch{0},published_deadline{0};
std::atomic<bool> bootstrap_open{true};
struct LivenessSlot {
    std::atomic<uint64_t> active_epoch{0};
    std::atomic<uint32_t> readers{0};
    std::atomic<uint64_t> last_check_ms{0};
    int pidfd=-1;
    pid_t pid=0;
    char ticks[24]={};
    ~LivenessSlot(){if(pidfd>=0)close(pidfd);}
};
LivenessSlot liveness_slots[8];
std::atomic<int> maintenance_wake_fd{-1};
void wake_maintenance() {
    int fd=maintenance_wake_fd.load(std::memory_order_acquire);
    if(fd>=0){unsigned char byte=1;ssize_t n=write(fd,&byte,1);(void)n;}
}
void clear_liveness_epoch(uint64_t epoch) {
    if(!epoch)return;
    for(auto&s:liveness_slots) {
        uint64_t expected=epoch;
        s.active_epoch.compare_exchange_strong(expected,0,std::memory_order_seq_cst);
    }
}
void publish_liveness_locked(uint64_t epoch,const Peer&p,uint64_t now) {
    for(size_t k=0;k<8;k++) {
        LivenessSlot&s=liveness_slots[(epoch+k)&7];
        s.active_epoch.store(0,std::memory_order_seq_cst);
        if(s.readers.load(std::memory_order_seq_cst)!=0)continue;
        if(s.pidfd>=0){close(s.pidfd);s.pidfd=-1;}
        s.pidfd=p.pidfd>=0?fcntl(p.pidfd,F_DUPFD_CLOEXEC,0):-1;
        s.pid=p.pid;
        snprintf(s.ticks,sizeof(s.ticks),"%s",p.ticks.c_str());
        s.last_check_ms.store(now,std::memory_order_relaxed);
        s.active_epoch.store(epoch,std::memory_order_seq_cst);
        return;
    }
}
void touch_liveness_locked(uint64_t epoch,uint64_t now) {
    for(auto&s:liveness_slots)if(s.active_epoch.load(std::memory_order_relaxed)==epoch)s.last_check_ms.store(now,std::memory_order_relaxed);
}
thread_local Peer peer;
thread_local uint64_t context_epoch=0, local_legacy_generation=0;
thread_local bool local_dispatch=false;
thread_local bool legacy_inflight=false;
thread_local std::string *deferred_reply=nullptr;
struct DeferredReply {
    int fd;std::string bytes;std::string*previous;
    explicit DeferredReply(int socket):fd(socket),previous(deferred_reply){deferred_reply=&bytes;}
    ~DeferredReply(){deferred_reply=previous;if(!bytes.empty())send_line(fd,bytes.c_str());}
};

uint64_t mono_ms() {
    timespec t{}; if(clock_gettime(CLOCK_MONOTONIC,&t)) return 0;
    return uint64_t(t.tv_sec)*1000+uint64_t(t.tv_nsec)/1000000;
}
bool number(const char *s,uint64_t &v) {
    if(!s||!*s||(s[0]=='0'&&s[1]))return false;
    v=0; for(const unsigned char *p=(const unsigned char*)s;*p;p++) {
        if(*p<'0'||*p>'9'||v>(UINT64_MAX-(*p-'0'))/10)return false;
        v=v*10+(*p-'0');
    } return true;
}
bool hex64(const char *s) { return s&&adh_hash_string(s); }
bool label(const char *s,size_t cap) {
    if(!s||!*s||strlen(s)>cap)return false;
    for(const unsigned char*p=(const unsigned char*)s;*p;p++)if(*p<32||*p>126||*p=='"'||*p=='\\')return false;
    return true;
}
std::string q(const std::string&s) {
    std::string out="\"";for(unsigned char c:s) {
        if(c=='"'||c=='\\'){out+='\\';out+=char(c);}
        else if(c<32){char b[7];snprintf(b,sizeof(b),"\\u%04x",c);out+=b;}
        else out+=char(c);
    }return out+'"';
}
std::string ticks_of(pid_t pid) {
    char path[64];snprintf(path,sizeof(path),"/proc/%d/stat",int(pid));
    FILE*f=fopen(path,"r");if(!f)return{};char b[4096];size_t n=fread(b,1,sizeof(b)-1,f);fclose(f);b[n]=0;
    char*p=strrchr(b,')');if(!p||p[1]!=' ')return{};p+=2;
    for(int field=3;field<22;field++){p=strchr(p,' ');if(!p)return{};while(*p==' ')p++;}
    char*end=p;while(*end>='0'&&*end<='9')end++;
    if(end==p||(*end!=' '&&*end!='\n'&&*end))return{};
    return std::string(p,end);
}
bool same_peer(const Peer&a,const Peer&b) {
    if(a.pid<=0||a.uid!=0||a.pid!=b.pid||a.uid!=b.uid)return false;
    if(a.pidfd>=0&&b.pidfd>=0){pollfd pa{a.pidfd,POLLIN,0},pb{b.pidfd,POLLIN,0};return poll(&pa,1,0)==0&&poll(&pb,1,0)==0;}
    return !a.ticks.empty()&&a.ticks==b.ticks&&ticks_of(a.pid)==a.ticks;
}
int pidfd_of(pid_t pid) {
#if defined(SYS_pidfd_open)
    return int(syscall(SYS_pidfd_open,pid,0));
#elif defined(__NR_pidfd_open)
    return int(syscall(__NR_pidfd_open,pid,0));
#elif defined(__aarch64__) || defined(__x86_64__)
    return int(syscall(434,pid,0));
#else
    (void)pid;errno=ENOSYS;return -1;
#endif
}
bool random_hex(std::string &out,size_t bytes) {
    std::array<unsigned char,32>b{};if(bytes>b.size())return false;
    int fd=open("/dev/urandom",O_RDONLY|O_CLOEXEC);if(fd<0)return false;
    size_t at=0;while(at<bytes){ssize_t n=read(fd,b.data()+at,bytes-at);if(n<0&&errno==EINTR)continue;if(n<=0){close(fd);return false;}at+=size_t(n);}close(fd);
    out=adh_hex(b.data(),bytes);return true;
}
bool active_resources(uint64_t epoch) {
    for(const auto&r:resources)if(r.epoch==epoch&&(r.state=="active"||r.state=="residual"))return true;
    return false;
}
unsigned residuals() {
    unsigned n=0;for(const auto&r:resources)if(r.state=="active"||r.state=="residual")n++;return n;
}
void expire() {
    uint64_t now=mono_ms();
    if(owner.kind==Owner::DEVICE&&!owner.fenced&&!same_peer(owner.peer,owner.peer)) {
        owner.fenced=true;owner.state=(inflight||async_jobs)?"unknown":"broker-disconnected";
        clear_liveness_epoch(owner.epoch);
        published_epoch.store(0,std::memory_order_release);
        if(inflight||async_jobs)unknown_effect=true;
        ++version;
    }
    if(owner.kind!=Owner::NONE&&!owner.fenced&&owner.expires&&now>=owner.expires) {
        owner.fenced=true;owner.state=(inflight||async_jobs)?"unknown":"expired";
        clear_liveness_epoch(owner.epoch);
        published_epoch.store(0,std::memory_order_release);
        if(inflight||async_jobs)unknown_effect=true;
        ++version;
    }
    if(owner.kind==Owner::DEVICE&&!owner.fenced)touch_liveness_locked(owner.epoch,now);
}
std::string description(bool token=false) {
    uint64_t now=mono_ms(),left=owner.expires>now?owner.expires-now:0;
    std::string out="{\"controllerId\":"+q(owner.id)+",\"epoch\":"+q(std::to_string(owner.epoch))+
      ",\"controllerVersion\":"+q(std::to_string(version))+",\"state\":"+q(owner.state)+
      ",\"expiresInMs\":"+std::to_string(owner.fenced?0:left)+",\"highWater\":"+q(std::to_string(owner.high_water))+
      ",\"inflight\":"+std::to_string(inflight+async_jobs)+",\"residuals\":"+std::to_string(residuals())+
      ",\"unknown\":"+(unknown_effect?"true":"false")+",\"resourceVersion\":"+q(std::to_string(resource_generation));
    if(token)out+=",\"leaseToken\":"+q(owner.token);
    out+=",\"resources\":[";bool first=true;
    for(const auto&r:resources){if(!first)out+=',';first=false;out+="{\"kind\":"+q(r.kind)+",\"id\":"+q(r.key)+",\"epoch\":"+q(std::to_string(r.epoch))+",\"generation\":"+q(std::to_string(r.generation))+",\"state\":"+q(r.state)+"}";}
    return out+"]}";
}
int reply(int fd,const char*id,const char*op,bool ok,const char*error,const std::string&extra={}) {
    std::string out="{\"t\":\"cmdResult\",\"id\":"+q(id?id:"")+",\"op\":"+q(op?op:"")+",\"ok\":"+(ok?"true":"false");
    if(error&&*error)out+=",\"error\":"+q(error);
    out+=extra;out+='}';if(deferred_reply){*deferred_reply=std::move(out);return 0;}return send_line(fd,out.c_str());
}
bool proof(const AdhControllerRequest&r) {
    uint64_t epoch=0;
    return owner.kind==Owner::DEVICE&&number(r.epoch,epoch)&&epoch==owner.epoch&&
       r.controller_id&&owner.id==r.controller_id&&r.token&&owner.token==r.token&&hex64(r.token)&&
       r.principal_id&&owner.principal==r.principal_id&&same_peer(peer,owner.peer);
}
bool expected(const AdhControllerRequest&r) {uint64_t v=0;return number(r.expected_version,v)&&v==version;}
bool expected_resources(const AdhControllerRequest&r) {uint64_t v=0;return number(r.expected_resource_version,v)&&v==resource_generation;}
uint32_t lease(const AdhControllerRequest&r) {return r.lease_ms?r.lease_ms:60000;}
bool lease_valid(const AdhControllerRequest&r) {return lease(r)>=1000&&lease(r)<=120000;}
bool acquire_owner(const AdhControllerRequest&r) {
    if(next_epoch==UINT64_MAX)return false;
    std::string token,id;if(!random_hex(token,32)||!random_hex(id,16))return false;
    clear_liveness_epoch(owner.epoch);
    uint64_t now=mono_ms();
    owner=Owner{};owner.kind=Owner::DEVICE;owner.principal=r.principal_id;owner.id=id;owner.token=token;
    owner.peer=peer;owner.epoch=++next_epoch;owner.expires=now+lease(r);owner.state="active";owner.claim_id=r.operation_id;
    bootstrap_open.store(false,std::memory_order_release);published_deadline.store(owner.expires,std::memory_order_relaxed);
    publish_liveness_locked(owner.epoch,owner.peer,now);
    published_epoch.store(owner.epoch,std::memory_order_release);
    ++version;wake_maintenance();return true;
}
Op*find_op(uint64_t epoch,uint64_t seq,const char*id) {
    for(auto&o:operations)if(o.epoch==epoch&&(o.seq==seq||(id&&o.id==id)))return &o;return nullptr;
}
std::string operation_json(const Op&o) {
    std::string out="{\"operationId\":"+q(o.id)+",\"operationSeq\":"+q(std::to_string(o.seq))+
       ",\"epoch\":"+q(std::to_string(o.epoch))+",\"intentFingerprint\":"+q(o.hash)+",\"state\":"+q(o.state)+
       ",\"mayHaveExecuted\":"+(o.state=="failed-before-dispatch"?"false":"true");
    if(!o.result.empty())out+=",\"response\":"+o.result;
    return out+'}';
}
bool room() {
    if(operations.size()<MAX_OPERATIONS)return true;
    auto i=std::find_if(operations.begin(),operations.end(),[](const Op&o){return o.state!="running"&&o.state!="unknown";});
    if(i==operations.end())return false;operations.erase(i);return true;
}
size_t result_bytes() {size_t n=0;for(const auto&o:operations)n+=o.result.size();return n;}
void trim_results() {
    size_t n=result_bytes();for(auto&o:operations)if(n>MAX_RESULTS&&o.state!="unknown"&&o.state!="running"){n-=o.result.size();o.result.clear();}
}
bool clean_resources(std::unique_lock<std::mutex>&guard,uint64_t epoch,bool all) {
    std::vector<Resource> attempted;cleanup_running=true;
    for(size_t pass=0;pass<=MAX_RESOURCES;pass++) {
        std::vector<Resource> pending;
        for(const auto&r:resources) {
            if((!all&&r.epoch!=epoch)||(r.state!="active"&&r.state!="residual"))continue;
            bool seen=false;for(const auto&a:attempted)if(a.epoch==r.epoch&&a.kind==r.kind&&a.key==r.key){seen=true;break;}
            if(!seen)pending.push_back(r);
        }
        if(pending.empty())break;
        guard.unlock();
        for(const auto&r:pending){int state=adh_controller_cleanup_resource(r.kind.c_str(),r.key.c_str(),r.epoch);adh_controller_resource_done(r.kind.c_str(),r.key.c_str(),r.epoch,state);attempted.push_back(r);}
        guard.lock();
    }
    cleanup_running=false;
    for(const auto&r:resources)if((all||r.epoch==epoch)&&(r.state=="active"||r.state=="residual"))return false;
    return !inflight&&!async_jobs;
}
}

extern "C" void adh_controller_hash(const void*b,size_t n,char out[65]) {
    AdhSha256 h;uint8_t digest[32];h.update(b,n);h.final(digest);auto s=adh_hex(digest,32);memcpy(out,s.c_str(),65);
}
extern "C" int adh_controller_peer_begin(pid_t pid,uid_t uid) {
    peer=Peer{};peer.pid=pid;peer.uid=uid;peer.ticks=ticks_of(pid);peer.pidfd=pidfd_of(pid);
    return uid==0&&pid>0&&same_peer(peer,peer)?0:-1;
}
extern "C" void adh_controller_peer_end(void) {peer=Peer{};}
extern "C" const char*adh_controller_peer_identity_mode(void) {
    return peer.pidfd>=0?"pidfd":!peer.ticks.empty()?"proc-starttime":"unavailable";
}
extern "C" int adh_controller_proof_valid(const AdhControllerRequest*r) {
    std::lock_guard<std::mutex>g(lock);expire();return r&&proof(*r)&&!owner.fenced;
}
extern "C" int adh_controller_random_token(char out[65]) {
    std::string token;if(!random_hex(token,32))return 0;memcpy(out,token.c_str(),65);return 1;
}
extern "C" uint64_t adh_controller_current_epoch(void) {return context_epoch;}
extern "C" uint64_t adh_controller_context_enter(uint64_t epoch) {uint64_t old=context_epoch;context_epoch=epoch;return old;}
extern "C" void adh_controller_context_leave(uint64_t old) {context_epoch=old;}
extern "C" int adh_controller_legacy_sender_allowed(void) {return local_legacy_generation!=0&&!local_dispatch;}
extern "C" uint64_t adh_controller_legacy_generation_current(void) {return local_legacy_generation;}

extern "C" int adh_controller_install_permitted(uint64_t epoch) {
    std::lock_guard<std::mutex>g(lock);expire();
    if(resources.size()>=MAX_RESOURCES)return 0;
    if(epoch==0)return bootstrap_open.load(std::memory_order_acquire)&&!owner.fenced&&(owner.kind==Owner::NONE||owner.kind==Owner::BOOTSTRAP);
    return owner.epoch==epoch&&!owner.fenced&&owner.state=="active";
}
extern "C" int adh_controller_epoch_active(uint64_t epoch) {
    if(!epoch)return bootstrap_open.load(std::memory_order_acquire)?1:0;
    if(published_epoch.load(std::memory_order_acquire)!=epoch)return 0;
    uint64_t now=mono_ms();
    uint64_t deadline=published_deadline.load(std::memory_order_relaxed);
    if(deadline&&now>=deadline)return 0;
    for(auto&s:liveness_slots) {
        if(s.active_epoch.load(std::memory_order_acquire)!=epoch)continue;
        uint64_t last=s.last_check_ms.load(std::memory_order_relaxed);
        uint64_t interval=s.pidfd>=0?10:25;
        if(now>=last+interval&&s.last_check_ms.compare_exchange_strong(last,now,std::memory_order_relaxed)) {
            s.readers.fetch_add(1,std::memory_order_seq_cst);
            if(s.active_epoch.load(std::memory_order_seq_cst)==epoch) {
                bool alive=false;
                if(s.pidfd>=0){pollfd p{s.pidfd,POLLIN,0};alive=poll(&p,1,0)==0;}
                else if(s.pid>0&&s.ticks[0])alive=ticks_of(s.pid)==s.ticks;
                if(!alive) {
                    uint64_t expected_slot=epoch;
                    s.active_epoch.compare_exchange_strong(expected_slot,0,std::memory_order_seq_cst);
                    uint64_t expected_pub=epoch;
                    published_epoch.compare_exchange_strong(expected_pub,0,std::memory_order_acq_rel);
                    wake_maintenance();
                }
            }
            s.readers.fetch_sub(1,std::memory_order_seq_cst);
        }
        break;
    }
    if(published_epoch.load(std::memory_order_acquire)!=epoch)return 0;
    deadline=published_deadline.load(std::memory_order_relaxed);
    return !deadline||now<deadline;
}
extern "C" void adh_controller_set_wake_fd(int fd) {
    maintenance_wake_fd.store(fd,std::memory_order_release);
}
extern "C" int adh_controller_maintenance_timeout_ms(void) {
    std::lock_guard<std::mutex>g(lock);expire();
    if(owner.kind==Owner::NONE||owner.fenced)return -1;
    uint64_t now=mono_ms();
    int wait_ms=owner.kind==Owner::DEVICE?50:-1;
    if(owner.expires) {
        uint64_t left=owner.expires>now?owner.expires-now:1;
        int lease_wait=left>50?50:(left?int(left):1);
        if(wait_ms<0||lease_wait<wait_ms)wait_ms=lease_wait;
    }
    return wait_ms;
}
extern "C" void adh_controller_maintenance(void) {
    std::lock_guard<std::mutex>g(lock);expire();
}
extern "C" int adh_controller_async_begin(uint64_t epoch) {
    std::lock_guard<std::mutex>g(lock);expire();
    if(epoch&& (owner.epoch!=epoch||owner.fenced))return 0;
    if(!epoch&&owner.kind!=Owner::NONE&&owner.kind!=Owner::BOOTSTRAP)return 0;
    if(!epoch&&(!bootstrap_open.load(std::memory_order_acquire)||owner.fenced))return 0;
    ++async_jobs;return 1;
}
extern "C" void adh_controller_async_end(uint64_t epoch) {
    std::lock_guard<std::mutex>g(lock);(void)epoch;if(async_jobs)--async_jobs;
    if(owner.fenced&&!async_jobs&&!inflight&&owner.state=="unknown")owner.state="residual";
}
extern "C" void adh_controller_resource(const char*kind,const char*key,uint64_t epoch) {
    std::lock_guard<std::mutex>g(lock);
    for(auto&r:resources)if(r.kind==kind&&r.key==key&&r.epoch==epoch){r.state="active";r.generation=++resource_generation;return;}
    if(resources.size()>=MAX_RESOURCES){unknown_effect=true;owner.state="unknown";return;}
    resources.push_back({epoch,++resource_generation,kind,key,"active"});
    if(!epoch&&owner.kind==Owner::NONE){owner.kind=Owner::BOOTSTRAP;owner.state="bootstrap";++version;}
}
extern "C" void adh_controller_resource_done(const char*kind,const char*key,uint64_t epoch,int restored) {
    std::lock_guard<std::mutex>g(lock);for(auto&r:resources)if(r.kind==kind&&r.key==key&&r.epoch==epoch){r.state=restored==2?"inert-retained":restored?"revoked":"residual";r.generation=++resource_generation;}
}
extern "C" int adh_controller_resource_allowed(const char*prefix,const char*key,uint64_t epoch) {
    std::lock_guard<std::mutex>g(lock);size_t n=strlen(prefix);
    for(const auto&r:resources)if(!r.kind.compare(0,n,prefix)&&(!key||r.key==key)&&r.epoch!=epoch&&
        (r.state=="active"||r.state=="residual"))return 0;
    return 1;
}
extern "C" void adh_controller_resource_done_prefix(const char*prefix,const char*key,uint64_t epoch,int state) {
    std::lock_guard<std::mutex>g(lock);size_t n=strlen(prefix);
    for(auto&r:resources)if(!r.kind.compare(0,n,prefix)&&r.key==key&&r.epoch==epoch){r.state=state==2?"inert-retained":state?"revoked":"residual";r.generation=++resource_generation;}
}
extern "C" void adh_controller_bootstrap_effect(const char*source) {adh_controller_resource("bootstrap",source,0);}

extern "C" int adh_controller_control(int fd,const char*id,const char*op,const AdhControllerRequest*rptr) {
    DeferredReply output(fd);
    if(!rptr)return reply(fd,id,op,false,"INVALID_REQUEST");const auto&r=*rptr;
    std::unique_lock<std::mutex>g(lock);expire();
    if(!same_peer(peer,peer))return reply(fd,id,op,false,"BROKER_IDENTITY_UNAVAILABLE");
    if(!strcmp(op,"controller_status"))return reply(fd,id,op,true,nullptr,",\"controller\":"+description());
    if(!strcmp(op,"operation_get")) {
        uint64_t e=0,s=0;if(!number(r.epoch,e)||!number(r.operation_seq,s)||!label(r.operation_id,128))return reply(fd,id,op,false,"INVALID_REQUEST");
        Op*o=find_op(e,s,r.operation_id);
        if(!o||o->seq!=s||o->id!=r.operation_id)return reply(fd,id,op,false,"RESULT_EXPIRED",",\"doNotReplay\":true");
        if(!r.principal_id||o->principal!=r.principal_id)return reply(fd,id,op,false,"PRINCIPAL_MISMATCH");
        return reply(fd,id,op,true,nullptr,",\"operation\":"+operation_json(*o));
    }
    if(!label(r.principal_id,128)||!label(r.operation_id,128))return reply(fd,id,op,false,"INVALID_REQUEST");
    if(!strcmp(op,"controller_acquire")) {
        if(!lease_valid(r))return reply(fd,id,op,false,"INVALID_LEASE");
        if(owner.kind==Owner::DEVICE&&owner.claim_id==r.operation_id&&owner.principal==r.principal_id&&same_peer(peer,owner.peer)) {
            if(owner.fenced)return reply(fd,id,op,false,"LEASE_EXPIRED");
            return reply(fd,id,op,true,nullptr,",\"controller\":"+description(true));
        }
        if(!expected(r))return reply(fd,id,op,false,"CONTROLLER_VERSION_CHANGED",",\"controller\":"+description());
        if(owner.kind!=Owner::NONE||residuals()||unknown_effect||inflight||async_jobs||cleanup_running)return reply(fd,id,op,false,"CONTROLLER_BUSY",",\"controller\":"+description());
        if(!acquire_owner(r))return reply(fd,id,op,false,"ENTROPY_OR_EPOCH_UNAVAILABLE");
        return reply(fd,id,op,true,nullptr,",\"controller\":"+description(true));
    }
    if(!strcmp(op,"controller_renew")) {
        if(!proof(r))return reply(fd,id,op,false,"CONTROLLER_PROOF_INVALID");
        if(owner.fenced)return reply(fd,id,op,false,"LEASE_EXPIRED");
        uint64_t s=0;if(!lease_valid(r)||!number(r.operation_seq,s)||!s)return reply(fd,id,op,false,"INVALID_REQUEST");
        if(s==owner.renew_seq) {
            if(owner.renew_id!=r.operation_id||owner.renew_ms!=lease(r))return reply(fd,id,op,false,"OPERATION_CONFLICT");
            return reply(fd,id,op,true,nullptr,",\"controller\":"+description()+",\"renewedUntilMonoMs\":"+q(std::to_string(owner.renew_deadline)));
        }
        if(s!=owner.renew_seq+1)return reply(fd,id,op,false,"RENEW_SEQUENCE_MISMATCH");
        uint64_t now=mono_ms();
        owner.renew_seq=s;owner.renew_id=r.operation_id;owner.renew_ms=lease(r);owner.expires=now+lease(r);owner.renew_deadline=owner.expires;
        touch_liveness_locked(owner.epoch,now);
        published_deadline.store(owner.expires,std::memory_order_release);
        wake_maintenance();
        return reply(fd,id,op,true,nullptr,",\"controller\":"+description()+",\"renewedUntilMonoMs\":"+q(std::to_string(owner.renew_deadline)));
    }
    if(!strcmp(op,"controller_recover")) {
        if(!expected(r))return reply(fd,id,op,false,"CONTROLLER_VERSION_CHANGED",",\"controller\":"+description());
        if(!expected_resources(r))return reply(fd,id,op,false,"STALE_RESOURCE_VERSION",",\"controller\":"+description());
        if(!r.acknowledge||!r.disposition||(strcmp(r.disposition,"retain")&&strcmp(r.disposition,"cleanup"))||!lease_valid(r))return reply(fd,id,op,false,"EXPLICIT_RECOVERY_REQUIRED");
        if(inflight||async_jobs||cleanup_running)return reply(fd,id,op,false,"INFLIGHT_UNRESOLVED",",\"controller\":"+description());
        owner.fenced=true;clear_liveness_epoch(owner.epoch);published_epoch.store(0,std::memory_order_release);bootstrap_open.store(false,std::memory_order_release);
        if(!strcmp(r.disposition,"cleanup")) {
            owner.state="recovering";++version;
            if(!clean_resources(g,0,true)){owner.state="residual";++version;return reply(fd,id,op,false,"RESIDUAL_REMAINS",",\"controller\":"+description());}
        }
        /* Historical unknown and resource rows are deliberately retained.  New
         * owner does not gain permission to clean the previous epoch's rows. */
        if(!acquire_owner(r))return reply(fd,id,op,false,"ENTROPY_OR_EPOCH_UNAVAILABLE");
        return reply(fd,id,op,true,nullptr,",\"controller\":"+description(true)+",\"retainedPreviousEffects\":true");
    }
    if(strcmp(op,"controller_revoke"))return reply(fd,id,op,false,"UNSUPPORTED_OPERATION");
    if(!proof(r))return reply(fd,id,op,false,"CONTROLLER_PROOF_INVALID");
    if(!expected(r))return reply(fd,id,op,false,"CONTROLLER_VERSION_CHANGED",",\"controller\":"+description());
    if(!r.cleanup||strcmp(r.cleanup,"owned-only"))return reply(fd,id,op,false,"INVALID_CLEANUP");
    owner.fenced=true;owner.state=(inflight||async_jobs)?"unknown":"revoking";++version;
    clear_liveness_epoch(owner.epoch);
    published_epoch.store(0,std::memory_order_release);
    if(inflight||async_jobs){unknown_effect=true;return reply(fd,id,op,false,"INFLIGHT_UNRESOLVED",",\"controller\":"+description());}
    uint64_t epoch=owner.epoch;uint64_t start_resources=resource_generation;
    bool complete=clean_resources(g,epoch,false);
    if(owner.epoch!=epoch)return reply(fd,id,op,false,"CONTROLLER_CHANGED");
    owner.state=complete?"released":"residual";
    if(owner.state=="released"&&!unknown_effect){owner.kind=Owner::NONE;owner.state="idle";}
    ++version;return reply(fd,id,op,true,nullptr,",\"controller\":"+description()+",\"cleanupComplete\":"+(complete?"true":"false")+",\"cleanupStartResourceVersion\":"+q(std::to_string(start_resources))+",\"cleanupEndResourceVersion\":"+q(std::to_string(resource_generation)));
}

extern "C" int adh_controller_dispatch(int fd,const char*id,const char*op,const char*action,int releases,
 const char*canonical,const char*line,const AdhControllerRequest*rptr) {
    DeferredReply output(fd);
    if(!rptr)return reply(fd,id,"controller_dispatch",false,"INVALID_REQUEST");const auto&r=*rptr;
    int mode=adh_command_mode(op,action,releases);
    std::unique_lock<std::mutex>g(lock);expire();
    if(!proof(r))return reply(fd,id,"controller_dispatch",false,"CONTROLLER_PROOF_INVALID");
    if(owner.fenced)return reply(fd,id,"controller_dispatch",false,"LEASE_EXPIRED");
    bool metadata=(r.operation_id&&*r.operation_id)||(r.operation_seq&&*r.operation_seq)||(r.fingerprint&&*r.fingerprint);
    uint64_t epoch=owner.epoch,seq=0;bool effect=mode==ADH_MODE_EFFECT||metadata;
    const char*rejection=mode==ADH_MODE_UNKNOWN?"UNSUPPORTED_OPERATION":
        mode==ADH_MODE_LEGACY_POP?"USE_BULK_EVENTS":
        metadata&&mode!=ADH_MODE_EFFECT?"PURE_READ_REQUIRES_READ_ROUTE":nullptr;
    if(!effect&&rejection)return reply(fd,id,"controller_dispatch",false,rejection);
    if(effect) {
        char hash[65];adh_controller_hash(canonical,strlen(canonical),hash);
        if(!label(r.operation_id,128)||!number(r.operation_seq,seq)||!seq||!hex64(r.fingerprint)||strcmp(hash,r.fingerprint))return reply(fd,id,"controller_dispatch",false,"INVALID_OPERATION_INTENT");
        Op*previous=find_op(epoch,seq,r.operation_id);
        if(previous) {
            if(previous->id!=r.operation_id||previous->seq!=seq||previous->hash!=hash)return reply(fd,id,"controller_dispatch",false,"OPERATION_CONFLICT");
            if(previous->result.empty()&&previous->state!="running"&&previous->state!="unknown")return reply(fd,id,"controller_dispatch",false,"RESULT_EXPIRED",",\"doNotReplay\":true");
            return reply(fd,id,"controller_dispatch",true,nullptr,",\"operation\":"+operation_json(*previous)+",\"deduplicated\":true");
        }
        if(seq<=owner.high_water)return reply(fd,id,"controller_dispatch",false,"RESULT_EXPIRED",",\"doNotReplay\":true");
        /* A broker may burn a sequence before an invalid envelope reaches this
         * layer. Monotonic holes are permanently non-replayable, not a reason
         * to roll back/reuse a possibly dispatched sequence or strand a lease. */
        if(!room())return reply(fd,id,"controller_dispatch",false,"OPERATION_CAPACITY");
        owner.high_water=seq;operations.push_back({epoch,seq,r.operation_id,hash,owner.principal,"running",{}});
        if(!rejection&&(inflight||cleanup_running))rejection="BUSY";
        if(rejection) {
            Op&entry=operations.back();entry.state="failed-before-dispatch";
            entry.result="{\"t\":\"cmdResult\",\"id\":"+q(id?id:"")+",\"op\":"+q(op?op:"")+",\"ok\":false,\"error\":"+q(rejection)+"}";
            trim_results();return reply(fd,id,"controller_dispatch",true,nullptr,",\"operation\":"+operation_json(entry)+
                ",\"operationId\":"+q(r.operation_id)+",\"operationSeq\":"+q(r.operation_seq)+",\"intentFingerprint\":"+q(r.fingerprint));
        }
    }
    if(inflight||cleanup_running)return reply(fd,id,"controller_dispatch",false,"BUSY");
    ++inflight;g.unlock();
    uint64_t old=context_epoch;context_epoch=epoch;bool previous_local=local_dispatch;local_dispatch=true;
    adh_frame_capture_begin(fd,MAX_RESULT);
    int rc=adh_command_dispatch(fd,line,1);
    char*result=nullptr;size_t length=0;int captured=adh_frame_capture_end(&result,&length);
    local_dispatch=previous_local;context_epoch=old;
    g.lock();if(inflight)--inflight;expire();
    std::string response=result?std::string(result,length):std::string{};free(result);
    if(!effect) {
        g.unlock();if(rc==ADH_COMMAND_BUSY)return reply(fd,id,"controller_dispatch",false,"BUSY");
        if(captured||response.empty())return reply(fd,id,"controller_dispatch",false,"RESULT_UNAVAILABLE");
        return reply(fd,id,"controller_dispatch",true,nullptr,",\"response\":"+response);
    }
    Op*entry=find_op(epoch,seq,r.operation_id);
    if(!entry){unknown_effect=true;return reply(fd,id,"controller_dispatch",false,"OPERATION_STATE_LOST");}
    if(rc==ADH_COMMAND_BUSY)entry->state="failed-before-dispatch";
    else if(captured||response.empty()){entry->state="unknown";unknown_effect=true;}
    else {entry->state="succeeded";entry->result=response;}
    /* A normal handler failure can have partial effects. Preserve its exact
     * response and do not call it failed-before-dispatch. */
    if(!entry->result.empty()&&entry->result.find("\"ok\":false")!=std::string::npos)entry->state="partial";
    trim_results();std::string operation=operation_json(*entry);
    return reply(fd,id,"controller_dispatch",true,nullptr,",\"operation\":"+operation+
        ",\"operationId\":"+q(r.operation_id)+",\"operationSeq\":"+q(r.operation_seq)+",\"intentFingerprint\":"+q(r.fingerprint));
}

extern "C" uint64_t adh_controller_legacy_begin(int fd) {
    (void)fd;std::lock_guard<std::mutex>g(lock);if(legacy_generation==UINT64_MAX)return 0;
    local_legacy_generation=++legacy_generation;return local_legacy_generation;
}
extern "C" int adh_controller_legacy_authorize(int fd,const char*id,const char*op,const char*action,int releases) {
    DeferredReply output(fd);
    int mode=adh_command_mode(op,action,releases);if(mode==ADH_MODE_SAFE_READ)return 1;
    if(mode==ADH_MODE_UNKNOWN)return 1; // existing unknown-op behavior, no dispatch branch
    std::lock_guard<std::mutex>g(lock);expire();
    if(!local_legacy_generation)return reply(fd,id,op,false,"LEGACY_CONTEXT_REQUIRED"),0;
    if(owner.kind==Owner::NONE&&!unknown_effect&&!residuals()&&!cleanup_running) {
        if(next_epoch==UINT64_MAX)return reply(fd,id,op,false,"EPOCH_EXHAUSTED"),0;
        clear_liveness_epoch(owner.epoch);
        owner=Owner{};owner.kind=Owner::LEGACY;owner.epoch=++next_epoch;owner.id="legacy:"+std::to_string(local_legacy_generation);
        owner.principal=owner.id;owner.state="active";owner.legacy_generation=local_legacy_generation;++version;
        bootstrap_open.store(false,std::memory_order_release);published_deadline.store(0,std::memory_order_relaxed);published_epoch.store(owner.epoch,std::memory_order_release);
    }
    if(owner.kind!=Owner::LEGACY||owner.legacy_generation!=local_legacy_generation||owner.fenced)return reply(fd,id,op,false,"CONTROLLER_REQUIRED"),0;
    ++inflight;legacy_inflight=true;
    context_epoch=owner.epoch;
    if(mode==ADH_MODE_EFFECT||mode==ADH_MODE_LEGACY_POP) {
        /* Legacy has no operation IDs: a lost reply can never be safely replayed. */
        bool found=false;for(auto&r:resources)if(r.epoch==owner.epoch&&r.kind=="legacy-effects")found=true;
        if(!found&&resources.size()<MAX_RESOURCES)resources.push_back({owner.epoch,++resource_generation,"legacy-effects","unconfirmed-legacy-effects","residual"});
    }
    return 1;
}
extern "C" void adh_controller_legacy_complete(void) {
    if(!legacy_inflight)return;
    std::lock_guard<std::mutex>g(lock);if(inflight)--inflight;legacy_inflight=false;expire();
}
extern "C" void adh_controller_legacy_end(int fd,uint64_t generation) {
    adh_controller_legacy_complete();
    uint64_t epoch=0;bool owns=false;{
        std::lock_guard<std::mutex>g(lock);
        owns=owner.kind==Owner::LEGACY&&owner.legacy_generation==generation;
        if(owns){epoch=owner.epoch;owner.fenced=true;owner.state="residual";published_epoch.store(0,std::memory_order_release);if(!active_resources(epoch)&&!unknown_effect){owner.kind=Owner::NONE;owner.state="idle";}++version;}
    }
    if(owns)adh_capture_sender_stop_owned(fd,generation,epoch,1);
    local_legacy_generation=0;context_epoch=0;
}

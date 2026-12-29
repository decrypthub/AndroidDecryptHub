#include "agent_internal.h"
#include "runtime_control.h"
#include "../trace/qbdi_trace.h"
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <sys/stat.h>

#define TRANSFERS 8
struct Transfer {int active,fd;char id[65];unsigned long long epoch,deadline;struct stat version;};
static struct Transfer transfers[TRANSFERS];
static pthread_mutex_t transfer_lock=PTHREAD_MUTEX_INITIALIZER;
static void transfer_error(int fd,const char *id,const char *op,const char *error) {
    char ij[128],out[512];json_escape(id,ij,sizeof(ij));snprintf(out,sizeof(out),"{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"%s\",\"ok\":false,\"error\":\"%s\"}",ij,op,error);send_line(fd,out);
}
static int same_version(const struct stat*a,const struct stat*b) {
    return a->st_dev==b->st_dev&&a->st_ino==b->st_ino&&a->st_size==b->st_size&&
       a->st_mtim.tv_sec==b->st_mtim.tv_sec&&a->st_mtim.tv_nsec==b->st_mtim.tv_nsec&&
       a->st_ctim.tv_sec==b->st_ctim.tv_sec&&a->st_ctim.tv_nsec==b->st_ctim.tv_nsec;
}
static void expired_locked(void) {
    unsigned long long now=(unsigned long long)now_ns();
    for(int i=0;i<TRANSFERS;i++)if(transfers[i].active&&now>=transfers[i].deadline) {
        close(transfers[i].fd);transfers[i].active=0;
        adh_controller_resource_done("file-transfer",transfers[i].id,transfers[i].epoch,1);
    }
}
void adh_cmd_bulk_prepare(int fd,const char *id,const char *request) {
    char source[16]="",path[2048]="";json_get_str(request,"source",source,sizeof(source));json_get_str(request,"path",path,sizeof(path));
    unsigned long long epoch=adh_controller_current_epoch();
    if(strcmp(source,"file")||!path[0]||strlen(path)>=sizeof(path)-1||!adh_controller_install_permitted(epoch)){transfer_error(fd,id,"bulk_prepare","INVALID_PREPARE");return;}
    const char *error=NULL;adh_fs_local_scope_begin();int file=adh_fs_open_local_regular(path,&error);adh_fs_local_scope_end();
    if(file<0){transfer_error(fd,id,"bulk_prepare",error?error:"FILE_OPEN_FAILED");return;}
    struct stat identity;if(fstat(file,&identity)||identity.st_size<0){close(file);transfer_error(fd,id,"bulk_prepare","FILE_IDENTITY_UNAVAILABLE");return;}
    char ticket[65];if(!adh_controller_random_token(ticket)){close(file);transfer_error(fd,id,"bulk_prepare","ENTROPY_UNAVAILABLE");return;}
    pthread_mutex_lock(&transfer_lock);expired_locked();int slot=-1;for(int i=0;i<TRANSFERS;i++)if(!transfers[i].active){slot=i;break;}
    if(slot<0){pthread_mutex_unlock(&transfer_lock);close(file);transfer_error(fd,id,"bulk_prepare","TRANSFER_CAPACITY");return;}
    struct Transfer*t=&transfers[slot];t->active=1;t->fd=file;t->epoch=epoch;t->deadline=(unsigned long long)now_ns()+120000000000ULL;t->version=identity;memcpy(t->id,ticket,65);
    pthread_mutex_unlock(&transfer_lock);adh_controller_resource("file-transfer",ticket,epoch);
    if(!adh_controller_install_permitted(epoch)){adh_bulk_release_owned(ticket,epoch);transfer_error(fd,id,"bulk_prepare","CONTROLLER_FENCED");return;}
    char ij[128],out[1024];json_escape(id,ij,sizeof(ij));snprintf(out,sizeof(out),"{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"bulk_prepare\",\"ok\":true,\"source\":\"file\",\"transferId\":\"%s\",\"size\":\"%llu\",\"inode\":\"%llu\",\"device\":\"%llu\",\"expiresInMs\":120000,\"maxChunkBytes\":65536,\"consistency\":\"fixed-inode-live-version-checked\"}",ij,ticket,(unsigned long long)identity.st_size,(unsigned long long)identity.st_ino,(unsigned long long)identity.st_dev);send_line(fd,out);
}
int adh_bulk_release_owned(const char *ticket,unsigned long long epoch) {
    int found=0;pthread_mutex_lock(&transfer_lock);
    for(int i=0;i<TRANSFERS;i++)if(transfers[i].active&&!strcmp(transfers[i].id,ticket)&&transfers[i].epoch==epoch){close(transfers[i].fd);transfers[i].active=0;found=1;break;}
    pthread_mutex_unlock(&transfer_lock);if(found)adh_controller_resource_done("file-transfer",ticket,epoch,1);return found;
}
void adh_cmd_bulk_release(int fd,const char *id,const char *request) {
    char ticket[65]="";json_get_str(request,"transferId",ticket,sizeof(ticket));
    if(strlen(ticket)!=64||!adh_bulk_release_owned(ticket,adh_controller_current_epoch())){transfer_error(fd,id,"bulk_release","TRANSFER_NOT_OWNED");return;}
    char ij[128],out[320];json_escape(id,ij,sizeof(ij));snprintf(out,sizeof(out),"{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"bulk_release\",\"ok\":true,\"released\":true}",ij);send_line(fd,out);
}
void adh_cmd_bulk_file(int fd,const char *id,const char *ticket,unsigned long long offset,size_t size) {
    unsigned long long epoch=adh_controller_current_epoch();struct stat version;int file=-1;
    if(strlen(ticket)!=64||!size||size>65536||offset>LLONG_MAX){transfer_error(fd,id,"bulk_read","INVALID_FILE_RANGE");return;}
    pthread_mutex_lock(&transfer_lock);expired_locked();
    for(int i=0;i<TRANSFERS;i++)if(transfers[i].active&&!strcmp(transfers[i].id,ticket)&&transfers[i].epoch==epoch){file=fcntl(transfers[i].fd,F_DUPFD_CLOEXEC,0);version=transfers[i].version;break;}
    pthread_mutex_unlock(&transfer_lock);
    if(file<0){transfer_error(fd,id,"bulk_read","TRANSFER_NOT_OWNED");return;}
    struct stat before,after;if(fstat(file,&before)||!same_version(&version,&before)||offset>(unsigned long long)version.st_size){close(file);transfer_error(fd,id,"bulk_read","SOURCE_CHANGED");return;}
    size_t wanted=size;unsigned long long left=(unsigned long long)version.st_size-offset;if(left<wanted)wanted=(size_t)left;
    unsigned char *bytes=malloc(wanted?wanted:1);char *encoded=malloc(wanted*4/3+8);
    if(!bytes||!encoded){close(file);free(bytes);free(encoded);send_oom(fd,id,"bulk_read");return;}
    ssize_t n=pread(file,bytes,wanted,(off_t)offset);int stable=!fstat(file,&after)&&same_version(&version,&after);close(file);
    if(n<0||!stable){free(bytes);free(encoded);transfer_error(fd,id,"bulk_read",stable?"FILE_READ_FAILED":"SOURCE_CHANGED");return;}
    b64_encode(bytes,(size_t)n,encoded);free(bytes);char ij[128];json_escape(id,ij,sizeof(ij));size_t cap=strlen(encoded)+1024;char *out=malloc(cap);
    if(out){snprintf(out,cap,"{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"bulk_read\",\"ok\":true,\"source\":\"file\",\"transferId\":\"%s\",\"offset\":\"%llu\",\"nextOffset\":\"%llu\",\"totalBytes\":\"%llu\",\"read\":%zd,\"complete\":%s,\"eof\":%s,\"consistency\":\"fixed-inode-live-version-checked\",\"b64\":\"%s\"}",ij,ticket,offset,offset+(unsigned long long)n,(unsigned long long)version.st_size,n,(size_t)n==wanted?"true":"false",offset+(unsigned long long)n==(unsigned long long)version.st_size?"true":"false",encoded);send_line(fd,out);free(out);}else send_oom(fd,id,"bulk_read");free(encoded);
}
void adh_cmd_bulk_trace(int fd,const char *id,unsigned long long trace_id,unsigned long long offset,int limit,const char *format) {
    int bin=(format&&strcmp(format,"bin")==0)?1:0;
    int max_limit=bin?4096:128;
    if(offset>INT_MAX||limit<1||limit>max_limit){transfer_error(fd,id,"bulk_read","INVALID_TRACE_RANGE");return;}
    // Device validateTracePage enforces <= 33280B on JSON pages while binary pages carry up to ~49KB Base64.
    int body_cap=bin?60000:30000;
    size_t out_cap=(size_t)body_cap+512;
    char *body=malloc((size_t)body_cap),*out=malloc(out_cap);if(!body||!out){free(body);free(out);send_oom(fd,id,"bulk_read");return;}
    int result=adh_qbdi_read_ex(trace_id,(int)offset,limit,0,bin,body,body_cap);char ij[128];json_escape(id,ij,sizeof(ij));
    snprintf(out,out_cap,"{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"bulk_read\",\"source\":\"trace\",%s}",ij,body);(void)result;send_line(fd,out);free(out);free(body);
}

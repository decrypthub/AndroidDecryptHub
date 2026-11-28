#include "runtime_control.h"
#include "agent_internal.h"
#include "../capture/capture.h"
#include "../hook/native_hooks.h"
#include "../hook/java_lsplant.h"
#include "../hook/hw_watch.h"
#include "../runtime/jni.h"
#include "../runtime/dlopen_watch.h"
#include "../trace/qbdi_trace.h"

int adh_controller_cleanup_resource(const char *kind,const char *key,uint64_t epoch) {
    uint64_t previous=adh_controller_context_enter(epoch);
    int result=0;
    if(!strncmp(kind,"native-",7)) {
        char error[512]="";
        result=adh_native_hook_unhook((int)strtol(key,NULL,10),0,error,sizeof(error));
        if(result&&strcmp(kind,"native-got"))result=2; /* inactive, retained patch/pool */
    } else if(!strcmp(kind,"java-manual")||!strcmp(kind,"java-capture")) {
#ifdef ADH_HAVE_LSPLANT
        int attached=0;JNIEnv *env=adh_jni_attach(&attached);
        if(env)result=adh_javahook_set_enabled(env,(int)strtol(key,NULL,10),
            !strcmp(kind,"java-capture")?ADH_JAVA_OWNER_CAPTURE:ADH_JAVA_OWNER_MANUAL,0)?2:0;
        if(attached)adh_jni_detach(attached);
#endif
    } else if(!strcmp(kind,"capture")) {
        char *body=NULL;size_t length=0;
        adh_frame_capture_begin(-7,65536);
        adh_cmd_capture_stop(-7,"owner-cleanup");
        if(!adh_frame_capture_end(&body,&length)&&body&&strstr(body,"\"ok\":true"))result=1;
        free(body);
    } else if(!strcmp(kind,"module-watch")) {
        char *body=NULL;size_t length=0;
        adh_frame_capture_begin(-7,65536);adh_cmd_module_watch(-7,"owner-cleanup","stop");
        if(!adh_frame_capture_end(&body,&length)&&body&&strstr(body,"\"ok\":true"))result=2;
        free(body);
    } else if(!strcmp(kind,"hardware-watch")) {
        char body[4096];int rc=adh_hw_watch_cmd("clear","",8,"",(int)strtol(key,NULL,10),body,sizeof(body));
        result=rc==0&&strstr(body,"\"ok\":true")?1:0;
    } else if(!strcmp(kind,"file-transfer")) {
        result=adh_bulk_release_owned(key,epoch);
    } else if(!strcmp(kind,"trace")) {
        char body[4096];result=adh_qbdi_read(strtoull(key,NULL,10),0,1,1,body,sizeof(body))>=0;
    }
    /* JNI/inline ownership which cannot be proved, bootstrap receipts and
     * irreversible legacy effects deliberately remain residual. No global
     * unhook(0), target-thread cancellation or blind saved-byte write occurs. */
    adh_controller_context_leave(previous);return result;
}

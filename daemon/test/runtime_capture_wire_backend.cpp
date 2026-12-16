// Compile the whole shipping Java policy/worker/handler TU. JNI/ART is an explicit
// unavailable boundary in these wire tests; no method is installed or executed.
#include <unistd.h>
#include <sched.h>
// No Android loader can appear at this fixture boundary. Exhaust the unchanged
// worker retry count without forty unrelated 250ms sleeps; publication/lease
// barriers in the C fixture retain their real clocks and delays.
static int fixture_unavailable_jni_backoff(useconds_t){sched_yield();return 0;}
#define usleep fixture_unavailable_jni_backoff
#include "hook/java_crypto.cpp"
#undef usleep
#include <cassert>
// JNI/ART is unavailable here, but stop still takes the shipping install fence.
// Use a real mutex adapter instead of suppressing serialization or aborting.
static pthread_mutex_t fixture_install_lock = PTHREAD_MUTEX_INITIALIZER;
extern "C" void adh_javahook_install_lock(void){pthread_mutex_lock(&fixture_install_lock);}
extern "C" void adh_javahook_install_unlock(void){pthread_mutex_unlock(&fixture_install_lock);}
extern "C" void adh_fixture_java_catalog(void){AdhCryptoMethod a;a.cls="java.security.MessageDigest";a.method="digest";a.params="[B";a.mode=5;a.families=ADH_CF_DIGEST;AdhCryptoMethod b=a;b.params="";assert(!g_registry.publish({a,b},false));}
extern "C" JNIEnv*adh_jni_attach(int*attached){*attached=0;return nullptr;}
extern "C" void adh_jni_detach(int){}

// Compile the whole shipping Java policy/worker/handler TU. JNI/ART is an explicit
// unavailable boundary in these wire tests; no method is installed or executed.
#include "hook/java_crypto.cpp"
#include <cassert>
extern "C" void adh_fixture_java_catalog(void){AdhCryptoMethod a;a.cls="java.security.MessageDigest";a.method="digest";a.params="[B";a.mode=5;a.families=ADH_CF_DIGEST;AdhCryptoMethod b=a;b.params="";assert(!g_registry.publish({a,b},false));}
extern "C" JNIEnv*adh_jni_attach(int*attached){*attached=0;return nullptr;}
extern "C" void adh_jni_detach(int){}

// The complete shipping crypto TU, not substring-selected functions.
// The only substituted command is the JNI/ART installer boundary.
#define adh_javahook_hook_method_owned fixture_install_owned
#include "hook/java_crypto.cpp"
#undef adh_javahook_hook_method_owned
#include "java_control_fixture.h"
#include <cassert>
#define ADH_HAS_REGISTRY 1
int kicks=0,installs=0,enables=0,clears=0;
bool env_available=true,env_exception=false,control_failure=false;
static bool fail_install=false,stop_during_install=false,family_during_install=false,exit_race=false;
static std::string wire;
extern "C" int send_line(int,const char*s){wire=s;return 0;}
extern "C" int __android_log_print(int,const char*,const char*,...){return 0;}
extern "C" int __wrap_pthread_create(pthread_t*t,const pthread_attr_t*,void*(*)(void*),void*){*t=1;kicks++;return 0;}
extern "C" int __wrap_pthread_detach(pthread_t){return 0;}
extern "C" int __wrap_usleep(useconds_t){return 0;}
extern "C" void __real_adh_javahook_install_unlock();
extern "C" void __wrap_adh_javahook_install_unlock(){__real_adh_javahook_install_unlock();if(exit_race){exit_race=false;g_registry.set_running(true);}}
static int next_id=1;
extern "C" int fixture_install_owned(JNIEnv*,int owner,const char*,const char*,const char*,int,const char*,int,const char*,int,int,int*out,char*error,size_t cap){
 assert(!pthread_mutex_trylock(&g_crypto_lock));pthread_mutex_unlock(&g_crypto_lock);installs++;
 if(fail_install){*out=0;std::snprintf(error,cap,"fixture install refused");return 0;}
 int id=next_id++;assert(id<=64);fixture_seed(id-1,id,owner,new MockBridge,false);*out=id;
 if(stop_during_install){stop_during_install=false;g_registry.set_running(false);}
 if(family_during_install){family_during_install=false;g_registry.set_families(0);}
 return 1;
}
static void fail(const char*s){std::fprintf(stderr,"FAIL %s\n",s);std::exit(1);}
#define CHECK(v) do{if(!(v))fail(#v);}while(0)
#if ADH_HAS_REGISTRY
static AdhCryptoMethod method(const char*cls,const char*name,const char*params,int mode,unsigned family) {
 AdhCryptoMethod m;m.cls=cls;m.method=name;m.params=params;m.mode=mode;m.families=family;return m;
}
static std::vector<AdhCryptoMethod> sample() {return {
 method("java.security.MessageDigest","digest","",5,ADH_CF_DIGEST),
 method("java.security.MessageDigest","digest","[B",5,ADH_CF_DIGEST),
 method("java.security.MessageDigest","digest","[B,int,int",5,ADH_CF_DIGEST),
 method("java.security.MessageDigest","update","byte",9,ADH_CF_DIGEST),
 method("java.security.MessageDigest","update","[B",9,ADH_CF_DIGEST),
 method("java.security.MessageDigest","update","[B,int,int",9,ADH_CF_DIGEST),
 method("java.security.MessageDigest","update","java.nio.ByteBuffer",9,ADH_CF_DIGEST),
 method("java.security.MessageDigest","reset","",10,ADH_CF_DIGEST),
 method("java.security.MessageDigest","getInstance","java.lang.String",11,ADH_CF_DIGEST),
 method("java.security.MessageDigest","getInstance","java.lang.String,java.lang.String",11,ADH_CF_DIGEST),
 method("java.security.MessageDigest","getInstance","java.lang.String,java.security.Provider",11,ADH_CF_DIGEST),
 method("java.security.MessageDigest","clone","",12,ADH_CF_DIGEST),
 method("javax.crypto.Mac","init","java.security.Key",3,ADH_CF_HMAC),
 method("javax.crypto.Mac","init","java.security.Key,java.security.spec.AlgorithmParameterSpec",3,ADH_CF_HMAC),
 method("javax.crypto.Mac","doFinal","",4,ADH_CF_HMAC),
 method("javax.crypto.Mac","doFinal","[B",4,ADH_CF_HMAC),
 method("javax.crypto.Mac","doFinal","[B,int",4,ADH_CF_HMAC),
 method("javax.crypto.Mac","update","byte",13,ADH_CF_HMAC),
 method("javax.crypto.Mac","update","[B",13,ADH_CF_HMAC),
 method("javax.crypto.Mac","update","[B,int,int",13,ADH_CF_HMAC),
 method("javax.crypto.Mac","update","java.nio.ByteBuffer",13,ADH_CF_HMAC),
 method("javax.crypto.Mac","reset","",14,ADH_CF_HMAC),
 method("javax.crypto.Mac","clone","",16,ADH_CF_HMAC),
 method("javax.crypto.Cipher","init","int,java.security.Key",1,ADH_CF_SYMMETRIC|ADH_CF_AEAD),
 method("javax.crypto.Cipher","init","int,java.security.Key,java.security.SecureRandom",1,ADH_CF_SYMMETRIC|ADH_CF_AEAD),
 method("javax.crypto.Cipher","init","int,java.security.Key,java.security.spec.AlgorithmParameterSpec",1,ADH_CF_SYMMETRIC|ADH_CF_AEAD),
 method("javax.crypto.Cipher","init","int,java.security.Key,java.security.spec.AlgorithmParameterSpec,java.security.SecureRandom",1,ADH_CF_SYMMETRIC|ADH_CF_AEAD),
 method("javax.crypto.Cipher","init","int,java.security.Key,java.security.AlgorithmParameters",1,ADH_CF_SYMMETRIC|ADH_CF_AEAD),
 method("javax.crypto.Cipher","init","int,java.security.Key,java.security.AlgorithmParameters,java.security.SecureRandom",1,ADH_CF_SYMMETRIC|ADH_CF_AEAD),
 method("javax.crypto.Cipher","init","int,java.security.cert.Certificate",1,ADH_CF_SYMMETRIC|ADH_CF_AEAD),
 method("javax.crypto.Cipher","init","int,java.security.cert.Certificate,java.security.SecureRandom",1,ADH_CF_SYMMETRIC|ADH_CF_AEAD),
 method("javax.crypto.Cipher","doFinal","",2,ADH_CF_SYMMETRIC|ADH_CF_AEAD),
 method("javax.crypto.Cipher","doFinal","[B",2,ADH_CF_SYMMETRIC|ADH_CF_AEAD),
 method("javax.crypto.Cipher","doFinal","[B,int",2,ADH_CF_SYMMETRIC|ADH_CF_AEAD),
 method("javax.crypto.Cipher","doFinal","[B,int,int",2,ADH_CF_SYMMETRIC|ADH_CF_AEAD),
 method("javax.crypto.Cipher","doFinal","[B,int,int,[B",2,ADH_CF_SYMMETRIC|ADH_CF_AEAD),
 method("javax.crypto.Cipher","doFinal","[B,int,int,[B,int",2,ADH_CF_SYMMETRIC|ADH_CF_AEAD),
 method("javax.crypto.Cipher","doFinal","java.nio.ByteBuffer,java.nio.ByteBuffer",2,ADH_CF_SYMMETRIC|ADH_CF_AEAD),
 method("javax.crypto.Cipher","update","[B",17,ADH_CF_SYMMETRIC|ADH_CF_AEAD),
 method("javax.crypto.Cipher","update","[B,int,int",17,ADH_CF_SYMMETRIC|ADH_CF_AEAD),
 method("javax.crypto.Cipher","update","[B,int,int,[B",17,ADH_CF_SYMMETRIC|ADH_CF_AEAD),
 method("javax.crypto.Cipher","update","[B,int,int,[B,int",17,ADH_CF_SYMMETRIC|ADH_CF_AEAD),
 method("javax.crypto.Cipher","update","java.nio.ByteBuffer,java.nio.ByteBuffer",17,ADH_CF_SYMMETRIC|ADH_CF_AEAD),
 method("javax.crypto.Cipher","updateAAD","[B",18,ADH_CF_SYMMETRIC|ADH_CF_AEAD),
 method("javax.crypto.Cipher","updateAAD","[B,int,int",18,ADH_CF_SYMMETRIC|ADH_CF_AEAD),
 method("javax.crypto.Cipher","updateAAD","java.nio.ByteBuffer",18,ADH_CF_SYMMETRIC|ADH_CF_AEAD),
 method("java.security.Signature","initSign","java.security.PrivateKey",7,ADH_CF_ASYMMETRIC),
 method("java.security.Signature","initSign","java.security.PrivateKey,java.security.SecureRandom",7,ADH_CF_ASYMMETRIC),
 method("java.security.Signature","initVerify","java.security.PublicKey",7,ADH_CF_ASYMMETRIC),
 method("java.security.Signature","initVerify","java.security.cert.Certificate",7,ADH_CF_ASYMMETRIC),
 method("java.security.Signature","sign","",8,ADH_CF_ASYMMETRIC),
 method("java.security.Signature","sign","[B,int,int",8,ADH_CF_ASYMMETRIC),
 method("java.security.Signature","verify","[B",8,ADH_CF_ASYMMETRIC),
 method("java.security.Signature","verify","[B,int,int",8,ADH_CF_ASYMMETRIC)
};}
static size_t find(const char*cls,const char*name,const char*params=nullptr) {for(size_t i=0;i<g_registry.methods.size();i++){auto&m=g_registry.methods[i];if(m.cls==cls&&m.method==name&&(!params||m.params==params))return i;}fail("method missing");return 0;}
static void choose(uint64_t wanted) {std::string bits(g_registry.methods.size(),'0');for(size_t i=0;i<bits.size();i++)if(wanted&(UINT64_C(1)<<i))bits[i]='1';CHECK(!g_registry.select(g_registry.catalog.c_str(),std::to_string(g_registry.revision).c_str(),bits.c_str(),false));}
static int active_count(){return fixture_active_count();}
#endif
int main(int argc,char**argv) {
 CHECK(argc==2);std::string name=argv[1];char error[256];
 if(name=="producer-gate") {
   CHECK(!adh_java_crypto_running());adh_java_crypto_arm();CHECK(adh_java_crypto_running());
   CHECK(!adh_java_crypto_stop());CHECK(!adh_java_crypto_running());
   adh_java_crypto_arm();CHECK(adh_java_crypto_running());
 } else if(name=="arm-again") {
   adh_java_crypto_arm();
#if ADH_HAS_REGISTRY
   g_worker_running=false;
#else
   g_finished=1;
#endif
   adh_java_crypto_arm();CHECK(kicks==2);
 } else if(name=="generic-unhook-ownership") {
   MockBridge manual,capture;manual.active=capture.active=true;
   fixture_seed(0,11,0,&manual,true);fixture_seed(1,12,1,&capture,true);
   CHECK(!adh_javahook_unhook_id(fixture_env(),0,error,sizeof(error)));CHECK(manual.active&&capture.active);CHECK(adh_javahook_unhook_id(fixture_env(),11,error,sizeof(error)));CHECK(!manual.active);CHECK(capture.active&&fixture_hook_id(1)==12);
   CHECK(!adh_javahook_unhook_id(fixture_env(),12,error,sizeof(error)));CHECK(capture.active);
 } else {
#if ADH_HAS_REGISTRY
   CHECK(!g_registry.publish(sample(),false));
   if(name=="digest-dependencies") {
     size_t i=find("java.security.MessageDigest","digest","[B");choose(UINT64_C(1)<<i);
     CHECK(__builtin_popcountll(g_registry.effective())==12);
   } else if(name=="digest-missing-dependency") {
     AdhCryptoRegistry missing;CHECK(!missing.publish({method("java.security.MessageDigest","digest","",5,ADH_CF_DIGEST)},false));
     CHECK(missing.methods[0].dependencyUnavailable);CHECK(!missing.effective());
   } else if(name=="digest-coverage-generation") {
     adh_java_crypto_arm();reconcile(fixture_env());auto first=adh_java_crypto_jca_generation(1);CHECK(first>0);
     adh_java_crypto_set_families(0);CHECK(adh_java_crypto_jca_generation(1)==0);
     adh_java_crypto_set_families(ADH_CF_DIGEST);reconcile(fixture_env());CHECK(adh_java_crypto_jca_generation(1)>first);
   } else if(name=="catalog") {
     AdhCryptoRegistry other;auto rows=sample();std::reverse(rows.begin(),rows.end());rows.push_back(rows[0]);CHECK(!other.publish(rows,false));CHECK(other.catalog==g_registry.catalog);CHECK(other.methods.size()==54);
     CHECK(g_registry.publish(sample(),false));CHECK(g_registry.catalog.rfind("java-crypto/1:",0)==0);
   } else if(name=="cipher-dependencies"||name=="signature-dependencies"||name=="shared-family") {
     size_t i=find("javax.crypto.Cipher","doFinal");if(name=="signature-dependencies")i=find("java.security.Signature","sign");
     choose(UINT64_C(1)<<i);uint64_t effective=g_registry.effective();CHECK((effective&(UINT64_C(1)<<i))!=0);
     CHECK(__builtin_popcountll(effective)==(name=="signature-dependencies"?3:23));
     if(name=="signature-dependencies")CHECK(!(effective&(UINT64_C(1)<<find("java.security.Signature","initVerify"))));
     if(name=="shared-family"){g_registry.set_families(ADH_CF_AEAD);CHECK(g_registry.effective()==effective);g_registry.set_families(ADH_CF_SYMMETRIC);CHECK(g_registry.effective()==effective);g_registry.set_families(0);CHECK(!g_registry.effective());}
   } else if(name=="missing-dependency") {
     AdhCryptoRegistry r;auto m=method("javax.crypto.Cipher","doFinal","[B",2,ADH_CF_SYMMETRIC);CHECK(!r.publish({m},false));CHECK(r.methods[0].dependencyUnavailable);CHECK(!r.effective());
   } else if(name=="revision") {
     auto revision=g_registry.revision;choose(0);CHECK(g_registry.revision==revision+1);choose(0);CHECK(g_registry.revision==revision+1);
     std::string bits(g_registry.methods.size(),'1');CHECK(std::string(g_registry.select("bad","1",bits.c_str(),false))=="CATALOG_MISMATCH");
     CHECK(std::string(g_registry.select(g_registry.catalog.c_str(),"1",bits.c_str(),false))=="REVISION_CONFLICT");
     const char*bad[]={"4294967296","01","1x","-1"};for(auto p:bad)CHECK(std::string(g_registry.select(g_registry.catalog.c_str(),p,bits.c_str(),false))=="INVALID_REVISION");
     auto rev=std::to_string(g_registry.revision);CHECK(std::string(g_registry.select(g_registry.catalog.c_str(),rev.c_str(),"bad",false))=="INVALID_SELECTION");
     g_registry.set_running(true);CHECK(std::string(g_registry.select(g_registry.catalog.c_str(),rev.c_str(),bits.c_str(),false))=="CAPTURE_ACTIVE");g_registry.set_running(false);
     CHECK(std::string(g_registry.select(g_registry.catalog.c_str(),rev.c_str(),bits.c_str(),true))=="JAVA_SETTLING");
   } else if(name=="bounded-64") {
     AdhCryptoRegistry r;std::vector<AdhCryptoMethod> rows;for(int i=0;i<65;i++)rows.push_back(method("fixture.Bounded",("observe"+std::to_string(i)).c_str(),"[B",0,ADH_CF_DIGEST));
     CHECK(std::string(r.publish(rows,false))=="CATALOG_CAPACITY_EXCEEDED");CHECK(!r.discovered&&r.methods.empty());
     rows.pop_back();CHECK(!r.publish(rows,false));CHECK(r.methods.size()==64&&!r.truncated);r.set_running(true);CHECK(r.effective()==UINT64_MAX);
     CHECK(std::string(r.select(r.catalog.c_str(),std::to_string(r.revision).c_str(),std::string(65,'1').c_str(),false))=="CAPTURE_ACTIVE");
     r.set_running(false);CHECK(std::string(r.select(r.catalog.c_str(),std::to_string(r.revision).c_str(),std::string(65,'1').c_str(),false))=="INVALID_SELECTION");
     AdhCryptoRegistry capped;CHECK(std::string(capped.publish(rows,true))=="CATALOG_CAPACITY_EXCEEDED");CHECK(!capped.discovered);
   } else if(name=="owned-toggle") {
     MockBridge capture;fixture_seed(0,22,1,&capture,true);capture.active=true;
     CHECK(!adh_javahook_set_enabled(fixture_env(),22,0,0));CHECK(capture.active);
     CHECK(adh_javahook_set_enabled(fixture_env(),22,1,0));CHECK(!capture.active&&fixture_hook_id(0)==22);CHECK(capture.epoch==1);
     CHECK(adh_javahook_set_enabled(fixture_env(),22,1,1));CHECK(capture.active&&capture.epoch==2);
     capture.active=false;CHECK(adh_javahook_set_enabled(fixture_env(),22,1,1));CHECK(capture.active&&capture.epoch==3);
   } else if(name=="worker-id-reuse"||name=="worker-stop-race"||name=="worker-family-race"||name=="worker-retry"||name=="worker-control-retry"||name=="stop-memo"||name=="stop-no-jni"||name=="worker-wrong-owner") {
     if(name=="worker-stop-race")stop_during_install=true;
     if(name=="worker-family-race")family_during_install=true;
     if(name=="worker-retry")fail_install=true;
     if(name=="worker-control-retry")control_failure=true;
     g_registry.set_running(true);reconcile(fixture_env());
     if(name=="worker-stop-race"||name=="worker-family-race") {CHECK(active_count()==0&&enables==0);}
     else if(name=="worker-retry"){CHECK(!active_count());fail_install=false;reconcile(fixture_env());CHECK(active_count()==54);}
     else if(name=="worker-control-retry"){reconcile(fixture_env());CHECK(active_count()==54);CHECK(installs==54);}
     else {
       CHECK(active_count()==54);int initial=installs;std::vector<int> ids;for(auto&m:g_registry.methods)ids.push_back(m.hookId);
       if(name=="worker-id-reuse")for(int n=0;n<100;n++){CHECK(!adh_java_crypto_stop());CHECK(!active_count());g_registry.set_running(true);reconcile(fixture_env());CHECK(active_count()==54);CHECK(installs==initial);for(size_t i=0;i<ids.size();i++)CHECK(g_registry.methods[i].hookId==ids[i]);}
       else if(name=="worker-wrong-owner"){fixture_wrong_owner(0);fixture_bridge(0)->active=false;reconcile(fixture_env());CHECK(!fixture_bridge(0)->active);CHECK(g_registry.methods[0].active==-1);}
       else if(name=="stop-no-jni"){env_available=false;CHECK(adh_java_crypto_stop()>0);env_available=true;CHECK(!adh_java_crypto_stop());CHECK(!active_count());}
       else {CHECK(!adh_java_crypto_stop());CHECK(!active_count()&&clears==1);}
     }
   } else if(name=="worker-exit-wakeup") {
     g_registry.set_running(false);g_worker_running=true;exit_race=true;worker(nullptr);CHECK(kicks==1&&g_worker_running&&g_registry.running);
   } else if(name=="status-json") {
     g_registry.set_running(true);reconcile(fixture_env());CHECK(!adh_java_crypto_stop());adh_cmd_java_capture(-1,"quote\"id","{\"action\":\"status\"}");std::puts(wire.c_str());
   } else fail("unknown case");
#else
   fail("capture-owned registry/control unavailable in baseline");
#endif
 }
 CHECK(!pthread_mutex_trylock(&g_crypto_lock));pthread_mutex_unlock(&g_crypto_lock);CHECK(fixture_locks_free());std::printf("PASS %s\n",name.c_str());return 0;
}

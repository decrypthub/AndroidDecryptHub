// Compile the entire shipping owner TU, with actual JNI C++ dispatch-table ABI.
// ART installation itself is the explicit adapter in the separate control fixture.
#include <pthread.h>
#include "hook/java_lsplant.cpp"
#include "java_control_fixture.h"
#include <cassert>
static JNINativeInterface_ functions{};
static JNIEnv fake_env{&functions};
static jboolean get_bool(JNIEnv*,jobject o,jfieldID){return static_cast<MockBridge*>(o)->active;}
static void set_bool(JNIEnv*,jobject o,jfieldID,jboolean v){static_cast<MockBridge*>(o)->active=v;}
static void set_int(JNIEnv*,jobject o,jfieldID,jint v){static_cast<MockBridge*>(o)->mode=v;}
static void set_long(JNIEnv*,jobject o,jfieldID,jlong v){static_cast<MockBridge*>(o)->controllerEpoch=(uint64_t)v;}
static void call_void(JNIEnv*,jobject o,jmethodID,va_list args){if(control_failure){env_exception=true;control_failure=false;return;}int value=va_arg(args,int);auto*b=static_cast<MockBridge*>(o);b->active=false;b->epoch++;b->active=value;if(value)enables++;}
static void call_static_void(JNIEnv*,jclass,jmethodID,va_list){clears++;}
static jboolean exception_check(JNIEnv*){return env_exception;}
static void exception_clear(JNIEnv*){env_exception=false;}
static jint ensure_table(){functions.GetBooleanField=get_bool;functions.SetBooleanField=set_bool;functions.SetIntField=set_int;functions.SetLongField=set_long;functions.CallVoidMethodV=call_void;functions.CallStaticVoidMethodV=call_static_void;functions.ExceptionCheck=exception_check;functions.ExceptionClear=exception_clear;g_bridge_active=(jfieldID)1;g_bridge_crypto=(jfieldID)2;g_bridge_controller_epoch=(jfieldID)5;g_bridge_set_enabled=(jmethodID)3;g_bridge_clear_crypto=(jmethodID)4;g_bridge_class=(jclass)1;return 0;}
static int initialized=ensure_table();
JNIEnv *fixture_env(){return &fake_env;}
void fixture_seed(int slot,int id,int owner,MockBridge*b,bool active){auto&h=g_java_hooks[slot];h=JavaHookContext{};h.id=id;h.owner=owner;h.active=active;h.used=h.patched=1;h.bridge=b;h.controller_epoch=adh_controller_current_epoch();b->active=active;}
int fixture_active_count(){int n=0;for(auto&h:g_java_hooks)if(h.bridge&&static_cast<MockBridge*>(h.bridge)->active)n++;return n;}
int fixture_hook_id(int slot){return g_java_hooks[slot].id;}
void fixture_wrong_owner(int slot){g_java_hooks[slot].owner=0;}
MockBridge *fixture_bridge(int slot){return static_cast<MockBridge*>(g_java_hooks[slot].bridge);}
int fixture_locks_free(){if(pthread_mutex_trylock(&g_java_hooks_lock))return 0;pthread_mutex_unlock(&g_java_hooks_lock);return 1;}
extern "C" jboolean adh_jni_exception_check(JNIEnv*){return env_exception;}
extern "C" void adh_jni_exception_clear(JNIEnv*){env_exception=false;}
extern "C" JNIEnv *adh_jni_attach(int*attached){*attached=0;return env_available?&fake_env:nullptr;}
extern "C" void adh_jni_detach(int){}
extern "C" jobject adh_jni_app_class_loader(JNIEnv*){static MockBridge loader;return &loader;}

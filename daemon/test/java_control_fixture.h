#pragma once
#include <jni.h>
#include <cstdint>
struct MockBridge:_jobject {bool active=false;int epoch=0,mode=0;uint64_t controllerEpoch=0;};
extern bool env_available,env_exception,control_failure;
extern int enables,clears;
JNIEnv *fixture_env();
void fixture_seed(int slot,int id,int owner,MockBridge *bridge,bool active);
int fixture_active_count();
int fixture_hook_id(int slot);
void fixture_wrong_owner(int slot);
MockBridge *fixture_bridge(int slot);
int fixture_locks_free();

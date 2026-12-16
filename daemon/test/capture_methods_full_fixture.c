// Whole shipping capture.c is compiled separately by runtime_local_native_build.py.
// Only GOT slots, JNI availability and Java backend are deterministic adapters.
#define main unused_runtime_fixture_main
#define adh_capture_got_restore unused_empty_got_restore
#define adh_capture_got_pending unused_empty_got_pending
#include "runtime_local_native_fixture.c"
#undef main
#undef adh_capture_got_restore
#undef adh_capture_got_pending
#include "capture/capture_methods.h"
#include "hook/capture_slots.h"
#define ADH_HAS_METHODS 1
#define ADH_HAS_SLOTS 1
static int java_pending_fixture,java_stop_calls;
static unsigned java_family_fixture;
int adh_java_crypto_stop(void){java_stop_calls++;return java_pending_fixture;}
void adh_java_crypto_set_families(unsigned mask){java_family_fixture=mask;}
void adh_java_crypto_arm(void){}
int adh_java_crypto_running(void){return 1;}
JNIEnv *adh_jni_attach(int *attached){*attached=0;return NULL;}
void adh_jni_detach(int attached){(void)attached;}
static char reply[32768];
static void finish_reply(void){char *bytes=NULL;size_t size=0;assert(!adh_frame_capture_end(&bytes,&size)&&bytes&&size<sizeof(reply));memcpy(reply,bytes,size);reply[size]=0;free(bytes);}
static void fixture_start(int fd,const char*id,const char*c,const char*f,const char*s){(void)fd;adh_frame_capture_begin(107,sizeof(reply));adh_cmd_capture_start(107,id,c,f,s);finish_reply();}
static void fixture_stop(int fd,const char*id){(void)fd;adh_frame_capture_begin(107,sizeof(reply));adh_cmd_capture_stop(107,id);finish_reply();}
static void fixture_methods(int fd,const char*id,const char*request){(void)fd;adh_frame_capture_begin(107,sizeof(reply));adh_cmd_capture_methods(107,id,request);finish_reply();}
static unsigned method_revision(void){fixture_methods(-7,"observe","{\"action\":\"status\"}");char value[24];assert(json_get_str(reply,"revision",value,sizeof(value)));return (unsigned)strtoul(value,NULL,10);}
static unsigned method_selected(void){fixture_methods(-7,"observe","{\"action\":\"status\"}");unsigned bits=0,index=0;const char*p=reply;while((p=strstr(p,"\"requested\":"))){p+=12;if(!strncmp(p,"true",4))bits|=1u<<index;index++;}return bits;}
static int capture_on(void){fixture_methods(-7,"observe","{\"action\":\"status\"}");return strstr(reply,"\"on\":true")!=NULL;}
#define adh_cmd_capture_start fixture_start
#define adh_cmd_capture_stop fixture_stop
#define adh_cmd_capture_methods fixture_methods
#define FIXTURE_SYMBOL(id,symbol,families,deps) symbol,
static const char *symbols[] = { ADH_CAPTURE_METHODS(FIXTURE_SYMBOL) };
#undef FIXTURE_SYMBOL
static void *wrappers[ADH_CM_COUNT];
static char originals[ADH_CM_COUNT];
static void *slots[2][ADH_CM_COUNT];
static int index_of(const char *s) { for(int i=0;i<ADH_CM_COUNT;i++)if(!strcmp(s,symbols[i]))return i;return -1; }
void *adh_resolve_sym(const char *m,const char*s) { int i=index_of(s);return i<0?NULL:&originals[i]; }
static int belongs(const char *m,int bank,int i) {
 if(!m||!m[0])return i<2;
 if(!strcmp(m,"ambiguous")&&i<2)return 1;
 const char *expected = i<2?(bank?"cryptoB":"cryptoA"):i<9?(bank?"fileB":"fileA"):(bank?"sysB":"sysA");
 return !strcmp(m,expected);
}
int adh_got_replace(const char*m,void*orig,void*wrapper) {
 int n=0;for(int b=0;b<2;b++)for(int i=0;i<ADH_CM_COUNT;i++)if(belongs(m,b,i)&&slots[b][i]==orig){slots[b][i]=wrapper;n++;}return n;
}
int adh_got_replace_by_name_ex(const char*m,const char*s,void*w,void**slot,void**old,char*p,size_t cap) {
 int i=index_of(s),n=0;if(i<0)return 0;
 for(int b=0;b<2;b++)if(belongs(m,b,i)) {if(!n){if(old)*old=slots[b][i];if(slot)*slot=&slots[b][i];}slots[b][i]=w;n++;}return n;
}
int adh_got_replace_by_name(const char*m,const char*s,void*w) {return adh_got_replace_by_name_ex(m,s,w,NULL,NULL,NULL,0);}
#if ADH_HAS_SLOTS
static struct AdhCaptureSlots ledger;
static void **unreadable_slot;
static int publish_failure;
static int slot_read(void **slot,void **value) {if(slot==unreadable_slot)return 0;*value=*slot;return 1;}
static int slot_swap(void **slot,void *expected,void *value) {
 if(*slot==value)return publish_failure?0:1;
 if(*slot!=expected)return -1;*slot=value;return publish_failure?0:1;
}
int adh_capture_got_replace(const char*m,void*orig,void*w) {
 int n=0;for(int b=0;b<2;b++)for(int i=0;i<ADH_CM_COUNT;i++)if(belongs(m,b,i)&&slots[b][i]==orig)
 if((wrappers[i]=w)&&adh_capture_slot_publish(&ledger,&slots[b][i],orig,w,0,slot_read,slot_swap)==1)n++;return n;
}
int adh_capture_got_replace_by_name_ex(const char*m,const char*s,void*w,void**slot,void**old,char*p,size_t cap) {
 int i=index_of(s),n=0;if(i<0)return 0;wrappers[i]=w;
 for(int b=0;b<2;b++)if(belongs(m,b,i)) {
   void*previous=slots[b][i];if(adh_capture_slot_publish(&ledger,&slots[b][i],previous,w,0,slot_read,slot_swap)!=1)continue;
   if(!n){if(old)*old=previous;if(slot)*slot=&slots[b][i];}n++;
 }return n;
}
int adh_capture_got_replace_by_name(const char*m,const char*s,void*w) {return adh_capture_got_replace_by_name_ex(m,s,w,NULL,NULL,NULL,0);}
// Deterministic relocation adapter for the new prepare-before-publish path.
// Count first, never publish an ambiguous slot, and retain the expected-value CAS.
int adh_got_unique_slot(const char*m,const char*s,void**slot,void**old) {
 if(slot)*slot=NULL;if(old)*old=NULL;int i=index_of(s),n=0;void **found=NULL;
 if(!m||!m[0]||i<0)return 0;
 for(int b=0;b<2;b++)if(belongs(m,b,i)){n++;found=&slots[b][i];}
 if(n==1){if(slot)*slot=found;if(old)*old=*found;}return n;
}
int adh_capture_got_replace_prepared(const char*m,const char*s,void*w,void*expected) {
 void *slot=NULL,*old=NULL;int i=index_of(s);
 if(!expected||adh_got_unique_slot(m,s,&slot,&old)!=1||old!=expected)return -1;
 wrappers[i]=w;return adh_capture_slot_publish(&ledger,(void**)slot,expected,w,0,slot_read,slot_swap);
}
int adh_capture_got_restore(void*w) {return adh_capture_slot_restore(&ledger,w,slot_read,slot_swap);}
void adh_capture_got_state(void*w,struct AdhCaptureSlotState*out) {adh_capture_slot_state(&ledger,w,slot_read,out);}
unsigned adh_capture_got_pending(void) {return adh_capture_slots_pending(&ledger);}
#endif
static int owned(int bank) {int n=0;for(int i=0;i<ADH_CM_COUNT;i++)if(slots[bank][i]==wrappers[i])n++;return n;}
static void fail(const char*msg){fprintf(stderr,"FAIL %s\n",msg);exit(1);}
#define CHECK(x) do{if(!(x))fail(#x);}while(0)
static void select_bits(uint32_t bits,const char *expected) {
#if ADH_HAS_METHODS
 char selection[ADH_CM_COUNT+1],req[256];for(int i=0;i<ADH_CM_COUNT;i++)selection[i]=(bits&(UINT32_C(1)<<i))?'1':'0';selection[ADH_CM_COUNT]=0;
 snprintf(req,sizeof(req),"{\"t\":\"cmd\",\"op\":\"capture_methods\",\"id\":\"fixture\",\"action\":\"set\",\"catalog\":\"native-capture/3\",\"revision\":\"%u\",\"selection\":\"%s\"}",method_revision(),selection);
 adh_cmd_capture_methods(-1,"fixture",req);
 if(expected)CHECK(strstr(reply,expected));else CHECK(strstr(reply,"\"ok\":true"));
#else
 (void)bits;(void)expected;
#endif
}
int main(int argc,char**argv) {
 CHECK(argc==2);const char*name=argv[1];for(int i=0;i<ADH_CM_COUNT;i++)wrappers[i]=NULL;
 for(int b=0;b<2;b++)for(int i=0;i<ADH_CM_COUNT;i++)slots[b][i]=&originals[i];
 // The resident TLS forwarder is immutable once published. Seed its exact prior
 // before the first start, not by pretending it can change after warmup.
 static char priorA,priorB;
 if(!strcmp(name,"exact-prior"))slots[0][ADH_CM_SSL_WRITE]=&priorA;
 adh_capture_set_families(1,1,1,1,1,1,1);adh_cmd_capture_start(-1,"warmup","cryptoA","fileA","sysA");adh_cmd_capture_stop(-1,"warmup");adh_capture_set_families(1,1,1,1,1,1,0);java_stop_calls=0;

 if(!strcmp(name,"java-stop")) {
   adh_cmd_capture_start(-1,"f","cryptoA","fileA","");java_pending_fixture=2;
   adh_cmd_capture_stop(1,"f");CHECK(java_stop_calls==1);CHECK(strstr(reply,"\"ok\":false"));CHECK(strstr(reply,"\"javaPending\":2"));CHECK(capture_on());
   java_pending_fixture=0;adh_cmd_capture_stop(1,"f");CHECK(java_stop_calls==2);CHECK(strstr(reply,"\"ok\":true"));CHECK(!capture_on());
 } else if(!strcmp(name,"java-family-policy")) {
   adh_capture_set_families(0,1,0,0,0,0,0);CHECK(java_family_fixture==2);
 } else if(!strcmp(name,"exact-prior")||!strcmp(name,"multi-prior")) {
   slots[0][ADH_CM_SSL_WRITE]=&priorA;slots[1][ADH_CM_SSL_WRITE]=&priorB;
   select_bits(UINT32_C(1)<<ADH_CM_SSL_WRITE,NULL);
   if(!strcmp(name,"multi-prior")){adh_capture_got_replace_by_name_ex("","SSL_write",wrappers[ADH_CM_SSL_WRITE],NULL,NULL,NULL,0);}
   else adh_cmd_capture_start(-1,"f","cryptoA","","");
   CHECK(slots[0][ADH_CM_SSL_WRITE]==wrappers[ADH_CM_SSL_WRITE]);adh_cmd_capture_stop(-1,"f");CHECK(slots[0][ADH_CM_SSL_WRITE]==&priorA);CHECK(slots[1][ADH_CM_SSL_WRITE]==&priorB);
 } else if(!strcmp(name,"immutable-tls")||!strcmp(name,"ambiguous-tls")||!strcmp(name,"prepared-conflict")) {
   select_bits(UINT32_C(1)<<ADH_CM_SSL_WRITE,NULL);
   if(!strcmp(name,"immutable-tls")) {
     slots[0][ADH_CM_SSL_WRITE]=&priorA;
     adh_cmd_capture_start(-1,"f","cryptoA","","");
     CHECK(slots[0][ADH_CM_SSL_WRITE]==&priorA);CHECK(owned(0)==0);
     adh_cmd_capture_stop(-1,"f");CHECK(slots[0][ADH_CM_SSL_WRITE]==&priorA);
   } else if(!strcmp(name,"ambiguous-tls")) {
     adh_cmd_capture_start(-1,"f","ambiguous","","");
     CHECK(owned(0)==0&&owned(1)==0);CHECK(adh_capture_got_pending()==0);
   } else {
     CHECK(adh_capture_got_replace_prepared("cryptoA","SSL_write",wrappers[ADH_CM_SSL_WRITE],&priorA)==-1);
     CHECK(slots[0][ADH_CM_SSL_WRITE]==&originals[ADH_CM_SSL_WRITE]);CHECK(adh_capture_got_pending()==0);
   }
 } else if(!strcmp(name,"unreadable-stop")||!strcmp(name,"capacity")||!strcmp(name,"publish-failure")||!strcmp(name,"live-ownership")) {
#if ADH_HAS_SLOTS
   if(!strcmp(name,"unreadable-stop")) {
     adh_capture_set_families(1,1,1,1,1,1,1);select_bits((UINT32_C(1)<<ADH_CM_OPENAT)|(UINT32_C(1)<<ADH_CM_ACCESS),NULL);
     adh_cmd_capture_start(-1,"f","cryptoA","fileA","sysA");CHECK(owned(0)==2);
     unreadable_slot=&slots[0][ADH_CM_OPENAT];adh_cmd_capture_stop(1,"f");CHECK(strstr(reply,"\"ok\":false"));CHECK(adh_capture_got_pending()==1);CHECK(capture_on());
     unreadable_slot=NULL;adh_cmd_capture_stop(1,"f");CHECK(strstr(reply,"\"ok\":true"));CHECK(adh_capture_got_pending()==0);CHECK(!capture_on());CHECK(slots[0][ADH_CM_OPENAT]==&originals[ADH_CM_OPENAT]);
   } else if(!strcmp(name,"capacity")) {
     struct AdhCaptureSlots local={0};void *values[ADH_CAPTURE_SLOT_MAX+1];static char p,w;
     for(int i=0;i<=ADH_CAPTURE_SLOT_MAX;i++)values[i]=&p;
     for(int i=0;i<ADH_CAPTURE_SLOT_MAX;i++)CHECK(adh_capture_slot_publish(&local,&values[i],&p,&w,0,slot_read,slot_swap)==1);
     CHECK(adh_capture_slot_publish(&local,&values[ADH_CAPTURE_SLOT_MAX],&p,&w,0,slot_read,slot_swap)==-2);CHECK(values[ADH_CAPTURE_SLOT_MAX]==&p);
     CHECK(adh_capture_slot_restore(&local,&w,slot_read,slot_swap)==ADH_CAPTURE_SLOT_MAX);CHECK(!adh_capture_slots_pending(&local));
   } else if(!strcmp(name,"publish-failure")) {
     static char p,w;void *value=&p;publish_failure=1;
     CHECK(adh_capture_slot_publish(&ledger,&value,&p,&w,0,slot_read,slot_swap)==0);CHECK(value==&w);CHECK(adh_capture_got_pending()==1);
     CHECK(adh_capture_got_restore(&w)<0);CHECK(value==&p);CHECK(adh_capture_got_pending()==1);
     publish_failure=0;CHECK(adh_capture_got_restore(&w)==1);CHECK(value==&p);CHECK(!adh_capture_got_pending());
   } else {
     select_bits(UINT32_C(1)<<ADH_CM_SSL_WRITE,NULL);adh_cmd_capture_start(-1,"f","cryptoA","","");struct AdhCaptureSlotState st;
     adh_capture_got_state(wrappers[ADH_CM_SSL_WRITE],&st);CHECK(st.owned==1);static char third;slots[0][ADH_CM_SSL_WRITE]=&third;
     adh_capture_got_state(wrappers[ADH_CM_SSL_WRITE],&st);CHECK(st.owned==0&&st.changed==1);
     adh_cmd_capture_stop(-1,"f");CHECK(slots[0][ADH_CM_SSL_WRITE]==&third);adh_capture_got_state(wrappers[ADH_CM_SSL_WRITE],&st);CHECK(st.restoreConflicts==1);
   }
#else
   fail("exact-prior capture ledger unsupported by baseline source");
#endif
 } else if(!strncmp(name,"method-",7)) {
   int i=atoi(name+7);CHECK(i>=0&&i<ADH_CM_COUNT);uint32_t expected=UINT32_C(1)<<i;
   adh_capture_set_families(1,1,1,1,1,1,1);select_bits(UINT32_C(1)<<i,NULL);
   adh_cmd_capture_start(-1,"f","cryptoA","fileA","sysA");
   for(int j=0;j<ADH_CM_COUNT;j++)CHECK((slots[0][j]==wrappers[j])==!!(expected&(UINT32_C(1)<<j)));
   CHECK(owned(1)==0);
 } else if(!strcmp(name,"defaults")) {
   adh_cmd_capture_start(-1,"f","cryptoA","fileA","sysA");CHECK(owned(0)==ADH_CM_COUNT-5);CHECK(owned(1)==0);
 } else if(!strcmp(name,"none")) {
   adh_capture_set_families(1,1,1,1,1,1,1);select_bits(0,NULL);
   adh_cmd_capture_start(-1,"f","cryptoA","fileA","sysA");CHECK(owned(0)==0);
 } else if(!strcmp(name,"single-tls")) {
   adh_capture_set_families(1,1,1,1,1,1,1);select_bits(UINT32_C(1)<<ADH_CM_SSL_READ,NULL);
   adh_cmd_capture_start(-1,"f","cryptoA","fileA","sysA");CHECK(owned(0)==1);CHECK(slots[0][ADH_CM_SSL_READ]==wrappers[ADH_CM_SSL_READ]);CHECK(slots[0][ADH_CM_SSL_WRITE]==&originals[ADH_CM_SSL_WRITE]);
 } else if(!strcmp(name,"java-only-crypto")) {
   adh_capture_set_families(1,1,1,1,0,1,0);select_bits(ADH_CM_ALL,NULL);
   adh_cmd_capture_start(-1,"f","cryptoA","","");CHECK(owned(0)==0);CHECK(java_family_fixture==47);
 } else if(!strcmp(name,"family-off")) {
   adh_capture_set_families(0,0,0,0,0,0,0);select_bits(1,NULL);
   adh_cmd_capture_start(-1,"f","cryptoA","fileA","sysA");CHECK(owned(0)==0);
 } else if(!strcmp(name,"repeat-retarget")) {
   adh_capture_set_families(1,1,1,1,1,1,1);adh_cmd_capture_start(-1,"f","cryptoA","fileA","sysA");CHECK(owned(0)==ADH_CM_COUNT);
   adh_cmd_capture_start(-1,"f","cryptoB","fileB","sysB");CHECK(owned(0)==0);CHECK(owned(1)==ADH_CM_COUNT);
 } else if(!strcmp(name,"stop-ownership")) {
   adh_capture_set_families(1,1,1,1,1,1,1);adh_cmd_capture_start(-1,"f","cryptoA","fileA","sysA");
   static char third;slots[0][ADH_CM_SSL_WRITE]=&third;slots[0][ADH_CM_ACCESS]=&third;
   adh_cmd_capture_stop(-1,"f");CHECK(slots[0][ADH_CM_SSL_WRITE]==&third);CHECK(slots[0][ADH_CM_ACCESS]==&third);CHECK(owned(0)==0);
 } else {
#if ADH_HAS_METHODS
   if(!strcmp(name,"revision")) {
     uint32_t rev=method_revision();select_bits(0,NULL);CHECK(method_revision()==rev+1);select_bits(0,NULL);CHECK(method_revision()==rev+1);
     uint32_t bits=123;CHECK(!strcmp(adh_capture_method_validate(ADH_CAPTURE_CATALOG,"1","0000000000000000000000000000000",method_revision(),0,&bits),"REVISION_CONFLICT"));
     adh_capture_set_families(0,1,1,1,1,1,0);CHECK(method_revision()==rev+2);
   } else if(!strcmp(name,"active-reject")) {
     adh_cmd_capture_start(-1,"f","cryptoA","fileA","");uint32_t before=method_revision();
     select_bits(0,"CAPTURE_ACTIVE");CHECK(method_revision()==before);CHECK(method_selected()==ADH_CM_ALL);CHECK(owned(0)==ADH_CM_COUNT-5);
   } else if(!strcmp(name,"catalog-status")) {
     select_bits(1,NULL);adh_cmd_capture_methods(-1,"f","{\"action\":\"status\"}");
     puts(reply);CHECK(strstr(reply,"native.SSL_write"));CHECK(!strstr(reply,"native.EVP_"));
   } else if(!strcmp(name,"malformed")) {
     char out[40];uint32_t bits=0,rev=0;
     CHECK(!adh_capture_revision("4294967296",&rev));CHECK(!adh_capture_revision("01",&rev));CHECK(!adh_capture_revision("1x",&rev));
     CHECK(!adh_capture_method_bits("11111111111111111111111111111111",&bits));
     const char*bad[]={"{\"action\":\"status\",\"action\":\"set\"}","{\"action\":\"status\"", "{\"nest\":{\"action\":\"status\"}}", "{\"action\":\"status\",}","{\"action\":\"status\\n\"}","{\"action\":\"status\"} trailing"};
     for(unsigned i=0;i<sizeof(bad)/sizeof(bad[0]);i++)CHECK(!adh_capture_string_field(bad[i],"action",out,sizeof(out)));
     CHECK(adh_capture_string_field(" { \"action\" : \"status\" } \n","action",out,sizeof(out)));CHECK(!strcmp(out,"status"));
     CHECK(!strcmp(adh_capture_method_validate("wrong","1","0000000000000000000000000000000",1,0,&bits),"CATALOG_MISMATCH"));
   } else fail("unknown case");
#else
   fail("capture_methods unsupported by baseline source");
#endif
 }
 printf("PASS %s\n",name);return 0;
}

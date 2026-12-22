#ifndef ADH_AGENT_RUNTIME_JNI_H
#define ADH_AGENT_RUNTIME_JNI_H

#include <jni.h>

#ifdef __cplusplus
extern "C" {
#endif

void adh_jni_set_vm(JavaVM *vm);
int adh_jni_vm_available(void);
JavaVM *adh_jni_get_vm(void);
// True when JNI_GetCreatedJavaVMs is resolvable out of the already-loaded libart.so. The fallback
// path only runs when no JavaVM was handed to us (i.e. a real injected target), so this is what
// makes that case diagnosable from outside.
int adh_jni_libart_symbol_resolves(void);
JNIEnv *adh_jni_attach(int *did_attach);
void adh_jni_detach(int did_attach);
jclass adh_jni_load_app_class(JNIEnv *env, const char *dotname);
jobject adh_jni_app_class_loader(JNIEnv *env);
// Resolve a Java class across the primary app ClassLoader first, then fall back across all live
// ClassLoaders in the process (ActivityThread LoadedApks, WebView provider, Thread context
// ClassLoaders, and live heap ClassLoader instances via VMDebug).
// initialize=1 uses Class.forName(dotName, true, loader) (required before LSPlant.Hook);
// initialize=0 uses loader.loadClass(dotName) (read-only reflection / java_enum).
// Returns a local jclass ref on success, or NULL on failure with details in error_out.
jclass adh_jni_find_class(JNIEnv *env, const char *class_name, int initialize,
                          int *loaders_searched_out, char *loader_desc_out, size_t loader_desc_size,
                          char *error_out, size_t error_size);
// Enumerate all live ClassLoader instances registered in ART's ClassLinker
// (dynamic DexClassLoader, InMemoryDexClassLoader, plugins, WebView, etc.).
int adh_art_visit_class_loaders(JNIEnv *env, jobject *out, int cap);
// Resolve a jclass to its dotted name through reflection (Class.getName()). Used
// to make member-ID hook events self-describing; returns "" and clears pending
// exceptions on failure.
void adh_jni_class_name(JNIEnv *env, jclass clazz, char *out, size_t out_size);

#ifdef __cplusplus
}
#endif

#endif

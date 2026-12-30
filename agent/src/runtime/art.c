#include "art.h"

#include <fcntl.h>
#include <jni.h>
#include <stdint.h>

#include "../bootstrap/agent_internal.h"
#include "jni.h"
#include "jni_env_hooks.h"

#define UNTAG(x) ((unsigned long long)(x) & 0x00FFFFFFFFFFFFFFULL)

struct DexView {
    unsigned long long begin;
    unsigned int size;
    unsigned long long logical;
    unsigned long long data_begin;
    unsigned int data_size;
    char format[8];
    unsigned int version;
    int confidence;
};

// Reads go through the shared backend (mem_read.c): /proc/self/mem when the target is dumpable,
// a bounds-checked direct copy otherwise. art_dexfiles used to require the fd outright, so a
// non-dumpable target reported "no dex files" for the same reason every other read failed.
static ssize_t safe_read_at(unsigned long long address, void *buffer, size_t size) {
    address = UNTAG(address);
    if (address < 0x1000) return 0;
    ssize_t read_size = adh_mem_pread(buffer, size, address);
    return read_size > 0 ? read_size : 0;
}

static unsigned int read_u32(const unsigned char *bytes, int offset) {
    return (unsigned int)bytes[offset] |
           ((unsigned int)bytes[offset + 1] << 8) |
           ((unsigned int)bytes[offset + 2] << 16) |
           ((unsigned int)bytes[offset + 3] << 24);
}

// Scavenge candidate art::DexFile words for begin_ instead of hardcoding ART field
// offsets. DEX 041 snapshots the full container; compact DEX keeps its data range
// explicit for later host-side reconstruction.
static int resolve_dexfile(unsigned long long dexfile_ptr, struct DexView *view) {
    unsigned long long words[24];
    ssize_t read_size = safe_read_at(dexfile_ptr, words, sizeof(words));
    int word_count = (int)(read_size / 8);
    for (int i = 0; i < word_count; i++) {
        unsigned long long begin = UNTAG(words[i]);
        unsigned char header[120];
        if (safe_read_at(begin, header, sizeof(header)) < 120) continue;
        int compact = 0;
        if (header[0] == 'd' && header[1] == 'e' && header[2] == 'x' && header[3] == '\n') compact = 0;
        else if (header[0] == 'c' && header[1] == 'd' && header[2] == 'e' && header[3] == 'x') compact = 1;
        else continue;
        if (header[4] < '0' || header[4] > '9' || header[5] < '0' || header[5] > '9' || header[6] < '0' || header[6] > '9') continue;
        unsigned int version = (header[4] - '0') * 100 + (header[5] - '0') * 10 + (header[6] - '0');
        unsigned int file_size = read_u32(header, 32);
        unsigned int header_size = read_u32(header, 36);
        unsigned int endian = read_u32(header, 40);
        if (file_size < 0x70 || file_size > (256u << 20)) continue;
        if (!compact && endian != 0x12345678u) continue;
        memset(view, 0, sizeof(*view));
        view->logical = begin;
        view->version = version;
        view->confidence = compact ? 60 : 95;
        if (compact) {
            snprintf(view->format, sizeof(view->format), "cdex");
            view->begin = begin;
            view->size = file_size;
        } else if (version >= 41 && header_size >= 0x78) {
            unsigned int container_size = read_u32(header, 112);
            unsigned int header_offset = read_u32(header, 116);
            snprintf(view->format, sizeof(view->format), "dex041");
            if (container_size >= file_size && container_size <= (256u << 20) &&
                header_offset <= container_size) {
                view->begin = begin - header_offset;
                view->size = container_size;
                view->confidence = 100;
            } else {
                view->begin = begin;
                view->size = file_size;
                view->confidence = 70;
            }
            view->data_begin = begin + read_u32(header, 108);
            view->data_size = read_u32(header, 104);
        } else {
            snprintf(view->format, sizeof(view->format), "dex");
            view->begin = begin;
            view->size = file_size;
            view->confidence = 100;
            view->data_begin = begin + read_u32(header, 108);
            view->data_size = read_u32(header, 104);
        }
        return 1;
    }
    return 0;
}

// ART ClassLinker live ClassLoader enumerator (art_classloaders.cpp) — catches dynamic
// InMemoryDexClassLoader / DexClassLoader shells never bound to Thread.contextClassLoader (ADH-10).
extern int adh_art_visit_class_loaders(JNIEnv *env, jobject *out, int cap);

// Walk BOTH ART ClassLinker live ClassLoaders AND thread context ClassLoaders + parent chains,
// then resolve each DexFile cookie structurally with bounded 48 KiB JSON pagination (ADH-10).
void adh_cmd_art_dexfiles_paged(int fd, const char *id, int offset, int limit) {
    char idj[64]; json_escape(id, idj, sizeof(idj));
    if (offset < 0) offset = 0;
    if (limit <= 0 || limit > 512) limit = 256;
    const size_t MAX_PAGE_BYTES = 48u * 1024u;
    int did = 0;
    JNIEnv *env = adh_jni_attach(&did);
    if (!env) { char e[160]; snprintf(e, sizeof(e), "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"art_dexfiles\",\"ok\":false,\"error\":\"no JavaVM\"}\n", idj); send_line(fd, e); return; }
    (*env)->PushLocalFrame(env, 512);

    jclass thread_class = (*env)->FindClass(env, "java/lang/Thread");
    jclass map_class = (*env)->FindClass(env, "java/util/Map");
    jclass set_class = (*env)->FindClass(env, "java/util/Set");
    jclass iterator_class = (*env)->FindClass(env, "java/util/Iterator");
    jclass classloader_class = (*env)->FindClass(env, "java/lang/ClassLoader");
    jclass base_dex_classloader_class = (*env)->FindClass(env, "dalvik/system/BaseDexClassLoader");
    jclass dex_path_list_class = (*env)->FindClass(env, "dalvik/system/DexPathList");
    jclass element_class = (*env)->FindClass(env, "dalvik/system/DexPathList$Element");
    jclass dexfile_class = (*env)->FindClass(env, "dalvik/system/DexFile");
    jclass long_array_class = (*env)->FindClass(env, "[J");
    jclass class_class = (*env)->FindClass(env, "java/lang/Class");
    if (adh_jni_exception_check(env)) adh_jni_exception_clear(env);

    jmethodID get_all = thread_class ? (*env)->GetStaticMethodID(env, thread_class, "getAllStackTraces", "()Ljava/util/Map;") : NULL;
    jmethodID key_set = map_class ? (*env)->GetMethodID(env, map_class, "keySet", "()Ljava/util/Set;") : NULL;
    jmethodID iterator = set_class ? (*env)->GetMethodID(env, set_class, "iterator", "()Ljava/util/Iterator;") : NULL;
    jmethodID has_next = iterator_class ? (*env)->GetMethodID(env, iterator_class, "hasNext", "()Z") : NULL;
    jmethodID next = iterator_class ? (*env)->GetMethodID(env, iterator_class, "next", "()Ljava/lang/Object;") : NULL;
    jmethodID get_context_loader = thread_class ? (*env)->GetMethodID(env, thread_class, "getContextClassLoader", "()Ljava/lang/ClassLoader;") : NULL;
    jmethodID get_parent = classloader_class ? (*env)->GetMethodID(env, classloader_class, "getParent", "()Ljava/lang/ClassLoader;") : NULL;
    jmethodID get_name = class_class ? (*env)->GetMethodID(env, class_class, "getName", "()Ljava/lang/String;") : NULL;
    jfieldID path_list_field = base_dex_classloader_class ? (*env)->GetFieldID(env, base_dex_classloader_class, "pathList", "Ldalvik/system/DexPathList;") : NULL;
    jfieldID dex_elements_field = dex_path_list_class ? (*env)->GetFieldID(env, dex_path_list_class, "dexElements", "[Ldalvik/system/DexPathList$Element;") : NULL;
    jfieldID dexfile_field = element_class ? (*env)->GetFieldID(env, element_class, "dexFile", "Ldalvik/system/DexFile;") : NULL;
    jfieldID cookie_field = dexfile_class ? (*env)->GetFieldID(env, dexfile_class, "mCookie", "Ljava/lang/Object;") : NULL;
    if (adh_jni_exception_check(env)) adh_jni_exception_clear(env);

    size_t capacity = 1 << 14, length = 0; char *records = (char *)malloc(capacity); if (records) records[0] = 0;
    int total_found = 0, emitted_count = 0, truncated = 0, loader_count = 0;
    jobject *seen_loaders = NULL; size_t seen_loader_count = 0, seen_loader_capacity = 0;
    unsigned long long seen[2048]; int seen_count = 0;

    // Collect seed ClassLoaders: first from ART ClassLinker::VisitClassLoaders, then thread context ClassLoaders.
    jobject seed_loaders[128];
    int seed_count = 0;
    if (classloader_class) {
        jobject cl_buf[64];
        int art_n = adh_art_visit_class_loaders(env, cl_buf, 64);
        for (int i = 0; i < art_n && seed_count < 128; i++) {
            if (cl_buf[i]) seed_loaders[seed_count++] = cl_buf[i];
        }
    }
    if (get_all && key_set && iterator && has_next && next && get_context_loader) {
        jobject map = (*env)->CallStaticObjectMethod(env, thread_class, get_all);
        if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); map = NULL; }
        jobject set = map ? (*env)->CallObjectMethod(env, map, key_set) : NULL;
        if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); set = NULL; }
        jobject iterator_obj = set ? (*env)->CallObjectMethod(env, set, iterator) : NULL;
        if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); iterator_obj = NULL; }
        while (iterator_obj && (*env)->CallBooleanMethod(env, iterator_obj, has_next)) {
            if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); break; }
            jobject thread = (*env)->CallObjectMethod(env, iterator_obj, next);
            if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); break; }
            jobject loader = thread ? (*env)->CallObjectMethod(env, thread, get_context_loader) : NULL;
            if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); if (loader) (*env)->DeleteLocalRef(env, loader); }
            else if (loader && seed_count < 128) seed_loaders[seed_count++] = loader;
            else if (loader) (*env)->DeleteLocalRef(env, loader);
            if (thread) (*env)->DeleteLocalRef(env, thread);
        }
    }

    if (path_list_field && dex_elements_field && dexfile_field && cookie_field && long_array_class && get_parent && records) {
        for (int si = 0; si < seed_count; si++) {
            jobject loader = seed_loaders[si];
            seed_loaders[si] = NULL;
            int depth = 0;
            while (loader && depth++ < 16) {
                int duplicate_loader = 0;
                for (size_t i = 0; i < seen_loader_count; ++i) {
                    if ((*env)->IsSameObject(env, loader, seen_loaders[i])) { duplicate_loader = 1; break; }
                }
                if (duplicate_loader) break;
                if (seen_loader_count == seen_loader_capacity) {
                    size_t next_capacity = seen_loader_capacity ? seen_loader_capacity * 2 : 32;
                    jobject *grown = realloc(seen_loaders, next_capacity * sizeof(*seen_loaders));
                    if (!grown) break;
                    seen_loaders = grown; seen_loader_capacity = next_capacity;
                }
                jobject retained = (*env)->NewGlobalRef(env, loader);
                if (!retained) { if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env); break; }
                seen_loaders[seen_loader_count++] = retained;
                if ((*env)->PushLocalFrame(env, 64) < 0) { (*env)->ExceptionClear(env); break; }
                if ((*env)->IsInstanceOf(env, loader, base_dex_classloader_class)) {
                    loader_count++;
                    char loader_name[128] = "";
                    jobject loader_class = (*env)->GetObjectClass(env, loader);
                    if (loader_class && get_name) { jstring name = (jstring)(*env)->CallObjectMethod(env, loader_class, get_name);
                        if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); name = NULL; }
                        if (name) { const char *s = (*env)->GetStringUTFChars(env, name, NULL); if (s) { strncpy(loader_name, s, sizeof(loader_name) - 1); (*env)->ReleaseStringUTFChars(env, name, s); } } }
                    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); goto next_loader; }
                    jobject path_list = (*env)->GetObjectField(env, loader, path_list_field);
                    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); goto next_loader; }
                    jobjectArray elements = path_list ? (jobjectArray)(*env)->GetObjectField(env, path_list, dex_elements_field) : NULL;
                    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); goto next_loader; }
                    jsize element_count = elements ? (*env)->GetArrayLength(env, elements) : 0;
                    for (jsize element_index = 0; element_index < element_count; element_index++) {
                        jobject element = (*env)->GetObjectArrayElement(env, elements, element_index);
                        jobject dexfile = element ? (*env)->GetObjectField(env, element, dexfile_field) : NULL;
                        if ((*env)->ExceptionCheck(env)) {
                            (*env)->ExceptionClear(env); if (element) (*env)->DeleteLocalRef(env, element); continue;
                        }
                        jobject cookie = dexfile ? (*env)->GetObjectField(env, dexfile, cookie_field) : NULL;
                        if ((*env)->ExceptionCheck(env)) {
                            (*env)->ExceptionClear(env); if (element) (*env)->DeleteLocalRef(env, element); if (dexfile) (*env)->DeleteLocalRef(env, dexfile); continue;
                        }
                        if (cookie && (*env)->IsInstanceOf(env, cookie, long_array_class)) {
                            jlongArray array = (jlongArray)cookie;
                            jsize cookie_count = (*env)->GetArrayLength(env, array);
                            jlong *values = (*env)->GetLongArrayElements(env, array, NULL);
                            for (jsize cookie_index = 0; values && cookie_index < cookie_count && seen_count < 2048; cookie_index++) {
                                unsigned long long pointer = (unsigned long long)values[cookie_index];
                                if (pointer < 0x10000) continue;
                                struct DexView view;
                                if (resolve_dexfile(pointer, &view)) {
                                    int duplicate = 0; for (int i = 0; i < seen_count; i++) if (seen[i] == view.begin) { duplicate = 1; break; }
                                    if (duplicate) continue;
                                    seen[seen_count++] = view.begin;
                                    int idx = total_found++;
                                    if (idx < offset) continue;
                                    if (emitted_count >= limit || truncated) { truncated = 1; continue; }
                                    char loaderj[160]; json_escape(loader_name, loaderj, sizeof(loaderj));
                                    char record[520];
                                    int written = snprintf(record, sizeof(record),
                                        "%s{\"dexFilePtr\":\"%llx\",\"begin\":\"%llx\",\"size\":%u,\"magic\":\"%s\",\"format\":\"%s\",\"version\":%u,\"logical\":\"%llx\",\"dataBegin\":\"%llx\",\"dataSize\":%u,\"confidence\":%d,\"loader\":\"%s\"}",
                                        emitted_count ? "," : "", pointer, view.begin, view.size, view.format, view.format, view.version, view.logical, view.data_begin, view.data_size, view.confidence, loaderj);
                                    if (written > 0) {
                                        if (emitted_count > 0 && length + (size_t)written >= MAX_PAGE_BYTES) {
                                            truncated = 1;
                                            continue;
                                        }
                                        if (length + (size_t)written + 1 >= capacity) {
                                            size_t new_capacity = capacity; while (length + (size_t)written + 1 >= new_capacity) new_capacity *= 2;
                                            char *new_records = realloc(records, new_capacity);
                                            if (!new_records) { truncated = 1; continue; }
                                            records = new_records; capacity = new_capacity;
                                        }
                                        memcpy(records + length, record, (size_t)written); length += (size_t)written; records[length] = 0; emitted_count++;
                                    }
                                }
                            }
                            if (values) (*env)->ReleaseLongArrayElements(env, array, values, JNI_ABORT);
                            if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
                        }
                        if (element) (*env)->DeleteLocalRef(env, element);
                        if (dexfile) (*env)->DeleteLocalRef(env, dexfile);
                        if (cookie) (*env)->DeleteLocalRef(env, cookie);
                    }
                }
next_loader:
                if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
                jobject parent = (*env)->CallObjectMethod(env, loader, get_parent);
                if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); parent = NULL; }
                (*env)->DeleteLocalRef(env, loader);
                loader = (*env)->PopLocalFrame(env, parent);
            }
            if (loader) (*env)->DeleteLocalRef(env, loader);
        }
    }
    for (int si = 0; si < seed_count; si++) if (seed_loaders[si]) (*env)->DeleteLocalRef(env, seed_loaders[si]);
    if (adh_jni_exception_check(env)) adh_jni_exception_clear(env);
    for (size_t i = 0; i < seen_loader_count; ++i) (*env)->DeleteGlobalRef(env, seen_loaders[i]);
    free(seen_loaders);
    adh_mem_fd_release();          // no standing /proc/self/mem fd after the command returns
    (*env)->PopLocalFrame(env, NULL);
    adh_jni_detach(did);

    char next_buf[32];
    if (truncated) snprintf(next_buf, sizeof(next_buf), "%d", offset + emitted_count);
    else snprintf(next_buf, sizeof(next_buf), "null");
    size_t output_size = (records ? strlen(records) : 0) + 320;
    char *out = (char *)malloc(output_size);
    if (out) {
        snprintf(out, output_size,
            "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"art_dexfiles\",\"ok\":true,\"loaders\":%d,\"classLoaderCount\":%d,"
            "\"count\":%d,\"total\":%d,\"offset\":%d,\"nextOffset\":%s,\"truncated\":%s,\"hasMore\":%s,\"dexfiles\":[%s]}\n",
            idj, loader_count, loader_count, emitted_count, total_found, offset, next_buf,
            truncated ? "true" : "false", truncated ? "true" : "false", records ? records : "");
        send_line(fd, out);
        free(out);
    }
    free(records);
    LOGI("art_dexfiles: loaders=%d total=%d emitted=%d offset=%d truncated=%d", loader_count, total_found, emitted_count, offset, truncated);
}

void adh_cmd_art_dexfiles(int fd, const char *id) {
    adh_cmd_art_dexfiles_paged(fd, id, 0, 256);
}

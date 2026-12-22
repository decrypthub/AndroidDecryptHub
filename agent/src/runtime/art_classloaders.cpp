// Enumerate all live ClassLoader instances registered in ART's ClassLinker
// (including dynamic DexClassLoader / InMemoryDexClassLoader created by plugins
// or SDKs that are never stored in Thread.contextClassLoader or ActivityThread).
//
// Zero hardcoded art::Runtime field offsets: locates art::ClassLinker* by
// matching its exported C++ vtable (_ZTVN3art11ClassLinkerE) inside Runtime::instance_,
// then walks ClassLinker::VisitClassLoaders under ScopedGCCriticalSection +
// ScopedSuspendAll (same safe protocol LSPlant uses) and materializes GC-safe
// local refs via JNIEnvExt::NewLocalRef before resuming threads.
#include "jni.h"

#include "../hook/got.h"

extern "C" {
ssize_t adh_mem_pread(void *dst, size_t n, unsigned long long addr);
}

#include <android/api-level.h>
#include <pthread.h>
#include <stdint.h>
#include <string.h>

namespace {

// Matches ART's art::ClassLoaderVisitor ABI (virtual dtor + pure virtual Visit).
struct ArtClassLoaderVisitor {
    virtual ~ArtClassLoaderVisitor() = default;
    virtual void Visit(void *mirror_class_loader) = 0;
};

struct CollectVisitor final : ArtClassLoaderVisitor {
    void **raw;
    int count;
    int cap;

    CollectVisitor(void **buf, int limit) : raw(buf), count(0), cap(limit) {}

    void Visit(void *mirror_class_loader) override {
        if (!mirror_class_loader || count >= cap) return;
        for (int i = 0; i < count; i++) {
            if (raw[i] == mirror_class_loader) return;
        }
        raw[count++] = mirror_class_loader;
    }
};

using VisitClassLoadersFn = void (*)(const void *class_linker, ArtClassLoaderVisitor *visitor);
using NewLocalRefFn = jobject (*)(JNIEnv *env, void *mirror_obj);
using ThreadCurrentFn = void *(*)(void);
using GcCriticalCtorFn = void (*)(void *thiz, void *thread, int gc_cause, int collector_type);
using GcCriticalDtorFn = void (*)(void *thiz);
using SuspendAllCtorFn = void (*)(void *thiz, const char *cause, bool long_suspend);
using SuspendAllDtorFn = void (*)(void *thiz);

// Values from art/runtime/gc/gc_cause.h and art/runtime/gc/collector_type.h.
constexpr int kArtGcCauseDebugger = 10;
constexpr int kArtCollectorTypeDebugger = 9;

struct ArtClSyms {
    void *class_linker;
    VisitClassLoadersFn visit_class_loaders;
    NewLocalRefFn new_local_ref;
    ThreadCurrentFn thread_current;
    GcCriticalCtorFn gc_cs_ctor;
    GcCriticalDtorFn gc_cs_dtor;
    SuspendAllCtorFn susp_ctor;
    SuspendAllDtorFn susp_dtor;
    int ready;
};

static ArtClSyms g_syms{};
static pthread_once_t g_syms_once = PTHREAD_ONCE_INIT;

static void *locate_class_linker_via_vtable(void) {
    void *rt_sym = adh_resolve_sym("libart.so", "_ZN3art7Runtime9instance_E");
    void *vtable_cl = adh_resolve_sym("libart.so", "_ZTVN3art11ClassLinkerE");
    void *vtable_aot = adh_resolve_sym("libart.so", "_ZTVN3art14AotClassLinkerE");
    if (!rt_sym || (!vtable_cl && !vtable_aot)) return nullptr;

    void *runtime = nullptr;
    if (adh_mem_pread(&runtime, sizeof(runtime), (unsigned long long)(uintptr_t)rt_sym) != (ssize_t)sizeof(runtime)) {
        return nullptr;
    }
    uintptr_t rt_addr = (uintptr_t)runtime;
    if (rt_addr < 0x10000ULL) return nullptr;

    // Itanium C++ ABI: object vptr points two words past the start of _ZTV*.
    uintptr_t expected1 = vtable_cl ? ((uintptr_t)vtable_cl + 2 * sizeof(void *)) : 0;
    uintptr_t expected2 = vtable_aot ? ((uintptr_t)vtable_aot + 2 * sizeof(void *)) : 0;

    // Read Runtime in small chunks so crossing a VMA end never aborts the whole scan.
    for (size_t off = 0; off < 2048; off += 64) {
        uintptr_t chunk[8];
        memset(chunk, 0, sizeof(chunk));
        ssize_t nread = adh_mem_pread(chunk, sizeof(chunk), (unsigned long long)(rt_addr + off));
        if (nread < (ssize_t)sizeof(uintptr_t)) break;
        size_t count = (size_t)nread / sizeof(uintptr_t);
        for (size_t i = 0; i < count; i++) {
            uintptr_t cand = chunk[i];
            // Strip ARM64 TBI top byte if present; require aligned userspace pointer.
            uintptr_t untagged = cand & 0x00FFFFFFFFFFFFFFULL;
            if (untagged < 0x10000ULL || (untagged & (sizeof(void *) - 1)) != 0) continue;
            uintptr_t vptr = 0;
            if (adh_mem_pread(&vptr, sizeof(vptr), (unsigned long long)untagged) != (ssize_t)sizeof(vptr)) {
                continue;
            }
            if ((expected1 && vptr == expected1) || (expected2 && vptr == expected2)) {
                // MUST return the original tagged pointer (cand), NOT untagged: on ARM64 with
                // Scudo TBI (0xb4...), std::list sentinel comparisons inside VisitClassLoaders
                // compare node->__next_ (tagged) against &class_loaders_ (derived from this).
                return (void *)cand;
            }
        }
    }
    return nullptr;
}

static void init_art_cl_syms(void) {
    if (android_get_device_api_level() < __ANDROID_API_N__) return;

    g_syms.visit_class_loaders = reinterpret_cast<VisitClassLoadersFn>(
        adh_resolve_sym("libart.so", "_ZNK3art11ClassLinker17VisitClassLoadersEPNS_18ClassLoaderVisitorE"));
    g_syms.new_local_ref = reinterpret_cast<NewLocalRefFn>(
        adh_resolve_sym("libart.so", "_ZN3art9JNIEnvExt11NewLocalRefEPNS_6mirror6ObjectE"));
    g_syms.thread_current = reinterpret_cast<ThreadCurrentFn>(
        adh_resolve_sym("libart.so", "_ZN3art6Thread14CurrentFromGdbEv"));
    g_syms.gc_cs_ctor = reinterpret_cast<GcCriticalCtorFn>(
        adh_resolve_sym("libart.so", "_ZN3art2gc23ScopedGCCriticalSectionC2EPNS_6ThreadENS0_7GcCauseENS0_13CollectorTypeE"));
    g_syms.gc_cs_dtor = reinterpret_cast<GcCriticalDtorFn>(
        adh_resolve_sym("libart.so", "_ZN3art2gc23ScopedGCCriticalSectionD2Ev"));
    g_syms.susp_ctor = reinterpret_cast<SuspendAllCtorFn>(
        adh_resolve_sym("libart.so", "_ZN3art16ScopedSuspendAllC2EPKcb"));
    g_syms.susp_dtor = reinterpret_cast<SuspendAllDtorFn>(
        adh_resolve_sym("libart.so", "_ZN3art16ScopedSuspendAllD2Ev"));

    if (!g_syms.visit_class_loaders || !g_syms.new_local_ref || !g_syms.thread_current ||
        !g_syms.gc_cs_ctor || !g_syms.gc_cs_dtor || !g_syms.susp_ctor || !g_syms.susp_dtor) {
        return;
    }

    g_syms.class_linker = locate_class_linker_via_vtable();
    if (!g_syms.class_linker) return;

    g_syms.ready = 1;
}

}  // namespace

extern "C" int adh_art_visit_class_loaders(JNIEnv *env, jobject *out, int cap) {
    if (!env || !out || cap <= 0) return 0;
    pthread_once(&g_syms_once, init_art_cl_syms);
    if (!g_syms.ready) return 0;

    void *self = g_syms.thread_current();
    if (!self) return 0;

    int limit = cap > 64 ? 64 : cap;
    // Reserve JNI local ref capacity before suspending threads so LocalReferenceTable::Add
    // cannot fail or expand while mutators are paused.
    if (env->EnsureLocalCapacity(limit + 16) != JNI_OK) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return 0;
    }

    void *raw[64];
    CollectVisitor visitor(raw, limit);
    int out_count = 0;

    alignas(16) uint8_t gc_buf[64];
    alignas(16) uint8_t susp_buf[64];
    memset(gc_buf, 0, sizeof(gc_buf));
    memset(susp_buf, 0, sizeof(susp_buf));

    g_syms.gc_cs_ctor(gc_buf, self, kArtGcCauseDebugger, kArtCollectorTypeDebugger);
    g_syms.susp_ctor(susp_buf, "adh-classloaders", false);

    g_syms.visit_class_loaders(g_syms.class_linker, &visitor);
    for (int i = 0; i < visitor.count; i++) {
        jobject ref = g_syms.new_local_ref(env, raw[i]);
        if (ref) out[out_count++] = ref;
    }

    g_syms.susp_dtor(susp_buf);
    g_syms.gc_cs_dtor(gc_buf);

    return out_count;
}

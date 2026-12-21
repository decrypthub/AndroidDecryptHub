package com.adh.agent;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.security.Key;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.net.Socket;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import javax.net.ssl.X509ExtendedTrustManager;

/**
 * Fixed LSPlant hooker class bundled with libadh_agent.so.
 *
 * It contains no target knowledge. The native side installs the target method, hook id and
 * backup Method into one instance before calling LSPlant.Hook(). LSPlant routes the target
 * invocation into callback(Object[]); this class invokes the original through the backup and
 * reports one bounded event per hit to the native capture ring.
 *
 * IMPORTANT: nativeReport's signature is part of the ABI with libadh_agent.so. Changing it here
 * REQUIRES regenerating the dex with tools/build_java_hook_bridge.sh AND updating the RegisterNatives
 * descriptor in agent/src/hook/java_lsplant.cpp in the same change - otherwise the dex fails to
 * verify (loudly) instead of silently dropping events.
 */
public final class AdhJavaHookBridge {
    public Method backup;
    public boolean isStatic;
    // Constructor hooks: args[0] is the object being constructed, the original runs on that
    // same receiver, and the invocation result must stay thisObject (the ctor "returns" the
    // new instance). skipOriginal/overrideReturn are rejected at install time for these.
    public boolean isConstructor;
    public int hookId;
    public int hits;
    public volatile long firstHitMs;
    public String lastThis;
    public String lastArg;
    public String lastReturn;
    public String lastError;
    public String target;
    public volatile boolean ready;
    public volatile boolean active;
    public volatile long observationEpoch;
    // Native-owned installations always publish their nonzero controller epoch
    // before activation. Zero preserves the standalone/bootstrap bridge ABI.
    public volatile long controllerEpoch;

    // Hit-time observation controls: filter (substring on this/arg/ret/error),
    // maxEvents (0 = unlimited), throttleMs (0 = off). Never alters original execution.
    public String eventFilter;
    public int maxEvents;
    public int throttleMs;
    public int emittedEvents;
    public int filteredEvents;
    public int limitedEvents;
    public int throttledEvents;
    public long lastEmitMs;

    // active is volatile; the short monitor serializes epoch changes with observations.
    // Native controllers MUST NOT hold the native hook-registry lock when entering Java.
    // Lock order is bridge monitor -> native snapshot, never native registry -> Java.
    public synchronized void setEnabled(boolean enabled) {
        active = false;
        if (observationEpoch == Long.MAX_VALUE) throw new IllegalStateException("hook observation epoch exhausted");
        observationEpoch++;
        active = enabled;
    }
    private boolean observing(long epoch) {
        try { return active && observationEpoch == epoch && (controllerEpoch == 0 || nativeControllerActive(controllerEpoch)); }
        catch (Throwable ignored) { return false; }
    }
    public boolean skipOriginal;
    public String overrideReturn;
    public int argIndex = -1;
    public String argValue;
    // Opt-in per hook: capture a bounded caller chain at the hit (the Java analogue of
    // Thread.backtrace()). Off by default - it costs a stack walk on every hit.
    public boolean captureStack;
    public String lastStack;
    // Bypass hooks fire on every handshake. They still count hits, but they do not emit an event.
    public boolean silent;
    // 0 = not an algorithm hook. 1 Cipher.init, 2 Cipher.doFinal, 3 Mac.init, 4 Mac.doFinal,
    // 5 MessageDigest.digest, 7 Signature.initSign/initVerify, 8 Signature.sign/verify.
    public int cryptoMode;

    private static final Object MEM = new Object();
    private static final HashMap<Integer, String> OPS = new HashMap<Integer, String>();
    private static final HashMap<Integer, byte[]> KEYS = new HashMap<Integer, byte[]>();
    private static final HashMap<Integer, byte[]> IVS = new HashMap<Integer, byte[]>();

    public static void clearCryptoMemo() {
        synchronized (MEM) { OPS.clear(); KEYS.clear(); IVS.clear(); }
        CryptoInputCapture.clear();
    }

    private static final AtomicLong BLOB_SEQ = new AtomicLong(0);
    private static final int BLOB_THRESHOLD_BYTES = 1024;
    private static final int BLOB_PREVIEW_BYTES = 256;
    private static final int MAX_BLOB_BYTES = 256 * 1024;
    private static final int MAX_BLOBS_PER_CALL = 4;
    private static final ThreadLocal<Integer> TOSTRING_DEPTH = new ThreadLocal<Integer>();

    private static final class BlobRef {
        final String id;
        final byte[] data;
        final int totalLength;
        BlobRef(String id, byte[] data, int totalLength) {
            this.id = id; this.data = data; this.totalLength = totalLength;
        }
    }

    private static native void nativeReport(int hookId, String target, String self, String arg, String ret, String error, String stack);
    private static native void nativeBlob(int hookId, String blobId, byte[] data, int totalLength);
    private static native boolean nativeControllerActive(long controllerEpoch);
    private static native void nativeCrypto(int hookId, String target, String algo, String op, byte[] key, byte[] iv, byte[] in, byte[] out);

    private static native long nativeJcaGeneration(int family);
    private static native void nativeJca(int hookId,String target,String algo,String op,
        byte[] key,byte[] iv,byte[] in,byte[] out,byte[] aad,long objectId,long flowId,
        long inputTotal,long outputTotal,long aadTotal,int updates,int aadUpdates,int flags,int keyTotal,int ivTotal,int family);

    private void finishJca(long epoch,CryptoInputCapture.Call call,Object receiver,Object[] params,Object result) {
        try {
            if (!observing(epoch)) return;
            CryptoInputCapture.Snapshot s=CryptoInputCapture.succeeded(call,params,result,nativeJcaGeneration(CryptoInputCapture.family(cryptoMode)));
            if(s==null||!observing(epoch))return;
            nativeJca(hookId,target,algorithm(receiver),s.op,s.key,s.iv,s.input,s.output,s.aad,
                s.objectId,s.flowId,s.total,s.outputTotal,s.aadTotal,s.updates,s.aadUpdates,s.flags,s.keyTotal,s.ivTotal,s.family);
        }catch(Throwable ignored){ /* Observation never replaces original results or exceptions. */ }
    }

    private void noteHit() {
        try {
            Class<?> log = Class.forName("android.util.Log");
            java.lang.reflect.Method info = log.getMethod("i", String.class, String.class);
            info.invoke(null, "rt.java", "bypass hit " + target);
        } catch (Throwable ignored) {
        }
    }

    private static boolean containsText(String haystack, String needle) {
        return haystack != null && !haystack.isEmpty() && haystack.contains(needle);
    }

    private void report(long epoch, String self, String arg, String ret, String error, String stack, List<BlobRef> blobs) {
        if (!observing(epoch)) return;
        String filter = eventFilter;
        if (filter != null && !filter.isEmpty()) {
            if (!containsText(self, filter) && !containsText(arg, filter) &&
                !containsText(ret, filter) && !containsText(error, filter)) {
                filteredEvents++;
                return;
            }
        }
        if (maxEvents > 0 && emittedEvents >= maxEvents) {
            limitedEvents++;
            return;
        }
        if (throttleMs > 0) {
            long now = System.currentTimeMillis();
            if (lastEmitMs > 0L && (now - lastEmitMs) < (long) throttleMs) {
                throttledEvents++;
                return;
            }
            lastEmitMs = now;
        }
        emittedEvents++;
        if (silent) return;
        if (blobs != null && !blobs.isEmpty()) {
            for (int i = 0; i < blobs.size(); i++) {
                if (!observing(epoch)) return;
                BlobRef ref = blobs.get(i);
                try { nativeBlob(hookId, ref.id, ref.data, ref.totalLength); }
                catch (Throwable ignored) {}
            }
        }
        if (!observing(epoch)) return;
        nativeReport(hookId, target, self == null ? "" : self, arg, ret, error, stack);
    }

    /** Escaped managers retain the original trust policy, not an unconditional trust-all. */
    private TrustManager[] trustManagers(TrustManager[] originals, long epoch) {
        if (originals == null || originals.length == 0)
            return new TrustManager[] { new RevocableTrustManager(this, epoch, null) };
        TrustManager[] wrapped = originals.clone();
        for (int i = 0; i < wrapped.length; i++) {
            if (wrapped[i] instanceof X509TrustManager)
                wrapped[i] = new RevocableTrustManager(this, epoch, (X509TrustManager) wrapped[i]);
        }
        return wrapped;
    }

    private static final class RevocableTrustManager extends X509ExtendedTrustManager {
        final AdhJavaHookBridge owner;
        final long epoch, controller;
        final X509TrustManager original;
        RevocableTrustManager(AdhJavaHookBridge owner, long epoch, X509TrustManager original) {
            this.owner = owner; this.epoch = epoch; this.controller = owner.controllerEpoch; this.original = original;
        }
        private boolean isBypassActive() {
            try {
                return owner.active && owner.observationEpoch == epoch && controller != 0 &&
                    owner.controllerEpoch == controller && nativeControllerActive(controller);
            } catch (Throwable ignored) { return false; }
        }
        private X509TrustManager delegate() throws CertificateException {
            // For SSLContext.init(null), no original policy was supplied. Fail closed
            // after revocation rather than keep a manager that accepts every peer.
            if (original == null) throw new CertificateException("SSL bypass revoked: no original trust manager");
            return original;
        }
        @Override public void checkClientTrusted(X509Certificate[] c, String a) throws CertificateException {
            if (!isBypassActive()) delegate().checkClientTrusted(c, a);
        }
        @Override public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException {
            if (!isBypassActive()) delegate().checkServerTrusted(c, a);
        }
        @Override public X509Certificate[] getAcceptedIssuers() {
            return original == null ? new X509Certificate[0] : original.getAcceptedIssuers();
        }
        @Override public void checkClientTrusted(X509Certificate[] c, String a, Socket s) throws CertificateException {
            if (isBypassActive()) return;
            X509TrustManager d = delegate();
            if (d instanceof X509ExtendedTrustManager) ((X509ExtendedTrustManager)d).checkClientTrusted(c, a, s);
            else d.checkClientTrusted(c, a);
        }
        @Override public void checkServerTrusted(X509Certificate[] c, String a, Socket s) throws CertificateException {
            if (isBypassActive()) return;
            X509TrustManager d = delegate();
            if (d instanceof X509ExtendedTrustManager) ((X509ExtendedTrustManager)d).checkServerTrusted(c, a, s);
            else d.checkServerTrusted(c, a);
        }
        @Override public void checkClientTrusted(X509Certificate[] c, String a, SSLEngine s) throws CertificateException {
            if (isBypassActive()) return;
            X509TrustManager d = delegate();
            if (d instanceof X509ExtendedTrustManager) ((X509ExtendedTrustManager)d).checkClientTrusted(c, a, s);
            else d.checkClientTrusted(c, a);
        }
        @Override public void checkServerTrusted(X509Certificate[] c, String a, SSLEngine s) throws CertificateException {
            if (isBypassActive()) return;
            X509TrustManager d = delegate();
            if (d instanceof X509ExtendedTrustManager) ((X509ExtendedTrustManager)d).checkServerTrusted(c, a, s);
            else d.checkServerTrusted(c, a);
        }
    }

    public Object callback(Object[] args) throws Throwable {
        final long epoch;
        final boolean observe;
        String thisText = "", argText = "", stackText = "";
        List<BlobRef> blobs = null;
        synchronized (this) {
            epoch = observationEpoch;
            observe = observing(epoch);
            if (observe) {
                hits++;
                if (firstHitMs == 0L) firstHitMs = System.currentTimeMillis();
                if (silent && cryptoMode == 0 && hits == 1) noteHit();
                String stack = "";
                if (captureStack) {
                    try { stack = stackTrace(); } catch (Throwable t) { stack = "<stack capture failed>"; }
                }
                boolean capped = maxEvents > 0 && emittedEvents >= maxEvents;
                List<BlobRef> collector = (silent || capped) ? null : new ArrayList<BlobRef>(2);
                String self = "";
                if (!isStatic && args != null && args.length > 0 && args[0] != null) {
                    try { self = bounded(args[0], 0, new IdentityHashMap<Object[], Boolean>(), hookId, collector); }
                    catch (Throwable t) { self = "<toString failed>"; }
                }
                String arg;
                try { arg = renderArgs(args, isStatic ? 0 : 1, hookId, collector); } catch (Throwable t) { arg = "<toString failed>"; }
                // toString/getEncoded can themselves call a controller on this same thread.
                thisText = self; argText = arg; stackText = stack;
                if (collector != null && !collector.isEmpty()) blobs = collector;
                if (observing(epoch)) { lastThis = thisText; lastStack = stackText; lastArg = argText; }
            }
        }
        if (!observe) return originalUnobserved(args);
        if (!ready) {
            long deadline = System.nanoTime() + 50_000_000L;
            while (!ready && System.nanoTime() < deadline) Thread.yield();
        }
        if (!ready || backup == null) {
            observedError(epoch, thisText, argText, stackText, "hook backup not ready", blobs);
            throw new IllegalStateException("hook backup not ready");
        }
        Object receiver = isStatic ? null : (args != null && args.length > 0 ? args[0] : null);
        Object[] params = isStatic
            ? (args != null ? args : new Object[0])
            : (args != null && args.length > 1 ? Arrays.copyOfRange(args, 1, args.length) : new Object[0]);
        synchronized (this) {
            if (observing(epoch) && argIndex >= 0 && argIndex < params.length) {
                try {
                    Object rewritten;
                    if ("@trust".equals(argValue)) rewritten = trustManagers((TrustManager[]) params[argIndex], epoch);
                    else rewritten = convertReturn(argValue, backup.getParameterTypes()[argIndex]);
                    String rendered = rewritten == null ? "null" : String.valueOf(rewritten);
                    if (observing(epoch)) { params[argIndex] = rewritten; argText = "@trust".equals(argValue) ? "trust-all" : rendered; lastArg = argText; }
                } catch (Throwable t) {
                    observedError(epoch, thisText, argText, stackText, "argument rewrite failed: " + bounded(t), blobs); throw t;
                }
            }
        }
        if (isConstructor) {
            try {
                backup.invoke(receiver, params);
                observedReturn(epoch, thisText, argText, stackText, receiver, params, receiver, false, blobs);
                return receiver;
            } catch (InvocationTargetException e) {
                Throwable cause = e.getCause() != null ? e.getCause() : e;
                observedError(epoch, thisText, argText, stackText, cause, blobs); throw cause;
            } catch (Throwable t) { observedError(epoch, thisText, argText, stackText, t, blobs); throw t; }
        }
        synchronized (this) {
            // TrustManagerFactory must run its original to retain its policy after revocation.
            if (observing(epoch) && skipOriginal && !"@trust".equals(overrideReturn)) {
                try {
                    Object replaced = skippedReturn(params);
                    observedReturn(epoch, thisText, argText, stackText, receiver, params, replaced, false, blobs);
                    return replaced;
                } catch (Throwable t) { observedError(epoch, thisText, argText, stackText, "return override failed: " + bounded(t), blobs); throw t; }
            }
        }
        CryptoInputCapture.Call jcaCall=null;
        if (CryptoInputCapture.mode(cryptoMode)) {
            try { jcaCall=CryptoInputCapture.before(cryptoMode,receiver,params,nativeJcaGeneration(CryptoInputCapture.family(cryptoMode))); }
            catch (Throwable ignored) { /* Original still executes exactly once. */ }
        }
        try {
            Object result = backup.invoke(receiver, params);
            if (skipOriginal && "@trust".equals(overrideReturn) && observing(epoch)) {
                try {
                    TrustManager[] wrapped = trustManagers((TrustManager[]) result, epoch);
                    if (observing(epoch)) result = wrapped;
                } catch (Throwable ignored) { /* Retain the original trust policy on wrapper failure. */ }
            }
            if (jcaCall!=null) finishJca(epoch,jcaCall,receiver,params,result);
            observedReturn(epoch, thisText, argText, stackText, receiver, params, result, !CryptoInputCapture.mode(cryptoMode), blobs);
            return result;
        } catch (InvocationTargetException e) {
            Throwable cause = e.getCause() != null ? e.getCause() : e;
            observedError(epoch, thisText, argText, stackText, cause, blobs); throw cause;
        } catch (Throwable t) { observedError(epoch, thisText, argText, stackText, t, blobs); throw t; }
        finally { try { CryptoInputCapture.close(jcaCall); } catch (Throwable ignored) {} }
    }

    private synchronized void observedReturn(long epoch, String self, String arg, String stack, Object receiver, Object[] params, Object result, boolean crypto, List<BlobRef> blobs) {
        try {
        if (!observing(epoch)) return;
        boolean capped = maxEvents > 0 && emittedEvents >= maxEvents;
        List<BlobRef> collector = blobs != null ? blobs : ((silent || capped) ? null : new ArrayList<BlobRef>(1));
        String rendered = bounded(result, 0, new IdentityHashMap<Object[], Boolean>(), hookId, collector);
        if (!observing(epoch)) return;
        lastThis = self; lastArg = arg; lastStack = stack; lastReturn = rendered; lastError = "";
        report(epoch, self, arg, lastReturn, lastError, stack, collector);
        if (crypto && cryptoMode != 0 && observing(epoch)) recordCrypto(epoch, receiver, params, result);
        } catch (Throwable ignored) { /* Observation must never replace the original return. */ }
    }
    private synchronized void observedError(long epoch, String self, String arg, String stack, Object error, List<BlobRef> blobs) {
        try {
        if (!observing(epoch)) return;
        String rendered = bounded(error);
        if (!observing(epoch)) return;
        lastThis = self; lastArg = arg; lastStack = stack; lastError = rendered;
        report(epoch, self, arg, "", lastError, stack, blobs);
        } catch (Throwable ignored) { /* Preserve the original exception and its identity. */ }
    }

    /** Soft-disabled hooks must call the original without observing or rewriting it. */
    private Object originalUnobserved(Object[] args) throws Throwable {
        if (!ready) {
            long deadline = System.nanoTime() + 50_000_000L;
            while (!ready && System.nanoTime() < deadline) Thread.yield();
        }
        if (!ready || backup == null) throw new IllegalStateException("hook backup not ready");
        Object receiver = isStatic ? null : (args != null && args.length > 0 ? args[0] : null);
        Object[] params = isStatic
            ? (args != null ? args : new Object[0])
            : (args != null && args.length > 1 ? Arrays.copyOfRange(args, 1, args.length) : new Object[0]);
        try {
            Object result = backup.invoke(receiver, params);
            return isConstructor ? receiver : result;
        } catch (InvocationTargetException e) {
            throw e.getCause() != null ? e.getCause() : e;
        }
    }

    /** What a skipped call returns. @chain hands the peer certificates back. @trust hands the trust-all array. */
    private Object skippedReturn(Object[] params) {
        if ("@chain".equals(overrideReturn)) return chainReturn(params, backup.getReturnType());
        return convertReturn(overrideReturn, backup.getReturnType());
    }

    private static Object chainReturn(Object[] params, Class<?> type) {
        Object chain = null;
        if (params != null) {
            for (Object param : params) {
                if (param instanceof X509Certificate[] || param instanceof List || param instanceof java.security.cert.Certificate[]) {
                    chain = param;
                    break;
                }
            }
        }
        if (chain == null) {
            if (List.class.isAssignableFrom(type)) return java.util.Collections.emptyList();
            return null;
        }
        if (type == void.class || type == Void.class) return null;
        if (List.class.isAssignableFrom(type)) {
            if (chain instanceof List) return chain;
            if (chain instanceof Object[]) return Arrays.asList((Object[]) chain);
        }
        return chain;
    }

    private static final int MAX_VALUE_CHARS = 512;
    // A byte[] argument is usually a request body or a plaintext buffer: 128 hex chars identify it
    // against a capture without turning every hit into a multi-KB event. Raised to 2048 bytes for
    // protocol work: a signing input can be ~1.7 KB, and a truncated one cannot be hashed/replayed.
    private static final int MAX_ARG_BYTES = 2048;
    // The joined multi-argument line is allowed more room than one value, because five short
    // protocol fields otherwise push the interesting one past the cap. Sized so ONE full byte[]
    // (MAX_ARG_BYTES of hex) plus the neighbouring fields still survives: a truncated signing
    // vector cannot be replayed or hashed, which is the whole point of hooking the dispatcher.
    private static final int MAX_ARG_CHARS = 4608;
    private static final char[] HEX = "0123456789abcdef".toCharArray();
    private static final int MAX_STACK_FRAMES = 12;
    private static final int MAX_STACK_CHARS = 512;

    /**
     * Bounded caller chain captured at the hit: "pkg.Class#method:line <- ..." (innermost first).
     * Frames that belong to the hook plumbing itself are skipped - they tell the operator nothing
     * about who really called the target.
     */
    private static String stackTrace() {
        StackTraceElement[] frames = Thread.currentThread().getStackTrace();
        StringBuilder sb = new StringBuilder();
        int written = 0;
        for (StackTraceElement frame : frames) {
            String cls = frame.getClassName();
            // Skip the capture plumbing itself (Thread/VMStack), our own bridge, the ART reflection
            // frame used by java_call, and LSPlant's synthetic subclass for the hooked method - the
            // operator wants the app frames, not our machinery.
            if (cls.equals("java.lang.Thread") || cls.equals("dalvik.system.VMStack") ||
                cls.equals("java.lang.reflect.Method") || cls.startsWith("com.adh.agent.AdhJavaHookBridge") ||
                cls.startsWith("com.android.internal.util.NativeBridge_")) continue;
            if (written++ >= MAX_STACK_FRAMES) break;
            if (sb.length() > 0) sb.append(" <- ");
            sb.append(cls).append('#').append(frame.getMethodName());
            if (frame.getFileName() != null) sb.append(':').append(frame.getLineNumber());
            if (sb.length() >= MAX_STACK_CHARS) break;
        }
        return sb.length() <= MAX_STACK_CHARS ? sb.toString() : sb.substring(0, MAX_STACK_CHARS) + "...";
    }

    private static String renderText(String text, int hookId, List<BlobRef> blobs) {
        if (text == null) return "null";
        if (text.length() <= MAX_VALUE_CHARS) return text;
        String blobId = null;
        int utf8Len = -1;
        if (blobs != null && blobs.size() < MAX_BLOBS_PER_CALL) {
            try {
                byte[] utf8 = text.getBytes(StandardCharsets.UTF_8);
                utf8Len = utf8.length;
                blobId = "jb_" + hookId + "_" + BLOB_SEQ.incrementAndGet();
                byte[] copy = utf8.length <= MAX_BLOB_BYTES ? utf8 : Arrays.copyOf(utf8, MAX_BLOB_BYTES);
                blobs.add(new BlobRef(blobId, copy, utf8.length));
            } catch (Throwable ignored) {
                blobId = null;
            }
        }
        StringBuilder sb = new StringBuilder(MAX_VALUE_CHARS + 64);
        sb.append(text, 0, MAX_VALUE_CHARS).append("...(").append(text.length()).append(" chars");
        if (blobId != null) {
            sb.append(", ").append(utf8Len).append("B, blob=").append(blobId);
        }
        return sb.append(')').toString();
    }

    private static boolean shouldInvokeCustomToString(Object value, String name) {
        if (name.startsWith("android.content.") || name.startsWith("android.view.") ||
            name.startsWith("android.graphics.") || name.startsWith("android.app.") ||
            name.startsWith("android.os.Handler") || name.startsWith("android.os.Looper") ||
            name.startsWith("java.io.") || name.startsWith("java.nio.channels.") ||
            name.startsWith("java.lang.ClassLoader") || name.startsWith("java.lang.Thread") ||
            name.startsWith("dalvik.system.")) {
            return false;
        }
        try {
            Method m = value.getClass().getMethod("toString");
            return m.getDeclaringClass() != Object.class;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static String bounded(Object value) {
        return bounded(value, 0, new IdentityHashMap<Object[], Boolean>(), 0, null);
    }

    private static String bounded(Object value, int depth, IdentityHashMap<Object[], Boolean> seen, int hookId, List<BlobRef> blobs) {
        try {
        if (depth >= 4) return "<max-depth>";
        if (value == null) return "null";
        if (value instanceof String) return renderText((String) value, hookId, blobs);
        if (value instanceof Number || value instanceof Boolean || value instanceof Character) {
            return cap(String.valueOf(value));
        }
        // A protocol analysis is blocked by "byte[]@1234abc": the body/plaintext IS the answer,
        // so render a bounded hex head plus the true length instead of an identity string. For
        // buffers above BLOB_THRESHOLD_BYTES, also snapshot the raw bytes as an out-of-band blob
        // artifact referenced by blob=<id> so large payloads are never lost to the text cap.
        if (value instanceof byte[]) {
            byte[] raw = (byte[]) value;
            String blobId = null;
            if (blobs != null && raw.length > BLOB_THRESHOLD_BYTES && blobs.size() < MAX_BLOBS_PER_CALL) {
                blobId = "jb_" + hookId + "_" + BLOB_SEQ.incrementAndGet();
                int snapLen = Math.min(raw.length, MAX_BLOB_BYTES);
                byte[] copy = Arrays.copyOf(raw, snapLen);
                blobs.add(new BlobRef(blobId, copy, raw.length));
            }
            int limit = (blobId != null && raw.length > MAX_ARG_BYTES) ? BLOB_PREVIEW_BYTES : MAX_ARG_BYTES;
            int n = Math.min(raw.length, limit);
            StringBuilder sb = new StringBuilder(n * 2 + 40);
            for (int i = 0; i < n; i++) {
                int b = raw[i] & 0xff;
                sb.append(HEX[b >>> 4]).append(HEX[b & 0x0f]);
            }
            sb.append(raw.length > n ? "...(" : "(").append(raw.length).append("B");
            if (blobId != null) sb.append(", blob=").append(blobId);
            return sb.append(')').toString();
        }
        if (value instanceof char[]) return renderText(new String((char[]) value), hookId, blobs);
        if (value instanceof int[]) return cap(Arrays.toString((int[]) value));
        if (value instanceof long[]) return cap(Arrays.toString((long[]) value));
        if (value instanceof short[]) return cap(Arrays.toString((short[]) value));
        // An ARRAY argument is the normal shape of a JNI dispatcher call (Bridge.entry takes an
        // Object[]), so it must be budgeted like the joined argument line, not like one value:
        // capping the whole array at MAX_VALUE_CHARS showed only its first element -- which is how
        // a 7-element signing vector was previously inferred from a 512-char window.
        if (value instanceof Object[]) {
            Object[] array = (Object[]) value;
            if (seen.containsKey(array)) return "<cycle>";
            seen.put(array, Boolean.TRUE);
            try { return cap(renderArray(array, depth, seen, hookId, blobs), MAX_ARG_CHARS); }
            finally { seen.remove(array); }
        }
        if (value instanceof java.net.URI || value instanceof java.net.URL) return renderText(String.valueOf(value), hookId, blobs);
        if (value instanceof CharSequence) return renderText(String.valueOf(value), hookId, blobs);
        if (value instanceof java.util.Map || value instanceof java.util.Collection) {
            try {
                return renderText(String.valueOf(value), hookId, blobs);
            } catch (Throwable ignored) {
                return value.getClass().getName();
            }
        }
        if (value instanceof Throwable) return renderText(String.valueOf(value), hookId, blobs);
        // org.json objects are the shape most request payloads take; their toString is the payload.
        String name = value.getClass().getName();
        if (name.startsWith("org.json.")) {
            try {
                return renderText(String.valueOf(value), hookId, blobs);
            } catch (Throwable ignored) {
                return name;
            }
        }
        // Kotlin data classes / sealed events / Protobuf messages / OkHttp requests override toString().
        // Invoke safely with a re-entrancy guard and length/blob bounding so polymorphic dispatchers
        // (e.g. fj.t5) reveal both their concrete runtime class and field payload instead of only @hash.
        if (shouldInvokeCustomToString(value, name)) {
            Integer curDepth = TOSTRING_DEPTH.get();
            int d = curDepth == null ? 0 : curDepth.intValue();
            if (d < 2) {
                TOSTRING_DEPTH.set(Integer.valueOf(d + 1));
                try {
                    String rendered = String.valueOf(value);
                    if (rendered != null && !rendered.isEmpty()) {
                        return name + ": " + renderText(rendered, hookId, blobs);
                    }
                } catch (Throwable ignored) {
                    // Fall back to identity below.
                } finally {
                    if (d == 0) TOSTRING_DEPTH.remove();
                    else TOSTRING_DEPTH.set(Integer.valueOf(d));
                }
            }
        }
        return name + "@" + Integer.toHexString(System.identityHashCode(value));
        } catch (Throwable ignored) { return "<render-error>"; }
    }

    /** All call arguments, receiver excluded. One argument keeps the historical bare-value form. */
    private static String renderArgs(Object[] args, int from, int hookId, List<BlobRef> blobs) {
        if (args == null || args.length <= from) return "";
        int count = args.length - from;
        if (count == 1) return bounded(args[from], 0, new IdentityHashMap<Object[], Boolean>(), hookId, blobs);
        StringBuilder sb = new StringBuilder();
        for (int i = from; i < args.length; i++) {
            if (sb.length() > 0) sb.append(", ");
            sb.append(i - from).append('=').append(bounded(args[i], 0, new IdentityHashMap<Object[], Boolean>(), hookId, blobs));
            if (sb.length() >= MAX_ARG_CHARS) break;
        }
        return cap(sb.toString(), MAX_ARG_CHARS);
    }

    private static String renderArray(Object[] values, int depth, IdentityHashMap<Object[], Boolean> seen, int hookId, List<BlobRef> blobs) {
        StringBuilder sb = new StringBuilder("[");
        int n = Math.min(values.length, 8);
        for (int i = 0; i < n; i++) {
            if (i > 0) sb.append(", ");
            try { sb.append(bounded(values[i], depth + 1, seen, hookId, blobs)); }
            catch (Throwable ignored) { sb.append("<render-error>"); }
            if (sb.length() >= MAX_ARG_CHARS) break;
        }
        if (values.length > n) sb.append(", ...(").append(values.length).append(')');
        return sb.append(']').toString();
    }

    private static String cap(String text) { return cap(text, MAX_VALUE_CHARS); }

    private static String cap(String text, int limit) {
        return text.length() <= limit ? text : text.substring(0, limit) + "...";
    }

    private static long parseLongValue(String value) {
        String v = value == null ? "" : value.trim();
        return (v.startsWith("0x") || v.startsWith("0X"))
            ? Long.parseLong(v.substring(2), 16)
            : Long.parseLong(v);
    }

    /**
     * Convert a substitution string to a value of the declared type.
     */
    private static Object convertReturn(String value, Class<?> type) {
        boolean nullish = value == null || value.length() == 0 || value.equalsIgnoreCase("null");
        if (type == void.class || type == Void.class) return null;
        if (type == String.class) return nullish ? null : value;
        if (type == boolean.class || type == Boolean.class) {
            return nullish ? Boolean.FALSE : (Boolean.parseBoolean(value) || "1".equals(value));
        }
        if (type == byte.class || type == Byte.class) return nullish ? (byte) 0 : (byte) parseLongValue(value);
        if (type == char.class || type == Character.class) return nullish ? (char) 0 : (value.isEmpty() ? (char) 0 : value.charAt(0));
        if (type == short.class || type == Short.class) return nullish ? (short) 0 : (short) parseLongValue(value);
        if (type == int.class || type == Integer.class) return nullish ? 0 : (int) parseLongValue(value);
        if (type == long.class || type == Long.class) return nullish ? 0L : parseLongValue(value);
        if (type == float.class || type == Float.class) return nullish ? 0f : Float.parseFloat(value);
        if (type == double.class || type == Double.class) return nullish ? 0d : Double.parseDouble(value);
        if (type == Object.class) return nullish ? null : value;
        if (nullish) return null;
        throw new IllegalArgumentException("unsupported return override type " + type.getName());
    }

    private void recordCrypto(long epoch, Object receiver, Object[] params, Object result) {
        if (!observing(epoch)) return;
        try {
            int id = receiver == null ? 0 : System.identityHashCode(receiver);
            String algo = algorithm(receiver);
            if (cryptoMode == 7) {
                String op = sigOp();
                byte[] key = encodedKey(params);
                byte[] iv = parameterIv(params);
                if (!observing(epoch)) return;
                remember(id, op, key, iv);
                nativeCrypto(hookId, target, algo, op, key, iv, null, null);
                return;
            }
            String op;
            byte[] key;
            byte[] iv;
            synchronized (MEM) {
                op = OPS.containsKey(id) ? OPS.get(id) : defaultOp();
                key = KEYS.get(id);
                iv = IVS.get(id);
            }
            byte[] in = inputBytes(params);
            byte[] out = result instanceof byte[] ? (byte[]) result : null;
            if (observing(epoch)) nativeCrypto(hookId, target, algo, op, key, iv, in, out);
        } catch (Throwable ignored) {
        }
    }

    private String defaultOp() {
        if (cryptoMode == 8) return sigOp();
        return "doFinal";
    }

    private String sigOp() {
        // Method names are initVerify / verify. Match the lowercase form so initVerify is not
        // stored as "sign" and then copied onto the later verify() call.
        String name = target == null ? "" : target.toLowerCase();
        return name.indexOf("verify") >= 0 ? "verify" : "sign";
    }


    private static String algorithm(Object receiver) {
        if (receiver == null) return "";
        try {
            Method method = receiver.getClass().getMethod("getAlgorithm");
            Object value = method.invoke(receiver);
            return value instanceof String ? (String) value : "";
        } catch (Throwable ignored) {
            return "";
        }
    }

    private static byte[] encodedKey(Object[] params) {
        if (params == null) return null;
        for (Object param : params) {
            if (param instanceof Key) {
                try { return ((Key) param).getEncoded(); } catch (Throwable ignored) { return null; }
            }
        }
        return null;
    }

    private static byte[] parameterIv(Object[] params) {
        if (params == null) return null;
        for (Object param : params) {
            if (param instanceof javax.crypto.spec.IvParameterSpec) {
                return ((javax.crypto.spec.IvParameterSpec) param).getIV();
            }
            if (param instanceof javax.crypto.spec.GCMParameterSpec) {
                return ((javax.crypto.spec.GCMParameterSpec) param).getIV();
            }
        }
        return null;
    }

    private static byte[] inputBytes(Object[] params) {
        if (params == null) return null;
        for (int i = 0; i < params.length; i++) {
            if (!(params[i] instanceof byte[])) continue;
            byte[] raw = (byte[]) params[i];
            if (i + 2 < params.length && params[i + 1] instanceof Integer && params[i + 2] instanceof Integer) {
                int off = ((Integer) params[i + 1]).intValue();
                int len = ((Integer) params[i + 2]).intValue();
                if (off >= 0 && len >= 0 && off <= raw.length && len <= raw.length - off) {
                    return Arrays.copyOfRange(raw, off, off + len);
                }
            }
            return raw;
        }
        return null;
    }

    private static void remember(int id, String op, byte[] key, byte[] iv) {
        synchronized (MEM) {
            if (OPS.size() > 256) {
                OPS.clear();
                KEYS.clear();
                IVS.clear();
            }
            if (op != null) OPS.put(id, op);
            if (key != null) KEYS.put(id, key); else KEYS.remove(id);
            if (iv != null) IVS.put(id, iv); else IVS.remove(id);
        }
    }

    public void reset() {
        hits = 0;
        lastArg = "";
        lastReturn = "";
        lastError = "";
        lastStack = "";
    }
}

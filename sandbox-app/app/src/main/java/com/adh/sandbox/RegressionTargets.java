package com.adh.sandbox;

import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Signature;
import java.security.SignatureSpi;
import java.security.spec.AlgorithmParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import javax.crypto.Mac;
import javax.crypto.MacSpi;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

/** Synthetic, deterministic app-owned hook targets. No real keys or traffic are used. */
public final class RegressionTargets {
    public RegressionTargets() {}
    public static int narrowStatic(boolean z, byte b, short s, char c) {
        return (z ? 10000000 : 0) + 100*b + 10*s + c;
    }
    public int narrowInstance(boolean z, byte b, short s, char c) { return narrowStatic(z,b,s,c); }

    private static final CharSequence THROWING_TEXT = new CharSequence() {
        public int length() { return 4; }
        public char charAt(int i) { return "REAL".charAt(i); }
        public CharSequence subSequence(int a,int b) { return "REAL".subSequence(a,b); }
        @Override public String toString() { throw new IllegalStateException("ADH_TOSTRING_BOMB"); }
    };
    public static CharSequence returnThrowingCharSequence() { return THROWING_TEXT; }
    public static Object[] returnSelfReferentialArray() {
        Object[] result = new Object[2]; result[0]=result; result[1]="ADH_SELF_ARRAY"; return result;
    }
    public static Map<String,Object> returnEdgesProbe() {
        CharSequence real=returnThrowingCharSequence();
        Object[] cycle=returnSelfReferentialArray();
        boolean bomb=false;
        try { real.toString(); } catch (IllegalStateException expected) { bomb=true; }
        return fields("ok",real==THROWING_TEXT && real.length()==4 && real.charAt(0)=='R' &&
                      cycle[0]==cycle && "ADH_SELF_ARRAY".equals(cycle[1]) && bomb,
                      "textIdentityPreserved",real==THROWING_TEXT,"toStringThrows",bomb,
                      "selfReferencePreserved",cycle[0]==cycle,"observationCheck","external-hook-events");
    }

    public static String reflectionTarget(String input) { return "ADH_REFLECT:"+input; }
    public static String invokeViaReflection(String input) throws Exception {
        Method method=RegressionTargets.class.getMethod("reflectionTarget",String.class);
        return (String)method.invoke(null,input);
    }
    public static Map<String,Object> reflectionProbe() throws Exception {
        String result=invokeViaReflection("known");
        Method invoke=Method.class.getDeclaredMethod("invoke",Object.class,Object[].class);
        return fields("ok","ADH_REFLECT:known".equals(result),"result",result,
                      "rejectedHookClass",invoke.getDeclaringClass().getName(),
                      "rejectedHookMethod",invoke.getName(),"rejectionCheck","external-java_hook-response");
    }

    public static int bridgePing(int value) { return value*31+7; }

    // Private, explicitly selected provider: never changes the app's/global provider order.
    // These checksum SPIs are TEST DOUBLES, not cryptographic implementations.
    @SuppressWarnings("deprecation")
    public static final class FixtureProvider extends Provider {
        public FixtureProvider() {
            super("ADHRegression",1.0,"Synthetic regression-only checksum provider");
            put("Signature.ADHRegressionSignature",FixtureSignatureSpi.class.getName());
            put("Mac.ADHRegressionMac",FixtureMacSpi.class.getName());
        }
    }
    private static final Provider PROVIDER=new FixtureProvider();
    public static final class FixturePrivateKey implements PrivateKey {
        private static final long serialVersionUID=1L;
        private final boolean extractable;
        public FixturePrivateKey(boolean extractable) { this.extractable=extractable; }
        public String getAlgorithm() { return "ADHRegressionSignature"; }
        public String getFormat() { return extractable ? "RAW" : null; }
        public byte[] getEncoded() {
            if (!extractable) return null;
            byte[] key=new byte[32]; Arrays.fill(key,(byte)0x5a); return key;
        }
    }
    public static final class FixtureSignatureSpi extends SignatureSpi {
        private int sum,count;
        public FixtureSignatureSpi() {}
        protected void engineInitVerify(PublicKey key) throws InvalidKeyException { throw new InvalidKeyException("sign-only test double"); }
        protected void engineInitSign(PrivateKey key) throws InvalidKeyException {
            if (!(key instanceof FixturePrivateKey)) throw new InvalidKeyException("fixture key required");
            sum=0; count=0;
        }
        protected void engineUpdate(byte value) { sum+=(value&255); count++; }
        protected void engineUpdate(byte[] input,int offset,int size) { for(int i=0;i<size;i++)engineUpdate(input[offset+i]); }
        protected byte[] engineSign() { byte[] out=checksum(sum,count);sum=count=0;return out; }
        protected boolean engineVerify(byte[] sig) { return false; }
        @SuppressWarnings("deprecation") protected void engineSetParameter(String key,Object value) {}
        @SuppressWarnings("deprecation") protected Object engineGetParameter(String key) { return null; }
    }
    public static Map<String,Object> signatureReinitProbe() throws Exception {
        Signature signer=Signature.getInstance("ADHRegressionSignature",PROVIDER);
        FixturePrivateKey first=new FixturePrivateKey(true),second=new FixturePrivateKey(false);
        byte[] a="ADH_SIGNATURE_FIRST".getBytes(StandardCharsets.US_ASCII);
        byte[] b="ADH_SIGNATURE_SECOND".getBytes(StandardCharsets.US_ASCII);
        signer.initSign(first); signer.update(a); byte[] outA=signer.sign();
        signer.initSign(second); signer.update(b); byte[] outB=signer.sign();
        return fields("ok",Arrays.equals(outA,checksum(a)) && Arrays.equals(outB,checksum(b)) && second.getEncoded()==null,
                      "algorithm",signer.getAlgorithm(),"firstSignature",hex(outA),"secondSignature",hex(outB),
                      "firstInputHex",hex(a),"secondInputHex",hex(b),"firstKeyBytes",first.getEncoded().length,
                      "secondKeyEncodedNull",second.getEncoded()==null,"expectedSecondCapturedKeyBytes",0,
                      "observationCheck","external-Signature-events");
    }

    public static final class UpdateGate {
        public final CountDownLatch entered=new CountDownLatch(1),release=new CountDownLatch(1);
    }
    public static final class BlockingKey implements SecretKey {
        private static final long serialVersionUID=1L;
        final UpdateGate gate;
        public BlockingKey(UpdateGate gate) { this.gate=gate; }
        public String getAlgorithm() { return "ADHRegressionMac"; }
        public String getFormat() { return "RAW"; }
        public byte[] getEncoded() { byte[] key=new byte[16];Arrays.fill(key,(byte)0x37);return key; }
    }
    public static final class FixtureMacSpi extends MacSpi {
        private UpdateGate gate;
        private int sum,count;
        public FixtureMacSpi() {}
        protected int engineGetMacLength() { return 8; }
        protected void engineInit(Key key,AlgorithmParameterSpec params) throws InvalidKeyException {
            if (key==null) throw new InvalidKeyException("fixture key required");
            gate=key instanceof BlockingKey ? ((BlockingKey)key).gate : null;sum=count=0;
        }
        private void awaitGate() {
            UpdateGate current=gate;
            if (current==null) return;
            gate=null; current.entered.countDown();
            try {
                if (!current.release.await(4,TimeUnit.SECONDS)) throw new IllegalStateException("update gate timeout");
            } catch (InterruptedException e) { Thread.currentThread().interrupt();throw new IllegalStateException(e); }
        }
        protected void engineUpdate(byte value) { awaitGate();sum+=(value&255);count++; }
        protected void engineUpdate(byte[] input,int offset,int size) {
            awaitGate(); for(int i=0;i<size;i++){sum+=(input[offset+i]&255);count++;}
        }
        protected byte[] engineDoFinal() { byte[] result=checksum(sum,count);engineReset();return result; }
        protected void engineReset() { sum=count=0; }
    }
    public static Mac newFixtureMac() throws Exception { return Mac.getInstance("ADHRegressionMac",PROVIDER); }
    public static byte[] evictionInput() {
        byte[] input=new byte[384];for(int i=0;i<input.length;i++)input[i]=(byte)(0xa7+i*13);return input;
    }
    public static Map<String,Object> cryptoEvictionProbe() throws Exception {
        UpdateGate gate=new UpdateGate(); Mac target=newFixtureMac();target.init(new BlockingKey(gate));
        byte[] input=evictionInput();
        AtomicReference<Throwable> failure=new AtomicReference<>();
        AtomicReference<byte[]> result=new AtomicReference<>();
        Thread update=new Thread(() -> {
            try { target.update(input); result.set(target.doFinal()); }
            catch(Throwable t) { failure.set(t); }
        },"ADHRegressionInFlightMac");
        ArrayList<Mac> retained=new ArrayList<>();
        update.start();
        try {
            if (!gate.entered.await(2,TimeUnit.SECONDS)) throw new IllegalStateException("update did not enter provider");
            // This runs on a DIFFERENT thread while target.update is still in flight.
            for(int i=0;i<150;i++) {
                Mac churn=newFixtureMac();retained.add(churn);
                churn.init(new SecretKeySpec(new byte[]{1,2,3,4},"ADHRegressionMac"));
                churn.update(new byte[]{(byte)i});churn.doFinal();
            }
        } finally { gate.release.countDown(); update.join(2000); }
        if (update.isAlive()) throw new IllegalStateException("in-flight update did not finish");
        if (failure.get()!=null) throw new IllegalStateException("in-flight update failed",failure.get());
        return fields("ok",Arrays.equals(checksum(input),result.get()) && retained.size()==150,
                      "algorithm","ADHRegressionMac","churnInstances",retained.size(),"inputBytes",input.length,
                      "inputHex",hex(input),"actualMac",hex(result.get()),"expectedMac",hex(checksum(input)),
                      "forbiddenCapture","COMPLETE=true,inputTotal=0","observationCheck","external-Mac-events");
    }
    private static byte[] checksum(int sum,int count) { return ByteBuffer.allocate(8).putInt(sum).putInt(count).array(); }
    private static byte[] checksum(byte[] input) { int sum=0;for(byte b:input)sum+=b&255;return checksum(sum,input.length); }
    private static String hex(byte[] data) {
        if(data==null)return "null";StringBuilder out=new StringBuilder(data.length*2);
        for(byte b:data)out.append(Character.forDigit((b>>>4)&15,16)).append(Character.forDigit(b&15,16));return out.toString();
    }
    static Map<String,Object> fields(Object... pairs) {
        Map<String,Object> result=new LinkedHashMap<>();for(int i=0;i<pairs.length;i+=2)result.put((String)pairs[i],pairs[i+1]);return result;
    }
}

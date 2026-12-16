import com.adh.agent.AdhJavaHookBridge;
import com.adh.sandbox.Detection;
import com.adh.sandbox.RegressionTargets;
import java.lang.reflect.Method;
import java.security.Key;
import java.security.PrivateKey;
import java.security.Signature;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** Runs shipping Java observation code, not a rewritten model of its behavior. */
public final class RegressionHostProbe {
    static final class Row { byte[] key,input; long total; int flags; }
    static final List<Row> rows=Collections.synchronizedList(new ArrayList<>());
    public static void record(byte[] key,byte[] input,long total,int flags) {
        Row row=new Row();row.key=key==null?null:key.clone();row.input=input==null?null:input.clone();
        row.total=total;row.flags=flags;rows.add(row);
    }
    static void check(boolean condition,String why) { if(!condition)throw new AssertionError(why); }
    static Object call(Class<?> owner,String name,int mode,Object receiver,Class<?>[] types,Object... args) throws Throwable {
        Method method=owner.getMethod(name,types);
        AdhJavaHookBridge bridge=new AdhJavaHookBridge();
        bridge.backup=method;bridge.ready=true;bridge.active=true;bridge.isStatic=receiver==null;
        bridge.target=owner.getName()+"."+name+"(";bridge.cryptoMode=mode;
        Object[] actual=args;
        if(receiver!=null){actual=new Object[args.length+1];actual[0]=receiver;System.arraycopy(args,0,actual,1,args.length);}
        return bridge.callback(actual);
    }
    static void init(Mac mac,Key key) throws Throwable { call(Mac.class,"init",3,mac,new Class<?>[]{Key.class},key); }
    static void update(Mac mac,byte[] input) throws Throwable { call(Mac.class,"update",13,mac,new Class<?>[]{byte[].class},input); }
    static void finish(Mac mac) throws Throwable { call(Mac.class,"doFinal",4,mac,new Class<?>[]{}); }
    public static void main(String[] args) throws Throwable {
        System.load(args[0]);
        System.out.println("CHECK native arithmetic and stable buffer");
        check(Detection.stackArgsProbe()==7150L && Detection.stackArgsOutValue()==11758L,"site stack args/out");
        check(Detection.stackArgsVtableProbe()==7150L && Detection.stackArgsOutValue()==11758L,"vtable stack args/out");
        check(Detection.allFfBufferAddr()!=0 && Detection.allFfBufferAddr()==Detection.allFfBufferAddr(),"stable buffer address");
        check(Detection.allFfBufferChecksum()==16711680,"64KiB FF checksum");
        check(Double.doubleToRawLongBits(Detection.noargDoubleReturn())==Double.doubleToRawLongBits(Math.PI),"d0 return bits");
        System.out.println("CHECK A-form narrow JNI");
        check(Detection.jniNarrowAFormProbe()==9080,"A-form narrow values with dirty padding");
        System.out.println("CHECK nested critical JNI");
        check(Detection.jniNestedCriticalProbe()==0x11223344,"nested critical COMMIT/final release");
        System.out.println("PASS native/JNI: stack=7150 out=11758 FF64K=16711680 double=400921fb54442d18 narrowA=9080 nested=11223344");

        Object text=call(RegressionTargets.class,"returnThrowingCharSequence",0,null,new Class<?>[]{});
        check(text instanceof CharSequence && ((CharSequence)text).charAt(0)=='R',"throwing toString replaced caller return");
        Object[] cycle=(Object[])call(RegressionTargets.class,"returnSelfReferentialArray",0,null,new Class<?>[]{});
        check(cycle[0]==cycle,"cyclic array replaced caller return");
        check(Boolean.TRUE.equals(RegressionTargets.reflectionProbe().get("ok")),"reflection remains usable");
        check(Boolean.TRUE.equals(RegressionTargets.signatureReinitProbe().get("ok")),"signature fixture baseline");
        check(Boolean.TRUE.equals(RegressionTargets.cryptoEvictionProbe().get("ok")),"concurrent Mac fixture baseline");
        System.out.println("PASS Java fixture baselines and observedReturn exception isolation");

        AdhJavaHookBridge.clearCryptoMemo();rows.clear();
        Signature signature=Signature.getInstance("ADHRegressionSignature",new RegressionTargets.FixtureProvider());
        call(Signature.class,"initSign",7,signature,new Class<?>[]{PrivateKey.class},new RegressionTargets.FixturePrivateKey(true));
        signature.update(new byte[]{1,2,3});call(Signature.class,"sign",8,signature,new Class<?>[]{});
        check(rows.get(rows.size()-1).key.length==32,"extractable key captured");
        call(Signature.class,"initSign",7,signature,new Class<?>[]{PrivateKey.class},new RegressionTargets.FixturePrivateKey(false));
        signature.update(new byte[]{4,5,6});call(Signature.class,"sign",8,signature,new Class<?>[]{});
        check(rows.get(rows.size()-1).key==null,"opaque re-init must clear stale key");
        System.out.println("PASS shipping bridge Signature re-init: key bytes 32 -> absent");

        AdhJavaHookBridge.clearCryptoMemo();rows.clear();
        RegressionTargets.UpdateGate gate=new RegressionTargets.UpdateGate();
        Mac target=RegressionTargets.newFixtureMac();init(target,new RegressionTargets.BlockingKey(gate));
        byte[] input=RegressionTargets.evictionInput();
        AtomicReference<Throwable> failure=new AtomicReference<>();
        Thread worker=new Thread(() -> {try{update(target,input);}catch(Throwable t){failure.set(t);}},"capture-update");
        List<Mac> retained=new ArrayList<>();worker.start();
        try {
            check(gate.entered.await(2,TimeUnit.SECONDS),"capture update in-flight");
            for(int i=0;i<150;i++){
                Mac churn=RegressionTargets.newFixtureMac();retained.add(churn);
                init(churn,new SecretKeySpec(new byte[]{9,8,7,6},"ADHRegressionMac"));
                update(churn,new byte[]{(byte)i});finish(churn);
            }
        } finally { gate.release.countDown();worker.join(2000); }
        check(!worker.isAlive() && failure.get()==null,"capture update finished cleanly");
        rows.clear();finish(target);
        check(rows.size()==1,"one target final event");
        Row last=rows.get(0);
        check(!((last.flags&2)!=0 && last.total==0),"false COMPLETE with zero bytes");
        check(last.total==384 && Arrays.equals(last.input,input),"in-flight input lost during eviction churn");
        System.out.println("PASS shipping CryptoInputCapture: 150 concurrent-churn instances, inputTotal="+last.total+", COMPLETE="+((last.flags&2)!=0));
    }
}

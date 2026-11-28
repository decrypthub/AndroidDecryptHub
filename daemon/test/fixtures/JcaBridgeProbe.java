import com.adh.agent.AdhJavaHookBridge;
import javax.crypto.*;
import javax.crypto.spec.*;
import java.security.*;
import java.security.spec.AlgorithmParameterSpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.lang.reflect.*;
import java.util.*;

/** Executes the shipping bridge around real, unmodified JCA methods. JNI is only the record sink. */
public final class JcaBridgeProbe {
    static final byte[] DATA="ADH_JCA_CHAIN_v1|payload|0123456789abcdefghijklm".getBytes(StandardCharsets.UTF_8);
    static final byte[] KEY=new byte[16],IV=new byte[16],AAD="ADH_AAD_v1".getBytes(StandardCharsets.UTF_8);
    static{for(int i=0;i<16;i++){KEY[i]=(byte)i;IV[i]=(byte)(16+i);}}
    static final List<Row> rows=new ArrayList<Row>();
    static final boolean CURRENT;
    static{boolean current;try{AdhJavaHookBridge.class.getDeclaredMethod("nativeJcaGeneration",int.class);current=true;}catch(Exception e){current=false;}CURRENT=current;}
    static native void generation(long value);
    static class Row {String algo,op;byte[] key,iv,in,out,aad;long object,flow,total,outTotal,aadTotal;int updates,aadUpdates,flags,keyTotal,ivTotal,family;}
    public static void record(String algo,String op,byte[]key,byte[]iv,byte[]in,byte[]out,byte[]aad,long object,long flow,long total,long outTotal,long aadTotal,int updates,int aadUpdates,int flags,int keyTotal,int ivTotal,int family){
        Row r=new Row();r.algo=algo;r.op=op;r.key=copy(key);r.iv=copy(iv);r.in=copy(in);r.out=copy(out);r.aad=copy(aad);r.object=object;r.flow=flow;r.total=total;r.outTotal=outTotal;r.aadTotal=aadTotal;r.updates=updates;r.aadUpdates=aadUpdates;r.flags=flags;r.keyTotal=keyTotal;r.ivTotal=ivTotal;r.family=family;rows.add(r);
    }
    static byte[] copy(byte[]b){return b==null?null:b.clone();}
    static String hex(byte[]b){if(b==null)return "missing";StringBuilder s=new StringBuilder();for(byte v:b)s.append(String.format("%02x",v&255));return s.toString();}
    static void check(boolean v,String why){if(!v)throw new AssertionError(why);}
    static Object call(Class<?> cls,String name,int mode,Object receiver,Class<?>[]types,Object...params)throws Throwable{
        Method m=cls.getMethod(name,types);
        if(!CURRENT&&mode>=13){try{return m.invoke(receiver,params);}catch(InvocationTargetException e){throw e.getCause();}}
        AdhJavaHookBridge b=new AdhJavaHookBridge();b.backup=m;b.ready=true;b.active=true;b.silent=true;b.isStatic=receiver==null;b.cryptoMode=mode;b.hookId=1;b.target=cls.getName()+"."+name+"(";
        for(int i=0;i<types.length;i++)b.target+=(i==0?"":",")+types[i].getName();b.target+=")";
        Object[] args=receiver==null?params:new Object[params.length+1];if(receiver!=null){args[0]=receiver;System.arraycopy(params,0,args,1,params.length);}return b.callback(args);
    }
    static Mac mac(byte[]key)throws Throwable{Mac m=Mac.getInstance("HmacSHA256");call(Mac.class,"init",3,m,new Class<?>[]{Key.class},new SecretKeySpec(key,"HmacSHA256"));rows.clear();return m;}
    static void mu(Mac m,byte[]b)throws Throwable{call(Mac.class,"update",13,m,new Class<?>[]{byte[].class},b);}
    static byte[] mf(Mac m)throws Throwable{return(byte[])call(Mac.class,"doFinal",4,m,new Class<?>[]{});}
    static byte[] macOracle(byte[]key,byte[]data)throws Exception{Mac m=Mac.getInstance("HmacSHA256");m.init(new SecretKeySpec(key,"HmacSHA256"));return m.doFinal(data);}
    static Cipher cipher(String transform,int op,byte[]key,byte[]iv)throws Throwable{Cipher c=Cipher.getInstance(transform);AlgorithmParameterSpec spec=transform.contains("GCM")?new GCMParameterSpec(128,iv):new IvParameterSpec(iv);call(Cipher.class,"init",1,c,new Class<?>[]{int.class,Key.class,AlgorithmParameterSpec.class},op,new SecretKeySpec(key,"AES"),spec);rows.clear();return c;}
    static byte[] cu(Cipher c,byte[]b,int off,int n)throws Throwable{return(byte[])call(Cipher.class,"update",17,c,new Class<?>[]{byte[].class,int.class,int.class},b,off,n);}
    static byte[] cf(Cipher c)throws Throwable{return(byte[])call(Cipher.class,"doFinal",2,c,new Class<?>[]{});}
    static byte[] oracle(String transform,int op,byte[]key,byte[]iv,byte[]data,byte[]aad)throws Exception{Cipher c=Cipher.getInstance(transform);c.init(op,new SecretKeySpec(key,"AES"),transform.contains("GCM")?new GCMParameterSpec(128,iv):new IvParameterSpec(iv));if(aad!=null)c.updateAAD(aad);return c.doFinal(data);}
    static void aad(Cipher c,byte[]b)throws Throwable{call(Cipher.class,"updateAAD",18,c,new Class<?>[]{byte[].class},b);}
    static Row last(){check(rows.size()==1,"one terminal record, got "+rows.size());return rows.get(0);}
    static Row verify(String name,byte[]input,byte[]output,int updates,boolean complete){Row r=last();System.out.println("JCA_PROBE "+name+" input="+hex(r.in)+" output="+hex(r.out)+" updates="+r.updates+" complete="+((r.flags&2)!=0)+" outComplete="+((r.flags&16)!=0)+" events="+rows.size());check(Arrays.equals(r.in,input),"joined input differs");check(Arrays.equals(r.out,output),"joined output differs");check(r.updates==updates,"update count");check(((r.flags&2)!=0)==complete,"input completeness");if(complete)check((r.flags&16)!=0,"output completeness");return r;}
    static byte[] join(byte[]...parts){int n=0;for(byte[]p:parts)if(p!=null)n+=p.length;byte[]out=new byte[n];int at=0;for(byte[]p:parts)if(p!=null){System.arraycopy(p,0,out,at,p.length);at+=p.length;}return out;}
    public static void main(String[]args)throws Throwable{
        System.load(args[0]);String name=args[1];
        if(name.equals("all")){for(String n:new String[]{"hmac","object-budget","mac-sha1","mac-sha512","mac-bounds","cipher-bounds","gcm-auth-failure","mac-array-final","mac-output-buffer","mac-reset","mac-reinit","mac-clone","mac-reuse","mac-bounded-key","mac-late","mac-generation-gap","cbc","cbc-final-input","cbc-output-buffer","ctr-buffers","cipher-array-output","cipher-inplace","gcm","gcm-decrypt","cipher-reinit","cipher-reuse","cipher-late","cipher-short-buffer","cipher-generated-iv"})main(new String[]{args[0],n});return;}
        generation(1);AdhJavaHookBridge.clearCryptoMemo();rows.clear();
        if(name.equals("object-budget")){
            List<Mac> keep=new ArrayList<Mac>();Mac first=mac(KEY);mu(first,DATA);keep.add(first);for(int n=0;n<140;n++){Mac m=mac(KEY);mu(m,DATA);keep.add(m);}
            Class<?> helper=Class.forName("com.adh.agent.CryptoInputCapture");Field table=helper.getDeclaredField("states");table.setAccessible(true);List<?> states=(List<?>)table.get(null);check(states.size()==128,"weak state table must remain bounded");long bytes=0;
            for(Object state:states){for(String stream:new String[]{"in","out","aad"}){Field field=state.getClass().getDeclaredField(stream);field.setAccessible(true);Object value=field.get(state);Field data=value.getClass().getDeclaredField("bytes");data.setAccessible(true);byte[] buffer=(byte[])data.get(value);check(buffer.length==1024,"bounded stream allocation");bytes+=buffer.length;}for(String context:new String[]{"key","iv"}){Field field=state.getClass().getDeclaredField(context);field.setAccessible(true);byte[] buffer=(byte[])field.get(state);if(buffer!=null){check(buffer.length<=(context.equals("key")?64:32),"bounded context allocation");bytes+=buffer.length;}}}
            check(bytes<=405504,"bounded collector byte-array budget");mf(first);Row row=last();check((row.flags&2)==0&&(row.flags&8)!=0,"evicted prefix must not become complete empty input");System.out.println("PASS object-budget objects=128 retainedArrayBytes="+bytes+" budget=405504 evictedPrefixIsGap=true");return;
        }
        if(name.equals("mac-sha1")||name.equals("mac-sha512")){
            String alg=name.equals("mac-sha1")?"HmacSHA1":"HmacSHA512";Mac m=Mac.getInstance(alg),oracle=Mac.getInstance(alg);SecretKeySpec key=new SecretKeySpec(KEY,alg);oracle.init(key);byte[]expected=oracle.doFinal(DATA);call(Mac.class,"init",3,m,new Class<?>[]{Key.class},key);rows.clear();
            call(Mac.class,"update",13,m,new Class<?>[]{byte.class},DATA[0]);call(Mac.class,"update",13,m,new Class<?>[]{byte[].class,int.class,int.class},DATA,1,47);mf(m);verify(name,DATA,expected,2,true);return;
        }
        if(name.equals("mac-bounds")||name.equals("cipher-bounds")){
            byte[]data=new byte[4096];Arrays.fill(data,(byte)65);byte[]expected;
            if(name.equals("mac-bounds")){Mac m=mac(KEY);mu(m,data);mf(m);expected=macOracle(KEY,data);}
            else{Cipher c=cipher("AES/GCM/NoPadding",1,KEY,Arrays.copyOf(IV,12));byte[]extra=new byte[2048];Arrays.fill(extra,(byte)3);aad(c,extra);cu(c,data,0,2048);cu(c,data,2048,2048);cf(c);expected=oracle("AES/GCM/NoPadding",1,KEY,Arrays.copyOf(IV,12),data,extra);}
            Row row=last();check(row.total==4096&&row.in.length==1024&&(row.flags&6)==6,"bounded input/true total");check(row.outTotal==expected.length&&Arrays.equals(row.out,Arrays.copyOf(expected,Math.min(expected.length,1024))),"bounded output/true total");if(name.equals("cipher-bounds"))check(row.aadTotal==2048&&row.aad.length==1024&&(row.flags&256)!=0&&(row.flags&32)!=0,"bounded independent AAD/output");System.out.println("PASS "+name);return;
        }
        if(name.equals("gcm-auth-failure")){
            byte[]iv=Arrays.copyOf(IV,12),ct=oracle("AES/GCM/NoPadding",1,KEY,iv,DATA,AAD);ct[0]^=1;Cipher c=cipher("AES/GCM/NoPadding",2,KEY,iv);aad(c,AAD);cu(c,ct,0,ct.length);try{cf(c);throw new AssertionError("auth error swallowed");}catch(AEADBadTagException good){}check(rows.isEmpty(),"failed final must not emit successful output");
            call(Cipher.class,"init",1,c,new Class<?>[]{int.class,Key.class,AlgorithmParameterSpec.class},2,new SecretKeySpec(KEY,"AES"),new GCMParameterSpec(128,iv));ct[0]^=1;aad(c,AAD);cu(c,ct,0,ct.length);cf(c);verify(name,ct,DATA,1,true);return;
        }
        if(name.startsWith("mac-")||name.equals("hmac")){
            byte[]key=name.equals("mac-bounded-key")?new byte[200]:KEY;Mac m=mac(key);byte[]expected=macOracle(key,DATA);
            if(name.equals("mac-late")){AdhJavaHookBridge.clearCryptoMemo();m.update(DATA,0,7);mu(m,Arrays.copyOfRange(DATA,7,DATA.length));mf(m);verify(name,Arrays.copyOfRange(DATA,7,DATA.length),expected,1,false);return;}
            mu(m,Arrays.copyOfRange(DATA,0,7));
            if(name.equals("mac-reset")){call(Mac.class,"reset",14,m,new Class<?>[]{});mu(m,DATA);mf(m);verify(name,DATA,expected,1,true);return;}
            if(name.equals("mac-reinit")){key=new byte[32];Arrays.fill(key,(byte)9);call(Mac.class,"init",3,m,new Class<?>[]{Key.class},new SecretKeySpec(key,"HmacSHA256"));rows.clear();mu(m,DATA);mf(m);Row r=verify(name,DATA,macOracle(key,DATA),1,true);check(Arrays.equals(r.key,key),"new key context");return;}
            if(name.equals("mac-clone")){m=(Mac)call(Mac.class,"clone",16,m,new Class<?>[]{});}
            if(name.equals("mac-generation-gap"))generation(2);
            if(name.equals("mac-array-final")){call(Mac.class,"doFinal",4,m,new Class<?>[]{byte[].class},Arrays.copyOfRange(DATA,7,DATA.length));verify(name,DATA,expected,1,true);return;}
            ByteBuffer input=ByteBuffer.allocateDirect(DATA.length-7);input.put(DATA,7,DATA.length-7).flip();call(Mac.class,"update",13,m,new Class<?>[]{ByteBuffer.class},input);check(input.position()==input.limit(),"input buffer position changed");
            if(name.equals("mac-output-buffer")){byte[]out=new byte[50];Arrays.fill(out,(byte)85);call(Mac.class,"doFinal",4,m,new Class<?>[]{byte[].class,int.class},out,5);check(out[4]==85&&out[37]==85,"output sentinel");}
            else mf(m);
            if(name.equals("mac-generation-gap")){verify(name,Arrays.copyOfRange(DATA,7,DATA.length),expected,1,false);return;}
            Row r=verify(name,DATA,expected,2,true);check(r.keyTotal==key.length&&Arrays.equals(r.key,Arrays.copyOf(key,Math.min(key.length,64))),"bounded key/true total");
            if(name.equals("mac-reuse")){long object=r.object,flow=r.flow;rows.clear();mu(m,DATA);mf(m);Row next=verify(name+"-next",DATA,expected,1,true);check(next.object==object&&next.flow!=flow,"MAC cycle identity");}return;
        }
        String transform=name.startsWith("gcm")?"AES/GCM/NoPadding":name.equals("ctr-buffers")?"AES/CTR/NoPadding":"AES/CBC/PKCS5Padding";
        byte[]iv=transform.contains("GCM")?Arrays.copyOf(IV,12):IV;byte[]input=DATA;int op=Cipher.ENCRYPT_MODE;
        byte[]expected=oracle(transform,op,KEY,iv,DATA,transform.contains("GCM")?AAD:null);
        if(name.equals("gcm-decrypt")){input=expected;expected=DATA;op=Cipher.DECRYPT_MODE;}
        Cipher c=cipher(transform,op,KEY,iv);
        if(name.equals("cipher-generated-iv")){call(Cipher.class,"init",1,c,new Class<?>[]{int.class,Key.class},1,new SecretKeySpec(KEY,"AES"));iv=c.getIV();expected=oracle(transform,1,KEY,iv,DATA,null);rows.clear();}
        if(name.equals("cipher-late")){AdhJavaHookBridge.clearCryptoMemo();c.update(input,0,16);cu(c,input,16,input.length-16);cf(c);Row r=last();check((r.flags&2)==0&&(r.flags&8)!=0,"late prefix falsely complete");System.out.println("PASS "+name);return;}
        if(transform.contains("GCM")){aad(c,Arrays.copyOfRange(AAD,0,3));ByteBuffer a=ByteBuffer.wrap(AAD,3,AAD.length-3);call(Cipher.class,"updateAAD",18,c,new Class<?>[]{ByteBuffer.class},a);}
        if(name.equals("cipher-reinit")){cu(c,input,0,16);byte[]key2=new byte[16],iv2=new byte[16];Arrays.fill(key2,(byte)3);Arrays.fill(iv2,(byte)4);call(Cipher.class,"init",1,c,new Class<?>[]{int.class,Key.class,AlgorithmParameterSpec.class},1,new SecretKeySpec(key2,"AES"),new IvParameterSpec(iv2));cu(c,DATA,0,48);cf(c);Row r=verify(name,DATA,oracle(transform,1,key2,iv2,DATA,null),1,true);check(Arrays.equals(r.key,key2)&&Arrays.equals(r.iv,iv2),"stale cipher context");return;}
        if(name.equals("ctr-buffers")){ByteBuffer in=ByteBuffer.allocateDirect(48),out=ByteBuffer.allocateDirect(90);in.put(input).flip();out.position(5);call(Cipher.class,"update",17,c,new Class<?>[]{ByteBuffer.class,ByteBuffer.class},in,out);ByteBuffer empty=ByteBuffer.allocate(0);call(Cipher.class,"doFinal",2,c,new Class<?>[]{ByteBuffer.class,ByteBuffer.class},empty,out);check(out.position()==53&&in.position()==48,"buffer positions");verify(name,input,expected,1,true);return;}
        if(name.equals("cipher-short-buffer")){try{call(Cipher.class,"update",17,c,new Class<?>[]{byte[].class,int.class,int.class,byte[].class},input,0,48,new byte[1]);throw new AssertionError("expected original ShortBufferException");}catch(ShortBufferException good){}cu(c,input,0,48);cf(c);verify(name,input,expected,1,false);return;}
        if(name.equals("cipher-array-output")){byte[]out=new byte[100];call(Cipher.class,"update",17,c,new Class<?>[]{byte[].class,int.class,int.class,byte[].class,int.class},input,0,32,out,3);call(Cipher.class,"doFinal",2,c,new Class<?>[]{byte[].class,int.class,int.class,byte[].class,int.class},input,32,16,out,40);verify(name,input,expected,1,true);return;}
        if(name.equals("cipher-inplace")){byte[]out=new byte[100];System.arraycopy(input,0,out,5,48);call(Cipher.class,"doFinal",2,c,new Class<?>[]{byte[].class,int.class,int.class,byte[].class,int.class},out,5,48,out,7);verify(name,input,expected,0,true);return;}
        cu(c,input,0,16);int remain=input.length-16;
        if(name.equals("cbc-final-input")){call(Cipher.class,"doFinal",2,c,new Class<?>[]{byte[].class,int.class,int.class},input,16,remain);verify(name,input,expected,1,true);return;}
        cu(c,input,16,remain);
        if(name.equals("cbc-output-buffer")){byte[]out=new byte[80];Arrays.fill(out,(byte)85);call(Cipher.class,"doFinal",2,c,new Class<?>[]{byte[].class,int.class},out,5);check(out[4]==85&&out[21]==85,"only written output region");}else cf(c);
        Row row=verify(name,input,expected,2,true);check(Arrays.equals(row.key,KEY)&&Arrays.equals(row.iv,iv),"key/IV association");
        if(transform.contains("GCM"))check(Arrays.equals(row.aad,AAD)&&row.aadTotal==AAD.length&&row.aadUpdates==2&&(row.flags&128)!=0,"AAD association");
        if(name.equals("cipher-reuse")){rows.clear();cu(c,DATA,0,48);cf(c);Row next=verify(name+"-next",DATA,expected,1,true);check(next.object==row.object&&next.flow!=row.flow,"cipher cycle reset");}
    }
}

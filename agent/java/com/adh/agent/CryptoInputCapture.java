package com.adh.agent;

import java.lang.ref.WeakReference;
import java.nio.ByteBuffer;
import java.security.Key;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.Mac;

/** Bounded JCA observation only: no cryptography, target mutation, or lock across originals. */
final class CryptoInputCapture {
    static final int LIMIT=1024, OBJECTS=128;
    static final int TRACKED=1, COMPLETE=2, TRUNCATED=4, GAP=8;
    static final int OUT_COMPLETE=16, OUT_TRUNCATED=32, OUT_GAP=64;
    static final int AAD_COMPLETE=128, AAD_TRUNCATED=256, AAD_GAP=512, CONTEXT=1024;
    private static final byte[] EMPTY=new byte[0];
    private static final Object LOCK=new Object();
    private static final ArrayList<State> states=new ArrayList<State>();
    private static final ThreadLocal<ArrayList<Call>> calls=new ThreadLocal<ArrayList<Call>>() {
        @Override protected ArrayList<Call> initialValue(){return new ArrayList<Call>();}
    };
    private static long nextObject=1,nextFlow=1,window=1;

    static final class Chunk {
        final byte[] bytes; final int total;
        Chunk(byte[] bytes,int total){this.bytes=bytes;this.total=total;}
    }
    static final class Bytes {
        final byte[] bytes=new byte[LIMIT];
        int used; long total; boolean gap;
        void clear(){Arrays.fill(bytes,(byte)0);used=0;total=0;gap=false;}
        void append(Chunk chunk){
            if(chunk==null){gap=true;return;}
            int n=Math.min(chunk.bytes.length,LIMIT-used);
            System.arraycopy(chunk.bytes,0,bytes,used,n);used+=n;
            if(Long.MAX_VALUE-total<chunk.total){total=Long.MAX_VALUE;gap=true;}else total+=chunk.total;
        }
        void copy(Bytes from){clear();used=from.used;total=from.total;gap=from.gap;System.arraycopy(from.bytes,0,bytes,0,used);}
        byte[] snapshot(){return Arrays.copyOf(bytes,used);}
    }
    static final class State {
        final WeakReference<Object> receiver;final long objectId;final int family;
        long flowId,generation,windowId;int updates,aadUpdates,busy;
        boolean known,gap,context,evicted;
        final Bytes in=new Bytes(),out=new Bytes(),aad=new Bytes();
        byte[] key,iv;int keyTotal,ivTotal;String op;
        State(Object receiver,int family,long generation){this.receiver=new WeakReference<Object>(receiver);this.family=family;objectId=nextObject++;clearMeta();cycle(generation,false);}
        void clearMeta(){if(key!=null)Arrays.fill(key,(byte)0);if(iv!=null)Arrays.fill(iv,(byte)0);key=iv=null;keyTotal=ivTotal=0;context=false;op=family==1?"digest":family==2?"mac":"doFinal";}
        void cycle(long generation,boolean known){in.clear();out.clear();aad.clear();updates=aadUpdates=0;this.generation=generation;windowId=window;flowId=nextFlow++;this.known=known&&!evicted&&busy<=1;gap=evicted||busy>1;}
        void evict(){evicted=true;known=false;gap=true;if(busy==0)wipe();}
        void wipe(){clearMeta();in.clear();out.clear();aad.clear();}
    }
    static final class Call {
        Object receiver;int mode,family;long generation,windowId;State state;
        Chunk input,key;ByteBuffer inputBuffer,outputBuffer;int inputPosition,outputPosition;
        boolean nested,done,inputExpected;
    }
    static final class Snapshot {
        byte[] input,output,aad,key,iv;long objectId,flowId,total,outputTotal,aadTotal;
        int updates,aadUpdates,flags,keyTotal,ivTotal,family;String op;
    }
    static int family(int mode){return mode==1||mode==2||mode==17||mode==18?3:mode==3||mode==4||mode==13||mode==14||mode==16?2:mode==5||mode>=9&&mode<=12?1:0;}
    static boolean mode(int mode){return family(mode)!=0;}
    private static boolean init(int mode){return mode==1||mode==3;}
    private static boolean update(int mode){return mode==9||mode==13||mode==17;}
    private static boolean terminal(int mode){return mode==2||mode==4||mode==5;}
    static void clear(){synchronized(LOCK){for(State s:states)s.evict();states.clear();window++;}}
    private static State state(Object receiver,int family,long generation){
        for(int i=states.size()-1;i>=0;i--){State s=states.get(i);Object object=s.receiver.get();if(object==null){s.wipe();states.remove(i);continue;}if(object==receiver){if(s.generation!=generation||s.windowId!=window){s.clearMeta();s.cycle(generation,false);}return s;}}
        if(states.size()>=OBJECTS){int victim=0;for(int i=0;i<states.size();i++)if(states.get(i).busy==0){victim=i;break;}states.remove(victim).evict();}
        State s=new State(receiver,family,generation);states.add(s);return s;
    }
    private static boolean base(Object receiver){
        if(receiver instanceof Mac||receiver instanceof Cipher)return true; // observed APIs are final
        if(!(receiver instanceof MessageDigest))return false;
        try{Class<?> cls=receiver.getClass();
            for(Class<?>[] sig:new Class<?>[][]{{byte.class},{byte[].class},{byte[].class,int.class,int.class},{ByteBuffer.class}})if(cls.getMethod("update",sig).getDeclaringClass()!=MessageDigest.class)return false;
            for(Class<?>[] sig:new Class<?>[][]{{},{byte[].class},{byte[].class,int.class,int.class}})if(cls.getMethod("digest",sig).getDeclaringClass()!=MessageDigest.class)return false;
            return cls.getMethod("reset").getDeclaringClass()==MessageDigest.class;
        }catch(Throwable ignored){return false;}
    }
    private static Chunk bytes(byte[] source,int offset,int size,int limit){
        if(source==null||offset<0||size<0||offset>source.length||size>source.length-offset)return null;
        return new Chunk(Arrays.copyOfRange(source,offset,offset+Math.min(size,limit)),size);
    }
    private static Chunk buffer(ByteBuffer source,int start,int size){
        if(start<0||size<0||start>source.limit()||size>source.limit()-start)return null;
        ByteBuffer copy=source.duplicate();copy.position(start);byte[] out=new byte[Math.min(size,LIMIT)];copy.get(out);return new Chunk(out,size);
    }
    private static void snapshotInput(Call call,Object[] params){
        if(params.length==1&&params[0] instanceof Byte){call.input=new Chunk(new byte[]{((Byte)params[0]).byteValue()},1);return;}
        if(params.length>0&&params[0] instanceof byte[]){byte[] b=(byte[])params[0];int off=0,n=b.length;if(params.length>=3){off=((Integer)params[1]).intValue();n=((Integer)params[2]).intValue();}call.input=bytes(b,off,n,LIMIT);}
        else if(params.length>0&&params[0] instanceof ByteBuffer){call.inputBuffer=(ByteBuffer)params[0];call.inputPosition=call.inputBuffer.position();call.input=buffer(call.inputBuffer,call.inputPosition,call.inputBuffer.remaining());}
    }
    static Call before(int mode,Object receiver,Object[] params,long generation){
        Call call=new Call();call.mode=mode;call.family=family(mode);call.receiver=receiver;call.generation=generation;
        ArrayList<Call> stack=calls.get();for(Call parent:stack)if(parent.receiver==receiver){call.nested=true;break;}
        if(stack.size()>=16){call.nested=true;return call;}stack.add(call);
        synchronized(LOCK){call.windowId=window;if(receiver!=null&&!call.nested){call.state=state(receiver,call.family,generation);if(call.state.busy++>0){call.state.known=false;call.state.gap=true;}}}
        if(call.nested)return call;
        try{
            call.inputExpected=update(mode)||mode==18||terminal(mode)&&(params.length==1&&params[0] instanceof byte[]||call.family==3&&(params.length>=3||params.length==2&&params[0] instanceof ByteBuffer));
            if(call.inputExpected)snapshotInput(call,params);
            if(params.length==2&&params[1] instanceof ByteBuffer){call.outputBuffer=(ByteBuffer)params[1];call.outputPosition=call.outputBuffer.position();}
            if(init(mode)){Object key=params.length>(mode==1?1:0)?params[mode==1?1:0]:null;if(key instanceof java.security.cert.Certificate)key=((java.security.cert.Certificate)key).getPublicKey();if(key instanceof Key){byte[] encoded=((Key)key).getEncoded();if(encoded!=null)call.key=bytes(encoded,0,encoded.length,64);}}
        }catch(Throwable ignored){close(call);return null;}
        return call;
    }
    private static Chunk consumed(Call call){
        if(call.inputBuffer==null)return call.input;
        int n=call.inputBuffer.position()-call.inputPosition;
        if(call.input==null||n<0||n>call.input.total)return null;
        return new Chunk(Arrays.copyOf(call.input.bytes,Math.min(n,call.input.bytes.length)),n);
    }
    private static Chunk output(Call call,Object[] params,Object result){
        if(result instanceof byte[]){byte[] b=(byte[])result;return bytes(b,0,b.length,LIMIT);}
        if(call.outputBuffer!=null&&result instanceof Integer){int n=((Integer)result).intValue();if(call.outputBuffer.position()-call.outputPosition!=n)return null;return buffer(call.outputBuffer,call.outputPosition,n);}
        if(call.family==1&&params.length==3&&params[0] instanceof byte[]&&result instanceof Integer)return bytes((byte[])params[0],((Integer)params[1]).intValue(),((Integer)result).intValue(),LIMIT);
        if(call.family==2&&params.length==2&&params[0] instanceof byte[])return bytes((byte[])params[0],((Integer)params[1]).intValue(),((Mac)call.receiver).getMacLength(),LIMIT);
        if(call.family==3&&result instanceof Integer){int index=params.length==2?0:3;int offset=params.length==2?((Integer)params[1]).intValue():params.length==5?((Integer)params[4]).intValue():0;return bytes((byte[])params[index],offset,((Integer)result).intValue(),LIMIT);}
        return result==null&&call.family==3&&update(call.mode)?new Chunk(EMPTY,0):null;
    }
    static Snapshot succeeded(Call call,Object[] params,Object result,long generation){
        if(call==null||call.nested)return null;
        boolean base=base(call.mode==11?result:call.receiver);Chunk input=call.inputExpected?consumed(call):null;
        Chunk output=(call.family==3&&update(call.mode)||terminal(call.mode))?output(call,params,result):null;
        Chunk iv=null;if(call.mode==1){byte[] actual=((Cipher)call.receiver).getIV();if(actual!=null)iv=bytes(actual,0,actual.length,32);}
        synchronized(LOCK){
            call.done=true;
            if(call.mode==11){if(result!=null)state(result,1,generation).cycle(generation,generation!=0&&base);return null;}
            State s=call.state;if(s==null)return null;
            if(call.windowId!=window||call.generation!=generation||generation==0){s.known=false;s.gap=true;}
            if(init(call.mode)){
                s.clearMeta();s.cycle(generation,generation!=0&&base);s.context=true;
                if(call.key!=null){s.key=call.key.bytes;s.keyTotal=call.key.total;}
                if(iv!=null){s.iv=iv.bytes;s.ivTotal=iv.total;}
                if(call.family==3){int op=((Integer)params[0]).intValue();s.op=op==1?"encrypt":op==2?"decrypt":op==3?"wrap":op==4?"unwrap":"doFinal";}
                return null;
            }
            if(call.mode==10||call.mode==14){s.cycle(generation,generation!=0&&base);return null;}
            if(call.mode==12||call.mode==16){if(result!=null){State clone=state(result,s.family,generation);clone.clearMeta();clone.cycle(generation,s.known&&base);clone.in.copy(s.in);clone.out.copy(s.out);clone.aad.copy(s.aad);clone.updates=s.updates;clone.aadUpdates=s.aadUpdates;clone.gap|=s.gap;clone.context=s.context;clone.op=s.op;clone.key=s.key==null?null:s.key.clone();clone.iv=s.iv==null?null:s.iv.clone();clone.keyTotal=s.keyTotal;clone.ivTotal=s.ivTotal;}return null;}
            if(call.mode==18){s.aad.append(input);if(s.aadUpdates<Integer.MAX_VALUE)s.aadUpdates++;else s.aad.gap=true;return null;}
            if(call.inputExpected)s.in.append(input);
            if(update(call.mode)){if(s.updates<Integer.MAX_VALUE)s.updates++;else s.in.gap=true;if(s.family==3)s.out.append(output);return null;}
            if(!terminal(call.mode))return null;
            s.out.append(output);
            Snapshot snapshot=new Snapshot();snapshot.input=s.in.snapshot();snapshot.output=s.out.snapshot();snapshot.aad=s.aad.snapshot();snapshot.key=s.key==null?null:s.key.clone();snapshot.iv=s.iv==null?null:s.iv.clone();snapshot.keyTotal=s.keyTotal;snapshot.ivTotal=s.ivTotal;
            snapshot.objectId=s.objectId;snapshot.flowId=s.flowId;snapshot.family=s.family;snapshot.op=s.op;snapshot.total=s.in.total;snapshot.outputTotal=s.out.total;snapshot.aadTotal=s.aad.total;snapshot.updates=s.updates;snapshot.aadUpdates=s.aadUpdates;
            boolean known=!s.evicted&&s.known&&!s.gap&&generation!=0&&base;
            snapshot.flags=TRACKED|(known&&!s.in.gap?COMPLETE:GAP)|(s.in.total>s.in.used?TRUNCATED:0)|(known&&!s.out.gap?OUT_COMPLETE:OUT_GAP)|(s.out.total>s.out.used?OUT_TRUNCATED:0)|(known&&!s.aad.gap?AAD_COMPLETE:AAD_GAP)|(s.aad.total>s.aad.used?AAD_TRUNCATED:0)|(s.context||s.family==1?CONTEXT:0);
            s.cycle(generation,generation!=0&&base);return snapshot;
        }
    }
    static void close(Call call){
        if(call==null)return;ArrayList<Call> stack=calls.get();stack.remove(call);if(stack.isEmpty())calls.remove();
        synchronized(LOCK){if(call.state!=null){if(!call.done){call.state.known=false;call.state.gap=true;if(init(call.mode))call.state.clearMeta();}call.state.busy=Math.max(0,call.state.busy-1);if(call.state.evicted&&call.state.busy==0)call.state.wipe();}}
    }
}

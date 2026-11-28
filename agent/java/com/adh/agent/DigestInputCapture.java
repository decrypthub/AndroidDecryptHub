package com.adh.agent;

import java.lang.ref.WeakReference;
import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;

/** Bounded observation state only. Never hashes, calls update/digest, or locks the target. */
final class DigestInputCapture {
    static final int LIMIT = 1024, OBJECTS = 128;
    static final int TRACKED=1, COMPLETE=2, TRUNCATED=4, GAP=8;
    private static final Object LOCK = new Object();
    private static final ArrayList<State> states = new ArrayList<State>();
    private static final ThreadLocal<ArrayList<Call>> calls = new ThreadLocal<ArrayList<Call>>() {
        @Override protected ArrayList<Call> initialValue() { return new ArrayList<Call>(); }
    };
    private static long nextObject=1, nextFlow=1, window=1;
    static final class State {
        final WeakReference<Object> receiver;
        final long objectId;
        long flowId, generation, windowId, total;
        int updates, used, busy;
        boolean known, gap;
        byte[] bytes = new byte[LIMIT];
        State(Object object, long generation) {
            receiver=new WeakReference<Object>(object); objectId=nextObject++;
            cycle(generation,false);
        }
        void cycle(long generation, boolean known) {
            Arrays.fill(bytes,(byte)0); used=0; total=0; updates=0;
            this.generation=generation; windowId=window; flowId=nextFlow++;
            this.known=known&&busy<=1; gap=busy>1;
        }
    }
    static final class Call {
        Object receiver;
        int mode;
        long generation, windowId;
        State state;
        byte[] input;
        int inputSize;
        boolean nested, done;
    }
    static final class Snapshot {
        byte[] input, output;
        long objectId, flowId, total;
        int updates, flags;
    }
    static boolean mode(int mode) { return mode==5 || mode>=9 && mode<=12; }
    static void clear() {
        synchronized(LOCK) {
            for(State state:states)Arrays.fill(state.bytes,(byte)0);
            states.clear(); window++;
        }
    }
    private static State state(Object receiver,long generation) {
        for(int i=states.size()-1;i>=0;i--) {
            State s=states.get(i);Object object=s.receiver.get();
            if(object==null){states.remove(i);continue;}
            if(object==receiver) {
                if(s.generation!=generation || s.windowId!=window)s.cycle(generation,false);
                return s;
            }
        }
        if(states.size()>=OBJECTS){State old=states.remove(0);Arrays.fill(old.bytes,(byte)0);}
        State s=new State(receiver,generation);states.add(s);return s;
    }
    // A custom provider overriding public methods may bypass these hooks entirely.
    // Such a receiver can still provide observed fragments, never complete-input evidence.
    private static boolean baseMethods(Object receiver) {
        if(!(receiver instanceof MessageDigest))return false;
        try {
            Class<?> cls=receiver.getClass();
            for(Class<?>[] signature:new Class<?>[][]{ {byte.class},{byte[].class},{byte[].class,int.class,int.class},{ByteBuffer.class} })
                if(cls.getMethod("update",signature).getDeclaringClass()!=MessageDigest.class)return false;
            for(Class<?>[] signature:new Class<?>[][]{ {},{byte[].class},{byte[].class,int.class,int.class} })
                if(cls.getMethod("digest",signature).getDeclaringClass()!=MessageDigest.class)return false;
            return cls.getMethod("reset").getDeclaringClass()==MessageDigest.class;
        }catch(Throwable ignored){return false;}
    }
    static Call before(int mode,Object receiver,Object[] params,long generation) {
        Call call=new Call();call.mode=mode;call.receiver=receiver;call.generation=generation;
        ArrayList<Call> stack=calls.get();
        for(Call parent:stack)if(parent.receiver==receiver){call.nested=true;break;}
        // Bound recursive provider callbacks without changing the provider's call semantics.
        if(stack.size()>=16){call.nested=true;return call;}
        stack.add(call);
        synchronized(LOCK) {
            call.windowId=window;
            if(receiver!=null&&!call.nested){call.state=state(receiver,generation);if(call.state.busy++>0){call.state.gap=true;call.state.known=false;}}
        }
        if(call.nested)return call;
        try { if(mode==9 || mode==5 && params.length==1 && params[0] instanceof byte[]) {
            if(params.length==1&&params[0] instanceof Byte){call.input=new byte[]{((Byte)params[0]).byteValue()};call.inputSize=1;}
            else if(params.length>=1&&params[0] instanceof byte[]) {
                byte[] bytes=(byte[])params[0];int offset=0,size=bytes.length;
                if(params.length==3){offset=((Integer)params[1]).intValue();size=((Integer)params[2]).intValue();}
                if(offset>=0&&size>=0&&offset<=bytes.length&&size<=bytes.length-offset){call.input=Arrays.copyOfRange(bytes,offset,offset+Math.min(size,LIMIT));call.inputSize=size;}
            }else if(params.length==1&&params[0] instanceof ByteBuffer){ByteBuffer b=((ByteBuffer)params[0]).duplicate();call.inputSize=b.remaining();call.input=new byte[Math.min(call.inputSize,LIMIT)];b.get(call.input);}
        } } catch(Throwable ignored) { close(call);return null; }
        return call;
    }
    private static void append(State s,Call call) {
        if(call.input==null){s.known=false;s.gap=true;return;}
        int n=Math.min(call.input.length,LIMIT-s.used);
        System.arraycopy(call.input,0,s.bytes,s.used,n);s.used+=n;
        if(Long.MAX_VALUE-s.total<call.inputSize){s.total=Long.MAX_VALUE;s.known=false;s.gap=true;}
        else s.total+=call.inputSize;
    }
    static Snapshot succeeded(Call call,Object[] params,Object result,long generation) {
        if(call==null||call.nested)return null;
        boolean base=call.mode!=9&&baseMethods(call.mode==11?result:call.receiver);
        synchronized(LOCK) {
            call.done=true;
            if(call.windowId!=window || call.generation!=generation || generation==0) {
                if(call.state!=null){call.state.known=false;call.state.gap=true;}
            }
            if(call.mode==11) {if(result!=null)state(result,generation).cycle(generation,generation!=0&&base);return null;}
            State s=call.state;if(s==null)return null;
            if(call.mode==10){s.cycle(generation,generation!=0&&base);return null;}
            if(call.mode==12) {
                if(result!=null){State clone=state(result,generation);clone.cycle(generation,s.known&&base);clone.used=s.used;clone.total=s.total;clone.updates=s.updates;clone.gap=s.gap;System.arraycopy(s.bytes,0,clone.bytes,0,s.used);}
                return null;
            }
            if(call.mode==9){append(s,call);s.updates++;return null;}
            if(call.input!=null)append(s,call);
            Snapshot snapshot=new Snapshot();snapshot.input=Arrays.copyOf(s.bytes,s.used);
            snapshot.objectId=s.objectId;snapshot.flowId=s.flowId;snapshot.total=s.total;snapshot.updates=s.updates;
            snapshot.flags=TRACKED|(s.known&&!s.gap&&generation!=0&&base?COMPLETE:0)|(s.total>s.used?TRUNCATED:0)|(!s.known||s.gap||generation==0||!base?GAP:0);
            if(result instanceof byte[])snapshot.output=(byte[])result;
            else if(result instanceof Integer&&params.length==3&&params[0] instanceof byte[]) {
                byte[] out=(byte[])params[0];int offset=((Integer)params[1]).intValue(),n=((Integer)result).intValue();
                if(offset>=0&&n>=0&&offset<=out.length&&n<=out.length-offset)snapshot.output=Arrays.copyOfRange(out,offset,offset+Math.min(n,LIMIT));
            }
            s.cycle(generation,generation!=0&&base);
            return snapshot;
        }
    }
    static void close(Call call) {
        if(call==null)return;
        ArrayList<Call> stack=calls.get();stack.remove(call);if(stack.isEmpty())calls.remove();
        synchronized(LOCK) {
            if(call.state!=null){if(!call.done){call.state.gap=true;call.state.known=false;}call.state.busy=Math.max(0,call.state.busy-1);}
        }
    }
}

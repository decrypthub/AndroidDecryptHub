import com.adh.agent.AdhJavaHookBridge;
import java.security.MessageDigest;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.lang.reflect.Method;
import java.util.Arrays;
public final class DigestBridgeProbe {
 static native String input();static native String output();static native String meta();static native int count();static native void clear();
 static Object call(String method,int mode,Object receiver,Class<?>[] types,Object...params)throws Throwable{
  AdhJavaHookBridge b=new AdhJavaHookBridge();b.backup=MessageDigest.class.getMethod(method,types);b.isStatic=receiver==null;b.ready=true;b.active=true;b.silent=true;b.hookId=1;b.cryptoMode=mode;b.target="java.security.MessageDigest."+method+"()";
  Object[] args=receiver==null?params:new Object[params.length+1];if(receiver!=null){args[0]=receiver;System.arraycopy(params,0,args,1,params.length);}return b.callback(args);
 }
 static MessageDigest fresh()throws Throwable{return(MessageDigest)call("getInstance",11,null,new Class<?>[]{String.class},"SHA-1");}
 static void update(MessageDigest md,byte[]bytes)throws Throwable{call("update",9,md,new Class<?>[]{byte[].class},bytes);}
 static byte[] finish(MessageDigest md)throws Throwable{return(byte[])call("digest",5,md,new Class<?>[]{});}
 static void check(boolean ok,String text){if(!ok)throw new AssertionError(text);}
 static void result(String name,String in,String out,boolean complete){System.out.println("DIGEST_PROBE "+name+" input="+input()+" output="+output()+" "+meta()+" events="+count());check(input().equals(in),"expected chained input "+in+", got "+input());check(output().equals(out),"output mismatch");check(meta().contains("complete="+(complete?1:0)),"completeness mismatch");check(count()==1,"one digest must emit one typed observation");}
 public static void main(String[]args)throws Throwable{
  System.load(args[0]);String kind=args[1];
  if(kind.equals("all")){for(String name:new String[]{"chain","output-buffer","byte-buffer","one-shot","reset","late-attach","bounded","empty","offset-byte","two-objects","exception-gap","clone","next-cycle"})main(new String[]{args[0],name});return;}
  MessageDigest md=fresh();clear();String abc="a9993e364706816aba3e25717850c26c9cd0d89d";
  if(kind.equals("chain")){update(md,new byte[]{97});update(md,new byte[]{98,99});finish(md);result(kind,"616263",abc,true);}
  else if(kind.equals("output-buffer")){update(md,"abc".getBytes(StandardCharsets.UTF_8));byte[]out=new byte[32];Arrays.fill(out,(byte)0x55);int n=(Integer)call("digest",5,md,new Class<?>[]{byte[].class,int.class,int.class},out,3,25);check(n==20&&out[0]==0x55,"output buffer semantics changed");result(kind,"616263",abc,true);}
  else if(kind.equals("byte-buffer")){ByteBuffer b=ByteBuffer.allocateDirect(8);b.put("xabcx".getBytes(StandardCharsets.UTF_8));b.position(1);b.limit(4);call("update",9,md,new Class<?>[]{ByteBuffer.class},b);check(b.position()==4&&b.limit()==4,"observer changed original buffer semantics");finish(md);result(kind,"616263",abc,true);}
  else if(kind.equals("one-shot")){call("digest",5,md,new Class<?>[]{byte[].class},"abc".getBytes(StandardCharsets.UTF_8));result(kind,"616263",abc,true);}
  else if(kind.equals("reset")){update(md,"discard".getBytes(StandardCharsets.UTF_8));call("reset",10,md,new Class<?>[]{});clear();update(md,"abc".getBytes(StandardCharsets.UTF_8));finish(md);result(kind,"616263",abc,true);}
  else if(kind.equals("late-attach")){md=MessageDigest.getInstance("SHA-1");md.update((byte)'x');update(md,"abc".getBytes(StandardCharsets.UTF_8));finish(md);check(input().equals("616263")&&meta().contains("complete=0"),"late attachment invented a complete prefix");System.out.println("PASS late-attach "+meta());}
  else if(kind.equals("bounded")){byte[]large=new byte[4096];Arrays.fill(large,(byte)'a');update(md,large);finish(md);check(input().length()==2048&&meta().contains("total=4096")&&meta().contains("truncated=1"),"unbounded or hidden truncation");System.out.println("PASS bounded "+meta());}
  else if(kind.equals("empty")){finish(md);result(kind,"","da39a3ee5e6b4b0d3255bfef95601890afd80709",true);}
  else if(kind.equals("offset-byte")){call("update",9,md,new Class<?>[]{byte.class},(byte)'a');call("update",9,md,new Class<?>[]{byte[].class,int.class,int.class},new byte[]{120,98,99,120},1,2);finish(md);result(kind,"616263",abc,true);}
  else if(kind.equals("two-objects")){MessageDigest other=fresh();update(md,new byte[]{97});update(other,new byte[]{120});update(md,new byte[]{98,99});clear();finish(md);result(kind,"616263",abc,true);clear();finish(other);check(input().equals("78"),"cross-object input leaked");System.out.println("PASS two-objects isolated "+meta());}
  else if(kind.equals("exception-gap")){try{call("update",9,md,new Class<?>[]{byte[].class,int.class,int.class},new byte[]{97},-1,1);throw new AssertionError("expected original exception");}catch(RuntimeException expected){}clear();update(md,"abc".getBytes(StandardCharsets.UTF_8));finish(md);result(kind,"616263",abc,false);}
  else if(kind.equals("clone")){update(md,new byte[]{97});MessageDigest clone=(MessageDigest)call("clone",12,md,new Class<?>[]{});update(clone,new byte[]{98,99});clear();finish(clone);result(kind,"616263",abc,true);}
  else if(kind.equals("next-cycle")){update(md,new byte[]{120});finish(md);clear();update(md,"abc".getBytes(StandardCharsets.UTF_8));finish(md);result(kind,"616263",abc,true);}
  else throw new AssertionError("unknown case");
 }
}

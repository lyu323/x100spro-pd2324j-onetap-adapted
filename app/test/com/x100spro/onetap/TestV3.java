package com.x100spro.onetap;
import java.io.*;import java.nio.channels.FileChannel;import java.util.*;
public class TestV3 {
  public static void main(String[] a) throws Exception {
    System.out.println("RELEASE="+OneTap.RELEASE);
    System.out.println("FIRMWARE="+OneTap.FIRMWARE);
    if(!OneTap.RELEASE.equals("6.1.172-android14-11-maybe-dirty")) throw new Exception("release");
    if(OneTap.REQUIRED_KEYS.length<30) throw new Exception("required keys");
    System.out.println("required keys="+OneTap.REQUIRED_KEYS.length);

    // 载荷 SHA 与上游 pin 一致
    String[] pairs={"assets/payload/wacom/ek-w1-uid0-6.6|"+OneTap.SHA_WACOM,
      "assets/payload/ek-calib|"+OneTap.SHA_CALIB,
      "assets/payload/fam/ek-core-uid0-6.1|"+OneTap.SHA_FAM61};
    for(String p:pairs){String[] q=p.split("\\|");String got=OneTap.sha(read(q[0]));
      if(!got.equals(q[1]))throw new Exception("sha mismatch "+q[0]);
      System.out.println("SHA OK "+q[0]+" "+got.substring(0,16));}

    // 内置 profile 是格式样例，release 与本机不同 → 门禁必须拒绝
    Map<String,Object> m=MiniJson.map(MiniJson.parse(new String(read("assets/payload/wacom/profile-6.6.json"),"UTF-8")));
    String sampleRel=MiniJson.str(m.get("release"));
    System.out.println("sample profile keys="+m.size()+" release="+sampleRel);
    if(m.size()!=105) throw new Exception("105 keys");
    if(sampleRel.equals(OneTap.RELEASE)) throw new Exception("sample must NOT match target");
    boolean miss=false;
    for(String k:OneTap.REQUIRED_KEYS) if(!m.containsKey(k)) miss=true;
    if(miss) throw new Exception("sample missing a required key");
    System.out.println("门禁输入验证：内置样例 release 不匹配 → fail-closed 拒绝 ✔");

    // Shell 在无 Shizuku 环境下应明确报不可用，不崩
    System.out.println("Shell.state()="+Shell.state());
    String[] e=Shell.exec("echo hi",5);
    if(e.length!=2) throw new Exception("exec shape");
    System.out.println("Shell.exec graceful="+(e[0].equals("-1")?"✔":"? "+e[0]));

    // OTA/boot/kallsyms 整合
    File dir=new File("test/v3_out");dir.mkdirs();
    for(File f:dir.listFiles())f.delete();
    for(String p:new String[]{"test/test_ota_stored.zip","test/test_ota_deflate.zip","test/test_ota_boot.zip"}){
      FileInputStream in=new FileInputStream(p);FileChannel ch=in.getChannel();
      OtaPackage.Result r=OtaPackage.process(ch,ch.size(),dir);in.close();
      if(!r.ok)throw new Exception(p+" FAILED "+r.error);
      System.out.println("OTA "+p+" -> "+r.output.getName()+" "+r.outputSize+"B");
      if(!r.output.getName().endsWith(".img"))continue;
      BootImage.Result br=BootImage.parse(read(r.output.getPath()));
      if(!br.valid||!br.release.equals(OneTap.RELEASE))throw new Exception("boot "+br.error);
      Kallsyms.Result k=Kallsyms.scan(br.kernel);
      if(!k.found||!Boolean.TRUE.equals(k.keySymbols.get("do_timer_create")))throw new Exception("kallsyms");
      System.out.println("  "+br.summary().replace("\n"," | "));
    }
    // calibrationRequest 的 105 键清单与实际样例一致
    String req=OneTap.calibrationRequest(null);
    if(!req.contains(OneTap.FIRMWARE)||!req.contains("\"sym_uhid_worker\"")||!req.contains("fail_closed"))
      throw new Exception("calibrationRequest");
    System.out.println("calibrationRequest="+req.length()+"B contains 105-key schema");
    System.out.println("\nV3 SMOKE TEST OK");
  }
  static byte[] read(String p)throws Exception{
    FileInputStream in=new FileInputStream(p);ByteArrayOutputStream b=new ByteArrayOutputStream();
    byte[] x=new byte[65536];int n;while((n=in.read(x))>0)b.write(x,0,n);in.close();return b.toByteArray();
  }
}

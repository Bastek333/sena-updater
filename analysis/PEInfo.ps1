Add-Type -TypeDefinition @'
using System;using System.IO;using System.Collections.Generic;using System.Text;
public static class PEInfo{
 static byte[] b; static int peo; static List<uint[]> secs=new List<uint[]>();
 static uint R2O(uint rva){foreach(var s in secs){if(rva>=s[0]&&rva<s[0]+Math.Max(s[1],s[2]))return rva-s[0]+s[3];}return 0;}
 static string Str(uint off){int e=(int)off;while(b[e]!=0)e++;return Encoding.ASCII.GetString(b,(int)off,e-(int)off);}
 public static string Imports(string path){
  b=File.ReadAllBytes(path);secs.Clear();var sb=new StringBuilder();peo=BitConverter.ToInt32(b,0x3C);
  int ns=BitConverter.ToUInt16(b,peo+6);int opt=peo+24;bool p64=BitConverter.ToUInt16(b,opt)==0x20b;
  int dd=opt+(p64?112:96);int st=opt+BitConverter.ToUInt16(b,peo+20);
  for(int i=0;i<ns;i++){int o=st+i*40;string n=Encoding.ASCII.GetString(b,o,8).TrimEnd('\0');uint vs=BitConverter.ToUInt32(b,o+8),va=BitConverter.ToUInt32(b,o+12),rs=BitConverter.ToUInt32(b,o+16),rp=BitConverter.ToUInt32(b,o+20);secs.Add(new uint[]{va,vs,rs,rp});sb.AppendLine("sec "+n+" va="+va.ToString("X")+" vs="+vs.ToString("X")+" raw="+rs.ToString("X"));}
  uint ir=BitConverter.ToUInt32(b,dd+8);uint io=R2O(ir);sb.AppendLine("IMPORTS:");
  for(int p=(int)io;;p+=20){uint nameRva=BitConverter.ToUInt32(b,p+12);if(nameRva==0)break;string dll=Str(R2O(nameRva));uint th=BitConverter.ToUInt32(b,p);if(th==0)th=BitConverter.ToUInt32(b,p+16);uint to=R2O(th);var fn=new List<string>();int sz=p64?8:4;
   for(int q=(int)to;;q+=sz){ulong v=p64?BitConverter.ToUInt64(b,q):BitConverter.ToUInt32(b,q);if(v==0)break;if((v>>(p64?63:31))==1){fn.Add("#"+(v&0xFFFF));}else{fn.Add(Str(R2O((uint)v)+2));}}
   sb.AppendLine(dll+" ("+fn.Count+"): "+string.Join(", ",fn));}
  return sb.ToString();}
 public static string RvaInfo(string path,uint rva){
  b=File.ReadAllBytes(path);secs.Clear();peo=BitConverter.ToInt32(b,0x3C);int ns=BitConverter.ToUInt16(b,peo+6);int opt=peo+24;int st=opt+BitConverter.ToUInt16(b,peo+20);
  for(int i=0;i<ns;i++){int o=st+i*40;string n=Encoding.ASCII.GetString(b,o,8).TrimEnd('\0');uint vs=BitConverter.ToUInt32(b,o+8),va=BitConverter.ToUInt32(b,o+12),rs=BitConverter.ToUInt32(b,o+16),rp=BitConverter.ToUInt32(b,o+20);if(rva>=va&&rva<va+Math.Max(vs,rs))return n+" fileoff="+(rva-va+rp).ToString("X");}
  return "not in section";}
}
'@

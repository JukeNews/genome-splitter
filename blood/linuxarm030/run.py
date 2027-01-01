"""Isolated Linux ARM64 synthetic integer-only byte-budget qualification."""
import contextlib,ctypes,io,hashlib,importlib.util,json,os,platform,shutil,subprocess,sys,struct
from pathlib import Path
from census_arm import census,native_header
ROOT=Path(__file__).resolve().parents[2]
PINS={"blood/byte_budget_core/lib.blood":"b06ee81519d253814713bb360240403e2e5a37b68db1fc76bf8987042ca7ceca","blood/byte_budget_core/package.blood":"e93014bf5b26fff75ad70a19edb347bc2b01ce9f53e68ebee9b498a5a396b176","blood/byte_budget_core/native_parity.py":"51eeb45748b84da435d7ab7a71959b3dd2e57d4e80b241fcb519a85eaeac1530","tools/blood/components/evidence/genome-024-parity.json":"f34af34a69429a17329982ab4561bc2fdf7176b498de677555c07ba8f9c18f57","LICENSE":"78fefd8c43863fbf2f9e37f40c163fe71b9c03beea7d7868e9b54700f6e1a3e4"}
SYMBOLS=("blood_thread_enter","blood_thread_leave","blood_last_trap_code","chunk_byte_budget_decision_v1")
STAGES="6e634445dcddcdc559f45756f1e24db2d4f00a0d483b012ef4b742c8d4d5ea5a"
def need(ok,why):
 if not ok:raise RuntimeError(why)
def sha(p):
 return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def run(argv,env,cwd,timeout=300):
 r=subprocess.run([str(x) for x in argv],env=env,cwd=cwd,capture_output=True,timeout=timeout)
 t=(r.stdout+r.stderr).decode("utf-8","replace");print(t,end="",flush=True);need(r.returncode==0,"command failed");return t
def arm(p,kind):
 p=Path(p)
 with p.open("rb") as f:b=f.read(64)
 hdr=native_header(b,"linux-arm64")
 need(hdr["type"] in kind,"unexpected ELF object kind")
 return hdr
def canonical_sha(v):return hashlib.sha256(json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")).hexdigest()
def abi_child(dylib,digest):
 need(platform.system()=="Linux" and platform.machine()=="aarch64" and ctypes.sizeof(ctypes.c_void_p)==8,"non-native Python caller")
 dylib=Path(dylib).resolve(strict=True);need(sha(dylib)==digest,"shared library pin");caller=Path(sys.executable).resolve(strict=True)
 need(arm("/proc/self/exe",(2,3))==arm(caller,(2,3)) and sha("/proc/self/exe")==sha(caller),"native running interpreter identity")
 caller_arch=arm(caller,(2,3))
 lib_arch=arm(dylib,(3,))
 p=ROOT/"blood/byte_budget_core/native_parity.py";ep=ROOT/"tools/blood/components/evidence/genome-024-parity.json"
 need(sha(p)==PINS["blood/byte_budget_core/native_parity.py"] and sha(ep)==PINS["tools/blood/components/evidence/genome-024-parity.json"],"fixture source pins")
 need(canonical_sha(json.loads(ep.read_text())["stages"])==STAGES,"historical stage identity")
 spec=importlib.util.spec_from_file_location("sealed_native_parity",p);mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
 class DlInfo(ctypes.Structure):
  _fields_=[("dli_fname",ctypes.c_char_p),("dli_fbase",ctypes.c_void_p),("dli_sname",ctypes.c_char_p),("dli_saddr",ctypes.c_void_p)]
 dladdr=ctypes.CDLL(None).dladdr;dladdr.argtypes=[ctypes.c_void_p,ctypes.POINTER(DlInfo)];dladdr.restype=ctypes.c_int
 original=mod.open_probe;loaded=[]
 def verified_open(path):
  need(not loaded and Path(path).resolve()==dylib,"unexpected ABI module path");lib=original(path)
  for name in SYMBOLS:
   addr=ctypes.cast(getattr(lib,name),ctypes.c_void_p);info=DlInfo()
   need(addr.value is not None and dladdr(addr,ctypes.byref(info))!=0 and bool(info.dli_fname) and bool(info.dli_fbase),"dladdr image proof")
   image=Path(os.fsdecode(info.dli_fname)).resolve(strict=True);need(image==dylib and sha(image)==digest,"actual loaded image differs");loaded.append(name)
  return lib
 mod.open_probe=verified_open;argv=sys.argv[:];buf=io.StringIO()
 try:
  sys.argv=[str(p),str(dylib)]
  with contextlib.redirect_stdout(buf):mod.main()
 finally:sys.argv=argv
 report=json.loads(buf.getvalue());need(tuple(loaded)==SYMBOLS and set(report)=={"scope","library_sha256","total_cases","stages"} and report["scope"]=="pure numeric synthetic fixtures only; no files or data handled by library" and type(report["total_cases"]) is int and report["total_cases"]==130901 and report["library_sha256"]==digest and canonical_sha(report["stages"])==STAGES and sha(dylib)==digest,"native ABI receipt")
 rows=[]
 for v in report["stages"].values():rows.extend(v if isinstance(v,list) else [v])
 need(len(rows)==8 and all(all(type(r[k]) is int for k in ("cases","fits","exceeds","traps")) and r["cases"]>0 and r["fits"]>=0 and r["exceeds"]>=0 and r["fits"]+r["exceeds"]==r["cases"] and r["traps"]==0 for r in rows) and sum(r["cases"] for r in rows)==130901,"stage/trap census")
 print(json.dumps(dict(route="linux-arm64-native-host",caller_sha256=sha(caller),caller_elf=caller_arch,library_elf=lib_arch,symbol_image_matches=loaded,actual_numeric_calls=130901,abi_calls_verified=True,stage_sha256=STAGES,artifact_sha256=digest,report=report),sort_keys=True))
def main():
 need(platform.system()=="Linux" and platform.machine()=="aarch64" and os.environ.get("RUNNER_ARCH")=="ARM64" and ctypes.sizeof(ctypes.c_void_p)==8,"need native Linux ARM64 runner")
 arm("/proc/self/exe",(2,3))
 arch,work=map(lambda p:Path(p).resolve(strict=True),sys.argv[1:3])
 profile_path=Path(__file__).with_name("linux-profile.json")
 need(sha(profile_path)=="65088aa6a9e1a1806522bcd65673791bda1c25504b71d2edb6b4c20a531bb598" and sha(Path(__file__).with_name("census_arm.py"))=="60fb933453a9d5e0dddef6c6349734ef1daa0e4cd1d1b2b02d1ecc499ffe72b6","exact archive validation profiles")
 profile=json.loads(profile_path.read_text())
 tc=work/"toolchain";census(arch,"linux-arm64",tc,profile)
 for n in ("blood","blood-dev"):
  p=tc/n;arm(p,(2,3));need(sha(p)==profile["members"][n]["sha256"],"exact compiler digest")

 source=work/"source";source.mkdir()
 for path,h in PINS.items():
  p=ROOT/path;need(sha(p)==h,"source hash differs: "+path)
  if path.endswith(".blood"):shutil.copyfile(p,source/p.name)
 for n in ("home","tmp","cache"):(work/n).mkdir()
 cc=Path(os.environ["BLOOD_CC"]); need(cc.is_absolute() and cc.is_file(),"host Clang required")
 env={"HOME":str(work/"home"),"TMPDIR":str(work/"tmp"),"PATH":str(cc.parent)+":/usr/bin:/bin:/usr/sbin","BLOOD_TOOLCHAIN":"local","BLOOD_STD_STORE":str(tc/"std-store"),"BLOOD_CC":str(cc),"BLOOD_PKG_CACHE":str(work/"cache"),"BLOOD_OFFLINE":"1","BLOOD_NO_VERDICT_CACHE":"1","SOURCE_DATE_EPOCH":"0"}
 need(run([cc,"-dumpmachine"],env,source).strip().startswith("aarch64"),"native Clang target")
 compiler=tc/"blood";arm(compiler,(2,3));need(run([compiler,"--version"],env,source).strip()==profile["banner"],"compiler banner")
 run([compiler,"check","--offline"],env,source);run([compiler,"--frozen","check","--offline"],env,source)
 for engine,mode in (("vm","--dev"),("native","--dev"),("native","--release")):
  t=run([compiler,"--frozen","test","--engine",engine,mode,"--offline"],env,source);need("picked=3 executed=3 passed=3 failed=0 skipped=0 refused=0" in t,"unexpected test census")
 dylib=source/"libbyte_budget.so";hdr=source/"byte_budget.h";run([compiler,"--frozen","build","byte_budget.decision","--release","--emit","cdylib","--emit-header",hdr,"--offline","-o",dylib],env,source);arm(dylib,(3,));digest=sha(dylib);run(["/usr/bin/readelf","-h","-d",dylib],env,source)
 child_env={k:env[k] for k in ("HOME","TMPDIR","PATH")};r=subprocess.run([sys.executable,"-B",str(Path(__file__).resolve()),"--abi-child",str(dylib),digest],env=child_env,cwd=source,capture_output=True,timeout=300)
 need(r.returncode==0 and not r.stderr,"actual ABI child failed: "+r.stderr.decode("utf-8","replace")[-1000:]);result=json.loads(r.stdout)
 need(result["route"]=="linux-arm64-native-host" and result["caller_elf"]["machine"]==183 and result["library_elf"]=={"format":"ELF64","machine":183,"type":3} and tuple(result["symbol_image_matches"])==SYMBOLS and result["actual_numeric_calls"]==130901 and result["abi_calls_verified"] is True and result["stage_sha256"]==STAGES and result["artifact_sha256"]==digest,"ABI child identity")
 for path,h in PINS.items():
  need(sha(ROOT/path)==h,"source drift")
  if path.endswith(".blood"):need(sha(source/Path(path).name)==h,"staged source drift")
 need(sha(dylib)==digest,"native library drift")
 print(json.dumps(dict(scope="native Linux ARM64 synthetic integer byte-budget component only; no genomic data",compiler=profile["banner"],store=profile["store_sha256"],archive=profile["archive_sha256"],host="aarch64",compiler_sha256=profile["members"]["blood"]["sha256"],suite_each=3,suite_runs=3,numeric_calls=130901,library_sha256=digest,header_sha256=sha(hdr),result=result,license_sha256=PINS["LICENSE"],release=False),sort_keys=True))
if __name__=="__main__":
 if len(sys.argv)==4 and sys.argv[1]=="--abi-child":abi_child(sys.argv[2],sys.argv[3])
 else:main()

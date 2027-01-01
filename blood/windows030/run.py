"""Native Windows x64 synthetic byte budgeting ABI only. No actual genome data."""
import ctypes,json,os,platform,shutil,struct,sys
from pathlib import Path
from stage030 import stage,sha,need,run
ROOT=Path(__file__).resolve().parents[2]
PINS={"blood/byte_budget_core/lib.blood":"b06ee81519d253814713bb360240403e2e5a37b68db1fc76bf8987042ca7ceca","blood/byte_budget_core/package.blood":"e93014bf5b26fff75ad70a19edb347bc2b01ce9f53e68ebee9b498a5a396b176","blood/byte_budget_core/native_parity.py":"51eeb45748b84da435d7ab7a71959b3dd2e57d4e80b241fcb519a85eaeac1530","tools/blood/components/evidence/genome-024-parity.json":"f34af34a69429a17329982ab4561bc2fdf7176b498de677555c07ba8f9c18f57","tools/blood/components/windows_component_gate.py":"30ac7cd875f71f25acf3abab19710df4920975d9c47a381c7bf12fc9d8dbc3d9","tools/blood/components/windows_component_hooks.py":"f77fd8a60ffec95d46b12069e6adf142b1f194fdff3ffc9bf5b91ee842475bad","tools/blood/windows/pe_probe.py":"d7be789fff9b3d47cc5b3a2ec03e93c7d070e69f0137e1fa888ee918247dd953"}
def check():
 for n,h in PINS.items():need(sha(ROOT/n)==h,"source pin: "+n)
def main():
 need(os.name=="nt" and platform.machine().lower() in ("amd64","x86_64") and struct.calcsize("P")==8,"native x64 runner")
 a,b=ctypes.c_ushort(),ctypes.c_ushort();k=ctypes.WinDLL("kernel32",use_last_error=True);k.GetCurrentProcess.restype=ctypes.c_void_p;k.IsWow64Process2.argtypes=[ctypes.c_void_p,ctypes.POINTER(ctypes.c_ushort),ctypes.POINTER(ctypes.c_ushort)]
 need(k.IsWow64Process2(k.GetCurrentProcess(),ctypes.byref(a),ctypes.byref(b)) and a.value==0 and b.value==0x8664,"not native AMD64")
 check();archive,tc,scratch=map(Path,sys.argv[1:4]);profile=json.loads(Path(__file__).with_name("full-census.json").read_text());stage(archive,tc,profile)
 for name in profile["profile"]["exe"]:
  script=scratch/"verify-signature.ps1";script.write_text("param([string]$p) $s=Get-AuthenticodeSignature -LiteralPath $p; if ($s.Status -ne 'Valid' -or !$s.TimeStamperCertificate -or $s.SignerCertificate.Subject -notmatch 'Anomaly Innovations') { exit 1 }; Write-Output 'Official signed compiler trust PASS'",encoding="utf-8")
  run(["pwsh","-NoProfile","-File",script,tc/name],os.environ.copy(),scratch)
 allowed={"PATH","SYSTEMROOT","WINDIR","COMSPEC","PATHEXT","INCLUDE","LIB","LIBPATH","PROGRAMFILES","PROGRAMFILES(X86)","PROGRAMW6432","SYSTEMDRIVE","VSINSTALLDIR","VCINSTALLDIR","VCTOOLSINSTALLDIR","WINDOWSSDKDIR","WINDOWSSDKVERSION","UNIVERSALCRTSDKDIR","UCRTVERSION"}
 env={n.upper():v for n,v in os.environ.items() if n.upper() in allowed};work=scratch/"source";work.mkdir()
 for n in ("lib.blood","package.blood"):shutil.copyfile(ROOT/"blood/byte_budget_core"/n,work/n)
 for n in ("home","tmp","cache"):(scratch/n).mkdir()
 env.update(HOME=str(scratch/"home"),USERPROFILE=str(scratch/"home"),LOCALAPPDATA=str(scratch/"home"),APPDATA=str(scratch/"home"),TEMP=str(scratch/"tmp"),TMP=str(scratch/"tmp"),BLOOD_PKG_CACHE=str(scratch/"cache"),BLOOD_TOOLCHAIN="local",BLOOD_STD_STORE=str(tc/"share/blood/std-store"),BLOOD_CC=os.environ["BLOOD_CC"],BLOOD_OFFLINE="1",BLOOD_NO_VERDICT_CACHE="1",SOURCE_DATE_EPOCH="0")
 compiler=tc/"bin/blood.exe";need(run([compiler,"--version"],env,work).strip()==profile["expected_upstream_banner"],"banner")
 run([compiler,"check","--offline"],env,work);run([compiler,"--frozen","check","--offline"],env,work)
 for eng,mode in (("vm","--dev"),("native","--dev"),("native","--release")):
  t=run([compiler,"--frozen","test","--engine",eng,mode,"--offline"],env,work);need("picked=3 executed=3 passed=3 failed=0 skipped=0 refused=0" in t,"suite census")
 dll=work/"byte_budget.dll";hdr=work/"byte_budget.h"
 run([compiler,"--frozen","build","byte_budget.decision","--target","x86_64-pc-windows-msvc","--release","--emit","cdylib","--emit-header",hdr,"--offline","-o",dll],env,work);digest=sha(dll)
 t=run([Path(sys.executable),"-B",ROOT/"tools/blood/components/windows_component_gate.py","--foundation-dir",ROOT/"tools/blood/windows","--pe-sha",PINS["tools/blood/windows/pe_probe.py"],"--host","x64","genome","--dll",dll,"--dll-sha",digest,"--parity-script",ROOT/"blood/byte_budget_core/native_parity.py","--expected-parity",ROOT/"tools/blood/components/evidence/genome-024-parity.json","--expected-parity-sha",PINS["tools/blood/components/evidence/genome-024-parity.json"]],env,work,timeout=300)
 result=json.loads(t);need(result["actual_numeric_calls"]==130901 and result["abi_calls_verified"] is True and result["architecture"]["architecture"]["route"]=="windows-x64-native-host" and result["architecture"]["artifact_sha256"]==digest,"numeric ABI receipt")
 check();need(sha(dll)==digest,"DLL changed")
 print(json.dumps({"scope":"native Windows x64 synthetic integer genome byte-budget component only","compiler":profile["expected_upstream_banner"],"archive":profile["profile"]["archive_sha256"],"store":profile["store"],"host_machine":hex(b.value),"suite_each":3,"suite_runs":3,"numeric_calls":130901,"dll_sha256":digest,"header_sha256":sha(hdr),"result":result,"release":False},sort_keys=True))
if __name__=="__main__":main()

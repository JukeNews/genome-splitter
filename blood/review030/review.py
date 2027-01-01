"""Windows x64 branch-only source-kit and extracted integer ABI review. No publication."""
import hashlib, io, json, os, platform, stat, struct, subprocess, sys, zipfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
PINS={
 "LICENSE": "78fefd8c43863fbf2f9e37f40c163fe71b9c03beea7d7868e9b54700f6e1a3e4",
 "blood/byte_budget_core/lib.blood": "b06ee81519d253814713bb360240403e2e5a37b68db1fc76bf8987042ca7ceca",
 "blood/byte_budget_core/native_parity.py": "51eeb45748b84da435d7ab7a71959b3dd2e57d4e80b241fcb519a85eaeac1530",
 "blood/byte_budget_core/package.blood": "e93014bf5b26fff75ad70a19edb347bc2b01ce9f53e68ebee9b498a5a396b176",
 "blood/review030/REVIEW.md": "7f799488696fd070e8f7ac5e3773ab440736ba6fe65ea724462b22e65bd25bfe",
 "blood/review030/consumer.c": "f98f232399d613b89adc27902c79faef24805c605307319ee287339fbe1b7f72",
 "blood/review030/consumer_lifetime.c": "fbef8b03792946cefadaab04d2202eea042cd9afbfa32fe9dd993d62ae986064",
 "blood/windows030/census_blood030_windows.py": "1f75f9dc8a6b1c34f81da356ae96b5483f7158a42275c1d6753bd4cf32ddf971",
 "blood/windows030/full-census.json": "2590a0effa88feff6625a0fe128ef76fc9e83fe338c4de91a28a262a47e0c634",
 "blood/windows030/run.py": "8cd4df4436e0cf2b47dbb51823f15ed3cc758e699059590a318511befc525c31",
 "blood/windows030/stage030.py": "1581123bd8979431bf09cb4ed2fde2509e44b07f7ee3064360d49a3b06aeceb1",
 "tools/blood/components/evidence/genome-024-parity.json": "f34af34a69429a17329982ab4561bc2fdf7176b498de677555c07ba8f9c18f57",
 "tools/blood/components/windows_component_gate.py": "30ac7cd875f71f25acf3abab19710df4920975d9c47a381c7bf12fc9d8dbc3d9",
 "tools/blood/components/windows_component_hooks.py": "f77fd8a60ffec95d46b12069e6adf142b1f194fdff3ffc9bf5b91ee842475bad",
 "tools/blood/windows/pe_probe.py": "d7be789fff9b3d47cc5b3a2ec03e93c7d070e69f0137e1fa888ee918247dd953"
}
ARCH="cd2afe5aeeb4a63d72cf7800b27bb349a99b069ddbae7592852778dbf9fddbec"
HEADER="e40c25b780efb1f359c25a736cb785ecc5464b79f488bf825623120302a3de0d"
STAGES="6e634445dcddcdc559f45756f1e24db2d4f00a0d483b012ef4b742c8d4d5ea5a"
BASE="28939b399cdfa055cefeb77caac6fb1377a7e6d1"
NOTICE_SHA={"BLOOD-LICENSE.txt":("LICENSE","b1fe69afe2f6fe0884efc8936dab69bbdf3a319b3828a965ee1304fbd6a60021"),"BLOOD-THIRD-PARTY-NOTICES.md":("THIRD-PARTY-NOTICES.md","0be1dcd249c70068ec305d9ce9412d53a1934e66acb0cf0da09eec11f6a68f50"),"BLOOD-UNICODE-LICENSE.txt":("UNICODE-LICENSE.txt","e7a93b009565cfce55919a381437ac4db883e9da2126fa28b91d12732bc53d96")}
BANNER="blood 0.0.30 (#29ac5249, store vintage #0a10e4f8)"
STORE="d38ca5365b9f53000c72fba54d249bae3fe527cb021a64beb2f229758f86518e"
PRODUCT="byte_budget-windows-x64.dll"
def need(ok,why):
 if not ok:raise ValueError(why)
def sha(b):return hashlib.sha256(b).hexdigest()
def digest(p):
 with Path(p).open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def canonical(o):return (json.dumps(o,sort_keys=True,indent=2,ensure_ascii=True,allow_nan=False)+"\n").encode("ascii")
def sums(files):return "".join(sha(v)+"  "+n+"\n" for n,v in sorted(files.items())).encode("ascii")
def pe(p,dll):
 b=Path(p).read_bytes();need(len(b)>64 and b[:2]==b"MZ","not PE")
 off=struct.unpack_from("<I",b,60)[0];need(64<=off<=len(b)-26 and b[off:off+4]==b"PE\0\0","PE header")
 machine=struct.unpack_from("<H",b,off+4)[0];flags=struct.unpack_from("<H",b,off+22)[0]
 need(machine==0x8664 and bool(flags&0x2000)==dll and flags&2 and struct.unpack_from("<H",b,off+24)[0]==0x20b,"wrong native AMD64 PE role")
def zip_bytes(entries):
 out=io.BytesIO()
 with zipfile.ZipFile(out,"w",compression=zipfile.ZIP_STORED) as z:
  for name,raw in sorted(entries.items()):
   i=zipfile.ZipInfo(name,(1980,1,1,0,0,0));i.create_system=3;i.external_attr=0o100644<<16
   z.writestr(i,raw)
 return out.getvalue()
def inspect(raw,expected):
 need(len(raw)<20_000_000,"archive size bound")
 with zipfile.ZipFile(io.BytesIO(raw)) as z:
  info=z.infolist();names=[i.filename for i in info]
  need(names==sorted(expected) and len(set(n.casefold() for n in names))==len(names),"archive exact name/case census")
  need(all(i.orig_filename==i.filename and i.create_system==3 and stat.S_IFMT(i.external_attr>>16)==stat.S_IFREG and not i.is_dir() and i.compress_type==zipfile.ZIP_STORED and not i.flag_bits&1 and i.file_size==len(expected[i.filename]) for i in info),"unexpected archive type/size")
  need(z.testzip() is None,"archive CRC mismatch")
  seen={n:z.read(n) for n in names}
  need(all(seen[n]==expected[n] for n in names),"archive independent byte pins")
 return seen
def extract(raw,expected,dest):
 need(not dest.exists(),"destination already present")
 seen=inspect(raw,expected) # validate entire archive before any writes
 dest.mkdir()
 for name,b in seen.items():
  p=dest.joinpath(*name.split("/"));p.parent.mkdir(parents=True,exist_ok=True)
  with p.open("xb") as f:f.write(b)
  need(digest(p)==sha(b),"extracted byte pin")
 need({p.relative_to(dest).as_posix() for p in dest.rglob("*") if p.is_file()}==set(expected),"extracted member census")
def record_file(path,raw):
 with path.open("xb") as f:f.write(raw)
 need(digest(path)==sha(raw),"archive file digest")
def rejected(label,raw,expected,dest):
 try:extract(raw,expected,dest)
 except (ValueError,zipfile.BadZipFile):need(not dest.exists(),"rejection created destination")
 else:raise AssertionError(label+" unexpectedly accepted")
 return label
def checked_sources(root):
 files={}
 for name,h in PINS.items():
  p=root/name
  need(p.is_file() and not p.is_symlink(),"source regular file")
  raw=p.read_bytes();need(sha(raw)==h,"exact source pin "+name)
  files[name]=raw
 return files
def run(argv,env,cwd,timeout=300):
 r=subprocess.run([str(x) for x in argv],env=env,cwd=cwd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=timeout)
 text=r.stdout.decode("utf-8","replace")
 if r.returncode:
  print(text,end="",flush=True);raise RuntimeError("command failed: "+str(argv[0])+" rc="+str(r.returncode)+" hex="+format(r.returncode&0xffffffff,"08x"))
 print(text,end="",flush=True)
 return text
def main():
 need(os.name=="nt" and platform.machine().lower() in ("amd64","x86_64") and struct.calcsize("P")==8 and not sys.flags.optimize,"native x64 Python required")
 archive,work=map(lambda x:Path(x).resolve(strict=True),sys.argv[1:3]);need(archive.stat().st_size==117221685 and digest(archive)==ARCH,"official archive identity")
 env=os.environ.copy()
 src=checked_sources(ROOT);need(b'version: "0.1.0"' in src["blood/byte_budget_core/package.blood"],"component version drift")
 src["SOURCE_SHA256SUMS.txt"]=sums(src)
 source_zip=zip_bytes(src);need(source_zip==zip_bytes(src),"source kit determinism")
 source_archive=work/"source-review.zip";record_file(source_archive,source_zip)
 negatives=[]
 changed=src.copy();changed["blood/byte_budget_core/lib.blood"]+=b"\n"
 negatives.append(rejected("source tamper",zip_bytes(changed),src,work/"reject-source-tamper"))
 changed=src.copy();changed["unexpected.txt"]=b"unexpected"
 negatives.append(rejected("source extra member",zip_bytes(changed),src,work/"reject-source-extra"))
 changed=src.copy();changed["license"]=src["LICENSE"]
 negatives.append(rejected("source case collision",zip_bytes(changed),src,work/"reject-source-collision"))
 source=work/"extracted source kit";extract(source_archive.read_bytes(),src,source);checked_sources(source)
 # The already qualified staging helper must refuse the wrong compiler ZIP before writing.
 wrong=work/"reject-compiler-output"
 wrong_script="import sys;from pathlib import Path;sys.path.insert(0,sys.argv[1]);from stage030 import stage;import json;stage(Path(sys.argv[2]),Path(sys.argv[3]),json.loads(Path(sys.argv[4]).read_text()))"
 w=subprocess.run([sys.executable,"-IB","-c",wrong_script,str(source/"blood/windows030"),str(source_archive),str(wrong),str(source/"blood/windows030/full-census.json")],cwd=source,env=env,capture_output=True,timeout=120)
 need(w.returncode!=0 and b"official archive pin mismatch" in w.stderr and not wrong.exists(),"wrong compiler archive was not rejected for expected reason");negatives.append("wrong compiler archive")
 # Execute the exact previous Windows .30 proof from the verified extracted source kit.
 build=work/"build scratch";build.mkdir();tc=build/"toolchain"
 t=run([sys.executable,"-B",source/"blood/windows030/run.py",archive,tc,build],env,source,timeout=600)
 q=json.loads(t.strip().splitlines()[-1])
 need(q["compiler"]==BANNER and q["archive"]==ARCH and q["store"]["sha256"]==STORE and q["host_machine"]=="0x8664" and q["suite_each"]==3 and q["suite_runs"]==3 and q["numeric_calls"]==130901 and q["release"] is False and q["result"]["abi_calls_verified"] is True and q["result"]["architecture"]["architecture"]["route"]=="windows-x64-native-host","source kit test receipt")
 dll=build/"source/byte_budget.dll";hdr=build/"source/byte_budget.h";pe(dll,True);need(digest(dll)==q["dll_sha256"]=="997afc2faf1ed98c859572cdb92df17b266c170185167ab10fd843d439236d90" and digest(hdr)==q["header_sha256"]==HEADER,"built artifact/header identity matches prior failed gate")
 out={PRODUCT:dll.read_bytes(),"byte_budget.h":hdr.read_bytes(),"LICENSE":src["LICENSE"]}
 for name,(rel,h) in NOTICE_SHA.items():
  raw=(tc/rel).read_bytes();need(sha(raw)==h,"exact official notice "+name);out[name]=raw
 receipt={"scope":"temporary synthetic numerical component review package only","architecture":"native Windows x64","component":"byte-budget","component_version":"0.1.0","compiler":BANNER,"archive_sha256":ARCH,"store_sha256":STORE,"source_ref":BASE,"source_kit_sha256":sha(source_zip),"source_oracle_sha256":PINS["tools/blood/components/evidence/genome-024-parity.json"],"stage_sha256":STAGES,"numeric_calls":130901,"suite_each":3,"suite_runs":3,"output_sha256":{n:sha(b) for n,b in sorted(out.items())},"release":False}
 out["build-receipt.json"]=canonical(receipt);out["SHA256SUMS.txt"]=sums(out)
 need(set(out)=={PRODUCT,"byte_budget.h","LICENSE",*NOTICE_SHA,"build-receipt.json","SHA256SUMS.txt"},"exact flat output package")
 product_zip=zip_bytes(out);need(product_zip==zip_bytes(out),"output package determinism")
 product_archive=work/"review-package.zip";record_file(product_archive,product_zip)
 changed=out.copy();changed["byte_budget.h"]+=b"\n"
 negatives.append(rejected("product tamper",zip_bytes(changed),out,work/"reject-product-tamper"))
 changed={n:b for n,b in out.items() if n!="SHA256SUMS.txt"};bad=json.loads(changed["build-receipt.json"]);bad["architecture"]="native Windows ARM64";changed["build-receipt.json"]=canonical(bad);changed["SHA256SUMS.txt"]=sums(changed)
 negatives.append(rejected("wrong target even rehashed",zip_bytes(changed),out,work/"reject-product-target"))
 changed=out.copy();del changed["BLOOD-UNICODE-LICENSE.txt"]
 negatives.append(rejected("absent notice",zip_bytes(changed),out,work/"reject-product-notice"))
 product=work/"extracted review package";extract(product_archive.read_bytes(),out,product)
 before={p.name:digest(p) for p in product.iterdir()}
 try:extract(product_archive.read_bytes(),out,product)
 except ValueError as e:need(str(e)=="destination already present","wrong reuse error")
 else:raise AssertionError("existing destination accepted")
 need({p.name:digest(p) for p in product.iterdir()}==before,"reuse modified existing package");negatives.append("existing destination")
 # Independently run existing oracle against exact EXTRACTED DLL; not a compiler rerun.
 dll=product/PRODUCT;pe(dll,True);need(digest(dll)==q["dll_sha256"] and digest(product/"byte_budget.h")==HEADER,"extracted DLL/header identity")
 result=run([sys.executable,"-B",source/"tools/blood/components/windows_component_gate.py","--foundation-dir",source/"tools/blood/windows","--pe-sha",PINS["tools/blood/windows/pe_probe.py"],"--host","x64","genome","--dll",dll,"--dll-sha",digest(dll),"--parity-script",source/"blood/byte_budget_core/native_parity.py","--expected-parity",source/"tools/blood/components/evidence/genome-024-parity.json","--expected-parity-sha",PINS["tools/blood/components/evidence/genome-024-parity.json"]],env,work)
 parity=json.loads(result)
 need(parity["abi_calls_verified"] is True and parity["actual_numeric_calls"]==130901 and parity["architecture"]["architecture"]["route"]=="windows-x64-native-host" and parity["architecture"]["artifact_sha256"]==digest(dll),"extracted numeric ABI identity")
 # Compare original explicit FreeLibrary and process-lifetime loaded route.
 # The original failed consumer source is unchanged; lifetime differs only in the unload step.
 cdir=work/"C header consumer";cdir.mkdir()
 cc=Path(env["BLOOD_CC"]);need(cc.is_absolute() and cc.is_file(),"exact configured Clang")
 c_receipts={}
 for mode,name in (("explicit_unload","consumer.c"),("process_lifetime","consumer_lifetime.c")):
  exe=cdir/(mode+".exe")
  run([cc,"--target=x86_64-pc-windows-msvc","-std=c17","-Wall","-Wextra","-Werror","-fuse-ld=lld","-I",product,source/"blood/review030"/name,"-o",exe],env,cdir)
  pe(exe,False)
  r=subprocess.run([str(exe),str(dll)],env=env,cwd=cdir,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=60)
  stdout=r.stdout.decode("utf-8","replace");stderr=r.stderr.decode("utf-8","replace")
  row={"returncode":r.returncode,"unsigned_hex":"0x"+format(r.returncode&0xffffffff,"08x"),"stdout":stdout.strip(),"stderr":stderr.strip(),"exe_sha256":digest(exe),"checks_marker":stdout.strip()=="C_HEADER_ABI_PASS checks=10 native=windows-x64","passed":r.returncode==0 and not r.stderr and stdout.strip()=="C_HEADER_ABI_PASS checks=10 native=windows-x64"}
  c_receipts[mode]=row
  print("C_HEADER_LIFECYCLE "+mode+" "+json.dumps(row,sort_keys=True),flush=True)
 qualified=all(row["passed"] for row in c_receipts.values())
 need({p.name:digest(p) for p in product.iterdir()}==before and checked_sources(source)==checked_sources(ROOT),"review changed verified source or output")
 need(digest(source_archive)==sha(source_zip) and digest(product_archive)==sha(product_zip) and len(negatives)==8,"archive/negative census")
 print(json.dumps({"scope":"Windows native synthetic component package; no app or publication","source_ref":BASE,"compiler":BANNER,"source_kit_sha256":sha(source_zip),"source_members":len(src),"source_kit_bytes":len(source_zip),"product_zip_sha256":sha(product_zip),"product_members":len(out),"product_bytes":len(product_zip),"product_sha256":before,"build_numeric_calls":130901,"extracted_numeric_calls":130901,"generated_header_c_routes":c_receipts,"qualification":qualified,"prior_failed_run":53104451340,"review_commit":env.get("GITHUB_SHA"),"review_runner_sha256":digest(Path(__file__)),"suite_each":3,"suite_runs":3,"negative_checks":negatives,"compiler_release":"0.0.30","component_version":"0.1.0","release":False},sort_keys=True))
 need(qualified,"strict C lifecycle qualification failed; see exact process receipts above")
if __name__=="__main__":main()

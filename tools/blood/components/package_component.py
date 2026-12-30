#!/usr/bin/env python3
"""Build a qualified Blood component in a new isolated output directory.
Only the exact upstream release archive and local checked source are accepted.
No installer, network call, production integration, or release upload.
"""
import argparse,hashlib,io,json,os,platform,re,shutil,subprocess,sys,tarfile,tempfile,zipfile
from pathlib import Path
from pack_source import PROFILES,source_bytes,sha
from windows_component_gate import xeno_fixtures,validate_genome_report

ROOT=Path(__file__).resolve().parents[3]
HERE=Path(__file__).resolve().parent
KIT=ROOT/"tools/blood/windows"
LINUX_SHA="6722f48ec0407017595c0539682077132385607710f1657e3766884a6483365b"
LINUX_EXE="988ce52183d0709b86602a9cc49d8a83282b25a636c196c384806868568cba10"
BANNERS={"win32":"blood 0.0.28 (#905363dd, store vintage #b6a0044a)",
         "linux":"blood 0.0.28 (#de7e0ab5, store vintage #b6a0044a)"}
KINDS={"genome":("genome-oracle-028","blood/byte_budget_core",3),
       "xeno":("xeno-r1-028","blood/rosetta_core",10)}
SHARED=("tools/blood/components/package_component.py","tools/blood/components/pack_source.py",
        "tools/blood/components/source_profiles.json","tools/blood/components/windows_component_gate.py",
        "tools/blood/components/windows_component_hooks.py","tools/blood/windows/pins-windows.json",
        "tools/blood/windows/pe_probe.py","tools/blood/windows/stage_archive.py",
        "tools/blood/windows/UPSTREAM-MIT.txt")
GENOME_EVIDENCE="tools/blood/components/evidence/genome-024-parity.json"
# Independent pins for all shared source/build helpers, not self-certifying manifest values.
SHARED_PINS={
    "genome": {
        "tools/blood/components/evidence/genome-024-parity.json": "f34af34a69429a17329982ab4561bc2fdf7176b498de677555c07ba8f9c18f57",
        "tools/blood/components/pack_source.py": "e6f3c17dfd8d899b8ae87784994bb8a56481e91931d238a3a263628f1548854a",
        "tools/blood/components/source_profiles.json": "9f6ec7efd65046ab07c002145e63e33c44a3522294e822a7b02586590d168ef4",
        "tools/blood/components/windows_component_gate.py": "30ac7cd875f71f25acf3abab19710df4920975d9c47a381c7bf12fc9d8dbc3d9",
        "tools/blood/components/windows_component_hooks.py": "f77fd8a60ffec95d46b12069e6adf142b1f194fdff3ffc9bf5b91ee842475bad",
        "tools/blood/windows/UPSTREAM-MIT.txt": "b1fe69afe2f6fe0884efc8936dab69bbdf3a319b3828a965ee1304fbd6a60021",
        "tools/blood/windows/pe_probe.py": "d7be789fff9b3d47cc5b3a2ec03e93c7d070e69f0137e1fa888ee918247dd953",
        "tools/blood/windows/pins-windows.json": "41c6a2003d03a1163a5f2e6205da4b59e06e11c8707cb06fa7eb224730b951bb",
        "tools/blood/windows/stage_archive.py": "c75ba1f6cd11c2289af0c4dcf1ba6ad1ebe89a56c54ee340159e3ee6c7c69533"
    },
    "xeno": {
        "tools/blood/components/pack_source.py": "e6f3c17dfd8d899b8ae87784994bb8a56481e91931d238a3a263628f1548854a",
        "tools/blood/components/source_profiles.json": "32c293e55ff4d049266b00d3281a6881b0f2721d51601226933b4a3978a0cee4",
        "tools/blood/components/windows_component_gate.py": "30ac7cd875f71f25acf3abab19710df4920975d9c47a381c7bf12fc9d8dbc3d9",
        "tools/blood/components/windows_component_hooks.py": "f77fd8a60ffec95d46b12069e6adf142b1f194fdff3ffc9bf5b91ee842475bad",
        "tools/blood/windows/UPSTREAM-MIT.txt": "b1fe69afe2f6fe0884efc8936dab69bbdf3a319b3828a965ee1304fbd6a60021",
        "tools/blood/windows/pe_probe.py": "d7be789fff9b3d47cc5b3a2ec03e93c7d070e69f0137e1fa888ee918247dd953",
        "tools/blood/windows/pins-windows.json": "41c6a2003d03a1163a5f2e6205da4b59e06e11c8707cb06fa7eb224730b951bb",
        "tools/blood/windows/stage_archive.py": "c75ba1f6cd11c2289af0c4dcf1ba6ad1ebe89a56c54ee340159e3ee6c7c69533"
    }
}
def need(ok,message):
    if not ok: raise ValueError(message)
def hashfile(p):
    with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def exact_path(rel):
    p=ROOT/rel
    need(not p.is_symlink() and p.is_file() and p.is_relative_to(ROOT) and p.stat().st_size<2_000_000,"invalid kit member")
    return p
def data(kind):
    prof,folder,_=KINDS[kind]
    p=PROFILES[prof]
    need(p["compiler_pin"]["version"]=="0.0.28","wrong selected compiler")
    d={n:source_bytes(ROOT,n,h) for n,h in p["source_sha256"].items()}
    for n in (*SHARED,folder+"/BUILD-028.md")+( (GENOME_EVIDENCE,) if kind=="genome" else ()):
        d[n]=exact_path(n).read_bytes()
    need(all(sha(d[n])==h for n,h in SHARED_PINS[kind].items()),"packaged helper differs from independently qualified source")
    lock=sha(d["tools/blood/windows/pins-windows.json"])
    need(lock==p["compiler_pin"]["windows_static_pin"]["foundation_pins_sha256"],"foundation lock mismatch")
    manifest={"profile":prof,"component":kind,"version":"0.0.28","scope":"experimental standalone component, not full application or native ARM64",
              "source_pin":p["source_pin"],"compiler":p["compiler_pin"],
              "file_sha256":{k:sha(v) for k,v in sorted(d.items())}}
    return d,manifest
def pack(kind,dest):
    d,m=data(kind)
    need(not dest.exists() and dest.is_absolute() and dest.suffix==".zip" and not dest.is_relative_to(ROOT),"choose a new .zip path outside source")
    entries={**d,"MANIFEST.json":(json.dumps(m,indent=2,sort_keys=True)+"\n").encode()}
    # Fixed creator-system and uncompressed bytes avoid host-specific ZIP metadata
    # and version-dependent DEFLATE encoders. The source kit is still small.
    stream=io.BytesIO()
    with zipfile.ZipFile(stream,"w",compression=zipfile.ZIP_STORED) as f:
        for n,b in sorted(entries.items()):
            x=zipfile.ZipInfo(n,date_time=(1980,1,1,0,0,0));x.create_system=3;x.external_attr=0o100644<<16;x.compress_type=zipfile.ZIP_STORED
            f.writestr(x,b)
    raw=stream.getvalue()
    with zipfile.ZipFile(io.BytesIO(raw)) as f:
        need(f.testzip() is None and sorted(f.namelist())==sorted(entries) and all(f.read(n)==b for n,b in entries.items()),"ZIP member identity differs")
    with dest.open("xb") as f:f.write(raw)
    need(hashfile(dest)==sha(raw),"saved archive differs")
    print("Source-only kit:",sha(raw),len(entries),flush=True)
def process(argv,cwd,env,timeout=180):
    r=subprocess.run([str(x) for x in argv],env=env,cwd=cwd,capture_output=True,timeout=timeout)
    return r.returncode,r.stdout,r.stderr
def build(kind,archive,out):
    need(sys.platform in BANNERS and (sys.platform=="win32" or platform.machine().lower()=="x86_64"),"use x64 Python on supported OS (native ARM64 not qualified)")
    need(out.is_absolute() and not out.exists() and out.parent.is_dir() and not out.is_relative_to(ROOT),"choose a new output outside kit")
    d,manifest=data(kind)
    if (ROOT/"MANIFEST.json").exists():
        need(json.loads((ROOT/"MANIFEST.json").read_bytes())==manifest,"source kit manifest differs")
    _,folder,count=KINDS[kind]
    host=sys.platform;windows=host=="win32"
    tool=manifest["compiler"];want=tool["windows_static_pin"]["archive_sha256"] if windows else LINUX_SHA
    size=tool["windows_static_pin"]["archive_bytes"] if windows else 149681457
    need(archive.is_file() and archive.stat().st_size==size and hashfile(archive)==want,"incorrect official archive")
    clang=shutil.which("clang.exe" if windows else "clang")
    need(clang is not None,"Clang 16+ required")
    allowed={n.upper() for n in ("PATH","PATHEXT","SystemRoot","WINDIR","SystemDrive","ComSpec","ProgramFiles","ProgramFiles(x86)","ProgramW6432","INCLUDE","LIB","LIBPATH","VSINSTALLDIR","VCINSTALLDIR","VCToolsInstallDir","WindowsSdkDir","WindowsSDKVersion","UniversalCRTSdkDir","UCRTVersion","VSCMD_ARG_TGT_ARCH","LANG","LC_ALL")}
    env={k:v for k,v in os.environ.items() if k.upper() in allowed}
    if windows:
        need(os.environ.get("VSCMD_ARG_TGT_ARCH")=="x64" and shutil.which("lld-link.exe"),"x64 MSVC Developer Command Prompt and lld-link required")
        sys.path.insert(0,str(KIT))
        from stage_archive import stage
        from pe_probe import X64,ARM64,inspect,query_process,classify
        c=query_process()
        need(c["host_machine"] in (X64,ARM64),"unsupported native Windows host")
        # Check the real x64 Python process image rather than platform.machine,
        # whose reported string can vary on an ARM64 host under emulation.
        arch=classify(c["host_machine"],c["reported_process_machine"],inspect(c["image_path"]),expected_machine=X64)
    with tempfile.TemporaryDirectory(prefix=".blood-component-",dir=out.parent) as base:
        tmp=Path(base);rt=tmp/"tools";pkg=tmp/"package";pkg.mkdir()
        if windows:
            stage(archive,rt,"0.0.28");blood=rt/"bin/blood.exe";store=rt/"share/blood/std-store"
            before=hashfile(blood);need(before==tool["windows_static_pin"]["blood_exe_sha256"],"compiler PE hash differs")
        else:
            rt.mkdir()
            with tarfile.open(archive,"r:gz") as f:f.extractall(rt,filter="data")
            blood=rt/"blood";store=rt/"std-store";before=hashfile(blood)
            need(before==LINUX_EXE==tool["linux_compiler_sha256"],"compiler ELF hash differs")
        need(store.is_dir(),"official standard store absent")
        files={k.rsplit("/",1)[1]:v for k,v in d.items() if k.startswith(folder+"/") and k!=folder+"/BUILD-028.md"}
        for n,b in files.items(): (pkg/n).write_bytes(b)
        home=tmp/"home";cache=tmp/"cache";scratch=tmp/"scratch"
        for p in (home,cache,scratch,home/"local",home/"roaming"):p.mkdir()
        env.update(HOME=str(home),USERPROFILE=str(home),LOCALAPPDATA=str(home/"local"),APPDATA=str(home/"roaming"),TEMP=str(scratch),TMP=str(scratch),TMPDIR=str(scratch),
                   BLOOD_CACHE_DIR=str(cache),BLOOD_STD_STORE=str(store),BLOOD_CC=str(clang),BLOOD_OFFLINE="1",BLOOD_NO_VERDICT_CACHE="1",BLOOD_CPU="x86-64")
        rc,o,e=process([clang,"--version"],pkg,env);need(rc==0 and re.search(rb"clang version (?:1[6-9]|[2-9][0-9])\.",o+e,re.I),"Clang 16+ required")
        rc,o,e=process([blood,"--version"],pkg,env)
        need(rc==0 and not e and o.decode().strip()==BANNERS[host],"exact compiler build/store identity differs")
        print("Compiler:",BANNERS[host],flush=True)
        passed=[]
        for args in (["check"],["--frozen","check"],["--frozen","test","--engine","vm","--dev"],["--frozen","test","--engine","native","--dev"],["--frozen","test","--engine","native","--release"]):
            rc,o,e=process([blood,*args],pkg,env)
            expected="ok: check" if "check" in args else f"ok listed=0 picked={count} executed={count} passed={count} failed=0 skipped=0 refused=0"
            need(rc==0 and (o+e).decode().splitlines()==[expected],"compiler gate did not pass: "+" ".join(args))
            passed.append(" ".join(args))
        target=["--target","x86_64-pc-windows-msvc"] if windows else []
        name=("byte_budget-windows-x64.dll" if windows else "libbyte_budget-linux-x86_64.so") if kind=="genome" else ("rosetta_core-windows-x64.exe" if windows else "rosetta_core-linux-x86_64")
        product=tmp/name;header=tmp/"byte_budget.h"
        args=(["byte_budget.decision","--emit","cdylib","--emit-header",header] if kind=="genome" else ["rosetta_compiler.main"])
        rc,o,e=process([blood,"--frozen","build",*args,*target,"--release","-o",product],pkg,env)
        need(rc==0 and product.is_file(),"release component build failed")
        if windows:
            im=inspect(product);need(im["machine"]==X64 and im["dll"]==(kind=="genome") and im["hybrid_evidence"] not in ("explicit-machine-tag","CHPE-metadata-present"),"product PE/ABI mismatch")
            architecture="x64 on ARM64 compatibility" if arch["route"]=="windows-x64-on-arm64-compatibility" else "native Windows x64"
        else:
            elf=product.read_bytes()[:20];need(elf[:6]==b"\x7fELF\x02\x01" and elf[18:20]==b"\x3e\x00","product not Linux x86-64")
            architecture="Linux x86-64"
        p_sha=hashfile(product)
        if kind=="genome":
            need(header.is_file() and b"chunk_byte_budget_decision_v1" in header.read_bytes(),"expected C header unavailable")
            rc,o,e=process([sys.executable,pkg/"native_parity.py",product],pkg,env)
            need(rc==0 and not e,"synthetic-only native parity failed")
            expected=json.loads(d[GENOME_EVIDENCE])
            report=json.loads(o);validate_genome_report(report,p_sha,expected["stages"])
            smoke={"numeric_abi_cases":130901,"traps":0,"expected_stage_digests_exact":True}
        else:
            good,bad=xeno_fixtures()
            for call,value in good:
                rc,o,e=process([product,*call],pkg,env)
                need(rc==0 and not e and o in ((value+"\n").encode(),(value+"\r\n").encode()),"component valid oracle mismatch")
            for call in bad:
                rc,o,e=process([product,*call],pkg,env)
                need(rc==2 and not o and bool(e) and b"PRIVATE_SENTINEL_NOT_DATA" not in e,"component invalid oracle mismatch")
            smoke={"valid_cases":len(good),"invalid_cases":len(bad),"expected_oracle_exact":True,"scope":"standalone expected-output smoke, not full app or separate stock-build comparison"}
        need(before==hashfile(blood) and p_sha==hashfile(product) and data(kind)[1]==manifest,"source/compiler/product changed")
        for n,b in files.items():need((pkg/n).read_bytes()==b,"staged package source changed")
        out.mkdir()
        shutil.copy2(product,out/name)
        need(hashfile(out/name)==p_sha,"copied product differs from tested bytes")
        if kind=="genome":
            shutil.copy2(header,out/header.name)
            need(hashfile(out/header.name)==hashfile(header),"copied ABI header differs")
        (out/"LICENSE").write_bytes(d["LICENSE"])
        for f,dest in (("LICENSE","BLOOD-LICENSE.txt"),("THIRD-PARTY-NOTICES.md","BLOOD-THIRD-PARTY-NOTICES.md"),("UNICODE-LICENSE.txt","BLOOD-UNICODE-LICENSE.txt")):
            shutil.copy2(rt/f,out/dest)
            need(hashfile(out/dest)==hashfile(rt/f),"copied runtime license or notice differs")
        receipt={"component":kind,"scope":manifest["scope"],"source_pin":manifest["source_pin"],"architecture":architecture,"compiler":BANNERS[host],"input_archive_sha256":want,"compiler_sha256":before,"compiler_gates":passed,"component_smoke":smoke,
                 "entry_point":("The package is a DLL/.so; use the supplied C header and registered-thread ABI, not an executable." if kind=="genome" else "Run "+name+" stage 0; expected: Idle -> Presence legal=true"),
                 "output_sha256":{f.name:hashfile(f) for f in sorted(out.iterdir()) if f.is_file()}}
        (out/"build-receipt.json").write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n",encoding="utf-8")
        sums="".join(hashfile(f)+"  "+f.name+"\n" for f in sorted(out.iterdir(),key=lambda item:item.name) if f.is_file())
        # Exact checksum bytes are uniform on Windows and Linux.
        (out/"SHA256SUMS.txt").write_bytes(sums.encode("ascii"))
        print("PASS:",architecture,kind,name,p_sha,json.dumps(smoke,sort_keys=True),flush=True)
def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest="action",required=True)
    x=sub.add_parser("pack");x.add_argument("--kind",choices=KINDS,required=True);x.add_argument("--zip",required=True,type=Path)
    b=sub.add_parser("build");b.add_argument("--kind",choices=KINDS,required=True);b.add_argument("--archive",required=True,type=Path);b.add_argument("--out",required=True,type=Path)
    a=p.parse_args()
    if a.action=="pack":pack(a.kind,a.zip.resolve())
    else:build(a.kind,a.archive.resolve(strict=True),a.out.resolve())
if __name__=="__main__":
    try:main()
    except (ValueError,OSError,subprocess.SubprocessError) as e:
        print("Component build/package failed:",type(e).__name__,str(e),file=sys.stderr)
        sys.exit(1)

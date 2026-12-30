"""Bounded native Windows ARM64 proof for the optional byte-budget DLL only.
Synthetic numeric fixtures, no Rust app, biological records, deployment or release.
Native toolchain preflight helpers adapted from the owner's public XenoLink
proof at af9f5a334f792b48da23e625167fe777fc1e21dd
(tools/blood/components/native_arm64_proof.py, Git blob 7c3cf270...).
Existing project license applies.
"""
from __future__ import annotations
import base64, hashlib, json, os, re, shutil, struct, subprocess, sys, tempfile, urllib.request, zipfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[3]
PARENT="8384b1c8f103ff3aff244f1340a1a8aef4a35d68"
PARENT_TREE="615164bd8f5b412e35b96760f8972aa5287f6d1c"
BASE="b2bc00af2e25fbd5fd7555d89a80755b1c767212"
CANDIDATE="89501c6ec40333652986c847540e51143de2ee07"
BRANCH="verify/genome-native-arm64-package-028"
WORKFLOW=".github/workflows/blood-native-arm64-genome-proof.yml"
SCRIPT="tools/blood/components/native_arm64_genome_proof.py"
GATE="tools/blood/components/genome_arm64_gate.py"
CALLER="tools/blood/components/native_genome_caller.c"
PACKAGE_NAME="Genome-ByteBudget-Blood-028-Windows-native-ARM64-RC.zip"
DELIVERY_NAME="native-arm64-genome-package"
ARTIFACT_NAME="Genome-Blood-028-Windows-native-ARM64-developer-kit"
MAX_PACKAGE_BYTES=32*1024*1024
TARGET="aarch64-pc-windows-msvc"
ARM=0xAA64
X64=0x8664
ARCHIVE_SHA="096ab95093b94792736121437f43f5eed7a240d14030196c126db79dd1f6aa0b"
ARCHIVE_SIZE=129425723
COMPILER_SHA="e2a1d678905cff4d0b4b49f8431a51142958643cea372db82a0faef96617b911"
COMPILER_BANNER="blood 0.0.28 (#905363dd, store vintage #b6a0044a)"
URL="https://github.com/anomalyco/blood/releases/download/v0.0.28/blood-0.0.28-windows-x86_64.zip"
KIT_SHA="a5aae9b40497c59c745932591a4678e77d3e25dad2b15dc83a9dd6a71a16a2a2"
STAGE_SHA="6e634445dcddcdc559f45756f1e24db2d4f00a0d483b012ef4b742c8d4d5ea5a"
SRC={"lib.blood":"b06ee81519d253814713bb360240403e2e5a37b68db1fc76bf8987042ca7ceca",
"package.blood":"e93014bf5b26fff75ad70a19edb347bc2b01ce9f53e68ebee9b498a5a396b176"}
HELPERS={"tools/blood/components/package_component.py":"d808332a2334a2155e4464b68c7a0cd2fcaafa390705a56e4d65eafab2f29414",
"tools/blood/windows/pe_probe.py":"d7be789fff9b3d47cc5b3a2ec03e93c7d070e69f0137e1fa888ee918247dd953",
"tools/blood/windows/stage_archive.py":"c75ba1f6cd11c2289af0c4dcf1ba6ad1ebe89a56c54ee340159e3ee6c7c69533",
"tools/blood/windows/pins-windows.json":"41c6a2003d03a1163a5f2e6205da4b59e06e11c8707cb06fa7eb224730b951bb",
"tools/blood/windows/win_observe.py":"6fae5cfa6be645d4a861e4e8e0f5facfab04aa3e162d0222633b0d3d3ce28bbc",
GATE:"86ee3dc5cb04485ec8bf80819cbee350e6295d6589113abb9ea6c91351a56cea",
CALLER:"beeecc17a74f041a77145490cb81f466d6c66a27bd630227059084fdc48e4766"}
NOTICES={"LICENSE":"b1fe69afe2f6fe0884efc8936dab69bbdf3a319b3828a965ee1304fbd6a60021",
"THIRD-PARTY-NOTICES.md":"64e61d840d0c7d7ed629eccf392f2845a9e1ab32f03d3ea94bc3eb0575fc179d",
"UNICODE-LICENSE.txt":"e7a93b009565cfce55919a381437ac4db883e9da2126fa28b91d12732bc53d96"}
PURE={"load-config-absent","load-config-older-than-CHPE-field","no-CHPE-pointer-in-declared-load-config"}
RUNTIME={"kernel32.dll","ntdll.dll","vcruntime140.dll","vcruntime140_1.dll","ucrtbase.dll",
"api-ms-win-core-synch-l1-2-0.dll","api-ms-win-crt-environment-l1-1-0.dll","api-ms-win-crt-heap-l1-1-0.dll",
"api-ms-win-crt-locale-l1-1-0.dll","api-ms-win-crt-math-l1-1-0.dll","api-ms-win-crt-runtime-l1-1-0.dll",
"api-ms-win-crt-stdio-l1-1-0.dll","api-ms-win-crt-string-l1-1-0.dll","api-ms-win-crt-convert-l1-1-0.dll"}
ALLOWED={"PATH","PATHEXT","SystemRoot","WINDIR","SystemDrive","ComSpec","ProgramFiles","ProgramFiles(x86)","ProgramW6432","INCLUDE","LIB","LIBPATH","VSINSTALLDIR","VCINSTALLDIR","VCToolsInstallDir","WindowsSdkDir","WindowsSDKVersion","UniversalCRTSdkDir","UCRTVersion","VSCMD_ARG_TGT_ARCH","VSCMD_ARG_HOST_ARCH"}
def need(ok,msg):
    if not ok:raise RuntimeError(msg)


def sha(b):return hashlib.sha256(b).hexdigest()


def hashfile(p):
    with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()


def canonical(obj):return (json.dumps(obj,sort_keys=True,indent=2,ensure_ascii=True,allow_nan=False)+"\n").encode("ascii")


def native_int(v,n):return type(v) is int and v==n


def pure(im,digest):
    need(native_int(im["machine"],ARM) and im["format"]=="PE32+" and im["dll"] is False,"not an ARM64 EXE")
    need(im["hybrid_evidence"] in PURE and im["dynamic_reloc_table_present"] is False,"hybrid or dynamic relocation evidence")
    need(im["sha256"]==digest,"PE digest mismatch")


def observed_record(res,digest,out,err):
    im=res["image"];a=res["architecture"];pure(im,digest)
    need(res["actual_image_matches"] is True and res["process_executed"] is True,"actual child not executed/pinned")
    need(native_int(a["artifact_machine"],ARM) and native_int(a["host_machine"],ARM) and native_int(a["reported_process_machine"],0),"actual child/host not native ARM64")
    need(a["route"]=="windows-arm64-abi-observation-held" and a["native_arm64_qualified"] is False and a["execution_verified"] is False,"unexpected base observer scope")
    rc=res["rc"];need(type(rc) is int and 0<=rc<=0xffffffff,"invalid child status")
    return {"rc":rc,"stdout_sha256":sha(out),"stderr_sha256":sha(err),"image_sha256":digest,
            "artifact_machine":im["machine"],"host_machine":a["host_machine"],"process_machine":a["reported_process_machine"],"actual_image_matches":True,"process_executed":True}


def direct_imports(path):
    b=path.read_bytes()
    def u(o,n):
        need(0<=o and o+n<=len(b),"truncated PE field");return int.from_bytes(b[o:o+n],"little")
    pe=u(0x3c,4);need(b[pe:pe+4]==b"PE\0\0","invalid PE")
    n=u(pe+6,2);sz=u(pe+20,2);o=pe+24
    need(u(o,2)==0x20b and sz>=112,"not PE32+")
    dirs=u(o+108,4);need(dirs*8<=sz-112,"PE directories out of range")
    t=o+sz;sec=[(u(t+40*i+12,4),u(t+40*i+20,4),u(t+40*i+16,4)) for i in range(n)]
    def at(rva,size):
        matches=[raw+rva-va for va,raw,count in sec if va<=rva and rva-va+size<=count]
        need(len(matches)==1,"unmapped/ambiguous PE RVA");x=matches[0];u(x,size) if size<=8 else need(x+size<=len(b),"truncated PE extent")
        return x
    def directory(i):return (u(o+112+8*i,4),u(o+116+8*i,4)) if i<dirs else (0,0)
    need(directory(13)==(0,0),"delay imports unsupported")
    rva,size=directory(1);need(rva>0 and size>=20 and size<=65536,"unexpected import directory")
    pos=at(rva,size);names=[];ended=False
    for off in range(pos,pos+size-19,20):
        if b[off:off+20]==b"\0"*20:ended=True;break
        name_rva=u(off+12,4);name_pos=at(name_rva,1);end=b.find(b"\0",name_pos,name_pos+256)
        need(end>name_pos,"bad PE import DLL name")
        name=b[name_pos:end].decode("ascii").lower();need(re.fullmatch(r"[a-z0-9_.-]+\.dll",name) is not None,"invalid DLL name")
        need(at(name_rva,end-name_pos+1)==name_pos,"unbacked import name")
        names.append(name)
    need(ended and names and len(set(names))==len(names),"unterminated or duplicate import entries")
    unexpected=[n for n in names if n not in RUNTIME and re.fullmatch(r"api-ms-win-crt-[a-z0-9-]+\.dll",n) is None]
    need(not unexpected and "kernel32.dll" in names,"unexpected direct DLL imports: "+repr(unexpected))
    return sorted(names)


def llvm_printed_tokens(line):
    """LLVM22 Command::Print / sys::printArg: quoted args escape backslash, quote and dollar."""
    tokens=[];i=0
    while i<len(line):
        if line[i].isspace():i+=1;continue
        if line[i]=='"':
            i+=1;buf=[]
            while i<len(line) and line[i]!='"':
                if line[i]=='\\':
                    i+=1;need(i<len(line) and line[i] in ('"','\\','$'),"unexpected LLVM quoted escape")
                buf.append(line[i]);i+=1
            need(i<len(line) and line[i]=='"',"unterminated LLVM argument");i+=1
            need(i==len(line) or line[i].isspace(),"ambiguous LLVM token boundary")
            tokens.append("".join(buf));continue
        j=i
        while i<len(line) and not line[i].isspace(): i+=1
        tokens.append(line[j:i])
    return tokens


def dry_plan(raw,clang,lld):
    """Check actual executable and target switches, not incidental arm64 path spellings."""
    import ntpath
    need(len(raw)<=64*1024,"unexpectedly large Clang dry plan")
    def path(s):return ntpath.normcase(ntpath.normpath(str(s)))
    commands=[llvm_printed_tokens(line.strip()) for line in raw.decode("utf-8","strict").splitlines() if line.lstrip().startswith('"')]
    need(len(commands)==2 and all(commands),"expected exactly one cc1 and one link command")
    cc,link=commands
    need(ntpath.isabs(cc[0]) and path(cc[0])==path(clang) and cc.count("-cc1")==1,"wrong Clang cc1 executable")
    need(cc.count("-triple")==1 and cc.index("-triple")+1<len(cc),"missing/duplicate cc1 target")
    triple=cc[cc.index("-triple")+1]
    need(re.fullmatch(r"aarch64-pc-windows-msvc(?:[0-9]+(?:\.[0-9]+)*)?",triple,re.I) is not None,"cc1 target is not plain Windows AArch64 MSVC")
    # LLVM22 on Windows actually prints the absolute sibling without ".exe".
    # Admit exactly that spelling, never a PATH lookup or another executable.
    shown=link[0];want=str(lld)
    need(ntpath.isabs(shown) and ntpath.isabs(want) and ntpath.basename(want).lower()=="lld-link.exe","wrong lld-link absolute path")
    suffix=ntpath.splitext(shown)[1].lower()
    need(suffix in ("",".exe"),"wrong lld-link executable suffix")
    candidate=shown+".exe" if not suffix else shown
    need(path(candidate)==path(want),"wrong lld-link executable")
    if sys.platform=="win32":
        # The extensionless spelling is only accepted if it cannot denote a
        # different existing file. Check the actual known sibling on disk.
        need(bool(suffix) or not Path(shown).exists(),"ambiguous extensionless linker file")
        expected=Path(want).resolve(strict=True);resolved=Path(candidate).resolve(strict=True)
        need(expected.is_file() and resolved.is_file() and resolved.samefile(expected),"wrong resolved pinned linker file")
    machines=[s.lower() for s in link[1:] if re.match(r"^[-/]machine:",s,re.I)]
    need(len(machines)==1 and machines[0] in ("/machine:arm64","-machine:arm64"),"missing/ambiguous/non-native linker machine switch")
    return {"cc1_triple":triple,"linker_machine":"ARM64","linker_printed_token":shown,"resolved_lld_candidate":candidate,"actual_dry_plan_sha256":sha(raw),"commands":len(commands)}


def run(args,cwd,env,timeout=180):
    return subprocess.run([str(x) for x in args],cwd=cwd,env=env,capture_output=True,timeout=timeout)


def checked(args,cwd,env,label,timeout=180):
    r=run(args,cwd,env,timeout)
    if r.returncode!=0:
        print("FAIL",label,"exit",r.returncode,(r.stdout+r.stderr)[-12000:].decode("utf-8","replace"),flush=True)
        raise RuntimeError(label+" exit "+str(r.returncode))
    return r


def git(*args):
    r=subprocess.run(["git","-C",str(ROOT),*args],capture_output=True,check=True)
    return r.stdout.decode("ascii").strip()


def fresh_env(tmp):
    allowed={s.upper() for s in ALLOWED}
    env={k:v for k,v in os.environ.items() if k.upper() in allowed}
    home=tmp/"home";cache=tmp/"cache";scratch=tmp/"tmp"
    for p in (home,home/"local",home/"roaming",cache,scratch):p.mkdir()
    env.update(HOME=str(home),USERPROFILE=str(home),LOCALAPPDATA=str(home/"local"),APPDATA=str(home/"roaming"),TEMP=str(scratch),TMP=str(scratch),TMPDIR=str(scratch),BLOOD_CACHE_DIR=str(cache),BLOOD_OFFLINE="1",BLOOD_NO_VERDICT_CACHE="1",BLOOD_CPU="generic",BLOOD_JOBS="2")
    return env


def env_value(env,name,default=""):
    matches=[v for k,v in env.items() if k.upper()==name.upper()]
    need(len(matches)<=1,"duplicate case-insensitive environment key")
    return matches[0] if matches else default


def product_env(env):
    allowed={s.upper() for s in ("SystemRoot","WINDIR","SystemDrive","ComSpec","ProgramFiles","ProgramFiles(x86)","ProgramW6432","PATHEXT","TEMP","TMP")}
    e={k:v for k,v in env.items() if k.upper() in allowed}
    root=env_value(env,"SystemRoot");need(bool(root),"SystemRoot unavailable")
    e["PATH"]=str(Path(root)/"System32")+os.pathsep+root
    return e


def obtain_seed(path):
    class HTTPSOnly(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,req,fp,code,msg,headers,newurl):
            need(newurl.startswith("https://"),"non-HTTPS seed redirect")
            return super().redirect_request(req,fp,code,msg,headers,newurl)
    req=urllib.request.Request(URL,headers={"User-Agent":"Genome-isolated-Blood-native-target-proof"})
    h=hashlib.sha256();count=0
    with urllib.request.build_opener(HTTPSOnly).open(req,timeout=90) as r,path.open("xb") as f:
        while True:
            b=r.read(1024*1024)
            if not b:break
            count+=len(b);need(count<=ARCHIVE_SIZE,"archive exceeds pinned byte count");h.update(b);f.write(b)
    need(count==ARCHIVE_SIZE and h.hexdigest()==ARCHIVE_SHA,"official archive identity differs")

def verify_tree(head):
    paths={".github/workflows/ci.yml",WORKFLOW,SCRIPT,GATE,CALLER}
    need(git("rev-parse","HEAD")==head and git("rev-parse","HEAD^")==PARENT and git("rev-parse",PARENT+"^{tree}")==PARENT_TREE,"wrong exact proof parent")
    need(set(git("diff","--name-only",PARENT,head).splitlines())==paths,"unexpected branch paths")
    old=subprocess.check_output(["git","-C",str(ROOT),"show",PARENT+":.github/workflows/ci.yml"])
    need(hashlib.sha1(b"blob "+str(len(old)).encode()+b"\0"+old).hexdigest()=="95836012c354dff15a54d6c0f6254f588ccbc560","original Rust CI changed")
    pattern=b"  push:\n  pull_request:"
    need(old.count(pattern)==1,"original Rust trigger mismatch")
    new=old.replace(pattern,b"  push:\n    branches-ignore:\n      - 'verify/genome-native-arm64-package-028'\n    tags: ['**']\n  pull_request:")
    need((ROOT/".github/workflows/ci.yml").read_bytes()==new,"Rust CI branch-only exclusion differs")
    for name,want in HELPERS.items():need(hashfile(ROOT/name)==want,"helper pin differs "+name)
    for name,want in SRC.items():need(hashfile(ROOT/"blood/byte_budget_core"/name)==want,"component pin differs "+name)
    need(hashfile(ROOT/"LICENSE")=="78fefd8c43863fbf2f9e37f40c163fe71b9c03beea7d7868e9b54700f6e1a3e4","project license changed")

def exports(path):
    # Read-only PE32+ export census; PE role/section validation precedes this.
    b=path.read_bytes()
    def u(o,n):
        need(0<=o and o+n<=len(b),"truncated export field")
        return int.from_bytes(b[o:o+n],"little")
    pe=u(0x3c,4);o=pe+24;n=u(pe+6,2);sz=u(pe+20,2)
    need(b[pe:pe+4]==b"PE\0\0" and u(o,2)==0x20b and sz>=112,"invalid export PE")
    dirs=u(o+108,4);need(dirs>0 and dirs*8<=sz-112,"export directory missing")
    table=o+sz
    sections=[(u(table+40*i+12,4),u(table+40*i+20,4),u(table+40*i+16,4)) for i in range(n)]
    def at(rva,count):
        matches=[raw+rva-va for va,raw,size in sections if va<=rva and rva-va+count<=size]
        need(len(matches)==1 and matches[0]+count<=len(b),"unbacked export extent")
        return matches[0]
    rva,size=u(o+112,4),u(o+116,4)
    need(rva>0 and 40<=size<=65536,"bounded export directory required")
    p=at(rva,40);nfunc=u(p+20,4);nname=u(p+24,4)
    need(nfunc==nname==6,"unexpected export count")
    funcs=at(u(p+28,4),nfunc*4);names=at(u(p+32,4),nname*4);ords=at(u(p+36,4),nname*2)
    seen=set();out=[]
    for i in range(nname):
        nr=u(names+4*i,4);pos=at(nr,1);end=b.find(b"\0",pos,pos+256)
        need(end>pos and at(nr,end-pos+1)==pos,"bad exported name")
        name=b[pos:end].decode("ascii");idx=u(ords+2*i,2)
        need(idx<nfunc and idx not in seen,"unexpected export alias");seen.add(idx)
        fun=u(funcs+4*idx,4);need(fun>0 and not rva<=fun<rva+size,"forwarded/absent export")
        at(fun,1);out.append(name)
    wanted={"chunk_byte_budget_decision_v1","blood_thread_enter","blood_thread_leave","blood_last_trap_code","blood_last_trap_msg","blood_cdylib_last_trap"}
    need(len(out)==6 and set(out)==wanted,"unexpected exported ABI")
    return sorted(out)

def logged(args,cwd,env,label,logs,timeout=180):
    r=checked(args,cwd,env,label,timeout)
    need(len(r.stdout)+len(r.stderr)<=1024*1024,"unexpectedly large proof log")
    record={"argv":[str(x) for x in args],"exit":r.returncode,
            "stdout_base64":base64.b64encode(r.stdout).decode("ascii"),
            "stderr_base64":base64.b64encode(r.stderr).decode("ascii")}
    need(label not in logs,"duplicate proof log name")
    logs[label]=record
    return r

def source_kit(tmp,env,logs):
    kit=tmp/"source-kit.zip"
    logged([sys.executable,"-B",ROOT/"tools/blood/components/package_component.py","pack","--kind","genome","--zip",kit],tmp,env,"source-kit",logs)
    need(kit.stat().st_size==76913 and hashfile(kit)==KIT_SHA,"exact source kit reconstruction differs")
    with zipfile.ZipFile(kit) as z:
        need(z.testzip() is None and len(z.namelist())==len(set(z.namelist())),"source kit archive invalid")
        m=json.loads(z.read("MANIFEST.json"))
        pins=m["file_sha256"]
        need(set(z.namelist())==set(pins)|{"MANIFEST.json"},"unexpected source kit entries")
        need(m["source_pin"]=={"base":BASE,"candidate":CANDIDATE} and m["compiler"]["version"]=="0.0.28","wrong source kit provenance")
        for name,h in pins.items():
            need(sha(z.read(name))==h and hashfile(ROOT/name)==h,"exact source kit member changed")
    return kit,pins

def native_dll_image(im,digest):
    need(native_int(im["machine"],ARM) and im["format"]=="PE32+" and im["dll"] is True,"not pure ARM64 DLL")
    need(im["hybrid_evidence"] in PURE and im["dynamic_reloc_table_present"] is False and im["sha256"]==digest,"unqualified native DLL image")

def package(packet,folder):
    entries={p.name:p.read_bytes() for p in folder.iterdir() if p.is_file()}
    expected={"byte_budget-windows-arm64.dll","byte_budget.h","LICENSE","BLOOD-LICENSE.txt","BLOOD-THIRD-PARTY-NOTICES.md","BLOOD-UNICODE-LICENSE.txt","build-receipt.json"}
    need(set(entries)==expected and len(list(folder.iterdir()))==len(expected),"bounded component-only package membership")
    entries["SHA256SUMS.txt"]="".join(sha(b)+"  "+n+"\n" for n,b in sorted(entries.items())).encode("ascii")
    with zipfile.ZipFile(packet,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for n,b in sorted(entries.items()):
            info=zipfile.ZipInfo(n,(2026,12,30,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED;info.external_attr=0o100644<<16
            z.writestr(info,b)
    return entries

def fresh_output(runner,name,protected,adapter):
    root=adapter.ordinary_existing(runner,True)
    p=root/name
    need(p.parent==root and p.name==name and all(adapter.distinct(p,q) for q in protected),"output root overlaps source/input or is not an ordinary runner-temp child")
    try:p.lstat()
    except FileNotFoundError:return p
    raise RuntimeError("fresh output root required")


def exact_package_bytes(path,size,digest,adapter):
    p=adapter.ordinary_existing(path,False)
    need(p.name==PACKAGE_NAME and type(size) is int and 0<size<=MAX_PACKAGE_BYTES and p.stat().st_size==size,"bounded exact package required")
    b=p.read_bytes()
    need(len(b)==size and sha(b)==digest,"package bytes changed")
    return b


def verify_retained(delivery,size,digest,adapter):
    d=adapter.ordinary_existing(delivery,True)
    need(d.name==DELIVERY_NAME and set(p.name for p in d.iterdir())=={PACKAGE_NAME},"retained package output membership differs")
    return exact_package_bytes(d/PACKAGE_NAME,size,digest,adapter)


def retain_tested_package(packet,delivery,size,digest,adapter):
    # Only call after BOTH actual numeric gates and all post-proof identity checks.
    raw=exact_package_bytes(packet,size,digest,adapter)
    delivery.mkdir()
    d=adapter.ordinary_existing(delivery,True)
    need(d==delivery and d.name==DELIVERY_NAME and not list(d.iterdir()),"new ordinary package output required")
    with (d/PACKAGE_NAME).open("xb") as f:f.write(raw)
    need(verify_retained(d,size,digest,adapter)==raw,"retained tested ZIP differs byte-for-byte")


def save_status(status):
    if sys.platform=="win32" and "RUNNER_TEMP" in os.environ:
        (Path(os.environ["RUNNER_TEMP"])/"native-arm64-genome-diagnostic.json").write_bytes(canonical(status))
STATUS={"stage":"entry","native_arm64_dll_qualified":False}
def main():
    need(sys.platform=="win32" and struct.calcsize("P")==8 and sys.version_info>=(3,12) and sys.flags.optimize==0,"64-bit preinstalled Windows Python 3.12+ required")
    need(os.environ.get("GITHUB_REPOSITORY")=="JukeNews/genome-splitter" and os.environ.get("GITHUB_REF")=="refs/heads/"+BRANCH
         and os.environ.get("RUNNER_OS")=="Windows" and os.environ.get("RUNNER_ARCH")=="ARM64","wrong branch/standard ARM64 runner")
    head=os.environ["GITHUB_SHA"];run_id=os.environ["GITHUB_RUN_ID"]
    need(re.fullmatch(r"[0-9a-f]{40}",head) and run_id.isdigit(),"invalid hosted provenance")
    verify_tree(head)
    tree=git("rev-parse","HEAD^{tree}")
    sys.path.insert(0,str(ROOT/"tools/blood/windows"))
    from pe_probe import inspect,query_process
    from win_observe import run_observed
    from stage_archive import stage
    import genome_arm64_gate as adapter
    pre=query_process()
    need(native_int(pre["host_machine"],ARM),"actual host is not ARM64")
    temp=adapter.ordinary_existing(Path(os.environ["RUNNER_TEMP"]),True)
    need(shutil.disk_usage(temp).free>=2*1024**3,"insufficient runner storage")
    need(os.environ.get("VSCMD_ARG_TGT_ARCH","").lower()=="arm64" and os.environ.get("VSCMD_ARG_HOST_ARCH","").lower()=="arm64","native ARM64 developer environment unavailable")
    libs=("msvcrt.lib","ucrt.lib","vcruntime.lib","legacy_stdio_definitions.lib","kernel32.lib","synchronization.lib","bcrypt.lib","ws2_32.lib")
    vc=env_value(os.environ,"VCToolsInstallDir");sdk=env_value(os.environ,"WindowsSdkDir");sdkver=env_value(os.environ,"WindowsSDKVersion")
    need(bool(vc and sdk and sdkver),"ARM64 SDK roots/version unavailable")
    vc_root=Path(vc).resolve(strict=True);sdk_root=Path(sdk).resolve(strict=True)
    lib_dirs=[Path(x.strip('"')).resolve() for x in os.environ.get("LIB","").split(os.pathsep) if x.strip('"')]
    for name in libs:
        need(any(p.name.lower()=="arm64" and (p.is_relative_to(vc_root) or p.is_relative_to(sdk_root)) and (p/name).is_file() for p in lib_dirs),"matching ARM64 SDK/CRT library unavailable: "+name)
    clang_name=shutil.which("clang.exe");need(bool(clang_name),"preinstalled Clang unavailable")
    clang=Path(clang_name).resolve(strict=True);lld=clang.with_name("lld-link.exe")
    need(lld.is_file(),"matching sibling lld-link unavailable")
    final=fresh_output(temp,"native-arm64-genome-qualified",(ROOT,),adapter)
    delivery=fresh_output(temp,DELIVERY_NAME,(ROOT,final),adapter)
    logs={}
    with tempfile.TemporaryDirectory(prefix="genome arm native ",dir=temp) as td:
        tmp=Path(td);env=fresh_env(tmp)
        env["PATH"]=str(clang.parent)+os.pathsep+env["PATH"];env["BLOOD_CC"]=str(clang)
        env["BLOOD_TOOLCHAIN"]="local";env["BLOOD_TOOLCHAIN_AUTO"]="0"
        c=logged([clang,"--version"],tmp,env,"clang-version",logs)
        l=logged([lld,"--version"],tmp,env,"lld-version",logs)
        ver=(c.stdout+c.stderr).decode("utf-8","replace");lver=(l.stdout+l.stderr).decode("utf-8","replace")
        need(re.search(r"clang version (?:1[6-9]|[2-9][0-9])\.",ver,re.I) is not None,"Clang below 16")
        tool={"clang_sha256":hashfile(clang),"lld_sha256":hashfile(lld),"clang_version":ver.strip(),
              "lld_version":lver.strip(),"msvc_version":vc_root.name,"sdk_version":sdkver,"vs_target":"arm64"}
        print("PREINSTALLED_NATIVE_TOOLS",json.dumps(tool,sort_keys=True),flush=True)
        STATUS["stage"]="exact-public-source-kit";save_status(STATUS)
        kit,pins=source_kit(tmp,env,logs)
        # Offline modeled controls, not native process evidence.
        logged([sys.executable,"-B",ROOT/GATE,"--source-kit",kit,"selftest"],tmp,env,"offline-selftest",logs)
        STATUS["stage"]="native-toolchain-preflight";save_status(STATUS)
        src=tmp/"preflight.c";src.write_bytes(b"int main(void){return 0;}\n");cbin=tmp/"preflight.exe"
        common=[clang,"--target="+TARGET,"-fuse-ld=lld","-fms-runtime-lib=dll","-Wl,/machine:ARM64","-Wl,/NODEFAULTLIB:libcmt"]
        flags=[*common,src,"-o",cbin]
        d=logged([*flags,"-###"],tmp,env,"native-c-dry-plan",logs);raw=d.stdout+d.stderr
        print("NATIVE_C_DRY_PLAN",raw[:65536].decode("utf-8","replace"),flush=True)
        plan=dry_plan(raw,clang,lld)
        need(hashfile(lld)==tool["lld_sha256"],"linker changed")
        logged(flags,tmp,env,"native-c-link",logs)
        ps=hashfile(cbin);pure(inspect(cbin),ps);ci=direct_imports(cbin)
        pe=product_env(env)
        r,out,err=run_observed(cbin,[],tmp,pe,ARM,ARM,timeout=10);cr=observed_record(r,ps,out,err)
        need(cr["rc"]==0 and not out and not err,"actual native C preflight failed")
        STATUS["stage"]="official-x64-seed";save_status(STATUS)
        archive=tmp/"blood-0.0.28-windows-x86_64.zip"
        obtain_seed(archive) # Only the exact official, pinned compiler archive; no other fetch.
        rt=tmp/"official";stage_info=stage(archive,rt,"0.0.28")
        need(native_int(stage_info["proof_files_restored"],22),"official proof mtime count differs")
        blood=rt/"bin/blood.exe"
        need(hashfile(blood)==COMPILER_SHA and inspect(blood)["machine"]==X64,"official x64 compiler seed differs")
        env["BLOOD_STD_STORE"]=str(rt/"share/blood/std-store")
        sr,so,se=run_observed(blood,["--version"],tmp,env,ARM,X64,timeout=10)
        a=sr["architecture"]
        need(sr["actual_image_matches"] is True and sr["process_executed"] is True and
             sr["image"]["sha256"]==COMPILER_SHA and native_int(a["artifact_machine"],X64) and
             native_int(a["host_machine"],ARM) and a["route"]=="windows-x64-on-arm64-compatibility" and
             native_int(sr["rc"],0) and not se and so.decode().strip()==COMPILER_BANNER,"actual x64 seed identity differs")
        STATUS["stage"]="frozen-component-check-and-link";save_status(STATUS)
        pkg=tmp/"source";pkg.mkdir()
        for name,want in SRC.items():
            b=(ROOT/"blood/byte_budget_core"/name).read_bytes();need(sha(b)==want,"source input differs");(pkg/name).write_bytes(b)
        gates=[]
        for argv,want in [(["check","--offline"],"ok: check"),(["--frozen","check","--offline"],"ok: check"),
                          (["--frozen","test","--engine","vm","--dev","--offline"],"ok listed=0 picked=3 executed=3 passed=3 failed=0 skipped=0 refused=0")]:
            label=" ".join(argv)
            g=logged([blood,*argv],pkg,env,label,logs)
            need((g.stdout+g.stderr).decode().strip()==want,"frozen compiler gate differs")
            gates.append(logs[label])
        product_root=tmp/"product";product_root.mkdir()
        dll=product_root/"byte_budget-windows-arm64.dll";header=product_root/"byte_budget.h"
        logged([blood,"--frozen","build","byte_budget.decision","--emit","cdylib","--emit-header",header,
                "--target",TARGET,"--release","--offline","-o",dll],pkg,env,"arm64-dll-build",logs,timeout=300)
        need(dll.is_file() and header.is_file(),"ARM64 product/header not built")
        dsha=hashfile(dll);hsha=hashfile(header);di=inspect(dll);native_dll_image(di,dsha)
        dll_imports=direct_imports(dll);dll_exports=exports(dll)
        STATUS["stage"]="native-caller-build";save_status(STATUS)
        caller_root=tmp/"caller";caller_root.mkdir()
        caller=caller_root/"genome-native-arm64-caller.exe"
        caller_flags=[*common,"-std=c11","-O2","-Wall","-Wextra","-Werror","-I"+str(product_root),ROOT/CALLER,"-o",caller]
        cd=logged([*caller_flags,"-###"],caller_root,env,"native-caller-dry-plan",logs)
        caller_plan=dry_plan(cd.stdout+cd.stderr,clang,lld)
        logged(caller_flags,caller_root,env,"native-caller-build",logs,timeout=180)
        csha=hashfile(caller);pure(inspect(caller),csha);caller_imports=direct_imports(caller)
        image_proof={"dll":di,"dll_direct_imports":dll_imports,"dll_exports":dll_exports,
                     "caller":inspect(caller),"caller_direct_imports":caller_imports,"delay_imports":False}
        outer={"schema":"genome-native-arm64-outer-build-v1","source_base":BASE,"source_candidate":CANDIDATE,
               "previous_x64_head":PARENT,"previous_x64_tree":PARENT_TREE,"source_kit_sha256":KIT_SHA,
               "lib_source_sha256":SRC["lib.blood"],"caller_source_sha256":HELPERS[CALLER],
               "compiler_archive_sha256":ARCHIVE_SHA,"compiler_seed_sha256":COMPILER_SHA,"compiler_banner":COMPILER_BANNER,
               "target":TARGET,"seed_route":"windows-x64-on-arm64-compatibility",
               "dll_sha256":dsha,"caller_sha256":csha,"generated_header_sha256":hsha,
               "actual_native_c_host":cr["host_machine"],"actual_native_c_machine":cr["artifact_machine"],
               "actual_native_c_process_machine":cr["process_machine"],"actual_native_c_exit":cr["rc"],
               "dll_build_exit":logs["arm64-dll-build"]["exit"],"native_caller_build_exit":logs["native-caller-build"]["exit"],
               "check_exit":gates[0]["exit"],"frozen_check_exit":gates[1]["exit"],
               "vm_tests_passed":3,"vm_tests_failed":0,"vm_tests_skipped":0,"vm_tests_refused":0,
               "restored_store_proof_mtimes":stage_info["proof_files_restored"],"proof_head":head,"proof_tree":tree,
               "clang_sha256":tool["clang_sha256"],"lld_sha256":tool["lld_sha256"],
               "native_c_preflight_receipt_sha256":sha(canonical(cr)),"actual_dry_plan_sha256":sha(raw),
               "actual_compiler_gate_log_sha256":sha(canonical(gates)),"actual_dll_build_log_sha256":sha(canonical(logs["arm64-dll-build"])),
               "actual_caller_build_log_sha256":sha(canonical(logs["native-caller-build"])),
               "header_compile_command_sha256":sha(canonical(logs["native-caller-build"]["argv"])),
               "actual_pe_import_export_receipt_sha256":sha(canonical(image_proof))}
        outer_path=tmp/"outer-provenance.json";outer_path.write_bytes(canonical(outer))
        adapter.validate_outer(outer,dsha,csha,hsha)
        def numeric_route(route,route_dll,route_header,route_root):
            proof_root=temp/("genome-arm64-proof-"+run_id+"-"+route)
            gate_env=dict(env,RUNNER_TEMP=str(temp))
            args=[sys.executable,"-B",ROOT/GATE,"--source-kit",kit,"run",
                  "--dll",route_dll,"--dll-sha",dsha,"--caller",caller,"--caller-sha",csha,
                  "--header",route_header,"--header-sha",hsha,
                  "--pe-probe",ROOT/"tools/blood/windows/pe_probe.py","--observer",ROOT/"tools/blood/windows/win_observe.py",
                  "--proof-root",proof_root,"--source-root",pkg,"--tool-root",rt,"--cache-root",tmp/"cache",
                  "--product-root",route_root,"--caller-root",caller_root,"--caller-source",ROOT/CALLER,
                  "--outer-provenance",outer_path]
            logged(args,tmp,gate_env,"actual-numeric-"+route,logs,timeout=300)
            need(set(p.name for p in proof_root.iterdir())=={"receipt.json"},"numeric stage cleanup incomplete")
            rp=proof_root/"receipt.json";raw_receipt=rp.read_bytes();receipt=json.loads(raw_receipt)
            need(receipt["observed_native_execution"] is True and receipt["actual_loaded_dll_matches"] is True and
                 receipt["actual_child_image_matches"] is True and receipt["stage_cleanup_complete"] is True and
                 native_int(receipt["actual_numeric_calls"],130901) and receipt["stage_digest"]==STAGE_SHA and
                 receipt["dll_sha256"]==dsha and receipt["caller_sha256"]==csha and
                 receipt["generated_header_sha256"]==hsha and receipt["outer_provenance_sha256"]==hashfile(outer_path),
                 "actual numeric receipt differs")
            need(receipt["native_architecture"]=={"caller_machine":ARM,"dll_machine":ARM,"host_machine":ARM,"process_machine":0},"native architecture differs")
            rp.unlink();proof_root.rmdir()
            return receipt
        STATUS["stage"]="actual-native-dll-numeric";save_status(STATUS)
        first=numeric_route("initial",dll,header,product_root)
        print("NATIVE_ARM64_NUMERIC",first["actual_numeric_calls"],first["stage_digest"],flush=True)
        pdir=tmp/"component-package";pdir.mkdir()
        shutil.copy2(dll,pdir/dll.name);shutil.copy2(header,pdir/header.name);shutil.copy2(ROOT/"LICENSE",pdir/"LICENSE")
        for name,want in NOTICES.items():
            b=(rt/name).read_bytes();need(sha(b)==want,"official notice differs")
            (pdir/("BLOOD-"+("LICENSE.txt" if name=="LICENSE" else name))).write_bytes(b)
        need(hashfile(pdir/dll.name)==dsha and hashfile(pdir/header.name)==hsha,"copied product/header changed")
        (pdir/"build-receipt.json").write_bytes(canonical({"scope":"optional native ARM64 numeric DLL only; not full app or published release",
            "source_head":head,"outer_provenance_sha256":hashfile(outer_path),"initial_receipt":first,
            "entry":"Use the generated byte_budget.h and a native ARM64 registered-thread caller; 1 fit, 2 exceeds. Process-lifetime only.",
            "runtime":"Compatible Windows ARM64 UCRT and VC++ v14 runtime if absent; no installer or native compiler claim"}))
        STATUS["stage"]="exact-extracted-native-repeat";save_status(STATUS)
        packet=tmp/PACKAGE_NAME
        entries=package(packet,pdir);packet_size=packet.stat().st_size;packet_sha=hashfile(packet)
        exact_package_bytes(packet,packet_size,packet_sha,adapter)
        ex=tmp/"extracted-package";ex.mkdir()
        with zipfile.ZipFile(packet) as z:
            need(z.testzip() is None and len(z.namelist())==len(entries) and set(z.namelist())==set(entries),"temporary package CRC/membership differs")
            for name,data in entries.items():
                need(z.read(name)==data,"temporary package member changed")
                (ex/name).write_bytes(data)
        need(hashfile(ex/dll.name)==dsha and hashfile(ex/header.name)==hsha,"extracted product/header differs")
        second=numeric_route("extracted",ex/dll.name,ex/header.name,ex)
        for key in ("stage_digest","stages","fixture_sha256","result_sha256","dll_sha256","caller_sha256","generated_header_sha256","actual_numeric_calls","native_architecture"):
            need(first[key]==second[key],"extracted native numeric result differs")
        # Worker IDs may differ naturally across independent actual executions.
        need(hashfile(dll)==dsha and hashfile(ex/dll.name)==dsha and hashfile(header)==hsha and hashfile(caller)==csha,"post-proof artifact identity differs")
        verify_tree(head)
        for name,want in SRC.items():need(hashfile(pkg/name)==want,"staged source changed")
        for name,want in pins.items():need(hashfile(ROOT/name)==want,"original public source pin changed")
        need(hashfile(blood)==COMPILER_SHA and hashfile(clang)==tool["clang_sha256"] and hashfile(lld)==tool["lld_sha256"],"tool bytes changed")
        # Retain the exact already-tested ZIP, not a later repack. Keep it
        # separate from all receipts and all transient tool/caller/fixture data.
        need(adapter.distinct(delivery,tmp),"package output overlaps transient proof inputs")
        retain_tested_package(packet,delivery,packet_size,packet_sha,adapter)
        summary={"scope":"Actual native ARM64 standalone numeric developer DLL; source-only application unchanged, no native compiler/full-app/clean-PC claim",
                 "head":head,"tree":tree,"source_base":BASE,"source_candidate":CANDIDATE,"source_kit_sha256":KIT_SHA,
                 "target":TARGET,"official_x64_seed_sha256":COMPILER_SHA,"seed_architecture":a,
                 "native_arm64_dll_qualified":True,"actual_numeric_calls_each":130901,"actual_routes":2,
                 "stage_digest":STAGE_SHA,"dll_sha256":dsha,"generated_header_sha256":hsha,"caller_sha256":csha,
                 "package_name":packet.name,"archive_sha256":packet_sha,"archive_bytes":packet_size,"package_artifact_name":ARTIFACT_NAME,
                 "package_members":{n:sha(b) for n,b in entries.items()},
                 "package_extracted_and_reexecuted":True,"package_staged_for_upload":True,"product_upload_verified_by_script":False,"production_release":False,
                 "numeric_stage_cleanup_complete":True,"biological_data_used":False}
        evidence={"toolchain":tool,"native_c_preflight":cr,"native_c_imports":ci,"native_c_dry_plan":plan,
                  "native_caller_dry_plan":caller_plan,"image_proof":image_proof,"actual_logs":logs,
                  "actual_compiler_gates":gates,"restored_store_proof_mtimes":stage_info["proof_files_restored"],
                  "proof_script_sha256":hashfile(ROOT/SCRIPT),"proof_workflow_sha256":hashfile(ROOT/WORKFLOW),
                  "outer_provenance_sha256":hashfile(outer_path)}
        final.mkdir();need(adapter.ordinary_existing(final,True)==final,"ordinary receipt output required")
        for name,obj in (("summary.json",summary),("outer-provenance.json",outer),("initial-numeric-receipt.json",first),
                         ("extracted-numeric-receipt.json",second),("build-evidence.json",evidence)):
            (final/name).write_bytes(canonical(obj))
        names={"summary.json","outer-provenance.json","initial-numeric-receipt.json","extracted-numeric-receipt.json","build-evidence.json"}
        need(set(p.name for p in final.iterdir())==names,"receipt-only output membership differs")
        # Only the exact ZIP and the separate JSON receipts persist outside
        # TemporaryDirectory. Nothing else is included in either upload.
    # Reaching this point means the outer transient package/tool/cache directory
    # exited successfully in addition to both numeric child-stage cleanups.
    need(set(p.name for p in adapter.ordinary_existing(final,True).iterdir())==names,"receipt output membership changed after cleanup")
    for name,obj in (("summary.json",summary),("outer-provenance.json",outer),("initial-numeric-receipt.json",first),
                     ("extracted-numeric-receipt.json",second),("build-evidence.json",evidence)):
        need(adapter.ordinary_existing(final/name,False).read_bytes()==canonical(obj),"receipt changed after cleanup")
    verify_retained(delivery,packet_size,packet_sha,adapter)
    print("QUALIFIED_NATIVE_ARM64_NUMERIC_DEVELOPER_KIT",json.dumps({"calls_each":130901,"actual_routes":2,
          "dll_sha256":dsha,"stage_digest":STAGE_SHA,"archive_sha256":packet_sha,"archive_bytes":packet_size,
          "package_staged_for_upload":True,"product_upload_verified_by_script":False},sort_keys=True),flush=True)
    STATUS.update(stage="complete",native_arm64_dll_qualified=True,actual_numeric_calls_each=130901,package_staged_for_upload=True,product_upload_verified_by_script=False)
    save_status(STATUS)
if __name__=="__main__":
    try:main()
    except Exception as e:
        STATUS.update(native_arm64_dll_qualified=False,error_type=type(e).__name__,error=str(e)[:2000])
        save_status(STATUS);raise

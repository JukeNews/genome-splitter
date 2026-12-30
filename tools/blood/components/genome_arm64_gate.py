"""Isolated proof-only Genome numeric DLL gate.

Offline selftest regenerates the original synthetic rows and checks sealed
oracle/schema controls. It cannot qualify a Windows DLL. 'run' requires
already-built exact native caller/DLL, independently supplied hashes, pinned
observer, actual ARM Windows host. No downloads or builds.
"""
from __future__ import annotations
import argparse, hashlib, itertools, json, os, pathlib, re, shutil, stat, struct, sys, types, zipfile
SOURCE_SHA="a5aae9b40497c59c745932591a4678e77d3e25dad2b15dc83a9dd6a71a16a2a2"
PARITY_NAME="blood/byte_budget_core/native_parity.py"
PARITY_SHA="51eeb45748b84da435d7ab7a71959b3dd2e57d4e80b241fcb519a85eaeac1530"
REF_NAME="tools/blood/components/evidence/genome-024-parity.json"
REF_SHA="f34af34a69429a17329982ab4561bc2fdf7176b498de677555c07ba8f9c18f57"
STAGE_SHA="6e634445dcddcdc559f45756f1e24db2d4f00a0d483b012ef4b742c8d4d5ea5a"
PE_SHA="d7be789fff9b3d47cc5b3a2ec03e93c7d070e69f0137e1fa888ee918247dd953"
OBSERVER_SHA="6fae5cfa6be645d4a861e4e8e0f5facfab04aa3e162d0222633b0d3d3ce28bbc"
BASE="b2bc00af2e25fbd5fd7555d89a80755b1c767212"
CANDIDATE="89501c6ec40333652986c847540e51143de2ee07"
QUALIFIED="8384b1c8f103ff3aff244f1340a1a8aef4a35d68"
QUALIFIED_TREE="615164bd8f5b412e35b96760f8972aa5287f6d1c"
LIB_SHA="b06ee81519d253814713bb360240403e2e5a37b68db1fc76bf8987042ca7ceca"
CALLER_SOURCE_SHA="beeecc17a74f041a77145490cb81f466d6c66a27bd630227059084fdc48e4766"
ARCHIVE_SHA="096ab95093b94792736121437f43f5eed7a240d14030196c126db79dd1f6aa0b"
SEED_SHA="e2a1d678905cff4d0b4b49f8431a51142958643cea372db82a0faef96617b911"
SEED_BANNER="blood 0.0.28 (#905363dd, store vintage #b6a0044a)"
TARGET="aarch64-pc-windows-msvc"
N=130901
COUNTS=(7776,3125,50000,60000,2500,2500,2500,2500)
ARM=0xAA64
DLL_NAME="byte_budget-windows-arm64.dll"
CALLER_NAME="genome-native-arm64-caller.exe"
FIXTURE_NAME="genome-fixtures.bin"
RESULT_NAME="genome-results.bin"
MODULE_NAME="loaded-module-path.txt"
ROW=struct.Struct("<5Q")
RESULT=struct.Struct("<Iii")
NONHYBRID=frozenset(("load-config-absent","load-config-older-than-CHPE-field","no-CHPE-pointer-in-declared-load-config"))

def need(ok,msg):
    if not ok: raise RuntimeError(msg)
def sha(b): return hashlib.sha256(b).hexdigest()
def file_sha(p): return sha(pathlib.Path(p).read_bytes())
def canonical(obj): return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")
def exact_int(x,v): return type(x) is int and x==v
def verified_module(raw,digest,name):
    need(sha(raw)==digest,"source SHA differs")
    mod=types.ModuleType(name)
    mod.__file__=name
    exec(compile(raw,name,"exec"),mod.__dict__)
    return mod

def load_source(kit):
    kit=pathlib.Path(kit)
    need(kit.is_file() and kit.stat().st_size==76913 and file_sha(kit)==SOURCE_SHA,"wrong exact source kit")
    with zipfile.ZipFile(kit) as z:
        names=z.namelist()
        need(len(names)==len(set(names)) and z.testzip() is None,"bad source kit archive")
        manifest=json.loads(z.read("MANIFEST.json"))
        need(manifest["source_pin"]=={"base":BASE,"candidate":CANDIDATE},"wrong source pin")
        need(manifest["compiler"]["version"]=="0.0.28","wrong compiler pin")
        parity=verified_module(z.read(PARITY_NAME),PARITY_SHA,"genome_sealed_parity")
        ref_raw=z.read(REF_NAME)
    need(sha(ref_raw)==REF_SHA,"reference receipt changed")
    ref=json.loads(ref_raw)
    need(exact_int(ref["total_cases"],N) and sha(canonical(ref["stages"]))==STAGE_SHA,"sealed stage oracle changed")
    return parity,ref["stages"]

def stages(parity):
    edges=[0,1,(1<<32)-1,1<<63,(1<<64)-1]
    return [itertools.product(range(6),repeat=5),itertools.product(edges,repeat=5),
            parity.random_cases(621,50000),parity.boundary_cases(350,60000),
            *(parity.boundary_cases(4000+i,2500) for i in range(4))]
def fixture_rows(parity):
    groups=[list(g) for g in stages(parity)]
    need(tuple(map(len,groups))==COUNTS and sum(COUNTS)==N,"wrong fixture shape")
    for group in groups:
        for row in group:
            need(len(row)==5 and all(type(x) is int and 0<=x<1<<64 for x in row),"wrong synthetic row")
    return groups

def compute(parity,groups,raw):
    need(len(raw)==RESULT.size*N,"wrong actual result length")
    offset=0;out=[]
    for group in groups:
        digest=hashlib.sha256();counts={1:0,2:0}
        for row in group:
            decision,trap,flag=RESULT.unpack_from(raw,offset);offset+=RESULT.size
            want=parity.oracle(row)
            need(decision==want and trap==0 and flag==0,"actual numeric response/trap differs")
            counts[decision]+=1
            digest.update((",".join(str(i) for i in row)+":"+str(decision)+"\n").encode("ascii"))
        out.append({"cases":len(group),"fits":counts[1],"exceeds":counts[2],"stream_sha256":digest.hexdigest(),"traps":0})
    need(offset==len(raw),"trailing native response")
    return dict(zip(("small_exhaustive","full_width_edges","uniform_64bit","exact_and_neighbor_boundaries"),
                   out[:4]),parallel_threads=out[4:])

def validate_threads(meta):
    need(set(meta)=={"host_machine","process_machine","main_thread_id","parallel_registered_before_start","export_owners_verified","groups"},"wrong native metadata schema")
    need(exact_int(meta["host_machine"],ARM) and exact_int(meta["process_machine"],0),"non-native caller")
    need(exact_int(meta["parallel_registered_before_start"],4) and exact_int(meta["export_owners_verified"],6),"missing registered-worker/export evidence")
    main=meta["main_thread_id"]
    need(type(main) is int and 0<main<=0xffffffff,"bad main thread id")
    groups=meta["groups"];need(type(groups) is list and len(groups)==8,"wrong group count")
    worker_ids=[]
    for i,g in enumerate(groups):
        need(set(g)=={"index","thread_id","cases","entered","left","enter_rc"},"wrong group schema")
        need(all(exact_int(g[k],v) for k,v in (("index",i),("cases",COUNTS[i]),("entered",1),("left",1),("enter_rc",0))),"bad registered group count/lifetime")
        tid=g["thread_id"];need(type(tid) is int and 0<tid<=0xffffffff,"bad native thread id")
        if i<4: need(tid==main,"wrong serial caller")
        else: worker_ids.append(tid)
    need(len(set(worker_ids))==4 and main not in worker_ids,"not four distinct simultaneously registered workers")

def require_arm_image(im,digest,dll):
    need(exact_int(im["machine"],ARM) and im["dll"] is dll and im["format"]=="PE32+" and im["sha256"]==digest,"wrong native image/role/hash")
    need(im["hybrid_evidence"] in NONHYBRID and im["dynamic_reloc_table_present"] is False,"hybrid/unqualified native image")
def load_observer(pe_path,observer_path):
    pe=verified_module(pathlib.Path(pe_path).read_bytes(),PE_SHA,"pe_probe")
    old=sys.modules.get("pe_probe")
    try:
        sys.modules["pe_probe"]=pe
        obs=verified_module(pathlib.Path(observer_path).read_bytes(),OBSERVER_SHA,"win_observe")
    finally:
        if old is None: sys.modules.pop("pe_probe",None)
        else: sys.modules["pe_probe"]=old
    return pe,obs
def check_actual_child(o,digest):
    require_arm_image(o["image"],digest,False)
    a=o["architecture"]
    need(o["actual_image_matches"] is True and o["process_executed"] is True and exact_int(o["rc"],0),"native caller not observed successful")
    need(exact_int(a["host_machine"],ARM) and exact_int(a["artifact_machine"],ARM) and exact_int(a["reported_process_machine"],0),"native caller architecture mismatch")
    need(a["route"]=="windows-arm64-abi-observation-held" and a["native_arm64_qualified"] is False and a["execution_verified"] is False,"unexpected unsupported architecture preclassification")
def load_meta(raw):
    def unique(pairs):
        out={}
        for k,v in pairs:
            need(k not in out,"duplicate metadata key");out[k]=v
        return out
    obj=json.loads(raw,object_pairs_hook=unique)
    need(type(obj) is dict,"metadata object")
    return obj
def distinct(a,b):
    return not a.is_relative_to(b) and not b.is_relative_to(a)

def check_layout(root,runner,protected):
    # Pure lexical policy; real Windows path attributes are checked separately.
    need(root.is_absolute() and runner.is_absolute() and ".." not in root.parts,"absolute proof root")
    need(root.parent==runner and root.name.startswith("genome-arm64-proof-") and len(root.name)>len("genome-arm64-proof-"),"proof root must be a distinct direct runner-temp child")
    need(all(distinct(root,p) for p in protected),"proof root overlaps source/tool/cache/input")

def ordinary_existing(path,directory):
    p=pathlib.Path(path)
    need(p.is_absolute() and ".." not in p.parts,"absolute ordinary path required")
    # Reject reparse points before resolving; no ancestor alias can be hidden.
    for q in [*reversed(p.parents),p]:
        info=q.lstat()
        need(not stat.S_ISLNK(info.st_mode) and not (getattr(info,"st_file_attributes",0)&0x400),"reparse/linked proof path")
    info=p.lstat()
    need(stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode),"wrong ordinary path role")
    return p.resolve(strict=True)

def minimal_native_env(stage):
    windir=ordinary_existing(pathlib.Path(os.environ["SystemRoot"]),True)
    system32=ordinary_existing(windir/"System32",True)
    return {"SystemRoot":str(windir),"WINDIR":str(windir),"SystemDrive":windir.drive,
            "PATH":str(system32)+os.pathsep+str(windir),"PATHEXT":".EXE",
            "TEMP":str(stage),"TMP":str(stage)}

def cleanup_stage(stage):
    expected={DLL_NAME,CALLER_NAME,FIXTURE_NAME,RESULT_NAME,MODULE_NAME}
    found={p.name:p for p in stage.iterdir()}
    need(set(found)==expected,"unexpected proof-stage member, cleanup held")
    for path in found.values(): ordinary_existing(path,False)
    for path in found.values(): path.unlink()
    stage.rmdir()

def validate_outer(o,dll_sha,caller_sha,header_sha):
    # Necessary schema/pin binding only. Outer supervisor must separately
    # generate this from actual command receipts and verify their provenance;
    # this metadata cannot by itself establish compilation or source identity.
    expected={"schema":"genome-native-arm64-outer-build-v1","source_base":BASE,
      "source_candidate":CANDIDATE,"previous_x64_head":QUALIFIED,"previous_x64_tree":QUALIFIED_TREE,
      "source_kit_sha256":SOURCE_SHA,"lib_source_sha256":LIB_SHA,
      "caller_source_sha256":CALLER_SOURCE_SHA,"compiler_archive_sha256":ARCHIVE_SHA,
      "compiler_seed_sha256":SEED_SHA,"compiler_banner":SEED_BANNER,"target":TARGET,
      "seed_route":"windows-x64-on-arm64-compatibility","dll_sha256":dll_sha,
      "caller_sha256":caller_sha,"generated_header_sha256":header_sha}
    ints={"actual_native_c_host":ARM,"actual_native_c_machine":ARM,"actual_native_c_process_machine":0,
          "actual_native_c_exit":0,"dll_build_exit":0,"native_caller_build_exit":0,
          "check_exit":0,"frozen_check_exit":0,"vm_tests_passed":3,"vm_tests_failed":0,
          "vm_tests_skipped":0,"vm_tests_refused":0,"restored_store_proof_mtimes":22}
    hashes=("proof_head","proof_tree","clang_sha256","lld_sha256","native_c_preflight_receipt_sha256",
            "actual_dry_plan_sha256","actual_compiler_gate_log_sha256","actual_dll_build_log_sha256",
            "actual_caller_build_log_sha256","header_compile_command_sha256","actual_pe_import_export_receipt_sha256")
    need(set(o)==set(expected)|set(ints)|set(hashes),"outer provenance schema")
    need(all(o[k]==v and type(o[k]) is str for k,v in expected.items()),"outer source/compiler/target/artifact binding differs")
    need(all(exact_int(o[k],v) for k,v in ints.items()),"outer actual compiler/preflight gate differs")
    for k in hashes:
        n=40 if k in ("proof_head","proof_tree") else 64
        need(type(o[k]) is str and re.fullmatch("[0-9a-f]{"+str(n)+"}",o[k]) is not None,"outer proof digest absent")
    need(o["proof_head"]!=QUALIFIED,"separate proof head required")

def run(args):
    need(sys.platform=="win32","actual Windows host required; selftest is not qualification")
    kit=ordinary_existing(args.source_kit,False)
    pe_path=ordinary_existing(args.pe_probe,False)
    observer_path=ordinary_existing(args.observer,False)
    parity,reference=load_source(kit)
    pe,obs=load_observer(pe_path,observer_path)
    # Controller may be x64 emulated, but actual child/candidate must be native.
    c=pe.query_process()
    need(exact_int(c["host_machine"],ARM),"actual ARM host required")
    runner=ordinary_existing(pathlib.Path(os.environ["RUNNER_TEMP"]),True)
    root=pathlib.Path(args.proof_root)
    source,tool,cache,product_root,caller_root=[ordinary_existing(getattr(args,k),True) for k in
        ("source_root","tool_root","cache_root","product_root","caller_root")]
    protected=[source,tool,cache,product_root,caller_root]
    for i,base in enumerate((source,tool,cache)):
        need(all(distinct(base,other) for other in (source,tool,cache)[i+1:]),"source/tool/cache must be separate")
        need(all(distinct(base,other) for other in (product_root,caller_root)),"proof input overlaps source/tool/cache")
    check_layout(root,runner,protected)
    need(not root.exists() and not root.is_symlink(),"fresh runner-temp proof root required")
    dll=ordinary_existing(args.dll,False)
    caller=ordinary_existing(args.caller,False)
    header=ordinary_existing(args.header,False)
    need(dll.is_relative_to(product_root) and header.is_relative_to(product_root) and caller.is_relative_to(caller_root),"input roots differ")
    for path in (args.source_kit,args.pe_probe,args.observer,args.caller_source,args.outer_provenance):
        need(distinct(root,ordinary_existing(path,False)),"proof root overlaps pinned input")
    p=root/"stage";receipt=root/"receipt.json"
    need(file_sha(args.caller_source)==CALLER_SOURCE_SHA,"caller proof source changed")
    outer_path=ordinary_existing(args.outer_provenance,False)
    need(0<outer_path.stat().st_size<=65536,"bounded outer provenance required")
    outer_raw=outer_path.read_bytes()
    outer=load_meta(outer_raw)
    validate_outer(outer,args.dll_sha,args.caller_sha,args.header_sha)
    need(all(0<x.stat().st_size<=16*1024*1024 for x in (dll,caller)) and 0<header.stat().st_size<=65536,"bounded standalone product/caller/header required")
    require_arm_image(pe.inspect(dll),args.dll_sha,True)
    require_arm_image(pe.inspect(caller),args.caller_sha,False)
    need(file_sha(header)==args.header_sha,"actual generated header digest differs")
    groups=fixture_rows(parity)
    fixture=b"".join(ROW.pack(*row) for g in groups for row in g)
    need(len(fixture)==ROW.size*N,"fixture bytes")
    root.mkdir();ordinary_existing(root,True);p.mkdir();ordinary_existing(p,True)
    target=p/DLL_NAME;exe=p/CALLER_NAME
    shutil.copyfile(dll,target);shutil.copyfile(caller,exe)
    need(file_sha(target)==args.dll_sha and file_sha(exe)==args.caller_sha,"staged image hash differs")
    (p/FIXTURE_NAME).write_bytes(fixture)
    env=minimal_native_env(p)
    o,stdout,stderr=obs.run_observed(exe,[],p,env,ARM,ARM,timeout=240)
    check_actual_child(o,args.caller_sha)
    need(not stderr and len(stdout)<=16384,"unexpected caller diagnostics")
    meta=load_meta(stdout);validate_threads(meta)
    m=ordinary_existing(p/MODULE_NAME,False)
    need(0<m.stat().st_size<=98304,"bounded observed module path")
    loaded=m.read_bytes()
    need(b"\x00" not in loaded,"invalid observed module path")
    module=ordinary_existing(pathlib.Path(loaded.decode("utf-8",errors="strict")),False)
    need(module.samefile(target),"actual loaded module is not the staged DLL")
    require_arm_image(pe.inspect(module),args.dll_sha,True)
    res=ordinary_existing(p/RESULT_NAME,False)
    need(res.stat().st_size==RESULT.size*N,"wrong bounded result size")
    raw=res.read_bytes()
    result=compute(parity,groups,raw)
    need(result==reference and sha(canonical(result))==STAGE_SHA,"actual stage oracle differs")
    need(file_sha(dll)==args.dll_sha and file_sha(target)==args.dll_sha and
         file_sha(caller)==args.caller_sha and file_sha(exe)==args.caller_sha and
         file_sha(header)==args.header_sha and file_sha(p/FIXTURE_NAME)==sha(fixture),"image/header/fixture changed")
    document={"scope":"actual ARM64 standalone numeric DLL and native C caller only; actual source/build/header compilation provenance mandatory separately",
              "source_base":BASE,"source_candidate":CANDIDATE,"previous_x64_head":QUALIFIED,
              "dll_sha256":args.dll_sha,"caller_sha256":args.caller_sha,"generated_header_sha256":args.header_sha,
              "fixture_sha256":sha(fixture),"result_sha256":sha(raw),"stage_digest":STAGE_SHA,
              "stages":result,"actual_numeric_calls":N,
              "native_architecture":{"caller_machine":ARM,"dll_machine":ARM,"host_machine":ARM,"process_machine":0},
              "actual_child_image_matches":True,"actual_loaded_dll_matches":True,"observed_native_execution":True,
              "thread_evidence":meta,"observer_sha256":OBSERVER_SHA,"pe_probe_sha256":PE_SHA,
              "process_lifetime_only":True,"raw_biological_data_used":False,"full_app":False,
              "compiler_native_qualified":False,"production_release":False}
    need(file_sha(args.caller_source)==CALLER_SOURCE_SHA and file_sha(args.outer_provenance)==sha(outer_raw),"outer proof provenance changed")
    document["outer_provenance_sha256"]=sha(outer_raw)
    document["outer_proof_head"]=outer["proof_head"]
    document["outer_proof_tree"]=outer["proof_tree"]
    document["caller_source_sha256"]=CALLER_SOURCE_SHA
    cleanup_stage(p)
    need(not p.exists() and not list(root.iterdir()),"proof stage cleanup incomplete")
    document["stage_cleanup_complete"]=True
    with receipt.open("x",encoding="utf-8") as f: json.dump(document,f,indent=2,sort_keys=True);f.write("\n")
    print("PASS actual native ARM64 numeric ABI",N,STAGE_SHA,flush=True)

def selftest(args):
    parity,reference=load_source(args.source_kit)
    groups=fixture_rows(parity)
    # Deliberate modeled expected bytes: NOT a native result or receipt.
    modeled=b"".join(RESULT.pack(parity.oracle(row),0,0) for g in groups for row in g)
    need(compute(parity,groups,modeled)==reference,"sealed numeric fixture mismatch")
    fixture=b"".join(ROW.pack(*row) for g in groups for row in g)
    rejected=0
    def reject(fn,*a):
        nonlocal rejected
        try: fn(*a)
        except RuntimeError: rejected+=1
        else: raise RuntimeError("modeled negative accepted")
    for bad in (modeled[:-1],modeled+b"x",
                RESULT.pack(0,0,0)+modeled[RESULT.size:],
                RESULT.pack(parity.oracle(groups[0][0]),1,0)+modeled[RESULT.size:],
                RESULT.pack(parity.oracle(groups[0][0]),0,1)+modeled[RESULT.size:]):
        reject(compute,parity,groups,bad)
    meta={"host_machine":ARM,"process_machine":0,"main_thread_id":1,"parallel_registered_before_start":4,
          "export_owners_verified":6,"groups":[{"index":i,"thread_id":1 if i<4 else i+1,"cases":n,
          "entered":1,"left":1,"enter_rc":0} for i,n in enumerate(COUNTS)]}
    validate_threads(meta)
    from copy import deepcopy
    for key,value in (("host_machine",0x8664),("process_machine",False),("parallel_registered_before_start",3),("export_owners_verified",5)):
        bad=deepcopy(meta);bad[key]=value;reject(validate_threads,bad)
    for idx,k,v in ((4,"thread_id",1),(5,"thread_id",5),(7,"cases",True),(6,"entered",False),(0,"left",0),(2,"enter_rc",True)):
        bad=deepcopy(meta);bad["groups"][idx][k]=v;reject(validate_threads,bad)
    im={"machine":ARM,"dll":True,"format":"PE32+","sha256":"a"*64,"hybrid_evidence":"load-config-absent","dynamic_reloc_table_present":False}
    require_arm_image(im,"a"*64,True)
    for key,value in (("machine",0x8664),("machine",0xA641),("machine",0xA64E),("dll",False),("format","PE32"),("sha256","b"*64),("hybrid_evidence","CHPE-metadata-present"),("dynamic_reloc_table_present",True)):
        bad=dict(im);bad[key]=value;reject(require_arm_image,bad,"a"*64,True)
    child={"image":dict(im,dll=False),"architecture":{"artifact_machine":ARM,"host_machine":ARM,
           "reported_process_machine":0,"route":"windows-arm64-abi-observation-held",
           "native_arm64_qualified":False,"execution_verified":False},
           "actual_image_matches":True,"process_executed":True,"rc":0}
    check_actual_child(child,"a"*64)
    for key,value in (("actual_image_matches",False),("process_executed",False),("rc",False)):
        bad=deepcopy(child);bad[key]=value;reject(check_actual_child,bad,"a"*64)
    for key,value in (("reported_process_machine",0x8664),("native_arm64_qualified",True),("execution_verified",True),
                      ("host_machine",0x8664),("artifact_machine",0x8664)):
        bad=deepcopy(child);bad["architecture"][key]=value;reject(check_actual_child,bad,"a"*64)
    reject(load_meta,b'{"host_machine":43620,"host_machine":34404}')
    W=pathlib.PureWindowsPath
    rr=W("D:/runner-temp");ok=rr/"genome-arm64-proof-1"
    roots=[W("D:/checkout"),rr/"tool",rr/"cache",rr/"product",rr/"caller"]
    check_layout(ok,rr,roots)
    for bad in (W("D:/other/genome-arm64-proof-1"),rr/"ordinary",rr/"genome-arm64-proof-",rr/"nested"/"genome-arm64-proof-1"):
        reject(check_layout,bad,rr,roots)
    reject(check_layout,ok,rr,roots+[ok/"source"])
    # Entirely modeled schema controls: no actual compiler/proof receipt generated.
    outer={"schema":"genome-native-arm64-outer-build-v1","source_base":BASE,"source_candidate":CANDIDATE,
           "previous_x64_head":QUALIFIED,"previous_x64_tree":QUALIFIED_TREE,"source_kit_sha256":SOURCE_SHA,
           "lib_source_sha256":LIB_SHA,"caller_source_sha256":CALLER_SOURCE_SHA,"compiler_archive_sha256":ARCHIVE_SHA,
           "compiler_seed_sha256":SEED_SHA,"compiler_banner":SEED_BANNER,"target":TARGET,
           "seed_route":"windows-x64-on-arm64-compatibility","dll_sha256":"a"*64,"caller_sha256":"b"*64,
           "generated_header_sha256":"c"*64,"actual_native_c_host":ARM,"actual_native_c_machine":ARM,
           "actual_native_c_process_machine":0,"actual_native_c_exit":0,"dll_build_exit":0,
           "native_caller_build_exit":0,"check_exit":0,"frozen_check_exit":0,"vm_tests_passed":3,
           "vm_tests_failed":0,"vm_tests_skipped":0,"vm_tests_refused":0,"restored_store_proof_mtimes":22,
           "proof_head":"a"*40,"proof_tree":"b"*40}
    for k in ("clang_sha256","lld_sha256","native_c_preflight_receipt_sha256","actual_dry_plan_sha256",
              "actual_compiler_gate_log_sha256","actual_dll_build_log_sha256","actual_caller_build_log_sha256",
              "header_compile_command_sha256","actual_pe_import_export_receipt_sha256"): outer[k]="d"*64
    validate_outer(outer,"a"*64,"b"*64,"c"*64)
    for key,value in (("proof_head",QUALIFIED),("source_candidate",BASE),("target","x86_64-pc-windows-msvc"),
                      ("actual_native_c_machine",0x8664),("dll_build_exit",False),("vm_tests_passed",2),
                      ("caller_source_sha256","f"*64),("generated_header_sha256","e"*64),("actual_dll_build_log_sha256","")):
        bad=dict(outer);bad[key]=value;reject(validate_outer,bad,"a"*64,"b"*64,"c"*64)
    print(json.dumps({"scope":"OFFLINE modeled/schema checks only; no native build, DLL load, CI or actual execution",
          "fixture_rows":N,"fixture_bytes":len(fixture),"fixture_sha256":sha(fixture),"sealed_stage_digest":STAGE_SHA,
          "modeled_output_bytes":len(modeled),"modeled_rejections":rejected,"native_arm64_qualified":False},sort_keys=True))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source-kit",type=pathlib.Path,required=True)
    sub=p.add_subparsers(dest="mode",required=True)
    sub.add_parser("selftest")
    a=sub.add_parser("run")
    for opt in ("dll","caller","header","pe-probe","observer","proof-root","source-root","tool-root","cache-root","product-root","caller-root","caller-source","outer-provenance"): a.add_argument("--"+opt,type=pathlib.Path,required=True)
    for opt in ("dll-sha","caller-sha","header-sha"): a.add_argument("--"+opt,required=True)
    args=p.parse_args()
    if args.mode=="selftest": selftest(args)
    else: run(args)
if __name__=="__main__": main()

#!/usr/bin/env python3
"""Actual extracted native Mac ARM64 product / CLI / loopback GUI proof; no user data."""
import gzip,hashlib,http.client,io,json,os,platform,re,shutil,socket,struct,subprocess,sys,tarfile,time,urllib.parse
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
PINS={
 "Cargo.toml":"c672bac5b5fa77529fe4fb652ccd9ceee993c90d01c96cc1d71aed8b0a6fde77",
 "Cargo.lock":"a6a622b7eb717e0adc33f084388704c380a360bf538c0dce1c6790962ab9eba3",
 "README.md":"1c59f67f706bac47e7fd97ef0a5e8a9b50b5b00d9fcd651f8e80aee079d7ab1c",
 "LICENSE":"78fefd8c43863fbf2f9e37f40c163fe71b9c03beea7d7868e9b54700f6e1a3e4",
 "update_check.py":"fafbd9b6a185645697d03c485eeed83a1991a4cf0edf69d785a256ea70dc2fe8",
 "fixtures/synthetic_raw.txt":"32a9deb9480d2f32663aacdd37e14ea196500b047a0f685ede74efd7a9c15395",
 "gui/index.html":"4d269dbfc2dcfe795b1c929190223313fef4dd1482dbd5e2e91d0cb5fe057d8d",
 "src/update.rs":"93d75f1414c1b128ee47a9df9630c771a003d2af54e960c400d6907e91ebeb51",
 "src/update_macos.rs":"b26afe912c85a41223946019169e98a62fd3b1bd94cccf0b5daa18b71105e1ad",
 "src/gui.rs":"a7d2969422f8fa676a8fd5c5c47164d8e0440a234fa8745ab592178be80437ec",
 "src/chunk.rs":"a3382c982a34954e15a04be5add029cc8664eb01651c42e0dcca7cdf033fccbb"}
expected_rows=["rs100\t1\t10\tAA","rs150\t1\t15\tGA","rs200\t2\t20\tCT","rs400\t23\t40\tTT","rs300\t26\t30\t00"]
names=["chr01_p01.txt","chr02_p01.txt","chr23_X_p01.txt","chr26_MT_p01.txt"]
def need(ok,msg):
 if not ok:raise RuntimeError(msg)
def sha(p):
 with Path(p).open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def check_source():
 for n,h in PINS.items():
  p=ROOT/n;need(p.is_file() and not p.is_symlink() and sha(p)==h,"input pin: "+n)
def arm(p):
 with p.open("rb") as f:b=f.read(32)
 need(len(b)==32 and b[:4]==bytes.fromhex("cffaedfe") and struct.unpack_from("<I",b,4)[0]==0x0100000c and struct.unpack_from("<I",b,12)[0]==2,"not thin ARM64 Mach-O executable")
 r=subprocess.run(["/usr/bin/lipo","-archs",p],capture_output=True,text=True)
 need(r.returncode==0 and r.stdout.strip()=="arm64","not thin ARM64")
def package(exe,work):
 root="genome-splitter-macos-arm64"; archive=work/(root+".tar.gz")
 inputs={"genome-splitter":exe,"README.md":ROOT/"README.md","LICENSE":ROOT/"LICENSE","update_check.py":ROOT/"update_check.py"}
 with archive.open("xb") as raw,gzip.GzipFile(filename="",mode="wb",fileobj=raw,mtime=0) as gz,tarfile.open(mode="w",fileobj=gz) as tf:
  d=tarfile.TarInfo(root);d.type=tarfile.DIRTYPE;d.mode=0o755;tf.addfile(d)
  for n,p in sorted(inputs.items()):
   need(p.is_file() and not p.is_symlink() and p.stat().st_size<=64*1024*1024,"package source")
   i=tarfile.TarInfo(root+"/"+n);i.size=p.stat().st_size;i.mode=0o755 if n=="genome-splitter" else 0o644
   with p.open("rb") as f:tf.addfile(i,f)
 extracted=work/"recovered package with spaces";extracted.mkdir()
 with tarfile.open(archive) as tf:
  rows=tf.getmembers();wanted={root}|{root+"/"+n for n in inputs}
  need(len(rows)==len(wanted) and {m.name for m in rows}==wanted,"archive membership")
  for m in rows:
   if m.name==root:need(m.isdir(),"archive directory")
   else:
    n=m.name.split("/")[-1];p=inputs[n];need(m.isfile() and m.size==p.stat().st_size and m.mode==(0o755 if n=="genome-splitter" else 0o644),"archive member metadata")
    q=extracted/n
    with tf.extractfile(m) as s,q.open("xb") as f:shutil.copyfileobj(s,f)
    os.chmod(q,m.mode);need(sha(q)==sha(p),"archive member hash")
 need(os.access(extracted/"genome-splitter",os.X_OK),"lost executable mode")
 return archive,extracted
def tree(d):
 out={}
 for p in sorted(d.iterdir()):
  need(p.is_file() and not p.is_symlink(),"unexpected output item")
  out[p.name]=sha(p)
 return out
def cli(exe,args,env,cwd,ok=True):
 r=subprocess.run([str(exe),*map(str,args)],env=env,cwd=cwd,stdin=subprocess.DEVNULL,capture_output=True,timeout=30)
 need((r.returncode==0)==ok,"CLI exit mismatch "+str(args[0]))
 return r
def verify_output(d,summary,ceiling,extracts):
 manifest=json.loads((d/"genome_manifest.json").read_text());chunks=manifest["chunks"]
 need(type(summary["total_rows"]) is int and summary["total_rows"]==5 and summary["chunk_count"]==len(chunks) and manifest["total_rows"]==5 and manifest["schema_version"]==1 and manifest["raw_digest"]==summary["raw_digest"],"summary/manifest census")
 known={
  "chr02_p01.txt":(112,"cc3e2057afb7acf81750ac9b3c0170e6737196737a4270361134aaa37851353b"),
  "chr23_X_p01.txt":(115,"311121064828337610492f8d738716073db5e9c7030f080778ddd1e5a6e70a94"),
  "chr26_MT_p01.txt":(117,"223a52f55e714f9231dc63e7f9ab6d5568bc42f90e777045412032bf6e2fc811")}
 if ceiling==120:
  known["chr01_p01.txt"]=(112,"2bda79838e5bd2217790a27593fdbece3c66a05f05d7c5a84cdf24080b1ec6ed")
  known["chr01_p02.txt"]=(112,"c37749c235713f768c8accc926dd26f1c7642ec91266003aaab923fbcd5c4084")
 else:
  need(ceiling==358400,"fixture budget")
  known["chr01_p01.txt"]=(126,"fc40c7707c641d3634f6475d2ddb989f03402012a7e8ebe4aa4b53f5baa8e036")
 need(len(chunks)==len(known) and {c["filename"] for c in chunks}==set(known) and summary["max_chunk_bytes"]==manifest["max_chunk_bytes"]==max(x[0] for x in known.values()),"independent chunk census")
 got=[]
 for c in chunks:
  n=c["filename"];need(re.fullmatch(r"chr(?:0[12]|23_X|26_MT)_p[0-9]+\.txt",n) is not None,"fixture chunk name")
  p=d/n;lines=p.read_text().splitlines();need((p.stat().st_size,sha(p))==known[n],"exact independent chunk bytes")
  need(lines[1]=="rsid\tchr\tpos\tgt" and c["snp_count"]==len(lines)-2 and c["size_bytes"]==p.stat().st_size<=ceiling and re.fullmatch(r"[0-9a-f]{64}",c["digest"]) is not None,"chunk metadata")
  got.extend(lines[2:])
 need(got==expected_rows,"independent canonical row oracle")
 panel={"beyond_health_traits_extract.txt","extended_clinical_pgx_extract.txt"}
 need(set(tree(d))=={c["filename"] for c in chunks}|{"INDEX_genome_chunks.md","genome_manifest.json","genome_summary_stats.md"}|(panel if extracts else set()),"output file census")
 return manifest
def main():
 need(platform.system()=="Darwin" and platform.machine()=="arm64" and os.environ.get("RUNNER_ARCH")=="ARM64","native Mac ARM64 host")
 t=subprocess.run(["/usr/sbin/sysctl","-in","sysctl.proc_translated"],capture_output=True,text=True);need(t.returncode==0 and t.stdout.strip() in ("","0"),"Rosetta/unknown")
 exe,work=map(Path,sys.argv[1:3]);exe=exe.resolve(strict=True);need(work.is_absolute() and work.is_dir(),"fresh work")
 check_source();arm(exe);digest=sha(exe);archive,stage=package(exe,work);app=stage/"genome-splitter";arm(app);need(sha(app)==digest,"extracted identity")
 for n in ("home","tmp","input sources"):(work/n).mkdir()
 env={"PATH":"/usr/bin:/bin:/usr/sbin","HOME":str(work/"home"),"TMPDIR":str(work/"tmp"),"LC_ALL":"C"}
 fixture=work/"input sources"/"synthetic_raw.txt";shutil.copyfile(ROOT/"fixtures/synthetic_raw.txt",fixture)
 need(cli(app,["--version"],env,stage).stdout.strip()==b"genome-splitter 0.2.0","version")
 a,b=work/"cli first",work/"cli repeat"
 sa=json.loads(cli(app,["run",fixture,a,"--json"],env,stage).stdout)
 sb=json.loads(cli(app,["run",fixture,b,"--json"],env,stage).stdout)
 ma=verify_output(a,sa,358400,True);verify_output(b,sb,358400,True)
 need([c["filename"] for c in ma["chunks"]]==names and sa==sb and tree(a)==tree(b),"determinism")
 need(b"VALIDATION PASS" in cli(app,["validate",fixture,a],env,stage).stdout,"CLI validation")
 before=tree(a);cli(app,["run",fixture,a,"--json"],env,stage,False);need(tree(a)==before,"nonempty output preservation")
 small=work/"small";ss=json.loads(cli(app,["run",fixture,small,"--max-bytes","120","--no-extract","--json"],env,stage).stdout)
 verify_output(small,ss,120,False);need(ss["chunk_count"]==5 and ss["extraction"] is None,"small no-extract split")
 need(b"VALIDATION PASS" in cli(app,["validate",fixture,small,"--max-bytes","120"],env,stage).stdout,"small validation")
 bad=work/"input sources"/"bad.txt";bad.write_bytes(b"rsid\tchromosome\tposition\tallele1\tallele2\nrs1\t99\t1\tA\tA\n");badout=work/"bad output";cli(app,["run",bad,badout,"--json"],env,stage,False);need(not badout.exists(),"bad input output drift")
 altered=work/"tampered synthetic";shutil.copytree(a,altered);p=altered/names[0];text=p.read_text();need("rs100\t1\t10\tAA" in text,"expected synthetic row");p.write_text(text.replace("rs100\t1\t10\tAA","rs100\t1\t10\tAC",1));cli(app,["validate",fixture,altered],env,stage,False)
 with socket.socket() as s:s.bind(("127.0.0.1",0));port=s.getsockname()[1]
 log=work/"gui.log";origin=f"http://127.0.0.1:{port}"
 with log.open("xb") as f:
  proc=subprocess.Popen([str(app),"gui","--port",str(port),"--no-open"],cwd=stage,env=env,stdin=subprocess.DEVNULL,stdout=f,stderr=f)
  try:
   for _ in range(100):
    need(proc.poll() is None,"GUI process exited")
    if ("GENOME SPLITTER GUI listening at "+origin).encode() in log.read_bytes():break
    time.sleep(.1)
   else:raise RuntimeError("GUI readiness timeout")
   def req(method,path,data=None):
    conn=http.client.HTTPConnection("127.0.0.1",port,timeout=10)
    try:
     headers={"Content-Type":"application/json","Origin":origin} if data is not None else {}
     conn.request(method,path,None if data is None else json.dumps(data).encode(),headers)
     r=conn.getresponse();raw=r.read(1024*1024+1);need(r.status==200 and len(raw)<=1024*1024 and r.getheader("Cache-Control")=="no-store","GUI response contract")
     return raw,r.getheader("Content-Type")
    finally:conn.close()
   html,typ=req("GET","/");need(typ.startswith("text/html") and hashlib.sha256(html).hexdigest()==PINS["gui/index.html"],"embedded GUI identity")
   defaults=json.loads(req("GET","/api/defaults")[0]);need(defaults["version"]=="0.2.0" and defaults["has_demo_fixture"] is False and defaults["default_input"]=="AncestryDNA_raw.txt" and defaults["default_max_bytes"]==358400,"packaged GUI defaults")
   gui=work/"gui synthetic";payload={"input":str(fixture),"output":str(gui),"max_bytes":358400,"write_extracts":True}
   result=json.loads(req("POST","/api/run",payload)[0]);need(result["ok"] is True and Path(result["output_dir"]).resolve()==gui.resolve() and result["summary"]==sa and result["manifest"]==ma and result["summary_md"]==(gui/"genome_summary_stats.md").read_text() and tree(gui)==before,"GUI/CLI artifact parity")
   preview=json.loads(req("GET","/api/chunk?"+urllib.parse.urlencode({"dir":str(gui),"file":names[0]}))[0]);p=gui/names[0];need(preview["filename"]==names[0] and preview["size_bytes"]==p.stat().st_size and preview["truncated"] is False and preview["preview"]==p.read_text(),"legitimate GUI chunk preview")
   valid=json.loads(req("POST","/api/validate",{"input":str(fixture),"output":str(gui),"max_bytes":358400})[0]);need(valid["ok"] is True,"GUI validation")
  finally:
   proc.terminate()
   try:proc.wait(timeout=5)
   except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=5)
 need(proc.poll() is not None and sha(app)==digest and sha(fixture)==PINS["fixtures/synthetic_raw.txt"],"cleanup/extracted binary or fixture drift")
 check_source()
 print(json.dumps({"scope":"native macOS ARM64 Rust product package dry-run; synthetic CLI + embedded HTML + localhost backend only","version":"0.2.0","host":platform.machine(),"archive_sha256":sha(archive),"archive_bytes":archive.stat().st_size,"exe_sha256":digest,"package_members":4,"rows":5,"chunks":4,"small_chunks":ss["chunk_count"],"deterministic":True,"cli_validate":True,"content_tamper_rejected":True,"nonempty_preserved":True,"gui_html_sha256":PINS["gui/index.html"],"gui_api_parity":True,"gui_process_stopped":True,"visual_browser_verified":False,"mac_updater_candidate_present_by_source":True,"mac_updater_network_install_verified":False,"mac_gui_apply_disabled_by_source":True,"checked_budget_arithmetic_source_sha256":PINS["src/chunk.rs"],"persisted_manifest_digest_verification_not_implemented_by_current_validate":True,"release":False},sort_keys=True))
if __name__=="__main__":main()

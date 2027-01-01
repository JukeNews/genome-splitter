#!/usr/bin/env python3
"""Non-release, synthetic-only review packages for the exact strict candidate."""
import ctypes,gzip,hashlib,http.client,io,json,os,platform,re,shutil,struct,subprocess,sys,tarfile,zipfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
SOURCE="f7ee47ae56a8abce478151479642689b9c7d07c3"
PINS={
 "Cargo.lock":"a6a622b7eb717e0adc33f084388704c380a360bf538c0dce1c6790962ab9eba3",
 "Cargo.toml":"c672bac5b5fa77529fe4fb652ccd9ceee993c90d01c96cc1d71aed8b0a6fde77",
 "LICENSE":"78fefd8c43863fbf2f9e37f40c163fe71b9c03beea7d7868e9b54700f6e1a3e4",
 "update_check.py":"fafbd9b6a185645697d03c485eeed83a1991a4cf0edf69d785a256ea70dc2fe8",
 "fixtures/synthetic_raw.txt":"32a9deb9480d2f32663aacdd37e14ea196500b047a0f685ede74efd7a9c15395",
 "src/manifest.rs":"7fca491d61412b70998c69d9f5e5123f04a4a6ddc278553b0d22aa0c20bc55d8",
 "src/main.rs":"65d1a9c5f0836221c4f095f89296ce665c0ab56a7e8c78a94e9b6d47db990a92"}
def need(ok,msg):
    if not ok:raise RuntimeError(msg)
def sha(p):
    with Path(p).open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def verify_source():
    for path,digest in PINS.items():
        p=ROOT/path;need(p.is_file() and not p.is_symlink() and sha(p)==digest,"source pin: "+path)
def run(argv,env,cwd,timeout=600):
    r=subprocess.run([str(x) for x in argv],env=env,cwd=cwd,stdin=subprocess.DEVNULL,capture_output=True,timeout=timeout)
    if r.returncode!=0:
        print(r.stderr.decode("utf-8","replace")[-8000:],file=sys.stderr)
        raise RuntimeError("command failed: "+str(argv[0]))
    return r.stdout
def native(target):
    if target=="windows-x86_64":
        need(os.name=="nt" and os.environ.get("RUNNER_ARCH")=="X64" and platform.machine().lower() in ("amd64","x86_64"),"native Windows x64 host")
        a,b=ctypes.c_ushort(),ctypes.c_ushort()
        k=ctypes.WinDLL("kernel32",use_last_error=True)
        k.GetCurrentProcess.restype=ctypes.c_void_p
        k.IsWow64Process2.argtypes=[ctypes.c_void_p,ctypes.POINTER(ctypes.c_ushort),ctypes.POINTER(ctypes.c_ushort)]
        k.IsWow64Process2.restype=ctypes.c_int
        need(k.IsWow64Process2(k.GetCurrentProcess(),ctypes.byref(a),ctypes.byref(b)) and a.value==0 and b.value==0x8664,"not native AMD64")
        return "x86_64-pc-windows-msvc"
    need(target=="macos-arm64" and platform.system()=="Darwin" and platform.machine()=="arm64" and os.environ.get("RUNNER_ARCH")=="ARM64","native Mac ARM64 host")
    r=subprocess.run(["/usr/sbin/sysctl","-in","sysctl.proc_translated"],capture_output=True,text=True)
    need(r.returncode==0 and r.stdout.strip() in ("","0"),"Rosetta or unknown")
    return "aarch64-apple-darwin"
def inspect(exe,target):
    with exe.open("rb") as f:head=f.read(4096)
    if target=="windows-x86_64":
        need(len(head)>=64 and head[:2]==b"MZ","not PE")
        pe=struct.unpack_from("<I",head,0x3c)[0]
        need(64<=pe<=len(head)-26 and head[pe:pe+4]==b"PE\0\0" and struct.unpack_from("<H",head,pe+4)[0]==0x8664 and struct.unpack_from("<H",head,pe+24)[0]==0x20b,"not AMD64 PE32+")
    else:
        need(len(head)>=32 and head[:4]==bytes.fromhex("cffaedfe") and struct.unpack_from("<I",head,4)[0]==0x0100000c and struct.unpack_from("<I",head,12)[0]==2,"not thin ARM64 Mach-O executable")
        need(run(["/usr/bin/lipo","-archs",exe],os.environ.copy(),exe.parent).strip()==b"arm64","not native ARM64")
# Crates.io number_prefix 0.4.0 deliberately excludes LICENCE (tagged Cargo.toml).
# Preserve the exact tagged upstream MIT notice, not a generic substitute.
NUMBER_PREFIX_NOTICE = "MIT License\n\nCopyright (c) 2018 Benjamin Sago\n\nPermission is hereby granted, free of charge, to any person obtaining a copy\nof this software and associated documentation files (the \"Software\"), to deal\nin the Software without restriction, including without limitation the rights\nto use, copy, modify, merge, publish, distribute, sublicense, and/or sell\ncopies of the Software, and to permit persons to whom the Software is\nfurnished to do so, subject to the following conditions:\n\nThe above copyright notice and this permission notice shall be included in all\ncopies or substantial portions of the Software.\n\nTHE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR\nIMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,\nFITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE\nAUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER\nLIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,\nOUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE\nSOFTWARE.\n"
NUMBER_PREFIX_NOTICE_SHA256 = "df8d11b64ecce43b1229cd72745c59513b54ba39f05e3ec7c06780617b7b1fcc"
NUMBER_PREFIX_NOTICE_SOURCE = "https://github.com/ogham/rust-number-prefix/blob/v0.4.0/LICENCE"
def notice_readme(meta,cargohome,target):
    packages={p["id"]:p for p in meta["packages"]}
    nodes={n["id"]:n for n in meta["resolve"]["nodes"]}
    root=meta["resolve"]["root"];need(root in nodes,"missing root dependency graph")
    todo=[root];seen=set()
    while todo:
        i=todo.pop()
        if i in seen:continue
        seen.add(i)
        for edge in nodes[i]["deps"]:
            if any(k.get("kind") in (None,"build") for k in edge["dep_kinds"]):todo.append(edge["pkg"])
    registry=(cargohome/"registry"/"src").resolve(strict=True)
    details=[];texts={};missing=[]
    for p in sorted((packages[i] for i in seen if i!=root),key=lambda p:(p["name"],p["version"])):
        need(p["source"]=="registry+https://github.com/rust-lang/crates.io-index","nonpublic dependency source")
        directory=Path(p["manifest_path"]).resolve(strict=True).parent
        need(directory.is_relative_to(registry),"dependency outside isolated public registry")
        declared=p.get("license") or "See declared license file"
        files=set()
        for f in directory.iterdir():
            if f.is_file() and not f.is_symlink() and f.name.lower().startswith(("license","licence","copying","notice")):files.add(f)
        licdir=directory/"LICENSES"
        if licdir.is_dir() and not licdir.is_symlink():
            for f in licdir.iterdir():
                if f.is_file() and not f.is_symlink():files.add(f)
        if p.get("license_file"):
            f=(directory/p["license_file"]).resolve(strict=True)
            need(f.is_relative_to(directory) and f.is_file(),"declared license outside package")
            files.add(f)
        entries=[]
        if not files:
            if (p["name"],p["version"],p.get("license"),p.get("repository"))==("number_prefix","0.4.0","MIT","https://github.com/ogham/rust-number-prefix"):
                digest=hashlib.sha256(NUMBER_PREFIX_NOTICE.encode("utf-8")).hexdigest()
                need(digest==NUMBER_PREFIX_NOTICE_SHA256,"pinned upstream notice mismatch")
                texts.setdefault(digest,NUMBER_PREFIX_NOTICE)
                entries.append("upstream v0.4.0 LICENCE: "+NUMBER_PREFIX_NOTICE_SOURCE+" (SHA-256 "+digest+")")
            else:
                missing.append(p["name"]+" "+p["version"]);continue
        need(bool(p.get("license") or p.get("license_file")),"dependency lacks license metadata")
        for f in sorted(files):
            need(f.resolve(strict=True).is_relative_to(directory) and f.stat().st_size<=1024*1024,"dependency notice scope")
            data=f.read_bytes();digest=hashlib.sha256(data).hexdigest()
            texts.setdefault(digest,data.decode("utf-8"))
            entries.append(f.name+" (SHA-256 "+digest+")")
        details.append("- "+p["name"]+" "+p["version"]+" — "+declared+"; notices: "+", ".join(entries))
    need(not missing,"dependency notices missing: "+", ".join(missing))
    readme=(
        "# Genome Splitter 0.2.0 — review candidate\n\n"
        "Exact source: "+SOURCE+"; platform: "+target+".\n"
        "This is a temporary review build, not an official release, signature or notarization.\n"
        "Do not invoke the updater from this review build. No raw genotype fixture is bundled.\n\n"
        "Run with an explicit local input and new output directory:\n\n"
        "    genome-splitter run INPUT OUTPUT\n"
        "    genome-splitter validate INPUT OUTPUT --verify-manifest\n\n"
        "On Windows use genome-splitter.exe. Manifest verification is opt-in.\n"
        "Keep private data outside shared folders. Use synthetic fixtures for tests.\n\n"
        "## Public dependency notices\n\n"
        "The locked normal/build dependency graph for this platform is listed below.\n"
        "Project license is the separate, unchanged LICENSE.\n\n"
        +"\n".join(details)+"\n\n"
        +"\n\n".join("### SHA-256 "+h+"\n\n"+texts[h] for h in sorted(texts))+"\n"
    ).encode("utf-8")
    need(details and texts and len(readme)<=8*1024*1024,"notice census bounds")
    return readme,len(details),len(texts)
def assemble(target,exe,readme,work):
    binary=exe.name
    inputs={binary:exe.read_bytes(),"README.md":readme,"LICENSE":(ROOT/"LICENSE").read_bytes(),"update_check.py":(ROOT/"update_check.py").read_bytes()}
    need(all(0<len(v)<=64*1024*1024 for v in inputs.values()),"package member bound")
    dist=work/"deliverables";dist.mkdir()
    root="genome-splitter-"+target;ext=".zip" if target=="windows-x86_64" else ".tar.gz"
    archive=dist/("genome-splitter-0.2.0-review-"+target+ext)
    if target=="windows-x86_64":
        with zipfile.ZipFile(archive,"x",compression=zipfile.ZIP_DEFLATED) as z:
            for name,data in sorted(inputs.items()):
                i=zipfile.ZipInfo(name,date_time=(1980,1,1,0,0,0));i.compress_type=zipfile.ZIP_DEFLATED;i.external_attr=0o100644<<16
                z.writestr(i,data)
    else:
        with archive.open("xb") as raw,gzip.GzipFile(filename="",mode="wb",fileobj=raw,mtime=0) as gz,tarfile.open(mode="w",fileobj=gz) as t:
            d=tarfile.TarInfo(root);d.type=tarfile.DIRTYPE;d.mode=0o755;t.addfile(d)
            for name,data in sorted(inputs.items()):
                i=tarfile.TarInfo(root+"/"+name);i.size=len(data);i.mode=0o755 if name==binary else 0o644;t.addfile(i,io.BytesIO(data))
    extracted=work/"extracted review package";extracted.mkdir()
    if target=="windows-x86_64":
        with zipfile.ZipFile(archive) as z:
            entries=z.infolist();need(len(entries)==4 and set(z.namelist())==set(inputs) and z.testzip() is None,"ZIP census/CRC")
            for i in entries:
                need(not i.is_dir() and i.file_size==len(inputs[i.filename]) and z.read(i)==inputs[i.filename],"ZIP member identity")
                with (extracted/i.filename).open("xb") as f:f.write(z.read(i))
    else:
        with tarfile.open(archive) as t:
            entries=t.getmembers();need(len(entries)==5 and {i.name for i in entries}=={root}|{root+"/"+n for n in inputs},"tar census")
            for i in entries:
                if i.name==root:need(i.isdir(),"tar root")
                else:
                    n=i.name.split("/")[-1];need(i.isfile() and i.size==len(inputs[n]) and i.mode==(0o755 if n==binary else 0o644),"tar metadata")
                    data=t.extractfile(i).read();need(data==inputs[n],"tar member identity")
                    with (extracted/n).open("xb") as f:f.write(data)
                    os.chmod(extracted/n,i.mode)
    for name,data in inputs.items():need(sha(extracted/name)==hashlib.sha256(data).hexdigest(),"extracted member hash")
    return archive,extracted
def smoke(app,target,work):
    proof=work/"synthetic smoke";proof.mkdir();home=proof/"home";home.mkdir();tmp=proof/"tmp";tmp.mkdir()
    fixture=proof/"synthetic_raw.txt";shutil.copyfile(ROOT/"fixtures/synthetic_raw.txt",fixture)
    output=proof/"derived"
    if target=="windows-x86_64":
        systemroot=os.environ["SystemRoot"]
        env={"SYSTEMROOT":systemroot,"WINDIR":systemroot,"PATH":str(Path(systemroot)/"System32")+";"+systemroot,"TEMP":str(tmp),"TMP":str(tmp),"USERPROFILE":str(home),"HOME":str(home),"NO_COLOR":"1"}
    else:env={"PATH":"/usr/bin:/bin:/usr/sbin","HOME":str(home),"TMPDIR":str(tmp),"NO_COLOR":"1"}
    def cli(*args):
        return subprocess.run([str(app),*map(str,args)],env=env,cwd=app.parent,stdin=subprocess.DEVNULL,capture_output=True,timeout=30)
    before=sha(app)
    r=cli("--version");need(r.returncode==0 and r.stdout.strip()==b"genome-splitter 0.2.0","version")
    r=cli("run",fixture,output,"--json");need(r.returncode==0,"synthetic run")
    summary=json.loads(r.stdout);need(summary["total_rows"]==5 and summary["chunk_count"]==4 and summary["max_chunk_bytes"]==126,"synthetic row census")
    manifest=output/"genome_manifest.json";saved=manifest.read_bytes();parsed=json.loads(saved)
    known={"chr01_p01.txt":"fc40c7707c641d3634f6475d2ddb989f03402012a7e8ebe4aa4b53f5baa8e036","chr02_p01.txt":"cc3e2057afb7acf81750ac9b3c0170e6737196737a4270361134aaa37851353b","chr23_X_p01.txt":"311121064828337610492f8d738716073db5e9c7030f080778ddd1e5a6e70a94","chr26_MT_p01.txt":"223a52f55e714f9231dc63e7f9ab6d5568bc42f90e777045412032bf6e2fc811"}
    need({c["filename"] for c in parsed["chunks"]}==set(known) and all(sha(output/n)==h for n,h in known.items()),"independent chunk oracle")
    regular=cli("validate",fixture,output);strict=cli("validate",fixture,output,"--verify-manifest")
    need(regular.returncode==strict.returncode==0 and regular.stdout==strict.stdout and b"VALIDATION PASS" in strict.stdout,"strict/legacy output")
    parsed["chunks"][0]["digest"]="0"*64
    manifest.write_text(json.dumps(parsed),encoding="utf-8")
    bad=cli("validate",fixture,output,"--verify-manifest");need(bad.returncode!=0,"stale digest accepted")
    need(cli("validate",fixture,output).returncode==0,"legacy contract changed")
    manifest.write_bytes(saved)
    need(cli("validate",fixture,output,"--verify-manifest").returncode==0 and sha(app)==before and sha(fixture)==PINS["fixtures/synthetic_raw.txt"],"restored strict validation")
    return {"rows":5,"chunks":4,"stored_digest_drift_rejected":True,"legacy_success_output_identical":True,"restored_strict_pass":True}
def main():
    target,work=sys.argv[1],Path(sys.argv[2]);need(work.is_absolute() and not work.exists(),"fresh work path")
    rust_target=native(target);verify_source();work.mkdir()
    env=os.environ.copy();env["CARGO_HOME"]=str(work/"cargo-home");env["CARGO_TARGET_DIR"]=str(work/"target");env["CARGO_INCREMENTAL"]="0"
    Path(env["CARGO_HOME"]).mkdir()
    rust=run(["rustc","-vV"],env,ROOT).decode();need("host: "+rust_target in rust.splitlines(),"Rust host mismatch");print(rust,end="")
    run(["cargo","fetch","--locked"],env,ROOT)
    run(["cargo","build","--release","--locked","--offline"],env,ROOT)
    binary="genome-splitter.exe" if target=="windows-x86_64" else "genome-splitter"
    exe=Path(env["CARGO_TARGET_DIR"])/"release"/binary;inspect(exe,target);exe_sha=sha(exe)
    meta=json.loads(run(["cargo","metadata","--locked","--offline","--format-version","1","--filter-platform",rust_target],env,ROOT))
    readme,count,texts=notice_readme(meta,Path(env["CARGO_HOME"]),target)
    archive,stage=assemble(target,exe,readme,work)
    app=stage/binary;inspect(app,target);need(sha(app)==exe_sha,"extracted exe identity")
    test=smoke(app,target,work);verify_source()
    digest=sha(archive);dist=archive.parent
    (dist/"SHA256SUMS.txt").write_text(digest+"  "+archive.name+"\n",encoding="ascii")
    receipt={"scope":"temporary non-release strict-manifest review package","source_commit":SOURCE,"version":"0.2.0","platform":target,"rust_host":rust_target,"archive_name":archive.name,"archive_sha256":digest,"archive_bytes":archive.stat().st_size,"exe_sha256":exe_sha,"members":4,"public_dependency_notice_packages":count,"distinct_notice_texts":texts,"readme_sha256":hashlib.sha256(readme).hexdigest(),"license_sha256":PINS["LICENSE"],"synthetic":test,"actual_updater_network_install":False,"signed_notarized":False,"release":False}
    (dist/"REVIEW-RECEIPT.json").write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n",encoding="utf-8")
    need({p.name for p in dist.iterdir()}=={archive.name,"SHA256SUMS.txt","REVIEW-RECEIPT.json"},"unexpected deliverable")
    print(json.dumps(receipt,sort_keys=True))
if __name__=="__main__":main()

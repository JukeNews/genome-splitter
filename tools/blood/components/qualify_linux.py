"""Verify an unchanged, pinned component on Linux x86-64 with the 0.0.28 toolchain.
Only the official checksummed archive and synthetic test input are admitted.
"""
import hashlib, json, os, platform, re, shutil, subprocess, sys, tarfile, tempfile
from pathlib import Path
from pack_source import PROFILES, source_bytes
from windows_component_gate import xeno_fixtures, validate_genome_report

ARCHIVE = "6722f48ec0407017595c0539682077132385607710f1657e3766884a6483365b"
STOCK = "ead4b1bdb1d367bf2908cf0499cc8bb891f864d47e3f192941acc3baefe675ad"
EXPECTED_GENOME = "f34af34a69429a17329982ab4561bc2fdf7176b498de677555c07ba8f9c18f57"
LIMIT = 300
def require(condition, why):
    if not condition: raise ValueError(why)
def digest(b): return hashlib.sha256(b).hexdigest()
def filehash(p):
    with p.open("rb") as f: return hashlib.file_digest(f,"sha256").hexdigest()
def run(argv, cwd, env, timeout=LIMIT):
    result=subprocess.run([str(i) for i in argv],cwd=cwd,env=env,capture_output=True,timeout=timeout)
    return result.returncode,result.stdout,result.stderr
def main(root, archive, kind, stock_blob=None):
    require(sys.platform=="linux" and platform.machine()=="x86_64" and kind in {"genome","xeno"},"expected an x86-64 Linux runner and allowed component")
    require(archive.stat().st_size==149681457 and filehash(archive)==ARCHIVE,"incorrect release archive")
    profile=PROFILES["genome-oracle-028" if kind=="genome" else "xeno-r1-028"]
    with tempfile.TemporaryDirectory() as rawdir:
        base=Path(rawdir)
        require(not base.is_relative_to(root),"scratch is inside checkout")
        runtime=base/"rt";runtime.mkdir()
        with tarfile.open(archive,"r:gz") as f: f.extractall(runtime,filter="data")
        blood=runtime/"blood";require(blood.is_file() and not blood.is_symlink(),"expected root release compiler")
        before=filehash(blood);rt=runtime
        require(before==profile["compiler_pin"]["linux_compiler_sha256"],"compiler bytes differ")
        require((rt/"std-store").is_dir(),"pinned release std store absent")
        files={n:source_bytes(root,n,h) for n,h in profile["source_sha256"].items()}
        code={n.rsplit("/",1)[1]:b for n,b in files.items() if n.startswith("blood/")}
        def build_pkg(name, members, count):
            pkg=base/name;pkg.mkdir()
            for n,b in members.items(): (pkg/n).write_bytes(b)
            cfg=base/(name+"-config");cfg.mkdir()
            env={k:os.environ[k] for k in ("PATH","LANG","LC_ALL") if k in os.environ}
            env.update(HOME=str(cfg),BLOOD_CACHE_DIR=str(cfg/"cache"),BLOOD_STD_STORE=str(rt/"std-store"),BLOOD_OFFLINE="1",BLOOD_CPU="x86-64",BLOOD_NO_VERDICT_CACHE="1",TMPDIR=str(cfg))
            version=run([blood,"--version"],pkg,env)
            require(version[0]==0 and not version[2] and version[1]==b"blood 0.0.28 (#de7e0ab5, store vintage #b6a0044a)\n","version/store of executing compiler differs")
            print("compiler:",version[1].decode().strip(),before,flush=True)
            for args in (["check"],["--frozen","check"],["--frozen","test","--engine","vm","--dev"],["--frozen","test","--engine","native","--dev"],["--frozen","test","--engine","native","--release"]):
                rc,o,e=run([blood,*args],pkg,env)
                if rc and b"could not start clang" in o+e: raise ValueError("Clang 16+ unavailable for native compiler; VM is not native parity")
                expected=("ok: check" if "check" in args else f"ok listed=0 picked={count} executed={count} passed={count} failed=0 skipped=0 refused=0")
                require(rc==0 and (o+e).decode().splitlines()==[expected],"test output differed for "+name+" "+"/".join(args))
            product=base/(name+(".so" if kind=="genome" else ".bin"))
            args=(["byte_budget.decision","--emit","cdylib","--emit-header",str(base/(name+".h"))] if kind=="genome" else [])
            rc,o,e=run([blood,"--frozen","build",*args,"--release","-o",product],pkg,env)
            require(rc==0 and product.is_file(),"release build failed")
            for n,b in members.items(): require((pkg/n).read_bytes()==b,"source changed")
            elf=product.read_bytes()[:20]
            require(elf[:6]==b"\x7fELF\x02\x01" and elf[18:20]==b"\x3e\x00","built product not Linux x86-64")
            return product,pkg,env
        c,cwd,env=build_pkg("candidate",code,3 if kind=="genome" else 10)
        if kind=="genome":
            expected=Path(__file__).parent/"evidence/genome-024-parity.json"
            require(filehash(expected)==EXPECTED_GENOME,"independent expectation changed")
            rc,o,e=run([sys.executable,cwd/"native_parity.py",c],cwd,env)
            require(rc==0 and not e,"numeric-only ABI process failed")
            report=json.loads(o);validate_genome_report(report,filehash(c),json.loads(expected.read_bytes())["stages"])
            print("PASS: 130901 synthetic integer ABI decisions; zero traps, full stage digests equal.")
        else:
            if stock_blob is None:
                rc,src,err=run(["git","--no-replace-objects","-C",root,"cat-file","blob","9a2b11df53264dd2c835dcf66f9fc7623134c1e7:blood/rosetta_core/main.blood"],cwd,env)
                require(rc==0 and not err,"pinned git blob unavailable")
            else: src=stock_blob.read_bytes()
            require(digest(src)==STOCK,"pinned pre-change bytes differ")
            stock,_,se=build_pkg("stock",{**code,"main.blood":src},8)
            good,bad=xeno_fixtures()
            for args,value in good:
                a=run([c,*args],cwd,env);b=run([stock,*args],cwd,se)
                require(a==b and a==(0,(value+"\n").encode(),b""),"valid-output parity failed")
            for args in bad:
                rc,o,e=run([c,*args],cwd,env)
                require(rc==2 and not o and bool(e) and b"PRIVATE_SENTINEL_NOT_DATA" not in e,"invalid-output contract failed")
            print("PASS:",len(good),"valid candidate/stock/output-oracle checks;",len(bad),"rejections")
        require(before==filehash(blood),"compiler changed")
        for n,h in profile["source_sha256"].items(): source_bytes(root,n,h)
        print("linux-x86_64 0.0.28",kind,"product",filehash(c),flush=True)
if __name__=="__main__":
    require(len(sys.argv)==4 or (len(sys.argv)==5 and sys.argv[3]=="xeno"),"usage: <checkout> <pinned archive> <genome|xeno> [exact stock source file]")
    main(Path(sys.argv[1]).resolve(strict=True),Path(sys.argv[2]).resolve(strict=True),sys.argv[3],Path(sys.argv[4]).resolve(strict=True) if len(sys.argv)==5 else None)

#!/usr/bin/env python3
"""Synthetic integer-only native ABI parity. Never reads genome, record or user files."""
import argparse, ctypes, concurrent.futures, hashlib, itertools, json, random
from pathlib import Path

U64=(1<<64)-1
def open_probe(path):
    lib=ctypes.CDLL(str(path.resolve()))
    specs=[("blood_thread_enter",ctypes.c_int32,[]),("blood_thread_leave",None,[]),
        ("blood_last_trap_code",ctypes.c_int32,[]),
        ("chunk_byte_budget_decision_v1",ctypes.c_uint32,[ctypes.c_uint64]*5)]
    for name,restype,args in specs:
        f=getattr(lib,name);f.restype=restype;f.argtypes=args
    return lib

def oracle(row):
    limit,*components=row
    return 1 if sum(components)<=limit else 2

def check_series(lib,rows):
    seen={1:0,2:0};count=0;digest=hashlib.sha256()
    if lib.blood_thread_enter()!=0:raise RuntimeError("thread registration failed")
    try:
        for row in rows:
            if len(row)!=5 or any(type(x) is not int or not 0<=x<=U64 for x in row):
                raise ValueError("invalid u64 fixture")
            expected=oracle(row)
            observed=lib.chunk_byte_budget_decision_v1(*row)
            trap=lib.blood_last_trap_code()
            if observed!=expected or trap!=0:
                raise AssertionError((count,row,observed,expected,trap))
            seen[observed]+=1;count+=1
            digest.update((",".join(str(i) for i in row)+":"+str(observed)+"\n").encode())
    finally:lib.blood_thread_leave()
    return {"cases":count,"fits":seen[1],"exceeds":seen[2],"stream_sha256":digest.hexdigest(),"traps":0}

def random_cases(seed,count):
    rnd=random.Random(seed)
    for _ in range(count):
        yield tuple(rnd.randrange(U64+1) for _ in range(5))

def boundary_cases(seed,count):
    rnd=random.Random(seed)
    for i in range(count):
        cap=rnd.randrange(U64+1)
        rem=cap;parts=[]
        for _ in range(3):
            a=rnd.randrange(rem+1);parts.append(a);rem-=a
        variant=i%3
        if variant==0:
            # exact equality
            nxt=rem
        elif variant==1:
            # just over, where representable; otherwise definitely fit
            nxt=rem+1 if rem<U64 else rem
        else:
            # one below, if cap > 0
            nxt=max(0,rem-1)
        yield (cap,*parts,nxt)

def main():
    a=argparse.ArgumentParser();a.add_argument("library",type=Path);args=a.parse_args()
    lib=open_probe(args.library)
    stages={}
    stages["small_exhaustive"]=check_series(lib,itertools.product(range(6),repeat=5))
    edges=[0,1,(1<<32)-1,1<<63,U64]
    stages["full_width_edges"]=check_series(lib,itertools.product(edges,repeat=5))
    stages["uniform_64bit"]=check_series(lib,random_cases(621,50000))
    stages["exact_and_neighbor_boundaries"]=check_series(lib,boundary_cases(350,60000))
    # One runtime binding, independently registered threads; trap record queried
    # immediately on the same thread. Only generic fixture counts cross the ABI.
    def worker(i):return check_series(lib,boundary_cases(4000+i,2500))
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        stages["parallel_threads"]=list(pool.map(worker,range(4)))
    count=sum(x["cases"] for k,x in stages.items() if k!="parallel_threads")+sum(x["cases"] for x in stages["parallel_threads"])
    print(json.dumps({"scope":"pure numeric synthetic fixtures only; no files or data handled by library","library_sha256":hashlib.sha256(args.library.read_bytes()).hexdigest(),"total_cases":count,"stages":stages},indent=2))
if __name__=="__main__":main()


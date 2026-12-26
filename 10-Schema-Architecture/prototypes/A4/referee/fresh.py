# the law on fresh seeds; classes known to be faults of the python side are kept apart, and named
import sys,collections,json; import os; sys.path.insert(0,os.path.dirname(os.path.abspath(__file__))); from law import *; from law import _all; import gen,time
def rec_dep(t): # C's dialect writes /parent/x inside a type that holds itself: a fault of gen.C, not of C
    return any(x["t"]=="rec" and "id" in x and any("when" in f for f in x["fs"]) for x,_ in _all(t))
def rule_over_when(t): return any(x["t"]=="rec" and any("when" in f and f["k"] in l for l in x["rules"] for f in x["fs"]) for x,_ in _all(t))
def put(d):
    fin=json.loads(json.dumps(d["data"]))
    for p,v in d["results"].items():
        q=p.split("/")[1:]; o=fin
        for z in q[:-1]: o=o[int(z)] if isinstance(o,list) else o[z]
        o[int(q[-1]) if isinstance(o,list) else q[-1]]=v
    return fin
t0=time.time()
if __name__!="__main__": sys.argv=["x","0"]
for seed in map(int,sys.argv[2:]):
    cs=cases(seed,int(sys.argv[1]),0.03,0.25,ndoc=6)
    for L in "A":
        S=collections.Counter(); ex={}
        def hit(k,x):
            S[k]+=1; ex.setdefault(k,x)
        for c,x in zip(cs,run(L,cs)):
            if "docs" not in x: S["no pair: "+",".join(x)]+=1; continue
            clean=not x["gaps"]; S["pairs"]+=1; S["clean"]+=clean; tag=(" [rule over a conditional field]" if rule_over_when(c[0]) or rule_over_when(c[1]) else "")+(" [condition in a recursive type]" if rec_dep(c[0]) or rec_dep(c[1]) else "")
            for d,y in zip(c[5],x["docs"]):
                S["docs"]+=1; uses={s["path"] for s in d["sources"] if s["kind"]=="use"}; ref=gen.judge(c[0],put(d),uses=uses)
                if not d["results"]:
                    if bool(ref)!=bool(y["n0"]): hit("CHECK"+tag,[sorted(ref),y["n0"],c[0],d]); continue
                    if ref: continue
                elif y["n0"]:
                    if not ref: hit("CHECK refused early"+tag,[y["n0"],c[0],d])
                    continue
                elif y["r0"] is not None and bool(y["r0"][0])!=bool(ref): hit("RUN"+tag,[sorted(ref),y["r0"],c[0],d]); continue
                if clean and (y["up"] or y["n1"]): S["judged"]+=1; hit("LAW %s%s"%("+".join(sorted(set(c[4])&{"kind"})) or "other",tag),[c[4],y["up"],y["n1"],c[0],c[1],d])
                elif clean: S["judged"]+=1
        print(seed,L,dict(S)); [print("     ",k,json.dumps(v)[:1500]) for k,v in ex.items()]
    print("  %.0f s"%(time.time()-t0),flush=True)

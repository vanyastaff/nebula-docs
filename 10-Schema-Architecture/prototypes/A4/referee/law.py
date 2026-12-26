import sys,json,random,copy,subprocess,collections
import os; sys.path.insert(0,os.path.dirname(os.path.abspath(__file__))); import gen
def walk(t,p,f,up=None):
    """f(node, address with * and arm names, in-recursion-top) """
    f(t,p)
    if t["t"] in("list","map"): walk(t["of"],p+"/*",f)
    if t["t"]=="union": [walk(b,p+"/"+a,f) for a,b in t["arms"]]
    if t["t"]=="rec": [walk(x["ty"],p+"/"+x["k"],f) for x in t["fs"]]
def mutate(r,old):
    new=copy.deepcopy(old); recs=[]; walk(new,"",lambda t,p:recs.append((t,p)) if t["t"]=="rec" else None)
    takes=[];ups=[];ren=[];kind=[]; drops=[]; moved=None
    for _ in range(r.randint(1,2)):
        t,p=r.choice(recs); 
        if not t["fs"]: continue
        f=r.choice(t["fs"]); k=f["k"]; m=r.choice(["rename","renamesecret","movesecret","opt","def","tight","wide","cond","may","must","option","kind","rule","chdef","swap","none","dropcond"])
        if m in("rename","renamesecret"):
            if m=="renamesecret":
                c=[(x,y,z) for x,y in recs for z in x["fs"] if z["ty"]["t"] in("secret","use")]
                if not c: continue
                t,p,f=r.choice(c); k=f["k"]
            if f.get("was") or k=="kids" or k.startswith("N"): continue
            f["was"]=k; f["k"]="N"+k; takes.append({"from":p+"/"+k,"to":p+"/N"+k})
            for g in t["fs"]:
                if "when" in g and g["when"][0]==k: g["when"][0]="N"+k
            t["rules"]=[["N"+k if x==k else x for x in l] for l in t["rules"]]
            for x in range(len(takes)-1): # addresses below a renamed parent
                if takes[x]["from"]!=p+"/"+k and takes[x]["to"].startswith(p+"/"+k+"/"): takes[x]["to"]=p+"/N"+k+takes[x]["to"][len(p+"/"+k):]
            if "id" in str(old) and any(q["t"]=="ref" for q,_ in _all(new)): pass
        elif m=="movesecret":
            c=[z for z in new["fs"] if z["ty"]["t"]=="secret" and "was" not in z and not any(z["k"] in l for l in new["rules"])] if new["t"]=="rec" else []
            if not c or moved: continue
            f=r.choice(c); gs=[z for z in new["fs"] if z["ty"]["t"]=="rec" and "id" not in z["ty"] and z["abs"]=="must" and "when" not in z and "was" not in z]
            if gs: g=r.choice(gs)
            else: g={"k":"grp","ty":{"t":"rec","fs":[],"rules":[]},"abs":"must"}; new["fs"].append(g)
            if "when" in f: continue
            new["fs"].remove(f); k=f["k"]; f=dict(f,k="mv",was="/"+k); g["ty"]["fs"].append(f); takes.append({"from":"/"+k,"to":"/"+g["k"]+"/mv"}); ups.append({"move":["/"+k,"/"+g["k"]+"/mv"]}); moved=1
        elif m=="opt": t["fs"].append({"k":"zo%d"%r.randint(0,9),"ty":{"t":r.choice(["text","secret","date"])},"abs":"null"})
        elif m=="def": t["fs"].append({"k":"zd%d"%r.randint(0,9),"ty":{"t":"int","lo":0,"hi":9},"abs":{"v":4}})
        elif m=="tight" and f["ty"]["t"]=="int": f["ty"]["hi"]-=1; f["abs"]=f["abs"] if not isinstance(f["abs"],dict) else {"v":min(f["abs"]["v"],f["ty"]["hi"])}
        elif m=="wide" and f["ty"]["t"]=="int": f["ty"]["hi"]+=5
        elif m=="cond" and "when" in f:
            g=[x for x in t["fs"] if x["k"]==f["when"][0]][0]; f["when"][1]=(not f["when"][1]) if g["ty"]["t"]=="bool" else r.choice(g["ty"]["o"])
        elif m=="dropcond" and "when" in f: del f["when"]
        elif m=="may" and f["abs"]=="must": f["abs"]="null"
        elif m=="must" and f["abs"]=="null": f["abs"]="must"
        elif m=="option" and f["ty"]["t"]=="choice": f["ty"]["o"]=f["ty"]["o"]+["n"] if r.random()<.6 or len(f["ty"]["o"])<2 else f["ty"]["o"][1:]
        elif m=="kind" and f["ty"]["t"] in("date","secret","text") and not any(k in l for l in t["rules"]): f["ty"]={"t":{"date":"text","text":r.choice(["date","secret"]),"secret":"text"}[f["ty"]["t"]]}
        elif m=="rule" and not t["rules"]:
            d=[x["k"] for x in t["fs"] if x["ty"]["t"]=="date"]
            if len(d)>1: t["rules"]=[d[:2]]
            else: continue
        elif m=="chdef" and isinstance(f["abs"],dict) and f["ty"]["t"]=="int": f["abs"]={"v":r.randint(f["ty"]["lo"],f["ty"]["hi"])}
        elif m=="swap": r.shuffle(t["fs"])
        elif m=="none": pass
        else: continue
        kind.append(m)
    return new,{"takes":takes},ups,kind
def _all(t):
    o=[]; walk(t,"",lambda a,b:o.append((a,b))); return o
def good(t): # no duplicate keys, conditions read a field above (A's rule), choice conditions still possible
    for x,_ in _all(t):
        if x["t"]=="rec":
            ks=[f["k"] for f in x["fs"]]
            if len(set(ks))<len(ks): return False
            for i,f in enumerate(x["fs"]):
                if "when" in f:
                    if f["when"][0] not in ks[:i]: return False
                    g=x["fs"][ks.index(f["when"][0])]
                    if "when" in g or (g["ty"]["t"]=="choice" and f["when"][1] not in g["ty"]["o"]): return False
                    if g["abs"]=="null" : pass
                if isinstance(f["abs"],dict) and f["ty"]["t"]=="choice" and f["abs"]["v"] not in f["ty"]["o"]: return False
                if "when" in f and isinstance(f["abs"],dict): return False
        if x["t"]=="int" and x["hi"]<x["lo"]: return False
    return True
def secrets(v,p="",o=None):
    o=[] if o is None else o
    if isinstance(v,dict):
        if set(v)=={"$s"}: o.append((p,v["$s"])); return o
        for k in sorted(v): secrets(v[k],p+"/"+k,o)
    elif isinstance(v,list): [secrets(x,p+"/%d"%i,o) for i,x in enumerate(v)]
    return o
def cases(seed,n,spoil=0,expr=0,pair=True,ndoc=8):
    r=random.Random(seed); out=[]
    while len(out)<n:
        g=gen.G(r,None); t=g.rec(2,5)
        if not good(t): continue
        if pair: new,mv,ups,kind=mutate(r,t)
        else: new,mv,ups,kind=t,{"takes":[]},[],["none"]
        if not good(new): continue
        docs=[]
        for _ in range(ndoc):
            d=gen.D(r,spoil if r.random()<.6 else 0); d.expr=expr if r.random()<.6 else 0; v=d.v(t,"",{}); docs.append({"data":v,"sources":d.src,"results":d.res})
        out.append((t,new,mv,ups,kind,docs))
    return out
def dialect(L,c):
    t,new,mv,ups,kind,docs=c
    if L=="A": return {"old":gen.A().doc(strip(t)),"new":gen.A().doc(new),"docs":docs}
    if L=="C": return {"old":gen.C().doc(t),"new":gen.C().doc(new),"moves":mv,"docs":docs}
    ds=[]
    for d in docs:
        v,ren=gen.B.data(t,d["data"]); ds.append({"data":v,"sources":[dict(s,path=ren.get(s["path"],s["path"])) for s in d["sources"]],"results":{ren.get(k,k):x for k,x in d["results"].items()}})
    return {"old":gen.B(1).doc(t),"new":gen.B(2).doc(new,ups),"docs":ds}
def strip(t):
    t=copy.deepcopy(t)
    for x,_ in _all(t):
        for f in x.get("fs",[]): f.pop("was",None)
    return t
BIN={"A":os.path.join(os.path.dirname(os.path.abspath(__file__)),"../target/debug/drive")}
def run(L,cs,part=lambda x:x):
    inp="\n".join(json.dumps(dialect(L,c)) for c in cs)+"\n"
    p=subprocess.run([BIN[L]],input=inp,capture_output=True,text=True,timeout=115); 
    o=[json.loads(l) for l in p.stdout.splitlines()]
    if len(o)!=len(cs): print(L,"DIED",len(o),p.stderr[-600:]); o+=[{"dead":1}]*(len(cs)-len(o))
    return o

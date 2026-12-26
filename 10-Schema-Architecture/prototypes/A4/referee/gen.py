import random, json, copy, sys
# neutral type: tuple-like dicts. {"t":"text|int|date|secret|bool|use|choice|list|map|rec|union|ref", ...}
class G:
    def __init__(s, r, feats): s.r=r; s.n=0; s.f=feats
    def leaf(s, plain=False):
        k=s.r.choice(["text","int","date","bool","choice","secret","use","open","patch"] if not plain else ["text","int","date","bool","choice"])
        if k=="int": return {"t":"int","lo":0,"hi":s.r.choice([5,10,100])}
        if k=="choice": return {"t":"choice","o":s.r.sample(["a","b","c","d"],s.r.randint(2,3))}
        if k=="patch": return {"t":"patch","of":s.r.choice([{"t":"text"},{"t":"date"},{"t":"secret"},{"t":"int","lo":0,"hi":10},{"t":"list","of":{"t":"text"}}])}
        return {"t":k}
    def ty(s, d):
        if d<=0 or s.r.random()<.5: return s.leaf()
        k=s.r.choice(["list","map","union","rec","list","tree"])
        if k=="list": return {"t":"list","of":(lambda l: {"t":"open"} if l["t"]=="patch" else l)(s.r.choice([s.rec(d-1,3),s.rec(d-1,3),s.leaf()]))}
        if k=="map": 
            l=s.leaf(); l={"t":"text"} if l["t"] in("int","patch") else l; return {"t":"map","of":s.r.choice([s.rec(d-1,2),l])}
        if k=="union": return {"t":"union","arms":[[a,s.rec(d-1,2,arm=a)] for a in ["p","q","z"][:s.r.randint(2,3)]]}
        if k=="tree":
            s.n+=1; r=s.rec(0,2); r["id"]="T%d"%s.n; r["fs"].append({"k":"kids","ty":{"t":"list","of":{"t":"ref","id":r["id"]}},"abs":"empty"}); return r
        return s.rec(d-1,3)
    def rec(s, d, m, arm=None):
        fs=[]
        for i in range(s.r.randint(1,m)):
            t=s.ty(d); k="%s%d"%(t["t"][0]+(t["t"][1] if t["t"] in("union","use","ref","rec") else ""),i)
            if t["t"]=="union": k="un%d"%i
            if t["t"]=="use": k="us%d"%i
            a="must"
            if t["t"] in("list","map"): a="empty"
            elif t["t"] in("int",) and s.r.random()<.4: a={"v":s.r.randint(t["lo"],t["hi"])}
            elif t["t"]=="choice" and s.r.random()<.3: a={"v":s.r.choice(t["o"])}
            elif t["t"]=="bool": a={"v":False}
            elif t["t"]=="patch": a="keep"
            elif s.r.random()<.35: a="null"
            f={"k":k,"ty":t,"abs":a}
            dec=[g for g in fs if g["ty"]["t"] in("bool","choice") and "when" not in g]
            if dec and s.r.random()<.45 and a in("must","null"):
                g=s.r.choice(dec); f["when"]=[g["k"], s.r.choice([True,False]) if g["ty"]["t"]=="bool" else s.r.choice(g["ty"]["o"])]
            fs.append(f)
        r={"t":"rec","fs":fs,"rules":[]}
        ds=[f["k"] for f in fs if f["ty"]["t"]=="date"]; ds=ds if len(ds)>1 else [f["k"] for f in fs if f["ty"]["t"]=="int"]
        if len(ds)>1 and s.r.random()<.6: r["rules"].append(ds[:2])
        return r
def rnd_date(r): return "2026-%02d-%02d"%(r.randint(1,12),r.randint(1,28))
class D:
    def __init__(s,r,spoil): s.r=r; s.src=[]; s.sp=spoil; s.res={}; s.expr=0
    def v(s,t,p,ids,d=0):
        r=s.r
        if s.sp and r.random()<s.sp: return r.choice([None,"SEC-junk" ,7,5.0,2.5,[],{},["SEC-l"],{"x":1},True,"2026-13-01"])
        k=t["t"]
        if s.expr and k in("text","int","bool","choice","date") and r.random()<s.expr:
            save=(s.sp,s.expr); s.sp=save[0]; s.expr=0; s.res[p]=s.v(t,p,ids,d); s.expr=save[1]
            s.src.append({"kind":"expression","path":p,"text":"$x"}); return None
        if k=="text": return r.choice(["x","y","zz","x","y","zz","x","y","zz",""])
        if k=="open": return r.choice([1,"t",[1,None,{"a":None}],{"k":[None]},[None],{"held":"x"},{"$expr":"y"},False])
        if k=="patch": return {"mode":"clear"} if r.random()<.35 else {"mode":"set","value":s.v(t["of"],p+"/value",ids,d+1)}
        if k=="int": return r.randint(t["lo"]-(1 if s.sp else 0),t["hi"]+(1 if s.sp else 0)) if t["hi"]>=t["lo"] else 0
        if k=="date": return rnd_date(r)
        if k=="bool": return r.random()<.5
        if k=="choice": return r.choice(t["o"])
        if k=="secret": return "SEC-"+p if r.random()<.96 else ""
        if k=="use": s.src.append({"kind":"use","path":p,"id":"db"+str(r.randint(1,3)),"of":"x.db"}); return None
        if k=="list": return [s.v(t["of"],p+"/%d"%i,ids,d+1) for i in range(r.randint(0,2 if d<5 else 0))]
        if k=="map": return {q:s.v(t["of"],p+"/"+q,ids,d+1) for q in r.sample(["k1","k2","k3"],r.randint(0,2))}
        if k=="ref": return s.v(ids[t["id"]],p,ids,d)
        if k=="union":
            a,b=r.choice(t["arms"]); return {"mode":a,"value":s.v(b,p+"/value",ids,d+1)}
        if "id" in t: ids=dict(ids); ids[t["id"]]=t
        o={}
        for f in t["fs"]:
            a=f["abs"]
            if a!="must" and r.random()<.35: continue
            if s.sp and r.random()<.03: continue
            if "when" in f:
                g=[x for x in t["fs"] if x["k"]==f["when"][0]][0]; cur=o.get(g["k"], g["abs"]["v"] if isinstance(g["abs"],dict) else None)
                if p+"/"+g["k"] in s.res: cur=s.res[p+"/"+g["k"]]
                if cur!=f["when"][1] and r.random()<.7: continue   # else: a stale value under a closed condition
            o[f["k"]]=s.v(f["ty"],p+"/"+f["k"],ids,d)
            if o[f["k"]] is None and not any(x["path"]==p+"/"+f["k"] for x in s.src): 
                if r.random()<.5: del o[f["k"]]
        for a,b in t["rules"]:
            if not s.sp and isinstance(o.get(a),(str,int)) and isinstance(o.get(b),(str,int)) and o[a]>o[b] and p+"/"+a not in s.res: o[a],o[b]=o[b],o[a]
        return o
# ---- the reference judge, written from the common ground rules (RULES1), shares nothing with any entrant
import datetime
def judge(t,v,p="",ids=None,out=None,uses=None):
    """codes: set of paths that are wrong now; v is the final value (results put in)."""
    if out is None: out=set()
    ids=ids or {}; k=t["t"]
    if k=="ref": return judge(ids[t["id"]],v,p,ids,out,uses)
    isint=lambda v: not isinstance(v,bool) and (isinstance(v,int) or (isinstance(v,float) and v==int(v)))
    ok=True
    if k=="text": ok=isinstance(v,str)
    elif k=="secret": ok=isinstance(v,str)
    elif k=="int": ok=isint(v) and t["lo"]<=v<=t["hi"]
    elif k=="bool": ok=isinstance(v,bool)
    elif k=="date":
        try: datetime.date.fromisoformat(v) if len(v)==10 else 1/0
        except Exception: ok=False
    elif k=="choice": ok=isinstance(v,str) and v in t["o"]
    elif k=="use": ok=p in uses
    elif k=="open": ok=True
    elif k=="patch":
        ok=isinstance(v,dict) and v.get("mode") in("set","clear") and set(v)<={"mode","value"}
        if ok and v["mode"]=="clear": ok="value" not in v
        elif ok:
            x=v.get("value")
            if x is None or (x=="" and t["of"]["t"] in("text","secret")): out.add(p+"/value")
            else: judge(t["of"],x,p+"/value",ids,out,uses)
    elif k=="list":
        ok=isinstance(v,list)
        if ok: [judge(t["of"],x,p+"/%d"%i,ids,out,uses) for i,x in enumerate(v)]
    elif k=="map":
        ok=isinstance(v,dict)
        if ok: [judge(t["of"],x,p+"/"+i,ids,out,uses) for i,x in v.items()]
    elif k=="union":
        arms=dict((a,b) for a,b in t["arms"])
        ok=isinstance(v,dict) and v.get("mode") in arms and set(v)<={"mode","value"}
        if ok: judge(arms[v["mode"]],v.get("value",{}) if v.get("value") is not None else {},p+"/value",ids,out,uses)
    elif k=="rec":
        ok=isinstance(v,dict)
        if ok:
            if "id" in t: ids=dict(ids); ids[t["id"]]=t
            fs={f["k"]:f for f in t["fs"]}
            for x in v:
                if x not in fs: out.add(p+"/"+x)
            def eff(f):
                x=v.get(f["k"]); q=p+"/"+f["k"]
                if x is None and q not in uses and isinstance(f["abs"],dict): return f["abs"]["v"]
                return x
            shown={}
            for f in t["fs"]:
                q=p+"/"+f["k"]; shown[f["k"]]=True
                if "when" in f:
                    g=fs[f["when"][0]]; x=eff(g); w=f["when"][1]
                    if not (x==w and isinstance(x,bool)==isinstance(w,bool)): shown[f["k"]]=False; continue
                x=eff(f)
                if f["ty"]["t"]=="open" and f["k"] in v: continue
                if f["ty"]["t"]=="patch" and f["k"] in v and x is None: out.add(q); continue
                if f["abs"]=="must" and x=="" and f["ty"]["t"] in("text","secret"): out.add(q); continue
                if x is None and f["abs"]=="must" and f["ty"]["t"]=="rec": x={} # A: a record that is left out is the empty one; its own fields say what is missing
                if x is None and q not in uses:
                    if f["abs"]=="must": out.add(q)
                    continue
                judge(f["ty"],x,q,ids,out,uses)
            for a,b in t["rules"]:
                x,y=eff(fs[a]),eff(fs[b])
                if shown[a] and shown[b] and p+"/"+a not in out and p+"/"+b not in out and x is not None and y is not None and x>y: out.add(p)
    if not ok: out.add(p)
    return out
# ---- dialects
class A:
    def __init__(s): s.defs={}; s.n=0
    def top(s,t,ren): s.ren=ren; r=s.ty(t,""); o={"form_version":3,"root":r}; 
    def doc(s,t):
        r=s.ty(t); o={"form_version":3,"root":r}
        if s.defs:o["defs"]=s.defs
        return o
    def ty(s,t):
        k=t["t"]
        if k=="int": return {"is":"int","bounds":["-9223372036854775808","9223372036854775807"]}
        if k=="date": return {"is":"named","id":"date","over":{"is":"text"}}
        if k=="use": return {"is":"use","of":"x.db"}
        if k=="choice": s.n+=1; return {"is":"choice","name":"C%d"%s.n,"wire":"name","arms":[{"arm":o} for o in t["o"]]}
        if k in("list","map"): return {"is":k,"of":s.ty(t["of"])}
        if k=="ref": return {"is":"ref","of":t["id"]}
        if k=="open": return {"is":"json"}
        if k=="patch": return {"is":"choice","name":"patch","wire":"beside","arms":[{"arm":"clear"},{"arm":"set","items":[{"ask":"value","type":s.ty(t["of"]),"absent":"refused"}]}]}
        if k=="union": s.n+=1; n=s.n; return {"is":"choice","name":"U%d"%n,"wire":"mode/value","arms":[dict({"arm":a,"items":s.items(b)},**({"limits":{"ordered":b["rules"][0]}} if b["rules"] else {})) if b["fs"] else {"arm":a} for a,b in t["arms"]]}
        if k=="rec":
            s.n+=1; n=t.get("id","R%d"%s.n); r={"is":"record","name":n,"items":s.items(t)}
            if t["rules"]: r["limits"]={"ordered":t["rules"][0]}
            if t.get("gone"): r["gone"]=t["gone"]
            if "id" in t: s.defs[n]=r
            return r
        return {"is":k}
    def items(s,t):
        out=[]
        for f in t["fs"]:
            a=f["abs"]; ty=s.ty(f["ty"]); o={"ask":f["k"],"type":ty,"absent":{"must":"refused","null":"null","empty":"empty","keep":"keep"}.get(a) if isinstance(a,str) else {"arm":a["v"]} if f["ty"]["t"]=="choice" else {"is":a["v"]}}
            if f["ty"]["t"]=="patch" and f["ty"]["of"]["t"]=="int": o["limits"]={"range":[f["ty"]["of"]["lo"],f["ty"]["of"]["hi"]]}
            if f["ty"]["t"]=="int": o["limits"]={"range":[f["ty"]["lo"],f["ty"]["hi"]]}
            if f["ty"]["t"]=="list" and f["ty"]["of"]["t"]=="int": o["each"]={"limits":{"range":[f["ty"]["of"]["lo"],f["ty"]["of"]["hi"]]}}
            if f.get("was"): o["was"]=[{"at":f["was"]}]
            if "when" in f:
                g=[x for x in t["fs"] if x["k"]==f["when"][0]][0]; c=g["ty"]["t"]=="choice"
                o={"cases":f["k"]+"?","name":f["k"],"reads":{g["k"]:g["ty"]["t"]},"arms":[{"arm":"yes","when":{"eq":[g["k"],{"arm":f["when"][1]} if c else f["when"][1]]},"items":[o]},{"arm":"no"}]}
            out.append(o)
        return out
class B:
    def __init__(s,num): s.num=num; s.ids={}
    def doc(s,t,ups=None): 
        o={"form":"f@%d"%s.num,"is":s.ty(t)}
        if s.num>1: o["ups"]=[{"from":1,"steps":ups or [],"narrows":[]}]
        return o
    def ty(s,t):
        k=t["t"]
        if k=="int": return {"shape":"int","checks":{"range":[t["lo"],t["hi"]]}}
        if k=="date": return {"shape":"text","name":"core.date@1","checks":{"core.date":{}}}
        if k=="use": return {"shape":"use","checks":{"component":"x.db"}}
        if k=="choice": return {"shape":"text","checks":{"options":[{"key":o} for o in t["o"]]}}
        if k=="list": return {"shape":"list","of":s.ty(t["of"])}
        if k=="map": return {"shape":"dict","of":s.ty(t["of"])}
        if k=="ref": return {"again":s.ids[t["id"]]}
        if k=="union": return {"shape":"union","tag":"is","arms":[{"key":a,"is":s.ty(b)} for a,b in t["arms"]]}
        if k=="rec":
            r={"shape":"record"}
            if "id" in t: s.ids[t["id"]]=r["id"]=len(s.ids)+1
            r["fields"]=[]; un=[]
            for f in t["fs"]:
                a=f["abs"]; o={"key":f["k"],"is":s.ty(f["ty"])}
                if "when" in f: un.append({"when":{"in":["/"+f["when"][0],[f["when"][1]]]},"path":"/"+f["k"],"must":a=="must"})
                elif a=="must": o["must"]=True
                elif a=="empty": o["else"]=[] if f["ty"]["t"]=="list" else {}
                elif isinstance(a,dict): o["else"]=a["v"]
                if f.get("was") and not f["was"].startswith("/"): o["was"]=[f["was"]]
                r["fields"].append(o)
            if un: r["under"]=un
            if t["rules"]:
                a,b=t["rules"][0]; unit="date" if [f for f in t["fs"] if f["k"]==a][0]["ty"]["t"]=="date" else "number"; r["checks"]={"ordered":[a,b,unit]}
            return r
        return {"shape":k}
    @staticmethod
    def data(t,v,ids=None,p="",ren=None,q=""):
        """mode/value -> flat; also returns the map of paths"""
        ids=ids or {}; ren={} if ren is None else ren; ren[p]=q; k=t["t"]
        if k=="ref": return B.data(ids[t["id"]],v,ids,p,ren,q)[0],ren
        if k=="list" and isinstance(v,list): return [B.data(t["of"],x,ids,p+"/%d"%i,ren,q+"/%d"%i)[0] for i,x in enumerate(v)],ren
        if k=="map" and isinstance(v,dict): return {i:B.data(t["of"],x,ids,p+"/"+i,ren,q+"/"+i)[0] for i,x in v.items()},ren
        if k=="union" and isinstance(v,dict) and "mode" in v:
            arm=dict((a,b) for a,b in t["arms"]).get(v["mode"]); x=v.get("value")
            if arm is None or not isinstance(x,dict): return ({"is":v["mode"],"$x":x} if x not in(None,{}) else {"is":v["mode"]}),ren
            y=B.data(arm,x,ids,p+"/value",ren,q)[0]; return {"is":v["mode"],**y},ren
        if k=="rec" and isinstance(v,dict):
            if "id" in t: ids=dict(ids); ids[t["id"]]=t
            fs={f["k"]:f["ty"] for f in t["fs"]}; return {i:(B.data(fs[i],x,ids,p+"/"+i,ren,q+"/"+i)[0] if i in fs else x) for i,x in v.items()},ren
        return v,ren
class C:
    def doc(s,t): return s.ty(t,[])
    def ty(s,t,st,pre=""):
        k=t["t"]
        if k=="int": return {"is":"int","checks":[{"id":"range","args":{"min":t["lo"],"max":t["hi"]}}]}
        if k=="date": return {"is":"text","checks":[{"id":"date","args":{}}]}
        if k=="use": return {"use":"x.db"}
        if k=="choice": return {"choice":t["o"]}
        if k in("list","map"): return {k:s.ty(t["of"],st+[None])}
        if k=="ref": return {"up":len(st)-st.index(t["id"])}
        if k=="union": return {"one_of":[{"tag":a,"of":s.ty(b,st+[None])} if b["fs"] else {"tag":a} for a,b in t["arms"]]}
        if k=="rec":
            st=st+[t.get("id")]; l=[]
            for f in t["fs"]:
                a=f["abs"]; o={"key":f["k"],"shape":s.ty(f["ty"],st,pre+"/"+f["k"] if f["ty"]["t"]=="rec" and a!="null" and "when" not in f else "")}
                if a=="null": o["absent"]="nothing"
                elif a=="empty": o["absent"]={"means":[] if f["ty"]["t"]=="list" else {}}
                elif isinstance(a,dict): o["absent"]={"means":a["v"]}
                if "when" in f: o["when"]={"is":[{"path":pre+"/"+f["when"][0]},[f["when"][1]]]}
                l.append(o)
            r={"record":l}
            if t["rules"]: r["checks"]=[{"id":"ordered","args":{"fields":["/"+x for x in t["rules"][0]]}}]
            return r
        return {"is":k}

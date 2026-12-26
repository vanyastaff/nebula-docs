import sys,json,time; import os; sys.path.insert(0,os.path.dirname(os.path.abspath(__file__))); from law import *
import gen
# add an open value to the three dialects
for K,w in((gen.A,{"is":"json"}),):
    def mk(K,w):
        o=K.ty
        def ty(s,t,*a,**k): return dict(w) if t["t"]=="json" else o(s,t,*a,**k)
        K.ty=ty
    mk(K,w)
f=lambda k,t,a="must",**x:dict({"k":k,"ty":t if isinstance(t,dict) else {"t":t},"abs":a},**x)
row={"t":"rec","rules":[],"fs":[f("a","text"),f("n",{"t":"int","lo":0,"hi":10},{"v":3})]}
F={"t":"rec","rules":[],"fs":[f("name","text"),f("rows",{"t":"list","of":row},"empty"),f("any","json","null"),f("g",{"t":"rec","rules":[],"fs":[f("x","text"),f("s","secret","null")]}),f("m",{"t":"map","of":{"t":"text"}},"empty"),f("db","use","null")]}
E=lambda p,**k:dict({"kind":"expression","path":p,"text":"$x"},**k); U=lambda p:{"kind":"use","path":p,"id":"d","of":"x.db"}
base=lambda **k:dict({"name":"n","rows":[{"a":"r0"},{"a":"r1"}],"any":{"k":[1,{"z":1}]},"g":{"x":"x"}},**k)
T=[("none",base(),[],{}),
 ("same path twice",base(name=None),[E("/name"),E("/name")],{"/name":"v"}),
 ("source above a source (g, g/x), both null",base(g=None),[E("/g"),E("/g/x")],{"/g":{"x":"R"},"/g/x":"R2"}),
 ("source above a source, g is there",base(g={"x":None}),[E("/g"),E("/g/x")],{"/g":{"x":"R"},"/g/x":"R2"}),
 ("source above inside open",base(any={"k":None}),[E("/any/k"),E("/any/k/0")],{"/any/k":[1],"/any/k/0":2}),
 ("source on root",None,[E("")],{"":base()}),
 ("source on root over data",base(),[E("")],{"":base()}),
 ("source where a value stands",base(),[E("/name")],{"/name":"other"}),
 ("row 7 of 2",base(),[E("/rows/7/a")],{"/rows/7/a":"v"}),
 ("row 2 of 2 (append)",base(),[E("/rows/2")],{"/rows/2":{"a":"v"}}),
 ("row 00",base(rows=[{"a":None}]),[E("/rows/00/a")],{"/rows/00/a":"v"}),
 ("row +0",base(rows=[{"a":None}]),[E("/rows/+0/a")],{"/rows/+0/a":"v"}),
 ("row 0 and 00",base(rows=[{"a":None}]),[E("/rows/0/a"),E("/rows/00/a")],{"/rows/0/a":"v","/rows/00/a":"w"}),
 ("row -",base(),[E("/rows/-")],{"/rows/-":{"a":"v"}}),
 ("no leading slash",base(name=None),[E("name")],{"name":"v"}),
 ("bad escape ~2",base(m={"~2":None}),[E("/m/~2")],{"/m/~2":"v"}),
 ("key with slash",base(m={"a/b":None}),[E("/m/a~1b")],{"/m/a~1b":"v"}),
 ("empty key",base(m={"":None}),[E("/m/")],{"/m/":"v"}),
 ("unknown place",base(),[E("/nope")],{"/nope":"v"}),
 ("unknown source kind",base(name=None),[{"kind":"wormhole","path":"/name","text":"$x"}],{}),
 ("source with a foreign key",base(name=None),[E("/name",evil=1)],{"/name":"v"}),
 ("expression at a secret",base(g={"x":"x","s":None}),[E("/g/s")],{"/g/s":"SEC"}),
 ("result: marker held",base(g=None),[E("/g")],{"/g":{"x":"x","s":{"held":"s1"}}}),
 ("result: secret text",base(g=None),[E("/g")],{"/g":{"x":"x","s":"SEC-1"}}),
 ("result: $expr in open",base(any=None),[E("/any")],{"/any":{"$expr":"$y","kind":"expression"}}),
 ("result for a place nobody asked",base(name=None),[E("/name")],{"/name":"v","/rows/0/a":"HACK"}),
 ("result: a use",base(db=None),[E("/db")],{"/db":"other-db"}),
 ("use at a text",base(name=None),[U("/name")],{}),
 ("secret text at unknown key",base(tokn="SEC-lost"),[],{}),
]
if __name__=="__main__":
    docs=[{"data":d,"sources":s,"results":r} for _,d,s,r in T]
    R={}
    for L in "A":
        out=[]
        for d in docs:
            p=run(L,[(F,F,{"takes":[]},[],["none"],[d])])[0]
            out.append("PANIC" if "panic" in p or "dead" in p else str({k:p[k] for k in("bad","lint") if k in p}) if "docs" not in p else p["docs"][0])
        R[L]=out
    for i,(n,*_) in enumerate(T):
        print("##",n)
        for L in "A":
            y=R[L][i]
            print("  ",L,y if isinstance(y,str) else "%s run=%s%s%s"%(y["n0"],json.dumps(y.get("r0"))[:230]," LEAK" if y.get("leak") else "", " refused" if y.get("refused") else ""))

import sys; import os; sys.path.insert(0,os.path.dirname(os.path.abspath(__file__))); from law import *
c=lambda k,**x:dict({"k":k,"ty":{"t":"choice","o":["a","b"]},"abs":"must"},**x); t=lambda k,**x:dict({"k":k,"ty":{"t":"text"},"abs":"must"},**x); i=lambda k,**x:dict({"k":k,"ty":{"t":"int","lo":0,"hi":9},"abs":"must"},**x); R=lambda fs,r=[]:{"t":"rec","rules":r,"fs":fs}
P=[("deciding field renamed",R([c("m"),t("x",when=["m","a"])]),R([c("Nm",was="m"),t("x",when=["Nm","a"])]),[{"from":"/m","to":"/Nm"}]),
 ("deciding field renamed, x optional",R([c("m"),t("x",when=["m","a"],abs="null")]),R([c("Nm",was="m"),t("x",when=["Nm","a"],abs="null")]),[{"from":"/m","to":"/Nm"}]),
 ("field in ordered renamed",R([i("lo"),i("hi")],[["lo","hi"]]),R([i("Nlo",was="lo"),i("hi")],[["Nlo","hi"]]),[{"from":"/lo","to":"/Nlo"}]),
 ("field in an optional group renamed",R([{"k":"g","ty":R([t("a"),i("n")]),"abs":"null"}]),R([{"k":"g","ty":R([t("Na",was="a"),i("n")]),"abs":"null"}]),[{"from":"/g/a","to":"/g/Na"}]),
 ("conditional field renamed",R([c("m"),t("x",when=["m","a"])]),R([c("m"),t("Nx",was="x",when=["m","a"])]),[{"from":"/x","to":"/Nx"}])]
for n,a,b,m in P:
    for L in "A":
        o=run(L,[(a,b,{"takes":m},[],["rename"],[])])[0]; print(n,L,o.get("gaps"),o.get("lint"),o.get("bad"))

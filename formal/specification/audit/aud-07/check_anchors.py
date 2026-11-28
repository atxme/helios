import sys, re, subprocess, yaml, os
HERE=os.path.dirname(os.path.abspath(__file__))
REPO=os.path.abspath(os.path.join(HERE,"..","..","..",".."))
BASE="fced071d8946c6a9c04ce050b06a9d36b11aafc3"
ypath=sys.argv[1] if len(sys.argv)>1 else os.path.join(HERE,"anchors.yaml")
if not os.path.isabs(ypath): ypath=os.path.join(REPO,ypath)
anchors=yaml.safe_load(open(ypath,encoding="utf-8"))
doc=open(os.path.join(HERE,"AUD-07.md"),encoding="utf-8").read()
def show(rev,f):
    r=subprocess.run(["git","show",f"{rev}:{f}"],cwd=REPO,capture_output=True,text=True)
    return r.stdout.split("\n") if r.returncode==0 else None
fail=0; ids=set(); cache={}; fb=0
for a in anchors:
    i=a["id"]
    if i in ids: print("FAIL dup",i); fail+=1
    ids.add(i)
    q=a["quote"]; f=a["file"]; lo,hi=a["lines"]
    if not 30<=len(q)<=200: print("FAIL len",i,len(q)); fail+=1
    if "\n" in q: print("FAIL multiline",i); fail+=1
    if f not in cache:
        L=show(BASE,f)
        if L is None: L=show("HEAD",f); fb+=1
        cache[f]=L
    L=cache[f]
    if L is None or not any(q in L[n-1] for n in range(lo,hi+1)): print("FAIL quote",i,f,lo,hi); fail+=1
cited=set(re.findall(r"\[((?:R|V|A|C|F)-[A-Za-z0-9-]+)\]",doc))
for c in sorted(cited-ids): print("FAIL cited but undefined",c); fail+=1
for u in sorted(ids-cited): print("FAIL anchor never cited",u); fail+=1
print(f"anchors={len(anchors)} cited={len(cited)} files_from_HEAD_fallback={fb} failures={fail}")
sys.exit(1 if fail else 0)

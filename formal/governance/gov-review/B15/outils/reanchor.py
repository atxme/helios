# Moves the Rust line numbers cited by formal/validation after protocol.rs or transaction.rs changed.
# Run from the repository root with the new sources in the working tree and the old ones at HEAD
# (during `git merge --no-commit`). Rewrites files; review the diff, then run check-all.sh.
# For the B15 deliverables, point the two globs at formal/properties.
import difflib,subprocess,re,glob,sys
F=["crates/heliosd/src/key_negotiation/protocol.rs","crates/heliosd/src/key_negotiation/transaction.rs"]
M={}
for f in F:
    old=subprocess.run(["git","show","HEAD:"+f],capture_output=True,text=True,check=True).stdout.splitlines()
    new=open(f).read().splitlines(); m={}
    for a,b,n in difflib.SequenceMatcher(None,old,new,autojunk=False).get_matching_blocks():
        for i in range(n): m[a+i+1]=b+i+1
    M[f]=(m,old,new)
def mp(f,n):
    return M[f][0].get(n)
bad=[];prose=[];tot=0
for p in sorted(glob.glob("formal/validation/**/*.yaml",recursive=True)+glob.glob("formal/validation/**/*.md",recursive=True)):
    if "/result-" in p: continue
    L=open(p).read().split("\n"); ch=0; cur=None
    for i,l in enumerate(L):
        for f in F:
            if f in l:
                def r(mm):
                    n=int(mm.group(2)); q=mp(f,n)
                    if q is None: bad.append((p,i+1,n)); return mm.group(0)
                    return mm.group(1)+str(q)
                l2=re.sub(r"("+re.escape(f)+r"(?:, line: |` l\. | \| |:))(\d+)",r,l)
                if l2!=l: ch+=1
                l=l2
                if re.fullmatch(r"\s*(- )?file: "+re.escape(f),l):
                    for k in range(i-3,i+4):
                        mm=re.fullmatch(r"(\s*(?:- )?line: )(\d+)",L[k]) if 0<=k<len(L) else None
                        if mm:
                            q=mp(f,int(mm.group(2)))
                            if q is None: bad.append((p,k+1,int(mm.group(2))))
                            else:
                                if k!=i: L[k]=mm.group(1)+str(q); ch+=1
                            break
                for mm in re.finditer(r"\bl\. ?(\d+)(?: (?:et|à) (\d+))?",l):
                    prose.append((p,i+1,mm.group(0),l[:60]))
        L[i]=l
    if ch: tot+=ch; open(p,"w").write("\n".join(L)); print(ch,p)
print("total",tot,"bad",bad); 
for x in prose:
    if "invalid" not in x[0]: print(x)

import hashlib,subprocess,sys,os
R="/home/tad/KLTN/vnu-trust/"
V=R+"frontend/src/lib/verify.ts"; P=R+"frontend/src/pages/Verify.tsx"
sha=lambda p: hashlib.sha256(open(p,'rb').read()).hexdigest()
AUD=["bash","-c","cd %sfrontend && ../backend/node_modules/.bin/tsx scripts/verify-audit85-check.ts 2>&1 | grep -E '^LOI|DAT$|LOI$'"%R]
A2=["bash","-c","cd %se2e-ui && UI_BASE=http://localhost:4180 timeout 200 node a2-verify-default.mjs 2>&1 | grep -E '^(DAT|LOI)'"%R]
M=[("m1",V,"const evOk = Number(e.vcType) === Number(root.vcType);","const evOk = true;",AUD),
("m2",V,'add("issuer", "DID đơn vị cấp còn hoạt động", t.passed, t.detail, { advisory: true, vcId });','add("issuer", "DID đơn vị cấp còn hoạt động", t.passed, t.detail, { vcId });',AUD),
("m3",V,"let v = rootMemo.get(k);","let v: any = undefined;",AUD),
("m4",V,"const MAX_INFLIGHT = 3;","const MAX_INFLIGHT = 100;",AUD),
("m5",V,"const RETRY_WAIT_MS = [300, 700, 1500];","const RETRY_WAIT_MS: number[] = [];",AUD),
("m6",V,"if ((e as { status?: unknown } | null)?.status === 429) return true;","/* m6 */",AUD),
("m7",P,"const [askServer, setAskServer] = useState(false);","const [askServer, setAskServer] = useState(true);",A2)]
only=sys.argv[1:]
for n,f,o,nw,cmd in M:
    if only and n not in only: continue
    before=sha(f); s=open(f,encoding='utf8').read(); assert s.count(o)==1,(n,s.count(o))
    open(f,'w',encoding='utf8').write(s.replace(o,nw))
    try:
        r=subprocess.run(cmd,capture_output=True,text=True,timeout=400)
        out=r.stdout
    finally:
        open(f,'w',encoding='utf8').write(s)
    print("=====",n,"sha khoi phuc khop:",sha(f)==before,"; grep exit",r.returncode)
    print(out.strip()[-1500:]); sys.stdout.flush()

# -*- coding: utf-8 -*-
"""Sinh docs/diagrams/index.html - MOT tep tu chua (nhung moi SVG trong ../svg + inventory)."""
import json, os, re, glob

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.abspath(os.path.join(HERE, ".."))   # index.html + inventory.json o goc
SVGDIR = os.path.join(OUT, "svg")

# Tieu de so do tinh (khong chua con so); cac con so duoc dien tu inventory trong main().
TITLES = {
    "40-lifecycle-did": "Vong doi DID",
    "40-lifecycle-vc-index": "Vong doi mot chi so trong status list",
    "40-lifecycle-root": "Vong doi goc Merkle da neo",
    "40-lifecycle-role-admin": "Vong doi vai tro admin",
    "40-lifecycle-role-issuer": "Vong doi vai tro issuer",
    "40-lifecycle-root-transfer": "Chuyen quyen root (2 buoc)",
}
MODS = []   # ten module, dien trong main() tu inventory


def js(s):
    """Chuoi JS an toan: JSON + chan '</script'."""
    return json.dumps(s, ensure_ascii=False).replace("</", "<\\/")


def nice(name):
    if name in TITLES:
        return TITLES[name]
    if name.startswith("10-callgraph-"):
        rest = name[len("10-callgraph-"):]
        for mod in MODS:
            if rest.startswith(mod):
                grp = rest[len(mod):].lstrip("-").replace("-", " ")
                return "%s%s" % (mod, (" :: " + grp) if grp else "")
    if name.startswith("20-flow-"):
        return name[len("20-flow-"):].replace("__", "::")
    return name


def section(name):
    if name.startswith("00-"):
        return "Tong quan"
    if name.startswith("10-"):
        return "Call graph"
    if name.startswith("20-"):
        return "Luong: entry + noi bo"
    if name.startswith("30-"):
        return "Mo hinh du lieu"
    return "Vong doi"


def main():
    inv = json.load(open(os.path.join(OUT, "inventory.json"), encoding="utf-8"))
    MODS[:] = [m["name"] for m in inv["modules"]]
    TITLES["00-overview"] = "Tong quan %d module" % len(inv["modules"])
    TITLES["30-data-model"] = "Mo hinh du lieu (%d struct)" % sum(len(m["structs"]) for m in inv["modules"])
    names = sorted(os.path.basename(p)[:-4] for p in glob.glob(os.path.join(SVGDIR, "*.svg")))

    svgs = {}
    for n in names:
        s = open(os.path.join(SVGDIR, n + ".svg"), encoding="utf-8").read()
        s = re.sub(r'<\?xml[^>]*\?>', '', s).strip()
        s = s.replace(' style="max-width: ', ' data-maxw="')
        svgs[n] = s

    meta = [{"name": n, "title": nice(n), "sec": section(n)} for n in names]

    html = []
    A = html.append
    A("""<!doctype html>
<html lang="vi">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>So do hop dong Move - VNU-Trust</title>
<style>
  :root{
    --bg:#f6f7f9; --panel:#fff; --ink:#1b1f24; --muted:#5c6773; --line:#dfe3e8;
    --accent:#1f4fb0; --entry:#c0392b; --warn:#b8860b;
    --hl:#ffe27a;
  }
  *{box-sizing:border-box}
  html,body{margin:0;height:100%;font:14px/1.5 -apple-system,"Segoe UI",Roboto,sans-serif;color:var(--ink);background:var(--bg)}
  #app{display:grid;grid-template-columns:300px minmax(0,1fr);height:100%}
  #app > *,.work > *,.bar > *{min-width:0}
  /* ---------- thanh ben ---------- */
  aside{background:var(--panel);border-right:1px solid var(--line);display:flex;flex-direction:column;min-height:0}
  aside header{padding:12px 14px;border-bottom:1px solid var(--line)}
  aside h1{font-size:15px;margin:0 0 2px}
  aside .sub{font-size:11.5px;color:var(--muted)}
  #q{width:100%;margin-top:9px;padding:7px 9px;border:1px solid var(--line);border-radius:6px;font:inherit}
  #qhits{font-size:11.5px;color:var(--muted);margin-top:5px;max-height:148px;overflow:auto}
  #qhits b{color:var(--accent);cursor:pointer;text-decoration:underline}
  nav{overflow:auto;padding:6px 0 20px;flex:1;min-height:0}
  nav .grp{font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);padding:12px 14px 4px;font-weight:700}
  nav a{display:block;padding:5px 14px;color:var(--ink);text-decoration:none;font-size:12.5px;border-left:3px solid transparent;word-break:break-word;overflow-wrap:anywhere;white-space:normal}
  #bcat{display:none}
  nav a:hover{background:#eef2f8}
  nav a.on{background:#e6edfa;border-left-color:var(--accent);font-weight:600}
  /* ---------- khu chinh ---------- */
  main{display:flex;flex-direction:column;min-width:0;min-height:0}
  /* Khu lam viec: so do | panel chi tiet. Panel la MOT COT THAT, khong de len so do. */
  .work{flex:1;display:grid;grid-template-columns:minmax(0,1fr) 0;min-height:0;min-width:0}
  .work.withdet{grid-template-columns:minmax(0,1fr) min(420px,38vw)}
  .bar{display:flex;align-items:center;gap:8px;padding:8px 12px;background:var(--panel);border-bottom:1px solid var(--line);flex-wrap:wrap}
  .bar .name{font-weight:700;font-size:13.5px;margin-right:auto}
  button{font:inherit;padding:4px 10px;border:1px solid var(--line);background:#fff;border-radius:6px;cursor:pointer}
  button:hover{background:#eef2f8}
  #zl{font-variant-numeric:tabular-nums;color:var(--muted);min-width:52px;text-align:right;font-size:12px}
  #stage{overflow:hidden;position:relative;cursor:grab;background:#fff;min-height:0;min-width:0}
  #stage.drag{cursor:grabbing}
  #pan{position:absolute;transform-origin:0 0;left:0;top:0}
  #pan svg{display:block}
  .hl > rect,.hl > polygon,.hl > circle,.hl > path{fill:var(--hl) !important;stroke:#b8860b !important;stroke-width:3px !important}
  /* ---------- panel chi tiet ---------- */
  #det{position:relative;overflow:auto;background:var(--panel);border-left:1px solid var(--line);
       padding:12px 14px;font-size:12.5px;min-width:0;display:none}
  .work.withdet #det{display:block}
  #det h3{margin:0 0 2px;font-size:14px;font-family:ui-monospace,Menlo,Consolas,monospace}
  #det .vis{font-size:11.5px;color:var(--muted);margin-bottom:9px}
  #det x-close{position:absolute;right:9px;top:7px;cursor:pointer;color:var(--muted);font-size:17px;line-height:1}
  #det dl{margin:0}
  #det dt{font-size:10.5px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);margin-top:9px;font-weight:700}
  #det dd{margin:2px 0 0}
  #det code,#det .mono{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:11.5px;word-break:break-all;overflow-wrap:anywhere}
  #det .chip{display:inline-block;max-width:100%;background:#eef2f8;border-radius:4px;padding:1px 5px;margin:1px 3px 1px 0;
             font-family:ui-monospace,Menlo,Consolas,monospace;font-size:11px;cursor:pointer;
             white-space:normal;word-break:break-all;overflow-wrap:anywhere}
  #det .chip:hover{background:#dbe5f5}
  #det .err{background:#fdecea;color:#8a1c1c}
  #det .note{background:#fffbe6;border:1px solid #efe0a0;border-radius:6px;padding:7px 9px;margin-top:9px;font-size:12px}
  #det table{border-collapse:collapse;width:100%;margin-top:3px;table-layout:auto}
  #det td,#det th{white-space:normal;overflow-wrap:anywhere;border-top:1px solid var(--line);padding:3px 4px;vertical-align:top}
  #det td:first-child{min-width:3.4em;font-family:ui-monospace,Menlo,Consolas,monospace;color:#8a1c1c}
  #det .note,#det dd{overflow-wrap:anywhere}
  .empty{color:var(--muted)}
  #hint{position:absolute;left:12px;bottom:10px;max-width:calc(100% - 24px);background:rgba(255,255,255,.93);border:1px solid var(--line);
        border-radius:6px;padding:5px 9px;font-size:11.5px;color:var(--muted)}
  /* ---------- man hinh hep: thanh ben thu thanh khoi tren cung, panel chi tiet xuong duoi so do ---------- */
  @media (max-width:720px){
    html,body{height:auto}
    #app{display:block;height:auto}
    aside{border-right:0;border-bottom:1px solid var(--line)}
    #bcat{display:block;margin:8px 14px}
    aside:not(.open) header .sub,aside:not(.open) #q,aside:not(.open) #qhits,aside:not(.open) nav{display:none}
    aside header{padding:4px 14px}
    aside nav{flex:none;max-height:55vh}
    #qhits{max-height:70px}
    main{display:block}
    .work,.work.withdet{display:block}
    #stage{height:62vh;touch-action:none}
    #det{border-left:0;border-top:1px solid var(--line);max-width:100%;overflow:visible}
    .bar{flex-wrap:wrap}
    .bar .name{flex:1 1 100%;margin-right:0;overflow-wrap:anywhere}
  }
</style>
</head>
<body>
<div id="app">
  <aside id="side">
    <button id="bcat">Danh muc</button>
    <header>
      <h1>So do hop dong Move</h1>
      <div class="sub">VNU-Trust &middot; sinh tu <span class="mono">sources/*.move</span></div>
      <input id="q" placeholder="Tim ten ham, vd: anchor_batch" autocomplete="off">
      <div id="qhits"></div>
    </header>
    <nav id="nav"></nav>
  </aside>
  <main>
    <div class="bar">
      <span class="name" id="title"></span>
      <button id="bdet">Chi tiet</button>
      <button id="bfit">Fit</button>
      <button id="b100">100%</button>
      <button id="bout">&minus;</button>
      <button id="bin">+</button>
      <span id="zl"></span>
    </div>
    <div class="work" id="work">
      <div id="stage">
        <div id="pan"></div>
        <div id="hint">Cuon chuot = zoom &middot; keo = di chuyen &middot; bam vao node ham = chi tiet, node module = mo call graph</div>
      </div>
      <div id="det"><x-close id="dclose">&times;</x-close><div id="dbody"></div></div>
    </div>
  </main>
</div>
<script id="DATA" type="application/json">""")
    A(json.dumps({"inv": inv, "meta": meta}, ensure_ascii=False).replace("</", "<\\/"))
    A("""</script>
<script id="SVGS" type="application/json">""")
    A(json.dumps(svgs, ensure_ascii=False).replace("</", "<\\/"))
    A("""</script>
<script>
"use strict";
const DATA = JSON.parse(document.getElementById("DATA").textContent);
const SVGS = JSON.parse(document.getElementById("SVGS").textContent);
const INV = DATA.inv, META = DATA.meta;

/* ---- chi muc ham ---- */
const FN = {};                       // "mod::fn" -> ham
const BY_NAME = {};                  // "fn"      -> [qualified...]
for (const m of INV.modules) for (const f of m.functions) {
  FN[f.qualified] = f;
  (BY_NAME[f.name] = BY_NAME[f.name] || []).push(f.qualified);
}
const FLOW_OF = {};                  // qualified -> ten so do luong
for (const d of META) if (d.name.startsWith("20-flow-")) FLOW_OF[d.name.slice(8).replace("__","::")] = d.name;

/* ---- thanh ben ---- */
const nav = document.getElementById("nav");
const side = document.getElementById("side");
document.getElementById("bcat").onclick = () => side.classList.toggle("open");
const SECS = ["Tong quan","Call graph","Luong: entry + noi bo","Mo hinh du lieu","Vong doi"];
for (const sec of SECS) {
  const items = META.filter(d => d.sec === sec);
  if (!items.length) continue;
  const h = document.createElement("div");
  h.className = "grp"; h.textContent = sec + " (" + items.length + ")";
  nav.appendChild(h);
  for (const d of items) {
    const a = document.createElement("a");
    a.href = "#" + d.name; a.dataset.name = d.name; a.textContent = d.title;
    a.onclick = e => { e.preventDefault(); show(d.name); };
    nav.appendChild(a);
  }
}

/* ---- zoom / pan ---- */
const stage = document.getElementById("stage"), pan = document.getElementById("pan"), zl = document.getElementById("zl");
let k = 1, tx = 0, ty = 0, natW = 1000, natH = 800, cur = null;
function apply(){ pan.style.transform = `translate(${tx}px,${ty}px) scale(${k})`; zl.textContent = Math.round(k*100) + "%"; }
function fit(){
  const r = stage.getBoundingClientRect();
  k = Math.min((r.width-32)/natW, (r.height-32)/natH);
  if (!isFinite(k) || k <= 0) k = 1;
  k = Math.min(k, 3);
  tx = (r.width - natW*k)/2; ty = (r.height - natH*k)/2;
  apply();
}
function zoomAt(cx, cy, factor){
  const r = stage.getBoundingClientRect(), x = cx - r.left, y = cy - r.top;
  const nk = Math.max(0.05, Math.min(30, k*factor));
  tx = x - (x - tx) * (nk/k); ty = y - (y - ty) * (nk/k); k = nk; apply();
}
stage.addEventListener("wheel", e => { e.preventDefault(); zoomAt(e.clientX, e.clientY, e.deltaY < 0 ? 1.12 : 1/1.12); }, {passive:false});
let dragging = false, px = 0, py = 0, moved = 0;
stage.addEventListener("pointerdown", e => {
  dragging = true; moved = 0; px = e.clientX; py = e.clientY;
  stage.classList.add("drag"); stage.setPointerCapture(e.pointerId);
});
stage.addEventListener("pointermove", e => {
  if (!dragging) return;
  tx += e.clientX - px; ty += e.clientY - py; moved += Math.abs(e.clientX-px) + Math.abs(e.clientY-py);
  px = e.clientX; py = e.clientY; apply();
});
stage.addEventListener("pointerup", () => { dragging = false; stage.classList.remove("drag"); });
document.getElementById("bfit").onclick = fit;
document.getElementById("b100").onclick = () => { k = 1; apply(); };
document.getElementById("bin").onclick = () => { const r = stage.getBoundingClientRect(); zoomAt(r.left+r.width/2, r.top+r.height/2, 1.25); };
document.getElementById("bout").onclick = () => { const r = stage.getBoundingClientRect(); zoomAt(r.left+r.width/2, r.top+r.height/2, 1/1.25); };
window.addEventListener("resize", () => { if (cur) fit(); });

/* ---- mo mot so do ---- */
function qualifiedOf(nodeId){
  // id mermaid: my-svg-flowchart-<nodeId>-<n>; nodeId cua ta = mod__fn
  const m = /^my-svg-flowchart-(.+)-\\d+$/.exec(nodeId);
  if (!m) return null;
  const raw = m[1];
  const i = raw.indexOf("__");
  if (i < 0) return null;
  const q = raw.slice(0, i) + "::" + raw.slice(i+2);
  return FN[q] ? q : null;
}
function show(name, highlight){
  cur = name;
  side.classList.remove("open");
  const d = META.find(x => x.name === name) || {title:name};
  document.getElementById("title").textContent = d.title + "  —  " + name + ".svg";
  pan.innerHTML = SVGS[name] || "<p style='padding:20px'>Khong co SVG.</p>";
  for (const a of nav.querySelectorAll("a")) a.classList.toggle("on", a.dataset.name === name);
  const svg = pan.querySelector("svg");
  if (svg){
    const vb = (svg.getAttribute("viewBox")||"0 0 1000 800").split(/\\s+/).map(Number);
    natW = vb[2] || 1000; natH = vb[3] || 800;
    svg.setAttribute("width", natW); svg.setAttribute("height", natH);
    svg.removeAttribute("data-maxw"); svg.style.maxWidth = "none";
    for (const g of svg.querySelectorAll("g.node")){
      const q = qualifiedOf(g.id || "");
      if (q){ g.style.cursor = "pointer"; g.dataset.q = q;
              g.addEventListener("click", () => { if (moved < 5) detail(q); }); continue; }
      // So do tong quan: node la TEN MODULE -> nhay sang call graph cua module do.
      const mid = /^my-svg-flowchart-([a-z_]+)-\d+$/.exec(g.id || "");
      if (name === "00-overview" && mid){
        const first = META.find(x => x.name.startsWith("10-callgraph-" + mid[1]));
        if (first){ g.style.cursor = "pointer"; g.dataset.mod = mid[1];
                    g.addEventListener("click", () => { if (moved < 5) show(first.name); }); }
      }
    }
  }
  // Mo / dong panel TRUOC khi fit: fit() phai do tren be rong THAT cua #stage.
  if (name.startsWith("20-flow-")) detail(name.slice(8).replace("__","::"), true);
  else hideDetail();
  fit();
  if (highlight) mark(highlight);
  history.replaceState(null, "", "#" + name);
}

/* ---- highlight theo ten ham ---- */
function mark(term){
  const t = term.toLowerCase();
  let n = 0, first = null;
  for (const g of pan.querySelectorAll("g.node")){
    const hit = (g.textContent||"").toLowerCase().includes(t);
    g.classList.toggle("hl", hit);
    if (hit){ n++; first = first || g; }
  }
  if (first){
    const b = first.getBBox ? null : null;
    const r = first.getBoundingClientRect(), s = stage.getBoundingClientRect();
    tx += (s.left + s.width/2) - (r.left + r.width/2);
    ty += (s.top + s.height/2) - (r.top + r.height/2);
    apply();
  }
  return n;
}

/* ---- panel chi tiet ---- */
const det = document.getElementById("det"), dbody = document.getElementById("dbody");
const work = document.getElementById("work");
document.getElementById("dclose").onclick = hideDetail;
/* Mo/dong panel lam #stage rong len hoac hep di. Giu nguyen muc zoom, chi dich
   anh sang de diem dang nhin o giua khung MOI - khong giat ve Fit. */
function setPanel(on){
  const w0 = stage.getBoundingClientRect().width;
  if (work.classList.contains("withdet") === !!on) return;
  work.classList.toggle("withdet", !!on);
  const w1 = stage.getBoundingClientRect().width;
  tx += (w1 - w0) / 2;
  apply();
}
function hideDetail(){ setPanel(false); }
document.getElementById("bdet").onclick = () => {
  if (work.classList.contains("withdet")) hideDetail();
  else if (dbody.innerHTML.trim()) setPanel(true);
};
function esc(s){ return String(s).replace(/[&<>]/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;"}[c])); }
function chips(list, clickable){
  if (!list || !list.length) return '<span class="empty">(khong)</span>';
  return list.map(x => clickable && FN[x]
      ? `<span class="chip" onclick="detail('${x}')">${esc(x)}</span>`
      : `<span class="chip">${esc(x)}</span>`).join("");
}
function detail(q, keepView){
  const f = FN[q];
  if (!f) return;
  const sig = (f.params||[]).map(p => `${p.name}: ${p.type}`).join(", ");
  let h = `<h3>${esc(q)}</h3><div class="vis">${esc(f.visibility)}`
        + (f.acquires.length ? ` &middot; acquires ${esc(f.acquires.join(", "))}` : "") + `</div><dl>`;
  h += `<dt>Chu ky</dt><dd class="mono">fun ${esc(f.name)}(${esc(sig)})`
     + (f.returns.length ? `: (${esc(f.returns.join(", "))})` : "") + `</dd>`;
  h += `<dt>Goi toi (trong goi)</dt><dd>${chips(f.internal_calls, true)}</dd>`;
  h += `<dt>Goi framework</dt><dd>${chips(f.external_calls)}</dd>`;
  h += `<dt>Duoc goi boi</dt><dd>${chips(f.called_by, true)}</dd>`;
  if (f.errors.length){
    h += `<dt>Ma loi (${f.errors.length})</dt><dd><table>`;
    for (const e of f.errors) h += `<tr><td>${e.code}</td><td><b>${esc(e.const)}</b><br>${esc(e.when)}</td></tr>`;
    h += `</table></dd>`;
  } else h += `<dt>Ma loi</dt><dd><span class="empty">khong abort</span></dd>`;
  if (f.events.length) h += `<dt>Event</dt><dd>${chips(f.events)}</dd>`;
  const st = f.state || {};
  if ((st.reads||[]).length) h += `<dt>Doc</dt><dd>${chips(st.reads)}</dd>`;
  if ((st.writes||[]).length) h += `<dt>Ghi</dt><dd>${chips(st.writes)}</dd>`;
  if ((st.creates||[]).length) h += `<dt>Tao resource</dt><dd>${chips(st.creates)}</dd>`;
  if (FLOW_OF[q]) h += `<dt>So do luong</dt><dd><span class="chip" onclick="show('${FLOW_OF[q]}')">${esc(FLOW_OF[q])}</span></dd>`;
  h += `</dl>`;
  if (f.note) h += `<div class="note">${esc(f.note)}</div>`;
  dbody.innerHTML = h;
  setPanel(true);
}
window.detail = detail; window.show = show;

/* ---- tim kiem ---- */
const q = document.getElementById("q"), qhits = document.getElementById("qhits");
q.addEventListener("input", () => {
  const t = q.value.trim().toLowerCase();
  if (!t){ qhits.innerHTML = ""; for (const g of pan.querySelectorAll("g.node")) g.classList.remove("hl"); return; }
  const hits = Object.keys(FN).filter(x => x.toLowerCase().includes(t)).sort().slice(0, 40);
  const n = mark(t);
  qhits.innerHTML = `<div>Trong so do dang mo: <b style="cursor:default;text-decoration:none">${n}</b> node khop.</div>`
    + (hits.length ? hits.map(x =>
        `<div><b onclick="detail('${x}')">${esc(x)}</b>${FLOW_OF[x] ? ` <span class="chip" onclick="show('${FLOW_OF[x]}','${x.split("::")[1]}')">luong</span>` : ""}</div>`
      ).join("") : "<div>Khong co ham nao trung ten.</div>");
});
q.addEventListener("keydown", e => {
  if (e.key !== "Enter") return;
  const t = q.value.trim().toLowerCase();
  const hit = Object.keys(FN).find(x => x.toLowerCase().includes(t));
  if (hit){ detail(hit); if (FLOW_OF[hit]) show(FLOW_OF[hit], hit.split("::")[1]); }
});

/* ---- khoi dong ---- */
show((location.hash||"").slice(1) && SVGS[location.hash.slice(1)] ? location.hash.slice(1) : "00-overview");
</script>
</body>
</html>
""")
    txt = "".join(html)
    p = os.path.join(OUT, "index.html")
    open(p, "w", encoding="utf-8").write(txt)
    print("-> ../index.html  %.1f MB, %d so do, %d ham trong panel chi tiet"
          % (len(txt.encode())/1048576, len(names), sum(len(m["functions"]) for m in inv["modules"])))


if __name__ == "__main__":
    main()

#!/usr/bin/env node
// Kiem bang may: khong nhan nao bi cat / de len nhau trong svg/*.svg (ASCII-only).
//
//   S=<thu muc co node_modules/puppeteer + pptr.json>
//   NODE_PATH=$S/node_modules PPTR=$S/pptr.json node check_labels.mjs [tep.svg ...]
//   node check_labels.mjs --selftest
//
// Quy tac (moi vi pham -> in ra, thoat 1):
//   FOREIGN   co <foreignObject> (nhan phai la <text>)
//   CLIP      bbox cua nhan khong nam trong bbox hinh nen (node/cluster/edgeLabel) chua no, le >= 2px
//   OVERLAP   hai dong nhan thuoc hai <text> khac nhau giao nhau > 2px
//   SPLIT     mot dong chu trong .mmd (tach boi <br/>) khong con nguyen ven trong svg: mermaid tu ngat dong
//             (nhan canh bi ngat o ~200px, khong cau hinh duoc) => dinh danh bi cat giua tu
//   WRAP      mot nhan >= 4 dong ma dong trung binh < 8 ky tu (mermaid ngat tung tu)
import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const MARGIN = 2, OVERLAP_PX = 2;

function loadPuppeteer() {
  const cands = [];
  if (process.env.PUPPETEER_DIR) cands.push(process.env.PUPPETEER_DIR);
  cands.push(path.join(here, 'package.json'));
  if (process.env.NODE_PATH) for (const p of process.env.NODE_PATH.split(':')) cands.push(path.join(p, 'x.js'));
  for (const c of cands) {
    try { return createRequire(c)('puppeteer'); } catch { /* thu tiep */ }
  }
  try { return createRequire(import.meta.url)('puppeteer'); } catch { /* het */ }
  console.error('Khong tim thay puppeteer (dat NODE_PATH=<..>/node_modules).');
  process.exit(2);
}

// Chay TRONG trang: tra ve danh sach vi pham cua svg dang nam trong trang.
function pageCheck(MARGIN, OVERLAP_PX) {
  const svg = document.querySelector('svg');
  const out = [];
  const R = (e) => { const r = e.getBoundingClientRect(); return { l: r.left, t: r.top, r: r.right, b: r.bottom, w: r.width, h: r.height }; };
  const fo = svg.querySelectorAll('foreignObject');
  if (fo.length) out.push({ kind: 'FOREIGN', id: '-', text: '', info: fo.length + ' foreignObject' });

  const texts = [...svg.querySelectorAll('text')].filter((t) => !t.closest('style, defs, marker') && t.textContent.trim());
  const SHAPES = 'rect, path, polygon, circle, ellipse, line, polyline';
  const isShapeOK = (s) => !s.closest('text, marker, defs, .edgePaths, .edgePath, .edge-thickness-normal, .flowchart-link, .transition, .relation, .messageLine0')
    && !s.matches('.flowchart-link, .transition, .relation');
  const BOUNDARY = /\b(nodes|clusters|edgeLabels|edgePaths|root|output)\b/;

  const lineRects = (t) => {
    // dong = <tspan> con truc tiep cua <text> (mermaid: tspan.row, trong do moi tu la mot tspan long)
    const leaves = [...t.children].filter((s) => s.tagName.toLowerCase() === 'tspan' && s.textContent.trim());
    const els = leaves.length ? leaves : [t];
    return els.map((e) => ({ el: e, text: e.textContent.trim(), ...R(e) }));
  };

  const info = [];
  texts.forEach((t, idx) => {
    const lines = lineRects(t);
    const tb = R(t);
    const id = (t.closest('g[id]') || {}).id || ('text#' + idx);
    const label = t.textContent.replace(/\s+/g, ' ').trim().slice(0, 60);
    info.push({ t, lines, tb, id, label, idx });

    // WRAP
    if (lines.length >= 4) {
      const avg = lines.reduce((a, l) => a + l.text.length, 0) / lines.length;
      if (avg < 8) out.push({ kind: 'WRAP', id, text: label, info: lines.length + ' dong, TB ' + avg.toFixed(1) + ' ky tu' });
    }

    // CLIP: tim nhom cha gan nhat co hinh nen
    let g = t.parentElement, box = null, via = '';
    while (g && g !== svg) {
      if (g.tagName.toLowerCase() === 'g' && BOUNDARY.test(g.getAttribute('class') || '') && !g.matches('.node, .cluster, .edgeLabel')) break;
      const shapes = [...g.querySelectorAll(SHAPES)].filter(isShapeOK).filter((s) => {
        const r = s.getBoundingClientRect();
        return r.width > 0 && r.height > 0;
      });
      if (shapes.length) {
        let l = 1e9, tt = 1e9, r = -1e9, b = -1e9;
        for (const s of shapes) { const q = R(s); l = Math.min(l, q.l); tt = Math.min(tt, q.t); r = Math.max(r, q.r); b = Math.max(b, q.b); }
        box = { l, t: tt, r, b }; via = g.getAttribute('class') || g.tagName; break;
      }
      g = g.parentElement;
    }
    if (box) {
      for (const ln of lines.length ? lines : [{ text: label, ...tb }]) {
        const dl = ln.l - box.l, dr = box.r - ln.r, dt = ln.t - box.t, db = box.b - ln.b;
        // le toi thieu: 2px (dung sai lam tron 0.5); tieu de cluster nam sat vien tren theo thiet ke cua mermaid => chi can >= 0
        const mt = /\bcluster\b/.test(via) ? 0 : MARGIN - 0.5, mh = MARGIN - 0.5;
        if (dl < mh || dr < mh || dt < mt || db < mt) {
          out.push({ kind: 'CLIP', id, text: ln.text.slice(0, 60),
            info: 'le trai/phai/tren/duoi = ' + [dl, dr, dt, db].map((x) => x.toFixed(1)).join('/') + 'px; dong ' + ln.w.toFixed(0) + 'x' + ln.h.toFixed(0) + ' trong khung ' + (box.r - box.l).toFixed(0) + 'x' + (box.b - box.t).toFixed(0) + ' (' + via + ')' });
          break;
        }
      }
    }
  });

  // OVERLAP giua dong nhan cua cac <text> khac nhau
  for (let i = 0; i < info.length; i++) {
    for (let j = i + 1; j < info.length; j++) {
      let hit = null;
      for (const a of info[i].lines) {
        for (const b of info[j].lines) {
          const ox = Math.min(a.r, b.r) - Math.max(a.l, b.l);
          const oy = Math.min(a.b, b.b) - Math.max(a.t, b.t);
          if (ox > OVERLAP_PX && oy > OVERLAP_PX) { hit = { a, b, ox, oy }; break; }
        }
        if (hit) break;
      }
      if (hit) out.push({ kind: 'OVERLAP', id: info[i].id + ' <> ' + info[j].id,
        text: '"' + hit.a.text.slice(0, 30) + '" x "' + hit.b.text.slice(0, 30) + '"',
        info: 'giao ' + hit.ox.toFixed(1) + 'x' + hit.oy.toFixed(1) + 'px' });
    }
  }
  return { violations: out, nTexts: texts.length };
}

async function checkFile(browser, file) {
  const page = await browser.newPage();
  await page.setViewport({ width: 1600, height: 1200 });
  const src = fs.readFileSync(file, 'utf8');
  // svg co the dung width=100%: ep kich thuoc theo viewBox de bbox co nghia
  await page.setContent('<!doctype html><html><body style="margin:0;background:#fff">' + src + '</body></html>');
  const vb = await page.evaluate(() => { const s = document.querySelector('svg'); const v = s.viewBox.baseVal; return v && v.width ? { w: v.width, h: v.height } : null; });
  if (vb) await page.evaluate((vb) => { const s = document.querySelector('svg'); s.setAttribute('width', vb.w); s.setAttribute('height', vb.h); s.style.maxWidth = 'none'; }, vb);
  const res = await page.evaluate(pageCheck, MARGIN, OVERLAP_PX);
  const rows = await page.evaluate(() => [...document.querySelectorAll('svg text')].filter((t) => !t.closest('style, defs'))
    .flatMap((t) => { const k = [...t.children].filter((c) => c.tagName.toLowerCase() === 'tspan'); return (k.length ? k : [t]).map((e) => e.textContent.replace(/\s+/g, ' ').trim()); }));
  const mmd = path.join(path.dirname(file), '..', 'mmd', path.basename(file, '.svg') + '.mmd');
  if (fs.existsSync(mmd)) {
    const have = new Set(rows);
    const src = fs.readFileSync(mmd, 'utf8').split('\n').filter((l) => !/^\s*%%/.test(l));
    const seen = new Set();
    for (const l of src) {
      for (const m of l.matchAll(/"([^"]+)"/g)) {
        if (/^(theme|htmlLabels|flowchart|padding|nodeSpacing|rankSpacing|themeVariables|fontFamily|fontSize)$/.test(m[1])) continue;
        for (const r of m[1].split(/<br\s*\/?>/)) {
          const row = r.replace(/\s+/g, ' ').trim();
          if (row && !seen.has(row)) { seen.add(row); if (!have.has(row)) res.violations.push({ kind: 'SPLIT', id: '-', text: row.slice(0, 60), info: 'dong trong .mmd khong xuat hien nguyen ven trong svg (bi ngat?)' }); }
        }
      }
      const n = l.match(/^\s*note \w+ of \w+ : (.*)$/) || l.match(/^\s*\S+ --> \S+ : (.*)$/) || l.match(/^\s*\[\*\] --> \S+ : (.*)$/);
      if (n) for (const r of n[1].split(/<br\s*\/?>/)) {
        const row = r.replace(/\s+/g, ' ').trim();
        if (row && !seen.has(row)) { seen.add(row); if (!have.has(row)) res.violations.push({ kind: 'SPLIT', id: '-', text: row.slice(0, 60), info: 'dong trong .mmd khong xuat hien nguyen ven trong svg (bi ngat?)' }); }
      }
    }
  }
  await page.close();
  return res;
}

const SELFTEST_BAD = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 400 200" width="400" height="200">
<g class="nodes"><g class="node" id="n1"><rect x="20" y="20" width="60" height="30" fill="none" stroke="black"/>
<text x="22" y="40" font-family="DejaVu Sans Mono" font-size="14"><tspan>nhan rat dai tran khung</tspan></text></g>
<g class="node" id="n2"><rect x="200" y="20" width="150" height="60" fill="none" stroke="black"/>
<text x="210" y="45" font-family="DejaVu Sans Mono" font-size="14"><tspan>chong len nhau</tspan></text>
<text x="215" y="48" font-family="DejaVu Sans Mono" font-size="14"><tspan>chong len nhau</tspan></text></g>
<g class="node" id="n3"><rect x="20" y="100" width="90" height="90" fill="none" stroke="black"/>
<text x="25" y="115" font-size="12"><tspan x="25" dy="0">a</tspan><tspan x="25" dy="14">b</tspan><tspan x="25" dy="14">c</tspan><tspan x="25" dy="14">d</tspan><tspan x="25" dy="14">e</tspan></text></g></g></svg>`;
const SELFTEST_GOOD = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 400 100" width="400" height="100">
<g class="nodes"><g class="node" id="g1"><rect x="10" y="10" width="300" height="50" fill="none" stroke="black"/>
<text x="20" y="40" font-family="DejaVu Sans Mono" font-size="14"><tspan>nhan vua khung</tspan></text></g></g></svg>`;

async function selftest(puppeteer, launch) {
  const dir = fs.mkdtempSync(path.join(process.env.TMPDIR || '/tmp', 'chk-'));
  fs.mkdirSync(path.join(dir, 'svg')); fs.mkdirSync(path.join(dir, 'mmd'));
  const bad = path.join(dir, 'svg', 'bad.svg'), good = path.join(dir, 'svg', 'good.svg');
  fs.writeFileSync(bad, SELFTEST_BAD); fs.writeFileSync(good, SELFTEST_GOOD);
  fs.writeFileSync(path.join(dir, 'mmd', 'bad.mmd'), 'flowchart TD\n  A["nhan co trong svg<br/>dong nay bi mermaid ngat mat"]\n');
  fs.writeFileSync(path.join(dir, 'mmd', 'good.mmd'), 'flowchart TD\n  A["nhan vua khung"]\n');
  const browser = await puppeteer.launch(launch);
  let ok = true;
  try {
    const rb = await checkFile(browser, bad), rg = await checkFile(browser, good);
    const kinds = new Set(rb.violations.map((v) => v.kind));
    for (const k of ['CLIP', 'OVERLAP', 'WRAP', 'SPLIT']) {
      const has = kinds.has(k); ok = ok && has;
      console.log((has ? 'OK   ' : 'LOI  ') + 'selftest: SVG xau phai bi bao ' + k);
    }
    const clean = rg.violations.length === 0; ok = ok && clean;
    console.log((clean ? 'OK   ' : 'LOI  ') + 'selftest: SVG sach phai 0 vi pham (co ' + rg.violations.length + ')');
    for (const v of rb.violations) console.log('       [bat duoc] ' + v.kind + ' ' + v.id + ' "' + v.text + '" ' + v.info);
  } finally { await browser.close(); fs.rmSync(dir, { recursive: true, force: true }); }
  console.log(ok ? 'SELFTEST: DAT (kiem tra chuyen do dung cho)' : 'SELFTEST: HONG - bo kiem tra khong bat duoc loi co chu y');
  process.exit(ok ? 0 : 1);
}

const args = process.argv.slice(2);
const puppeteer = loadPuppeteer();
const launch = { headless: true, args: ['--no-sandbox'] };
if (process.env.PPTR) Object.assign(launch, JSON.parse(fs.readFileSync(process.env.PPTR, 'utf8')));
launch.headless = true;

if (args.includes('--selftest')) await selftest(puppeteer, launch);

const svgDir = path.join(here, '..', 'svg');
let files = args.filter((a) => !a.startsWith('--'));
if (!files.length) files = fs.readdirSync(svgDir).filter((f) => f.endsWith('.svg')).sort().map((f) => path.join(svgDir, f));
const browser = await puppeteer.launch(launch);
let total = 0, nfiles = 0, bad = 0;
try {
  for (const f of files) {
    const { violations, nTexts } = await checkFile(browser, f);
    nfiles++; total += violations.length;
    if (violations.length) bad++;
    console.log((violations.length ? 'LOI ' : 'OK  ') + path.basename(f) + '  (' + nTexts + ' nhan, ' + violations.length + ' vi pham)');
    for (const v of violations) console.log('     ' + v.kind + '  ' + v.id + '  "' + v.text + '"  ' + v.info);
  }
} finally { await browser.close(); }
console.log('----- ' + nfiles + ' svg, ' + bad + ' svg co loi, ' + total + ' vi pham');
process.exit(total ? 1 : 0);

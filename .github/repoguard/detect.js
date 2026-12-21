// RepoGuard - detection and cleaning rules (no external dependencies).
//
// The malware family seen so far:
//   1. a loader file (named `init`, `initiate`, or anything else) whose
//      obfuscated payload sits after a long run of whitespace
//   2. "node <loader> && " prefixed to npm scripts so the loader runs on
//      dev/build/start (sometimes twice: "node initiate && node initiate &&")
//   3. the same payload appended to other code files (tailwind/postcss/eslint/
//      vite/next config, App.js, any .js/.ts) so it runs when that file loads
//   4. `config.bat` added to .gitignore (the dropped Windows file stays hidden)
//   5. a VS Code task that runs automatically when the folder opens
//   6. the decoded payload ("EtherHiding"): reads attacker server addresses from
//      an Ethereum transaction, downloads more code and runs it in a hidden,
//      detached `node -i` process
//
// Nothing here depends on a file name. Hidden code is found several ways:
//   - a line of code, then 150+ blank characters (spaces, tabs, or Unicode
//     spaces), then more code (the hiding trick)
//   - long runs of invisible Unicode characters (variation selectors, tag
//     characters, zero-width): code that editors do not show at all
//   - obfuscated code: obfuscator traits (string-array rotation
//     `while(!![]){try{`, `_0x` names, hundreds of hex literals, huge encoded
//     strings, eval/Function of decoded text, `}(global,require)` ending)
//   - known fingerprints of this campaign (see IOCS)
// Obfuscated code that also touches Node (require/process/child_process) is
// removed automatically. Obfuscated browser code (often a vendor library) is
// only reported for review.
//
// SAFETY: this module only READS text. It never runs, imports or evaluates
// the code it looks at.

const fs = require("fs");
const path = require("path");

// Blank characters an attacker can use for the "push code off-screen" trick.
const BLANK = "[ \\t\\u00a0\\u1680\\u2000-\\u200a\\u202f\\u205f\\u3000\\ufeff\\u200b-\\u200d\\u2060]";
const WS_GAP = new RegExp(`${BLANK}{150,}(?=\\S)`);
const TRAILING_BLANK = new RegExp(`${BLANK}+$`);
// Invisible code: variation selectors (U+FE00-FE0F, U+E0100-E01EF), tag
// characters (U+E0000-E007F) and zero-width characters. 20+ in a row never
// happens in real code.
const INVISIBLE_RUN = /(?:[\uFE00-\uFE0F\u200B-\u200D\u2060\u2061-\u2064]|\uDB40[\uDC00-\uDDEF]){20,}/g;
const CODE_EXT = /\.(c|m)?(j|t)sx?$|\.(vue|svelte|astro)$/i;
const SKIP_DIRS = new Set(["node_modules", ".git", ".pnpm-store", ".yarn", ".next", ".nuxt", ".turbo", ".cache", ".parcel-cache", "coverage", "vendor", "__pycache__", ".venv", "venv", ".npm", "npm-cache", ".npm-cache", "_cacache", "pnpm-store", "bower_components"]);
const SKIP_NAMES = /^(license|licence|readme|changelog|authors|contributors|notice|copying|makefile|dockerfile|procfile|gemfile|rakefile|vagrantfile|jenkinsfile|codeowners|caddyfile|brewfile|podfile)$/i;
const MAX_FILE = 3 * 1024 * 1024;
const MIN_OBF_LINE = 1500;
const OBF_THRESHOLD = 5;

// ---------- known fingerprints of this campaign ----------
// Each one alone is enough: legit code never contains them.
const IOCS = [
  { re: /var\s+z\s*=\s*['"][^'"\n]{0,20}\*[0-9]['"]\s*;\s*\(function\s*\(/, why: "loader start marker (short var z string, then a function)" },
  { re: /global\s*\[\s*['"]r['"]\s*\]\s*=\s*require\b/, why: "stores require in global['r'] (payload loader)" },
  { re: /global\s*\[\s*['"]_V['"]\s*\]\s*=/, why: "payload version marker global['_V']" },
  // (built from parts so this file itself never contains the fingerprint)
  { re: new RegExp(["0x1eef0849", "eda15d87f6", "4e51c73c84", "42cf3c8bcef3"].join(""), "i"), why: "Ethereum address used to hide the attacker's servers" },
  { re: /['"]\/0x\/(?:cls|ls)['"]|:\d+\/0x\/(?:cls|ls)\b/, why: "download path /0x/cls or /0x/ls" },
  { re: new RegExp(["x-pay", "load-b64"].join(""), "i"), why: "payload download header" },
  { re: /spawn\s*\(\s*['"]node['"]\s*,\s*\[\s*['"]-i['"]\s*\][\s\S]{0,200}detached\s*:\s*true/, why: "starts a hidden, detached `node -i` process" },
];
function iocHits(s) {
  const out = [];
  for (const i of IOCS) if (i.re.test(s)) out.push(i.why);
  return out;
}

// ---------- obfuscation scoring ----------

const ROTATE = /while\s*\(\s*!!\s*\[\s*\]\s*\)\s*\{\s*try\s*\{/;
const GLOBAL_REQ = /\}\s*\(\s*(global|globalThis|this|window)\s*,\s*require\s*\)\s*\)?\s*;?\s*$/;
const EVAL_CALL = /\beval\s*\(|\bnew\s+Function\s*\(|\bFunction\s*\(\s*['"`]|\[\s*['"]constructor['"]\s*\]\s*\(/;
const DECODE = /\batob\s*\(|Buffer\.from\s*\([^)]{0,200}['"](base64|hex)['"]|fromCharCode|TextDecoder/;
const LONG_STR = /(["'`])[A-Za-z0-9+/=_$\\-]{3000,}\1/;
const NODEISH = /\brequire\b|\bprocess\s*[.[]|child_process|\bglobal\s*[,.)[]|\bimport\s*\(|createRequire/;

/** Scores how much a piece of code looks like obfuscated malware. */
function obfuscationScore(s) {
  // Strong traits are specific to obfuscators; weak ones also appear in normal
  // minified libraries, so they only add weight to a strong trait.
  let score = 0;
  let strong = 0;
  const reasons = [];
  const add = (n, why, isStrong) => { score += n; reasons.push(why); if (isStrong) strong++; };
  if (ROTATE.test(s)) add(5, "string-array rotation", true);
  const ids = new Set(s.match(/\b_0x[0-9a-f]{4,}\b/gi) || []);
  if (ids.size >= 10) add(4, `${ids.size} _0x names`, true);
  if (GLOBAL_REQ.test(s)) add(3, "ends with (global, require)", true);
  const noise = (s.match(/parseInt\s*\(\s*-?0x[0-9a-f]+\s*\)/gi) || []).length;
  if (noise >= 40) add(3, `${noise} parseInt(0x..) noise`, true);
  const ioc = iocHits(s);
  if (ioc.length) add(10, `known malware fingerprint: ${ioc[0]}`, true);
  const hex = (s.match(/\b0x[0-9a-f]+\b/gi) || []).length;
  if (hex >= 150 && (hex * 1000) / s.length >= 4) add(3, `${hex} hex numbers`);
  const esc = (s.match(/\\x[0-9a-f]{2}|\\u[0-9a-f]{4}/gi) || []).length;
  if (esc >= 150) add(1, `${esc} escaped chars`);
  if (LONG_STR.test(s)) add(2, "huge encoded string");
  if (EVAL_CALL.test(s) && DECODE.test(s)) add(2, "runs decoded text");
  if (!strong) score = Math.min(score, OBF_THRESHOLD - 1);
  return { score, reasons, nodeish: NODEISH.test(s) || ioc.length > 0 };
}

// ---------- pure text helpers ----------

/** Lines that carry code hidden after a long blank gap. */
function isGapLine(line) {
  if (line.length < 450) return false;
  const m = WS_GAP.exec(line);
  return !!m && line.length - (m.index + m[0].length) > 300;
}

function findPayloadLines(text) {
  const hits = [];
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) if (isGapLine(lines[i])) hits.push({ line: i + 1, length: lines[i].length });
  return hits;
}

/** Long lines that are obfuscated code, and any line with a known fingerprint. */
function findObfuscatedLines(text) {
  const hits = [];
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (isGapLine(line)) continue;
    if (line.length < MIN_OBF_LINE && !iocHits(line).length) continue;
    const r = obfuscationScore(line);
    if (r.score >= OBF_THRESHOLD) hits.push({ line: i + 1, length: line.length, ...r });
  }
  return hits;
}

function findInvisible(text) {
  const hits = [];
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    INVISIBLE_RUN.lastIndex = 0;
    const m = lines[i].match(INVISIBLE_RUN);
    if (m) hits.push({ line: i + 1, length: m.reduce((n, x) => n + x.length, 0) });
  }
  return hits;
}
const stripInvisible = (text) => text.replace(INVISIBLE_RUN, "");

// Where an obfuscated blob usually starts when glued onto a legit line.
const BLOB_START = /(?:var|let|const)\s+[\w$]+\s*=\s*['"][^'"]{0,40}['"]\s*;\s*\(function\s*\(|\(function\s*\(\s*[\w$]+\s*,\s*[\w$]+\s*\)\s*\{\s*(?:var|const|let)\s+[\w$]+\s*=|\(function\s*\(\s*\)\s*\{\s*(?:var|const|let)\s+_0x/;

/** Returns what to keep of a malicious line ("" = drop the whole line). */
function cleanLine(line) {
  const g = WS_GAP.exec(line);
  if (g && line.length - (g.index + g[0].length) > 300) return line.slice(0, g.index).replace(TRAILING_BLANK, "");
  const m = BLOB_START.exec(line);
  if (m && m.index > 0) {
    const keep = line.slice(0, m.index).replace(/[ \t;]*$/, (t) => (t.includes(";") ? ";" : ""));
    if (obfuscationScore(keep).score < OBF_THRESHOLD) return keep;
  }
  return "";
}

/** True when a line must go (or be cut back). */
function isBadLine(line, obfuscated) {
  if (isGapLine(line)) return true;
  if (!obfuscated) return false;
  if (line.length < MIN_OBF_LINE && !iocHits(line).length) return false;
  const r = obfuscationScore(line);
  return r.score >= OBF_THRESHOLD && r.nodeish;
}

/**
 * Removes hidden payloads: gap lines are cut back to the code before the gap;
 * obfuscated Node lines are cut at the blob start or dropped; invisible-code
 * runs are removed. Keeps line endings.
 */
function stripPayload(text, { obfuscated = true } = {}) {
  const parts = stripInvisible(text).split(/(\r?\n)/); // separators at odd indexes
  const out = [];
  for (let i = 0; i < parts.length; i += 2) {
    const line = parts[i];
    if (!isBadLine(line, obfuscated)) { out.push(line); if (i + 1 < parts.length) out.push(parts[i + 1]); continue; }
    const keep = cleanLine(line);
    if (keep.trim()) { out.push(keep); if (i + 1 < parts.length) out.push(parts[i + 1]); }
    // a dropped line takes its newline with it
  }
  return out.join("");
}

// ---------- package.json ----------
// "node <file> && " (or ;, ||, &) in npm scripts. Which targets are bad is
// decided with the file tree (a target that is a loader file, whatever its name).
const NODE_RUN = /\bnode\s+((?:\.{1,2}\/)?[\w.][\w.\/-]*)\s*(&&|\|\||;|&(?!&))\s*/g;
function nodeRunTargets(text) {
  const out = [];
  let m;
  NODE_RUN.lastIndex = 0;
  while ((m = NODE_RUN.exec(text))) out.push(m[1]);
  return [...new Set(out)];
}
// Names this campaign used. Only flagged on their own when the file is missing
// or is a loader; `node init.js` of a real init.js file is left alone.
const LOADER_NAMES = /^(\.\/)?(init|initiate)(\.c?js)?$/;
const isInitTarget = (t) => LOADER_NAMES.test(t);
const hasNodeInit = (text) => nodeRunTargets(text).some(isInitTarget);
function cleanPackageJson(text, targets) {
  const bad = new Set(targets && targets.length ? targets : nodeRunTargets(text).filter(isInitTarget));
  NODE_RUN.lastIndex = 0;
  return text.replace(NODE_RUN, (all, t) => (bad.has(t) ? "" : all));
}

// ---------- other small files ----------
const GITIGNORE_BAT = /^[ \t]*\/?config\.bat[ \t]*$/im;
function cleanGitignore(text) {
  const parts = text.split(/(\r?\n)/);
  const out = [];
  for (let i = 0; i < parts.length; i += 2) {
    if (/^[ \t]*\/?config\.bat[ \t]*$/i.test(parts[i])) continue; // drop line and its newline
    out.push(parts[i]);
    if (i + 1 < parts.length) out.push(parts[i + 1]);
  }
  return out.join("");
}

const TASK_AUTORUN = /"runOn"\s*:\s*"folderOpen"/;
const cleanTasks = (text) => text.replace(/"runOn"\s*:\s*"folderOpen"/g, '"runOn": "default"');

const AUTO_TASKS_ON = /"task\.allowAutomaticTasks"\s*:\s*"on"/;
const cleanVscodeSettings = (text) => text.replace(/"task\.allowAutomaticTasks"\s*:\s*"on"/g, '"task.allowAutomaticTasks": "off"');

// GitHub workflow that sends secrets somewhere (a common follow-up of token theft).
// Dumping every secret at once, or one line that both reads a secret and sends it out.
const WF_DUMP = /toJSON\s*\(\s*secrets\s*\)/i;
const WF_SEND_LINE = /^(?=.*\$\{\{\s*secrets\.)(?=.*\b(curl|wget|Invoke-WebRequest|Invoke-RestMethod)\b.*https?:\/\/(?!127\.0\.0\.1|localhost|github\.com|api\.github\.com)).*$/im;

const LOADER_SIG = (t) => /ensureDir\s*\(/.test(t) && /['"]\.tmp['"]/.test(t);
/** True when nothing meaningful is left once the payload is gone. */
function isLeftoverEmpty(t) {
  const code = t
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/^\s*\/\/.*$/gm, "")
    .replace(/^\s*#!.*$/m, "")
    .replace(/['"]use strict['"];?/g, "")
    .trim();
  return code.length === 0;
}

/** Files worth reading: JS/TS-like code and extensionless files (node runs those too). */
function isScannable(base) {
  if (CODE_EXT.test(base)) return !/\.map$/i.test(base);
  if (base.includes(".") || SKIP_NAMES.test(base)) return false;
  return true;
}
const isWorkflow = (rel) => /(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i.test(rel);
/** Every file name analyzeContent wants to see. */
const isRelevant = (rel) => {
  const base = rel.split("/").pop();
  return base === "package.json" || base === ".gitignore" || base === "tasks.json" || base === "settings.json" || /^config\.bat$/i.test(base) || isWorkflow(rel) || isScannable(base);
};

const looksBinary = (text) => text.slice(0, 8000).includes("\u0000");

/**
 * Checks one file's content. `rel` is the path relative to the project root
 * using forward slashes. Returns findings: { file, type, detail, fixable }.
 */
function analyzeContent(rel, text) {
  const base = rel.split("/").pop();
  const out = [];
  if (/^config\.bat$/i.test(base)) {
    out.push({ file: rel, type: "dropper", detail: "config.bat (file dropped by the malware)", fixable: true });
    return out;
  }
  if (base === "package.json") {
    const t = nodeRunTargets(text).filter(isInitTarget);
    if (t.length) out.push({ file: rel, type: "node-init", detail: `npm scripts run the loader first ("node ${t.join('", "node ')}")`, fixable: true, targets: t });
    return out;
  }
  if (base === ".gitignore") {
    if (GITIGNORE_BAT.test(text)) out.push({ file: rel, type: "gitignore-bat", detail: "config.bat hidden by .gitignore", fixable: true });
    return out;
  }
  if (rel.includes(".vscode/") && base === "tasks.json") {
    if (TASK_AUTORUN.test(text)) out.push({ file: rel, type: "vscode-autorun", detail: "VS Code task runs automatically when the folder opens", fixable: true });
    return out;
  }
  if (rel.includes(".vscode/") && base === "settings.json") {
    if (AUTO_TASKS_ON.test(text)) out.push({ file: rel, type: "vscode-settings", detail: '"task.allowAutomaticTasks": "on" lets this folder run tasks when opened', fixable: true });
    return out;
  }
  if (isWorkflow(rel)) {
    if (/repoguard/i.test(text)) return out; // our own guard workflow
    if (WF_DUMP.test(text) || WF_SEND_LINE.test(text)) out.push({ file: rel, type: "workflow-exfil", detail: "GitHub workflow sends secrets to an outside server - check who added it", fixable: false });
    return out;
  }
  if (!isScannable(base) || looksBinary(text)) return out;

  const gap = findPayloadLines(text);
  const obf = findObfuscatedLines(text);
  const inv = findInvisible(text);
  const obfNode = obf.filter((h) => h.nodeish);
  const obfOther = obf.filter((h) => !h.nodeish);

  if (gap.length || obfNode.length || inv.length) {
    const rest = stripPayload(text);
    const all = [...gap, ...obfNode, ...inv];
    const lines = [...new Set(all.map((h) => h.line))].sort((a, b) => a - b);
    const size = Math.max(...all.map((h) => h.length));
    const how = [
      gap.length ? "hidden after blank space" : "",
      obfNode.length ? `obfuscated (${obfNode[0].reasons.join(", ")})` : "",
      inv.length ? "invisible Unicode characters" : "",
    ].filter(Boolean).join(" + ");
    if (LOADER_SIG(rest) || isLeftoverEmpty(rest) || iocHits(text).length >= 2) {
      out.push({ file: rel, type: "loader", detail: `malware loader file - ${how}, ${size} chars (delete)`, fixable: true });
    } else {
      out.push({ file: rel, type: "payload", detail: `malicious code ${how} (line ${lines.join(", ")}, ${size} chars)`, fixable: true });
    }
  } else if (isInitTarget(base) && LOADER_SIG(text)) {
    out.push({ file: rel, type: "loader", detail: "malware loader file (delete)", fixable: true });
  }

  if (obfOther.length) {
    out.push({ file: rel, type: "obfuscated", detail: `obfuscated code, line ${obfOther.map((h) => h.line).join(", ")} (${obfOther[0].reasons.join(", ")}) - probably a vendor/browser library, check it`, fixable: false });
  } else if (!gap.length && !obf.length && !inv.length && text.length >= 5000 && text.length <= MAX_FILE) {
    // obfuscated code spread over many short lines
    const r = obfuscationScore(text);
    if (r.score >= OBF_THRESHOLD + 2) {
      out.push({ file: rel, type: "obfuscated", detail: `whole file is obfuscated (${r.reasons.join(", ")})${r.nodeish ? " and uses Node" : ""} - check it`, fixable: false });
    }
  }
  return out;
}

// In ES-module files the malware also adds this header so its payload can call
// require(). Once the payload is gone the header is dead code, and when the
// file was infected twice the duplicate import even breaks the build.
const HDR_IMPORT = /^\uFEFF?[ \t]*import\s*\{\s*createRequire\s*\}\s*from\s*['"](?:node:)?module['"]\s*;?[ \t]*$/;
const HDR_CONST = /^\uFEFF?[ \t]*const\s+require\s*=\s*createRequire\s*\(\s*import\.meta\.url\s*\)\s*;?[ \t]*$/;
function removeInjectedHeader(text) {
  const parts = text.split(/(\r?\n)/);
  const lines = []; // [line, eol]
  for (let i = 0; i < parts.length; i += 2) lines.push([parts[i], parts[i + 1] || ""]);
  const isHdr = (l) => HDR_IMPORT.test(l) || HDR_CONST.test(l);
  if (!lines.some(([l]) => isHdr(l))) return text;
  const body = lines.filter(([l]) => !isHdr(l)).map(([l]) => l).join("\n");
  if (/\brequire\s*[.(]|\bcreateRequire\b/.test(body)) return text; // the file really uses require
  const bom = text.startsWith("\uFEFF") ? "\uFEFF" : "";
  const kept = [];
  let i = 0;
  // drop header lines and the blank lines right after them, at the top of the file
  while (i < lines.length && (isHdr(lines[i][0]) || !lines[i][0].replace(/\uFEFF/g, "").trim())) i++;
  for (; i < lines.length; i++) if (!isHdr(lines[i][0])) kept.push(lines[i]);
  const out = kept.map(([l, e]) => l.replace(/\uFEFF/g, "") + e).join("");
  return bom + out;
}

/** Returns the cleaned text for a finding, or null to delete the file. */
function cleanContent(type, text, finding = {}) {
  switch (type) {
    case "loader": return null;
    case "dropper": return null;
    case "node-init": return cleanPackageJson(text, finding.targets);
    case "gitignore-bat": return cleanGitignore(text);
    case "vscode-autorun": return cleanTasks(text);
    case "vscode-settings": return cleanVscodeSettings(text);
    case "payload": return removeInjectedHeader(stripPayload(text));
    default: throw new Error(`no automatic fix for ${type}`);
  }
}

/**
 * Analyzes a set of files. `entries` = [{ rel, size }], `read(rel)` returns the
 * text (or null). Works the same for a folder on disk and for a git tree, so
 * branches can be scanned without checking them out. Also links npm scripts to
 * loader files found in the same tree, whatever the loader is called.
 */
function analyzeEntries(entries, read, { onFile } = {}) {
  const findings = [];
  const packages = [];
  const present = new Set(entries.map((e) => e.rel));
  for (const e of entries) {
    if (!isRelevant(e.rel)) continue;
    if (e.size > MAX_FILE || e.size === 0) continue;
    const text = read(e.rel);
    if (text == null) continue;
    if (onFile) onFile(e.rel);
    if (e.rel.split("/").pop() === "package.json") packages.push({ rel: e.rel, text });
    findings.push(...analyzeContent(e.rel, text));
  }

  // npm scripts that run a loader file, whatever its name
  const loaders = new Set(findings.filter((f) => f.type === "loader").map((f) => f.file));
  for (const pkg of packages) {
    const dir = path.posix.dirname(pkg.rel);
    const bad = nodeRunTargets(pkg.text).filter((t) => {
      const target = path.posix.normalize(path.posix.join(dir === "." ? "" : dir, t));
      if (loaders.has(target) || loaders.has(`${target}.js`) || loaders.has(`${target}.cjs`)) return true;
      // init / initiate with no real file behind it (deleted or gitignored loader)
      if (isInitTarget(t)) return !(present.has(target) || present.has(`${target}.js`) || present.has(`${target}.cjs`)) || loaders.has(target);
      return false;
    });
    const existing = findings.find((f) => f.file === pkg.rel && f.type === "node-init");
    if (!bad.length) {
      if (existing) findings.splice(findings.indexOf(existing), 1); // a real init.js, not a loader
      continue;
    }
    const detail = `npm scripts run the loader first ("node ${bad.join('", "node ')}")`;
    if (existing) Object.assign(existing, { targets: bad, detail });
    else findings.push({ file: pkg.rel, type: "node-init", detail, fixable: true, targets: bad });
  }
  return findings;
}

// ---------- file system ----------

/** Walks a folder and analyzes every relevant file. */
function analyzeTree(root, { onFile } = {}) {
  const entries = [];
  const evidence = [];
  const extra = [];
  const walk = (dir, depth) => {
    let list;
    try { list = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of list) {
      const full = path.join(dir, e.name);
      const rel = path.relative(root, full).split(path.sep).join("/");
      if (e.isDirectory()) {
        if (e.name === ".git") { checkGitHooks(full, rel, extra); continue; }
        if (SKIP_DIRS.has(e.name)) continue;
        if (e.name === ".tmp" && depth <= 3) {
          let empty = false; try { empty = fs.readdirSync(full).length === 0; } catch {}
          if (empty) evidence.push({ file: rel, type: "evidence", detail: "empty .tmp folder (created when the loader ran)", fixable: false });
        }
        walk(full, depth + 1);
        continue;
      }
      if (!e.isFile() || !isRelevant(rel)) continue;
      let st; try { st = fs.statSync(full); } catch { continue; }
      entries.push({ rel, size: st.size });
    }
  };
  walk(root, 0);
  const read = (rel) => { try { return fs.readFileSync(path.join(root, ...rel.split("/")), "utf8"); } catch { return null; } };
  const findings = analyzeEntries(entries, read, { onFile });
  return { findings: [...findings, ...extra], evidence };
}

/** Custom git hooks are reported for review only (husky etc. are legit). */
function checkGitHooks(gitDir, relGit, findings) {
  const hooks = path.join(gitDir, "hooks");
  let names = [];
  try { names = fs.readdirSync(hooks); } catch { return; }
  for (const n of names) {
    if (n.endsWith(".sample")) continue;
    let text = "";
    try { text = fs.readFileSync(path.join(hooks, n), "utf8"); } catch {}
    if (/RepoGuard hook/.test(text)) continue; // our own guard hook
    const suspicious = findPayloadLines(text).length > 0 || findObfuscatedLines(text).length > 0 || iocHits(text).length > 0 ||
      /node\s+init|curl |wget |powershell|Invoke-WebRequest/i.test(text);
    findings.push({ file: `${relGit}/hooks/${n}`, type: suspicious ? "git-hook-suspicious" : "git-hook", detail: suspicious ? "git hook with suspicious commands - review" : "custom git hook - review", fixable: false });
  }
}

/** Applies fixes for the given findings under root. Originals go to quarantineDir. */
function cleanTree(root, findings, quarantineDir) {
  const done = [];
  // deletions last, so a file with several findings is edited before it goes
  const order = [...findings].filter((f) => f.fixable).sort((a, b) => (cleansToNull(a) ? 1 : 0) - (cleansToNull(b) ? 1 : 0));
  for (const f of order) {
    const full = path.join(root, ...f.file.split("/"));
    if (!fs.existsSync(full)) continue;
    const original = fs.readFileSync(full);
    if (quarantineDir) quarantine(quarantineDir, f.file, original);
    const result = cleanContent(f.type, original.toString("utf8"), f);
    if (result === null) fs.unlinkSync(full);
    else fs.writeFileSync(full, result, "utf8");
    done.push(f);
  }
  return done;
}
const cleansToNull = (f) => f.type === "loader" || f.type === "dropper";

/**
 * Saves an original file in quarantine. A ".quarantined" suffix is added so
 * the copy can never be run or picked up by node by accident.
 */
function quarantine(dir, rel, content) {
  const q = path.join(dir, ...rel.split("/")) + ".quarantined";
  fs.mkdirSync(path.dirname(q), { recursive: true });
  if (!fs.existsSync(q)) fs.writeFileSync(q, content);
  return q;
}

module.exports = {
  obfuscationScore, iocHits, findPayloadLines, findObfuscatedLines, findInvisible, stripPayload, analyzeContent, cleanContent,
  analyzeEntries, analyzeTree, cleanTree, cleansToNull, quarantine, isRelevant, hasNodeInit, nodeRunTargets, isScannable,
  AUTO_TASKS_ON, TASK_AUTORUN, CODE_EXT, MAX_FILE, OBF_THRESHOLD, SKIP_DIRS,
};

// RepoGuard CI guard (runs in GitHub Actions on every push).
// Clean code: the job passes. Malware: it is removed with a new commit pushed
// to the same branch, and the job then fails on purpose so GitHub emails the
// owner. Detection rules: detect.js (same as the RepoGuard tool on the PC).
// Nothing from the repository is run: files are only read as text.
const { execFileSync } = require("child_process");
const detect = require("./detect.js");

const root = process.env.GITHUB_WORKSPACE || process.cwd();
const branch = process.env.GITHUB_REF_NAME;
const git = (...args) => execFileSync("git", args, { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });

// the guard's own files are not scanned (they describe the malware on purpose)
const scan = () => detect.analyzeTree(root).findings.filter((f) => !f.type.startsWith("git-hook") && !f.file.startsWith(".github/repoguard/"));
const found = scan();
for (const f of found.filter((x) => !x.fixable)) console.log(`::warning file=${f.file}::${f.detail}`);
const bad = found.filter((f) => f.fixable);
if (!bad.length) {
  console.log("RepoGuard: no malware found.");
  process.exit(0);
}
for (const f of bad) console.log(`::error file=${f.file}::MALWARE: ${f.detail}`);

detect.cleanTree(root, bad, null);
const left = scan().filter((f) => f.fixable);
if (left.length) {
  console.log(`::error::RepoGuard could not remove: ${left.map((f) => f.file).join(", ")}`);
  process.exit(1);
}

git("config", "user.name", "RepoGuard");
git("config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com");
git("add", "-A");
git("commit", "-q", "-m", `security: remove injected malware (RepoGuard CI)\n\n${bad.map((f) => `- ${f.file}: ${f.detail}`).join("\n")}`);
try {
  git("push", "-q", "origin", `HEAD:refs/heads/${branch}`);
} catch (e) {
  // Someone pushed again meanwhile: that push starts a new RepoGuard run.
  console.log(`::error::RepoGuard cleaned the code but could not push (${String(e.stderr || e.message).trim().split("\n").pop()}). The newer push is checked by its own run.`);
  process.exit(1);
}
const who = process.env.GITHUB_ACTOR || "someone";
console.log(`::error::RepoGuard found and REMOVED ${bad.length} malware item(s) on ${branch} (commit ${git("rev-parse", "--short", "HEAD").trim()}). The infected push came from ${who}: that person's computer or token is compromised. Developers must git pull.`);
process.exit(1);

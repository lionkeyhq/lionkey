import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

const keys = ["darwin-arm64", "darwin-x64", "linux-x64", "linux-arm64", "win32-x64"];
const exact = /^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/;
const hex = /^[0-9a-f]{64}$/;
const lifecycle = ["preinstall", "install", "postinstall", "prepare", "prepack", "postpack", "prepublish", "prepublishOnly", "publish", "postpublish"];

/** Returns all packaging and integrity problems under the npm root. */
export function check({ root, requireBinaries = false }) {
  const problems = [];
  function read(file) {
    try { return JSON.parse(fs.readFileSync(file, "utf8")); }
    catch { problems.push(`Cannot read ${path.relative(root, file)}`); return {}; }
  }
  function inspect(pkg, dir, label) {
    if (pkg.scripts != null && (typeof pkg.scripts !== "object" || Object.keys(pkg.scripts).length || lifecycle.some(name => Object.hasOwn(pkg.scripts, name)))) problems.push(`${label}: scripts must be empty`);
    if (pkg.gypfile === true || fs.existsSync(path.join(dir, "binding.gyp"))) problems.push(`${label}: native build configuration`);
  }
  const mainDir = path.join(root, "lionkey"); const main = read(path.join(mainDir, "package.json"));
  const manifest = read(path.join(mainDir, "manifest.json")); inspect(main, mainDir, "lionkey");
  for (const field of ["dependencies", "bundleDependencies", "bundledDependencies", "peerDependencies"]) if (Object.hasOwn(main, field)) problems.push(`lionkey: ${field} is forbidden`);
  if (manifest.version !== main.version || typeof main.version !== "string" || !exact.test(main.version)) problems.push("lionkey: version mismatch or invalid version");
  const optional = main.optionalDependencies && typeof main.optionalDependencies === "object" ? main.optionalDependencies : {};
  const expectedNames = keys.map(key => `@lionkey/${key}`);
  for (const name of new Set([...expectedNames, ...Object.keys(optional)])) {
    if (!expectedNames.includes(name) || !Object.hasOwn(optional, name)) problems.push(`optionalDependencies: missing or extra ${name}`);
    else if (typeof optional[name] !== "string" || !exact.test(optional[name]) || optional[name] !== main.version) problems.push(`optionalDependencies: invalid pin ${name}`);
  }
  for (const key of keys) {
    const dir = path.join(root, "platform", key); const pkg = read(path.join(dir, "package.json")); inspect(pkg, dir, key);
    const [platform, arch] = key.split("-"); const name = `@lionkey/${key}`; const file = key === "win32-x64" ? "bin/lionkey.exe" : "bin/lionkey";
    if (pkg.name !== name) problems.push(`${key}: package name mismatch`);
    if (pkg.version !== manifest.version) problems.push(`${key}: version mismatch`);
    if (JSON.stringify(pkg.os) !== JSON.stringify([platform]) || JSON.stringify(pkg.cpu) !== JSON.stringify([arch])) problems.push(`${key}: os/cpu mismatch`);
    if (JSON.stringify(pkg.files) !== '["bin"]') problems.push(`${key}: files must be ["bin"]`);
    const entry = manifest.binaries?.[key];
    if (!entry || entry.package !== name || entry.file !== file) problems.push(`${key}: manifest package/file mismatch`);
    const binary = path.join(dir, file);
    try {
      const digest = crypto.createHash("sha256").update(fs.readFileSync(binary)).digest("hex");
      if (!entry || typeof entry.sha256 !== "string" || !hex.test(entry.sha256) || digest !== entry.sha256) problems.push(`${key}: sha256 mismatch`);
    } catch (err) { if (err.code !== "ENOENT" || requireBinaries) problems.push(`${key}: binary missing or unreadable`); }
    if (requireBinaries && (!entry || typeof entry.sha256 !== "string" || !hex.test(entry.sha256))) problems.push(`${key}: invalid sha256`);
  }
  for (const key of Object.keys(manifest.binaries || {})) if (!keys.includes(key)) problems.push(`${key}: extra manifest entry`);
  return problems;
}
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  if (args.length > 1 || (args.length === 1 && args[0] !== "--require-binaries")) { console.error("Usage: check-packages.mjs [--require-binaries]"); process.exitCode = 1; }
  else { const problems = check({ root: path.resolve(path.dirname(fileURLToPath(import.meta.url)), ".."), requireBinaries: args.length === 1 }); for (const problem of problems) console.error(problem); if (problems.length) process.exitCode = 1; }
}

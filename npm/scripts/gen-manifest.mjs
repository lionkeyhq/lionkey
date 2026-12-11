import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

const keys = ["darwin-arm64", "darwin-x64", "linux-x64", "linux-arm64", "win32-x64"];
const read = file => JSON.parse(fs.readFileSync(file, "utf8"));
const write = (file, value) => fs.writeFileSync(file, JSON.stringify(value, null, 2) + "\n");

/** Generates a manifest and synchronizes package versions under the npm root. */
export async function generate({ root, version, allowMissing = false }) {
  if (typeof version !== "string" || !/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(version)) throw new Error("Invalid version");
  const mainFile = path.join(root, "lionkey/package.json");
  const main = read(mainFile); const binaries = {}; const packages = [];
  for (const key of keys) {
    const dir = path.join(root, "platform", key); const pkgFile = path.join(dir, "package.json"); const pkg = read(pkgFile);
    const file = key === "win32-x64" ? "bin/lionkey.exe" : "bin/lionkey";
    let sha256;
    try { sha256 = crypto.createHash("sha256").update(fs.readFileSync(path.join(dir, file))).digest("hex"); }
    catch (err) { if (!allowMissing || err.code !== "ENOENT") throw err; sha256 = ""; }
    binaries[key] = { package: `@lionkey/${key}`, file, sha256 };
    pkg.version = version; packages.push([pkgFile, pkg]);
  }
  main.version = version;
  for (const name of Object.keys(main.optionalDependencies)) main.optionalDependencies[name] = version;
  for (const [file, pkg] of packages) write(file, pkg);
  write(mainFile, main); write(path.join(root, "lionkey/manifest.json"), { version, binaries });
}
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  if (args.length < 1 || args.length > 2 || (args.length === 2 && args[1] !== "--allow-missing")) { console.error("Usage: gen-manifest.mjs <version> [--allow-missing]"); process.exitCode = 1; }
  else generate({ root: path.resolve(path.dirname(fileURLToPath(import.meta.url)), ".."), version: args[0], allowMissing: args[1] === "--allow-missing" }).catch(() => { console.error("Could not generate manifest (invalid version or missing binary/package)."); process.exitCode = 1; });
}

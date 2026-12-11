#!/usr/bin/env node
"use strict";
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const os = require("node:os");
const { spawn } = require("node:child_process");

const T_E8_NPM_INTEGRITY = "lionkey 安裝檔驗證失敗（檔案和發佈時的不一樣），已停止執行。請重新安裝：npm i -g lionkey。如果還是失敗，請聯絡 lionkey 支援。\nlionkey installation verification failed (the file differs from the release), so execution stopped. Reinstall with: npm i -g lionkey. If it still fails, contact lionkey support.";
const T_E8_NPM_MISSING = "這台電腦的 lionkey 主程式沒有一起安裝。請執行：npm i -g lionkey --include=optional\nThe lionkey binary for this computer was not installed. Run: npm i -g lionkey --include=optional";
const T_E8_NPM_UNSUPPORTED = "lionkey 還不支援這種電腦（{platform}-{arch}）。\nlionkey does not yet support this computer ({platform}-{arch}).";
const T_E8_NPM_NO_SUDO = "請不要用 sudo 執行 lionkey。如果安裝時權限不足，請先執行 npm config set prefix ~/.npm-global，把 ~/.npm-global/bin 加進 PATH，再安裝一次。\nDo not run lionkey with sudo. If installation permissions are insufficient, run npm config set prefix ~/.npm-global, add ~/.npm-global/bin to PATH, and reinstall.";
const T_E8_NPM_SPAWN = "無法啟動 lionkey。\nCould not start lionkey.";

/** Maps a supported operating system and architecture to its package key. */
function platformKey(platform, arch) {
  const key = `${platform}-${arch}`;
  return ["darwin-arm64", "darwin-x64", "linux-x64", "linux-arm64", "win32-x64"].includes(key) ? key : null;
}

/** Resolves and validates the installed package and its binary path. */
function resolveBinary(entry, manifestVersion, resolvePaths) {
  let packageFile;
  try { packageFile = require.resolve(entry.package + "/package.json", { paths: resolvePaths }); }
  catch (err) { if (err.code === "MODULE_NOT_FOUND") { const missing = new Error("missing"); missing.code = "MISSING"; throw missing; } throw err; }
  const pkg = JSON.parse(fs.readFileSync(packageFile, "utf8"));
  if (typeof manifestVersion !== "string" || !manifestVersion || pkg.version !== manifestVersion || path.isAbsolute(entry.file) || path.win32.isAbsolute(entry.file) || entry.file.split(/[\\/]/).includes("..")) throw new Error("integrity");
  const dir = fs.realpathSync(path.dirname(packageFile));
  const binary = fs.realpathSync(path.resolve(dir, entry.file));
  if (!binary.startsWith(dir + path.sep) || !fs.statSync(binary).isFile()) throw new Error("integrity");
  return binary;
}

/** Streams a file and returns its SHA-256 digest as lowercase hexadecimal. */
function sha256File(file) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash("sha256");
    const stream = fs.createReadStream(file);
    stream.on("error", reject); stream.on("data", chunk => hash.update(chunk));
    stream.on("end", () => resolve(hash.digest("hex")));
  });
}

/** Compares a file's SHA-256 digest with the expected full digest. */
async function verifyBinary(file, expectedHex) {
  if (typeof expectedHex !== "string" || !/^[0-9a-f]{64}$/.test(expectedHex)) return false;
  const actual = Buffer.from(await sha256File(file), "hex");
  const expected = Buffer.from(expectedHex, "hex");
  return actual.length === 32 && expected.length === 32 && crypto.timingSafeEqual(actual, expected);
}

/** Validates and runs the installed binary, returning its exit status. */
async function main(argv, opts = {}) {
  const { platform = process.platform, arch = process.arch, env = process.env, getuid = process.getuid, manifest = require("../manifest.json"), resolvePaths = [__dirname], stderr = process.stderr } = opts;
  const fail = (message, code) => { stderr.write(message + "\n"); return code; };
  if (getuid && getuid() === 0 && (!argv.length || argv[0] === "setup")) return fail(T_E8_NPM_NO_SUDO, 1);
  const key = platformKey(platform, arch);
  if (!key) return fail(T_E8_NPM_UNSUPPORTED.replaceAll("{platform}", platform).replaceAll("{arch}", arch), 1);
  const entry = manifest?.binaries?.[key];
  if (!entry || typeof entry.package !== "string" || !entry.package || typeof entry.file !== "string" || !entry.file || typeof entry.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(entry.sha256)) return fail(T_E8_NPM_INTEGRITY, 70);
  let binary;
  try {
    binary = resolveBinary(entry, manifest.version, resolvePaths);
    if (!await verifyBinary(binary, entry.sha256)) return fail(T_E8_NPM_INTEGRITY, 70);
  } catch (err) { return fail(err.code === "MISSING" ? T_E8_NPM_MISSING : T_E8_NPM_INTEGRITY, err.code === "MISSING" ? 1 : 70); }
  return new Promise(resolve => {
    let child;
    try { child = spawn(binary, argv, { stdio: "inherit", env: { ...env, LIONKEY_SHIM_VERIFIED: entry.sha256 } }); }
    catch { resolve(fail(T_E8_NPM_SPAWN, 1)); return; }
    const handlers = new Map(["SIGINT", "SIGTERM"].map(sig => [sig, () => child.kill(sig)]));
    for (const [sig, handler] of handlers) process.on(sig, handler);
    let done = false;
    const finish = code => { if (done) return; done = true; for (const [sig, handler] of handlers) process.removeListener(sig, handler); resolve(code); };
    child.once("error", () => finish(fail(T_E8_NPM_SPAWN, 1)));
    child.once("exit", (code, signal) => finish(signal ? 128 + (os.constants.signals[signal] || 0) : (code ?? 1)));
  });
}
module.exports = { platformKey, resolveBinary, sha256File, verifyBinary, main, T_E8_NPM_INTEGRITY, T_E8_NPM_MISSING, T_E8_NPM_UNSUPPORTED, T_E8_NPM_NO_SUDO, T_E8_NPM_SPAWN };
if (require.main === module) main(process.argv.slice(2)).then(code => { process.exitCode = code; });

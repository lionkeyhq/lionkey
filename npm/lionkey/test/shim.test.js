"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");
const { pathToFileURL } = require("node:url");
const shim = require("../bin/lionkey.js");
const keys = ["darwin-arm64", "darwin-x64", "linux-x64", "linux-arm64", "win32-x64"];
const hash = s => crypto.createHash("sha256").update(s).digest("hex");
function fixture(t, script = "#!/bin/sh\nexit 0\n") {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "lk-shim-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const dir = path.join(root, "node_modules/@lionkey/linux-x64");
  fs.mkdirSync(path.join(dir, "bin"), { recursive: true });
  fs.writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "@lionkey/linux-x64", version: "1.0.0" }));
  const bin = path.join(dir, "bin/lionkey");
  fs.writeFileSync(bin, script, { mode: 0o755 });
  const entry = { package: "@lionkey/linux-x64", file: "bin/lionkey", sha256: hash(script) };
  let output = "";
  return { root, dir, bin, entry, opts: { platform: "linux", arch: "x64", getuid: () => 1000, env: process.env, resolvePaths: [root], manifest: { version: "1.0.0", binaries: { "linux-x64": entry } }, stderr: { write: s => { output += s; } } }, output: () => output };
}
const posix = { skip: process.platform === "win32" };
test("tampering fails integrity without executing", posix, async t => {
  const f = fixture(t); const marker = path.join(f.root, "marker");
  fs.writeFileSync(f.bin, `#!/bin/sh\ntouch '${marker}'\n`);
  assert.equal(await shim.main(["status"], f.opts), 70);
  assert.match(f.output(), /安裝檔驗證失敗/); assert.equal(fs.existsSync(marker), false);
});
test("invalid hash, version, missing package and unsupported platform", async t => {
  const f = fixture(t);
  f.entry.sha256 = ""; assert.equal(await shim.main(["status"], f.opts), 70); assert.match(f.output(), /安裝檔驗證失敗/);
  f.entry.sha256 = "a".repeat(64); f.opts.manifest.version = "2.0.0";
  assert.equal(await shim.main(["status"], f.opts), 70);
  f.opts.manifest.version = "1.0.0"; f.entry.package = "@lionkey/missing";
  assert.equal(await shim.main(["status"], f.opts), 1); assert.match(f.output(), /主程式沒有一起安裝/);
  f.opts.platform = "freebsd"; assert.equal(await shim.main(["status"], f.opts), 1); assert.match(f.output(), /freebsd-x64/);
});
test("rejects symlinks escaping package", posix, async t => {
  const f = fixture(t); const outside = path.join(f.root, "outside");
  fs.writeFileSync(outside, "outside"); fs.unlinkSync(f.bin); fs.symlinkSync(outside, f.bin); f.entry.sha256 = hash("outside");
  assert.equal(await shim.main(["status"], f.opts), 70); assert.match(f.output(), /安裝檔驗證失敗/);
});
test("passes verified hash and exact arguments, propagates exit", posix, async t => {
  const f = fixture(t, '#!/bin/sh\nprintf "%s\\n" "$LIONKEY_SHIM_VERIFIED" "$@" > "$OUT"\nexit 3\n');
  f.opts.env = { ...process.env, OUT: path.join(f.root, "out") };
  assert.equal(await shim.main(["hello world", "-x"], f.opts), 3);
  assert.equal(fs.readFileSync(f.opts.env.OUT, "utf8"), `${f.entry.sha256}\nhello world\n-x\n`);
});
for (const [sig, code] of [["INT", 130], ["TERM", 143]]) test(`propagates SIG${sig} child death`, posix, async t => {
  const f = fixture(t, `#!/bin/sh\nkill -${sig} $$\n`); assert.equal(await shim.main(["status"], f.opts), code);
});
test("root setup and bare fail while status runs", posix, async t => {
  const f = fixture(t); f.opts.getuid = () => 0;
  assert.equal(await shim.main([], f.opts), 1); assert.equal(await shim.main(["setup"], f.opts), 1); assert.match(f.output(), /不要用 sudo/);
  assert.equal(await shim.main(["status"], f.opts), 0);
});
test("verifyBinary compares all bytes and rejects malformed hashes", async t => {
  const f = fixture(t); const digest = f.entry.sha256;
  assert.equal(await shim.verifyBinary(f.bin, digest), true);
  assert.equal(await shim.verifyBinary(f.bin, digest.slice(0, -1) + (digest.endsWith("0") ? "1" : "0")), false);
  assert.equal(await shim.verifyBinary(f.bin, digest.slice(1)), false);
});
test("package checker detects scripts, pins, versions and hashes; generator repairs", async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "lk-shim-")); t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.cpSync(path.resolve(__dirname, "../.."), root, { recursive: true, filter: p => !p.includes(`${path.sep}test`) });
  const { generate } = await import(pathToFileURL(path.resolve(__dirname, "../../scripts/gen-manifest.mjs")));
  const { check } = await import(pathToFileURL(path.resolve(__dirname, "../../scripts/check-packages.mjs")));
  await generate({ root, version: "1.0.0", allowMissing: true }); assert.deepEqual(await check({ root }), []);
  const main = path.join(root, "lionkey/package.json"); const read = p => JSON.parse(fs.readFileSync(p)); const write = (p, o) => fs.writeFileSync(p, JSON.stringify(o));
  for (const name of ["postinstall", "install", "prepare"]) { const p = read(main); p.scripts = { [name]: "true" }; write(main, p); assert.ok((await check({ root })).some(s => s.includes("scripts")), name); delete p.scripts; write(main, p); }
  let p = read(main); p.optionalDependencies["@lionkey/linux-x64"] = "^1.0.0"; write(main, p); assert.ok((await check({ root })).some(s => s.includes("optionalDependencies"))); p.optionalDependencies["@lionkey/linux-x64"] = "1.0.0"; write(main, p);
  const mf = path.join(root, "lionkey/manifest.json"); let m = read(mf); m.version = "2.0.0"; write(mf, m); assert.ok((await check({ root })).some(s => s.includes("version")));
  for (const key of keys) { const file = path.join(root, "platform", key, "bin", key.startsWith("win32") ? "lionkey.exe" : "lionkey"); fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, `binary ${key}`); }
  await generate({ root, version: "1.2.3", allowMissing: false }); assert.deepEqual(await check({ root, requireBinaries: true }), []);
  m = read(mf); m.binaries["linux-x64"].sha256 = "0".repeat(64); write(mf, m); assert.ok((await check({ root, requireBinaries: true })).some(s => s.includes("sha256")));
});

test("platform mapping is exact", () => {
  for (const [p, a, expected] of [["darwin", "arm64", "darwin-arm64"], ["darwin", "x64", "darwin-x64"], ["linux", "x64", "linux-x64"], ["linux", "arm64", "linux-arm64"], ["win32", "x64", "win32-x64"], ["win32", "arm64", null]]) assert.equal(shim.platformKey(p, a), expected);
});
test("rejects parent segments even when they resolve inside the package", async t => {
  const f = fixture(t); f.entry.file = "bin/../bin/lionkey";
  assert.equal(await shim.main(["status"], f.opts), 70); assert.match(f.output(), /安裝檔驗證失敗/);
});
test("checker catches missing binaries, dependency fields and platform metadata", async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "lk-shim-")); t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.cpSync(path.resolve(__dirname, "../.."), root, { recursive: true, filter: p => !p.includes(`${path.sep}test`) });
  const { check } = await import(pathToFileURL(path.resolve(__dirname, "../../scripts/check-packages.mjs")));
  assert.ok(check({ root, requireBinaries: true }).some(s => s.includes("binary")));
  const mainFile = path.join(root, "lionkey/package.json"); const main = JSON.parse(fs.readFileSync(mainFile)); main.dependencies = {}; fs.writeFileSync(mainFile, JSON.stringify(main));
  assert.ok(check({ root }).some(s => s.includes("dependencies")));
  const pkgFile = path.join(root, "platform/linux-x64/package.json"); const pkg = JSON.parse(fs.readFileSync(pkgFile)); pkg.cpu = ["arm64"]; pkg.files = ["bin", "other"]; fs.writeFileSync(pkgFile, JSON.stringify(pkg));
  const problems = check({ root }); assert.ok(problems.some(s => s.includes("os/cpu"))); assert.ok(problems.some(s => s.includes("files")));
});

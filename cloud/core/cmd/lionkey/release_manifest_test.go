package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"lionkey.com.tw/core/internal/releasesign"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testReleaseKey(seed byte, id string) (trustedReleaseKey, ed25519.PrivateKey) {
	p := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, 32))
	var k trustedReleaseKey
	k.KeyID = id
	copy(k.PublicKey[:], p.Public().(ed25519.PublicKey))
	return k, p
}
func testManifest(t *testing.T, content []byte) []byte {
	t.Helper()
	sum := sha256.Sum256(content)
	m := releaseManifest{SchemaVersion: 1, Version: "2.0.0", PublishedAt: "2026-01-01T00:00:00Z", IssuedAt: "2026-01-01T00:00:00Z", ExpiresAt: "2027-01-01T00:00:00Z", MinUpgradeFrom: "1.0.0", Rollout: releaseRollout{Mode: "staged", Stages: []releaseStage{{72, 100}}}, Artifacts: map[string]releaseArtifact{"linux-x64": {NPMPackage: "@lionkey/linux-x64", BinaryRelpath: "bin/lionkey", SHA256: hex.EncodeToString(sum[:]), Size: int64(len(content))}}}
	b, e := json.Marshal(m)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func testSignature(t *testing.T, raw []byte, id string, key ed25519.PrivateKey, rotation *releaseRotation) []byte {
	t.Helper()
	h := sha256.Sum256(raw)
	s := releaseSignatureFile{SchemaVersion: 1, Algorithm: "ed25519", ManifestSHA256: hex.EncodeToString(h[:]), Signatures: []releaseSignature{{id, base64.StdEncoding.EncodeToString(ed25519.Sign(key, append([]byte(manifestDomain), raw...)))}}, Rotation: rotation}
	b, e := json.Marshal(s)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func TestReleaseVerification(t *testing.T) {
	k, priv := testReleaseKey(1, "old")
	raw := testManifest(t, []byte("binary"))
	sig := testSignature(t, raw, k.KeyID, priv, nil)
	now := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	if _, e := verifyRelease(raw, sig, []trustedReleaseKey{k}, now); e != nil {
		t.Fatal(e)
	}
	for name, pair := range map[string][2][]byte{"missing": {raw, nil}, "manifest tampered": {append(append([]byte{}, raw...), ' '), sig}, "signature tampered": {raw, append(append([]byte{}, sig...), 'x')}, "oversize": {bytes.Repeat([]byte{'x'}, manifestLimit+1), sig}} {
		t.Run(name, func(t *testing.T) {
			if _, e := verifyRelease(pair[0], pair[1], []trustedReleaseKey{k}, now); e == nil {
				t.Fatal("accepted")
			}
		})
	}
	unknown := append([]byte{}, raw[:len(raw)-1]...)
	unknown = append(unknown, []byte(`,"unknown":1}`)...)
	if _, e := verifyRelease(unknown, testSignature(t, unknown, k.KeyID, priv, nil), []trustedReleaseKey{k}, now); e == nil {
		t.Fatal("unknown field accepted")
	}
	m, e := verifyRelease(raw, sig, []trustedReleaseKey{k}, now)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = checkReleaseVersion(m, "3.0.0"); e == nil {
		t.Fatal("downgrade accepted")
	}
	if _, e = checkReleaseVersion(m, "0.9.0"); e == nil {
		t.Fatal("minimum accepted")
	}
	if compareSemver("1.0.0-rc.2", "1.0.0-rc.10") >= 0 || compareSemver("1.0.0", "1.0.0-rc.1") <= 0 {
		t.Fatal("semver order")
	}
}
func TestReleaseRotation(t *testing.T) {
	old, op := testReleaseKey(1, "old")
	next, np := testReleaseKey(2, "new")
	raw := testManifest(t, []byte("binary"))
	now := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	r := &releaseRotation{rotationPayload: rotationPayload{SchemaVersion: 1, OldKeyID: old.KeyID, NewKeyID: next.KeyID, NewPublicKey: base64.StdEncoding.EncodeToString(next.PublicKey[:]), EffectiveAt: "2026-01-01T00:00:00Z", RetireOldAt: "2027-01-01T00:00:00Z", Reason: "rotation <>&"}}
	payload, _ := rotationBytes(r.rotationPayload)
	if !bytes.Contains(payload, []byte(`"reason":"rotation <>&"`)) {
		t.Fatalf("unexpected rotation bytes %s", payload)
	}
	msg := append([]byte(rotationDomain), payload...)
	r.SigByOld = base64.StdEncoding.EncodeToString(ed25519.Sign(op, msg))
	r.SigByNew = base64.StdEncoding.EncodeToString(ed25519.Sign(np, msg))
	verify := func() error {
		_, e := verifyRelease(raw, testSignature(t, raw, next.KeyID, np, r), []trustedReleaseKey{old}, now)
		return e
	}
	if e := verify(); e != nil {
		t.Fatal(e)
	}
	r.SigByNew = ""
	if verify() == nil {
		t.Fatal("missing proof accepted")
	}
	r.OldKeyID = "intermediate"
	if verify() == nil {
		t.Fatal("two-hop accepted")
	}
}
func TestUpdateSignedManifestAndHash(t *testing.T) {
	key, priv := testReleaseKey(1, "test")
	binary := []byte("new binary")
	raw := testManifest(t, binary)
	sig := testSignature(t, raw, key.KeyID, priv, nil)
	for _, scenario := range []string{"missing signature", "tampered manifest", "hash mismatch", "now hash mismatch", "success"} {
		t.Run(scenario, func(t *testing.T) {
			home := t.TempDir()
			old, oldHash := writeFileBytes(t, home, "old", []byte("old binary"))
			link, e := installStableCopy(old, home, "1.0.0", oldHash)
			if e != nil {
				t.Fatal(e)
			}
			calls := 0
			var tmp string
			fetch := func(_ context.Context, url string, _ int) ([]byte, error) {
				if strings.HasSuffix(url, ".sig") {
					if scenario == "missing signature" {
						return nil, errors.New("missing")
					}
					return sig, nil
				}
				if scenario == "tampered manifest" {
					return append(append([]byte{}, raw...), ' '), nil
				}
				return raw, nil
			}
			run := func(_ context.Context, name string, args ...string) ([]byte, error) {
				calls++
				if name != "npm" || len(args) != 6 || args[0] != "install" || args[1] != "--prefix" || args[3] != "--ignore-scripts" || args[4] != "--registry="+npmRegistry || args[5] != "lionkey@2.0.0" {
					t.Fatalf("unexpected command %s %v", name, args)
				}
				tmp = args[2]
				p := filepath.Join(tmp, "node_modules", "@lionkey", "linux-x64", "bin", "lionkey")
				if e := os.MkdirAll(filepath.Dir(p), 0700); e != nil {
					t.Fatal(e)
				}
				data := binary
				if scenario == "hash mismatch" || scenario == "now hash mismatch" {
					data = []byte("bad binary")
				}
				return nil, os.WriteFile(p, data, 0700)
			}
			err := updateWith(context.Background(), updateDeps{GOOS: "linux", GOARCH: "amd64", Version: "1.0.0", Home: home, Prompter: &updateTestPrompter{yes: true}, RunCmd: run, Fetch: fetch, Keys: []trustedReleaseKey{key}, ForceNow: scenario == "now hash mismatch", Now: func() time.Time {
				if scenario == "now hash mismatch" {
					return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
				}
				return time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
			}}, &bytes.Buffer{})
			got, e := os.ReadFile(link)
			if e != nil {
				t.Fatal(e)
			}
			if scenario == "success" {
				if err != nil || !bytes.Equal(got, binary) || calls != 1 {
					t.Fatalf("err %v content %q calls %d", err, got, calls)
				}
			} else {
				if err == nil || string(got) != "old binary" {
					t.Fatalf("err %v content %q", err, got)
				}
				if scenario != "hash mismatch" && scenario != "now hash mismatch" && calls != 0 {
					t.Fatal("npm called before verification")
				}
			}
			if tmp != "" {
				if _, e := os.Stat(tmp); !os.IsNotExist(e) {
					t.Fatal("temporary directory remains")
				}
			}
		})
	}
}

func TestStrictJSONDuplicateKeys(t *testing.T) {
	for _, raw := range []string{`{"a":1,"a":2}`, `{"a":{"b":1,"b":2}}`, `{"a":[{"x":1,"\u0078":2}]}`, `{"version":1,"Version":2}`, `{"version":1,"verſion":2}`} {
		var dst interface{}
		if strictJSON([]byte(raw), 4096, &dst) == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
}
func TestReleaseExpiryAndReplay(t *testing.T) {
	k, priv := testReleaseKey(1, "test")
	raw := testManifest(t, []byte("binary"))
	sig := testSignature(t, raw, k.KeyID, priv, nil)
	if _, err := verifyRelease(raw, sig, []trustedReleaseKey{k}, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)); err == nil {
		t.Fatal("expired accepted")
	}
	home := t.TempDir()
	newer := releaseManifest{Version: "2.1.0", IssuedAt: "2026-02-01T00:00:00Z"}
	if err := recordReleaseSeen(home, &newer); err != nil {
		t.Fatal(err)
	}
	for _, older := range []releaseManifest{{Version: "2.0.0", IssuedAt: "2026-01-01T00:00:00Z"}, {Version: "2.1.0", IssuedAt: "2026-01-01T00:00:00Z"}} {
		if err := recordReleaseSeen(home, &older); err == nil {
			t.Fatal("replay accepted")
		}
	}
}
func TestReleaseBuildRejectsPublicTestKey(t *testing.T) {
	if checkReleaseKeys("1.0.0", releaseKeys) == nil {
		t.Fatal("release trusted public test key")
	}
	for _, v := range []string{"1.0.0-dev", "dev", ""} {
		if err := checkReleaseKeys(v, releaseKeys); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSignedReleaseRejectsDuplicateKeys(t *testing.T) {
	key, priv := testReleaseKey(1, "test")
	raw := testManifest(t, []byte("binary"))
	now := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	for _, duplicate := range []string{`"version":"2.0.0",`, `"Version":"2.0.0",`, `"verſion":"2.0.0",`, `"artifacts":{},`} {
		modified := append([]byte("{"+duplicate), raw[1:]...)
		if _, err := verifyRelease(modified, testSignature(t, modified, key.KeyID, priv, nil), []trustedReleaseKey{key}, now); err == nil {
			t.Fatal("duplicate manifest key accepted")
		}
	}
	sig := testSignature(t, raw, key.KeyID, priv, nil)
	for _, keyName := range []string{"algorithm", "Algorithm"} {
		modified := append([]byte(`{"`+keyName+`":"ed25519",`), sig[1:]...)
		if _, err := verifyRelease(raw, modified, []trustedReleaseKey{key}, now); err == nil {
			t.Fatal("duplicate signature key accepted")
		}
	}
	for _, keyName := range []string{"Schema_version", "schema_verſion"} {
		modified := append([]byte(`{"`+keyName+`":1,`), sig[1:]...)
		if _, err := verifyRelease(raw, modified, []trustedReleaseKey{key}, now); err == nil {
			t.Fatal("duplicate signature schema key accepted")
		}
	}
}

func TestUpdateRejectsReplayBeforeLatest(t *testing.T) {
	key, priv := testReleaseKey(1, "test")
	raw := testManifest(t, []byte("binary"))
	sig := testSignature(t, raw, key.KeyID, priv, nil)
	for _, current := range []string{"1.0.0", "2.0.0"} {
		t.Run(current, func(t *testing.T) {
			home := t.TempDir()
			if err := recordReleaseSeen(home, &releaseManifest{Version: "2.1.0", IssuedAt: "2026-02-01T00:00:00Z"}); err != nil {
				t.Fatal(err)
			}
			fetch := func(_ context.Context, url string, _ int) ([]byte, error) {
				if strings.HasSuffix(url, ".sig") {
					return sig, nil
				}
				return raw, nil
			}
			var out bytes.Buffer
			err := updateWith(context.Background(), updateDeps{GOOS: "linux", Version: current, Home: home, Prompter: &updateTestPrompter{yes: true}, Fetch: fetch, Keys: []trustedReleaseKey{key}, Now: func() time.Time { return time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC) }}, &out)
			if err == nil || strings.Contains(out.String(), "最新版本") {
				t.Fatalf("replay: %v, output %q", err, out.String())
			}
		})
	}
}

func TestUpdateReleaseBuildRejectsTestKeyBeforeFetch(t *testing.T) {
	called := false
	err := updateWith(context.Background(), updateDeps{GOOS: "linux", Version: "1.0.0", Prompter: &updateTestPrompter{yes: true}, Fetch: func(context.Context, string, int) ([]byte, error) { called = true; return nil, nil }}, &bytes.Buffer{})
	if err == nil || called {
		t.Fatalf("err=%v fetch called=%v", err, called)
	}
}

func TestReleaseStateCorruptionAndVersionGate(t *testing.T) {
	key, priv := testReleaseKey(1, "test")
	raw := testManifest(t, []byte("binary"))
	sig := testSignature(t, raw, key.KeyID, priv, nil)
	fetch := func(_ context.Context, url string, _ int) ([]byte, error) {
		if strings.HasSuffix(url, ".sig") {
			return sig, nil
		}
		return raw, nil
	}
	now := func() time.Time { return time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC) }
	for _, current := range []string{"3.0.0", "0.9.0", "invalid"} {
		home := t.TempDir()
		err := updateWith(context.Background(), updateDeps{GOOS: "linux", Version: current, Home: home, Prompter: &updateTestPrompter{}, Fetch: fetch, Keys: []trustedReleaseKey{key}, Now: now}, &bytes.Buffer{})
		if err == nil {
			t.Fatalf("%s accepted", current)
		}
		if _, err := os.Stat(filepath.Join(home, "Library", "Application Support", "lionkey", "update-state.json")); !os.IsNotExist(err) {
			t.Fatalf("state written for %s: %v", current, err)
		}
	}
	for _, content := range []string{`{`, `{"version":"2.0.0","Version":"2.0.0","issued_at":"2026-01-01T00:00:00Z"}`, `{"version":"2.0.0","verſion":"2.0.0","issued_at":"2026-01-01T00:00:00Z"}`} {
		home := t.TempDir()
		state := filepath.Join(home, "Library", "Application Support", "lionkey", "update-state.json")
		if err := os.MkdirAll(filepath.Dir(state), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(state, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		err := recordReleaseSeen(home, &releaseManifest{Version: "2.0.0", IssuedAt: "2026-01-01T00:00:00Z"})
		if err == nil || !strings.Contains(err.Error(), state) || !strings.Contains(err.Error(), "刪除此檔可重設") {
			t.Fatalf("corrupt state: %v", err)
		}
	}
}

func TestUpdateFlowRegression(t *testing.T) {
	key, priv := testReleaseKey(1, "test")
	binary := []byte("new binary")
	raw := testManifest(t, binary)
	var m releaseManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m.Artifacts["darwin-x64"] = releaseArtifact{NPMPackage: "@lionkey/darwin-x64", BinaryRelpath: "bin/lionkey", SHA256: m.Artifacts["linux-x64"].SHA256, Size: int64(len(binary))}
	raw, _ = json.Marshal(m)
	sig := testSignature(t, raw, key.KeyID, priv, nil)
	for _, scenario := range []string{"darwin restart", "decline", "latest", "windows", "no prompter", "npm failure"} {
		t.Run(scenario, func(t *testing.T) {
			home := t.TempDir()
			prompt := &updateTestPrompter{yes: true}
			rec := &argvRecorder{}
			calls := 0
			fetches := 0
			d := updateDeps{GOOS: "linux", GOARCH: "amd64", Version: "1.0.0", Home: home, Prompter: prompt, Keys: []trustedReleaseKey{key}, Now: func() time.Time { return time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC) }, Setup: setupDeps{home: home, runCmd: rec.run}}
			d.Fetch = func(_ context.Context, url string, _ int) ([]byte, error) {
				fetches++
				if strings.HasSuffix(url, ".sig") {
					return sig, nil
				}
				return raw, nil
			}
			d.RunCmd = func(_ context.Context, _ string, args ...string) ([]byte, error) {
				calls++
				if scenario == "npm failure" {
					return []byte("install failed"), errors.New("npm failed")
				}
				p := filepath.Join(args[2], "node_modules", "@lionkey", "darwin-x64", "bin", "lionkey")
				if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
					t.Fatal(err)
				}
				return nil, os.WriteFile(p, binary, 0700)
			}
			switch scenario {
			case "darwin restart":
				d.GOOS = "darwin"
				d.UID = 501
			case "decline":
				prompt.yes = false
			case "latest":
				d.Version = "2.0.0"
			case "windows":
				d.GOOS = "windows"
			case "no prompter":
				d.Prompter = nil
			}
			var out bytes.Buffer
			err := updateWith(context.Background(), d, &out)
			switch scenario {
			case "darwin restart":
				if err != nil || calls != 1 {
					t.Fatalf("err=%v calls=%d", err, calls)
				}
				all := fmt.Sprint(rec.calls)
				if !strings.Contains(all, "tw.com.lionkey.agent.plist") || !strings.Contains(all, "tw.com.lionkey.menubar.plist") {
					t.Fatalf("service calls %v", rec.calls)
				}
			case "decline":
				if err != nil || !prompt.asked || calls != 0 || !strings.Contains(out.String(), "之後") {
					t.Fatalf("err=%v calls=%d out=%s", err, calls, out.String())
				}
			case "latest":
				if err != nil || prompt.asked || calls != 0 || !strings.Contains(out.String(), "最新版本") {
					t.Fatalf("err=%v out=%s", err, out.String())
				}
			case "windows", "no prompter":
				if err == nil || fetches != 0 {
					t.Fatalf("err=%v fetches=%d", err, fetches)
				}
			case "npm failure":
				if err == nil || calls != 1 || !strings.Contains(err.Error(), "install failed") {
					t.Fatalf("err=%v calls=%d", err, calls)
				}
			}
		})
	}
}

func TestReleaseSemverRules(t *testing.T) {
	for _, v := range []string{"1.2.3+build", "1.2.3-rc+build", "1000000.0.0", "1.2.3-01"} {
		if validSemver(v) {
			t.Fatalf("accepted %s", v)
		}
	}
	for _, pair := range [][2]string{{"999999.0.0", "100000.0.0"}, {"1.0.0-rc.10", "1.0.0-rc.2"}} {
		if compareSemver(pair[0], pair[1]) <= 0 {
			t.Fatalf("incorrect order %v", pair)
		}
	}
}

func TestOfflineSignerClientVerification(t *testing.T) {
	old, oldPriv := testReleaseKey(1, "old")
	next, nextPriv := testReleaseKey(2, "new")
	encrypted, err := releasesign.EncryptKey(next.KeyID, nextPriv, []byte("strong test password"))
	if err != nil {
		t.Fatal(err)
	}
	id, unlocked, err := releasesign.DecryptKey(encrypted, []byte("strong test password"))
	if err != nil {
		t.Fatal(err)
	}
	raw := testManifest(t, []byte("binary"))
	sf := releasesign.SignManifest(raw, id, unlocked)
	payload := releasesign.RotationPayload{SchemaVersion: 1, OldKeyID: old.KeyID, NewKeyID: next.KeyID, NewPublicKey: base64.StdEncoding.EncodeToString(next.PublicKey[:]), EffectiveAt: "2026-01-01T00:00:00Z", RetireOldAt: "2027-01-01T00:00:00Z", Reason: "migration <>&"}
	rotation, err := releasesign.SignRotation(payload, oldPriv, unlocked)
	if err != nil {
		t.Fatal(err)
	}
	sf.Rotation = &rotation
	sig, err := json.Marshal(sf)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	if _, err = verifyRelease(raw, sig, []trustedReleaseKey{old}, now); err != nil {
		t.Fatal(err)
	}
	if _, err = verifyRelease(raw, sig, []trustedReleaseKey{next}, now); err != nil {
		t.Fatal(err)
	}
}

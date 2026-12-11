package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBackgroundReleaseEligibility(t *testing.T) {
	key, priv := testReleaseKey(9, "background")
	base := testManifest(t, []byte("binary"))
	var m releaseManifest
	if err := json.Unmarshal(base, &m); err != nil {
		t.Fatal(err)
	}
	issued := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	selected, notSelected := "", ""
	for i := 0; selected == "" || notSelected == ""; i++ {
		id := fmt.Sprint(i)
		if rolloutBucket(id, "2.0.0") < 50 {
			selected = id
		} else {
			notSelected = id
		}
	}
	for _, tc := range []struct {
		name    string
		elapsed time.Duration
		percent int
		urgent  bool
		want    bool
		device  string
	}{
		{"cooldown", 71 * time.Hour, 100, false, false, selected},
		{"selected", 72 * time.Hour, 50, false, true, selected},
		{"not selected", 72 * time.Hour, 50, false, false, notSelected},
		{"urgent", time.Hour, 0, true, true, notSelected},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m.Rollout.Stages = []releaseStage{{72, tc.percent}}
			if tc.urgent {
				m.SecurityAdvisory = &releaseAdvisory{ID: "CVE-2026-1234", Urgent: true, BypassCooldown: true, BypassRollout: true, Summary: "security"}
			} else {
				m.SecurityAdvisory = nil
			}
			raw, _ := json.Marshal(m)
			sig := testSignature(t, raw, key.KeyID, priv, nil)
			d := updateDeps{GOOS: "linux", GOARCH: "amd64", Version: "1.0.0", Home: t.TempDir(), DeviceID: tc.device, Keys: []trustedReleaseKey{key}, Now: func() time.Time { return issued.Add(tc.elapsed) }, Fetch: func(_ context.Context, url string, _ int) ([]byte, error) {
				if strings.HasSuffix(url, ".sig") {
					return sig, nil
				}
				return raw, nil
			}}
			dir := t.TempDir()
			notices := 0
			backgroundReleaseCheck(context.Background(), dir, d, func(_ context.Context, got availableRelease) {
				notices++
				if got.Urgent != tc.urgent {
					t.Fatalf("urgent: %+v", got)
				}
			})
			result := readAvailableRelease(dir)
			_, err := checkAvailableRelease(context.Background(), d)
			if err != nil {
				t.Fatal(err)
			}
			if (result.Version != "") != tc.want || result.Urgent != (tc.want && tc.urgent) {
				t.Fatalf("result: %+v", result)
			}
			wantNotices := 0
			if tc.want {
				wantNotices = 1
			}
			if notices != wantNotices {
				t.Fatalf("notices = %d", notices)
			}
			backgroundReleaseCheck(context.Background(), dir, d, func(context.Context, availableRelease) { notices++ })
			if notices != wantNotices {
				t.Fatal("duplicate notice")
			}
		})
	}
}

func TestReleaseKeyInstallOutput(t *testing.T) {
	var out bytes.Buffer
	printReleaseKeyInfo(&out)
	for _, key := range releaseKeys {
		if !strings.Contains(out.String(), key.KeyID) || !strings.Contains(out.String(), releaseKeyFingerprint(key.PublicKey)) {
			t.Fatal(out.String())
		}
	}
	if !strings.Contains(out.String(), "SHA256:") || !strings.Contains(out.String(), "https://lionkey.com.tw/security") {
		t.Fatal(out.String())
	}
}

func TestMenubarDoesNotQueryNPM(t *testing.T) {
	for _, name := range []string{"menubar.go", "agent_wiring.go"} {
		raw, err := os.ReadFile(filepath.Clean(name))
		if err != nil {
			t.Fatal(err)
		}
		for _, forbidden := range []string{"npm view", "registry.npmjs.org"} {
			if strings.Contains(string(raw), forbidden) {
				t.Fatalf("%s contains %q", name, forbidden)
			}
		}
	}
}

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestUpdateCooldown72h(t *testing.T) {
	issued := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	m := releaseManifest{Version: "2.0.0", IssuedAt: issued.Format(time.RFC3339), Rollout: releaseRollout{Mode: "staged", Stages: []releaseStage{{72, 100}}}}
	for _, tc := range []struct {
		elapsed time.Duration
		allowed bool
		bad     bool
	}{{72*time.Hour - time.Second, false, false}, {72 * time.Hour, true, false}, {-11 * time.Minute, false, true}} {
		got, err := releaseEligibility(&m, issued.Add(tc.elapsed), "device")
		if (err != nil) != tc.bad || (!tc.bad && got.allowed != tc.allowed) {
			t.Fatalf("elapsed %v: %+v %v", tc.elapsed, got, err)
		}
	}
}

func TestReleaseRolloutStagesAndBuckets(t *testing.T) {
	issued := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	m := releaseManifest{Version: "2.0.0", IssuedAt: issued.Format(time.RFC3339), Rollout: releaseRollout{Mode: "staged", Stages: []releaseStage{{72, 10}, {96, 50}, {120, 100}}}}
	for _, tc := range []struct{ hours, percent int }{{71, 0}, {72, 10}, {96, 50}, {120, 100}} {
		for i := 0; i < 1000; i++ {
			id := fmt.Sprint(i)
			got, err := releaseEligibility(&m, issued.Add(time.Duration(tc.hours)*time.Hour), id)
			if err != nil || got.allowed != (rolloutBucket(id, m.Version) < tc.percent) {
				t.Fatalf("%+v %s: %+v %v", tc, id, got, err)
			}
		}
	}
	changed := 0
	for i := 0; i < 1000; i++ {
		id := fmt.Sprint(i)
		if rolloutBucket(id, "2.0.0") != rolloutBucket(id, "2.0.1") {
			changed++
		}
	}
	if changed < 900 {
		t.Fatalf("only %d buckets changed", changed)
	}
}

func TestUpdateNowEmergencyAndPaused(t *testing.T) {
	key, priv := testReleaseKey(1, "test")
	issued := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, scenario := range []string{"now", "forged", "emergency", "missing advisory id", "paused"} {
		t.Run(scenario, func(t *testing.T) {
			var m releaseManifest
			if err := json.Unmarshal(testManifest(t, []byte("binary")), &m); err != nil {
				t.Fatal(err)
			}
			if scenario == "emergency" || scenario == "missing advisory id" || scenario == "forged" {
				m.SecurityAdvisory = &releaseAdvisory{Urgent: true, ID: "LK-SA-1", Summary: "安全修補", BypassCooldown: true, BypassRollout: true}
			}
			if scenario == "missing advisory id" {
				m.SecurityAdvisory.ID = ""
			}
			if scenario == "paused" {
				m.Rollout.Mode = "paused"
			}
			raw, _ := json.Marshal(m)
			sig := testSignature(t, raw, key.KeyID, priv, nil)
			if scenario == "forged" {
				raw = append(raw, ' ')
			}
			prompt := &updateTestPrompter{}
			fetch := func(_ context.Context, url string, _ int) ([]byte, error) {
				if strings.HasSuffix(url, ".sig") {
					return sig, nil
				}
				return raw, nil
			}
			var out bytes.Buffer
			err := updateWith(context.Background(), updateDeps{GOOS: "linux", GOARCH: "amd64", Version: "1.0.0", Home: t.TempDir(), Prompter: prompt, Fetch: fetch, Keys: []trustedReleaseKey{key}, Now: func() time.Time { return issued }, ForceNow: scenario == "now" || scenario == "paused" || scenario == "forged", DeviceID: "device"}, &out)
			switch scenario {
			case "forged", "missing advisory id":
				if err == nil || prompt.asked {
					t.Fatalf("err=%v prompt=%v", err, prompt.asked)
				}
			case "paused":
				if err != nil || prompt.asked {
					t.Fatalf("err=%v prompt=%v", err, prompt.asked)
				}
			case "now":
				if err != nil || !prompt.asked || !strings.Contains(prompt.prompt, "風險") {
					t.Fatalf("err=%v prompt=%q", err, prompt.prompt)
				}
			case "emergency":
				if err != nil || !prompt.asked || !strings.Contains(prompt.prompt, "LK-SA-1") {
					t.Fatalf("err=%v prompt=%q", err, prompt.prompt)
				}
			}
		})
	}
}

func TestPausedManifestRejectsReplay(t *testing.T) {
	home := t.TempDir()
	paused := releaseManifest{Version: "2.0.0", IssuedAt: "2026-01-02T00:00:00Z", Rollout: releaseRollout{Mode: "paused"}}
	if err := recordReleaseSeen(home, &paused); err != nil {
		t.Fatal(err)
	}
	old := paused
	old.IssuedAt = "2026-01-01T00:00:00Z"
	old.Rollout.Mode = "staged"
	if err := recordReleaseSeen(home, &old); err == nil {
		t.Fatal("older manifest accepted")
	}
	old.IssuedAt = paused.IssuedAt
	if err := recordReleaseSeen(home, &old); err == nil {
		t.Fatal("different manifest with same issued_at accepted")
	}
	old.IssuedAt = "2026-01-03T00:00:00Z"
	if err := recordReleaseSeen(home, &old); err != nil {
		t.Fatal(err)
	}
}

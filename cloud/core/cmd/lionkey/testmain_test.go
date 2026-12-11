package main

import (
	"context"
	"io"
	"os"
	"testing"
)

// TestMain lets every test in this package talk to its local fake servers (never the real API);
// TestAPIOverrideRejectedInProduction switches the production lock back on for itself.
// shippedAllowTestAPI is the value the build itself set, before TestMain flips it.
var shippedAllowTestAPI bool

func TestMain(m *testing.M) {
	shippedAllowTestAPI = allowTestAPI
	allowTestAPI = true
	// Tests run with local fakes and no machine state: resolve every bound key to the normal tier unless a
	// test overrides proxyTierSetup (tier_test.go does, to test the real lookup and its fail-closed path).
	proxyTierSetup = func(_ context.Context, _ string, bindings []proxyBinding) (map[string]keyTier, error) {
		m := make(map[string]keyTier, len(bindings))
		for _, b := range bindings {
			m[b.Provider] = tierNormal
		}
		return m, nil
	}
	// Tests run with local fakes and no machine state: skip per-project mount consent unless overridden.
	proxyMountSetup = func(context.Context, string, []proxyBinding, string, io.Writer) {}
	// Tests run with local fakes and no machine state: skip work-session lookup unless overridden.
	aiSessionCoversSetup = func(context.Context, string, io.Writer) sessionCovers { return nil }
	os.Exit(m.Run())
}

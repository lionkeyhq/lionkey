//go:build !testapi

package main

import "testing"

func TestShippedBuildLocksAPI(t *testing.T) {
	if shippedAllowTestAPI {
		t.Fatal("a build without -tags testapi must not allow API overrides")
	}
}

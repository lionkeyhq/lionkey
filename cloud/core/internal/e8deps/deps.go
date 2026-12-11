//go:build lionkey_e8_vendor

// Package e8deps pins the E2E-8 third-party packages in vendor/ before the
// code that uses them lands (plan e2e8 P1). It is never compiled: the build
// tag is not set by any build. Remove an import here once real code imports it.
//
// mDNS library choice: github.com/hashicorp/mdns v1.0.7 (2026-06-11): pure Go, no cgo, released this
// year, small (one package) and offers both a server with TXT records and a one-shot query. The other
// candidate, github.com/libp2p/zeroconf/v2, has had no release since v2.2.0 (2022-08). Its dependency
// github.com/miekg/dns has a `tools`-tagged file, so vendor/ also holds golang.org/x/tools packages that
// are never compiled into lionkey. golang.org/x/text is v0.44.0 because the existing x/crypto v0.59.0
// requires it (choosing v0.43.0 would downgrade x/crypto).
package e8deps

import (
	_ "github.com/cloudflare/circl/group"
	_ "github.com/cloudflare/circl/oprf"
	_ "github.com/ebitengine/purego"
	_ "github.com/ebitengine/purego/objc"
	_ "golang.org/x/text/unicode/norm"
)

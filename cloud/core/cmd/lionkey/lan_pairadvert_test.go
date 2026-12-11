package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/mdns"
	"lionkey.com.tw/core/client"
	"lionkey.com.tw/core/lanpair"
)

func fakeArmNetwork(t *testing.T) {
	t.Helper()
	useTestLANInterfaces(t)
	oldI, oldQ, oldS := lanInterfaces, lanQuery, lanNewServer
	t.Cleanup(func() { stopArmAdvertisement(""); lanInterfaces, lanQuery, lanNewServer = oldI, oldQ, oldS })
	lanInterfaces = func() ([]lanpair.IfaceNet, error) {
		return []lanpair.IfaceNet{{Name: "en0", Flags: net.FlagUp, Addr: netip.MustParseAddr("192.168.1.5")}, {Name: "tailscale0", Flags: net.FlagUp, Addr: netip.MustParseAddr("100.64.0.1")}}, nil
	}
}

func TestArmDiscoverySetupJoin(t *testing.T) {
	for _, tc := range []struct {
		name           string
		entries        func(string) [][]string
		auto, multiple bool
	}{
		{"one", func(tag string) [][]string {
			return [][]string{{"v=1", "vt=" + tag, "pc=ABCDEFGH"}, {"v=1", "vt=" + tag, "pc=ABCDEFGH"}}
		}, true, false},
		{"two", func(tag string) [][]string {
			return [][]string{{"v=1", "vt=" + tag, "pc=ABCDEFGH"}, {"v=1", "vt=" + tag, "pc=12345678"}}
		}, false, true},
		{"wrong vault", func(tag string) [][]string { return [][]string{{"v=1", "vt=wrong", "pc=ABCDEFGH"}} }, false, false},
		{"wrong version", func(tag string) [][]string { return [][]string{{"v=2", "vt=" + tag, "pc=ABCDEFGH"}} }, false, false},
		{"ambiguous version", func(tag string) [][]string { return [][]string{{"v=1", "v=2", "vt=" + tag, "pc=ABCDEFGH"}} }, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fakeArmNetwork(t)
			h := newJoinHarness(t, "ok", true)
			h.ceremonyID = ""
			if !tc.auto {
				h.p.texts = append([]string{"ABCD-EFGH"}, h.p.texts...)
			}
			h.s.handle("GET /v3/vault", func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{"initialized": true, "armed": true, "rp_id": fxRP, "vault_id": h.fx.ts.VaultID})
			})
			lanQuery = func(ctx context.Context, p *mdns.QueryParam) error {
				if p.Service != armService || p.Interface == nil || p.Interface.Name != "en0" {
					t.Errorf("unexpected query: %+v", p)
				}
				for _, fields := range tc.entries(armVaultTag(h.fx.ts.VaultID)) {
					p.Entries <- &mdns.ServiceEntry{InfoFields: fields}
				}
				return nil
			}
			out, err := h.run(true)
			if err != nil {
				t.Fatal(err)
			}
			if h.enroll.PairCode != "ABCDEFGH" {
				t.Errorf("pair code = %q", h.enroll.PairCode)
			}
			wantPrompts := 1
			if tc.auto {
				wantPrompts = 0
			}
			if got := h.askedCount(T_E8_N_CEREMONY_ID); got != wantPrompts {
				t.Errorf("prompts = %d, want %d", got, wantPrompts)
			}
			if strings.Contains(out, "已在同一個網路找到舊電腦，自動帶入配對碼") != tc.auto {
				t.Errorf("auto message: %q", out)
			}
			if strings.Contains(out, "同一網路有多台電腦在配對") != tc.multiple {
				t.Errorf("multiple message: %q", out)
			}
		})
	}
}

func TestArmAdvertisementInterfaceAndClose(t *testing.T) {
	fakeArmNetwork(t)
	closes := 0
	lanNewServer = func(c *mdns.Config) (lanAdvert, error) {
		if c.Iface == nil || c.Iface.Name != "en0" {
			t.Errorf("interface = %v", c.Iface)
		}
		svc := c.Zone.(*mdns.MDNSService)
		got := strings.Join(svc.TXT, ",")
		if got != "v=1,vt="+armVaultTag("vault")+",pc=ABCDEFGH" || strings.Contains(got, "ceremony-secret") {
			t.Errorf("TXT = %q", got)
		}
		return fakeAdvert{closes: &closes}, nil
	}
	now := time.Now()
	cer := &client.PendingCeremony{ID: "ceremony-secret", PairCode: "ABCD-EFGH", ArmedUntil: now.Add(time.Minute).UnixMilli()}
	startArmAdvertisement("vault", cer, now)
	state := client.NewEnrollmentState("", false)
	state.Ceremony = cer
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := clearCeremony(dir, &state); err != nil {
		t.Fatal(err)
	}
	if closes != 1 {
		t.Fatalf("closes = %d, want 1", closes)
	}
}

func TestArmDiscoveryWithoutVaultSkipsNetwork(t *testing.T) {
	fakeArmNetwork(t)
	lanQuery = func(context.Context, *mdns.QueryParam) error {
		t.Error("queried without a vault ID")
		return nil
	}
	if got := browseArm(context.Background(), ""); len(got) != 0 {
		t.Fatalf("codes = %v", got)
	}
}

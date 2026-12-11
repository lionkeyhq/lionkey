package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/mdns"
	"lionkey.com.tw/core/client"
)

const armService = "_lionkey-arm._tcp"
const armHint = "新電腦在同一個 Wi-Fi 會自動找到；找不到時請在新電腦輸入這組配對碼"

func armVaultTag(vault string) string {
	sum := sha256.Sum256([]byte("lionkey-arm-mdns-v1\n" + vault))
	return hex.EncodeToString(sum[:])[:16]
}

func advertiseArm(vault, code string) (lanAdvert, error) {
	code, ok := normalizePairCode(code)
	if !ok || vault == "" {
		return nil, errors.New("invalid arm advertisement")
	}
	ifaces, err := lanInterfaces()
	if err != nil {
		return nil, err
	}
	selected := lanEligibleInterfaces(ifaces)
	if len(selected) == 0 {
		return nil, errLANNoAddress
	}
	var rnd [4]byte
	if _, err := io.ReadFull(lanRand, rnd[:]); err != nil {
		return nil, err
	}
	instance := "lionkey-" + hex.EncodeToString(rnd[:])
	addr := selected[0].addr.As4()
	svc, err := mdns.NewMDNSService(instance, armService, lanDomain, instance+".local.", 1, []net.IP{net.IP(addr[:])}, []string{"v=1", "vt=" + armVaultTag(vault), "pc=" + code})
	if err != nil {
		return nil, err
	}
	return lanNewServer(&mdns.Config{Zone: svc, Iface: selected[0].iface, Logger: mdnsDiscard})
}

// armEntryCode rejects ambiguous or malformed security-relevant TXT fields.
func armEntryCode(fields []string, tag string) string {
	values := map[string]string{}
	for _, field := range fields {
		parts := strings.SplitN(field, "=", 2)
		if len(parts) != 2 || (parts[0] != "v" && parts[0] != "vt" && parts[0] != "pc") {
			continue
		}
		if _, exists := values[parts[0]]; exists {
			return ""
		}
		values[parts[0]] = parts[1]
	}
	if values["v"] != "1" || values["vt"] != tag {
		return ""
	}
	code, ok := normalizePairCode(values["pc"])
	if !ok || code != values["pc"] {
		return ""
	}
	return code
}

func browseArm(ctx context.Context, vault string) []string {
	if vault == "" {
		return nil
	}
	ifaces, err := lanInterfaces()
	if err != nil {
		return nil
	}
	selected := lanEligibleInterfaces(ifaces)
	if len(selected) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, lanBrowseWait)
	defer cancel()
	entries := make(chan *mdns.ServiceEntry, 32)
	var wg sync.WaitGroup
	for _, item := range selected {
		wg.Add(1)
		go func(iface *net.Interface) {
			defer wg.Done()
			_ = lanQuery(ctx, &mdns.QueryParam{Service: armService, Domain: lanDomain, Timeout: lanBrowseWait, Entries: entries, Logger: mdnsDiscard, Interface: iface})
		}(item.iface)
	}
	go func() { wg.Wait(); close(entries) }()
	seen := map[string]bool{}
	var codes []string
	for entry := range entries {
		if entry == nil {
			continue
		}
		code := armEntryCode(entry.InfoFields, armVaultTag(vault))
		if code != "" && !seen[code] {
			seen[code] = true
			codes = append(codes, code)
		}
	}
	return codes
}

var armAdvertisement struct {
	sync.Mutex
	id     string
	advert lanAdvert
	timer  *time.Timer
}

func stopArmAdvertisement(id string) {
	armAdvertisement.Lock()
	defer armAdvertisement.Unlock()
	if id != "" && armAdvertisement.id != id {
		return
	}
	if armAdvertisement.timer != nil {
		armAdvertisement.timer.Stop()
		armAdvertisement.timer = nil
	}
	if armAdvertisement.advert != nil {
		_ = armAdvertisement.advert.Close()
		armAdvertisement.advert = nil
	}
	armAdvertisement.id = ""
}

func startArmAdvertisement(vault string, cer *client.PendingCeremony, now time.Time) {
	if cer == nil || cer.ID == "" || cer.PairCode == "" || cer.ArmedUntil <= now.UnixMilli() {
		return
	}
	armAdvertisement.Lock()
	defer armAdvertisement.Unlock()
	if armAdvertisement.id == cer.ID {
		return
	}
	if armAdvertisement.timer != nil {
		armAdvertisement.timer.Stop()
	}
	if armAdvertisement.advert != nil {
		_ = armAdvertisement.advert.Close()
	}
	armAdvertisement.id, armAdvertisement.advert, armAdvertisement.timer = "", nil, nil
	advert, err := advertiseArm(vault, cer.PairCode)
	if err != nil {
		return
	}
	armAdvertisement.id, armAdvertisement.advert = cer.ID, advert
	id := cer.ID
	armAdvertisement.timer = time.AfterFunc(time.Duration(cer.ArmedUntil-now.UnixMilli())*time.Millisecond, func() { stopArmAdvertisement(id) })
}

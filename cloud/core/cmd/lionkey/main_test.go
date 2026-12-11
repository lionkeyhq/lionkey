package main

import (
	"bytes"
	"crypto/ed25519"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

func rosterForTest(t *testing.T, private ed25519.PrivateKey) core.Roster {
	t.Helper()
	roster, err := core.NewGenesisRoster(private)
	if err != nil {
		t.Fatal(err)
	}
	return roster
}

func publicFingerprint(public []byte) string {
	value, _ := fingerprint(core.EncodeBase64(public))
	return value
}

func verifySignedRequest(t *testing.T, request *http.Request, body []byte, publicText string) bool {
	t.Helper()
	if body == nil {
		body = []byte{}
	}
	public, err := core.DecodeBase64(publicText)
	if err != nil {
		t.Errorf("invalid public key: %v", err)
		return false
	}
	nonce, err := core.DecodeBase64(request.Header.Get("X-LK-Nonce"))
	if err != nil || len(nonce) != 16 {
		t.Errorf("invalid request nonce: %v", err)
		return false
	}
	signature, err := core.DecodeBase64(request.Header.Get("X-LK-Signature"))
	if err != nil {
		t.Errorf("invalid request signature: %v", err)
		return false
	}
	path := request.URL.EscapedPath()
	if request.URL.RawQuery != "" {
		path += "?" + request.URL.RawQuery
	}
	return ed25519.Verify(ed25519.PublicKey(public), []byte(client.RequestMessage(request.Method, path, request.Header.Get("X-LK-Timestamp"), request.Header.Get("X-LK-Nonce"), body)), signature)
}

func TestRunRefusedBeforeDecrypt(t *testing.T) {
	t.Setenv("LIONKEY_HOME", filepath.Join(t.TempDir(), "empty"))
	var output bytes.Buffer
	code := Run([]string{"run", "--item", "A=OPENAI_API_KEY", "--", "true"}, strings.NewReader(""), &output, &output)
	if code == exitOK {
		t.Fatalf("expected non-zero exit code, got %d: %s", code, output.String())
	}
	out := output.String()
	if !strings.Contains(out, "暫時停用") {
		t.Fatalf("expected output to contain 暫時停用, got: %s", out)
	}
	lower := strings.ToLower(out)
	if strings.Contains(lower, "device") || strings.Contains(lower, "enroll") || strings.Contains(lower, "not found") {
		t.Fatalf("expected refusal before loading device, got: %s", out)
	}
}

func TestRunConfigMapping(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile(filepath.Join(dir, "lionkey.json"), []byte(`{"env":{"OPENAI_API_KEY":"openai:api"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	api, mappings, command, err := parseRunArgs([]string{"--", "echo", "ok"})
	if err != nil || api != "" || len(mappings) != 1 || mappings[0].label != "openai:api" || mappings[0].env != "OPENAI_API_KEY" || strings.Join(command, " ") != "echo ok" {
		t.Fatalf("unexpected config mapping: api=%q mappings=%#v command=%#v err=%v", api, mappings, command, err)
	}
}

func signedMachineItemForTest(t *testing.T, ownerPrivate, machineEncryption []byte, deviceID, value string) client.MachineItem {
	t.Helper()
	return signedMachineItemForTestVersion(t, ownerPrivate, machineEncryption, deviceID, value, "1")
}

func signedMachineItemForTestVersion(t *testing.T, ownerPrivate, machineEncryption []byte, deviceID, value, version string) client.MachineItem {
	t.Helper()
	itemID := "item-1"
	label := "secret"
	dek := bytes.Repeat([]byte{byte(len(value) + 60)}, 32)
	ciphertext, err := core.SealItem(dek, []byte(value), itemID, version)
	if err != nil {
		t.Fatal(err)
	}
	itemSig, err := core.SignItem(ownerPrivate, itemID, version, ciphertext, label)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := core.WrapToDevice(machineEncryption, dek, "dek", deviceID, itemID, version)
	if err != nil {
		t.Fatal(err)
	}
	grantSig, err := core.SignGrant(ownerPrivate, itemID, version, deviceID, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	return client.MachineItem{ItemID: itemID, Version: version, Label: label, Ciphertext: ciphertext, ItemSig: core.EncodeBase64(itemSig), ItemSignedByPub: core.EncodeBase64(ownerPrivate[32:]), WrappedDEK: wrapped, GrantSig: core.EncodeBase64(grantSig), GrantSignedByPub: core.EncodeBase64(ownerPrivate[32:])}
}

func TestAPIOverrideRejectedInProduction(t *testing.T) {
	allowTestAPI = false
	t.Cleanup(func() { allowTestAPI = true })
	for _, tc := range []struct {
		name    string
		args    []string
		env     string
		host    string
		wantErr bool
	}{
		{name: "default", args: []string{"status", "--api", client.DefaultAPIBase}},
		{name: "flag rejected", args: []string{"status", "--api", "https://other.example:8443"}, host: "other.example:8443", wantErr: true},
		{name: "environment rejected", env: "https://env.example", host: "env.example", wantErr: true},
		{name: "flag takes precedence", args: []string{"status", "--api=https://flag.example"}, env: "https://env.example", host: "flag.example", wantErr: true},
		{name: "child arguments ignored", args: []string{"run", "--", "tool", "--api", "https://other.example"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := rejectAPIOverride(tc.args, tc.env)
			if (err != nil) != tc.wantErr {
				t.Fatalf("error = %v, want error %v", err, tc.wantErr)
			}
			if err != nil && !strings.Contains(err.Error(), tc.host) {
				t.Fatalf("error %q does not name host %q", err, tc.host)
			}
		})
	}

	{
		t.Setenv("LIONKEY_API", "https://env.example")
		var out bytes.Buffer
		if code := Run([]string{"status"}, strings.NewReader(""), &out, &out); code == exitOK || !strings.Contains(out.String(), "env.example") {
			t.Fatalf("override was not rejected: code=%d out=%q", code, out.String())
		}
		device := &client.Device{API: "https://stored.example"}
		if got := selectAPI("https://flag.example", device); got != client.DefaultAPIBase {
			t.Fatalf("production API = %q", got)
		}
		if got := selectAPI("", device); got != client.DefaultAPIBase {
			t.Fatalf("production API from environment/device = %q", got)
		}
	}
	allowTestAPI = true
	if got := selectAPI("https://flag.example", nil); got != "https://flag.example" {
		t.Fatalf("test API = %q", got)
	}
}

func TestTenantAPIAllowed(t *testing.T) {
	old := allowTestAPI
	allowTestAPI = false
	t.Cleanup(func() { allowTestAPI = old })
	t.Setenv("LIONKEY_API", "")
	api := "https://acme-api.lionkey.com.tw"
	if err := rejectAPIOverride([]string{"setup", "--api", api}, ""); err != nil {
		t.Fatal(err)
	}
	if got := selectAPI(api, nil); got != api {
		t.Fatalf("got %s", got)
	}
	if got := selectAPI("", &client.Device{API: api}); got != api {
		t.Fatalf("stored API: %s", got)
	}
	for _, bad := range []string{"http://acme-api.lionkey.com.tw", "https://acme-api.lionkey.com.tw.evil.test", "https://acme-api.lionkey.com.tw:443", "https://acme-api.lionkey.com.tw/path"} {
		if err := rejectAPIOverride([]string{"sync", "--api", bad}, ""); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

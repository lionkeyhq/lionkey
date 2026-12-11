package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

type sealFakeRunner struct {
	calls       []syncFakeCall
	decrypt     []byte
	failEncrypt bool
}

func (f *sealFakeRunner) Run(_ context.Context, argv []string, stdin []byte) (commandResult, error) {
	f.calls = append(f.calls, syncFakeCall{argv: append([]string(nil), argv...), stdin: append([]byte(nil), stdin...)})
	if len(argv) >= 2 && argv[0] == "systemd-creds" && argv[1] == "encrypt" {
		if f.failEncrypt {
			return commandResult{ExitCode: 1}, errors.New("fake encrypt failure")
		}
		if err := os.WriteFile(argv[len(argv)-1], []byte("sealed"), 0o600); err != nil {
			return commandResult{ExitCode: 1}, err
		}
		return commandResult{}, nil
	}
	if len(argv) >= 2 && argv[0] == "systemd-creds" && argv[1] == "decrypt" {
		return commandResult{Stdout: append([]byte(nil), f.decrypt...)}, nil
	}
	return commandResult{ExitCode: 1}, errors.New("unexpected fake command")
}

func makeSealDeviceState(t *testing.T) (string, []byte) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	keys, err := core.GenerateDeviceKeys(bytes.NewReader(bytes.Repeat([]byte{62}, 64)))
	if err != nil {
		t.Fatal(err)
	}
	device, err := client.NewDevice("machine", "machine", "Host", "https://api.example", keys)
	if err != nil {
		t.Fatal(err)
	}
	if err := saveDevice(dir, device); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, client.DeviceFileName))
	if err != nil {
		t.Fatal(err)
	}
	return dir, data
}

func TestSealDeviceEncryptsOnStdinAndVerifiesDecryption(t *testing.T) {
	dir, plain := makeSealDeviceState(t)
	t.Setenv("LIONKEY_HOME", dir)
	outPath := filepath.Join(t.TempDir(), "lionkey-device.cred")
	fake := &sealFakeRunner{decrypt: plain}
	var output bytes.Buffer
	if err := runSealDeviceWithRunner([]string{"--out", outPath}, &output, fake); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), outPath) {
		t.Fatalf("seal output omitted destination: %q", output.String())
	}
	if len(fake.calls) != 2 {
		t.Fatalf("systemd-creds call count = %d, want 2", len(fake.calls))
	}
	if got := fake.calls[0]; len(got.argv) != 5 || strings.Join(got.argv, " ") != "systemd-creds encrypt --name=lionkey-device - "+outPath || !bytes.Equal(got.stdin, plain) {
		t.Fatalf("unexpected encrypt invocation: %#v", got)
	}
	if got := fake.calls[1]; len(got.argv) != 5 || strings.Join(got.argv, " ") != "systemd-creds decrypt --name=lionkey-device "+outPath+" -" {
		t.Fatalf("unexpected decrypt invocation: %#v", got)
	}
	if _, err := os.Stat(filepath.Join(dir, client.DeviceFileName)); err != nil {
		t.Fatal("plaintext device was removed without --remove-plain")
	}
}

func TestSealDeviceRemovesPlaintextOnlyAfterMatchingDecrypt(t *testing.T) {
	dir, plain := makeSealDeviceState(t)
	t.Setenv("LIONKEY_HOME", dir)
	outPath := filepath.Join(t.TempDir(), "lionkey-device.cred")
	fake := &sealFakeRunner{decrypt: plain}
	if err := runSealDeviceWithRunner([]string{"--out", outPath, "--remove-plain"}, &bytes.Buffer{}, fake); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, client.DeviceFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("plaintext device still exists after verified seal: %v", err)
	}
}

func TestSealDeviceDecryptMismatchKeepsPlaintext(t *testing.T) {
	dir, _ := makeSealDeviceState(t)
	t.Setenv("LIONKEY_HOME", dir)
	outPath := filepath.Join(t.TempDir(), "lionkey-device.cred")
	fake := &sealFakeRunner{decrypt: []byte("different")}
	if err := runSealDeviceWithRunner([]string{"--out", outPath, "--remove-plain"}, &bytes.Buffer{}, fake); err == nil {
		t.Fatal("decrypt mismatch was accepted")
	}
	if _, err := os.Stat(filepath.Join(dir, client.DeviceFileName)); err != nil {
		t.Fatal("decrypt mismatch removed plaintext")
	}
}

func TestSealDeviceEncryptFailureKeepsPlaintext(t *testing.T) {
	dir, _ := makeSealDeviceState(t)
	t.Setenv("LIONKEY_HOME", dir)
	outPath := filepath.Join(t.TempDir(), "lionkey-device.cred")
	fake := &sealFakeRunner{failEncrypt: true}
	if err := runSealDeviceWithRunner([]string{"--out", outPath, "--remove-plain"}, &bytes.Buffer{}, fake); err == nil {
		t.Fatal("encryption failure was accepted")
	}
	if _, err := os.Stat(filepath.Join(dir, client.DeviceFileName)); err != nil {
		t.Fatal("encryption failure removed plaintext")
	}
}

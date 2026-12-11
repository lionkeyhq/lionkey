package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"lionkey.com.tw/core/client"
)

func runSealDevice(args []string, out io.Writer) error {
	return runSealDeviceWithRunner(args, out, execCommandRunner{})
}

func runSealDeviceWithRunner(args []string, out io.Writer, commands commandRunner) error {
	flags := newFlagSet("seal-device")
	outputPath := flags.String("out", "", "sealed device credential path")
	removePlain := flags.Bool("remove-plain", false, "remove device.json after verification")
	if err := flags.Parse(args); err != nil {
		return usageError(err)
	}
	if flags.NArg() != 0 || *outputPath == "" {
		return usageError(errors.New("seal-device requires --out PATH"))
	}
	dir, err := stateDir()
	if err != nil {
		return err
	}
	if _, err := client.NewFileKeyStore(dir).Load(); err != nil {
		return err
	}
	plainPath := filepath.Join(dir, client.DeviceFileName)
	plainInfo, err := os.Lstat(plainPath)
	if err != nil || plainInfo.Mode()&os.ModeSymlink != 0 || !plainInfo.Mode().IsRegular() {
		return fmt.Errorf("%w: plaintext device is unavailable", client.ErrInvalidState)
	}
	plain, err := os.ReadFile(plainPath)
	if err != nil {
		return fmt.Errorf("%w: read plaintext device", client.ErrInvalidState)
	}
	defer zeroBytes(plain)
	destination, err := validateSealOutputPath(*outputPath)
	if err != nil {
		return err
	}
	plainAbsolute, err := filepath.Abs(plainPath)
	if err != nil || destination == plainAbsolute {
		return fmt.Errorf("%w: sealed credential must not replace plaintext device", client.ErrInvalidState)
	}
	result, runErr := runSyncCommand(context.Background(), commands, []string{"systemd-creds", "encrypt", "--name=" + client.DeviceCredentialName, "-", destination}, plain, syncCommandTimeout)
	if runErr != nil || result.ExitCode != 0 {
		return fmt.Errorf("%w: device credential encryption failed", client.ErrInvalidState)
	}
	sealedInfo, err := os.Lstat(destination)
	if err != nil || sealedInfo.Mode()&os.ModeSymlink != 0 || !sealedInfo.Mode().IsRegular() {
		return fmt.Errorf("%w: sealed device credential is unavailable", client.ErrInvalidState)
	}
	if err := os.Chmod(destination, 0o600); err != nil {
		return fmt.Errorf("%w: protect sealed device credential", client.ErrInvalidState)
	}
	if err := syncDirectory(filepath.Dir(destination)); err != nil {
		return err
	}
	result, runErr = runSyncCommand(context.Background(), commands, []string{"systemd-creds", "decrypt", "--name=" + client.DeviceCredentialName, destination, "-"}, nil, syncCommandTimeout)
	decrypted := result.Stdout
	if runErr != nil || result.ExitCode != 0 || !bytes.Equal(decrypted, plain) {
		zeroBytes(decrypted)
		return fmt.Errorf("%w: sealed device credential verification failed", client.ErrInvalidState)
	}
	zeroBytes(decrypted)
	if *removePlain {
		if err := os.Remove(plainPath); err != nil {
			return fmt.Errorf("%w: remove plaintext device: %v", client.ErrInvalidState, err)
		}
		if err := syncDirectory(dir); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(out, "sealed device credential: %s\n", destination); err != nil {
		return fmt.Errorf("%w: write seal result: %v", client.ErrInvalidState, err)
	}
	return nil
}

func validateSealOutputPath(path string) (string, error) {
	if path == "" || filepath.Base(path) == "." || filepath.Base(path) == ".." {
		return "", usageError(errors.New("seal-device output path is invalid"))
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", usageError(errors.New("seal-device output path is invalid"))
	}
	parentInfo, err := os.Stat(filepath.Dir(abs))
	if err != nil || !parentInfo.IsDir() {
		return "", fmt.Errorf("%w: sealed credential directory is unavailable", client.ErrInvalidState)
	}
	if info, err := os.Lstat(abs); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return "", fmt.Errorf("%w: sealed credential path is unsafe", client.ErrInvalidState)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("%w: inspect sealed credential path", client.ErrInvalidState)
	}
	return abs, nil
}

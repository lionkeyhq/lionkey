package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"lionkey.com.tw/core/client"
)

// runFirstRun wires firstRunWith to this computer: the state directory, the native prompter, the Worker
// vault status, `lionkey setup`, `lionkey recover` and the agent socket. handled=false → print usage.
func runFirstRun(in io.Reader, out, errOut io.Writer) (bool, int) {
	dir, err := stateDir()
	if err != nil {
		return false, exitOK
	}
	p, perr := defaultPrompter(in, out)
	if perr != nil {
		p = nil
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	d := firstRunDeps{
		HasDevice: func() (bool, error) { return deviceFileExists(dir) },
		GUI:       p != nil && p.HasGUI(),
		TTY:       isCharDevice(in),
		Vault: func(ctx context.Context) (client.VaultStatusV3, error) {
			c, err := client.NewClient(selectAPI("", nil), nil)
			if err != nil {
				return client.VaultStatusV3{}, err
			}
			return c.GetVault(ctx)
		},
		Setup: func(ctx context.Context, out io.Writer) error {
			return runSetupWith(ctx, nil, in, out, defaultSetupDeps())
		},
		Recover:  func(ctx context.Context, out io.Writer) error { return runRecover(nil, in, out) },
		Prompter: p,
		Ask: func(ctx context.Context, op string, body any) (map[string]any, error) {
			return askAgent(ctx, dir, op, body)
		},
		Poll:    3 * time.Second,
		Timeout: 10 * time.Minute,
	}
	handled, err := firstRunWith(ctx, d, out)
	if !handled {
		return false, exitOK
	}
	if err != nil {
		fmt.Fprintf(errOut, "error: %v\n", err)
		return true, classifyError(err)
	}
	return true, exitOK
}

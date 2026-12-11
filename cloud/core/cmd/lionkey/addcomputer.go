package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

const ceremonyLockName = "ceremony.lock"

// runAddComputer is the add-computer command: the old computer enrolls a new one.
func runAddComputer(args []string, in io.Reader, out io.Writer) error {
	for _, arg := range args {
		if arg == "--words" || arg == "-words" || strings.HasPrefix(arg, "--words=") || strings.HasPrefix(arg, "-words=") {
			tellUser(out, T_WORDS_ARGV)
			return usageError(errors.New("--words is not accepted"))
		}
	}
	fs := newFlagSet("add-computer")
	cancelFlag := fs.Bool("cancel", false, "")
	showConfirm := fs.Bool("show-confirm", false, "")
	api := fs.String("api", "", "")
	if err := fs.Parse(args); err != nil {
		return usageError(err)
	}
	if fs.NArg() > 0 {
		tellUser(out, T_WORDS_ARGV)
		return usageError(errors.New("add-computer takes no arguments"))
	}
	dir, err := stateDir()
	if err != nil {
		return err
	}
	if *showConfirm {
		p, err := defaultPrompter(in, out)
		if err != nil {
			return showSavedConfirm(context.Background(), dir, nil, out, lk3Now())
		}
		return showSavedConfirm(context.Background(), dir, p, out, lk3Now())
	}
	device, state, err := loadV3Machine(dir)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *cancelFlag {
		c, err := newV3Client(device, *api)
		if err != nil {
			return err
		}
		if state.Ceremony != nil && state.Ceremony.ID != "" {
			_ = c.AbortCeremony(ctx, state.Ceremony.ID, "cancelled")
		}
		if err := clearCeremony(dir, &state); err != nil {
			return err
		}
		fmt.Fprintln(out, "已取消加入新電腦。")
		return nil
	}
	// E2E-8 D6: when the agent runs, it owns the dialogs and the LAN permission; follow its status.
	if handled, err := addComputerViaAgent(ctx, askAgentForAddComputer(dir), out, 2*time.Second, 11*time.Minute); handled {
		return err
	}
	p, err := defaultPrompter(in, out)
	if err != nil {
		return err
	}
	return addComputer(ctx, dir, device, *api, p, out, defaultSetupDeps())
}

// addComputer drives the SAS ceremony from the old computer until it is done.
func addComputer(ctx context.Context, dir string, device client.Device, api string, p humanPrompter, out io.Writer, deps setupDeps) error {
	c, err := newV3Client(device, api)
	if err != nil {
		return err
	}
	ts, err := syncTrustV3(ctx, c, dir, lk3Now())
	if err != nil {
		return err
	}
	state, err := client.NewFileStateStore(dir).Load()
	if err != nil {
		return err
	}
	if state.Ceremony != nil && state.Ceremony.ID != "" && lk3Now().UnixMilli() > state.Ceremony.ArmedUntil+20*60*1000 {
		if err := clearCeremony(dir, &state); err != nil {
			return err
		}
	}
	if state.Ceremony == nil || state.Ceremony.ID == "" {
		if err := armCeremony(ctx, c, dir, ts, &state, out, lk3Now()); err != nil {
			return err
		}
	} else if state.Ceremony.PairCode != "" {
		// Resuming a pending ceremony (e.g. the terminal was closed): show the pair code again,
		// otherwise the new computer cannot join and the user just waits for the timeout.
		tellUser(out, T_E8_DASH_WAITING)
		fmt.Fprintf(out, "配對碼：%s\n", state.Ceremony.PairCode)
		tellUser(out, armHint)
	}
	release, ok, err := acquireCeremonyLock(dir)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("另一個 lionkey add-computer 正在執行")
	}
	defer release()
	defer stopArmAdvertisement("")
	startArmAdvertisement(ts.VaultID, state.Ceremony, lk3Now())
	ctx2, cancel := context.WithTimeout(ctx, 2*deps.timeout+5*time.Minute)
	defer cancel()
	for {
		done, next, err := stepCeremonyM(ctx2, c, dir, device, ts, p, out, lk3Now(), deps.noColor)
		ts = next
		if err != nil {
			return err
		}
		if done {
			// Confirmation waiting has its own lifetime, independent of pairing timeout.
			for {
				pending, err := checkConfirmationReminder(ctx, c, dir, device, p, out, lk3Now(), deps.noColor)
				if err == nil && !pending {
					return nil
				}
				if err != nil && !isTransientReminderError(err) {
					return err
				}
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(deps.pollInterval):
				}
			}
		}
		select {
		case <-ctx2.Done():
			return errors.New("timed out; run lionkey add-computer again")
		case <-time.After(deps.pollInterval):
		}
	}
}

// armCeremony arms the server for a new device and records the pending ceremony.
func armCeremony(ctx context.Context, c *client.Client, dir string, ts core.TrustState, state *client.State, out io.Writer, now time.Time) error {
	if len(ts.RecoveryPub) == 0 {
		tellUser(out, T_KIT_REQUIRED)
		return &verificationError{err: errors.New("recovery kit required")}
	}
	n := now.UnixMilli()
	kept := state.CeremonyFailures[:0]
	for _, f := range state.CeremonyFailures {
		if f >= n-3600000 {
			kept = append(kept, f)
		}
	}
	state.CeremonyFailures = kept
	if len(state.CeremonyFailures) >= 3 {
		return &verificationError{err: errors.New("新電腦的字對不上太多次，為了安全請 1 小時後再試。")}
	}
	resp, err := c.Arm(ctx)
	if err != nil {
		var he *client.HTTPError
		if errors.As(err, &he) && he.StatusCode == 409 {
			switch he.ServerError {
			case "recovery_kit_required":
				tellUser(out, T_KIT_REQUIRED)
				return &verificationError{err: errors.New("recovery kit required")}
			case "already_armed":
				return errors.New("已經有一個加入新電腦的流程在進行中（10 分鐘後自動結束），或執行 lionkey add-computer --cancel")
			}
		}
		return err
	}
	state.Ceremony = &client.PendingCeremony{ID: resp.CeremonyID, PairCode: resp.PairCode, ArmedUntil: resp.ArmedUntil}
	if err := client.NewFileStateStore(dir).Save(*state); err != nil {
		return err
	}
	startArmAdvertisement(ts.VaultID, state.Ceremony, now)
	tellUser(out, T_E8_DASH_WAITING)
	fmt.Fprintf(out, "配對碼：%s\n", resp.PairCode)
	tellUser(out, armHint)
	return nil
}

// b32key decodes a base64 string and reports whether it is a 32-byte key.
func b32key(s string) ([]byte, bool) {
	b, err := core.DecodeBase64(s)
	if err != nil || len(b) != 32 {
		return nil, false
	}
	return b, true
}

// acquireCeremonyLock takes the add-computer lock file, stealing it from dead processes.
func acquireCeremonyLock(dir string) (func(), bool, error) {
	return acquireNamedLock(dir, ceremonyLockName)
}

// serveCeremonyDuties advances a pending ceremony in the background agent when no foreground add-computer runs.
func serveCeremonyDuties(ctx context.Context, snap *machineSnapshotV3, p humanPrompter, out io.Writer, now time.Time) error {
	if snap.state.Ceremony == nil || snap.state.Ceremony.ID == "" {
		stopArmAdvertisement("")
		_, err := checkConfirmationReminder(ctx, snap.httpClient, snap.dir, snap.device, p, out, now, false)
		if errors.Is(err, errNoHuman) {
			return nil
		}
		return err
	}
	release, ok, err := acquireCeremonyLock(snap.dir)
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	defer release()
	startArmAdvertisement(snap.trust.VaultID, snap.state.Ceremony, now)
	_, next, err := stepCeremonyM(ctx, snap.httpClient, snap.dir, snap.device, snap.trust, p, out, now, true)
	snap.trust = next
	if s, lerr := client.NewFileStateStore(snap.dir).Load(); lerr == nil {
		snap.state = s
	}
	if errors.Is(err, errNoHuman) {
		return nil
	}
	return err
}

// clearCeremony marks the stored ceremony for removal and saves the state.
func clearCeremony(dir string, state *client.State) error {
	if state.Ceremony != nil {
		stopArmAdvertisement(state.Ceremony.ID)
	}
	state.Ceremony = &client.PendingCeremony{}
	err := client.NewFileStateStore(dir).Save(*state)
	state.Ceremony = nil
	return err
}

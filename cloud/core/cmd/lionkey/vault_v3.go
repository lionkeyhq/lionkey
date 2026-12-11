package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

// addV3Options are the parsed flags of `lionkey add` for a v3 machine.
type addV3Options struct {
	label, title, api string
	useStdin          bool
	allowAI           *bool  // nil = ask the person (default yes)
	value             []byte // preset value (H11 scan import); when non-nil it is used instead of stdin/prompt
}

// runAddV3 implements `lionkey add` for a v3 machine.
func runAddV3(args []string, in io.Reader, out io.Writer) error {
	args = moveKnownFlagsFirst(args, map[string]bool{"--title": true, "--api": true, "--stdin": false, "--allow-ai": true})
	fs := newFlagSet("add")
	var title, api, allowAI string
	var useStdin bool
	fs.StringVar(&title, "title", "", "item title")
	fs.StringVar(&api, "api", "", "API base URL")
	fs.BoolVar(&useStdin, "stdin", false, "read value from stdin")
	fs.StringVar(&allowAI, "allow-ai", "", "allow AI: true or false")
	if err := fs.Parse(args); err != nil {
		return usageError(err)
	}
	var allow *bool
	switch allowAI {
	case "":
	case "true":
		v := true
		allow = &v
	case "false":
		v := false
		allow = &v
	default:
		return usageError(errors.New("--allow-ai must be true or false"))
	}
	rest := fs.Args()
	if len(rest) != 1 || !validLabel(rest[0]) {
		return usageError(errors.New("add requires LABEL matching [a-z0-9][a-z0-9._:-]{0,127}"))
	}
	opt := addV3Options{label: rest[0], title: title, api: api, useStdin: useStdin, allowAI: allow}
	if opt.title == "" {
		opt.title = opt.label
	}
	if len(opt.title) < 1 || len(opt.title) > 200 {
		return usageError(errors.New("title must be 1..200 bytes"))
	}
	dir, err := stateDir()
	if err != nil {
		return err
	}
	device, _, err := loadV3Machine(dir)
	if err != nil {
		return err
	}
	p, perr := defaultPrompter(in, out)
	if perr != nil {
		p = nil
	}
	return addItemV3(context.Background(), dir, device, opt, in, p, out)
}

// addItemV3 seals a key value and uploads it as a new item version for a v3 machine.
func addItemV3(ctx context.Context, dir string, device client.Device, opt addV3Options, in io.Reader, p humanPrompter, out io.Writer) error {
	me := device.DeviceID
	var value []byte
	var err error
	if opt.value != nil {
		value = make([]byte, len(opt.value))
		copy(value, opt.value)
	} else if opt.useStdin {
		value, err = readPipedValue(in)
		if err != nil {
			return err
		}
	} else {
		if p == nil {
			return fmt.Errorf("%w（或在終端機用 --stdin 從管線輸入）", errNoHuman)
		}
		value, err = p.Secret(ctx, "lionkey", "請貼上「"+opt.label+"」的值（不會顯示在畫面上，也不會給 AI 看）")
		if errors.Is(err, errCancelled) {
			return usageError(errors.New("cancelled"))
		}
		if err != nil {
			return err
		}
	}
	defer zeroBytes(value)
	if len(value) == 0 {
		return usageError(errors.New("the value is empty"))
	}
	allow := true
	if opt.allowAI != nil {
		allow = *opt.allowAI
	} else if p != nil {
		ok, err := p.YesNo(ctx, "lionkey", "允許這台電腦上的 AI 工具使用「"+opt.label+"」嗎？", "允許", "不允許")
		if errors.Is(err, errCancelled) {
			return usageError(errors.New("cancelled"))
		}
		if errors.Is(err, errNoHuman) {
			allow = true
		} else if err != nil {
			return err
		} else {
			allow = ok
		}
	}
	snap, err := loadMachineSnapshotV3(ctx, dir, device, opt.api)
	if err != nil {
		return err
	}
	prev, exists, err := findItemByLabelV3(snap.items, snap.labels, opt.label)
	if err != nil {
		return err
	}
	if exists && snap.state.ItemAuthors[prev.ItemID] != me {
		return &verificationError{err: fmt.Errorf("「%s」是別台電腦建立的金鑰，只能在那台電腦上更新", opt.label)}
	}
	var id, versionText string
	if exists {
		prevVer, err := parseItemVersion(prev.Version)
		if err != nil {
			return err
		}
		if prevVer == 1<<53-1 {
			return &verificationError{err: errors.New("item version cannot be increased")}
		}
		id = prev.ItemID
		versionText = strconv.FormatUint(prevVer+1, 10)
	} else {
		id, err = newItemID()
		if err != nil {
			return err
		}
		versionText = "1"
	}
	keys, err := device.Keys()
	if err != nil {
		return err
	}
	defer zeroDeviceKeys(&keys)
	dek, err := core.NewDEK()
	if err != nil {
		return err
	}
	defer zeroBytes(dek)
	ct, err := core.SealItem(dek, value, id, versionText)
	if err != nil {
		return err
	}
	rw := "none"
	_, recoveryPub, recoverySignPub := snap.trust.EffectiveRecovery(lk3Now().UnixMilli())
	if len(recoveryPub) == 32 {
		rw, err = core.WrapToRecovery(recoveryPub, dek, id, versionText)
		if err != nil {
			return err
		}
	}
	sig, err := core.SignItem(keys.SigningPrivate, id, versionText, ct, opt.label)
	if err != nil {
		return err
	}
	if err := snap.httpClient.PutItemV3(ctx, client.PutItemRequestV3{ID: id, Version: versionText, Label: opt.label, Title: opt.title, Ciphertext: ct, RecoveryWrap: rw, RecoverySignPub: core.EncodeBase64(recoverySignPub), Sig: core.EncodeBase64(sig)}); err != nil {
		return err
	}
	wrap, err := core.WrapToDevice(keys.EncryptionPublic, dek, "dek", me, id, versionText)
	if err != nil {
		return err
	}
	gsig, err := core.SignGrant(keys.SigningPrivate, id, versionText, me, wrap)
	if err != nil {
		return err
	}
	if err := snap.httpClient.PutGrantV3(ctx, client.GrantRequestV3{ItemID: id, Version: versionText, DeviceID: me, WrappedDEK: wrap, Sig: core.EncodeBase64(gsig), ApprovalID: nil}); err != nil {
		return err
	}
	st := snap.state
	if st.AIAllowed == nil {
		st.AIAllowed = map[string]bool{}
	}
	if st.ItemAuthors == nil {
		st.ItemAuthors = map[string]string{}
	}
	st.AIAllowed[id] = allow
	st.ItemAuthors[id] = me
	if err := st.AcceptItemVersion(id, versionText); err != nil {
		return err
	}
	if err := client.NewFileStateStore(dir).Save(st); err != nil {
		return err
	}
	fmt.Fprintf(out, "label: %s\nversion: %s\n", opt.label, versionText)
	if !allow {
		fmt.Fprintf(out, "AI 不能使用這把金鑰；要允許時執行 lionkey allow %s\n", opt.label)
	}
	if exists {
		tellUser(out, "其他電腦要用新版本時，會再請你用 Face ID 核准一次。")
	}
	return nil
}

// runAllow implements `lionkey allow` for a v3 machine.
func runAllow(args []string, out io.Writer) error {
	args = moveKnownFlagsFirst(args, map[string]bool{"--api": true})
	fs := newFlagSet("allow")
	api := fs.String("api", "", "API base URL")
	if err := fs.Parse(args); err != nil {
		return usageError(err)
	}
	rest := fs.Args()
	if len(rest) != 1 || !validLabel(rest[0]) {
		return usageError(errors.New("allow requires LABEL matching [a-z0-9][a-z0-9._:-]{0,127}"))
	}
	dir, err := stateDir()
	if err != nil {
		return err
	}
	device, _, err := loadV3Machine(dir)
	if err != nil {
		return err
	}
	return allowItemV3(context.Background(), dir, device, rest[0], *api, out, os.Getenv("NO_COLOR") != "")
}

// allowItemV3 requests a grant approval so this machine's AI can use a key.
func allowItemV3(ctx context.Context, dir string, device client.Device, label, api string, out io.Writer, noColor bool) error {
	c, err := newV3Client(device, api)
	if err != nil {
		return err
	}
	resp, err := c.RequestApproval(ctx, client.ApprovalRequestV3{Kind: "grant", Label: label, Reason: "允許這台電腦上的 AI 使用這把金鑰"})
	if err != nil {
		var he *client.HTTPError
		if errors.As(err, &he) {
			if he.StatusCode == 404 {
				return &verificationError{err: fmt.Errorf("沒有叫「%s」的金鑰", label)}
			}
			if he.StatusCode == 409 && he.ServerError == "recovery_kit_required" {
				tellUser(out, T_KIT_REQUIRED)
				return &verificationError{err: errors.New("recovery kit required")}
			}
		}
		return err
	}
	p, err := defaultPrompter(os.Stdin, out)
	if err != nil {
		return cancelLocalApproval(c, resp.ApprovalID, err)
	}
	req := localApproval{LocalApprovalRequest: core.LocalApprovalRequest{Kind: "grant", TargetID: device.DeviceID, Labels: []string{label}}, ApprovalID: resp.ApprovalID, TargetName: device.Name}
	if err := presentLocalApproval(ctx, dir, p, req, lk3Now()); err != nil {
		return cancelLocalApproval(c, resp.ApprovalID, err)
	}
	tellUser(out, "請用手機打開下面的連結（或掃 QR 碼），看清楚電腦和金鑰名稱後用 Face ID 同意。")
	printApprovalLink(out, resp.URL, noColor)
	return nil
}

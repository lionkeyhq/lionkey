package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	T_E8_ADD_SECRET     = "請貼上「%s」的值（不會顯示在畫面上，也不會給 AI 看）。"
	T_E8_IMPORT_PICK    = "選擇要匯入的 .env 檔"
	T_E8_IMPORT_CONFIRM = "要加入 %d 把金鑰嗎？值是 lionkey 直接從檔案讀取的，不會出現在網頁上。\n\n%s"
	T_E8_ALLOW_ON       = "要允許這台電腦上的 AI 工具使用「%s」嗎？AI 看不到值，但可以用它執行指令。"
	T_E8_DELETE         = "要刪除「%s」嗎？你所有的電腦都不能再用它，刪除後無法復原。供應商那邊的金鑰仍然有效，記得到供應商那裡停用。"
	T_E8_REMOVE_HERE    = "要從這台電腦移除「%s」嗎？其他電腦不受影響。"
	T_E8_RENAME_CONFIRM = "要把「%s」改名為「%s」嗎？改名會記錄在信任記錄中。"
	T_E8_ARM_CONFIRM    = "要讓一台新電腦加入你的 lionkey 嗎？只有你自己正要加新電腦時，才按「加入新電腦」。"
	dashImportTTL       = 5 * time.Minute
	dashImportMax       = 512 << 10
)

// dashItem is one key as the dashboard sees it (no value, no ciphertext).
type dashItem struct {
	ID, Label, Version  string
	AllowAI, AuthorHere bool
}

// dashAPIDeps is everything the handlers need; production wires real functions, tests fakes.
type dashAPIDeps struct {
	Now            func() time.Time
	AfterFunc      func(time.Duration, func())
	Prompter       humanPrompter
	State          func(ctx context.Context) (any, error)
	Items          func(ctx context.Context) (map[string]dashItem, error)
	AddItem        func(ctx context.Context, label string, value []byte, allowAI bool) error
	SetAllowAI     func(ctx context.Context, id string, on bool) error
	RequestAI      func(ctx context.Context, id string) (approvalURL string, err error)
	Rename         func(ctx context.Context, id, label string) error
	Delete         func(ctx context.Context, id string) error
	RemoveHere     func(ctx context.Context, id string) error
	PairStart      func(ctx context.Context) error
	PairCancel     func(ctx context.Context) error
	RemoveMachine  func(ctx context.Context, id string) (approvalURL string, err error)
	CardCreate     func(ctx context.Context) error
	CardTest       func(ctx context.Context) error
	CardRevoke     func(ctx context.Context) error
	RecoveryCancel func(ctx context.Context, seq int64) error
	PairURL        func(ctx context.Context, id string) (string, error) // phone approval link of the live ceremony id (D5 QR)
}

// dashImport holds parsed .env values in agent memory for at most dashImportTTL.
type dashImport struct {
	entries []EnvEntry
	names   []dashImportName
	expires time.Time
}

// dashImportName is one NAME→label suggestion for the confirm dialog.
type dashImportName struct {
	Name  string `json:"name"`
	Label string `json:"label"`
	OK    bool   `json:"ok"`
}

// dashAPI holds the deps and the pending imports.
type dashAPI struct {
	d         dashAPIDeps
	mu        sync.Mutex
	imports   map[string]*dashImport
	approvals *dashApprovalStore // approval links the agent created (D5: QR and link display)
}

// dashStr decodes a strict JSON string body field.
func dashStr(r json.RawMessage) (string, error) {
	var v any
	if err := json.Unmarshal(r, &v); err != nil {
		return "", &dashError{Status: 400, Code: "invalid"}
	}
	s, ok := v.(string)
	if !ok {
		return "", &dashError{Status: 400, Code: "invalid"}
	}
	return s, nil
}

// dashBool decodes a strict JSON bool body field.
func dashBool(r json.RawMessage) (bool, error) {
	var v bool
	if err := json.Unmarshal(r, &v); err != nil {
		return false, &dashError{Status: 400, Code: "invalid"}
	}
	return v, nil
}

// dashPosInt decodes a strict positive JSON integer.
func dashPosInt(r json.RawMessage) (int64, error) {
	var v any
	if err := json.Unmarshal(r, &v); err != nil {
		return 0, &dashError{Status: 400, Code: "invalid"}
	}
	f, ok := v.(float64)
	if !ok || f != float64(int64(f)) || f < 1 {
		return 0, &dashError{Status: 400, Code: "invalid"}
	}
	return int64(f), nil
}

// prompt returns the prompter or errNoHuman.
func (a *dashAPI) prompt() (humanPrompter, error) {
	if a.d.Prompter == nil {
		return nil, errNoHuman
	}
	return a.d.Prompter, nil
}

// item returns one item by id, or 404 not_found.
func (a *dashAPI) item(ctx context.Context, c dashCall) (dashItem, error) {
	items, err := a.d.Items(ctx)
	if err != nil {
		return dashItem{}, err
	}
	it, ok := items[c.Req.PathValue("id")]
	if !ok {
		return dashItem{}, &dashError{Status: 404, Code: "not_found"}
	}
	return it, nil
}

// pruneImports zeroes and forgets every import whose expiry has passed.
func (a *dashAPI) pruneImports(now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for id, im := range a.imports {
		if !now.Before(im.expires) {
			a.discardImportLocked(id, im)
		}
	}
}

// discardImportLocked clears an import only if it is still the current one.
// The caller holds a.mu.
func (a *dashAPI) discardImportLocked(id string, im *dashImport) {
	if a.imports[id] != im {
		return
	}
	for i := range im.entries {
		zeroBytes(im.entries[i].Value)
	}
	im.entries = nil
	delete(a.imports, id)
}

// registerDashAPI registers every endpoint on s and returns the API.
func registerDashAPI(s *dashServer, d dashAPIDeps) *dashAPI {
	a := &dashAPI{d: d, imports: map[string]*dashImport{}, approvals: newDashApprovalStore(d.Now)}
	registerDashQR(s, a.approvals, func(ctx context.Context, id string) (string, error) {
		if a.d.PairURL == nil {
			return "", errors.New("not_found")
		}
		return a.d.PairURL(ctx, id)
	})
	registerDashProfiles(s)

	s.Handle("GET", "/api/state", nil, func(ctx context.Context, c dashCall) (any, error) {
		return a.d.State(ctx)
	})

	s.Handle("GET", "/api/imports/{id}", nil, func(ctx context.Context, c dashCall) (any, error) {
		a.pruneImports(a.d.Now())
		a.mu.Lock()
		im := a.imports[c.Req.PathValue("id")]
		a.mu.Unlock()
		if im == nil {
			return nil, &dashError{Status: 404, Code: "not_found"}
		}
		return map[string]any{"import": c.Req.PathValue("id"), "names": im.names}, nil
	})

	s.HandleOp("/api/items/add", []string{"label"}, func(ctx context.Context, c dashCall) (string, error) {
		p, err := a.prompt()
		if err != nil {
			return "", err
		}
		label, err := dashStr(c.Body["label"])
		if err != nil || !validLabel(label) {
			return "", &dashError{Status: 400, Code: "invalid"}
		}
		v, btn, err := p.SecretChoice(ctx, "lionkey", fmt.Sprintf(T_E8_ADD_SECRET, label), []string{"取消", "儲存（AI 不能用）", "儲存並允許 AI 使用"})
		if err != nil {
			return "", err
		}
		if len(v) == 0 {
			zeroBytes(v)
			return "", &dashError{Status: 400, Code: "empty"}
		}
		defer zeroBytes(v)
		if err := a.d.AddItem(ctx, label, v, btn == "儲存並允許 AI 使用"); err != nil {
			return "", err
		}
		return "added", nil
	})

	s.HandleOp("/api/items/import/pick", nil, func(ctx context.Context, c dashCall) (string, error) {
		p, err := a.prompt()
		if err != nil {
			return "", err
		}
		path, err := p.ChooseFile(ctx, T_E8_IMPORT_PICK)
		if err != nil {
			return "", err
		}
		f, err := os.Open(path)
		if err != nil {
			return "", &dashError{Status: 400, Code: "invalid_file"}
		}
		b, err := io.ReadAll(io.LimitReader(f, dashImportMax+1))
		f.Close()
		if err != nil {
			return "", &dashError{Status: 400, Code: "invalid_file"}
		}
		if len(b) > dashImportMax {
			zeroBytes(b)
			return "", &dashError{Status: 413, Code: "too_large"}
		}
		entries, _, err := ParseDotenv(b)
		zeroBytes(b)
		if err != nil {
			return "", &dashError{Status: 400, Code: "invalid_file"}
		}
		items, err := a.d.Items(ctx)
		if err != nil {
			for i := range entries {
				zeroBytes(entries[i].Value)
			}
			return "", err
		}
		taken := map[string]bool{}
		for _, it := range items {
			taken[it.Label] = true
		}
		names := make([]dashImportName, len(entries))
		for i, e := range entries {
			label, ok := SuggestLabel(e.Name, taken)
			if ok {
				taken[label] = true
			}
			names[i] = dashImportName{Name: e.Name, Label: label, OK: ok}
		}
		raw := make([]byte, 16)
		if _, err := rand.Read(raw); err != nil {
			return "", err
		}
		id := hex.EncodeToString(raw)
		a.mu.Lock()
		im := &dashImport{entries: entries, names: names, expires: a.d.Now().Add(dashImportTTL)}
		a.imports[id] = im
		afterFunc := a.d.AfterFunc
		if afterFunc == nil {
			afterFunc = func(d time.Duration, f func()) { time.AfterFunc(d, f) }
		}
		afterFunc(dashImportTTL, func() {
			a.mu.Lock()
			defer a.mu.Unlock()
			a.discardImportLocked(id, im)
		})
		a.mu.Unlock()
		return "import:" + id, nil
	})

	s.HandleOp("/api/items/import/commit", []string{"import", "rows"}, func(ctx context.Context, c dashCall) (string, error) {
		p, err := a.prompt()
		if err != nil {
			return "", err
		}
		id, err := dashStr(c.Body["import"])
		if err != nil {
			return "", err
		}
		var rows []struct {
			Name  string `json:"name"`
			Label string `json:"label"`
		}
		dec := json.NewDecoder(bytes.NewReader(c.Body["rows"]))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&rows); err != nil || dec.More() {
			return "", &dashError{Status: 400, Code: "invalid"}
		}
		a.pruneImports(a.d.Now())
		a.mu.Lock()
		im := a.imports[id]
		if im == nil {
			a.mu.Unlock()
			return "", &dashError{Status: 404, Code: "not_found"}
		}
		entryNames := make(map[string]bool, len(im.entries))
		for _, e := range im.entries {
			entryNames[e.Name] = true
		}
		entryCount := len(im.entries)
		a.mu.Unlock()
		if len(rows) < 1 || len(rows) > entryCount {
			return "", &dashError{Status: 400, Code: "invalid"}
		}
		items, err := a.d.Items(ctx)
		if err != nil {
			return "", err
		}
		used := map[string]bool{}
		seenName, seenLabel := map[string]bool{}, map[string]bool{}
		for _, it := range items {
			used[it.Label] = true
		}
		for _, r := range rows {
			if seenName[r.Name] || !validLabel(r.Label) || seenLabel[r.Label] || used[r.Label] {
				return "", &dashError{Status: 400, Code: "invalid"}
			}
			if !entryNames[r.Name] {
				return "", &dashError{Status: 400, Code: "invalid"}
			}
			seenName[r.Name], seenLabel[r.Label] = true, true
		}
		lines := make([]string, len(rows))
		for i, r := range rows {
			lines[i] = r.Name + " → " + r.Label
		}
		btn, err := p.Choice3(ctx, "lionkey", fmt.Sprintf(T_E8_IMPORT_CONFIRM, len(rows), strings.Join(lines, "\n")), [3]string{"取消", "加入（AI 不能用）", "加入並允許 AI 使用"})
		finish := func() {
			a.mu.Lock()
			a.discardImportLocked(id, im)
			a.mu.Unlock()
		}
		if err != nil {
			finish()
			return "", err
		}
		if btn == "取消" {
			finish()
			return "", errCancelled
		}
		n := 0
		for _, r := range rows {
			a.mu.Lock()
			if a.imports[id] != im || !a.d.Now().Before(im.expires) {
				a.discardImportLocked(id, im)
				a.mu.Unlock()
				return "", &dashError{Status: 404, Code: "not_found"}
			}
			var value []byte
			for _, e := range im.entries {
				if e.Name == r.Name {
					value = append([]byte(nil), e.Value...)
					break
				}
			}
			a.mu.Unlock()
			err := a.d.AddItem(ctx, r.Label, value, btn == "加入並允許 AI 使用")
			zeroBytes(value)
			if err != nil {
				finish()
				return "", err
			}
			n++
		}
		finish()
		return fmt.Sprintf("imported:%d", n), nil
	})

	s.HandleOp("/api/items/{id}/allow-ai", []string{"on"}, func(ctx context.Context, c dashCall) (string, error) {
		on, err := dashBool(c.Body["on"])
		if err != nil {
			return "", err
		}
		id := c.Req.PathValue("id")
		items, err := a.d.Items(ctx)
		if err != nil {
			return "", err
		}
		it, ok := items[id]
		if !on {
			if !ok {
				return "", &dashError{Status: 404, Code: "not_found"}
			}
			if err := a.d.SetAllowAI(ctx, id, false); err != nil {
				return "", err
			}
			return "ai_off", nil
		}
		if !ok {
			url, err := a.d.RequestAI(ctx, id)
			if err != nil {
				return "", err
			}
			aid, err := a.approvals.Put(url)
			if err != nil {
				return "", err
			}
			return "approval:" + aid, nil
		}
		p, err := a.prompt()
		if err != nil {
			return "", err
		}
		yes, err := p.YesNo(ctx, "lionkey", fmt.Sprintf(T_E8_ALLOW_ON, it.Label), "允許", "取消")
		if err != nil {
			return "", err
		}
		if !yes {
			return "", errCancelled
		}
		if err := a.d.SetAllowAI(ctx, id, true); err != nil {
			return "", err
		}
		return "ai_on", nil
	})

	s.HandleOp("/api/items/{id}/rename", []string{"label"}, func(ctx context.Context, c dashCall) (string, error) {
		it, err := a.item(ctx, c)
		if err != nil {
			return "", err
		}
		label, err := dashStr(c.Body["label"])
		if err != nil || !validLabel(label) || label == it.Label {
			return "", &dashError{Status: 400, Code: "invalid"}
		}
		p, err := a.prompt()
		if err != nil {
			return "", err
		}
		yes, err := p.YesNo(ctx, "lionkey", fmt.Sprintf(T_E8_RENAME_CONFIRM, it.Label, label), "改名", "取消")
		if err != nil {
			return "", err
		}
		if !yes {
			return "", errCancelled
		}
		if err := a.d.Rename(ctx, c.Req.PathValue("id"), label); err != nil {
			var na *notAuthorError
			if errors.As(err, &na) {
				return "", &dashError{Status: 409, Code: "not_author"}
			}
			return "", err
		}
		return "renamed", nil
	})

	s.HandleOp("/api/items/{id}/delete", nil, func(ctx context.Context, c dashCall) (string, error) {
		it, err := a.item(ctx, c)
		if err != nil {
			return "", err
		}
		p, err := a.prompt()
		if err != nil {
			return "", err
		}
		if it.AuthorHere {
			yes, err := p.YesNo(ctx, "lionkey", fmt.Sprintf(T_E8_DELETE, it.Label), "刪除", "取消")
			if err != nil {
				return "", err
			}
			if !yes {
				return "", errCancelled
			}
			if err := a.d.Delete(ctx, c.Req.PathValue("id")); err != nil {
				return "", err
			}
			return "deleted", nil
		}
		yes, err := p.YesNo(ctx, "lionkey", fmt.Sprintf(T_E8_REMOVE_HERE, it.Label), "移除", "取消")
		if err != nil {
			return "", err
		}
		if !yes {
			return "", errCancelled
		}
		if err := a.d.RemoveHere(ctx, c.Req.PathValue("id")); err != nil {
			return "", err
		}
		return "removed", nil
	})

	s.HandleOp("/api/pair/start", nil, func(ctx context.Context, c dashCall) (string, error) {
		p, err := a.prompt()
		if err != nil {
			return "", err
		}
		yes, err := p.YesNo(ctx, "lionkey", T_E8_ARM_CONFIRM, "加入新電腦", "取消")
		if err != nil {
			return "", err
		}
		if !yes {
			return "", errCancelled
		}
		if err := a.d.PairStart(ctx); err != nil {
			return "", err
		}
		return "armed", nil
	})

	s.Handle("POST", "/api/pair/cancel", nil, func(ctx context.Context, c dashCall) (any, error) {
		if err := a.d.PairCancel(ctx); err != nil {
			return nil, err
		}
		return map[string]bool{"ok": true}, nil
	})

	s.Handle("POST", "/api/machines/{id}/remove", nil, func(ctx context.Context, c dashCall) (any, error) {
		url, err := a.d.RemoveMachine(ctx, c.Req.PathValue("id"))
		if err != nil {
			return nil, err
		}
		aid, err := a.approvals.Put(url)
		if err != nil {
			return nil, err
		}
		return map[string]string{"approval": aid, "approval_url": url}, nil
	})

	s.HandleOp("/api/recovery/card/create", nil, func(ctx context.Context, c dashCall) (string, error) {
		if err := a.d.CardCreate(ctx); err != nil {
			return "", err
		}
		return "card_created", nil
	})
	s.HandleOp("/api/recovery/card/test", nil, func(ctx context.Context, c dashCall) (string, error) {
		if err := a.d.CardTest(ctx); err != nil {
			return "", err
		}
		return "card_ok", nil
	})
	s.HandleOp("/api/recovery/card/revoke", nil, func(ctx context.Context, c dashCall) (string, error) {
		if err := a.d.CardRevoke(ctx); err != nil {
			return "", err
		}
		return "card_revoked", nil
	})

	s.HandleOp("/api/recovery/cancel", []string{"recover_seq"}, func(ctx context.Context, c dashCall) (string, error) {
		seq, err := dashPosInt(c.Body["recover_seq"])
		if err != nil {
			return "", err
		}
		if err := a.d.RecoveryCancel(ctx, seq); err != nil {
			return "", err
		}
		return "cancel_requested", nil
	})

	return a
}

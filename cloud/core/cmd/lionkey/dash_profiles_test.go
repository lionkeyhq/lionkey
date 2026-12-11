package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

type dashProfilesTestHarness struct {
	t        *testing.T
	dir      string
	filePath string
	srv      *dashServer
	api      *dashProfiles
}

func newDashProfilesTestHarness(t *testing.T) *dashProfilesTestHarness {
	t.Helper()
	dir := t.TempDir()

	origStateDir := aiProfileStateDir
	origLookPath := aiLookPath
	aiProfileStateDir = func() (string, error) { return dir, nil }
	aiLookPath = func(file string) (string, error) { return "", errors.New("not found") }
	t.Cleanup(func() {
		aiProfileStateDir = origStateDir
		aiLookPath = origLookPath
	})

	return &dashProfilesTestHarness{
		t:        t,
		dir:      dir,
		filePath: filepath.Join(dir, aiProfilesFilename),
		srv:      &dashServer{},
		api:      &dashProfiles{},
	}
}

func (h *dashProfilesTestHarness) get() *httptest.ResponseRecorder {
	h.t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/ai-profiles", nil)
	rec := httptest.NewRecorder()
	h.srv.callAPI(rec, req, nil, h.api.list)
	return rec
}

func (h *dashProfilesTestHarness) postRaw(path string, keys []string, fn dashFunc, body string) *httptest.ResponseRecorder {
	h.t.Helper()
	portStr := fmt.Sprint(h.srv.port)
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Host = "127.0.0.1:" + portStr
	req.Header.Set("Origin", "http://127.0.0.1:"+portStr)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Lionkey", "1")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec := httptest.NewRecorder()
	h.srv.callAPI(rec, req, keys, fn)
	return rec
}

func (h *dashProfilesTestHarness) save(payload any) *httptest.ResponseRecorder {
	h.t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		h.t.Fatalf("marshal payload: %v", err)
	}
	return h.postRaw("/api/ai-profiles/save", dashAIProfileSaveKeys, h.api.save, string(raw))
}

func (h *dashProfilesTestHarness) del(payload any) *httptest.ResponseRecorder {
	h.t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		h.t.Fatalf("marshal payload: %v", err)
	}
	return h.postRaw("/api/ai-profiles/delete", dashAIProfileDeleteKeys, h.api.delete, string(raw))
}

func decodeDashErrCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var resp struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode error body %q: %v", rec.Body.String(), err)
	}
	return resp.Error
}

func pickTestNonChatProvider() string {
	if _, ok := proxyProviders["cloudflare"]; ok {
		return "cloudflare"
	}
	ids := make([]string, 0, len(proxyProviders))
	for id := range proxyProviders {
		if id != "openai" && id != "anthropic" {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	if len(ids) > 0 {
		return ids[0]
	}
	return "anthropic"
}

func TestDashProfilesListEmptyAndProviders(t *testing.T) {
	h := newDashProfilesTestHarness(t)

	rec := h.get()
	if rec.Code != http.StatusOK {
		t.Fatalf("GET status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var got dashAIProfilesResp
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if len(got.Profiles) != 0 {
		t.Fatalf("expected 0 profiles, got %d", len(got.Profiles))
	}
	if !reflect.DeepEqual(got.Providers.Chat, []string{"anthropic", "openai"}) {
		t.Fatalf("chat providers = %v, want [anthropic openai]", got.Providers.Chat)
	}
	wantAll := make([]string, 0, len(proxyProviders))
	for id := range proxyProviders {
		wantAll = append(wantAll, id)
	}
	sort.Strings(wantAll)
	if !reflect.DeepEqual(got.Providers.All, wantAll) {
		t.Fatalf("all providers = %v, want %v", got.Providers.All, wantAll)
	}
}

func TestDashProfilesSaveListDuplicateReplaceAndDelete(t *testing.T) {
	h := newDashProfilesTestHarness(t)
	svcProv := pickTestNonChatProvider()

	rec := h.save(map[string]any{
		"name":    "work",
		"command": []string{"claude", "--model", "sonnet"},
		"chat":    "openai=openai:api",
		"keys":    map[string]string{svcProv: "svc:main:token"},
		"replace": false,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("save status = %d, body = %s", rec.Code, rec.Body.String())
	}

	info, err := os.Stat(h.filePath)
	if err != nil {
		t.Fatalf("stat profiles file: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("profiles file perm = %04o, want 0600", perm)
	}

	listRec := h.get()
	if listRec.Code != http.StatusOK {
		t.Fatalf("list status = %d, body = %s", listRec.Code, listRec.Body.String())
	}
	var got dashAIProfilesResp
	if err := json.Unmarshal(listRec.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal list: %v", err)
	}
	if len(got.Profiles) != 1 {
		t.Fatalf("profiles count = %d, want 1", len(got.Profiles))
	}
	if got.Profiles[0].Name != "work" ||
		!reflect.DeepEqual(got.Profiles[0].Command, []string{"claude", "--model", "sonnet"}) ||
		got.Profiles[0].Chat != "openai=openai:api" ||
		got.Profiles[0].Keys[svcProv] != "svc:main:token" {
		t.Fatalf("unexpected saved profile: %+v", got.Profiles[0])
	}

	// Duplicate without replace fails with profile_exists.
	dupRec := h.save(map[string]any{
		"name":    "work",
		"command": []string{"codex"},
		"chat":    "",
		"keys":    map[string]string{},
		"replace": false,
	})
	if dupRec.Code != http.StatusConflict {
		t.Fatalf("duplicate status = %d, want %d; body = %s", dupRec.Code, http.StatusConflict, dupRec.Body.String())
	}
	if code := decodeDashErrCode(t, dupRec); code != "profile_exists" {
		t.Fatalf("duplicate error = %q, want profile_exists", code)
	}

	// With replace=true overwrites the existing profile.
	repRec := h.save(map[string]any{
		"name":    "work",
		"command": []string{"codex"},
		"chat":    "anthropic=anthropic:api",
		"keys":    map[string]string{},
		"replace": true,
	})
	if repRec.Code != http.StatusOK {
		t.Fatalf("replace status = %d, body = %s", repRec.Code, repRec.Body.String())
	}

	listRec = h.get()
	got.Profiles = nil // json.Unmarshal merges into existing maps; start clean
	if err := json.Unmarshal(listRec.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal list after replace: %v", err)
	}
	if len(got.Profiles) != 1 {
		t.Fatalf("profiles count after replace = %d, want 1", len(got.Profiles))
	}
	if !reflect.DeepEqual(got.Profiles[0].Command, []string{"codex"}) ||
		got.Profiles[0].Chat != "anthropic=anthropic:api" ||
		len(got.Profiles[0].Keys) != 0 {
		t.Fatalf("profile not overwritten as expected: %+v", got.Profiles[0])
	}

	// Delete existing profile.
	delRec := h.del(map[string]any{"name": "work"})
	if delRec.Code != http.StatusOK {
		t.Fatalf("delete status = %d, body = %s", delRec.Code, delRec.Body.String())
	}

	listRec = h.get()
	if err := json.Unmarshal(listRec.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal list after delete: %v", err)
	}
	if len(got.Profiles) != 0 {
		t.Fatalf("profiles count after delete = %d, want 0", len(got.Profiles))
	}

	// Delete missing profile returns profile_not_found.
	missRec := h.del(map[string]any{"name": "work"})
	if missRec.Code != http.StatusNotFound {
		t.Fatalf("delete missing status = %d, want %d; body = %s", missRec.Code, http.StatusNotFound, missRec.Body.String())
	}
	if code := decodeDashErrCode(t, missRec); code != "profile_not_found" {
		t.Fatalf("delete missing error = %q, want profile_not_found", code)
	}
}

func TestDashProfilesInvalidLeavesFileUnchanged(t *testing.T) {
	h := newDashProfilesTestHarness(t)

	seed := h.save(map[string]any{
		"name":    "base",
		"command": []string{"claude"},
		"chat":    "openai=openai:api",
		"keys":    map[string]string{},
		"replace": false,
	})
	if seed.Code != http.StatusOK {
		t.Fatalf("seed save failed: %d %s", seed.Code, seed.Body.String())
	}
	before, err := os.ReadFile(h.filePath)
	if err != nil {
		t.Fatalf("read seed file: %v", err)
	}

	badRec := h.save(map[string]any{
		"name":    "badchat",
		"command": []string{"claude"},
		"chat":    "cloudflare=x",
		"keys":    map[string]string{},
		"replace": false,
	})
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("invalid profile status = %d, want %d; body = %s", badRec.Code, http.StatusBadRequest, badRec.Body.String())
	}
	if code := decodeDashErrCode(t, badRec); code != "invalid_profile" {
		t.Fatalf("invalid profile error = %q, want invalid_profile", code)
	}

	after, err := os.ReadFile(h.filePath)
	if err != nil {
		t.Fatalf("read file after invalid save: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatalf("profiles file changed after invalid save")
	}
}

func TestDashProfilesCorruptFileUnchanged(t *testing.T) {
	h := newDashProfilesTestHarness(t)

	corruptBytes := []byte("{not valid json\n")
	if err := os.WriteFile(h.filePath, corruptBytes, 0o600); err != nil {
		t.Fatalf("write corrupt file: %v", err)
	}

	listRec := h.get()
	if listRec.Code != http.StatusConflict {
		t.Fatalf("corrupt list status = %d, want %d; body = %s", listRec.Code, http.StatusConflict, listRec.Body.String())
	}
	if code := decodeDashErrCode(t, listRec); code != "profiles_corrupt" {
		t.Fatalf("corrupt list error = %q, want profiles_corrupt", code)
	}

	saveRec := h.save(map[string]any{
		"name":    "work",
		"command": []string{"claude"},
		"chat":    "",
		"keys":    map[string]string{},
		"replace": true,
	})
	if saveRec.Code != http.StatusConflict {
		t.Fatalf("corrupt save status = %d, want %d; body = %s", saveRec.Code, http.StatusConflict, saveRec.Body.String())
	}
	if code := decodeDashErrCode(t, saveRec); code != "profiles_corrupt" {
		t.Fatalf("corrupt save error = %q, want profiles_corrupt", code)
	}

	after, err := os.ReadFile(h.filePath)
	if err != nil {
		t.Fatalf("read corrupt file after save attempt: %v", err)
	}
	if !bytes.Equal(corruptBytes, after) {
		t.Fatalf("corrupt file was modified: got %q, want %q", after, corruptBytes)
	}
}

func TestDashProfilesUnknownJSONKeyRejected(t *testing.T) {
	h := newDashProfilesTestHarness(t)

	saveRec := h.postRaw(
		"/api/ai-profiles/save",
		dashAIProfileSaveKeys,
		h.api.save,
		`{"name":"work","command":["claude"],"extra_field":"nope"}`,
	)
	if saveRec.Code == http.StatusOK {
		t.Fatalf("expected unknown key on save to be rejected, got 200: %s", saveRec.Body.String())
	}

	delRec := h.postRaw(
		"/api/ai-profiles/delete",
		dashAIProfileDeleteKeys,
		h.api.delete,
		`{"name":"work","extra_field":"nope"}`,
	)
	if delRec.Code == http.StatusOK {
		t.Fatalf("expected unknown key on delete to be rejected, got 200: %s", delRec.Body.String())
	}
}

func TestDashProfilesToolsUsesInjectedLookPath(t *testing.T) {
	h := newDashProfilesTestHarness(t)

	aiLookPath = func(file string) (string, error) {
		if file == "claude" || file == "aider" {
			return "/usr/local/bin/" + file, nil
		}
		return "", errors.New("not found")
	}

	rec := h.get()
	if rec.Code != http.StatusOK {
		t.Fatalf("GET status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var got dashAIProfilesResp
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if !reflect.DeepEqual(got.Tools, []string{"claude", "aider"}) {
		t.Fatalf("tools = %v, want [claude aider]", got.Tools)
	}
}

func TestDashProfilesNoSecretLeak(t *testing.T) {
	h := newDashProfilesTestHarness(t)
	svcProv := pickTestNonChatProvider()

	// Simulated vault secret values that must never appear in any profile response or file.
	vaultSecrets := map[string]string{
		"openai:api":     "sk-lionkey-noleak-openai-9f8e7d6c5b4a",
		"svc:main:token": "tok-lionkey-noleak-service-1a2b3c4d5e",
	}

	assertNoLeak := func(where, body string) {
		t.Helper()
		for label, secret := range vaultSecrets {
			if strings.Contains(body, secret) {
				t.Fatalf("secret for %q leaked in %s", label, where)
			}
		}
	}

	saveRec := h.save(map[string]any{
		"name":    "secure",
		"command": []string{"claude"},
		"chat":    "openai=openai:api",
		"keys":    map[string]string{svcProv: "svc:main:token"},
		"replace": false,
	})
	if saveRec.Code != http.StatusOK {
		t.Fatalf("save status = %d, body = %s", saveRec.Code, saveRec.Body.String())
	}
	assertNoLeak("POST /api/ai-profiles/save", saveRec.Body.String())

	listRec := h.get()
	if listRec.Code != http.StatusOK {
		t.Fatalf("list status = %d, body = %s", listRec.Code, listRec.Body.String())
	}
	assertNoLeak("GET /api/ai-profiles", listRec.Body.String())

	fileData, err := os.ReadFile(h.filePath)
	if err != nil {
		t.Fatalf("read profiles file: %v", err)
	}
	assertNoLeak("ai-profiles.json", string(fileData))

	delRec := h.del(map[string]any{"name": "secure"})
	if delRec.Code != http.StatusOK {
		t.Fatalf("delete status = %d, body = %s", delRec.Code, delRec.Body.String())
	}
	assertNoLeak("POST /api/ai-profiles/delete", delRec.Body.String())
}

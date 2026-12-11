package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"sync"
)

var (
	dashAIProfileSaveKeys   = []string{"name", "command", "chat", "keys", "replace"}
	dashAIProfileDeleteKeys = []string{"name"}
)

type dashAIProfile struct {
	Name    string            `json:"name"`
	Command []string          `json:"command"`
	Chat    string            `json:"chat"`
	Keys    map[string]string `json:"keys"`
}

type dashAIProvidersResp struct {
	Chat []string `json:"chat"`
	All  []string `json:"all"`
}

type dashAIProfilesResp struct {
	Profiles  []dashAIProfile     `json:"profiles"`
	Tools     []string            `json:"tools"`
	Providers dashAIProvidersResp `json:"providers"`
}

type dashProfiles struct {
	mu sync.Mutex
}

// registerDashProfiles registers the AI profile dashboard endpoints on s.
// SECURITY: AI profiles only hold tool commands and key labels — never secret
// key values — and cannot change key tiers or approval requirements, so no
// native confirmation dialog is needed. All state-changing endpoints still go
// through s.Handle, which enforces the dashboard's session, Origin, CSRF, and
// strict JSON key checks.
func registerDashProfiles(s *dashServer) {
	p := &dashProfiles{}
	s.Handle("GET", "/api/ai-profiles", nil, p.list)
	s.Handle("POST", "/api/ai-profiles/save", dashAIProfileSaveKeys, p.save)
	s.Handle("POST", "/api/ai-profiles/delete", dashAIProfileDeleteKeys, p.delete)
}

func isAIProfilesCorruptErr(err error) bool {
	return err != nil && strings.Contains(err.Error(), "AI 設定組檔案損壞")
}

func toDashAIProfile(p aiProfile) dashAIProfile {
	cmd := make([]string, len(p.Command))
	copy(cmd, p.Command)
	keys := make(map[string]string, len(p.Keys))
	for k, v := range p.Keys {
		keys[k] = v
	}
	return dashAIProfile{
		Name:    p.Name,
		Command: cmd,
		Chat:    p.Chat,
		Keys:    keys,
	}
}

func dashOptStr(r json.RawMessage) (string, error) {
	if len(r) == 0 || bytes.Equal(bytes.TrimSpace(r), []byte("null")) {
		return "", nil
	}
	return dashStr(r)
}

func dashOptBool(r json.RawMessage) (bool, error) {
	if len(r) == 0 || bytes.Equal(bytes.TrimSpace(r), []byte("null")) {
		return false, nil
	}
	return dashBool(r)
}

func dashStrSlice(r json.RawMessage) ([]string, error) {
	if len(r) == 0 {
		return nil, &dashError{Status: http.StatusBadRequest, Code: "invalid_profile"}
	}
	var raw []json.RawMessage
	if err := json.Unmarshal(r, &raw); err != nil || raw == nil {
		return nil, &dashError{Status: http.StatusBadRequest, Code: "invalid_profile"}
	}
	out := make([]string, len(raw))
	for i, elem := range raw {
		s, err := dashStr(elem)
		if err != nil {
			return nil, &dashError{Status: http.StatusBadRequest, Code: "invalid_profile"}
		}
		out[i] = s
	}
	return out, nil
}

func dashStrMap(r json.RawMessage) (map[string]string, error) {
	if len(r) == 0 || bytes.Equal(bytes.TrimSpace(r), []byte("null")) {
		return nil, nil
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(r, &raw); err != nil || raw == nil {
		return nil, &dashError{Status: http.StatusBadRequest, Code: "invalid_profile"}
	}
	if len(raw) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		s, err := dashStr(v)
		if err != nil {
			return nil, &dashError{Status: http.StatusBadRequest, Code: "invalid_profile"}
		}
		out[k] = s
	}
	return out, nil
}

func (p *dashProfiles) list(ctx context.Context, c dashCall) (any, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	path, err := aiProfilesPath()
	if err != nil {
		return nil, err
	}
	store, err := loadAIProfiles(path)
	if err != nil {
		if isAIProfilesCorruptErr(err) {
			return nil, &dashError{Status: http.StatusConflict, Code: "profiles_corrupt"}
		}
		return nil, err
	}

	profiles := make([]dashAIProfile, 0, len(store.Profiles))
	for _, prof := range store.Profiles {
		profiles = append(profiles, toDashAIProfile(prof))
	}

	tools := make([]string, 0, len(aiKnownTools))
	for _, tool := range aiKnownTools {
		if _, err := aiLookPath(tool); err == nil {
			tools = append(tools, tool)
		}
	}

	allProviders := make([]string, 0, len(proxyProviders))
	for id := range proxyProviders {
		allProviders = append(allProviders, id)
	}
	sort.Strings(allProviders)

	return dashAIProfilesResp{
		Profiles: profiles,
		Tools:    tools,
		Providers: dashAIProvidersResp{
			Chat: []string{"anthropic", "openai"},
			All:  allProviders,
		},
	}, nil
}

func (p *dashProfiles) save(ctx context.Context, c dashCall) (any, error) {
	if len(c.Body["name"]) == 0 {
		return nil, &dashError{Status: http.StatusBadRequest, Code: "invalid_profile"}
	}
	name, err := dashStr(c.Body["name"])
	if err != nil {
		return nil, &dashError{Status: http.StatusBadRequest, Code: "invalid_profile"}
	}
	command, err := dashStrSlice(c.Body["command"])
	if err != nil {
		return nil, err
	}
	chat, err := dashOptStr(c.Body["chat"])
	if err != nil {
		return nil, &dashError{Status: http.StatusBadRequest, Code: "invalid_profile"}
	}
	keys, err := dashStrMap(c.Body["keys"])
	if err != nil {
		return nil, err
	}
	replace, err := dashOptBool(c.Body["replace"])
	if err != nil {
		return nil, &dashError{Status: http.StatusBadRequest, Code: "invalid_profile"}
	}

	profile := aiProfile{
		Name:    name,
		Command: command,
		Chat:    chat,
		Keys:    keys,
	}
	if err := validateAIProfile(profile); err != nil {
		return nil, &dashError{Status: http.StatusBadRequest, Code: "invalid_profile"}
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	path, err := aiProfilesPath()
	if err != nil {
		return nil, err
	}
	store, err := loadAIProfiles(path)
	if err != nil {
		if isAIProfilesCorruptErr(err) {
			return nil, &dashError{Status: http.StatusConflict, Code: "profiles_corrupt"}
		}
		return nil, err
	}

	idx := -1
	for i, existing := range store.Profiles {
		if existing.Name == profile.Name {
			idx = i
			break
		}
	}
	if idx >= 0 {
		if !replace {
			return nil, &dashError{Status: http.StatusConflict, Code: "profile_exists"}
		}
		store.Profiles[idx] = profile
	} else {
		if len(store.Profiles) >= aiProfileMaxCount {
			return nil, &dashError{Status: http.StatusBadRequest, Code: "invalid_profile"}
		}
		store.Profiles = append(store.Profiles, profile)
	}

	store.Version = aiProfilesVersion
	if err := saveAIProfiles(path, store); err != nil {
		return nil, err
	}
	return map[string]any{
		"ok":      true,
		"profile": toDashAIProfile(profile),
	}, nil
}

func (p *dashProfiles) delete(ctx context.Context, c dashCall) (any, error) {
	if len(c.Body["name"]) == 0 {
		return nil, &dashError{Status: http.StatusBadRequest, Code: "invalid"}
	}
	name, err := dashStr(c.Body["name"])
	if err != nil || name == "" {
		return nil, &dashError{Status: http.StatusBadRequest, Code: "invalid"}
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	path, err := aiProfilesPath()
	if err != nil {
		return nil, err
	}
	store, err := loadAIProfiles(path)
	if err != nil {
		if isAIProfilesCorruptErr(err) {
			return nil, &dashError{Status: http.StatusConflict, Code: "profiles_corrupt"}
		}
		return nil, err
	}

	idx := -1
	for i, existing := range store.Profiles {
		if existing.Name == name {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil, &dashError{Status: http.StatusNotFound, Code: "profile_not_found"}
	}

	store.Profiles = append(store.Profiles[:idx], store.Profiles[idx+1:]...)
	store.Version = aiProfilesVersion
	if err := saveAIProfiles(path, store); err != nil {
		return nil, err
	}
	return map[string]any{"ok": true}, nil
}

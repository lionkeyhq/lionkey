package main

import (
	"context"
	"sync"
)

// serialPrompter shares a single dialog lock across agent and dashboard work.
type serialPrompter struct {
	p  humanPrompter
	mu sync.Mutex
}

func (s *serialPrompter) HasGUI() bool { return s.p.HasGUI() }
func (s *serialPrompter) Secret(ctx context.Context, title, prompt string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.p.Secret(ctx, title, prompt)
}
func (s *serialPrompter) Text(ctx context.Context, title, prompt string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.p.Text(ctx, title, prompt)
}
func (s *serialPrompter) YesNo(ctx context.Context, title, prompt, yes, no string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.p.YesNo(ctx, title, prompt, yes, no)
}
func (s *serialPrompter) Show(ctx context.Context, title, text, button string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.p.Show(ctx, title, text, button)
}
func (s *serialPrompter) SecretChoice(ctx context.Context, title, prompt string, buttons []string) ([]byte, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.p.SecretChoice(ctx, title, prompt, buttons)
}
func (s *serialPrompter) Choose(ctx context.Context, title, prompt string, items []string, ok, cancel string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.p.Choose(ctx, title, prompt, items, ok, cancel)
}
func (s *serialPrompter) ChooseFile(ctx context.Context, prompt string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.p.ChooseFile(ctx, prompt)
}
func (s *serialPrompter) ChooseSaveFile(ctx context.Context, prompt, name string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.p.ChooseSaveFile(ctx, prompt, name)
}
func (s *serialPrompter) Choice3(ctx context.Context, title, prompt string, buttons [3]string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.p.Choice3(ctx, title, prompt, buttons)
}

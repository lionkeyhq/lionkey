package main

import "context"

// SecretChoice records the request and pops one scripted secret and one button choice.
func (p *fakePrompter) SecretChoice(ctx context.Context, title, prompt string, buttons []string) ([]byte, string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.asked = append(p.asked, title+"\n"+prompt)
	if p.noHuman {
		return nil, "", errNoHuman
	}
	if len(p.secrets) == 0 || len(p.choices) == 0 {
		return nil, "", errCancelled
	}
	s := p.secrets[0]
	p.secrets = p.secrets[1:]
	c := p.choices[0]
	p.choices = p.choices[1:]
	return []byte(s), c, nil
}

// Choose records the request and pops one scripted item choice.
func (p *fakePrompter) Choose(ctx context.Context, title, prompt string, items []string, ok, cancel string) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.asked = append(p.asked, title+"\n"+prompt)
	if p.noHuman {
		return "", errNoHuman
	}
	if len(p.choices) == 0 {
		return "", errCancelled
	}
	c := p.choices[0]
	p.choices = p.choices[1:]
	return c, nil
}

// ChooseFile records the request and pops one scripted file path.
func (p *fakePrompter) ChooseFile(ctx context.Context, prompt string) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.asked = append(p.asked, "file\n"+prompt)
	if p.noHuman {
		return "", errNoHuman
	}
	if len(p.files) == 0 {
		return "", errCancelled
	}
	f := p.files[0]
	p.files = p.files[1:]
	return f, nil
}

// ChooseSaveFile records the request and pops one scripted save path.
func (p *fakePrompter) ChooseSaveFile(ctx context.Context, prompt, defaultName string) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.asked = append(p.asked, "file\n"+prompt)
	if p.noHuman {
		return "", errNoHuman
	}
	if len(p.files) == 0 {
		return "", errCancelled
	}
	f := p.files[0]
	p.files = p.files[1:]
	return f, nil
}

// Choice3 records the request and pops one scripted button choice.
func (p *fakePrompter) Choice3(ctx context.Context, title, prompt string, buttons [3]string) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.asked = append(p.asked, title+"\n"+prompt)
	if p.noHuman {
		return "", errNoHuman
	}
	if len(p.choices) == 0 {
		return "", errCancelled
	}
	c := p.choices[0]
	p.choices = p.choices[1:]
	return c, nil
}

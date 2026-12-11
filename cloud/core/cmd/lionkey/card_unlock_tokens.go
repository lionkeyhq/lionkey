package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"lionkey.com.tw/core/client"
)

type storedCardUnlockToken struct {
	Token    string    `json:"token"`
	Received time.Time `json:"received"`
}

// updateCardUnlockTokens serializes read/modify/write across agent and foreground processes.
func updateCardUnlockTokens(dir string, incoming []client.CardUnlockTokenV3, take string, now time.Time) (string, error) {
	lockDir := filepath.Join(dir, "card-unlock-lock")
	if err := os.MkdirAll(lockDir, 0700); err != nil {
		return "", err
	}
	lock, err := acquireSyncStateLock(lockDir)
	if err != nil {
		return "", err
	}
	defer lock.Close()
	path := filepath.Join(dir, "card-unlock-tokens.json")
	tokens := map[string]storedCardUnlockToken{}
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return "", err
	}
	if len(data) > 0 {
		if err := json.Unmarshal(data, &tokens); err != nil {
			return "", errors.New("invalid card unlock token store")
		}
	}
	if tokens == nil {
		tokens = map[string]storedCardUnlockToken{}
	}
	for id, row := range tokens {
		if row.Token == "" || row.Received.IsZero() || !now.Before(row.Received.Add(24*time.Hour)) {
			delete(tokens, id)
		}
	}
	for _, row := range incoming {
		if row.ApprovalID != "" && row.UnlockToken != "" {
			if _, exists := tokens[row.ApprovalID]; !exists {
				tokens[row.ApprovalID] = storedCardUnlockToken{row.UnlockToken, now}
			}
		}
	}
	token := tokens[take].Token
	if take != "" {
		delete(tokens, take)
	}
	data, err = json.Marshal(tokens)
	if err != nil {
		return "", err
	}
	f, err := os.CreateTemp(dir, ".card-unlock-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return "", err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return "", err
	}
	return token, nil
}

func saveDutiesTokens(dir string, duties client.DutiesV3) error {
	_, err := updateCardUnlockTokens(dir, duties.CardUnlockTokens, "", time.Now())
	return err
}

func awaitCardUnlockToken(ctx context.Context, srv cardServer, approvalID string) (string, error) {
	if approvalID == "" {
		return "", errors.New("missing card unlock approval id")
	}
	source, hasTokens := srv.(interface {
		CardUnlockTokens(context.Context) ([]client.CardUnlockTokenV3, error)
	})
	dutiesSource, hasDuties := srv.(interface {
		Duties(context.Context) (client.DutiesV3, error)
	})
	if !hasTokens && !hasDuties {
		return "", errors.New("card unlock tokens unavailable")
	}
	dir, err := stateDir()
	if err != nil {
		return "", err
	}
	deps := defaultRecoverDeps()
	deadline := time.NewTimer(deps.timeout)
	defer deadline.Stop()
	for {
		token, err := updateCardUnlockTokens(dir, nil, approvalID, time.Now())
		if err != nil {
			return "", err
		}
		if token != "" {
			return token, nil
		}
		var incoming []client.CardUnlockTokenV3
		if hasTokens {
			incoming, err = source.CardUnlockTokens(ctx)
		} else {
			var duties client.DutiesV3
			duties, err = dutiesSource.Duties(ctx)
			incoming = duties.CardUnlockTokens
		}
		if err != nil {
			return "", err
		}
		if _, err := updateCardUnlockTokens(dir, incoming, "", time.Now()); err != nil {
			return "", err
		}
		token, err = updateCardUnlockTokens(dir, nil, approvalID, time.Now())
		if err != nil {
			return "", err
		}
		if token != "" {
			return token, nil
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-deadline.C:
			return "", errors.New("等待恢復卡解鎖核准逾時")
		case <-time.After(deps.pollInterval):
		}
	}
}

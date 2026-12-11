package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	aiAddTimeout         = 6 * time.Minute
	aiAddMaxResponseSize = 64 << 10
)

var (
	errNotInAISession      = errors.New("這個指令只能在 lionkey ai 啟動的 AI 工作階段裡使用。")
	errInvalidAIControlURL = errors.New("無效的 LIONKEY_AI_CONTROL 位址")
	errUnsafeAIEnv         = errors.New("回應包含不安全的環境變數值，已拒絕輸出。")
)

func validateAIControlURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", errInvalidAIControlURL
	}
	if u.Scheme != "http" || u.User != nil || u.Opaque != "" {
		return "", errInvalidAIControlURL
	}
	if u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", errInvalidAIControlURL
	}
	host, portStr, err := net.SplitHostPort(u.Host)
	if err != nil || host != "127.0.0.1" {
		return "", errInvalidAIControlURL
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != portStr {
		return "", errInvalidAIControlURL
	}
	canonical := "http://127.0.0.1:" + portStr
	if raw != canonical {
		return "", errInvalidAIControlURL
	}
	return canonical, nil
}

func isValidAIEnvName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isLetter := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if !isLetter && !isDigit {
			return false
		}
	}
	return true
}

func isValidAIEnvValue(val string) bool {
	if val == "" {
		return false
	}
	for i := 0; i < len(val); i++ {
		c := val[i]
		switch {
		case c >= 'A' && c <= 'Z':
		case c >= 'a' && c <= 'z':
		case c >= '0' && c <= '9':
		case c == '_' || c == ':' || c == '/' || c == '.' || c == '-':
		default:
			return false
		}
	}
	return true
}

func parseAIAddArgs(args []string) (provider, label string, jsonOut bool, err error) {
	var spec string
	for _, arg := range args {
		switch {
		case arg == "--json":
			jsonOut = true
		case strings.HasPrefix(arg, "-"):
			return "", "", false, usageError(fmt.Errorf("用法錯誤：不支援的選項 %q", arg))
		default:
			if spec != "" {
				return "", "", false, usageError(errors.New("用法錯誤：只能指定一個 PROVIDER=LABEL"))
			}
			spec = arg
		}
	}
	if spec == "" {
		return "", "", false, usageError(errors.New("用法錯誤：請指定 PROVIDER=LABEL"))
	}
	p, l, ok := strings.Cut(spec, "=")
	p = strings.TrimSpace(p)
	l = strings.TrimSpace(l)
	if !ok || p == "" || l == "" {
		return "", "", false, usageError(errors.New("用法錯誤：請使用 PROVIDER=LABEL 格式"))
	}
	return p, l, jsonOut, nil
}

func aiMountRequest(ctx context.Context, provider, label string) (mountResponse, int, error) {
	controlRaw := os.Getenv("LIONKEY_AI_CONTROL")
	pass := os.Getenv("LIONKEY_AI_PASS")
	if controlRaw == "" || pass == "" {
		return mountResponse{}, 0, errNotInAISession
	}

	controlURL, err := validateAIControlURL(controlRaw)
	if err != nil {
		return mountResponse{}, 0, err
	}

	reqBody, err := json.Marshal(mountRequest{
		Provider: provider,
		Label:    label,
	})
	if err != nil {
		return mountResponse{}, 0, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, controlURL+mountEndpointPath, bytes.NewReader(reqBody))
	if err != nil {
		return mountResponse{}, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(mountPassHeader, pass)

	client := &http.Client{
		Timeout: aiAddTimeout,
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: (&net.Dialer{
				Timeout: 5 * time.Second,
			}).DialContext,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	resp, err := client.Do(req)
	if err != nil {
		return mountResponse{}, 0, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, aiAddMaxResponseSize))
	if err != nil {
		return mountResponse{}, resp.StatusCode, err
	}

	if resp.StatusCode != http.StatusOK {
		return mountResponse{}, resp.StatusCode, fmt.Errorf("mount failed with status %d", resp.StatusCode)
	}

	var parsed mountResponse
	if err := json.Unmarshal(body, &parsed); err != nil || !parsed.OK {
		return mountResponse{}, resp.StatusCode, errors.New("invalid mount response")
	}

	for k, v := range parsed.Env {
		if !isValidAIEnvName(k) || !isValidAIEnvValue(v) {
			return mountResponse{}, resp.StatusCode, errUnsafeAIEnv
		}
	}

	return parsed, resp.StatusCode, nil
}

func runAIAdd(args []string, out, errOut io.Writer) error {
	provider, label, jsonOut, err := parseAIAddArgs(args)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), aiAddTimeout)
	defer cancel()

	parsed, status, err := aiMountRequest(ctx, provider, label)
	if err != nil {
		if errors.Is(err, errNotInAISession) || errors.Is(err, errInvalidAIControlURL) || errors.Is(err, errUnsafeAIEnv) {
			return err
		}
		reason := "無法加掛"
		if status == http.StatusTooManyRequests {
			reason = "太頻繁，請一分鐘後再試"
		}
		msg := fmt.Sprintf("無法加掛（%s）", reason)
		if errOut != nil {
			_, _ = fmt.Fprintln(errOut, msg)
		}
		return errors.New(msg)
	}

	names := make([]string, 0, len(parsed.Env))
	for k := range parsed.Env {
		names = append(names, k)
	}
	sort.Strings(names)

	if jsonOut {
		if out != nil {
			enc := json.NewEncoder(out)
			if err := enc.Encode(parsed); err != nil {
				return err
			}
		}
		return nil
	}

	if out != nil {
		for _, k := range names {
			if _, err := fmt.Fprintf(out, "export %s='%s'\n", k, parsed.Env[k]); err != nil {
				return err
			}
		}
	}
	if errOut != nil {
		_, _ = fmt.Fprintf(errOut, "已加掛「%s」。之後的指令請帶上上面這些變數（例如在同一行前面加上）。\n", label)
	}
	return nil
}

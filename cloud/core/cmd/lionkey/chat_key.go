package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	chatRateLimit  = 30
	chatRateWindow = time.Minute
)

var (
	chatMaxResponse int64 = 64 << 20
	chatTimeout           = 15 * time.Minute
)

func isChatPath(tpl proxyProvider, escapedPath string) bool {
	for _, re := range tpl.Chat {
		if re.MatchString(escapedPath) {
			return true
		}
	}
	return false
}

func (p *keyProxy) allowChat(provider string) bool {
	now := p.nowTime()
	cutoff := now.Add(-chatRateWindow)

	p.chatRateMu.Lock()
	defer p.chatRateMu.Unlock()

	times := p.chatTimes[provider]
	kept := times[:0]
	for _, ts := range times {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= chatRateLimit {
		p.chatTimes[provider] = kept
		return false
	}
	if p.chatTimes == nil {
		p.chatTimes = make(map[string][]time.Time)
	}
	p.chatTimes[provider] = append(kept, now)
	return true
}

type streamRedactor struct {
	patterns [][]byte
	hold     int
	pending  []byte
}

func newStreamRedactor(patterns [][]byte) *streamRedactor {
	maxPat := 0
	for _, pat := range patterns {
		if len(pat) > maxPat {
			maxPat = len(pat)
		}
	}
	hold := 0
	if maxPat > 0 {
		hold = maxPat - 1 + len(redactedPlaceholder)
	}
	return &streamRedactor{
		patterns: patterns,
		hold:     hold,
	}
}

func (r *streamRedactor) Write(p []byte) []byte {
	if len(p) == 0 {
		return nil
	}
	if r.hold == 0 {
		out := make([]byte, len(p))
		copy(out, p)
		return out
	}

	buf := make([]byte, len(r.pending)+len(p))
	copy(buf, r.pending)
	copy(buf[len(r.pending):], p)

	red := redactBytes(buf, r.patterns)
	if len(red) > r.hold {
		cut := len(red) - r.hold
		emitted := make([]byte, cut)
		copy(emitted, red[:cut])
		r.pending = append(r.pending[:0], red[cut:]...)
		zeroBytes(buf)
		return emitted
	}
	r.pending = append(r.pending[:0], red...)
	zeroBytes(buf)
	return nil
}

func (r *streamRedactor) Flush() []byte {
	if len(r.pending) == 0 {
		return nil
	}
	out := redactBytes(r.pending, r.patterns)
	res := make([]byte, len(out))
	copy(res, out)
	zeroBytes(r.pending)
	r.pending = nil
	return res
}

func (p *keyProxy) serveChatStream(w http.ResponseWriter, r *http.Request, outReq *http.Request, u *url.URL, patterns [][]byte) {
	ctx, cancel := context.WithTimeout(r.Context(), chatTimeout)
	defer cancel()

	req := outReq.WithContext(ctx)
	client := p.streamClient
	if client == nil {
		client = p.client
	}

	resp, err := client.Do(req)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "upstream_error")
		return
	}
	defer resp.Body.Close()

	if !responseEncodingInspectable(resp.Header) || resp.StatusCode == http.StatusPartialContent {
		writeJSONError(w, http.StatusBadGateway, "uninspectable_response")
		return
	}

	copyResponseHeaders(w.Header(), resp.Header, u, patterns)
	w.Header().Del("Content-Length")
	w.WriteHeader(resp.StatusCode)

	flusher, hasFlusher := w.(http.Flusher)
	if hasFlusher {
		flusher.Flush()
	}

	redactor := newStreamRedactor(patterns)
	defer func() {
		zeroBytes(redactor.pending)
		redactor.pending = nil
	}()

	maxBytes := chatMaxResponse
	var totalRead int64
	var totalWritten int64

	writeChunk := func(data []byte) bool {
		if len(data) == 0 {
			return true
		}
		if maxBytes > 0 {
			rem := maxBytes - totalWritten
			if rem <= 0 {
				return false
			}
			if int64(len(data)) > rem {
				data = data[:rem]
			}
		}
		n, werr := w.Write(data)
		totalWritten += int64(n)
		if hasFlusher {
			flusher.Flush()
		}
		return werr == nil
	}

	buf := make([]byte, 32*1024)
	defer zeroBytes(buf)

	for {
		readBuf := buf
		if maxBytes > 0 {
			rem := maxBytes - totalRead
			if rem <= 0 {
				_ = resp.Body.Close()
				if tail := redactor.Flush(); len(tail) > 0 {
					writeChunk(tail)
				}
				return
			}
			if int64(len(readBuf)) > rem {
				readBuf = buf[:rem]
			}
		}

		n, rerr := resp.Body.Read(readBuf)
		if n > 0 {
			totalRead += int64(n)
			emitted := redactor.Write(readBuf[:n])
			if len(emitted) > 0 {
				if !writeChunk(emitted) {
					_ = resp.Body.Close()
					return
				}
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				if tail := redactor.Flush(); len(tail) > 0 {
					writeChunk(tail)
				}
			}
			return
		}
		if maxBytes > 0 && totalRead >= maxBytes {
			_ = resp.Body.Close()
			if tail := redactor.Flush(); len(tail) > 0 {
				writeChunk(tail)
			}
			return
		}
	}
}

func parseChatKeySpec(spec string, seenProviders map[string]bool) (proxyBinding, error) {
	provider, label, ok := strings.Cut(spec, "=")
	if !ok || provider == "" || label == "" {
		return proxyBinding{}, usageError(errors.New("用法錯誤：--chat 格式必須是 PROVIDER=LABEL"))
	}
	tpl, ok := proxyProviders[provider]
	if !ok || len(tpl.Chat) == 0 {
		return proxyBinding{}, usageError(errors.New("用法錯誤：--chat 只支援 openai 或 anthropic"))
	}
	b, err := parseProxyKeySpec(spec, seenProviders)
	if err != nil {
		return proxyBinding{}, err
	}
	b.Chat = true
	return b, nil
}

func mergeAIChatProjectBindings(bindings, projectBindings []proxyBinding, errOut io.Writer) []proxyBinding {
	var chatProvider string
	for _, b := range bindings {
		if b.Chat {
			chatProvider = b.Provider
			break
		}
	}
	merged := make([]proxyBinding, 0, len(bindings)+len(projectBindings))
	merged = append(merged, bindings...)
	for _, pb := range projectBindings {
		if chatProvider != "" && pb.Provider == chatProvider {
			if errOut != nil {
				_, _ = fmt.Fprintf(errOut, "lionkey：.lionkey.json 的 %s 金鑰被 --chat 取代\n", pb.Provider)
			}
			continue
		}
		merged = append(merged, pb)
	}
	return merged
}

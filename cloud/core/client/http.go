package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	core "lionkey.com.tw/core"
)

const (
	// DefaultAPIBase is the production Worker API base URL.
	DefaultAPIBase = "https://api.lionkey.com.tw"
	// MaxResponseBody is the maximum response body accepted from the Worker.
	MaxResponseBody = 1 << 20
)

var (
	// ErrInsecureAPI indicates a non-HTTPS API outside the local test hosts.
	ErrInsecureAPI = errors.New("client: API must use HTTPS")
	// ErrInvalidAPI indicates a malformed API base URL or request path.
	ErrInvalidAPI = errors.New("client: invalid API URL")
	// ErrMissingDevice indicates that a signed operation has no device.
	ErrMissingDevice = errors.New("client: signed request requires a device")
	// ErrResponseBodyTooLarge indicates that a response exceeded its limit.
	ErrResponseBodyTooLarge = errors.New("client: response body too large")
)

// HTTPError is a server response error with no request-body data.
type HTTPError struct {
	StatusCode  int
	Status      int
	ServerError string
	// LockedUntil is set from a numeric `locked_until` in the error body, e.g. HTTP 423.
	LockedUntil int64
}

func (e *HTTPError) Error() string {
	status := e.StatusCode
	if status == 0 {
		status = e.Status
	}
	if e.ServerError == "" {
		return fmt.Sprintf("client: server returned HTTP %d", status)
	}
	return fmt.Sprintf("client: server returned HTTP %d: %s", status, e.ServerError)
}

// ClientOptions customizes local, deterministic aspects of a Client.
type ClientOptions struct {
	HTTPClient    *http.Client
	Now           func() time.Time
	Random        io.Reader
	AllowInsecure bool
}

// Client sends signed requests to one Worker API base URL.
type Client struct {
	BaseURL    string
	Device     *Device
	HTTPClient *http.Client

	now           func() time.Time
	random        io.Reader
	allowInsecure bool
}

// NewClient creates a client with the required HTTPS policy and 30-second
// default timeout.
func NewClient(baseURL string, device *Device) (*Client, error) {
	return NewClientWithOptions(baseURL, device, ClientOptions{})
}

// NewClientWithOptions creates a client with injectable HTTP, clock, and
// randomness sources for offline tests.
func NewClientWithOptions(baseURL string, device *Device, options ClientOptions) (*Client, error) {
	if baseURL == "" {
		if device != nil && device.API != "" {
			baseURL = device.API
		} else {
			baseURL = DefaultAPIBase
		}
	}
	base, err := normalizeBaseURL(baseURL, options.AllowInsecure)
	if err != nil {
		return nil, err
	}
	if device != nil {
		if _, err := device.SigningPrivateKey(); err != nil {
			return nil, err
		}
	}
	httpClient := options.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{}
	} else {
		copy := *httpClient
		httpClient = &copy
	}
	if httpClient.Timeout == 0 {
		httpClient.Timeout = 30 * time.Second
	}
	if httpClient.CheckRedirect == nil {
		httpClient.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}
	now := options.Now
	if now == nil {
		now = time.Now
	}
	random := options.Random
	if random == nil {
		random = rand.Reader
	}
	return &Client{
		BaseURL:       base.String(),
		Device:        device,
		HTTPClient:    httpClient,
		now:           now,
		random:        random,
		allowInsecure: options.AllowInsecure,
	}, nil
}

// Do sends a request, signing it when the client has a device. Additional
// headers are used for values such as X-LK-Stepup and are never included in
// the signed message.
func (c *Client) Do(ctx context.Context, method, path string, body []byte, extraHeaders ...http.Header) ([]byte, error) {
	var headers http.Header
	if len(extraHeaders) > 0 {
		headers = extraHeaders[0]
	}
	return c.request(ctx, method, path, body, c != nil && c.Device != nil, headers)
}

func (c *Client) request(ctx context.Context, method, path string, body []byte, sign bool, extra http.Header) ([]byte, error) {
	if c == nil || c.HTTPClient == nil {
		return nil, ErrInvalidState
	}
	if sign && c.Device == nil {
		return nil, ErrMissingDevice
	}
	endpoint, err := c.endpoint(path)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, method, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("client: build HTTP request: %w", err)
	}
	if extra != nil {
		request.Header = extra.Clone()
	}
	request.Header.Set("Accept", "application/json")
	if len(body) > 0 {
		request.Header.Set("Content-Type", "application/json")
	}
	request.Header.Set("User-Agent", "lionkey/2")
	if sign {
		private, err := c.Device.SigningPrivateKey()
		if err != nil {
			return nil, err
		}
		nonceBytes := make([]byte, 16)
		random := c.random
		if random == nil {
			random = rand.Reader
		}
		if _, err := io.ReadFull(random, nonceBytes); err != nil {
			return nil, fmt.Errorf("client: generate request nonce: %w", err)
		}
		now := c.now
		if now == nil {
			now = time.Now
		}
		timestamp := strconv.FormatInt(now().Unix(), 10)
		nonce := core.EncodeBase64(nonceBytes)
		signature, err := SignRequest(private, method, requestPath(endpoint), timestamp, nonce, body)
		if err != nil {
			return nil, err
		}
		request.Header.Set("X-LK-Device", c.Device.DeviceID)
		request.Header.Set("X-LK-Timestamp", timestamp)
		request.Header.Set("X-LK-Nonce", nonce)
		request.Header.Set("X-LK-Signature", core.EncodeBase64(signature))
	}
	response, err := c.HTTPClient.Do(request)
	if err != nil {
		return nil, fmt.Errorf("client: HTTP request: %w", err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, MaxResponseBody+1))
	if err != nil {
		return nil, fmt.Errorf("client: read HTTP response: %w", err)
	}
	if len(data) > MaxResponseBody {
		return nil, ErrResponseBodyTooLarge
	}
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return nil, newHTTPError(response.StatusCode, data)
	}
	return data, nil
}

// RequestMessage returns the exact UTF-8 message signed by v2 device calls.
func RequestMessage(method, pathWithQuery, timestamp, nonce string, body []byte) string {
	hash := sha256.Sum256(body)
	return "lk2/req|" + method + "|" + pathWithQuery + "|" + timestamp + "|" + nonce + "|" + hex.EncodeToString(hash[:])
}

// SignRequest signs the exact v2 request message with an Ed25519 private key.
func SignRequest(private ed25519.PrivateKey, method, pathWithQuery, timestamp, nonce string, body []byte) ([]byte, error) {
	if len(private) != ed25519.PrivateKeySize {
		return nil, ErrInvalidState
	}
	return ed25519.Sign(private, []byte(RequestMessage(method, pathWithQuery, timestamp, nonce, body))), nil
}

func (c *Client) endpoint(path string) (*url.URL, error) {
	base, err := normalizeBaseURL(c.BaseURL, c.allowInsecure)
	if err != nil {
		return nil, err
	}
	if path == "" || path[0] != '/' {
		return nil, ErrInvalidAPI
	}
	if strings.Contains(path, "#") {
		return nil, ErrInvalidAPI
	}
	joined := strings.TrimRight(base.String(), "/") + path
	endpoint, err := url.Parse(joined)
	if err != nil || endpoint.Host == "" || endpoint.Scheme == "" {
		return nil, ErrInvalidAPI
	}
	return endpoint, nil
}

func normalizeBaseURL(raw string, allowInsecure bool) (*url.URL, error) {
	if raw == "" {
		return nil, ErrInvalidAPI
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, ErrInvalidAPI
	}
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return nil, ErrInvalidAPI
	}
	host := strings.ToLower(parsed.Hostname())
	if host == "" {
		return nil, ErrInvalidAPI
	}
	if parsed.Scheme != "https" && !allowInsecure && host != "localhost" && host != "127.0.0.1" {
		return nil, ErrInsecureAPI
	}
	parsed.Path = strings.TrimRight(parsed.Path, "/")
	parsed.RawPath = ""
	return parsed, nil
}

func requestPath(endpoint *url.URL) string {
	path := endpoint.EscapedPath()
	if path == "" {
		path = "/"
	}
	if endpoint.RawQuery != "" {
		path += "?" + endpoint.RawQuery
	}
	return path
}

func newHTTPError(status int, body []byte) *HTTPError {
	var response struct {
		Error       string `json:"error"`
		LockedUntil int64  `json:"locked_until"`
	}
	if err := json.Unmarshal(body, &response); err != nil || response.Error == "" {
		response.Error = http.StatusText(status)
	}
	return &HTTPError{StatusCode: status, Status: status, ServerError: response.Error, LockedUntil: response.LockedUntil}
}

func decodeStrict(data []byte, value any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("client: trailing JSON value")
		}
		return err
	}
	return nil
}

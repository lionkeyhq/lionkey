package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/oprf"
	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

// newTestCode returns a real recovery code derived from fixed test entropy.
func newTestCode(t *testing.T) string {
	t.Helper()
	c, err := core.NewRecoveryCode(bytes.NewReader(bytes.Repeat([]byte{3}, 16)))
	if err != nil {
		t.Fatalf("NewRecoveryCode: %v", err)
	}
	return c
}

// cardTrustState builds a trust state whose recovery keys match code.
func cardTrustState(t *testing.T, code string) core.TrustState {
	t.Helper()
	salt := bytes.Repeat([]byte{9}, 16)
	keys, err := core.DeriveRecoveryKeys(code, salt)
	if err != nil {
		t.Fatalf("DeriveRecoveryKeys: %v", err)
	}
	return core.TrustState{VaultID: strings.Repeat("ab", 32), RecoverySalt: salt, RecoveryPub: keys.EncPub, RecoverySignPub: keys.SignPub}
}

// cardTestEnv returns a fake server, an env, and a save path under a temp dir.
func cardTestEnv(t *testing.T) (*cardFakeServer, cardEnv, string) {
	t.Helper()
	f := newCardFake()
	path := filepath.Join(t.TempDir(), "card.lionkey")
	ce := cardEnv{srv: f, vaultID: strings.Repeat("ab", 32), api: "https://api.test", forbidden: []string{"my-mac"}}
	return f, ce, path
}

// stubReveal replaces revealCardFile with a recorder and restores it on cleanup.
func stubReveal(t *testing.T) *[]string {
	t.Helper()
	var seen []string
	old := revealCardFile
	revealCardFile = func(p string) error { seen = append(seen, p); return nil }
	t.Cleanup(func() { revealCardFile = old })
	return &seen
}

// mustCreate runs createCardFlow and confirms the generated password.
func mustCreate(t *testing.T, ce cardEnv, path, code string) *cardPrompter {
	t.Helper()
	p := &cardPrompter{savePath: path, confirmGenerated: true}
	var out bytes.Buffer
	if _, err := createCardFlow(context.Background(), ce, code, p, &out); err != nil {
		t.Fatalf("createCardFlow: %v", err)
	}
	return p
}

// containsStr reports whether v contains s.
func containsStr(v []string, s string) bool {
	for _, x := range v {
		if x == s {
			return true
		}
	}
	return false
}

// cardFakeServer is an in-memory cardServer backed by a real ristretto255 OPRF key.
type cardFakeServer struct {
	sk, resetPub                                                   []byte
	cardID                                                         string
	created                                                        int64
	attempts                                                       int
	locked, revoked                                                bool
	unlockOnRequest                                                bool
	usedToken                                                      string
	nonce                                                          string
	signedEvals, unsignedEvals, successes, unlockRequests, revokes int
}

// newCardFake returns a fake card server with OPRF scalar 7.
func newCardFake() *cardFakeServer {
	sk := make([]byte, 32)
	sk[0] = 7
	return &cardFakeServer{sk: sk, cardID: core.EncodeBase64(bytes.Repeat([]byte{0xC1}, 16)), created: 1_800_000_000_000}
}

// decodeAnyB64 decodes s using whichever standard base64 alphabet fits.
func decodeAnyB64(s string) ([]byte, error) {
	for _, e := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := e.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("bad base64")
}

// evalOPRF evaluates a blinded element under the fake server key.
func (f *cardFakeServer) evalOPRF(blinded string) ([]byte, error) {
	b, err := decodeAnyB64(blinded)
	if err != nil {
		return nil, err
	}
	var key oprf.PrivateKey
	if err := key.UnmarshalBinary(oprf.SuiteRistretto255, f.sk); err != nil {
		return nil, err
	}
	e := oprf.SuiteRistretto255.Group().NewElement()
	if err := e.UnmarshalBinary(b); err != nil {
		return nil, err
	}
	v, err := oprf.NewServer(oprf.SuiteRistretto255, &key).Evaluate(&oprf.EvaluationRequest{Elements: []oprf.Blinded{e}})
	if err != nil {
		return nil, err
	}
	return v.Elements[0].MarshalBinaryCompress()
}

// CreateCard records the reset public key and returns a fixed card id.
func (f *cardFakeServer) CreateCard(ctx context.Context, resetPub string) (client.CardCreatedV3, error) {
	b, err := decodeAnyB64(resetPub)
	if err != nil {
		return client.CardCreatedV3{}, err
	}
	f.resetPub = b
	return client.CardCreatedV3{CardID: f.cardID, Created: f.created}, nil
}

// EvaluateCard counts signed and unsigned evaluations and enforces attempt limits and locking.
func (f *cardFakeServer) EvaluateCard(ctx context.Context, id, blinded string, signed bool, unlockToken ...string) (client.CardEvalV3, error) {
	if f.revoked {
		return client.CardEvalV3{}, client.ErrCardRevoked
	}
	if len(unlockToken) > 0 && unlockToken[0] != "" {
		f.usedToken = unlockToken[0]
	}
	if signed {
		f.signedEvals++
	} else {
		if f.locked {
			return client.CardEvalV3{}, &client.CardLockedError{Until: 1_800_086_400_000}
		}
		f.unsignedEvals++
		f.attempts++
		f.locked = f.attempts >= 3
		f.nonce = core.EncodeBase64(bytes.Repeat([]byte{byte(f.attempts)}, 16))
	}
	out, err := f.evalOPRF(blinded)
	if err != nil {
		return client.CardEvalV3{}, err
	}
	if signed {
		return client.CardEvalV3{Evaluated: core.EncodeBase64(out)}, nil
	}
	return client.CardEvalV3{Evaluated: core.EncodeBase64(out), Nonce: f.nonce, AttemptsLeft: 3 - f.attempts}, nil
}

func (f *cardFakeServer) Duties(ctx context.Context) (client.DutiesV3, error) {
	return client.DutiesV3{CardUnlockTokens: []client.CardUnlockTokenV3{{ApprovalID: "ap1", UnlockToken: "secret-token"}}}, nil
}

// CardSuccess verifies the nonce and reset-key signature, then clears the attempt state.
func (f *cardFakeServer) CardSuccess(ctx context.Context, id, nonce, sig string) error {
	msg := []byte("lionkey-card-success-v1\n" + id + "\n" + nonce + "\n")
	sigBytes, err := core.DecodeBase64(sig)
	if err != nil || nonce != f.nonce || !ed25519.Verify(f.resetPub, msg, sigBytes) {
		return errors.New("bad success")
	}
	f.successes++
	f.attempts, f.locked, f.nonce = 0, false, ""
	return nil
}

// CardUnlockRequest counts unlock requests and optionally clears the lock.
func (f *cardFakeServer) CardUnlockRequest(ctx context.Context, id string) (client.ApprovalLinkV3, error) {
	f.unlockRequests++
	if f.unlockOnRequest {
		f.attempts, f.locked = 0, false
	}
	return client.ApprovalLinkV3{ApprovalID: "ap1", URL: "https://app.test/#/a/ap1"}, nil
}

// RevokeCard marks the card revoked.
func (f *cardFakeServer) RevokeCard(ctx context.Context, id string) (client.CardRevokeV3, error) {
	f.revokes++
	f.revoked = true
	return client.CardRevokeV3{OK: true}, nil
}

// ListCards reports a single card entry.
func (f *cardFakeServer) ListCards(ctx context.Context) ([]client.CardInfoV3, error) {
	return []client.CardInfoV3{{}}, nil
}

// cardPrompter is a scripted humanPrompter that records prompts and shows.
type cardPrompter struct {
	secrets          [][]byte
	secretPrompts    []string
	shows            []string
	savePath         string
	filePath         string
	choice           string
	generated        string
	confirmGenerated bool
}

// Text is unused in card tests.
func (p *cardPrompter) Text(ctx context.Context, title, prompt string) (string, error) {
	return "", errCancelled
}

// YesNo is unused in card tests.
func (p *cardPrompter) YesNo(ctx context.Context, title, prompt, yes, no string) (bool, error) {
	return false, errCancelled
}

// SecretChoice is unused in card tests.
func (p *cardPrompter) SecretChoice(ctx context.Context, title, prompt string, buttons []string) ([]byte, string, error) {
	return nil, "", errCancelled
}

// Choose is unused in card tests.
func (p *cardPrompter) Choose(ctx context.Context, title, prompt string, items []string, ok, cancel string) (string, error) {
	return "", errCancelled
}

// HasGUI reports that a GUI is available.
func (p *cardPrompter) HasGUI() bool { return true }

// Secret returns the next scripted secret, recording the prompt text.
func (p *cardPrompter) Secret(ctx context.Context, title, prompt string) ([]byte, error) {
	p.secretPrompts = append(p.secretPrompts, prompt)
	if p.confirmGenerated && p.generated != "" {
		words := strings.Fields(p.generated)
		var first, second int
		if _, err := fmt.Sscanf(prompt, "請輸入密碼的第 %d 個和第 %d 個詞，中間空一格。", &first, &second); err != nil || first < 1 || first > 6 || second < 1 || second > 6 || first == second {
			return nil, fmt.Errorf("invalid confirmation prompt: %q", prompt)
		}
		return []byte(words[first-1] + " " + words[second-1]), nil
	}
	if len(p.secrets) == 0 {
		return nil, errCancelled
	}
	s := p.secrets[0]
	p.secrets = p.secrets[1:]
	return s, nil
}

// Show records the dialog text.
func (p *cardPrompter) Show(ctx context.Context, title, text, button string) error {
	p.shows = append(p.shows, text)
	if button == "我已抄下" {
		parts := strings.Split(text, "\n")
		p.generated = parts[len(parts)-1]
	}
	return nil
}

// ChooseSaveFile returns the scripted save path.
func (p *cardPrompter) ChooseSaveFile(ctx context.Context, prompt, defaultName string) (string, error) {
	return p.savePath, nil
}

// ChooseFile returns the scripted file path.
func (p *cardPrompter) ChooseFile(ctx context.Context, prompt string) (string, error) {
	return p.filePath, nil
}

// Choice3 returns the scripted choice.
func (p *cardPrompter) Choice3(ctx context.Context, title, prompt string, buttons [3]string) (string, error) {
	return p.choice, nil
}

func TestCardCreateTestRecover(t *testing.T) {
	f, ce, path := cardTestEnv(t)
	revealed := stubReveal(t)
	code := newTestCode(t)
	created := mustCreate(t, ce, path, code)
	goodPW := created.generated
	if f.signedEvals != 1 {
		t.Fatalf("signedEvals = %d, want 1", f.signedEvals)
	}
	if f.unsignedEvals != 0 {
		t.Fatalf("unsignedEvals = %d, want 0", f.unsignedEvals)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat card: %v", err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("card mode = %o, want 600", st.Mode().Perm())
	}
	if len(*revealed) != 1 || (*revealed)[0] != path {
		t.Fatalf("revealCardFile called with %v, want [%s]", *revealed, path)
	}
	tp := &cardPrompter{secrets: [][]byte{[]byte(goodPW)}}
	if err := testCardFlow(context.Background(), f, path, "https://api.test", tp); err != nil {
		t.Fatalf("testCardFlow: %v", err)
	}
	if f.successes != 1 {
		t.Fatalf("successes = %d, want 1", f.successes)
	}
	if len(tp.shows) == 0 || tp.shows[len(tp.shows)-1] != T_E8_CARD_TEST_OK {
		t.Fatalf("last show = %v, want %s", tp.shows, T_E8_CARD_TEST_OK)
	}
	ts := cardTrustState(t, code)
	op := &cardPrompter{choice: "恢復卡檔案", filePath: path, secrets: [][]byte{[]byte(goodPW)}}
	var out bytes.Buffer
	got, err := obtainRecoveryCode(context.Background(), op, &out, f, "https://api.test", ts, "提示")
	if err != nil {
		t.Fatalf("obtainRecoveryCode: %v", err)
	}
	if got != code {
		t.Fatalf("recovered code does not match the sealed code")
	}
	if f.attempts != 0 {
		t.Fatalf("attempts = %d after success, want 0", f.attempts)
	}
}

func TestGeneratedCardPasswordEntropy(t *testing.T) {
	if core.WordCount != 1296 {
		t.Fatalf("word list size = %d, want 1296", core.WordCount)
	}
	p := &cardPrompter{confirmGenerated: true}
	pw, err := cardPassword(context.Background(), p, nil)
	if err != nil {
		t.Fatal(err)
	}
	words := strings.Fields(string(pw))
	if len(words) != 6 || string(pw) != strings.Join(words, " ") {
		t.Fatalf("generated password must contain six space-separated words")
	}
	for _, word := range words {
		found := false
		for i := 0; i < core.WordCount; i++ {
			if core.Word(i) == word {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("generated word is not in the list")
		}
	}
	if err := core.PasswordFloor(string(pw), nil); err != nil {
		t.Fatalf("generated password failed floor: %v", err)
	}
	if string(pw) != p.generated || len(p.secretPrompts) != 1 {
		t.Fatal("password was not displayed and confirmed")
	}
}

func TestCardPasswordNotInArgv(t *testing.T) {
	const password = "one two three four five six"
	var argv []string
	var stdin []byte
	p := &macPrompter{
		run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			argv = append(argv, name)
			argv = append(argv, args...)
			return nil, nil
		},
		runStdin: func(ctx context.Context, name string, input []byte, args ...string) ([]byte, error) {
			argv = append(argv, name)
			argv = append(argv, args...)
			stdin = append([]byte(nil), input...)
			return nil, nil
		},
	}
	if err := showCardPassword(context.Background(), p, password); err != nil {
		t.Fatal(err)
	}
	for _, arg := range argv {
		if strings.Contains(arg, password) {
			t.Fatal("password appeared in argv")
		}
	}
	if len(argv) != 2 || argv[0] != osascriptPath || argv[1] != "-" || !bytes.Contains(stdin, []byte(password)) {
		t.Fatalf("expected osascript - with password on stdin; argv=%v", argv)
	}
}

func TestCardPasswordAppleScriptEscaping(t *testing.T) {
	var script string
	p := &macPrompter{runStdin: func(ctx context.Context, name string, input []byte, args ...string) ([]byte, error) {
		script = string(input)
		return nil, nil
	}}
	if err := showCardPassword(context.Background(), p, "a\"b\\c\nd"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(script, `"a\"b\\c" & return & "d"`) {
		t.Fatalf("incorrect AppleScript string escaping: %q", script)
	}
}

func TestCardPasswordDialogErrors(t *testing.T) {
	for _, tc := range []struct {
		output string
		want   error
		noGUI  bool
	}{
		{"execution error: User canceled. (-128)", errCancelled, false},
		{"No user interaction allowed", errMacNoGUI, true},
		{"execution error: (-1713)", errMacNoGUI, true},
		{"WindowServer unavailable", errMacNoGUI, true},
	} {
		t.Run(tc.output, func(t *testing.T) {
			p := &macPrompter{runStdin: func(ctx context.Context, name string, input []byte, args ...string) ([]byte, error) {
				return []byte(tc.output), errors.New("osascript failed")
			}}
			err := showCardPassword(context.Background(), p, "password")
			if !errors.Is(err, tc.want) || p.noGUI != tc.noGUI {
				t.Fatalf("error = %v, noGUI = %v; want %v, %v", err, p.noGUI, tc.want, tc.noGUI)
			}
		})
	}
}

func TestCardConfirmationRequired(t *testing.T) {
	oldRand := cardRand
	t.Cleanup(func() { cardRand = oldRand })
	pairs := make(map[string]bool)
	for seed := int64(1); seed <= 12; seed++ {
		cardRand = rand.New(rand.NewSource(seed))
		p := &cardPrompter{confirmGenerated: true}
		if _, err := cardPassword(context.Background(), p, nil); err != nil {
			t.Fatalf("confirmation with seed %d: %v", seed, err)
		}
		if len(p.secretPrompts) != 1 {
			t.Fatalf("confirmation prompts = %d, want 1", len(p.secretPrompts))
		}
		pairs[p.secretPrompts[0]] = true
	}
	if len(pairs) < 2 {
		t.Fatal("confirmation positions did not vary")
	}
	cardRand = oldRand
	f, ce, path := cardTestEnv(t)
	p := &cardPrompter{savePath: path, secrets: [][]byte{[]byte("wrong words"), []byte("wrong words"), []byte("wrong words")}}
	var out bytes.Buffer
	if _, err := createCardFlow(context.Background(), ce, newTestCode(t), p, &out); err == nil {
		t.Fatal("creation succeeded without confirmation")
	}
	if f.resetPub != nil {
		t.Fatal("card created before confirmation")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("card file exists without confirmation")
	}
}

func TestCardTestWrongThenRevoked(t *testing.T) {
	f, ce, path := cardTestEnv(t)
	mustCreate(t, ce, path, newTestCode(t))
	tp := &cardPrompter{secrets: [][]byte{[]byte("wrong password one"), []byte("wrong password two"), []byte("wrong password three")}}
	err := testCardFlow(context.Background(), f, path, "https://api.test", tp)
	if err == nil {
		t.Fatalf("testCardFlow succeeded with three wrong passwords")
	}
	for _, want := range []string{fmt.Sprintf(T_E8_CARD_TEST_WRONG, 2), fmt.Sprintf(T_E8_CARD_TEST_WRONG, 1), T_E8_CARD_TEST_FAIL} {
		if !containsStr(tp.shows, want) {
			t.Fatalf("shows %v missing %q", tp.shows, want)
		}
	}
	if f.revokes != 1 {
		t.Fatalf("revokes = %d, want 1", f.revokes)
	}
	if !f.revoked {
		t.Fatalf("card was not marked revoked")
	}
}

func TestCardLockedPrintsLinkNeverCode(t *testing.T) {
	t.Setenv("LIONKEY_HOME", t.TempDir())
	f, ce, path := cardTestEnv(t)
	code := newTestCode(t)
	created := mustCreate(t, ce, path, code)
	goodPW := created.generated
	f.attempts, f.locked, f.unlockOnRequest = 3, true, true
	card, err := readCardFile(path, "https://api.test", strings.Repeat("ab", 32))
	if err != nil {
		t.Fatalf("readCardFile: %v", err)
	}
	p := &cardPrompter{secrets: [][]byte{[]byte(goodPW), []byte(goodPW)}}
	var out bytes.Buffer
	got, err := unlockCard(context.Background(), f, card, p, &out)
	if err != nil {
		t.Fatalf("unlockCard: %v", err)
	}
	if got != code {
		t.Fatalf("unlockCard returned the wrong code")
	}
	if f.usedToken != "secret-token" {
		t.Fatal("unlock token was not sent")
	}
	if bytes.Contains(out.Bytes(), []byte("secret-token")) {
		t.Fatal("token leaked to output")
	}
	dir, _ := stateDir()
	if token, err := updateCardUnlockTokens(dir, nil, "ap1", time.Now()); err != nil || token != "" {
		t.Fatal("token was not deleted")
	}
	if f.unlockRequests != 1 {
		t.Fatalf("unlockRequests = %d, want 1", f.unlockRequests)
	}
	if !bytes.Contains(out.Bytes(), []byte("https://app.test/#/a/ap1")) {
		t.Fatalf("output missing the approval URL")
	}
	if !bytes.Contains(out.Bytes(), []byte("之後才能再試")) {
		t.Fatalf("output missing the lock notice")
	}
	if bytes.Contains(out.Bytes(), []byte(code)) {
		t.Fatalf("output leaks the recovery code")
	}
	if bytes.Contains(out.Bytes(), []byte(goodPW)) {
		t.Fatalf("output leaks the card password")
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read card file: %v", err)
	}
	for _, line := range strings.Split(string(body), "\n") {
		if len(line) >= 40 && bytes.Contains(out.Bytes(), []byte(line)) {
			t.Fatalf("output leaks a card file body line")
		}
	}
}

func TestCardPasswordNotPersisted(t *testing.T) {
	f, ce, path := cardTestEnv(t)
	dir := filepath.Dir(path)
	code := newTestCode(t)
	bad := []string{code, strings.ReplaceAll(code, "-", "")}
	var out bytes.Buffer
	p := &cardPrompter{savePath: path, confirmGenerated: true}
	if _, err := createCardFlow(context.Background(), ce, code, p, &out); err != nil {
		t.Fatalf("createCardFlow: %v", err)
	}
	goodPW := p.generated
	bad = append(bad, goodPW)
	tp := &cardPrompter{secrets: [][]byte{[]byte(goodPW)}}
	if err := testCardFlow(context.Background(), f, path, "https://api.test", tp); err != nil {
		t.Fatalf("testCardFlow: %v", err)
	}
	ts := cardTrustState(t, code)
	op := &cardPrompter{choice: "恢復卡檔案", filePath: path, secrets: [][]byte{[]byte(goodPW)}}
	if _, err := obtainRecoveryCode(context.Background(), op, &out, f, "https://api.test", ts, "提示"); err != nil {
		t.Fatalf("obtainRecoveryCode: %v", err)
	}
	files := 0
	leaky := ""
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		files++
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		for _, s := range bad {
			if bytes.Contains(b, []byte(s)) {
				leaky = p
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	if files != 1 {
		t.Fatalf("temp dir holds %d files, want only the card file", files)
	}
	if leaky != "" {
		t.Fatalf("file %s stores a secret in the clear", leaky)
	}
	for _, s := range bad {
		if bytes.Contains(out.Bytes(), []byte(s)) {
			t.Fatalf("output buffer leaks a secret")
		}
	}
}

func TestCardOtherAPIRefused(t *testing.T) {
	f, ce, path := cardTestEnv(t)
	code := newTestCode(t)
	created := mustCreate(t, ce, path, code)
	goodPW := created.generated
	_, err := readCardFile(path, "https://api.other", "")
	if err == nil || !strings.Contains(err.Error(), "不是這個 lionkey 服務的") {
		t.Fatalf("card from another API accepted: %v", err)
	}
	_, err = readCardFile(path, "https://api.test", strings.Repeat("cd", 32))
	if err == nil || !strings.Contains(err.Error(), "屬於另一個 lionkey") {
		t.Fatalf("card from another vault accepted: %v", err)
	}
	before := f.unsignedEvals
	ts := cardTrustState(t, code)
	op := &cardPrompter{choice: "恢復卡檔案", filePath: path, secrets: [][]byte{[]byte(goodPW)}}
	var out bytes.Buffer
	if _, err := obtainRecoveryCode(context.Background(), op, &out, f, "https://api.other", ts, "提示"); err == nil {
		t.Fatalf("obtainRecoveryCode accepted a card from another API")
	}
	if f.unsignedEvals != before {
		t.Fatalf("unsignedEvals changed from %d to %d", before, f.unsignedEvals)
	}
}

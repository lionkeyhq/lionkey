// Recovery cards implement plan §4.1–4.2; nothing the server stores may depend on the password.
package core

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/cloudflare/circl/oprf"
	"golang.org/x/crypto/argon2"
	"golang.org/x/text/unicode/norm"
)

// CardParams contains the Argon2id parameters stored in a recovery card.
type CardParams struct {
	T, MKiB uint32
	P       uint8
}

// DefaultCardParams is the minimum parameter set for newly created cards.
var DefaultCardParams = CardParams{T: 3, MKiB: 262144, P: 4}

// ErrCardParamsWeak indicates parameters below the creation floor.
var ErrCardParamsWeak = fmt.Errorf("%w: card parameters too weak", errInput)

// ErrCardOpen indicates that a card could not be opened.
var ErrCardOpen = errors.New("core: cannot open card")

// Card contains the public metadata and encrypted payload of a recovery card.
type Card struct {
	V                int
	Vault, Card, API string
	Created          int64
	Salt             []byte
	Params           CardParams
	Nonce, CT        []byte
}

// CardPayload contains the recovery code and password-independent reset seed.
type CardPayload struct {
	Code      string
	ResetSeed []byte
}

const cardBegin = "-----BEGIN LIONKEY CARD-----"
const cardEnd = "-----END LIONKEY CARD-----"
const cardIntro = "lionkey recovery card v1\n這是 lionkey 恢復卡。手機和電腦都不見時，在新電腦安裝 lionkey 後執行 lionkey recover，選這個檔案並輸入密碼。沒有密碼，這個檔案沒有用。\n"

var cardAPI = regexp.MustCompile(`^https://[a-z0-9.-]{1,253}$`)

func cardInputError() error { return fmt.Errorf("%w: card input", errInput) }

func validCardParams(p CardParams) bool {
	return p.T >= 1 && p.T <= 10 && p.MKiB >= 65536 && p.MKiB <= 1048576 && p.P >= 1 && p.P <= 8
}

func validCard(c Card, forCreate bool) error {
	id, err := DecodeBase64(c.Card)
	if c.V != 1 || !ValidVaultIDHex(c.Vault) || err != nil || len(id) != 16 || !cardAPI.MatchString(c.API) || c.Created <= 0 || c.Created > 1<<53-1 || len(c.Salt) != 16 || !validCardParams(c.Params) {
		return cardInputError()
	}
	if forCreate {
		if c.Params.T < DefaultCardParams.T || c.Params.MKiB < DefaultCardParams.MKiB || c.Params.P < DefaultCardParams.P {
			return ErrCardParamsWeak
		}
	} else if len(c.Nonce) != 12 || len(c.CT) < 16 || len(c.CT) > 1024 {
		return cardInputError()
	}
	return nil
}

type cardJSON struct {
	V       int    `json:"v"`
	Vault   string `json:"vault"`
	Card    string `json:"card"`
	API     string `json:"api"`
	Created int64  `json:"created"`
	Salt    string `json:"salt"`
	T       uint32 `json:"t"`
	M       uint32 `json:"m"`
	P       uint8  `json:"p"`
	Nonce   string `json:"nonce"`
	CT      string `json:"ct"`
}

func cardJSONBytes(c Card) ([]byte, error) {
	return json.Marshal(cardJSON{c.V, c.Vault, c.Card, c.API, c.Created, EncodeBase64(c.Salt), c.Params.T, c.Params.MKiB, c.Params.P, EncodeBase64(c.Nonce), EncodeBase64(c.CT)})
}

// File returns the canonical armored representation of the card.
func (c Card) File() ([]byte, error) {
	if err := validCard(c, false); err != nil {
		return nil, err
	}
	j, err := cardJSONBytes(c)
	if err != nil {
		return nil, cardInputError()
	}
	encoded := EncodeBase64(j)
	var out strings.Builder
	out.WriteString(cardIntro)
	out.WriteString(cardBegin + "\n")
	for len(encoded) > 64 {
		out.WriteString(encoded[:64] + "\n")
		encoded = encoded[64:]
	}
	out.WriteString(encoded + "\n" + cardEnd + "\n")
	return []byte(out.String()), nil
}

// ParseCardFile parses and validates a single armored canonical card.
func ParseCardFile(b []byte) (Card, error) {
	fail := func() (Card, error) { return Card{}, cardInputError() }
	if len(b) > 8192 {
		return fail()
	}
	lines := strings.Split(string(b), "\n")
	begin, end := -1, -1
	for i, line := range lines {
		if i < len(lines)-1 {
			line = strings.TrimSuffix(line, "\r")
		}
		lines[i] = line
		if line == cardBegin {
			if begin != -1 {
				return fail()
			}
			begin = i
		}
		if line == cardEnd {
			if end != -1 {
				return fail()
			}
			end = i
		}
	}
	if begin < 0 || end <= begin {
		return fail()
	}
	var encoded strings.Builder
	for _, line := range lines[begin+1 : end] {
		if len(line) > 64 {
			return fail()
		}
		encoded.WriteString(line)
	}
	j, err := DecodeBase64(encoded.String())
	if err != nil {
		return fail()
	}
	var v cardJSON
	if json.Unmarshal(j, &v) != nil {
		return fail()
	}
	salt, e1 := DecodeBase64(v.Salt)
	nonce, e2 := DecodeBase64(v.Nonce)
	ct, e3 := DecodeBase64(v.CT)
	if e1 != nil || e2 != nil || e3 != nil {
		return fail()
	}
	c := Card{v.V, v.Vault, v.Card, v.API, v.Created, salt, CardParams{v.T, v.M, v.P}, nonce, ct}
	if validCard(c, false) != nil {
		return fail()
	}
	canonical, err := cardJSONBytes(c)
	if err != nil || !bytes.Equal(j, canonical) {
		return fail()
	}
	return c, nil
}

// CardOPRFInput constructs the domain-separated input from a normalized password.
func CardOPRFInput(cardID []byte, password []byte) ([]byte, error) {
	if len(cardID) != 16 || len(password) == 0 || !utf8.Valid(password) {
		return nil, cardInputError()
	}
	for _, r := range string(password) {
		if unicode.IsControl(r) {
			return nil, cardInputError()
		}
	}
	out := append([]byte("lionkey-card-v1\x00"), cardID...)
	out = append(out, norm.NFC.Bytes(password)...)
	return out, nil
}

// OPRFBlind holds a single-use OPRF client state.
type OPRFBlind struct {
	mu     sync.Mutex
	client oprf.Client
	data   *oprf.FinalizeData
}

func blindWithScalar(input, scalarLE []byte) (*OPRFBlind, []byte, error) {
	s := oprf.SuiteRistretto255.Group().NewScalar()
	if len(scalarLE) != 32 || s.UnmarshalBinary(scalarLE) != nil || s.IsZero() {
		return nil, nil, cardInputError()
	}
	client := oprf.NewClient(oprf.SuiteRistretto255)
	data, request, err := client.DeterministicBlind([][]byte{bytes.Clone(input)}, []oprf.Blind{s})
	if err != nil {
		return nil, nil, cardInputError()
	}
	encoded, err := request.Elements[0].MarshalBinaryCompress()
	if err != nil {
		return nil, nil, cardInputError()
	}
	return &OPRFBlind{client: client, data: data}, encoded, nil
}

// OPRFBlindInput blinds an input using fresh randomness for server evaluation.
func OPRFBlindInput(input []byte, r io.Reader) (*OPRFBlind, []byte, error) {
	if r == nil {
		r = rand.Reader
	}
	for i := 0; i < 16; i++ {
		var scalar [32]byte
		if _, err := io.ReadFull(r, scalar[:]); err != nil {
			return nil, nil, cardInputError()
		}
		scalar[31] &= 0x0f
		if bytes.Equal(scalar[:], make([]byte, 32)) {
			continue
		}
		return blindWithScalar(input, scalar[:])
	}
	return nil, nil, cardInputError()
}

// Finalize unblinds one evaluated element and consumes the client state.
func (b *OPRFBlind) Finalize(evaluated []byte) ([]byte, error) {
	if b == nil {
		return nil, cardInputError()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.data == nil {
		return nil, cardInputError()
	}
	data := b.data
	b.data = nil
	if len(evaluated) != 32 {
		return nil, cardInputError()
	}
	e := oprf.SuiteRistretto255.Group().NewElement()
	if e.UnmarshalBinary(evaluated) != nil || e.IsIdentity() {
		return nil, cardInputError()
	}
	outputs, err := b.client.Finalize(data, &oprf.Evaluation{Elements: []oprf.Evaluated{e}})
	if err != nil || len(outputs) != 1 || len(outputs[0]) != 64 {
		return nil, cardInputError()
	}
	return outputs[0], nil
}

// CardKey derives an AES key from an OPRF output and the card parameters.
func CardKey(oprfOut, salt []byte, p CardParams) ([]byte, error) {
	if len(oprfOut) != 64 || len(salt) != 16 || !validCardParams(p) {
		return nil, cardInputError()
	}
	return argon2.IDKey(oprfOut, salt, p.T, p.MKiB, p.P, 32), nil
}

func cardAAD(c Card) []byte {
	return []byte("lionkey-card-v1\n" + c.Vault + "\n" + c.Card + "\n" + c.API + "\n" + strconv.FormatInt(c.Created, 10) + "\n" + EncodeBase64(c.Salt) + "\n" + strconv.FormatUint(uint64(c.Params.T), 10) + "\n" + strconv.FormatUint(uint64(c.Params.MKiB), 10) + "\n" + strconv.FormatUint(uint64(c.Params.P), 10) + "\n")
}

type cardPayloadJSON struct {
	Code  string `json:"code"`
	Reset string `json:"reset"`
}

// SealCard encrypts a recovery payload into a newly created card.
func SealCard(key []byte, c *Card, p CardPayload, r io.Reader) error {
	if len(key) != 32 || c == nil {
		return cardInputError()
	}
	c.V = 1
	if err := validCard(*c, true); err != nil {
		return err
	}
	if _, err := ParseRecoveryCode(p.Code); err != nil || len(p.ResetSeed) != 32 {
		return cardInputError()
	}
	plain, err := json.Marshal(cardPayloadJSON{p.Code, EncodeBase64(p.ResetSeed)})
	if err != nil {
		return cardInputError()
	}
	defer clear(plain)
	block, err := aes.NewCipher(key)
	if err != nil {
		return cardInputError()
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return cardInputError()
	}
	if r == nil {
		r = rand.Reader
	}
	nonce := make([]byte, 12)
	if _, err := io.ReadFull(r, nonce); err != nil {
		return cardInputError()
	}
	ct := gcm.Seal(nil, nonce, plain, cardAAD(*c))
	if len(ct) > 1024 {
		return cardInputError()
	}
	c.Nonce, c.CT = nonce, ct
	return nil
}

// OpenCard decrypts and validates a recovery card payload.
func OpenCard(key []byte, c Card) (CardPayload, error) {
	fail := func() (CardPayload, error) { return CardPayload{}, ErrCardOpen }
	if len(key) != 32 || validCard(c, false) != nil {
		return fail()
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return fail()
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return fail()
	}
	plain, err := gcm.Open(nil, c.Nonce, c.CT, cardAAD(c))
	if err != nil {
		return fail()
	}
	defer clear(plain)
	var p cardPayloadJSON
	if json.Unmarshal(plain, &p) != nil {
		return fail()
	}
	seed, err := DecodeBase64(p.Reset)
	if err != nil || len(seed) != 32 {
		return fail()
	}
	if _, err := ParseRecoveryCode(p.Code); err != nil {
		return fail()
	}
	canonical, err := json.Marshal(cardPayloadJSON{p.Code, EncodeBase64(seed)})
	if err != nil {
		return fail()
	}
	defer clear(canonical)
	if !bytes.Equal(plain, canonical) {
		return fail()
	}
	return CardPayload{Code: p.Code, ResetSeed: seed}, nil
}

// CardResetPub derives the password-independent Ed25519 reset public key.
func CardResetPub(seed []byte) ([]byte, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, cardInputError()
	}
	return ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey), nil
}

// CardSuccessSign signs a card success challenge with the reset seed.
func CardSuccessSign(seed []byte, cardID, nonce string) []byte {
	if len(seed) != ed25519.SeedSize {
		return nil
	}
	return ed25519.Sign(ed25519.NewKeyFromSeed(seed), []byte("lionkey-card-success-v1\n"+cardID+"\n"+nonce+"\n"))
}

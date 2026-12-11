package client

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	randv2 "math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

const corpusRSAKey = `-----BEGIN PRIVATE KEY-----
MIIEvwIBADANBgkqhkiG9w0BAQEFAASCBKkwggSlAgEAAoIBAQD3dtfULZvEw4L3
mi1gLl3EuCcf98YgRDrizNN+yzrc9HHOhajszMQK02MvgUlTD7G0zc/kq6YX8Kvo
UmK7QkbEZeUanHNWAUmiBNdASqMr57coQ19tCLori2yvTLLG4xdTcmSX2kPpjQgc
ccH8B+a/2/MX0DE8Jt96cI32WtewR7X6Zaz6ul4jwYycxCfAWVMKl6IfRPqBzVEx
XNQg6mm74NfSQ7SaSQQm120VH/2WDbPhnSedQkorEdi1Lgf7MJbDauPNOh8WWpUp
rdzyqEjC4pENvfoOBiGNiELVdx4tX++A2wBuVLS5PpgsOEJLDi4jTBrM/TDiCq2Z
khDZlo43AgMBAAECggEAASUHrulviZdZe0RGOSGHCWnfEmUoExHprrN7jzDaFbAI
TCRoenNWp3p7GVJ/B675a/o4F7XG2lmcjScNX23PzgouQtgTpfNpCX4V+gDoJYtK
enPTWRVb/jWk3RIbU0E/9cbehK3+FuZA+LQfE4GU5yDjERJDaXhDnT25ppcAbF/H
I8spr0c9jQcyg7kjeh3XEGVM+/hd5AMHSXFS3daEYeP+JRQTFKuGM1PkCwruXYte
arylRCfxjA9pTEfQLrc/vjfuCuV2VnBM9bM4CFG3C5Jnh/t1vf+3x28G0wWpYszh
oWLwLxczagBuCrTdRNRo90FSJ1x9sxVIOsPNAwC8rQKBgQD/E+wPm5vh4SXZ7FZK
Ya+CG7f7r78Ho3tRdsH/PD4u4yeCeQQIV/Cxevkm2VL5h2W0w1hvBkt3EtS65aPq
ai8eiZeTfGm56hhZsXsEuTLBwMM+oM2LaAU4swOS0uAuEk5DNSrquC46j9j5haer
EtY3Of29kVAhnTq2uJ79yIxiuwKBgQD4W9/el/REd0/8p0pdazSBpBYOep0zZGC3
YpUYOhdMW0WRjKhCbeqathXEvsfQLEliXzXMMZ4GtSGCpSMCDlh+3fWH19bXp1N+
ByhND4O6IPCY0XetKFeCsGwjtnWvV+ZZ+xHzT+HcWxY+2t525gOuWtEI2kXsQxuU
bxPzBZJAtQKBgQCJRml2hOJBj+/U9jICWcwgk1ZSp2SBceP+FZGWEQ/OIAW1W/dl
nh41Bd9snuzeyZVc0PyY06Rtcr71znyGvZqaLqZag0xK98cfDjsMcbb1Ow5YeCXm
bpbQytaTf9WSNdvUo5pzM6f9cEjvEJUJpluO4TDDgp7DWGCu0XEPV4zl3QKBgQDU
pz4pxyx1D0Ai0k8fbDLaKlhkb2J45aLWgwesZdkbHS+VL73Gm3z8mZpMCxrlyXXQ
UDutKnLnxWH7DlDKauQlRQH+Hbaskm4wBAri6Lzeu2OnRfvV/SvpEAyYC5v61iW7
t/mnvydiWW/Tw+4mGk7elI5VqSej49YSo4WOWZ/f3QKBgQDjypmT8aFr9cNPGG9y
b3UVeixKiZZkUAJoeAoJRThnPu1zZaa/d/1M7ZZVjenjPyjjdqH/GTwpjXvMfqT6
jNOu//8n6q7IK/KObWRMpfU/N3QOMpU9uUuirR14+/1GTuWHB+6roLVxavS2mou0
fW+e1x758eB17oVBhaPkmZSdUA==
-----END PRIVATE KEY-----
`

type webauthnRow struct {
	Name              string `json:"name"`
	Kind              string `json:"kind"`
	RPID              string `json:"rp_id"`
	Origin            string `json:"origin"`
	Challenge         string `json:"challenge"`
	Text              string `json:"text,omitempty"`
	CredentialID      string `json:"credential_id"`
	AttestationObject string `json:"attestation_object,omitempty"`
	ClientDataJSON    string `json:"client_data_json"`
	AuthenticatorData string `json:"authenticator_data,omitempty"`
	Signature         string `json:"signature,omitempty"`
	COSE              string `json:"cose,omitempty"`
	GoOK              bool   `json:"go_ok"`
	GoCOSE            string `json:"go_cose_b64u,omitempty"`
}

func corpusB64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
func corpusDecode(s string) []byte {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func corpusEvaluate(r webauthnRow) (bool, string) {
	rp := RP{ID: r.RPID, Origin: r.Origin}
	if r.Kind == "registration" {
		v, err := ParseRegistration(rp, r.Challenge, corpusDecode(r.AttestationObject), corpusDecode(r.ClientDataJSON))
		if err != nil {
			return false, ""
		}
		return true, corpusB64(v.COSE)
	}
	err := VerifyAssertionRP(rp, corpusDecode(r.COSE), r.Text, corpusDecode(r.AuthenticatorData), corpusDecode(r.ClientDataJSON), corpusDecode(r.Signature))
	return err == nil, ""
}

func corpusResignAssertion(t testing.TB, r *webauthnRow, sign func([]byte) []byte) {
	t.Helper()
	auth := corpusDecode(r.AuthenticatorData)
	h := sha256.Sum256(corpusDecode(r.ClientDataJSON))
	r.Signature = corpusB64(sign(append(auth, h[:]...)))
}

func corpusESSigner(t testing.TB) func([]byte) []byte {
	t.Helper()
	scalar := make([]byte, 32)
	scalar[31] = 1
	x, y := elliptic.P256().ScalarBaseMult(scalar)
	key := &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, D: new(big.Int).SetBytes(scalar)}
	return func(m []byte) []byte {
		h := sha256.Sum256(m)
		s, err := ecdsa.SignASN1(rand.Reader, key, h[:])
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
}

func webauthnCorpusRows(t testing.TB) []webauthnRow {
	t.Helper()
	scalar := make([]byte, 32)
	scalar[31] = 1
	x, y := elliptic.P256().ScalarBaseMult(scalar)
	es := &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, D: new(big.Int).SetBytes(scalar)}
	ed := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	block, _ := pem.Decode([]byte(corpusRSAKey))
	if block == nil {
		t.Fatal("bad RSA PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		t.Fatal("not RSA")
	}
	type keyCase struct {
		name string
		cose []byte
		sign func([]byte) []byte
	}
	keys := []keyCase{
		{"es256", coseES256(&es.PublicKey), corpusESSigner(t)},
		{"ed25519", coseEd25519(ed.Public().(ed25519.PublicKey)), func(m []byte) []byte { return ed25519.Sign(ed, m) }},
		{"rs256", coseRS256(&rsaKey.PublicKey), func(m []byte) []byte {
			h := sha256.Sum256(m)
			s, e := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, h[:])
			if e != nil {
				t.Fatal(e)
			}
			return s
		}},
	}
	// SignASN1 uses randomized entropy; ES256 signatures may change on regeneration.
	rows := []webauthnRow{}
	add := func(r webauthnRow, expected bool) {
		r.GoOK, r.GoCOSE = corpusEvaluate(r)
		if r.GoOK != expected {
			t.Fatalf("%s: expected acceptance %v, got %v", r.Name, expected, r.GoOK)
		}
		rows = append(rows, r)
	}
	challenge := ActionChallenge("registration challenge")
	makeReg := func(name string, cose []byte) webauthnRow {
		h := sha256.Sum256([]byte(ProductionRP.ID))
		auth := append([]byte(nil), h[:]...)
		auth = append(auth, 0x4d, 0, 0, 0, 0)
		auth = append(auth, make([]byte, 16)...)
		auth = append(auth, 0, 3, 1, 2, 3)
		auth = append(auth, cose...)
		client, _ := json.Marshal(map[string]any{"type": "webauthn.create", "challenge": challenge, "origin": ProductionRP.Origin})
		return webauthnRow{Name: name, Kind: "registration", RPID: ProductionRP.ID, Origin: ProductionRP.Origin, Challenge: challenge, CredentialID: corpusB64([]byte{1, 2, 3}), AttestationObject: corpusB64(marshalCBOR(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": auth})), ClientDataJSON: corpusB64(client)}
	}
	makeAssert := func(name string, k keyCase) webauthnRow {
		a := buildAssertion(t, defaultOptions(sampleAction), k.sign)
		return webauthnRow{Name: name, Kind: "assertion", RPID: ProductionRP.ID, Origin: ProductionRP.Origin, Challenge: ActionChallenge(sampleAction), Text: sampleAction, CredentialID: corpusB64([]byte{1, 2, 3}), COSE: corpusB64(k.cose), AuthenticatorData: corpusB64(a.authData), ClientDataJSON: corpusB64(a.clientData), Signature: corpusB64(a.signature)}
	}
	for _, k := range keys {
		add(makeReg("registration_valid_"+k.name, k.cose), true)
		add(makeAssert("assertion_valid_"+k.name, k), true)
	}
	base := makeReg("", keys[1].cose)
	reg := func(name string, change func(map[string]any, map[string]any), expected bool) {
		var obj map[string]any
		if err := cbor.Unmarshal(corpusDecode(base.AttestationObject), &obj); err != nil {
			t.Fatal(err)
		}
		var client map[string]any
		if err := json.Unmarshal(corpusDecode(base.ClientDataJSON), &client); err != nil {
			t.Fatal(err)
		}
		change(obj, client)
		r := base
		r.Name = "registration_" + name
		r.AttestationObject = corpusB64(marshalCBOR(obj))
		b, e := json.Marshal(client)
		if e != nil {
			t.Fatal(e)
		}
		r.ClientDataJSON = corpusB64(b)
		add(r, expected)
	}
	reg("packed", func(o, c map[string]any) { o["fmt"] = "packed" }, false)
	reg("attstmt_nonempty", func(o, c map[string]any) { o["attStmt"] = map[string]any{"x": 1} }, false)
	reg("extra_key", func(o, c map[string]any) { o["extra"] = 1 }, false)
	reg("tag", func(o, c map[string]any) { o["attStmt"] = cbor.Tag{Number: 1, Content: map[string]any{}} }, false)
	reg("nested", func(o, c map[string]any) {
		o["attStmt"] = map[string]any{"a": map[string]any{"b": map[string]any{"c": map[string]any{"d": 1}}}}
	}, false)
	reg("auth_text", func(o, c map[string]any) { o["authData"] = "bad" }, false)
	for _, tc := range []struct {
		name  string
		flags byte
	}{{"up_missing", 0x4c}, {"uv_missing", 0x49}, {"at_missing", 0x0d}, {"be_missing", 0x45}} {
		tc := tc
		reg(tc.name, func(o, c map[string]any) { o["authData"].([]byte)[32] = tc.flags }, false)
	}
	reg("wrong_rp", func(o, c map[string]any) { o["authData"].([]byte)[0] ^= 1 }, false)
	reg("wrong_type", func(o, c map[string]any) { c["type"] = "webauthn.get" }, false)
	reg("wrong_challenge", func(o, c map[string]any) { c["challenge"] = "wrong" }, false)
	reg("wrong_origin", func(o, c map[string]any) { c["origin"] = "https://staging-app.lionkey.com.tw" }, false)
	reg("cross_origin", func(o, c map[string]any) { c["crossOrigin"] = true }, false)
	reg("case_type", func(o, c map[string]any) { c["Type"] = c["type"] }, false)
	reg("case_challenge", func(o, c map[string]any) { c["CHALLENGE"] = c["challenge"] }, false)
	reg("trailing", func(o, c map[string]any) { o["authData"] = append(o["authData"].([]byte), marshalCBOR(1)...) }, false)
	reg("ed_garbage", func(o, c map[string]any) {
		a := o["authData"].([]byte)
		a[32] |= 0x80
		o["authData"] = append(a, marshalCBOR(1)...)
	}, false)
	reg("ed_valid", func(o, c map[string]any) {
		a := o["authData"].([]byte)
		a[32] |= 0x80
		o["authData"] = append(a, marshalCBOR(map[string]any{})...)
	}, true)
	for _, tc := range []struct {
		name string
		n    uint16
	}{{"id_1024", 1024}, {"id_beyond", 100}, {"id_empty", 0}} {
		tc := tc
		reg(tc.name, func(o, c map[string]any) {
			a := o["authData"].([]byte)
			binary.BigEndian.PutUint16(a[53:55], tc.n)
			switch tc.name {
			case "id_empty":
				a = append(a[:55], a[58:]...)
			case "id_1024":
				cose := append([]byte(nil), a[58:]...)
				a = append(a[:55], make([]byte, 1024)...)
				a = append(a, cose...)
			}
			o["authData"] = a
		}, false)
	}
	reg("short_auth", func(o, c map[string]any) { o["authData"] = o["authData"].([]byte)[:54] }, false)
	for _, tc := range []struct {
		name string
		key  []byte
	}{
		{"unknown_alg", marshalCBOR(map[int]any{1: 1, 3: -35, -1: 6, -2: make([]byte, 32)})},
		{"missing_alg", marshalCBOR(map[int]any{1: 1, -1: 6, -2: make([]byte, 32)})},
		{"short_x", marshalCBOR(map[int]any{1: 1, 3: -8, -1: 6, -2: make([]byte, 31)})},
		{"extra_cose_label", marshalCBOR(map[int]any{1: 1, 2: []byte{1}, 3: -8, -1: 6, -2: make([]byte, 32)})},
		{"off_curve", marshalCBOR(map[int]any{1: 2, 3: -7, -1: 1, -2: make([]byte, 32), -3: make([]byte, 32)})},
	} {
		tc := tc
		reg(tc.name, func(o, c map[string]any) { o["authData"] = append(o["authData"].([]byte)[:58], tc.key...) }, false)
	}
	// Duplicate labels are made by changing the second encoded one-byte key in a library-encoded map.
	dup := append([]byte(nil), keys[1].cose...)
	pair := append(marshalCBOR(3), marshalCBOR(-8)...)
	pos := bytes.Index(dup, pair)
	if pos < 0 {
		t.Fatal("COSE alg pair not found")
	}
	dup[pos] = marshalCBOR(1)[0]
	reg("duplicate_cose", func(o, c map[string]any) { o["authData"] = append(o["authData"].([]byte)[:58], dup...) }, false)
	var indef bytes.Buffer
	enc := cbor.NewEncoder(&indef)
	if err := enc.StartIndefiniteMap(); err != nil {
		t.Fatal(err)
	}
	if err := enc.EndIndefinite(); err != nil {
		t.Fatal(err)
	}
	var original map[string]any
	if err := cbor.Unmarshal(corpusDecode(base.AttestationObject), &original); err != nil {
		t.Fatal(err)
	}
	original["fxm"] = "none"
	duplicateMap := marshalCBOR(original)
	pos = bytes.Index(duplicateMap, []byte("fxm"))
	if pos < 0 {
		t.Fatal("duplicate map key not found")
	}
	copy(duplicateMap[pos:pos+3], "fmt")
	for _, tc := range []struct {
		name string
		data []byte
	}{{"indefinite", indef.Bytes()}, {"duplicate_map", duplicateMap}} {
		r := base
		r.Name = "registration_" + tc.name
		r.AttestationObject = corpusB64(tc.data)
		add(r, false)
	}
	assertBase := makeAssert("", keys[0])
	assertion := func(name string, change func(*webauthnRow), expected bool) {
		r := assertBase
		r.Name = "assertion_" + name
		change(&r)
		if r.AuthenticatorData != assertBase.AuthenticatorData || r.ClientDataJSON != assertBase.ClientDataJSON {
			corpusResignAssertion(t, &r, keys[0].sign)
		}
		add(r, expected)
	}
	clientChange := func(field string, value any) func(*webauthnRow) {
		return func(r *webauthnRow) {
			var m map[string]any
			_ = json.Unmarshal(corpusDecode(r.ClientDataJSON), &m)
			m[field] = value
			b, _ := json.Marshal(m)
			r.ClientDataJSON = corpusB64(b)
		}
	}
	for _, tc := range []struct {
		name, field string
		value       any
	}{{"wrong_type", "type", "webauthn.create"}, {"wrong_challenge", "challenge", "bad"}, {"wrong_origin", "origin", "https://evil.example"}, {"cross_origin", "crossOrigin", true}} {
		tc := tc
		assertion(tc.name, clientChange(tc.field, tc.value), false)
	}
	for _, tc := range []struct {
		name  string
		flags byte
	}{{"up_missing", 4}, {"uv_missing", 1}, {"at_set", 0x45}} {
		tc := tc
		assertion(tc.name, func(r *webauthnRow) {
			a := corpusDecode(r.AuthenticatorData)
			a[32] = tc.flags
			r.AuthenticatorData = corpusB64(a)
		}, false)
	}
	assertion("wrong_rp", func(r *webauthnRow) {
		a := corpusDecode(r.AuthenticatorData)
		a[0] ^= 1
		r.AuthenticatorData = corpusB64(a)
	}, false)
	assertion("trailing", func(r *webauthnRow) {
		a := append(corpusDecode(r.AuthenticatorData), marshalCBOR(1)...)
		r.AuthenticatorData = corpusB64(a)
	}, false)
	assertion("ed_garbage", func(r *webauthnRow) {
		a := corpusDecode(r.AuthenticatorData)
		a[32] |= 0x80
		a = append(a, marshalCBOR(1)...)
		r.AuthenticatorData = corpusB64(a)
	}, false)
	assertion("ed_valid", func(r *webauthnRow) {
		a := corpusDecode(r.AuthenticatorData)
		a[32] |= 0x80
		a = append(a, marshalCBOR(map[string]any{})...)
		r.AuthenticatorData = corpusB64(a)
	}, true)
	assertion("other_text", func(r *webauthnRow) {
		var client map[string]any
		if err := json.Unmarshal(corpusDecode(r.ClientDataJSON), &client); err != nil {
			t.Fatal(err)
		}
		client["challenge"] = ActionChallenge(r.Text + "other")
		otherClient, err := json.Marshal(client)
		if err != nil {
			t.Fatal(err)
		}
		h := sha256.Sum256(otherClient)
		r.Signature = corpusB64(keys[0].sign(append(corpusDecode(r.AuthenticatorData), h[:]...)))
	}, false)
	assertion("der_truncated", func(r *webauthnRow) { s := corpusDecode(r.Signature); r.Signature = corpusB64(s[:len(s)-1]) }, false)
	assertion("der_trailing", func(r *webauthnRow) { r.Signature = corpusB64(append(corpusDecode(r.Signature), 0)) }, false)
	assertion("der_nonminimal", func(r *webauthnRow) { r.Signature = corpusB64([]byte{0x30, 0x07, 0x02, 0x02, 0, 1, 0x02, 0x01, 1}) }, false)
	assertion("high_s", func(r *webauthnRow) {
		var sig struct{ R, S *big.Int }
		if _, e := asn1.Unmarshal(corpusDecode(r.Signature), &sig); e != nil {
			t.Fatal(e)
		}
		half := new(big.Int).Rsh(new(big.Int).Set(elliptic.P256().Params().N), 1)
		if sig.S.Cmp(half) <= 0 {
			sig.S.Sub(elliptic.P256().Params().N, sig.S)
		}
		b, e := asn1.Marshal(sig)
		if e != nil {
			t.Fatal(e)
		}
		r.Signature = corpusB64(b)
	}, true)
	rng := randv2.New(randv2.NewPCG(42, 99))
	for _, group := range []struct {
		kind, field string
		count       int
	}{
		{"registration", "attestation_object", 80},
		{"registration", "client_data_json", 40},
		{"assertion", "authenticator_data", 50},
		{"assertion", "client_data_json", 40},
		{"assertion", "signature", 30},
	} {
		for i := 0; i < group.count; i++ {
			var r webauthnRow
			if group.kind == "registration" {
				r = makeReg("", keys[i%len(keys)].cose)
			} else {
				r = makeAssert("", keys[i%len(keys)])
			}
			r.Name = fmt.Sprintf("mutation_%s_%s_%03d", group.kind, group.field, i)
			var field *string
			switch group.field {
			case "attestation_object":
				field = &r.AttestationObject
			case "client_data_json":
				field = &r.ClientDataJSON
			case "authenticator_data":
				field = &r.AuthenticatorData
			case "signature":
				field = &r.Signature
			}
			data := corpusDecode(*field)
			mask := byte(0)
			for mask == 0 {
				mask = byte(rng.IntN(256))
			}
			data[rng.IntN(len(data))] ^= mask
			*field = corpusB64(data)
			if group.kind == "assertion" && group.field != "signature" {
				corpusResignAssertion(t, &r, keys[i%len(keys)].sign)
			}
			r.GoOK, r.GoCOSE = corpusEvaluate(r)
			rows = append(rows, r)
		}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Name < rows[j].Name })
	return rows
}

// TestNegativeVectorsAreIsolating repairs only the named defect, then verifies
// that the resulting row is accepted. Assertion repairs are signed again.
func TestNegativeVectorsAreIsolating(t *testing.T) {
	wanted := map[string]bool{
		"assertion_trailing": true, "assertion_at_set": true,
		"assertion_up_missing": true, "assertion_uv_missing": true,
		"assertion_wrong_rp": true, "assertion_wrong_type": true,
		"assertion_wrong_challenge": true, "assertion_wrong_origin": true,
		"assertion_cross_origin": true, "assertion_ed_garbage": true,
		"registration_id_empty": true, "registration_id_1024": true,
		"registration_id_beyond": true, "registration_trailing": true,
		"registration_ed_garbage": true, "registration_be_missing": true,
		"registration_at_missing": true,
	}
	sign := corpusESSigner(t)
	for _, row := range webauthnCorpusRows(t) {
		if !wanted[row.Name] {
			continue
		}
		delete(wanted, row.Name)
		t.Run(row.Name, func(t *testing.T) {
			if ok, _ := corpusEvaluate(row); ok {
				t.Fatal("negative vector accepted")
			}
			if row.Kind == "assertion" {
				a := corpusDecode(row.AuthenticatorData)
				var client map[string]any
				if err := json.Unmarshal(corpusDecode(row.ClientDataJSON), &client); err != nil {
					t.Fatal(err)
				}
				switch row.Name {
				case "assertion_trailing":
					a = a[:37]
				case "assertion_at_set":
					a[32] &^= 0x40
				case "assertion_up_missing":
					a[32] |= 0x01
				case "assertion_uv_missing":
					a[32] |= 0x04
				case "assertion_wrong_rp":
					a[0] ^= 1
				case "assertion_wrong_type":
					client["type"] = "webauthn.get"
				case "assertion_wrong_challenge":
					client["challenge"] = ActionChallenge(row.Text)
				case "assertion_wrong_origin":
					client["origin"] = row.Origin
				case "assertion_cross_origin":
					delete(client, "crossOrigin")
				case "assertion_ed_garbage":
					a = append(a[:37], marshalCBOR(map[string]any{})...)
				}
				b, err := json.Marshal(client)
				if err != nil {
					t.Fatal(err)
				}
				row.AuthenticatorData = corpusB64(a)
				row.ClientDataJSON = corpusB64(b)
				corpusResignAssertion(t, &row, sign)
			} else {
				var obj map[string]any
				if err := cbor.Unmarshal(corpusDecode(row.AttestationObject), &obj); err != nil {
					t.Fatal(err)
				}
				a := obj["authData"].([]byte)
				switch row.Name {
				case "registration_id_empty":
					binary.BigEndian.PutUint16(a[53:55], 1)
					a = append(append(append([]byte(nil), a[:55]...), 1), a[55:]...)
				case "registration_id_1024":
					binary.BigEndian.PutUint16(a[53:55], 1023)
					a = append(append([]byte(nil), a[:55+1023]...), a[55+1024:]...)
				case "registration_id_beyond":
					binary.BigEndian.PutUint16(a[53:55], 3)
				case "registration_trailing":
					a = a[:len(a)-len(marshalCBOR(1))]
				case "registration_ed_garbage":
					a = append(a[:len(a)-len(marshalCBOR(1))], marshalCBOR(map[string]any{})...)
				case "registration_be_missing":
					a[32] |= 0x08
				case "registration_at_missing":
					a[32] |= 0x40
				}
				obj["authData"] = a
				row.AttestationObject = corpusB64(marshalCBOR(obj))
			}
			if ok, _ := corpusEvaluate(row); !ok {
				t.Fatal("repaired vector rejected")
			}
		})
	}
	if len(wanted) != 0 {
		t.Errorf("missing vectors: %v", wanted)
	}
}

func TestWebAuthnCorpusSelfConsistent(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range webauthnCorpusRows(t) {
		if seen[r.Name] {
			t.Fatalf("duplicate %s", r.Name)
		}
		seen[r.Name] = true
		ok, cose := corpusEvaluate(r)
		if ok != r.GoOK || cose != r.GoCOSE {
			t.Errorf("%s inconsistent", r.Name)
		}
	}
}
func TestWriteWebAuthnCorpus(t *testing.T) {
	if os.Getenv("LIONKEY_WRITE_VECTORS") != "1" {
		t.Skip("set LIONKEY_WRITE_VECTORS=1")
	}
	b, err := json.MarshalIndent(webauthnCorpusRows(t), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, '\n')
	if err := os.WriteFile(filepath.Join("..", "testdata", "webauthn-corpus.json"), b, 0644); err != nil {
		t.Fatal(err)
	}
}

func TestParseRegistrationRejects(t *testing.T) {
	for _, row := range webauthnCorpusRows(t) {
		if row.Kind != "registration" {
			continue
		}
		row := row
		t.Run(row.Name, func(t *testing.T) {
			got, err := ParseRegistration(RP{ID: row.RPID, Origin: row.Origin}, row.Challenge, corpusDecode(row.AttestationObject), corpusDecode(row.ClientDataJSON))
			if (err == nil) != row.GoOK {
				t.Fatalf("unexpected error: %v", err)
			}
			if row.GoOK && corpusB64(got.COSE) != row.GoCOSE {
				t.Fatal("COSE changed")
			}
			if row.Name == "registration_be_missing" && !errors.Is(err, ErrPasskeyNotSynced) {
				t.Fatalf("expected ErrPasskeyNotSynced: %v", err)
			}
		})
	}
}

func TestVerifyAssertionRejects(t *testing.T) {
	for _, row := range webauthnCorpusRows(t) {
		if row.Kind != "assertion" || strings.HasPrefix(row.Name, "mutation_") {
			continue
		}
		row := row
		t.Run(row.Name, func(t *testing.T) {
			ok, _ := corpusEvaluate(row)
			if ok != row.GoOK {
				t.Fatalf("acceptance = %v", ok)
			}
		})
	}
}

func TestCoreVerifier(t *testing.T) {
	for _, row := range webauthnCorpusRows(t) {
		if row.Name != "assertion_valid_ed25519" {
			continue
		}
		v := CoreVerifier{}
		cose := corpusDecode(row.COSE)
		if err := v.CheckCOSE(cose); err != nil {
			t.Fatal(err)
		}
		if v.CheckCOSE([]byte{0}) == nil {
			t.Fatal("invalid COSE accepted")
		}
		if err := v.VerifyAssertionB64(cose, row.RPID, row.Origin, row.Text, row.AuthenticatorData, row.ClientDataJSON, row.Signature); err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{row.Signature + "=", "+/8", "AB"} {
			if v.VerifyAssertionB64(cose, row.RPID, row.Origin, row.Text, row.AuthenticatorData, row.ClientDataJSON, bad) == nil {
				t.Errorf("accepted %q", bad)
			}
		}
		return
	}
	t.Fatal("missing assertion")
}

func TestParseRegistrationRealFixture(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("..", "testdata", "webauthn-real", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) == 0 {
		t.Skip("no real fixtures yet")
	}
	for _, path := range paths {
		path := path
		t.Run(filepath.Base(path), func(t *testing.T) {
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var row webauthnRow
			if err := json.Unmarshal(b, &row); err != nil {
				t.Fatal(err)
			}
			if _, err := ParseRegistration(RP{ID: row.RPID, Origin: row.Origin}, row.Challenge, corpusDecode(row.AttestationObject), corpusDecode(row.ClientDataJSON)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

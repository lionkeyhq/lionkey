package qr

import (
	"bytes"
	"strings"
	"testing"
)

// Known Reed-Solomon vector (ISO 18004 tutorial example "HELLO WORLD", 1-Q, 13 EC codewords).
func TestReedSolomonKnownVector(t *testing.T) {
	data := []byte{32, 91, 11, 120, 209, 114, 220, 77, 67, 64, 236, 17, 236}
	want := []byte{168, 72, 22, 82, 217, 54, 156, 0, 46, 15, 180, 122, 16}
	if got := rsRemainder(data, 13); !bytes.Equal(got, want) {
		t.Fatalf("rs remainder = %v, want %v", got, want)
	}
}

// Generator polynomial of degree 7 is x^7 + a^87 x^6 + a^229 x^5 + a^146 x^4 + a^149 x^3 + a^238 x^2 + a^102 x + a^21.
func TestReedSolomonGeneratorDegree7(t *testing.T) {
	want := []int{87, 229, 146, 149, 238, 102, 21}
	got := rsGenerator(7)
	for i, exp := range want {
		if gfLog[got[i]] != exp {
			t.Fatalf("coefficient %d = a^%d, want a^%d", i, gfLog[got[i]], exp)
		}
	}
}

func TestFormatAndVersionInfoKnownValues(t *testing.T) {
	if got := formatBits(eclBitsM, 0); got != 0x5412 {
		t.Fatalf("M/mask0 format bits %015b", got)
	}
	if got := formatBits(1, 0); got != 0x77C4 { // level L, mask 0: 111011111000100
		t.Fatalf("L/mask0 format bits %015b", got)
	}
	for mask := 0; mask < 8; mask++ {
		if rem := bchRemainder(formatBits(eclBitsM, mask)^0x5412, 0x537, 10); rem != 0 {
			t.Fatalf("format word for mask %d is not a BCH codeword", mask)
		}
	}
	for version, want := range map[int]int{7: 0x07C94, 8: 0x085BC, 9: 0x09A99, 10: 0x0A4D3} {
		if got := versionBits(version); got != want {
			t.Fatalf("version %d bits %#x, want %#x", version, got, want)
		}
	}
}

func bchRemainder(value, generator, degree int) int {
	for i := bitLen(value) - 1; i >= degree; i-- {
		if value>>uint(i)&1 == 1 {
			value ^= generator << uint(i-degree)
		}
	}
	return value
}

func bitLen(v int) int {
	n := 0
	for ; v > 0; v >>= 1 {
		n++
	}
	return n
}

func TestVersionSelectionBoundaries(t *testing.T) {
	cases := []struct{ length, version int }{{0, 1}, {14, 1}, {15, 2}, {26, 2}, {27, 3}, {180, 9}, {181, 10}, {213, 10}}
	for _, c := range cases {
		code, err := Encode(bytes.Repeat([]byte("a"), c.length))
		if err != nil || code.Version != c.version {
			t.Fatalf("len %d: version %v err %v, want %d", c.length, versionOf(code), err, c.version)
		}
	}
	if _, err := Encode(bytes.Repeat([]byte("a"), 214)); err != ErrTooLong {
		t.Fatalf("214 bytes: %v", err)
	}
}

func versionOf(c *Code) int {
	if c == nil {
		return 0
	}
	return c.Version
}

func samplePayloads() [][]byte {
	return [][]byte{
		[]byte("A"),
		[]byte("HELLO WORLD"),
		[]byte("https://app.lionkey.com.tw/#/approve?d=AbCdEf12-_&c=K7M2QX"),
		bytes.Repeat([]byte("0123456789"), 6),
		bytes.Repeat([]byte{0, 255, 128, 7}, 40),
		bytes.Repeat([]byte("x"), 100),
		bytes.Repeat([]byte("yz"), 106), // 212 bytes: version 10
	}
}

func TestStructuralPatterns(t *testing.T) {
	for _, payload := range samplePayloads() {
		code, err := Encode(payload)
		if err != nil {
			t.Fatal(err)
		}
		n := code.Size()
		if n != 17+4*code.Version {
			t.Fatalf("size %d for version %d", n, code.Version)
		}
		checkFinder := func(cx, cy int) {
			for dy := -3; dy <= 3; dy++ {
				for dx := -3; dx <= 3; dx++ {
					want := max(abs(dx), abs(dy)) != 2
					if code.Module(cx+dx, cy+dy) != want {
						t.Fatalf("v%d finder at (%d,%d) wrong at offset (%d,%d)", code.Version, cx, cy, dx, dy)
					}
				}
			}
			for i := -4; i <= 4; i++ { // separators
				for _, p := range [][2]int{{cx + i, cy - 4}, {cx + i, cy + 4}, {cx - 4, cy + i}, {cx + 4, cy + i}} {
					if p[0] >= 0 && p[1] >= 0 && p[0] < n && p[1] < n && code.Module(p[0], p[1]) {
						t.Fatalf("v%d separator module dark at %v", code.Version, p)
					}
				}
			}
		}
		checkFinder(3, 3)
		checkFinder(n-4, 3)
		checkFinder(3, n-4)
		for i := 8; i < n-8; i++ {
			if code.Module(i, 6) != (i%2 == 0) || code.Module(6, i) != (i%2 == 0) {
				t.Fatalf("v%d timing pattern broken at %d", code.Version, i)
			}
		}
		if !code.Module(8, n-8) {
			t.Fatal("dark module missing")
		}
		pos := alignmentPositions[code.Version]
		for i, cy := range pos {
			for j, cx := range pos {
				if (i == 0 && j == 0) || (i == 0 && j == len(pos)-1) || (i == len(pos)-1 && j == 0) {
					continue
				}
				for dy := -2; dy <= 2; dy++ {
					for dx := -2; dx <= 2; dx++ {
						if code.Module(cx+dx, cy+dy) != (max(abs(dx), abs(dy)) != 1) {
							t.Fatalf("v%d alignment pattern at (%d,%d) broken", code.Version, cx, cy)
						}
					}
				}
			}
		}
	}
}

// readFormat reads both format-information copies back out of the matrix.
func readFormat(c *Code) (first, second int) {
	n := c.size
	b := func(x, y int) int {
		if c.Module(x, y) {
			return 1
		}
		return 0
	}
	for i := 0; i <= 5; i++ {
		first |= b(8, i) << uint(i)
	}
	first |= b(8, 7)<<6 | b(8, 8)<<7 | b(7, 8)<<8
	for i := 9; i < 15; i++ {
		first |= b(14-i, 8) << uint(i)
	}
	for i := 0; i < 8; i++ {
		second |= b(n-1-i, 8) << uint(i)
	}
	for i := 8; i < 15; i++ {
		second |= b(8, n-15+i) << uint(i)
	}
	return
}

// decode is a minimal independent decoder: it reads the format info, undoes the
// mask, walks the data modules, de-interleaves, checks every Reed-Solomon block
// and parses the byte-mode payload.
func decode(t *testing.T, c *Code) []byte {
	t.Helper()
	first, second := readFormat(c)
	if first != second {
		t.Fatalf("format copies differ: %015b vs %015b", first, second)
	}
	mask := -1
	for m := 0; m < 8; m++ {
		if formatBits(eclBitsM, m) == first {
			mask = m
		}
	}
	if mask != c.Mask || mask < 0 {
		t.Fatalf("decoded mask %d, encoder says %d", mask, c.Mask)
	}
	n := c.size
	isFunc := functionMask(c.Version)
	var bits []bool
	for right := n - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for vert := 0; vert < n; vert++ {
			for j := 0; j < 2; j++ {
				x := right - j
				y := vert
				if (right+1)&2 == 0 {
					y = n - 1 - vert
				}
				if !isFunc[y][x] {
					bits = append(bits, c.modules[y][x] != maskBit(mask, x, y))
				}
			}
		}
	}
	spec := specsM[c.Version]
	total := spec.dataCodewords() + (spec.g1Blocks+spec.g2Blocks)*spec.ecPerBlock
	if len(bits) < total*8 || len(bits)-total*8 >= 8 {
		t.Fatalf("v%d has %d data modules, want %d codewords", c.Version, len(bits), total)
	}
	raw := make([]byte, total)
	for i := 0; i < total*8; i++ {
		if bits[i] {
			raw[i/8] |= 0x80 >> uint(i%8)
		}
	}
	nBlocks := spec.g1Blocks + spec.g2Blocks
	blocks := make([][]byte, nBlocks)
	sizes := make([]int, nBlocks)
	for i := range blocks {
		sizes[i] = spec.g1Data
		if i >= spec.g1Blocks {
			sizes[i] = spec.g2Data
		}
	}
	pos := 0
	maxData := sizes[nBlocks-1]
	for i := 0; i < maxData; i++ {
		for b := range blocks {
			if i < sizes[b] {
				blocks[b] = append(blocks[b], raw[pos])
				pos++
			}
		}
	}
	eccs := make([][]byte, nBlocks)
	for i := 0; i < spec.ecPerBlock; i++ {
		for b := range eccs {
			eccs[b] = append(eccs[b], raw[pos])
			pos++
		}
	}
	var data []byte
	for b := range blocks {
		if !bytes.Equal(rsRemainder(blocks[b], spec.ecPerBlock), eccs[b]) {
			t.Fatalf("v%d block %d fails Reed-Solomon check", c.Version, b)
		}
		data = append(data, blocks[b]...)
	}
	// Parse: mode 0100, count, bytes.
	var r bitBuffer
	for _, d := range data {
		r.append(uint(d), 8)
	}
	read := func(off, count int) int {
		v := 0
		for i := 0; i < count; i++ {
			v = v<<1 | int(r.data[(off+i)/8]>>(7-uint((off+i)%8))&1)
		}
		return v
	}
	if read(0, 4) != 4 {
		t.Fatal("mode is not byte mode")
	}
	cc := countBits(c.Version)
	length := read(4, cc)
	out := make([]byte, length)
	for i := range out {
		out[i] = byte(read(4+cc+8*i, 8))
	}
	return out
}

func TestRoundTripDecode(t *testing.T) {
	for _, payload := range samplePayloads() {
		code, err := Encode(payload)
		if err != nil {
			t.Fatal(err)
		}
		if got := decode(t, code); !bytes.Equal(got, payload) {
			t.Fatalf("v%d round trip mismatch: %q vs %q", code.Version, got, payload)
		}
		if code.Version >= 7 {
			bits := versionBits(code.Version)
			n := code.size
			for i := 0; i < 18; i++ {
				a, b := n-11+i%3, i/3
				if code.Module(a, b) != bit(bits, i) || code.Module(b, a) != bit(bits, i) {
					t.Fatalf("v%d version info bit %d wrong", code.Version, i)
				}
			}
		}
	}
}

func TestEveryMaskDecodesAndEncoderPicksLowestPenalty(t *testing.T) {
	payload := []byte("https://app.lionkey.com.tw/#/approve?d=abc&c=XYZ123")
	probe, _ := Encode(payload)
	codewords := buildCodewords(payload, probe.Version)
	best := -1
	for mask := 0; mask < 8; mask++ {
		code := build(codewords, probe.Version, mask)
		if got := decode(t, code); !bytes.Equal(got, payload) {
			t.Fatalf("mask %d does not decode", mask)
		}
		if p := penalty(code); best < 0 || p < best {
			best = p
		}
	}
	if penalty(probe) != best {
		t.Fatalf("chosen mask %d has penalty %d, minimum is %d", probe.Mask, penalty(probe), best)
	}
}

func TestRender(t *testing.T) {
	code, _ := Encode([]byte("hi"))
	plain := code.Render(2, false)
	lines := strings.Split(strings.TrimSuffix(plain, "\n"), "\n")
	if want := (code.Size() + 4 + 1) / 2; len(lines) != want {
		t.Fatalf("%d lines, want %d", len(lines), want)
	}
	for _, line := range lines {
		if n := len([]rune(line)); n != code.Size()+4 {
			t.Fatalf("line width %d", n)
		}
	}
	if !strings.HasPrefix(code.Render(2, true), "\x1b[30;107m") {
		t.Fatal("color render lacks bright-white SGR prefix")
	}
}

// parseRendered reconstructs the full boolean module matrix (including quiet zone)
// from Render(quiet, color) output and verifies SGR framing and consistent row width.
func parseRendered(t *testing.T, rendered string, size, quiet int, color bool) [][]bool {
	t.Helper()
	total := size + 2*quiet
	lines := strings.Split(strings.TrimSuffix(rendered, "\n"), "\n")
	wantLines := (total + 1) / 2
	if len(lines) != wantLines {
		t.Fatalf("got %d lines, want %d", len(lines), wantLines)
	}
	rows := make([][]bool, wantLines*2)
	for i := range rows {
		rows[i] = make([]bool, total)
	}
	for li, line := range lines {
		body := line
		if color {
			if !strings.HasPrefix(body, "\x1b[30;107m") || !strings.HasSuffix(body, "\x1b[0m") {
				t.Fatalf("line %d missing bright-white SGR framing: %q", li, line)
			}
			body = strings.TrimSuffix(strings.TrimPrefix(body, "\x1b[30;107m"), "\x1b[0m")
		}
		runes := []rune(body)
		if len(runes) != total {
			t.Fatalf("line %d rune width = %d, want %d", li, len(runes), total)
		}
		for x, r := range runes {
			var top, bot bool
			if color {
				switch r {
				case '█':
					top, bot = true, true
				case '▀':
					top, bot = true, false
				case '▄':
					top, bot = false, true
				case ' ':
					top, bot = false, false
				default:
					t.Fatalf("unexpected color rune %q at (%d,%d)", r, x, li)
				}
			} else {
				switch r {
				case ' ':
					top, bot = true, true
				case '▄':
					top, bot = true, false
				case '▀':
					top, bot = false, true
				case '█':
					top, bot = false, false
				default:
					t.Fatalf("unexpected plain rune %q at (%d,%d)", r, x, li)
				}
			}
			rows[li*2][x] = top
			rows[li*2+1][x] = bot
		}
	}
	return rows
}

func TestRenderRoundTripDecodeAndQuietZone(t *testing.T) {
	if DefaultQuietZone < 4 {
		t.Fatalf("DefaultQuietZone = %d, want >= 4 per ISO/IEC 18004", DefaultQuietZone)
	}
	payload := []byte("https://app.lionkey.com.tw/#/c/abcdefghijklmnopqrstuvwxyz")
	code, err := Encode(payload)
	if err != nil {
		t.Fatal(err)
	}
	for _, color := range []bool{true, false} {
		rendered := code.Render(DefaultQuietZone, color)
		matrix := parseRendered(t, rendered, code.Size(), DefaultQuietZone, color)
		total := code.Size() + 2*DefaultQuietZone
		// Verify all 4 sides of the quiet zone are completely light.
		for y := 0; y < total; y++ {
			for x := 0; x < total; x++ {
				inQuiet := x < DefaultQuietZone || x >= DefaultQuietZone+code.Size() || y < DefaultQuietZone || y >= DefaultQuietZone+code.Size()
				if inQuiet && matrix[y][x] {
					t.Fatalf("color=%v dark module in quiet zone at (%d,%d)", color, x, y)
				}
			}
		}
		// Extract inner QR symbol and verify bit-for-bit match + independent decode.
		inner := make([][]bool, code.Size())
		for y := 0; y < code.Size(); y++ {
			inner[y] = make([]bool, code.Size())
			for x := 0; x < code.Size(); x++ {
				inner[y][x] = matrix[y+DefaultQuietZone][x+DefaultQuietZone]
				if inner[y][x] != code.Module(x, y) {
					t.Fatalf("color=%v module mismatch at (%d,%d)", color, x, y)
				}
			}
		}
		reconstructed := &Code{Version: code.Version, Mask: code.Mask, size: code.Size(), modules: inner}
		if got := decode(t, reconstructed); !bytes.Equal(got, payload) {
			t.Fatalf("color=%v decoded rendered QR = %q, want %q", color, got, payload)
		}
	}
}

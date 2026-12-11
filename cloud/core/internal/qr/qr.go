// Package qr is a small QR Code encoder: byte mode, error correction level M,
// versions 1 to 10 (up to 213 bytes), mask chosen by the standard penalty score.
package qr

import (
	"errors"
	"strings"
)

// ErrTooLong is returned when the data does not fit in version 10-M.
var ErrTooLong = errors.New("qr: data too long for version 10-M")

const (
	minVersion = 1
	maxVersion = 10
	eclBitsM   = 0 // the two format-information bits for level M
	// DefaultQuietZone is the ISO/IEC 18004 minimum quiet zone width (4 modules).
	DefaultQuietZone = 4
)

// blockSpec describes the Reed-Solomon block layout of one version at level M.
type blockSpec struct {
	ecPerBlock int
	g1Blocks   int
	g1Data     int
	g2Blocks   int
	g2Data     int
}

var specsM = [maxVersion + 1]blockSpec{
	1:  {10, 1, 16, 0, 0},
	2:  {16, 1, 28, 0, 0},
	3:  {26, 1, 44, 0, 0},
	4:  {18, 2, 32, 0, 0},
	5:  {24, 2, 43, 0, 0},
	6:  {16, 4, 27, 0, 0},
	7:  {18, 4, 31, 0, 0},
	8:  {22, 2, 38, 2, 39},
	9:  {22, 3, 36, 2, 37},
	10: {26, 4, 43, 1, 44},
}

var alignmentPositions = [maxVersion + 1][]int{
	1:  nil,
	2:  {6, 18},
	3:  {6, 22},
	4:  {6, 26},
	5:  {6, 30},
	6:  {6, 34},
	7:  {6, 22, 38},
	8:  {6, 24, 42},
	9:  {6, 26, 46},
	10: {6, 28, 50},
}

func (s blockSpec) dataCodewords() int { return s.g1Blocks*s.g1Data + s.g2Blocks*s.g2Data }

// Code is an encoded QR symbol.
type Code struct {
	Version int
	Mask    int
	size    int
	modules [][]bool // [y][x], true = dark
}

// Size returns the number of modules per side (without quiet zone).
func (c *Code) Size() int { return c.size }

// Module reports whether the module at column x, row y is dark.
func (c *Code) Module(x, y int) bool {
	if x < 0 || y < 0 || x >= c.size || y >= c.size {
		return false
	}
	return c.modules[y][x]
}

// Encode encodes data in byte mode at level M using the smallest fitting version.
func Encode(data []byte) (*Code, error) {
	version := 0
	for v := minVersion; v <= maxVersion; v++ {
		if 4+countBits(v)+8*len(data) <= 8*specsM[v].dataCodewords() {
			version = v
			break
		}
	}
	if version == 0 {
		return nil, ErrTooLong
	}
	codewords := buildCodewords(data, version)
	best := -1
	bestScore := 0
	var bestCode *Code
	for mask := 0; mask < 8; mask++ {
		code := build(codewords, version, mask)
		score := penalty(code)
		if best < 0 || score < bestScore {
			best, bestScore, bestCode = mask, score, code
		}
	}
	return bestCode, nil
}

func countBits(version int) int {
	if version >= 10 {
		return 16
	}
	return 8
}

type bitBuffer struct {
	data []byte
	n    int
}

func (b *bitBuffer) append(value uint, count int) {
	for i := count - 1; i >= 0; i-- {
		if b.n%8 == 0 {
			b.data = append(b.data, 0)
		}
		if value>>uint(i)&1 == 1 {
			b.data[b.n/8] |= 0x80 >> uint(b.n%8)
		}
		b.n++
	}
}

// buildCodewords returns the interleaved data plus error-correction codewords.
func buildCodewords(data []byte, version int) []byte {
	spec := specsM[version]
	capacity := spec.dataCodewords()
	var bits bitBuffer
	bits.append(0x4, 4)
	bits.append(uint(len(data)), countBits(version))
	for _, c := range data {
		bits.append(uint(c), 8)
	}
	terminator := 8*capacity - bits.n
	if terminator > 4 {
		terminator = 4
	}
	bits.append(0, terminator)
	for bits.n%8 != 0 {
		bits.append(0, 1)
	}
	padded := bits.data
	for pad := byte(0xEC); len(padded) < capacity; {
		padded = append(padded, pad)
		if pad == 0xEC {
			pad = 0x11
		} else {
			pad = 0xEC
		}
	}

	nBlocks := spec.g1Blocks + spec.g2Blocks
	dataBlocks := make([][]byte, 0, nBlocks)
	eccBlocks := make([][]byte, 0, nBlocks)
	offset := 0
	for i := 0; i < nBlocks; i++ {
		size := spec.g1Data
		if i >= spec.g1Blocks {
			size = spec.g2Data
		}
		block := padded[offset : offset+size]
		offset += size
		dataBlocks = append(dataBlocks, block)
		eccBlocks = append(eccBlocks, rsRemainder(block, spec.ecPerBlock))
	}
	out := make([]byte, 0, capacity+nBlocks*spec.ecPerBlock)
	maxData := spec.g1Data
	if spec.g2Blocks > 0 {
		maxData = spec.g2Data
	}
	for i := 0; i < maxData; i++ {
		for _, block := range dataBlocks {
			if i < len(block) {
				out = append(out, block[i])
			}
		}
	}
	for i := 0; i < spec.ecPerBlock; i++ {
		for _, block := range eccBlocks {
			out = append(out, block[i])
		}
	}
	return out
}

// GF(256) with the QR polynomial x^8+x^4+x^3+x^2+1 (0x11D).
var gfExp [512]byte
var gfLog [256]int

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfLog[x] = i
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11D
		}
	}
	for i := 255; i < 512; i++ {
		gfExp[i] = gfExp[i-255]
	}
}

func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[gfLog[a]+gfLog[b]]
}

// rsGenerator returns the coefficients (highest degree first, leading 1 omitted)
// of the degree-n generator polynomial prod (x - alpha^i), i = 0..n-1.
func rsGenerator(n int) []byte {
	poly := make([]byte, n)
	poly[n-1] = 1
	root := byte(1)
	for i := 0; i < n; i++ {
		for j := 0; j < n; j++ {
			poly[j] = gfMul(poly[j], root)
			if j+1 < n {
				poly[j] ^= poly[j+1]
			}
		}
		root = gfMul(root, 2)
	}
	return poly
}

// rsRemainder returns the n error-correction codewords of data.
func rsRemainder(data []byte, n int) []byte {
	generator := rsGenerator(n)
	result := make([]byte, n)
	for _, b := range data {
		factor := b ^ result[0]
		copy(result, result[1:])
		result[n-1] = 0
		for i := range result {
			result[i] ^= gfMul(generator[i], factor)
		}
	}
	return result
}

// functionMask marks every module that is not data: finders, separators, timing,
// alignment, format/version areas and the dark module.
func functionMask(version int) [][]bool {
	size := 17 + 4*version
	m := make([][]bool, size)
	for i := range m {
		m[i] = make([]bool, size)
	}
	fill := func(x0, y0, w, h int) {
		for y := y0; y < y0+h; y++ {
			for x := x0; x < x0+w; x++ {
				if x >= 0 && y >= 0 && x < size && y < size {
					m[y][x] = true
				}
			}
		}
	}
	fill(0, 0, 9, 9)
	fill(size-8, 0, 8, 9)
	fill(0, size-8, 9, 8)
	for i := 0; i < size; i++ {
		m[6][i] = true
		m[i][6] = true
	}
	pos := alignmentPositions[version]
	for i, cy := range pos {
		for j, cx := range pos {
			if (i == 0 && j == 0) || (i == 0 && j == len(pos)-1) || (i == len(pos)-1 && j == 0) {
				continue
			}
			fill(cx-2, cy-2, 5, 5)
		}
	}
	if version >= 7 {
		fill(size-11, 0, 3, 6)
		fill(0, size-11, 6, 3)
	}
	return m
}

func build(codewords []byte, version, mask int) *Code {
	size := 17 + 4*version
	c := &Code{Version: version, Mask: mask, size: size}
	c.modules = make([][]bool, size)
	for i := range c.modules {
		c.modules[i] = make([]bool, size)
	}
	isFunc := functionMask(version)

	set := func(x, y int, dark bool) { c.modules[y][x] = dark }
	// Timing patterns.
	for i := 0; i < size; i++ {
		set(6, i, i%2 == 0)
		set(i, 6, i%2 == 0)
	}
	// Finder patterns with separators.
	finder := func(cx, cy int) {
		for dy := -4; dy <= 4; dy++ {
			for dx := -4; dx <= 4; dx++ {
				x, y := cx+dx, cy+dy
				if x < 0 || y < 0 || x >= size || y >= size {
					continue
				}
				dist := max(abs(dx), abs(dy))
				set(x, y, dist != 2 && dist != 4)
			}
		}
	}
	finder(3, 3)
	finder(size-4, 3)
	finder(3, size-4)
	// Alignment patterns.
	pos := alignmentPositions[version]
	for i, cy := range pos {
		for j, cx := range pos {
			if (i == 0 && j == 0) || (i == 0 && j == len(pos)-1) || (i == len(pos)-1 && j == 0) {
				continue
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					set(cx+dx, cy+dy, max(abs(dx), abs(dy)) != 1)
				}
			}
		}
	}
	// Data placement in the two-column zigzag.
	bitIndex := 0
	for right := size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for vert := 0; vert < size; vert++ {
			for j := 0; j < 2; j++ {
				x := right - j
				y := vert
				if (right+1)&2 == 0 {
					y = size - 1 - vert
				}
				if !isFunc[y][x] && bitIndex < len(codewords)*8 {
					c.modules[y][x] = codewords[bitIndex>>3]>>(7-uint(bitIndex&7))&1 == 1
					bitIndex++
				}
			}
		}
	}
	// Mask.
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			if !isFunc[y][x] && maskBit(mask, x, y) {
				c.modules[y][x] = !c.modules[y][x]
			}
		}
	}
	drawFormat(c, formatBits(eclBitsM, mask))
	if version >= 7 {
		drawVersion(c, versionBits(version))
	}
	return c
}

func maskBit(mask, x, y int) bool {
	switch mask {
	case 0:
		return (x+y)%2 == 0
	case 1:
		return y%2 == 0
	case 2:
		return x%3 == 0
	case 3:
		return (x+y)%3 == 0
	case 4:
		return (x/3+y/2)%2 == 0
	case 5:
		return x*y%2+x*y%3 == 0
	case 6:
		return (x*y%2+x*y%3)%2 == 0
	default:
		return ((x+y)%2+x*y%3)%2 == 0
	}
}

// formatBits returns the 15-bit format information (BCH(15,5), masked with 0x5412).
func formatBits(ecl, mask int) int {
	data := ecl<<3 | mask
	rem := data
	for i := 0; i < 10; i++ {
		rem = rem<<1 ^ (rem>>9)*0x537
	}
	return (data<<10 | rem) ^ 0x5412
}

// versionBits returns the 18-bit version information (BCH(18,6)) for version >= 7.
func versionBits(version int) int {
	rem := version
	for i := 0; i < 12; i++ {
		rem = rem<<1 ^ (rem>>11)*0x1F25
	}
	return version<<12 | rem
}

func bit(value, i int) bool { return value>>uint(i)&1 == 1 }

func drawFormat(c *Code, bits int) {
	size := c.size
	set := func(x, y int, dark bool) { c.modules[y][x] = dark }
	for i := 0; i <= 5; i++ {
		set(8, i, bit(bits, i))
	}
	set(8, 7, bit(bits, 6))
	set(8, 8, bit(bits, 7))
	set(7, 8, bit(bits, 8))
	for i := 9; i < 15; i++ {
		set(14-i, 8, bit(bits, i))
	}
	for i := 0; i < 8; i++ {
		set(size-1-i, 8, bit(bits, i))
	}
	for i := 8; i < 15; i++ {
		set(8, size-15+i, bit(bits, i))
	}
	set(8, size-8, true) // dark module
}

func drawVersion(c *Code, bits int) {
	for i := 0; i < 18; i++ {
		a := c.size - 11 + i%3
		b := i / 3
		c.modules[b][a] = bit(bits, i)
		c.modules[a][b] = bit(bits, i)
	}
}

// penalty computes the standard four-rule mask penalty score.
func penalty(c *Code) int {
	n := c.size
	score := 0
	line := func(get func(i int) bool) {
		run := 1
		for i := 1; i < n; i++ {
			if get(i) == get(i-1) {
				run++
				continue
			}
			if run >= 5 {
				score += 3 + run - 5
			}
			run = 1
		}
		if run >= 5 {
			score += 3 + run - 5
		}
		// Rule 3: 1:1:3:1:1 pattern with four light modules on either side.
		for i := 0; i+11 <= n; i++ {
			if matches(get, i, [11]bool{true, false, true, true, true, false, true, false, false, false, false}) ||
				matches(get, i, [11]bool{false, false, false, false, true, false, true, true, true, false, true}) {
				score += 40
			}
		}
	}
	for y := 0; y < n; y++ {
		y := y
		line(func(i int) bool { return c.modules[y][i] })
	}
	for x := 0; x < n; x++ {
		x := x
		line(func(i int) bool { return c.modules[i][x] })
	}
	dark := 0
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			if c.modules[y][x] {
				dark++
			}
			if x+1 < n && y+1 < n {
				v := c.modules[y][x]
				if c.modules[y][x+1] == v && c.modules[y+1][x] == v && c.modules[y+1][x+1] == v {
					score += 3
				}
			}
		}
	}
	total := n * n
	diff := dark*20 - total*10
	if diff < 0 {
		diff = -diff
	}
	k := (diff+total-1)/total - 1
	if k > 0 {
		score += k * 10
	}
	return score
}

func matches(get func(i int) bool, start int, pattern [11]bool) bool {
	for i, want := range pattern {
		if get(start+i) != want {
			return false
		}
	}
	return true
}

func abs(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

// Render draws the code with Unicode half blocks, two module rows per text line,
// surrounded by a quiet zone of quiet modules. With color it forces black on
// bright white (SGR 30;107, avoiding the gray background of SGR 47 on macOS
// Terminal/dark themes); without, light modules are drawn as filled blocks so
// the quiet zone stays light on a dark terminal.
func (c *Code) Render(quiet int, color bool) string {
	if quiet < 0 {
		quiet = 0
	}
	total := c.size + 2*quiet
	dark := func(x, y int) bool { return c.Module(x-quiet, y-quiet) }
	var sb strings.Builder
	for y := 0; y < total; y += 2 {
		if color {
			sb.WriteString("\x1b[30;107m")
		}
		for x := 0; x < total; x++ {
			top, bottom := dark(x, y), dark(x, y+1)
			if color {
				switch {
				case top && bottom:
					sb.WriteString("█")
				case top:
					sb.WriteString("▀")
				case bottom:
					sb.WriteString("▄")
				default:
					sb.WriteString(" ")
				}
				continue
			}
			switch {
			case top && bottom:
				sb.WriteString(" ")
			case top:
				sb.WriteString("▄")
			case bottom:
				sb.WriteString("▀")
			default:
				sb.WriteString("█")
			}
		}
		if color {
			sb.WriteString("\x1b[0m")
		}
		sb.WriteString("\n")
	}
	return sb.String()
}

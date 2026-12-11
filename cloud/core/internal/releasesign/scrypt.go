package releasesign

// scrypt implements RFC 7914 using HMAC-SHA256 and Salsa20/8. The parameters
// are fixed by the key-file format; callers cannot select weaker settings.
import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"math/bits"
)

func pbkdf(password, salt []byte, n int) []byte {
	out := make([]byte, 0, n)
	var c [4]byte
	for i := uint32(1); len(out) < n; i++ {
		binary.BigEndian.PutUint32(c[:], i)
		h := hmac.New(sha256.New, password)
		h.Write(salt)
		h.Write(c[:])
		out = append(out, h.Sum(nil)...)
	}
	return out[:n]
}
func salsa(b []uint32) {
	var x [16]uint32
	copy(x[:], b)
	for i := 0; i < 8; i += 2 {
		x[4] ^= bits.RotateLeft32(x[0]+x[12], 7)
		x[8] ^= bits.RotateLeft32(x[4]+x[0], 9)
		x[12] ^= bits.RotateLeft32(x[8]+x[4], 13)
		x[0] ^= bits.RotateLeft32(x[12]+x[8], 18)
		x[9] ^= bits.RotateLeft32(x[5]+x[1], 7)
		x[13] ^= bits.RotateLeft32(x[9]+x[5], 9)
		x[1] ^= bits.RotateLeft32(x[13]+x[9], 13)
		x[5] ^= bits.RotateLeft32(x[1]+x[13], 18)
		x[14] ^= bits.RotateLeft32(x[10]+x[6], 7)
		x[2] ^= bits.RotateLeft32(x[14]+x[10], 9)
		x[6] ^= bits.RotateLeft32(x[2]+x[14], 13)
		x[10] ^= bits.RotateLeft32(x[6]+x[2], 18)
		x[3] ^= bits.RotateLeft32(x[15]+x[11], 7)
		x[7] ^= bits.RotateLeft32(x[3]+x[15], 9)
		x[11] ^= bits.RotateLeft32(x[7]+x[3], 13)
		x[15] ^= bits.RotateLeft32(x[11]+x[7], 18)
		x[1] ^= bits.RotateLeft32(x[0]+x[3], 7)
		x[2] ^= bits.RotateLeft32(x[1]+x[0], 9)
		x[3] ^= bits.RotateLeft32(x[2]+x[1], 13)
		x[0] ^= bits.RotateLeft32(x[3]+x[2], 18)
		x[6] ^= bits.RotateLeft32(x[5]+x[4], 7)
		x[7] ^= bits.RotateLeft32(x[6]+x[5], 9)
		x[4] ^= bits.RotateLeft32(x[7]+x[6], 13)
		x[5] ^= bits.RotateLeft32(x[4]+x[7], 18)
		x[11] ^= bits.RotateLeft32(x[10]+x[9], 7)
		x[8] ^= bits.RotateLeft32(x[11]+x[10], 9)
		x[9] ^= bits.RotateLeft32(x[8]+x[11], 13)
		x[10] ^= bits.RotateLeft32(x[9]+x[8], 18)
		x[12] ^= bits.RotateLeft32(x[15]+x[14], 7)
		x[13] ^= bits.RotateLeft32(x[12]+x[15], 9)
		x[14] ^= bits.RotateLeft32(x[13]+x[12], 13)
		x[15] ^= bits.RotateLeft32(x[14]+x[13], 18)
	}
	for i := range x {
		b[i] += x[i]
	}
}
func blockMix(b, tmp []uint32) {
	var x [16]uint32
	copy(x[:], b[240:256])
	for i := 0; i < 16; i++ {
		for j := 0; j < 16; j++ {
			x[j] ^= b[i*16+j]
		}
		salsa(x[:])
		dest := i / 2
		if i%2 == 1 {
			dest += 8
		}
		copy(tmp[dest*16:], x[:])
	}
	copy(b, tmp)
}
func derive(password, salt []byte) []byte {
	const n = 1 << 17
	raw := pbkdf(password, salt, 1024)
	b := make([]uint32, 256)
	for i := range b {
		b[i] = binary.LittleEndian.Uint32(raw[i*4:])
	}
	v := make([]uint32, n*256)
	tmp := make([]uint32, 256)
	for i := 0; i < n; i++ {
		copy(v[i*256:], b)
		blockMix(b, tmp)
	}
	for i := 0; i < n; i++ {
		j := int(b[240] & (n - 1))
		for k := range b {
			b[k] ^= v[j*256+k]
		}
		blockMix(b, tmp)
	}
	for i := range b {
		binary.LittleEndian.PutUint32(raw[i*4:], b[i])
	}
	key := pbkdf(password, raw, 32)
	for i := range v {
		v[i] = 0
	}
	for i := range b {
		b[i] = 0
	}
	for i := range tmp {
		tmp[i] = 0
	}
	for i := range raw {
		raw[i] = 0
	}
	return key
}

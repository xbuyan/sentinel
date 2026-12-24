package vault

import (
	"errors"
	"strings"
)

// A minimal bech32 (BIP 173) encoder, used only to express Orizu's raw
// 32-byte Curve25519 keys in the string form age expects: "age1..." for a
// public key and "AGE-SECRET-KEY-1..." for a private key. It is not
// trusted on its own: every string it produces is immediately parsed by
// age's own parser (see ageRecipient and ageIdentity), which verifies the
// checksum and the key, and the tests pin it against age's output.

const bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

var bech32Generator = [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}

func bech32Polymod(values []byte) uint32 {
	chk := uint32(1)
	for _, v := range values {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v)
		for i := 0; i < 5; i++ {
			if (top>>uint(i))&1 == 1 {
				chk ^= bech32Generator[i]
			}
		}
	}
	return chk
}

func bech32HRPExpand(hrp string) []byte {
	out := make([]byte, 0, len(hrp)*2+1)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]>>5)
	}
	out = append(out, 0)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]&31)
	}
	return out
}

// convertBits regroups data from 8-bit to 5-bit groups, padding the last
// group with zero bits.
func convertBits8to5(data []byte) []byte {
	var out []byte
	acc, bits := uint32(0), uint(0)
	for _, b := range data {
		acc = acc<<8 | uint32(b)
		bits += 8
		for bits >= 5 {
			bits -= 5
			out = append(out, byte(acc>>bits)&31)
		}
	}
	if bits > 0 {
		out = append(out, byte(acc<<(5-bits))&31)
	}
	return out
}

// bech32Encode returns the lower-case bech32 string for hrp and data.
func bech32Encode(hrp string, data []byte) (string, error) {
	if hrp == "" || hrp != strings.ToLower(hrp) {
		return "", errors.New("vault: bech32 human-readable part must be non-empty lower case")
	}
	d5 := convertBits8to5(data)
	values := append(bech32HRPExpand(hrp), d5...)
	values = append(values, 0, 0, 0, 0, 0, 0)
	mod := bech32Polymod(values) ^ 1
	var sb strings.Builder
	sb.WriteString(hrp)
	sb.WriteByte('1')
	for _, v := range d5 {
		sb.WriteByte(bech32Charset[v])
	}
	for i := 0; i < 6; i++ {
		sb.WriteByte(bech32Charset[(mod>>uint(5*(5-i)))&31])
	}
	return sb.String(), nil
}

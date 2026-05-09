package security

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // TOTP仕様(RFC 6238)はSHA-1を規定しています
	"encoding/binary"
	"fmt"
	"math"
	"strings"
	"time"
)

const (
	base32Alphabet  = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	defaultDigits   = 6
	defaultPeriod   = 30
	defaultWindow   = 1
	defaultSecBytes = 20
)

// Totp はTOTP(RFC 6238)の生成・検証を行います。
type Totp struct{}

// GenerateSecret はBase32エンコードされたランダムシークレットを生成します。
func (t *Totp) GenerateSecret() (string, error) {
	b := make([]byte, defaultSecBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("シークレット生成に失敗しました: %w", err)
	}
	return base32Encode(b), nil
}

// BuildOtpAuthURI はotpauth://URIを構築します。
func (t *Totp) BuildOtpAuthURI(label, issuer, secret string) string {
	return fmt.Sprintf(
		"otpauth://totp/%s?secret=%s&issuer=%s&digits=%d&period=%d",
		encodeURIComponent(label),
		encodeURIComponent(secret),
		encodeURIComponent(issuer),
		defaultDigits,
		defaultPeriod,
	)
}

// VerifyCode はTOTPコードを検証します。window前後のステップも許容します。
func (t *Totp) VerifyCode(secret, code string) (bool, error) {
	code = strings.TrimSpace(code)
	if code == "" {
		return false, nil
	}
	// 数字のみ許容
	for _, c := range code {
		if c < '0' || c > '9' {
			return false, nil
		}
	}
	// 桁数補完
	if len(code) < defaultDigits {
		code = strings.Repeat("0", defaultDigits-len(code)) + code
	}
	if len(code) != defaultDigits {
		return false, nil
	}

	key, err := base32Decode(secret)
	if err != nil {
		return false, fmt.Errorf("シークレットのデコードに失敗しました: %w", err)
	}

	now := time.Now().Unix()
	step := int64(defaultPeriod)
	counter := now / step

	for i := int64(-defaultWindow); i <= defaultWindow; i++ {
		generated := generateTOTP(key, counter+i, defaultDigits)
		if hmac.Equal([]byte(generated), []byte(code)) {
			return true, nil
		}
	}
	return false, nil
}

func generateTOTP(key []byte, counter int64, digits int) string {
	msg := make([]byte, 8)
	binary.BigEndian.PutUint64(msg, uint64(counter)) //nolint:gosec

	mac := hmac.New(sha1.New, key)
	mac.Write(msg)
	h := mac.Sum(nil)

	offset := h[len(h)-1] & 0x0F
	binary := int64(h[offset]&0x7F)<<24 |
		int64(h[offset+1]&0xFF)<<16 |
		int64(h[offset+2]&0xFF)<<8 |
		int64(h[offset+3]&0xFF)

	otp := int(binary) % int(math.Pow10(digits))
	return fmt.Sprintf("%0*d", digits, otp)
}

func base32Encode(data []byte) string {
	var result strings.Builder
	buf := 0
	bitsLeft := 0

	for _, b := range data {
		buf = (buf << 8) | int(b)
		bitsLeft += 8
		for bitsLeft >= 5 {
			bitsLeft -= 5
			idx := (buf >> bitsLeft) & 0x1F
			result.WriteByte(base32Alphabet[idx])
		}
	}
	if bitsLeft > 0 {
		buf <<= (5 - bitsLeft)
		idx := buf & 0x1F
		result.WriteByte(base32Alphabet[idx])
	}
	return result.String()
}

func base32Decode(s string) ([]byte, error) {
	s = strings.ToUpper(strings.TrimSpace(s))
	// パディング除去
	s = strings.TrimRight(s, "=")

	var result []byte
	buf := 0
	bitsLeft := 0

	for _, c := range s {
		idx := strings.IndexRune(base32Alphabet, c)
		if idx < 0 {
			return nil, fmt.Errorf("無効なBase32文字: %c", c)
		}
		buf = (buf << 5) | idx
		bitsLeft += 5
		if bitsLeft >= 8 {
			bitsLeft -= 8
			result = append(result, byte(buf>>bitsLeft))
			buf &= (1 << bitsLeft) - 1
		}
	}
	return result, nil
}

func encodeURIComponent(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		if isURISafe(c) {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func isURISafe(c byte) bool {
	return (c >= 'A' && c <= 'Z') ||
		(c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9') ||
		c == '-' || c == '_' || c == '.' || c == '!' || c == '~' || c == '*' || c == '\'' || c == '(' || c == ')'
}

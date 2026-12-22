package sesamo

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// OTP returns the RFC 6238 code at t and the seconds it stays valid.
func (it *Item) OTP(t time.Time) (code string, remaining int, err error) {
	raw := strings.TrimSpace(it.str("totp_secret"))
	if raw == "" {
		return "", 0, fmt.Errorf("one-time code of %q: %w", it.Title(), ErrNotFound)
	}
	period, digits := 30, 6
	if strings.HasPrefix(strings.ToLower(raw), "otpauth://") {
		u, err := url.Parse(raw)
		if err != nil {
			return "", 0, fmt.Errorf("one-time code of %q: malformed otpauth URL", it.Title())
		}
		q := u.Query()
		// Like the other clients, only SHA-1 is implemented; say so rather than
		// return a code that will be rejected.
		if alg := q.Get("algorithm"); alg != "" && !strings.EqualFold(alg, "SHA1") {
			return "", 0, fmt.Errorf("one-time code of %q: algorithm %s is not supported", it.Title(), alg)
		}
		raw = q.Get("secret")
		if p, err := strconv.Atoi(q.Get("period")); err == nil && p > 0 {
			period = p
		}
		if d, err := strconv.Atoi(q.Get("digits")); err == nil && d >= 6 && d <= 8 {
			digits = d
		}
	}
	clean := strings.ToUpper(strings.NewReplacer(" ", "", "-", "", "=", "").Replace(raw))
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(clean)
	if err != nil || len(secret) == 0 {
		return "", 0, fmt.Errorf("one-time code of %q: the secret is not valid base32", it.Title())
	}

	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(t.Unix()/int64(period)))
	mac := hmac.New(sha1.New, secret)
	mac.Write(counter[:])
	sum := mac.Sum(nil)
	n := binary.BigEndian.Uint32(sum[sum[len(sum)-1]&0x0f:]) & 0x7fffffff
	mod := uint32(1)
	for range digits {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, n%mod), period - int(t.Unix()%int64(period)), nil
}

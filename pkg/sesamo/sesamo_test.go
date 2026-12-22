package sesamo

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// Shared with web/tests/integrations.test.js, extension/integrations.test.mjs,
// IntegrationKeyTests.swift and IntegrationKeyTest.kt.
const (
	vectorSecret     = "ssk_3f2b8c1e-5d47-4a90-9b1c-7e6f5a4d3c2b_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
	vectorCredential = "ssa_3f2b8c1e-5d47-4a90-9b1c-7e6f5a4d3c2b_"
)

func TestKeyVector(t *testing.T) {
	k, err := ParseKey(vectorSecret)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("credential=%s\nhash=%s\nenc=%s", k.Credential, k.AuthHash(), hex.EncodeToString(k.enc))
	if !strings.HasPrefix(k.Credential, vectorCredential) {
		t.Fatalf("credential = %s", k.Credential)
	}
	if strings.Contains(k.Credential, base64.RawURLEncoding.EncodeToString(k.enc)) {
		t.Fatal("the credential leaks the encryption half")
	}
}

func TestParseKeyRejects(t *testing.T) {
	for _, s := range []string{"", "ssk_", "mpd_3f2b8c1e-5d47-4a90-9b1c-7e6f5a4d3c2b_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
		vectorSecret[:len(vectorSecret)-1], vectorSecret + "A", strings.Replace(vectorSecret, "ssk_", "ssa_", 1)} {
		if _, err := ParseKey(s); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("ParseKey(%q) = %v, want ErrInvalidKey", s, err)
		}
	}
}

func TestWrapRoundTripAndTamper(t *testing.T) {
	k, _ := ParseKey(vectorSecret)
	vaultKey := []byte(strings.Repeat("k", 32))
	wrapped, err := k.WrapVaultKey(vaultKey)
	if err != nil {
		t.Fatal(err)
	}
	got, err := k.UnwrapVaultKey(wrapped)
	if err != nil || string(got) != string(vaultKey) {
		t.Fatalf("round trip = %q, %v", got, err)
	}
	raw, _ := base64.StdEncoding.DecodeString(wrapped)
	raw[len(raw)-1] ^= 1
	if _, err := k.UnwrapVaultKey(base64.StdEncoding.EncodeToString(raw)); err == nil {
		t.Fatal("tampered blob unwrapped")
	}
}

func item(t *testing.T, json string) *Item {
	t.Helper()
	data, err := parseData([]byte(json))
	if err != nil {
		t.Fatal(err)
	}
	return &Item{ID: "i", data: data}
}

func TestOTP(t *testing.T) {
	// RFC 6238 appendix B, SHA-1, T=59.
	const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	for in, want := range map[string]string{
		secret: "287082",
		"otpauth://totp/x?secret=" + secret + "&digits=8": "94287082",
		"gezd gnbv gy3t qojq gezd gnbv gy3t qojq":         "287082",
	} {
		code, remaining, err := item(t, `{"totp_secret":"`+in+`"}`).OTP(time.Unix(59, 0))
		if err != nil || code != want || remaining != 1 {
			t.Errorf("OTP(%s) = %s, %d, %v; want %s", in, code, remaining, err, want)
		}
	}
	if _, _, err := item(t, `{"totp_secret":"otpauth://totp/x?secret=`+secret+`&algorithm=SHA256"}`).OTP(time.Now()); err == nil {
		t.Error("unsupported algorithm accepted")
	}
}

func TestUpdateKeepsWhatItDoesNotModel(t *testing.T) {
	it := item(t, `{"type":"login","title":"a","password":"old","pwChangedAt":1700000000001,"icon":"🔑","passkey":{"rpId":"x","privateKeyJwk":{"d":"s"}},"attachments":[{"name":"f","data":"AA=="}]}`)
	pw := "new"
	data, err := it.apply(Change{Fields: map[string]string{"password": pw}})
	if err != nil {
		t.Fatal(err)
	}
	if data["passkey"] == nil || data["attachments"] == nil || data["icon"] != "🔑" || data["password"] != pw {
		t.Fatalf("lost data: %v", data)
	}
	if _, isInt := data["pwChangedAt"].(int64); !isInt {
		t.Fatalf("pwChangedAt not refreshed: %v", data["pwChangedAt"])
	}
	if it.str("password") != "old" {
		t.Fatal("apply changed the original item")
	}
}

func TestOutlineHidesSecrets(t *testing.T) {
	it := item(t, `{"type":"login","title":"a","username":"u","password":"S1","notes":"S2","totp_secret":"S3","customFields":[{"label":"pin","value":"S4","hidden":true},{"label":"env","value":"prod","hidden":false}]}`)
	o := it.Outline()
	for name, v := range o.Fields {
		if strings.HasPrefix(v, "S") {
			t.Errorf("secret %s in outline", name)
		}
	}
	if len(o.SecretFields) != 5 || o.Fields["env"] != "prod" {
		t.Errorf("outline = %+v", o)
	}
	if v, err := it.Field("PIN"); err != nil || v != "S4" {
		t.Errorf("custom field = %q, %v", v, err)
	}
}

func TestChangeValidation(t *testing.T) {
	title := "x"
	for name, ch := range map[string]Change{
		"no title":      {},
		"bad type":      {Type: "ssh", Title: &title},
		"foreign field": {Title: &title, Fields: map[string]string{"card_cvv": "1"}},
		"both":          {Title: &title, Fields: map[string]string{"password": "x"}, GeneratePassword: true},
		"generate note": {Type: "note", Title: &title, GeneratePassword: true},
	} {
		if _, err := newData(ch); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestNewRefusesPlainHTTP(t *testing.T) {
	if _, err := New("http://vault.example.com", vectorSecret); err == nil {
		t.Error("plain HTTP to a remote host accepted")
	}
	if _, err := New("http://127.0.0.1:8080", vectorSecret); err != nil {
		t.Errorf("loopback refused: %v", err)
	}
}

func TestMergeCustomFields(t *testing.T) {
	visible := false
	current := []CustomField{{"PIN", "1", true}, {"Host", "a", false}, {"Dup", "x", false}, {"dup", "y", false}, {"", "loose", true}}
	got, err := MergeCustomFields(current, []CustomFieldEdit{
		{Label: "pin", Value: "2"}, {Label: "Host", Value: ""}, {Label: " New ", Value: "n"}, {Label: "Port", Value: "80", Hidden: &visible},
	})
	want := []CustomField{{"PIN", "2", true}, {"Dup", "x", false}, {"dup", "y", false}, {"", "loose", true}, {"New", "n", true}, {"Port", "80", false}}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("got %v, %v", got, err)
	}
	if current[0].Value != "1" || current[1].Label != "Host" {
		t.Fatalf("the original changed: %v", current)
	}
	for _, bad := range []CustomFieldEdit{{Label: " ", Value: "x"}, {Label: "Dup", Value: "z"}, {Label: "Gone"}, {Label: "otp", Value: "x"}, {Label: "notes", Value: "x"}} {
		if _, err := MergeCustomFields(current, []CustomFieldEdit{bad}); err == nil {
			t.Errorf("%+v was accepted", bad)
		}
	}
}

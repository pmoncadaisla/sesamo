package sesamo

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"
)

// Fields each item type stores, in display order. Same names as web/app.js.
// kinds.go adds the types that are kinds of field.
var typeFields = map[string][]string{
	"login":    {"username", "password", "url", "totp_secret", "notes"},
	"card":     {"card_holder", "card_number", "card_brand", "card_exp", "card_cvv", "card_pin", "notes"},
	"identity": {"id_fullname", "id_email", "id_phone", "id_address", "id_company", "notes"},
	"note":     {"notes"},
}

// secretFields are never shown unless asked for by name. Notes count: people
// keep recovery codes and the like in them.
var secretFields = []string{"password", "totp_secret", "card_number", "card_cvv", "card_pin", "notes"}

// OTPField is the virtual field that yields the current one-time code.
const OTPField = "otp"

// Item is a decrypted item. The original JSON is kept whole so an update never
// drops what this package does not model (passkeys, attachments, icon).
type Item struct {
	ID        string
	VaultID   string
	VaultName string
	Version   int
	UpdatedAt time.Time
	data      map[string]any
}

// CustomField is a user-defined field.
type CustomField struct {
	Label  string `json:"label"`
	Value  string `json:"value"`
	Hidden bool   `json:"hidden"`
	Kind   string `json:"kind,omitempty"` // one of Kinds
	// Data is the content of a new file, in base64. Only for writing: it is
	// stored as an attachment, never in the field.
	Data string `json:"data,omitempty"`
}

// Summary identifies an item without revealing anything secret.
type Summary struct {
	ID        string    `json:"id"`
	VaultID   string    `json:"vault_id"`
	Vault     string    `json:"vault"`
	Type      string    `json:"type"`
	Title     string    `json:"title"`
	Username  string    `json:"username,omitempty"`
	URL       string    `json:"url,omitempty"`
	Tags      []string  `json:"tags"`
	Favorite  bool      `json:"favorite"`
	HasOTP    bool      `json:"has_otp"`
	Version   int       `json:"version"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Detail is an item with all its values.
type Detail struct {
	Summary
	Fields       map[string]string `json:"fields"`
	CustomFields []CustomField     `json:"custom_fields"`
}

// Outline is an item with the values of its public fields and only the names
// of the secret ones.
type Outline struct {
	Summary
	Fields       map[string]string `json:"fields"`
	SecretFields []string          `json:"secret_fields"`
}

func parseData(plain []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(plain))
	dec.UseNumber()
	var data map[string]any
	if err := dec.Decode(&data); err != nil || data == nil {
		return nil, errors.New("item is not a JSON object")
	}
	return data, nil
}

func (it *Item) str(name string) string {
	s, _ := it.data[name].(string)
	return s
}

// Title returns the item title.
func (it *Item) Title() string { return it.str("title") }

// Type returns one of ItemTypes.
func (it *Item) Type() string {
	if t := it.str("type"); typeFields[t] != nil {
		return t
	}
	return "login"
}

func (it *Item) tags() []string {
	out := []string{}
	list, _ := it.data["tags"].([]any)
	for _, t := range list {
		if s, ok := t.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func (it *Item) customFields() []CustomField {
	out := []CustomField{}
	list, _ := it.data["customFields"].([]any)
	for _, raw := range list {
		m, _ := raw.(map[string]any)
		label, _ := m["label"].(string)
		value, _ := m["value"].(string)
		hidden, _ := m["hidden"].(bool)
		kind, _ := m["kind"].(string)
		if label != "" || value != "" {
			out = append(out, CustomField{Label: label, Value: value, Hidden: hidden, Kind: kind})
		}
	}
	return out
}

func (it *Item) matches(query string) bool {
	q := strings.ToLower(strings.TrimSpace(query))
	hay := append([]string{it.Title(), it.str("username"), it.str("url"), it.str("id_fullname"), it.str("id_email"), it.str("id_company"), it.str("card_brand"), it.VaultName}, it.tags()...)
	return slices.ContainsFunc(hay, func(s string) bool { return strings.Contains(strings.ToLower(s), q) })
}

// Summary returns the public identification of the item.
func (it *Item) Summary() Summary {
	fav, _ := it.data["favorite"].(bool)
	return Summary{
		ID: it.ID, VaultID: it.VaultID, Vault: it.VaultName, Type: it.Type(), Title: it.Title(),
		Username: it.str("username"), URL: it.str("url"), Tags: it.tags(), Favorite: fav,
		HasOTP: it.str("totp_secret") != "", Version: it.Version, UpdatedAt: it.UpdatedAt,
	}
}

// Detail returns the item with every value.
func (it *Item) Detail() Detail {
	d := Detail{Summary: it.Summary(), Fields: map[string]string{}, CustomFields: it.customFields()}
	for _, name := range typeFields[it.Type()] {
		if v := it.str(name); v != "" {
			d.Fields[name] = v
		}
	}
	return d
}

// Outline returns the item without its secret values.
func (it *Item) Outline() Outline {
	o := Outline{Summary: it.Summary(), Fields: map[string]string{}, SecretFields: []string{}}
	for _, name := range typeFields[it.Type()] {
		switch v := it.str(name); {
		case v == "":
		case slices.Contains(secretFields, name):
			o.SecretFields = append(o.SecretFields, name)
		default:
			o.Fields[name] = v
		}
	}
	if it.str("totp_secret") != "" {
		o.SecretFields = append(o.SecretFields, OTPField)
	}
	for _, cf := range it.customFields() {
		if cf.Hidden {
			o.SecretFields = append(o.SecretFields, cf.Label)
		} else {
			o.Fields[cf.Label] = cf.Value
		}
	}
	return o
}

// Field returns one value by name: a stored field, "title", "otp" for the
// current one-time code, or the label of a custom field. For a file it is the
// content, which may not be text.
func (it *Item) Field(name string) (string, error) {
	if name == OTPField {
		code, _, err := it.OTP(time.Now())
		return code, err
	}
	if name == "title" {
		return it.Title(), nil
	}
	if slices.Contains(typeFields[it.Type()], name) {
		if v := it.str(name); v != "" {
			return v, nil
		}
	}
	for _, cf := range it.customFields() {
		if strings.EqualFold(cf.Label, name) {
			if cf.isFile() {
				return it.file(cf.Value)
			}
			return cf.Value, nil
		}
	}
	return "", fmt.Errorf("field %q of %q: %w", name, it.Title(), ErrNotFound)
}

// Change describes a new item or an edit. Nil members are left as they are; an
// empty string clears a field.
type Change struct {
	Type         string            `json:"type,omitempty"` // only when creating; login by default
	Title        *string           `json:"title,omitempty"`
	Favorite     *bool             `json:"favorite,omitempty"`
	Tags         *[]string         `json:"tags,omitempty"`
	Fields       map[string]string `json:"fields,omitempty"`
	CustomFields *[]CustomField    `json:"custom_fields,omitempty"`
	// GeneratePassword sets a random password, so the caller never handles it.
	GeneratePassword bool `json:"generate_password,omitempty"`
}

// CustomFieldEdit sets one custom field, found by its label.
type CustomFieldEdit struct {
	Label  string `json:"label" jsonschema:"name of the field; an existing one is found by it, ignoring case"`
	Value  string `json:"value" jsonschema:"empty removes the field"`
	Hidden *bool  `json:"hidden,omitempty" jsonschema:"whether the value is secret. If omitted, an existing field keeps its setting and a new one is hidden"`
	Kind   string `json:"kind,omitempty" jsonschema:"what the value is, so the apps show it properly: text, password, multiline, url, email, phone, date, json, env, certificate, gcp_service_account (the JSON key), aws_credentials (as in ~/.aws/credentials), azure_credentials (JSON), kubeconfig, api_token, ssh_private_key, ssh_public_key, private_key, pgp_key, jwt, connection_string, iban, wifi (WIFI:T:WPA;S:name;P:password;;), seed_phrase, or file and image, whose value is the file name and whose content goes in data"`
	Data   string `json:"data,omitempty" jsonschema:"content of a file or image in base64, up to 2 MB"`
}

// MergeCustomFields applies edits over the current fields and keeps the rest.
// It is for callers that cannot see hidden values, and would lose them if they
// had to send the whole list back.
func MergeCustomFields(current []CustomField, edits []CustomFieldEdit) ([]CustomField, error) {
	out := slices.Clone(current)
	for _, e := range edits {
		label := strings.TrimSpace(e.Label)
		if label == "" {
			return nil, fmt.Errorf("%w: a custom field needs a label", ErrInvalid)
		}
		at := -1
		for i, cf := range out {
			if !strings.EqualFold(strings.TrimSpace(cf.Label), label) {
				continue
			}
			if at >= 0 {
				return nil, fmt.Errorf("%w: more than one custom field is called %q; change it in the app", ErrInvalid, label)
			}
			at = i
		}
		switch {
		case at < 0 && e.Value == "":
			return nil, fmt.Errorf("custom field %q: %w", label, ErrNotFound)
		case at < 0 && reservedLabel(label):
			return nil, fmt.Errorf("%w: %q is a built-in field, not a custom one", ErrInvalid, label)
		case at < 0:
			out = append(out, CustomField{Label: label, Value: e.Value, Hidden: e.Hidden == nil || *e.Hidden, Kind: e.Kind, Data: e.Data})
		case e.Value == "":
			out = slices.Delete(out, at, at+1)
		default:
			out[at].Value, out[at].Data = e.Value, e.Data
			if e.Kind != "" {
				out[at].Kind = e.Kind
			}
			if e.Hidden != nil {
				out[at].Hidden = *e.Hidden
			}
		}
	}
	return out, nil
}

// reservedLabel reports whether Field would read a built-in field by that name.
func reservedLabel(label string) bool {
	if label == OTPField || label == "title" {
		return true
	}
	for _, names := range typeFields {
		if slices.Contains(names, label) {
			return true
		}
	}
	return false
}

func newData(ch Change) (map[string]any, error) {
	if ch.Type == "" {
		ch.Type = "login"
	}
	if typeFields[ch.Type] == nil {
		return nil, fmt.Errorf("%w: unknown item type %q (%s)", ErrInvalid, ch.Type, strings.Join(ItemTypes, ", "))
	}
	if ch.Title == nil {
		return nil, fmt.Errorf("%w: title is required", ErrInvalid)
	}
	data := map[string]any{"type": ch.Type, "favorite": false}
	for _, name := range typeFields[ch.Type] {
		if name != "totp_secret" {
			data[name] = ""
		}
	}
	return applyChange(data, ch.Type, ch)
}

func (it *Item) apply(ch Change) (map[string]any, error) {
	if ch.Type != "" && ch.Type != it.Type() {
		return nil, fmt.Errorf("%w: the type of an item cannot change", ErrInvalid)
	}
	data := make(map[string]any, len(it.data)+1)
	for k, v := range it.data {
		data[k] = v
	}
	return applyChange(data, it.Type(), ch)
}

func applyChange(data map[string]any, typ string, ch Change) (map[string]any, error) {
	if ch.Title != nil {
		title := strings.TrimSpace(*ch.Title)
		if title == "" {
			return nil, fmt.Errorf("%w: title cannot be empty", ErrInvalid)
		}
		data["title"] = title
	}
	if ch.Favorite != nil {
		data["favorite"] = *ch.Favorite
	}
	if ch.Tags != nil {
		if len(*ch.Tags) == 0 {
			delete(data, "tags")
		} else {
			data["tags"] = *ch.Tags
		}
	}
	if ch.CustomFields != nil {
		if err := setCustomFields(data, *ch.CustomFields); err != nil {
			return nil, err
		}
	}

	fields := ch.Fields
	if ch.GeneratePassword {
		if typ != "login" {
			return nil, fmt.Errorf("%w: only logins have a password", ErrInvalid)
		}
		if fields["password"] != "" {
			return nil, fmt.Errorf("%w: give a password or ask to generate one, not both", ErrInvalid)
		}
		pw, err := GeneratePassword(24)
		if err != nil {
			return nil, err
		}
		fields = map[string]string{"password": pw}
		for k, v := range ch.Fields {
			if k != "password" {
				fields[k] = v
			}
		}
	}
	for name, value := range fields {
		if !slices.Contains(typeFields[typ], name) {
			return nil, fmt.Errorf("%w: a %s has no field %q (it has %s)", ErrInvalid, typ, name, strings.Join(typeFields[typ], ", "))
		}
		if name == "password" && value != "" && value != data["password"] {
			data["pwChangedAt"] = time.Now().UnixMilli()
		}
		if name == "totp_secret" && value == "" {
			delete(data, name)
			continue
		}
		data[name] = value
	}
	return data, nil
}

// GeneratePassword returns a random password of n characters.
func GeneratePassword(n int) (string, error) {
	const chars = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%&*"
	if n < 8 || n > 256 {
		return "", fmt.Errorf("%w: password length must be 8-256", ErrInvalid)
	}
	out := make([]byte, n)
	for i := range out {
		k, err := rand.Int(rand.Reader, big.NewInt(int64(len(chars))))
		if err != nil {
			return "", err
		}
		out[i] = chars[k.Int64()]
	}
	return string(out), nil
}

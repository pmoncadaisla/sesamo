package sesamo

import (
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"
)

// Kinds a custom field can have, the same as web/fieldkinds.js. A kind is a
// hint for showing and editing the value; a field without one is plain text or,
// if hidden, a password.
var Kinds = []string{
	"text", "password", "multiline", "url", "file", "image", "email", "phone", "date", "json", "env", "certificate",
	"gcp_service_account", "aws_credentials", "azure_credentials", "kubeconfig",
	"api_token", "ssh_private_key", "ssh_public_key", "private_key", "pgp_key", "jwt", "connection_string",
	"iban", "wifi", "seed_phrase",
}

// basicKinds are too plain to be the type of an item.
var basicKinds = []string{"text", "password", "multiline", "url", "email", "phone", "date"}

// ItemTypes are the types an item can have: the four with fields of their own
// and every kind that is not basic. An item of one of these keeps its data in
// custom fields, the first of them of that kind.
var ItemTypes = itemTypes()

func itemTypes() []string {
	types := []string{"login", "card", "identity", "note"}
	for _, kind := range Kinds {
		if !slices.Contains(basicKinds, kind) {
			types = append(types, kind)
			typeFields[kind] = []string{"url", "notes"}
		}
	}
	return types
}

// Limits of the apps for the files of an item.
const (
	maxFileBytes = 2 << 20
	maxFiles     = 5
)

// isFile reports whether the field holds a file: its value is the name of an
// attachment, which has the content.
func (cf CustomField) isFile() bool { return cf.Kind == "file" || cf.Kind == "image" }

func checkKind(kind string) error {
	if kind != "" && !slices.Contains(Kinds, kind) {
		return fmt.Errorf("%w: unknown field kind %q (%s)", ErrInvalid, kind, strings.Join(Kinds, ", "))
	}
	return nil
}

func attachments(data map[string]any) []any {
	list, _ := data["attachments"].([]any)
	return list
}

func attachmentName(raw any) string {
	m, _ := raw.(map[string]any)
	name, _ := m["name"].(string)
	return name
}

// file returns the content of the attachment with that name.
func (it *Item) file(name string) (string, error) {
	for _, raw := range attachments(it.data) {
		if attachmentName(raw) != name {
			continue
		}
		data, _ := raw.(map[string]any)["data"].(string)
		content, err := base64.StdEncoding.DecodeString(data)
		return string(content), err
	}
	return "", fmt.Errorf("file %q of %q: %w", name, it.Title(), ErrNotFound)
}

// setCustomFields stores the fields in data. The content of file fields goes to
// the attachments, and the files of fields that are gone go with them.
func setCustomFields(data map[string]any, fields []CustomField) error {
	was := (&Item{data: data}).customFields()
	files := slices.Clone(attachments(data))
	drop := func(name string) {
		files = slices.DeleteFunc(files, func(raw any) bool { return attachmentName(raw) == name })
	}

	stored := make([]CustomField, 0, len(fields))
	kept := map[string]bool{}
	for _, cf := range fields {
		if err := checkKind(cf.Kind); err != nil {
			return err
		}
		if cf.Data != "" && !cf.isFile() {
			return fmt.Errorf("%w: field %q carries data but its kind is not file or image", ErrInvalid, cf.Label)
		}
		if cf.isFile() {
			if cf.Value == "" || kept[cf.Value] {
				return fmt.Errorf("%w: field %q needs a file name of its own as its value", ErrInvalid, cf.Label)
			}
			kept[cf.Value] = true
			if cf.Data != "" {
				content, err := base64.StdEncoding.DecodeString(cf.Data)
				if err != nil {
					return fmt.Errorf("%w: the data of field %q is not base64", ErrInvalid, cf.Label)
				}
				if len(content) > maxFileBytes {
					return fmt.Errorf("%w: file %q is over 2 MB", ErrInvalid, cf.Value)
				}
				drop(cf.Value)
				files = append(files, map[string]any{"name": cf.Value, "type": mimeType(cf.Value), "size": len(content), "data": cf.Data})
			} else if !slices.ContainsFunc(files, func(raw any) bool { return attachmentName(raw) == cf.Value }) {
				return fmt.Errorf("%w: field %q needs the content of %q in data", ErrInvalid, cf.Label, cf.Value)
			}
			cf.Data, cf.Hidden = "", false
		}
		stored = append(stored, cf)
	}
	for _, cf := range was {
		if cf.isFile() && !kept[cf.Value] {
			drop(cf.Value)
		}
	}
	if len(files) > maxFiles && len(files) > len(attachments(data)) {
		return fmt.Errorf("%w: an item holds at most %d files", ErrInvalid, maxFiles)
	}

	set := func(key string, n int, value any) {
		if n == 0 {
			delete(data, key)
		} else {
			data[key] = value
		}
	}
	set("customFields", len(stored), stored)
	set("attachments", len(files), files)
	return nil
}

// The types the apps preview, plus those worth naming. The system's own table
// is not used because it differs between machines.
var mimeTypes = map[string]string{
	"png": "image/png", "jpg": "image/jpeg", "jpeg": "image/jpeg", "gif": "image/gif", "webp": "image/webp",
	"svg": "image/svg+xml", "pdf": "application/pdf", "json": "application/json", "txt": "text/plain", "p12": "application/x-pkcs12",
}

func mimeType(name string) string {
	return mimeTypes[strings.ToLower(name[strings.LastIndexByte(name, '.')+1:])]
}

// Printable returns value as text that fits in JSON: as it is, or in base64
// when it is the content of a binary file.
func Printable(value string) (text, encoding string) {
	if utf8.ValidString(value) {
		return value, ""
	}
	return base64.StdEncoding.EncodeToString([]byte(value)), "base64"
}

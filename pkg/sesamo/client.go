package sesamo

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
)

const (
	// DefaultURL is the hosted server.
	DefaultURL = "https://opensesamo.com"
	// AllowHTTPEnv lets a non-loopback plain-HTTP server be used (containers on
	// a private network).
	AllowHTTPEnv = "SESAMO_ALLOW_HTTP"

	maxResponse = 256 << 20 // attachments travel inside the items
)

var (
	ErrNotFound  = errors.New("not found")
	ErrAmbiguous = errors.New("ambiguous name")
	ErrInvalid   = errors.New("invalid request")
)

// APIError is an error answered by the Sésamo server.
type APIError struct {
	Status  int
	Code    string
	Message string
}

func (e *APIError) Error() string { return fmt.Sprintf("%s (%s)", e.Message, e.Code) }

// Vault is a vault the key can open.
type Vault struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	key  []byte
}

// Self describes the integration key in use.
type Self struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Access    string     `json:"access"`
	ExpiresAt *time.Time `json:"expires_at"`
	Vaults    []Vault    `json:"vaults"`
}

// CanWrite reports whether the key may create, change and delete items.
func (s *Self) CanWrite() bool { return s.Access == "write" }

// Client reads and writes the vaults of one integration key. It loads the key's
// vaults once; build a new Client to pick up later changes.
type Client struct {
	base string
	key  *Key
	http *http.Client
	self *Self
}

// New builds a client for the server at baseURL (DefaultURL when empty).
func New(baseURL, secret string) (*Client, error) {
	return NewWithTransport(baseURL, secret, nil)
}

// NewWithTransport is New with the HTTP transport to use (nil for the default).
func NewWithTransport(baseURL, secret string, transport http.RoundTripper) (*Client, error) {
	key, err := ParseKey(secret)
	if err != nil {
		return nil, err
	}
	if baseURL == "" {
		baseURL = DefaultURL
	}
	u, err := url.Parse(strings.TrimRight(baseURL, "/"))
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, fmt.Errorf("invalid server URL %q", baseURL)
	}
	if u.Scheme == "http" && !isLoopback(u.Hostname()) && os.Getenv(AllowHTTPEnv) != "1" {
		return nil, fmt.Errorf("refusing plain HTTP to %s: use https, or set %s=1 on a private network", u.Host, AllowHTTPEnv)
	}
	return &Client{
		base: u.String(),
		key:  key,
		http: &http.Client{
			Transport: transport,
			Timeout:   60 * time.Second,
			// An SSO proxy in front of the API shows up as a redirect: report
			// it instead of following it with the credential attached.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.key.Credential)
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("reaching %s: %w", c.base, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return fmt.Errorf("reading response: %w", err)
	}

	if resp.StatusCode >= 400 {
		var e struct {
			Error struct{ Code, Message string }
		}
		if json.Unmarshal(raw, &e) != nil || e.Error.Message == "" {
			e.Error.Code, e.Error.Message = "HTTP_ERROR", http.StatusText(resp.StatusCode)
		}
		return &APIError{Status: resp.StatusCode, Code: e.Error.Code, Message: e.Error.Message}
	}
	if resp.StatusCode == http.StatusNoContent {
		return nil
	}
	if resp.StatusCode >= 300 || !strings.Contains(resp.Header.Get("Content-Type"), "json") {
		return &APIError{Status: http.StatusBadGateway, Code: "NOT_AN_API",
			Message: c.base + " did not answer with JSON: older server without integrations, or a login proxy in front"}
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("decoding response: %w", err)
	}
	return nil
}

// Self returns the key's description and its vaults, decrypted.
func (c *Client) Self(ctx context.Context) (*Self, error) {
	if c.self != nil {
		return c.self, nil
	}
	var resp struct {
		ID, Name, Access string
		ExpiresAt        *time.Time `json:"expires_at"`
		Vaults           []struct {
			ID                string `json:"id"`
			NameEncrypted     string `json:"name_encrypted"`
			EncryptedVaultKey string `json:"encrypted_vault_key"`
		}
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/me", nil, &resp); err != nil {
		return nil, err
	}
	self := &Self{ID: resp.ID, Name: resp.Name, Access: resp.Access, ExpiresAt: resp.ExpiresAt, Vaults: []Vault{}}
	for _, v := range resp.Vaults {
		key, err := c.key.UnwrapVaultKey(v.EncryptedVaultKey)
		if err != nil {
			return nil, fmt.Errorf("vault %s: %w", v.ID, err)
		}
		name, err := Decrypt(key, v.NameEncrypted)
		if err != nil {
			return nil, fmt.Errorf("vault %s: decrypting name: %w", v.ID, err)
		}
		self.Vaults = append(self.Vaults, Vault{ID: v.ID, Name: string(name), key: key})
	}
	sort.SliceStable(self.Vaults, func(i, j int) bool {
		return strings.ToLower(self.Vaults[i].Name) < strings.ToLower(self.Vaults[j].Name)
	})
	c.self = self
	return self, nil
}

// Vault finds a vault by id or, case-insensitively, by name.
func (c *Client) Vault(ctx context.Context, ref string) (*Vault, error) {
	self, err := c.Self(ctx)
	if err != nil {
		return nil, err
	}
	var found *Vault
	for i := range self.Vaults {
		v := &self.Vaults[i]
		if v.ID == ref {
			return v, nil
		}
		if strings.EqualFold(v.Name, ref) {
			if found != nil {
				return nil, fmt.Errorf("%w: several vaults are called %q, use the id", ErrAmbiguous, ref)
			}
			found = v
		}
	}
	if found == nil {
		return nil, fmt.Errorf("vault %q: %w", ref, ErrNotFound)
	}
	return found, nil
}

type wireItem struct {
	ID            string    `json:"id"`
	DataEncrypted string    `json:"data_encrypted"`
	Version       int       `json:"version"`
	UpdatedAt     time.Time `json:"updated_at"`
}

func (v *Vault) open(w wireItem) (*Item, error) {
	plain, err := Decrypt(v.key, w.DataEncrypted)
	if err != nil {
		return nil, err
	}
	data, err := parseData(plain)
	if err != nil {
		return nil, err
	}
	return &Item{ID: w.ID, VaultID: v.ID, VaultName: v.Name, Version: w.Version, UpdatedAt: w.UpdatedAt, data: data}, nil
}

// Items lists the decrypted items of a vault, or of every vault when vaultRef
// is empty, sorted by title. Items that do not decrypt are left out: the owner
// can still open them, but this key cannot.
func (c *Client) Items(ctx context.Context, vaultRef string) ([]*Item, error) {
	self, err := c.Self(ctx)
	if err != nil {
		return nil, err
	}
	vaults := self.Vaults
	if vaultRef != "" {
		v, err := c.Vault(ctx, vaultRef)
		if err != nil {
			return nil, err
		}
		vaults = []Vault{*v}
	}
	items := []*Item{}
	for i := range vaults {
		var wire []wireItem
		if err := c.do(ctx, http.MethodGet, "/api/v1/vaults/"+vaults[i].ID+"/items", nil, &wire); err != nil {
			return nil, err
		}
		for _, w := range wire {
			if it, err := vaults[i].open(w); err == nil {
				items = append(items, it)
			}
		}
	}
	sort.SliceStable(items, func(i, j int) bool {
		return strings.ToLower(items[i].Title()) < strings.ToLower(items[j].Title())
	})
	return items, nil
}

// Search filters Items by a case-insensitive text match on title, username,
// URL, tags and vault name. Secret values are never matched against.
func (c *Client) Search(ctx context.Context, vaultRef, query string) ([]*Item, error) {
	items, err := c.Items(ctx, vaultRef)
	if err != nil || strings.TrimSpace(query) == "" {
		return items, err
	}
	out := []*Item{}
	for _, it := range items {
		if it.matches(query) {
			out = append(out, it)
		}
	}
	return out, nil
}

// Item finds an item by id or, case-insensitively, by title. vaultRef narrows
// the search and may be empty.
func (c *Client) Item(ctx context.Context, vaultRef, ref string) (*Item, error) {
	items, err := c.Items(ctx, vaultRef)
	if err != nil {
		return nil, err
	}
	var found []*Item
	for _, it := range items {
		if it.ID == ref {
			return it, nil
		}
		if strings.EqualFold(it.Title(), ref) {
			found = append(found, it)
		}
	}
	switch len(found) {
	case 0:
		return nil, fmt.Errorf("item %q: %w", ref, ErrNotFound)
	case 1:
		return found[0], nil
	}
	ids := make([]string, len(found))
	for i, it := range found {
		ids[i] = it.ID + " (" + it.VaultName + ")"
	}
	return nil, fmt.Errorf("%w: %d items are called %q, use the id: %s", ErrAmbiguous, len(found), ref, strings.Join(ids, ", "))
}

// Create stores a new item.
func (c *Client) Create(ctx context.Context, vaultRef string, change Change) (*Item, error) {
	v, err := c.Vault(ctx, vaultRef)
	if err != nil {
		return nil, err
	}
	data, err := newData(change)
	if err != nil {
		return nil, err
	}
	return c.save(ctx, v, http.MethodPost, "/api/v1/vaults/"+v.ID+"/items", 0, data)
}

// Update applies change to an item as it was read. It fails with a
// VERSION_CONFLICT APIError when somebody edited the item meanwhile.
func (c *Client) Update(ctx context.Context, it *Item, change Change) (*Item, error) {
	v, err := c.Vault(ctx, it.VaultID)
	if err != nil {
		return nil, err
	}
	data, err := it.apply(change)
	if err != nil {
		return nil, err
	}
	return c.save(ctx, v, http.MethodPut, "/api/v1/vaults/"+v.ID+"/items/"+it.ID, it.Version, data)
}

func (c *Client) save(ctx context.Context, v *Vault, method, path string, version int, data map[string]any) (*Item, error) {
	plain, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	enc, err := Encrypt(v.key, plain)
	if err != nil {
		return nil, err
	}
	body := map[string]any{"data_encrypted": enc}
	if method == http.MethodPut {
		body["version"] = version
	}
	var saved wireItem
	if err := c.do(ctx, method, path, body, &saved); err != nil {
		return nil, err
	}
	saved.DataEncrypted = enc
	return v.open(saved)
}

// Delete removes an item for good, history included.
func (c *Client) Delete(ctx context.Context, it *Item) error {
	return c.do(ctx, http.MethodDelete, "/api/v1/vaults/"+it.VaultID+"/items/"+it.ID, nil, nil)
}

// RefPrefix starts a secret reference: sesamo://<vault>/<item>/<field>.
const RefPrefix = "sesamo://"

// Resolve returns the value a secret reference points to. Vault and item are
// ids or names, percent-encoded when they contain "/".
func (c *Client) Resolve(ctx context.Context, ref string) (string, error) {
	parts := strings.Split(strings.TrimPrefix(ref, RefPrefix), "/")
	if !strings.HasPrefix(ref, RefPrefix) || len(parts) != 3 {
		return "", fmt.Errorf("%w: reference %q must look like sesamo://vault/item/field", ErrInvalid, ref)
	}
	for i := range parts {
		p, err := url.PathUnescape(parts[i])
		if err != nil || p == "" {
			return "", fmt.Errorf("%w: reference %q must look like sesamo://vault/item/field", ErrInvalid, ref)
		}
		parts[i] = p
	}
	it, err := c.Item(ctx, parts[0], parts[1])
	if err != nil {
		return "", err
	}
	return it.Field(parts[2])
}

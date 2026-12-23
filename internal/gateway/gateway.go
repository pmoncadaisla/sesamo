// Package gateway serves decrypted vaults over REST and MCP to whoever holds an
// integration key. `sesamo serve` runs it on the user's machine; the server can
// also mount it (HOSTED_API=true).
package gateway

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/masorange/maspassword/pkg/sesamo"
)

//go:embed openapi.json
var openAPI []byte

const (
	localURL = "http://127.0.0.1:7373" // the server listed in openapi.json
	maxBody  = 4 << 20                 // a 2 MB file in base64, with room to spare
)

// OTP is a current one-time code and the seconds it has left.
type OTP struct {
	Code      string `json:"code"`
	Remaining int    `json:"remaining"`
}

type clientCtxKey struct{}

// Options says where the encrypted vaults come from.
type Options struct {
	// Upstream is the Sésamo server to read from.
	Upstream string
	// Server, when set, is that same server in this process: requests go
	// straight to it instead of over the network.
	Server http.Handler
	// PublicURL is the address to publish in /openapi.json.
	PublicURL string
	Version   string
}

// New serves decrypted vaults over REST and MCP. It holds no credentials: each
// request carries an integration key and sees exactly the vaults of that key,
// so one gateway can serve many integrations. Keys and plaintext live in
// memory while a request runs and are never logged or stored.
func New(o Options) http.Handler {
	api := http.NewServeMux()
	handle := func(pattern string, status int, f func(*http.Request, *sesamo.Client) (any, error)) {
		api.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			out, err := f(r, r.Context().Value(clientCtxKey{}).(*sesamo.Client))
			if err != nil {
				writeError(w, err)
				return
			}
			writeJSON(w, status, out)
		})
	}

	handle("GET /v1/me", 200, func(r *http.Request, c *sesamo.Client) (any, error) { return c.Self(r.Context()) })
	handle("GET /v1/vaults", 200, func(r *http.Request, c *sesamo.Client) (any, error) {
		self, err := c.Self(r.Context())
		if err != nil {
			return nil, err
		}
		return self.Vaults, nil
	})
	handle("GET /v1/items", 200, func(r *http.Request, c *sesamo.Client) (any, error) {
		items, err := c.Search(r.Context(), r.URL.Query().Get("vault"), r.URL.Query().Get("search"))
		if err != nil {
			return nil, err
		}
		out := make([]sesamo.Summary, len(items))
		for i, it := range items {
			out[i] = it.Summary()
		}
		return out, nil
	})
	handle("GET /v1/items/{item}", 200, func(r *http.Request, c *sesamo.Client) (any, error) {
		it, err := itemOf(r, c)
		if err != nil {
			return nil, err
		}
		return it.Detail(), nil
	})
	handle("GET /v1/items/{item}/otp", 200, func(r *http.Request, c *sesamo.Client) (any, error) {
		it, err := itemOf(r, c)
		if err != nil {
			return nil, err
		}
		code, remaining, err := it.OTP(time.Now())
		return OTP{Code: code, Remaining: remaining}, err
	})
	handle("GET /v1/resolve", 200, func(r *http.Request, c *sesamo.Client) (any, error) {
		value, err := c.Resolve(r.Context(), r.URL.Query().Get("ref"))
		text, encoding := sesamo.Printable(value)
		out := map[string]string{"value": text}
		if encoding != "" {
			out["encoding"] = encoding
		}
		return out, err
	})
	handle("POST /v1/vaults/{vault}/items", 201, func(r *http.Request, c *sesamo.Client) (any, error) {
		change, err := readChange(r)
		if err != nil {
			return nil, err
		}
		it, err := c.Create(r.Context(), r.PathValue("vault"), change)
		if err != nil {
			return nil, err
		}
		return it.Detail(), nil
	})
	handle("PATCH /v1/items/{item}", 200, func(r *http.Request, c *sesamo.Client) (any, error) {
		change, err := readChange(r)
		if err != nil {
			return nil, err
		}
		it, err := itemOf(r, c)
		if err != nil {
			return nil, err
		}
		if it, err = c.Update(r.Context(), it, change); err != nil {
			return nil, err
		}
		return it.Detail(), nil
	})
	handle("DELETE /v1/items/{item}", 204, func(r *http.Request, c *sesamo.Client) (any, error) {
		it, err := itemOf(r, c)
		if err != nil {
			return nil, err
		}
		return nil, c.Delete(r.Context(), it)
	})
	api.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		writeErrorCode(w, http.StatusNotFound, "NOT_FOUND", "no such endpoint, see /openapi.json")
	})
	api.Handle("/mcp", mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		client := r.Context().Value(clientCtxKey{}).(*sesamo.Client)
		self, err := client.Self(r.Context()) // loaded by the auth step
		if err != nil {
			return nil
		}
		return NewMCPServer(client, self.CanWrite(), o.Version)
	}, &mcp.StreamableHTTPOptions{
		Stateless:    true,
		JSONResponse: true,
		// Hosted, the Host header is the public domain even when a proxy
		// connects over loopback.
		DisableLocalhostProtection: o.Server != nil,
	}))

	spec := openAPI
	if o.PublicURL != "" {
		spec = bytes.Replace(openAPI, []byte(localURL), []byte(strings.TrimRight(o.PublicURL, "/")), 1)
	}
	root := http.NewServeMux()
	root.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "version": o.Version})
	})
	root.HandleFunc("GET /openapi.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write(spec) //nolint:errcheck
	})
	root.Handle("/", authenticate(o, api))
	return root
}

// authenticate checks the key against the server on every request, so revoking
// a key takes effect at once.
func authenticate(o Options, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secret, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeErrorCode(w, http.StatusUnauthorized, "UNAUTHORIZED", "send your integration key: Authorization: Bearer ssk_...")
			return
		}
		client, err := newClient(o, r, secret)
		if errors.Is(err, sesamo.ErrInvalidKey) {
			writeErrorCode(w, http.StatusUnauthorized, "UNAUTHORIZED", err.Error())
			return
		}
		if err == nil {
			_, err = client.Self(r.Context())
		}
		if err != nil {
			writeError(w, err)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), clientCtxKey{}, client)))
	})
}

func newClient(o Options, r *http.Request, secret string) (*sesamo.Client, error) {
	if o.Server == nil {
		return sesamo.New(o.Upstream, secret)
	}
	return sesamo.NewWithTransport(inProcessURL, secret, inProcess{server: o.Server, caller: r})
}

func itemOf(r *http.Request, c *sesamo.Client) (*sesamo.Item, error) {
	return c.Item(r.Context(), r.URL.Query().Get("vault"), r.PathValue("item"))
}

func readChange(r *http.Request) (sesamo.Change, error) {
	var ch sesamo.Change
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ch); err != nil {
		return ch, fmt.Errorf("%w: %v", sesamo.ErrInvalid, err)
	}
	return ch, nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Cache-Control", "no-store")
	if status == http.StatusNoContent {
		w.WriteHeader(status)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.Encode(v) //nolint:errcheck — the client went away
}

func writeErrorCode(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{"error": map[string]string{"code": code, "message": msg}})
}

func writeError(w http.ResponseWriter, err error) {
	var api *sesamo.APIError
	switch {
	case errors.As(err, &api) && api.Status < 500:
		writeErrorCode(w, api.Status, api.Code, api.Message)
	case errors.As(err, &api):
		writeErrorCode(w, http.StatusBadGateway, api.Code, api.Message)
	case errors.Is(err, sesamo.ErrNotFound):
		writeErrorCode(w, http.StatusNotFound, "NOT_FOUND", err.Error())
	case errors.Is(err, sesamo.ErrAmbiguous):
		writeErrorCode(w, http.StatusConflict, "AMBIGUOUS", err.Error())
	case errors.Is(err, sesamo.ErrInvalid):
		writeErrorCode(w, http.StatusBadRequest, "VALIDATION_ERROR", err.Error())
	default:
		log.Printf("request failed: %v", err)
		writeErrorCode(w, http.StatusBadGateway, "UPSTREAM_ERROR", "could not complete the request against the Sésamo server")
	}
}

package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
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
	defaultListen = "127.0.0.1:7373"
	maxBody       = 1 << 20
)

type otpResponse struct {
	Code      string `json:"code"`
	Remaining int    `json:"remaining"`
}

type clientCtxKey struct{}

func cmdServe(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	listen, upstream := fs.String("listen", defaultListen, ""), fs.String("url", "", "")
	if _, err := parse(fs, args, 0, 0); err != nil {
		return err
	}
	if *upstream == "" {
		cfg, err := loadConfig()
		if err != nil {
			return err
		}
		*upstream = cfg.URL
	}

	srv := &http.Server{
		Addr:              *listen,
		Handler:           newGateway(*upstream),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	go func() {
		<-ctx.Done()
		stopCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		srv.Shutdown(stopCtx) //nolint:errcheck — exiting anyway
	}()
	log.Printf("sesamo %s: REST on http://%s/v1, MCP on http://%s/mcp, vaults from %s", version, *listen, *listen, *upstream)
	log.Print("callers authenticate with their own integration key: Authorization: Bearer ssk_...")
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// newGateway serves decrypted vaults to local integrations. It holds no
// credentials: each request carries an integration key and sees exactly the
// vaults of that key, so one gateway can serve many integrations.
func newGateway(upstream string) http.Handler {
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
		return otpResponse{Code: code, Remaining: remaining}, err
	})
	handle("GET /v1/resolve", 200, func(r *http.Request, c *sesamo.Client) (any, error) {
		value, err := c.Resolve(r.Context(), r.URL.Query().Get("ref"))
		return map[string]string{"value": value}, err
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
		return newMCPServer(client, self.CanWrite())
	}, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true}))

	root := http.NewServeMux()
	root.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "version": version})
	})
	root.HandleFunc("GET /openapi.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write(openAPI) //nolint:errcheck
	})
	root.Handle("/", authenticate(upstream, api))
	return root
}

// authenticate checks the key against the server on every request, so revoking
// a key takes effect at once.
func authenticate(upstream string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secret, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeErrorCode(w, http.StatusUnauthorized, "UNAUTHORIZED", "send your integration key: Authorization: Bearer ssk_...")
			return
		}
		client, err := sesamo.New(upstream, secret)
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

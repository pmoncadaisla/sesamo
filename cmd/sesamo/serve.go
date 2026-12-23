package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net/http"
	"time"

	"github.com/masorange/maspassword/internal/gateway"
)

const defaultListen = "127.0.0.1:7373"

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
		Handler:           gateway.New(gateway.Options{Upstream: *upstream, Version: version}),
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

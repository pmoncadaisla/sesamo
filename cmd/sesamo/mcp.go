package main

import (
	"context"
	"flag"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/masorange/maspassword/internal/gateway"
)

func cmdMCP(ctx context.Context, args []string) error {
	if _, err := parse(flag.NewFlagSet("mcp", flag.ContinueOnError), args, 0, 0); err != nil {
		return err
	}
	client, err := newClient()
	if err != nil {
		return err
	}
	self, err := client.Self(ctx)
	if err != nil {
		return err
	}
	return gateway.NewMCPServer(client, self.CanWrite(), version).Run(ctx, &mcp.StdioTransport{})
}

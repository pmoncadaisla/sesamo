// Command sesamo gives scripts, services and AI agents access to the vaults of
// an integration key: as a CLI, as a REST gateway and as an MCP server. It
// decrypts locally; the Sésamo server only ever sees ciphertext.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"golang.org/x/term"

	"github.com/masorange/maspassword/internal/gateway"
	"github.com/masorange/maspassword/pkg/sesamo"
)

// version is stamped at build time via -ldflags "-X main.version=...".
var version = "dev"

const usage = `sesamo: read and write Sésamo vaults with an integration key.

Create the key in Sésamo (API keys), choosing which vaults it can open.

Setup
  sesamo login [--url URL]           save an integration key (asked for, or on stdin)
  sesamo logout                      forget it
  sesamo whoami                      show the key in use and its vaults

Read
  sesamo vaults
  sesamo items [--vault V] [--search TEXT]
  sesamo get ITEM [--vault V] [--reveal]
  sesamo read sesamo://VAULT/ITEM/FIELD
  sesamo otp ITEM [--vault V]
  sesamo run [--env-file FILE] -- COMMAND [ARGS]
                                     run COMMAND with every sesamo:// reference in
                                     its environment replaced by the secret

Write (keys with write access)
  sesamo create --vault V --title T [--type login|card|identity|note|api_token|...]
                [--generate] [FIELD=VALUE ...]
  sesamo edit ITEM [--vault V] [--title T] [--generate] [FIELD=VALUE ...]
  sesamo delete ITEM [--vault V] --yes
                                     FIELD=- reads the value from stdin, which keeps
                                     it out of the process list and shell history

Integrations
  sesamo serve [--listen ADDR]       REST API and MCP over HTTP (127.0.0.1:7373)
  sesamo mcp                         MCP server on stdio

VAULT and ITEM are names or ids. Add --json for machine-readable output.
Environment: SESAMO_KEY and SESAMO_URL override the saved login.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() > 0 {
			os.Exit(exit.ExitCode())
		}
		fmt.Fprintln(os.Stderr, "sesamo:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return errors.New("missing command")
	}
	cmd, args := args[0], args[1:]
	commands := map[string]func(context.Context, []string) error{
		"login": cmdLogin, "logout": cmdLogout, "whoami": cmdWhoami,
		"vaults": cmdVaults, "items": cmdItems, "get": cmdGet, "read": cmdRead, "otp": cmdOTP, "run": cmdRun,
		"create": cmdCreate, "edit": cmdEdit, "delete": cmdDelete,
		"serve": cmdServe, "mcp": cmdMCP,
	}
	switch cmd {
	case "help", "-h", "--help":
		fmt.Print(usage)
		return nil
	case "version", "--version":
		fmt.Println(version)
		return nil
	}
	f, ok := commands[cmd]
	if !ok {
		return fmt.Errorf("unknown command %q, see `sesamo help`", cmd)
	}
	err := f(ctx, args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Print(usage)
		return nil
	}
	return err
}

// parse accepts flags before and after the positional arguments.
func parse(fs *flag.FlagSet, args []string, minArgs, maxArgs int) ([]string, error) {
	fs.SetOutput(io.Discard)
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if len(pos) < minArgs || (maxArgs >= 0 && len(pos) > maxArgs) {
		return nil, fmt.Errorf("wrong number of arguments for %s, see `sesamo help`", fs.Name())
	}
	return pos, nil
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

// clean keeps control characters in stored text from driving the terminal.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if (r < 0x20 && r != '\n' && r != '\t') || (r >= 0x7f && r < 0xa0) {
			return '\uFFFD'
		}
		return r
	}, s)
}

func table(header string, rows [][]string) {
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, header)
	for _, r := range rows {
		for i := range r {
			r[i] = strings.NewReplacer("\n", " ", "\t", " ").Replace(clean(r[i]))
		}
		fmt.Fprintln(w, strings.Join(r, "\t"))
	}
	w.Flush()
}

// --- Setup ---

func cmdLogin(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	url := fs.String("url", "", "")
	if _, err := parse(fs, args, 0, 0); err != nil {
		return err
	}
	if *url == "" {
		*url = os.Getenv(envURL)
	}
	if *url == "" {
		*url = sesamo.DefaultURL
	}
	secret, err := readSecret("Integration key (ssk_...): ")
	if err != nil {
		return err
	}
	client, err := sesamo.New(*url, secret)
	if err != nil {
		return err
	}
	self, err := client.Self(ctx)
	if err != nil {
		return err
	}
	path, err := saveConfig(config{URL: *url, Key: secret})
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Logged in as %q (%s, %d vaults). Key saved in %s, readable only by you.\n",
		clean(self.Name), self.Access, len(self.Vaults), path)
	return nil
}

func readSecret(prompt string) (string, error) {
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		fmt.Fprint(os.Stderr, prompt)
		b, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		return strings.TrimSpace(string(b)), err
	}
	b, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
	return strings.TrimSpace(string(b)), err
}

func cmdLogout(_ context.Context, args []string) error {
	if _, err := parse(flag.NewFlagSet("logout", flag.ContinueOnError), args, 0, 0); err != nil {
		return err
	}
	path, err := configPath()
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	fmt.Fprintln(os.Stderr, "Forgotten on this machine. Revoke the key in Sésamo if it is no longer needed.")
	return nil
}

func cmdWhoami(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("whoami", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "")
	if _, err := parse(fs, args, 0, 0); err != nil {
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
	if *asJSON {
		return printJSON(self)
	}
	expires := "never"
	if self.ExpiresAt != nil {
		expires = self.ExpiresAt.Local().Format("2006-01-02 15:04")
	}
	names := make([]string, len(self.Vaults))
	for i, v := range self.Vaults {
		names[i] = clean(v.Name)
	}
	fmt.Printf("Key      %s (%s)\nAccess   %s\nExpires  %s\nVaults   %s\n",
		clean(self.Name), self.ID, self.Access, expires, strings.Join(names, ", "))
	return nil
}

// --- Read ---

func cmdVaults(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("vaults", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "")
	if _, err := parse(fs, args, 0, 0); err != nil {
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
	if *asJSON {
		return printJSON(self.Vaults)
	}
	var rows [][]string
	for _, v := range self.Vaults {
		rows = append(rows, []string{v.ID, v.Name})
	}
	table("ID\tNAME", rows)
	return nil
}

func cmdItems(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("items", flag.ContinueOnError)
	vault, search, asJSON := fs.String("vault", "", ""), fs.String("search", "", ""), fs.Bool("json", false, "")
	if _, err := parse(fs, args, 0, 0); err != nil {
		return err
	}
	client, err := newClient()
	if err != nil {
		return err
	}
	items, err := client.Search(ctx, *vault, *search)
	if err != nil {
		return err
	}
	if *asJSON {
		out := make([]sesamo.Summary, len(items))
		for i, it := range items {
			out[i] = it.Summary()
		}
		return printJSON(out)
	}
	var rows [][]string
	for _, it := range items {
		s := it.Summary()
		rows = append(rows, []string{s.ID, s.Vault, s.Type, s.Title, s.Username, s.URL})
	}
	table("ID\tVAULT\tTYPE\tTITLE\tUSERNAME\tURL", rows)
	return nil
}

func cmdGet(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("get", flag.ContinueOnError)
	vault, reveal, asJSON := fs.String("vault", "", ""), fs.Bool("reveal", false, ""), fs.Bool("json", false, "")
	pos, err := parse(fs, args, 1, 1)
	if err != nil {
		return err
	}
	client, err := newClient()
	if err != nil {
		return err
	}
	it, err := client.Item(ctx, *vault, pos[0])
	if err != nil {
		return err
	}
	if *asJSON && *reveal {
		return printJSON(it.Detail())
	}
	outline := it.Outline()
	if *asJSON {
		return printJSON(outline)
	}
	rows := [][]string{{"id", it.ID}, {"vault", it.VaultName}, {"type", it.Type()}, {"title", it.Title()}}
	names := make([]string, 0, len(outline.Fields))
	for name := range outline.Fields {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		rows = append(rows, []string{name, outline.Fields[name]})
	}
	for _, name := range outline.SecretFields {
		value := "••••••  (--reveal, or sesamo read)"
		if *reveal {
			if value, err = it.Field(name); err != nil {
				value = "(" + err.Error() + ")"
			}
		}
		rows = append(rows, []string{name, value})
	}
	table("FIELD\tVALUE", rows)
	return nil
}

// printValue writes a secret as is; the newline is only for people.
func printValue(v string) {
	if term.IsTerminal(int(os.Stdout.Fd())) {
		fmt.Println(clean(v))
		return
	}
	fmt.Print(v)
}

func cmdRead(ctx context.Context, args []string) error {
	pos, err := parse(flag.NewFlagSet("read", flag.ContinueOnError), args, 1, 1)
	if err != nil {
		return err
	}
	client, err := newClient()
	if err != nil {
		return err
	}
	value, err := client.Resolve(ctx, pos[0])
	if err != nil {
		return err
	}
	printValue(value)
	return nil
}

func cmdOTP(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("otp", flag.ContinueOnError)
	vault, asJSON := fs.String("vault", "", ""), fs.Bool("json", false, "")
	pos, err := parse(fs, args, 1, 1)
	if err != nil {
		return err
	}
	client, err := newClient()
	if err != nil {
		return err
	}
	it, err := client.Item(ctx, *vault, pos[0])
	if err != nil {
		return err
	}
	code, remaining, err := it.OTP(time.Now())
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSON(gateway.OTP{Code: code, Remaining: remaining})
	}
	printValue(code)
	return nil
}

func cmdRun(ctx context.Context, args []string) error {
	split := slices.Index(args, "--")
	if split < 0 || split == len(args)-1 {
		return errors.New("usage: sesamo run [--env-file FILE] -- COMMAND [ARGS]")
	}
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	envFile := fs.String("env-file", "", "")
	if _, err := parse(fs, args[:split], 0, 0); err != nil {
		return err
	}
	command := args[split+1:]

	env := os.Environ()
	if *envFile != "" {
		extra, err := readEnvFile(*envFile)
		if err != nil {
			return err
		}
		env = append(env, extra...)
	}
	client, err := newClient()
	if err != nil {
		return err
	}
	env, err = resolveEnv(ctx, client, env)
	if err != nil {
		return err
	}

	path, err := exec.LookPath(command[0])
	if err != nil {
		return err
	}
	c := exec.CommandContext(ctx, path, command[1:]...)
	c.Env, c.Stdin, c.Stdout, c.Stderr = env, os.Stdin, os.Stdout, os.Stderr
	c.Cancel = func() error { return c.Process.Signal(syscall.SIGTERM) }
	c.WaitDelay = 10 * time.Second
	return c.Run()
}

// resolveEnv replaces sesamo:// values and drops the integration key, so the
// child gets the secrets it was given and not the means to read the rest.
func resolveEnv(ctx context.Context, client *sesamo.Client, env []string) ([]string, error) {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		name, value, _ := strings.Cut(kv, "=")
		if name == envKey {
			continue
		}
		if strings.HasPrefix(value, sesamo.RefPrefix) {
			secret, err := client.Resolve(ctx, value)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
			kv = name + "=" + secret
		}
		out = append(out, kv)
	}
	return out, nil
}

func readEnvFile(path string) ([]string, error) {
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	var out []string
	for i, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, value, ok := strings.Cut(strings.TrimPrefix(line, "export "), "=")
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		if !ok || name == "" {
			return nil, fmt.Errorf("%s:%d: expected NAME=VALUE", path, i+1)
		}
		if n := len(value); n >= 2 && (value[0] == '"' || value[0] == '\'') && value[n-1] == value[0] {
			value = value[1 : n-1]
		}
		out = append(out, name+"="+value)
	}
	return out, nil
}

// --- Write ---

// parseFields turns FIELD=VALUE arguments into a map; FIELD=- reads stdin.
func parseFields(args []string) (map[string]string, error) {
	fields := map[string]string{}
	usedStdin := false
	for _, a := range args {
		name, value, ok := strings.Cut(a, "=")
		if !ok || name == "" {
			return nil, fmt.Errorf("expected FIELD=VALUE, got %q", a)
		}
		if value == "-" {
			if usedStdin {
				return nil, errors.New("only one field can be read from stdin")
			}
			usedStdin = true
			v, err := readSecret(name + ": ")
			if err != nil {
				return nil, err
			}
			value = v
		}
		fields[name] = value
	}
	return fields, nil
}

func cmdCreate(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("create", flag.ContinueOnError)
	vault, title, typ := fs.String("vault", "", ""), fs.String("title", "", ""), fs.String("type", "login", "")
	generate, asJSON := fs.Bool("generate", false, ""), fs.Bool("json", false, "")
	pos, err := parse(fs, args, 0, -1)
	if err != nil {
		return err
	}
	if *vault == "" || *title == "" {
		return errors.New("create needs --vault and --title")
	}
	fields, err := parseFields(pos)
	if err != nil {
		return err
	}
	client, err := newClient()
	if err != nil {
		return err
	}
	it, err := client.Create(ctx, *vault, sesamo.Change{Type: *typ, Title: title, Fields: fields, GeneratePassword: *generate})
	if err != nil {
		return err
	}
	return printSaved("Created", it, *asJSON)
}

func cmdEdit(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("edit", flag.ContinueOnError)
	vault, title := fs.String("vault", "", ""), fs.String("title", "", "")
	generate, asJSON := fs.Bool("generate", false, ""), fs.Bool("json", false, "")
	pos, err := parse(fs, args, 1, -1)
	if err != nil {
		return err
	}
	fields, err := parseFields(pos[1:])
	if err != nil {
		return err
	}
	change := sesamo.Change{Fields: fields, GeneratePassword: *generate}
	if *title != "" {
		change.Title = title
	}
	if change.Title == nil && len(fields) == 0 && !*generate {
		return errors.New("nothing to change: give --title, --generate or FIELD=VALUE")
	}
	client, err := newClient()
	if err != nil {
		return err
	}
	it, err := client.Item(ctx, *vault, pos[0])
	if err != nil {
		return err
	}
	if it, err = client.Update(ctx, it, change); err != nil {
		return err
	}
	return printSaved("Updated", it, *asJSON)
}

func printSaved(verb string, it *sesamo.Item, asJSON bool) error {
	if asJSON {
		return printJSON(it.Outline())
	}
	fmt.Printf("%s %s (%s) in %s\n", verb, clean(it.Title()), it.ID, clean(it.VaultName))
	return nil
}

func cmdDelete(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("delete", flag.ContinueOnError)
	vault, yes := fs.String("vault", "", ""), fs.Bool("yes", false, "")
	pos, err := parse(fs, args, 1, 1)
	if err != nil {
		return err
	}
	client, err := newClient()
	if err != nil {
		return err
	}
	it, err := client.Item(ctx, *vault, pos[0])
	if err != nil {
		return err
	}
	if !*yes {
		return fmt.Errorf("this deletes %q (%s) from %s with its history, for good: add --yes", clean(it.Title()), it.ID, clean(it.VaultName))
	}
	if err := client.Delete(ctx, it); err != nil {
		return err
	}
	fmt.Printf("Deleted %s (%s)\n", clean(it.Title()), it.ID)
	return nil
}

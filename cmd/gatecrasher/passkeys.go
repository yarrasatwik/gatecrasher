package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/yarrasatwik/gatecrasher/internal/passkey"
)

// cmdPasskeys is `gatecrasher passkeys list`. It is read-only: passkeys are
// registered and removed only in the web UI, where the person's device asks
// for a PIN or fingerprint.
func cmdPasskeys(_ context.Context, args []string) error {
	if len(args) == 0 || args[0] != "list" {
		return errors.New("usage: gatecrasher passkeys list   (register or remove passkeys in gatecrasher serve, at /passkeys)")
	}
	fs, c := newFlags("passkeys list")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	a, err := load(c)
	if err != nil {
		return err
	}
	list, err := passkey.List(a.Cfg.StateDir)
	if err != nil {
		return err
	}
	if c.json {
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"count": len(list), "passkeys": list})
	}
	if len(list) == 0 {
		fmt.Println("  no passkeys registered; Production approvals use the typed confirmation")
		fmt.Println(dim("  register one in gatecrasher serve, at /passkeys"))
		return nil
	}
	for _, p := range list {
		fmt.Printf("  %s  %s  registered %s  sign count %d\n", bold(safe(p.Label)), dim(p.IDPrefix),
			p.CreatedAt.Local().Format("2006-01-02 15:04"), p.SignCount)
	}
	fmt.Println(dim("  Production plans need one of these in the web UI; the terminal refuses them"))
	return nil
}

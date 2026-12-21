//go:build !linux

package main

// Priv execution needs Linux fd exec semantics.
// Refuse cleanly on other systems. The kubectl and
// ssh subcommands do not use this path.

import (
	"errors"
	"os"
)

func runPriv(cfg *config, c *client, argv []string) error {
	return errors.New("priv is supported on Linux only")
}

func openExeForExec(path string) (*os.File, string, error) {
	return nil, "", errors.New("priv is supported on Linux only")
}

func verifyExeUnchanged(path, wantHash string) error {
	return errors.New("priv is supported on Linux only")
}

package main

import (
	"fmt"
	"os"

	"github.com/rayz2099/kite/internal/cli"
)

var cliVersion = "0.0.11-alpha.1"

func main() {
	if err := cli.Execute(os.Args[1:], cli.Options{Version: cliVersion}); err != nil {
		fmt.Fprintf(os.Stderr, "kite-cli: %v\n", err)
		os.Exit(1)
	}
}

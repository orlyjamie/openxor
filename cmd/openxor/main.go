// Command openxor is a placeholder until the real tool is written.
// It exists so the build and test pipeline can be proven on every
// supported platform before any real openxor code lands.
package main

import (
	"flag"
	"fmt"
	"os"
	"runtime"
)

// version is set at release time with -ldflags "-X main.version=...".
var version = "0.0.0-dev"

func main() {
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("openxor %s (%s/%s)\n", version, runtime.GOOS, runtime.GOARCH)
		return
	}

	fmt.Fprintln(os.Stderr, "openxor: not implemented yet (placeholder build)")
	os.Exit(2)
}

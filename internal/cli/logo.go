// SPDX-License-Identifier: Apache-2.0

package cli

import (
	_ "embed"
	"fmt"
	"io"
	"os"
	"runtime"

	"golang.org/x/term"
)

// logo is the openxor logo drawn in block characters, 56 columns by 6 lines.
//
//go:embed logo.txt
var logo string

func versionLine() string {
	return fmt.Sprintf("openxor %s (%s/%s)", Version, runtime.GOOS, runtime.GOARCH)
}

// printVersion prints the version line, under the logo on a terminal that can
// show it.
func printVersion(stdout io.Writer) {
	if showLogo(stdout) {
		fmt.Fprint(stdout, logo)
		fmt.Fprintln(stdout)
	}
	fmt.Fprintln(stdout, versionLine())
}

// banner starts the menu screen: the logo on a terminal that can show it,
// otherwise the version line.
func banner(stdout io.Writer) {
	if showLogo(stdout) {
		fmt.Fprint(stdout, logo)
		fmt.Fprintln(stdout)
		return
	}
	fmt.Fprintln(stdout, versionLine())
}

// showLogo reports whether to draw the logo on stdout.
func showLogo(stdout io.Writer) bool {
	f, ok := stdout.(*os.File)
	if !ok {
		return false
	}
	return logoAllowed(term.IsTerminal(int(f.Fd())), os.Getenv("NO_COLOR"), os.Getenv("TERM"), func() bool { return modernConsole(f) })
}

// logoAllowed decides whether to draw the logo. It needs a terminal, so the
// logo never ends up in a file or in another program's input; NO_COLOR unset
// or empty, since setting it asks for plain output (https://no-color.org);
// TERM other than "dumb", which names a terminal that can't draw it; and a
// console that understands today's terminal output, which modern checks.
func logoAllowed(isTerminal bool, noColor, termName string, modern func() bool) bool {
	return isTerminal && noColor == "" && termName != "dumb" && modern()
}

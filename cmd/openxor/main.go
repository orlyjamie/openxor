// SPDX-License-Identifier: Apache-2.0

// Command openxor exchanges one-time-pad messages and files, and scrambles
// files into shards, without relying on any problem being hard to solve.
// See https://openxor.com.
package main

import (
	"os"

	"openxor.com/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

//go:build !windows

package main

import (
	"fmt"
	"os"
)

func isWindowsService() bool       { return false }
func runAsService(home string) int { return 1 }
func restrictHomeACL(home string)  { os.Chmod(home, 0o700) }
func cmdService(args []string) int {
	fmt.Fprintln(os.Stderr, errNotWindows)
	return 1
}

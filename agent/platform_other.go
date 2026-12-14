//go:build !windows

package main

import "os/exec"

// hideWindow is a no-op on non-Windows platforms (no console window to hide).
func hideWindow(cmd *exec.Cmd) {}

// hideConsoleWindow is a no-op on non-Windows platforms.
func hideConsoleWindow() {}

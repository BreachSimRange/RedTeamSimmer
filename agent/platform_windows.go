//go:build windows

package main

import (
	"os/exec"
	"syscall"
)

// hideWindow hides the console window of a spawned process on Windows.
func hideWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
}

// hideConsoleWindow hides the agent's OWN console window so it keeps running
// in the background after printing its startup banner. No-op if the process
// has no console (e.g. started via a service or scheduled task).
func hideConsoleWindow() {
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	user32 := syscall.NewLazyDLL("user32.dll")
	getConsoleWindow := kernel32.NewProc("GetConsoleWindow")
	showWindow := user32.NewProc("ShowWindow")

	const swHide = 0
	hwnd, _, _ := getConsoleWindow.Call()
	if hwnd != 0 {
		showWindow.Call(hwnd, uintptr(swHide))
	}
}

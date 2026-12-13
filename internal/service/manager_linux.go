//go:build linux

package service

import (
	"fmt"
	"os/exec"
)

// Linux service bridging: systemd runs the static unit from installer/linux, so
// -svc=run is a plain foreground run and start/stop are systemctl conveniences.

func platformRunService(prg *Program) error {
	return prg.RunForeground()
}

func platformStartService() error {
	return exec.Command("systemctl", "start", serviceName).Run()
}

func platformStopService() error {
	return exec.Command("systemctl", "stop", serviceName).Run()
}

// Unreachable on linux (svcActionSupported refuses them); defined so the portable
// dispatcher compiles.
func platformInstallService(argv []string) error {
	return fmt.Errorf("service install is Windows-only")
}
func platformUninstallService() error { return fmt.Errorf("service uninstall is Windows-only") }

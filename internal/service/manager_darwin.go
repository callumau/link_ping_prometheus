//go:build darwin

package service

import (
	"fmt"
	"os/exec"
)

// macOS service bridging: launchd runs the statically delivered LaunchDaemon
// plist, so -svc=run is a plain foreground run and start/stop use launchctl.

func platformRunService(prg *Program) error {
	return prg.RunForeground()
}

const launchdLabel = "io.prometheus.link-ping-prometheus"

func platformStartService() error {
	return exec.Command("launchctl", "start", launchdLabel).Run()
}

func platformStopService() error {
	return exec.Command("launchctl", "stop", launchdLabel).Run()
}

// Unreachable on darwin (svcActionSupported refuses them); defined so the portable
// dispatcher compiles.
func platformInstallService(argv []string) error {
	return fmt.Errorf("service install is Windows-only")
}
func platformUninstallService() error { return fmt.Errorf("service uninstall is Windows-only") }

//go:build !windows && !linux && !darwin

package service

import "fmt"

// Portable fallback for OSes without service-manager integration: -svc=run stays a
// plain foreground run, everything else refuses explicitly.

func platformRunService(prg *Program) error {
	return prg.RunForeground()
}

func platformStartService() error {
	return fmt.Errorf("service start is not supported on this platform")
}

func platformStopService() error {
	return fmt.Errorf("service stop is not supported on this platform")
}

func platformInstallService(argv []string) error {
	return fmt.Errorf("service install is not supported on this platform")
}

func platformUninstallService() error {
	return fmt.Errorf("service uninstall is not supported on this platform")
}

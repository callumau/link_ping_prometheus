//go:build !windows && !linux && !darwin

package service

import "fmt"

// Portable fallback for OSes with no service manager integration here
// (the same role manager_linux.go / manager_darwin.go play, minus their
// systemctl/launchctl conveniences). -svc=run stays a plain foreground
// run so a relocated binary still starts; every action that would need a
// real service manager refuses explicitly rather than reporting success
// for something that never happened.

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

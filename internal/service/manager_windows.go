//go:build windows

package service

import (
	"fmt"
	"log/slog"
	"os"
	"time"

	"link_ping_prometheus/internal/httpserver"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"
)

// Windows service management via x/sys/windows, mirroring serviceSpec().

// eventlogSinkAdapter bridges svc/eventlog to logging.EventlogSink.
type eventlogSinkAdapter struct{ log *eventlog.Log }

// Nil-tolerant on purpose: an unregistered event-log source must not stop the
// agent from probing, and the adapter is a NON-nil interface anyway.
func (a eventlogSinkAdapter) Info(msg string) {
	if a.log != nil {
		a.log.Info(1, msg)
	}
}
func (a eventlogSinkAdapter) Error(msg string) {
	if a.log != nil {
		a.log.Error(1, msg)
	}
}

// platformRunService drives svc.Run under the SCM, else the foreground run.
func platformRunService(prg *Program) error {
	isSvc, err := svc.IsWindowsService()
	if err != nil {
		return fmt.Errorf("detect Windows service context: %w", err)
	}
	if !isSvc {
		return prg.RunForeground()
	}

	sysLog, err := eventlog.Open(serviceName)
	if err != nil {
		// Not installed through this package: no event-log source. Degrade rather
		// than refuse to probe.
		sysLog = nil
	}
	if sysLog != nil {
		prg.svc = eventlogSinkAdapter{log: sysLog}
		// svc.Run blocks for the service lifetime, which is when the handle closes.
		defer sysLog.Close()
	}
	return svc.Run(serviceName, &scmRunner{prg: prg})
}

// scmRunner implements svc.Handler: RUNNING is announced after Start, so an
// unclean exit still classifies as an SCM failure.
type scmRunner struct {
	prg *Program
}

func (w *scmRunner) Execute(_ []string, r <-chan svc.ChangeRequest, status chan<- svc.Status) (more bool, code uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	status <- svc.Status{State: svc.StartPending}
	// Genuine run failures exit non-zero from inside the goroutine, so an error
	// here only covers argument misuse.
	if err := w.prg.Start(w.prg.svc); err != nil {
		status <- svc.Status{State: svc.Stopped}
		return false, 1
	}
	status <- svc.Status{State: svc.Running, Accepts: accepted}
	for c := range r {
		switch c.Cmd {
		case svc.Interrogate:
			status <- c.CurrentStatus
		case svc.Stop, svc.Shutdown:
			status <- svc.Status{State: svc.StopPending,
				WaitHint: uint32((svcStopDeadline + httpserver.ShutdownJoinGrace).Milliseconds())}
			// Stop always returns nil, so an operator stop stays clean.
			if err := w.prg.Stop(nil); err != nil {
				status <- svc.Status{State: svc.Stopped, Win32ExitCode: 2}
				return false, 2
			}
			status <- svc.Status{State: svc.Stopped}
			return false, 0
		}
	}
	return false, 0
}

// platformInstallService registers the service plus the event-log source.
func platformInstallService(argv []string) error {
	spec := serviceSpec()
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable: %w", err)
	}
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect SCM: %w", err)
	}
	defer m.Disconnect()
	if existing, err := m.OpenService(spec.Name); err == nil {
		_ = existing.Close()
		return fmt.Errorf("service %q already exists; run -svc=uninstall or an in-place upgrade first", spec.Name)
	}
	// Pass argv variadic: mgr.CreateService escapes each argument itself. A
	// pre-formed "exe + args" string would be whole-string-quoted and SCM Start
	// would fail with ERROR_FILE_NOT_FOUND.
	s, err := m.CreateService(spec.Name, exe, mgr.Config{
		DisplayName:      spec.DisplayName,
		Description:      spec.Description,
		StartType:        mgr.StartAutomatic,
		Dependencies:     spec.Dependencies,
		DelayedAutoStart: spec.DelayedAutoStart,
		SidType:          windows.SERVICE_SID_TYPE_UNRESTRICTED,
	}, argv...)
	if err != nil {
		return fmt.Errorf("create service: %w", err)
	}
	defer s.Close()
	if err := s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: spec.RecoveryDelay},
	}, spec.RecoveryResetPeriod); err != nil {
		_ = s.Delete()
		return fmt.Errorf("set recovery actions: %w", err)
	}
	if err := eventlog.InstallAsEventCreate(spec.Name, eventlog.Error|eventlog.Info|eventlog.Warning); err != nil {
		_ = s.Delete()
		return fmt.Errorf("register event-log source: %w", err)
	}
	return nil
}

// withService connects to the SCM, opens the named service, and calls fn.
func withService(name string, fn func(*mgr.Service) error) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		return err
	}
	defer s.Close()
	return fn(s)
}

// platformUninstallService deletes the service and removes the event-log source.
func platformUninstallService() error {
	spec := serviceSpec()
	if err := withService(spec.Name, func(s *mgr.Service) error {
		status, err := s.Query()
		if err != nil {
			return fmt.Errorf("query service status: %w", err)
		}
		if status.State != svc.Stopped {
			if status.State != svc.StopPending {
				status, err = s.Control(svc.Stop)
				if err != nil {
					return fmt.Errorf("send stop control: %w", err)
				}
			}
			deadline := time.Now().Add(svcStopDeadline)
			for status.State != svc.Stopped {
				if time.Now().After(deadline) {
					return fmt.Errorf("service did not reach STOPPED within %v (STOP_PENDING may be stuck)", svcStopDeadline)
				}
				time.Sleep(500 * time.Millisecond)
				status, err = s.Query()
				if err != nil {
					return fmt.Errorf("poll service status: %w", err)
				}
			}
		}
		return s.Delete()
	}); err != nil {
		return fmt.Errorf("service %q uninstall: %w", spec.Name, err)
	}
	// eventlog.Remove is the counterpart of InstallAsEventCreate. Best effort: a
	// lingering event source must not fail the uninstall.
	if err := eventlog.Remove(spec.Name); err != nil {
		slog.Warn("Event-log source removal failed", "source", spec.Name, "err", err)
	}
	return nil
}

// platformStartService starts the installed service via the SCM.
func platformStartService() error {
	return withService(serviceSpec().Name, func(s *mgr.Service) error {
		return s.Start()
	})
}

// platformStopService requests stop and polls until STOPPED or the deadline.
func platformStopService() error {
	return withService(serviceSpec().Name, func(s *mgr.Service) error {
		status, err := s.Control(svc.Stop)
		if err != nil {
			return fmt.Errorf("send stop control: %w", err)
		}
		deadline := time.Now().Add(svcStopDeadline)
		for status.State != svc.Stopped {
			if time.Now().After(deadline) {
				return fmt.Errorf("service did not reach STOPPED within %v (STOP_PENDING may be stuck)", svcStopDeadline)
			}
			time.Sleep(500 * time.Millisecond)
			status, err = s.Query()
			if err != nil {
				return fmt.Errorf("poll service status: %w", err)
			}
		}
		return nil
	})
}

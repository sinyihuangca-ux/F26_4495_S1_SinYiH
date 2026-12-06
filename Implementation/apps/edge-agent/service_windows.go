//go:build windows

package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	serviceName        = "PcapAgent"
	serviceDisplayName = "PCAP Edge Agent"
	serviceDescription = "Captures this computer's network traffic in short files and uploads them for analysis."
)

func isWindowsService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

type agentService struct{ home string }

func (s *agentService) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runAgent(ctx, s.home) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done: // the agent gave up (e.g. config missing): exit so recovery restarts it
			cancel()
			if err != nil {
				log.Printf("Agent stopped: %v", err)
				return true, 1
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-done:
				case <-time.After(20 * time.Second):
				}
				return false, 0
			}
		}
	}
}

func runAsService(home string) int {
	setupLogging(home, false)
	if err := svc.Run(serviceName, &agentService{home: home}); err != nil {
		log.Printf("Service failed: %v", err)
		return 1
	}
	return 0
}

// restrictHomeACL limits the agent folder (settings, upload key, captures) to SYSTEM and Administrators.
// SIDs are used so it works on any Windows display language.
func restrictHomeACL(home string) {
	out, err := exec.Command("icacls", home, "/inheritance:r",
		"/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F").CombinedOutput()
	if err != nil {
		log.Printf("Could not restrict permissions on %s: %v %s", home, err, out)
	}
}

func cmdService(args []string) int {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: pcap-agent service install|uninstall|start|stop|status [--home DIR]")
		return exitUsage
	}
	action := args[0]
	fs := flag.NewFlagSet("service", flag.ContinueOnError)
	home := fs.String("home", "", "agent data folder")
	if err := fs.Parse(args[1:]); err != nil {
		return exitUsage
	}
	if err := serviceAction(action, agentHome(*home)); err != nil {
		fmt.Fprintf(os.Stderr, "service %s: %v\n", action, err)
		return 1
	}
	return 0
}

func serviceAction(action, home string) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("cannot open the service manager (run as Administrator): %w", err)
	}
	defer m.Disconnect()

	switch action {
	case "install":
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		if s, err := m.OpenService(serviceName); err == nil {
			s.Close()
			return fmt.Errorf("service %s already exists", serviceName)
		}
		s, err := m.CreateService(serviceName, exe, mgr.Config{
			DisplayName:      serviceDisplayName,
			Description:      serviceDescription,
			StartType:        mgr.StartAutomatic,
			DelayedAutoStart: true,
		}, "run", "--home", home)
		if err != nil {
			return err
		}
		defer s.Close()
		// Restart after a crash: 10 s, 30 s, then every 60 s; the failure count resets after a day.
		return s.SetRecoveryActions([]mgr.RecoveryAction{
			{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
			{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
			{Type: mgr.ServiceRestart, Delay: 60 * time.Second},
		}, 86400)
	case "uninstall":
		s, err := m.OpenService(serviceName)
		if err != nil {
			return nil // not installed
		}
		defer s.Close()
		stopService(s)
		return s.Delete()
	case "start":
		s, err := m.OpenService(serviceName)
		if err != nil {
			return err
		}
		defer s.Close()
		return s.Start()
	case "stop":
		s, err := m.OpenService(serviceName)
		if err != nil {
			return err
		}
		defer s.Close()
		return stopService(s)
	case "status":
		s, err := m.OpenService(serviceName)
		if err != nil {
			fmt.Println("not installed")
			return nil
		}
		defer s.Close()
		st, err := s.Query()
		if err != nil {
			return err
		}
		fmt.Println(map[svc.State]string{svc.Stopped: "stopped", svc.StartPending: "starting", svc.StopPending: "stopping",
			svc.Running: "running"}[st.State])
		return nil
	}
	return fmt.Errorf("unknown action %q", action)
}

func stopService(s *mgr.Service) error {
	st, err := s.Control(svc.Stop)
	if err != nil {
		return nil // already stopped
	}
	deadline := time.Now().Add(30 * time.Second)
	for st.State != svc.Stopped && time.Now().Before(deadline) {
		time.Sleep(300 * time.Millisecond)
		if st, err = s.Query(); err != nil {
			return err
		}
	}
	return nil
}

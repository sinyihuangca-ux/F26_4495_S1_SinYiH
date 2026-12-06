// pcap-agent: edge capture agent. Captures this computer's network traffic into short pcap files
// and uploads them to the pipeline's ingest-api, which hands them to pcap-watcher.
//
//	pcap-agent configure --server http://192.168.1.50:8080 --user-id oke123 --computer-id laptop_12
//	pcap-agent run                 capture + upload in the foreground (Ctrl+C to stop)
//	pcap-agent check               show configuration, interface and server status
//	pcap-agent list-interfaces
//	pcap-agent service install|uninstall|start|stop|status     (Windows)
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

const version = "1.1.0"

// Exit codes of `configure`, read by the installer.
const (
	exitOK         = 0
	exitUsage      = 2 // missing or invalid server address / IDs
	exitRejected   = 3 // server answered but refused (wrong key, invalid IDs, not our API)
	exitNetwork    = 4 // server unreachable
	exitLocalError = 5 // could not save the configuration
)

func usage() {
	fmt.Fprint(os.Stderr, `pcap-agent `+version+` - captures network traffic and uploads it for analysis

Usage:
  pcap-agent configure --server URL --user-id ID --computer-id ID [--upload-key KEY]
                       [--interface auto] [--skip-check] [--result-file FILE]
  pcap-agent run
  pcap-agent check
  pcap-agent list-interfaces
  pcap-agent service install|uninstall|start|stop|status     (Windows)
  pcap-agent version

Every command accepts --home DIR (default: %ProgramData%\PcapAgent on Windows,
/var/lib/pcap-agent elsewhere).
`)
}

func main() {
	if len(os.Args) < 2 {
		if isWindowsService() { // started by the Service Control Manager without arguments
			os.Exit(cmdRun(nil))
		}
		usage()
		os.Exit(exitUsage)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var code int
	switch cmd {
	case "configure":
		code = cmdConfigure(args)
	case "run":
		code = cmdRun(args)
	case "check":
		code = cmdCheck(args)
	case "list-interfaces":
		if err := listInterfaces(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			code = 1
		}
	case "service":
		code = cmdService(args)
	case "version", "--version", "-v":
		fmt.Println("pcap-agent", version, runtime.GOOS+"/"+runtime.GOARCH)
	case "help", "-h", "--help":
		usage()
	default:
		usage()
		code = exitUsage
	}
	os.Exit(code)
}

// ---------------------------------------------------------------- server check

// serverCheck asks the server whether it accepts this configuration (address, upload key, IDs).
// It returns an exit code (exitOK, exitRejected or exitNetwork) and a message for the user.
func serverCheck(cfg Config) (int, string) {
	endpoint := strings.TrimRight(cfg.ServerURL, "/") + "/api/v1/check/" +
		url.PathEscape(cfg.UserID) + "/" + url.PathEscape(cfg.ComputerID)
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return exitUsage, err.Error()
	}
	if cfg.UploadKey != "" {
		req.Header.Set("X-Upload-Key", cfg.UploadKey)
	}
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return exitNetwork, fmt.Sprintf("Could not reach the server at %s. Check the address and your internet connection. (%v)", cfg.ServerURL, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	var e struct {
		Detail string `json:"detail"`
	}
	json.Unmarshal(raw, &e)
	switch {
	case resp.StatusCode == http.StatusOK:
		return exitOK, "The server accepted this computer."
	case resp.StatusCode == http.StatusUnauthorized:
		return exitRejected, "The server refused the upload key. Use the installer from the project website, or ask the administrator for the current key."
	case resp.StatusCode == http.StatusNotFound:
		return exitRejected, "There is no upload service at this address. Check the server address."
	case e.Detail != "":
		return exitRejected, "The server did not accept these settings: " + e.Detail + "."
	default:
		return exitRejected, fmt.Sprintf("The server answered with HTTP %d.", resp.StatusCode)
	}
}

// ---------------------------------------------------------------- configure

func cmdConfigure(args []string) int {
	fs := flag.NewFlagSet("configure", flag.ContinueOnError)
	home := fs.String("home", "", "agent data folder")
	server := fs.String("server", "", "server URL, e.g. http://192.168.1.50:8080")
	userID := fs.String("user-id", "", "your User ID (letters, digits, '.', '_', '-')")
	computerID := fs.String("computer-id", "", "a name for this computer (letters, digits, '.', '_', '-')")
	uploadKey := fs.String("upload-key", "", "shared upload key, if the server requires one")
	iface := fs.String("interface", "", "interface to capture on (default: keep current, or auto)")
	fs.Bool("allow-http", true, "ignored: http:// is always allowed (kept so older scripts still work)")
	skipCheck := fs.Bool("skip-check", false, "save the settings without contacting the server")
	resultFile := fs.String("result-file", "", "write a one-line result message here (used by the installer)")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	h := agentHome(*home)
	finish := func(exit int, msg string) int {
		if exit == exitOK {
			fmt.Println(msg)
		} else {
			fmt.Fprintln(os.Stderr, msg)
		}
		if *resultFile != "" {
			os.WriteFile(*resultFile, []byte(msg), 0o600)
		}
		return exit
	}

	cfg, _ := loadConfig(h) // keep earlier local settings (interval, max_files, ...) when reconfiguring
	cfg.ServerURL = strings.TrimRight(strings.TrimSpace(*server), "/")
	cfg.UserID = strings.TrimSpace(*userID)
	cfg.ComputerID = strings.TrimSpace(*computerID)
	cfg.UploadKey = strings.TrimSpace(*uploadKey)
	if *iface != "" {
		cfg.Interface = *iface
	}
	if cfg.ServerURL == "" || cfg.UserID == "" || cfg.ComputerID == "" {
		return finish(exitUsage, "The server address, User ID and Computer ID are all required.")
	}
	if err := cfg.validate(); err != nil {
		return finish(exitUsage, err.Error())
	}
	if !*skipCheck {
		if code, msg := serverCheck(cfg); code != exitOK {
			return finish(code, msg)
		}
	}
	if err := saveConfig(h, cfg); err != nil {
		return finish(exitLocalError, fmt.Sprintf("Could not save the configuration in %s: %v", h, err))
	}
	return finish(exitOK, fmt.Sprintf("Set up as user %s, computer %s.", cfg.UserID, cfg.ComputerID))
}

// ---------------------------------------------------------------- run

func cmdRun(args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	home := fs.String("home", "", "agent data folder")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	h := agentHome(*home)
	if isWindowsService() {
		return runAsService(h)
	}
	setupLogging(h, true)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := runAgent(ctx, h); err != nil {
		log.Printf("Agent stopped: %v", err)
		return 1
	}
	return 0
}

// runAgent captures and uploads until ctx is cancelled.
func runAgent(ctx context.Context, home string) error {
	cfg, err := loadConfig(home)
	if err != nil {
		return err
	}
	log.Printf("pcap-agent %s starting: user=%s computer=%s server=%s", version, cfg.UserID, cfg.ComputerID, cfg.ServerURL)
	dir := capturesDir(home)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	closed := make(chan struct{}, 1)
	c := &capturer{cfg: cfg, dir: dir, closed: closed}
	up := newUploader(cfg, dir, closed)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); c.run(ctx) }()
	go func() { defer wg.Done(); up.run(ctx) }()
	<-ctx.Done()
	wg.Wait()
	log.Printf("pcap-agent stopped")
	return nil
}

// ---------------------------------------------------------------- check

func cmdCheck(args []string) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	home := fs.String("home", "", "agent data folder")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	h := agentHome(*home)
	ok := true
	report := func(good bool, what, detail string) {
		mark := "OK  "
		if !good {
			mark, ok = "FAIL", false
		}
		fmt.Printf("[%s] %-11s %s\n", mark, what, detail)
	}

	cfg, err := loadConfig(h)
	if err != nil {
		report(false, "config", err.Error())
		return 1
	}
	report(true, "config", fmt.Sprintf("user=%s computer=%s server=%s", cfg.UserID, cfg.ComputerID, cfg.ServerURL))

	if dev, err := pickInterface(cfg.Interface); err != nil {
		report(false, "interface", err.Error())
	} else if err := probeInterface(dev); err != nil {
		report(false, "interface", err.Error())
	} else {
		report(true, "interface", describe(dev)+" (Ethernet frames, capture works)")
	}

	code, msg := serverCheck(cfg)
	report(code == exitOK, "server", msg)

	pending := len(closedFiles(capturesDir(h)))
	report(true, "queue", fmt.Sprintf("%d capture file(s) waiting to upload in %s", pending, capturesDir(h)))
	if !ok {
		return 1
	}
	return 0
}

var errNotWindows = errors.New("Windows service commands are only available on Windows; on Linux use systemd (see README)")

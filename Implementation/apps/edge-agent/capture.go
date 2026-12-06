package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/pcapgo"
)

const (
	snapLen      = 262144
	readTimeout  = 500 * time.Millisecond // lets an idle capture still rotate on time
	reopenDelay  = 30 * time.Second
	partSuffix   = ".part"
	pcapSuffix   = ".pcap"
	fileTimeZone = "UTC" // file names use UTC so daylight-saving changes never repeat a name
)

// ---------------------------------------------------------------- interfaces

// skipDescription marks adapters that are never the user's real network connection.
var skipDescription = []string{"loopback", "wan miniport", "bluetooth", "virtual", "vmware", "hyper-v",
	"virtualbox", "vethernet", "docker", "npcap loopback", "tap-windows", "wireguard", "tunnel"}

func describe(d pcap.Interface) string {
	if d.Description != "" {
		return d.Description
	}
	return d.Name
}

func ipv4s(d pcap.Interface) []net.IP {
	var out []net.IP
	for _, a := range d.Addresses {
		if ip4 := a.IP.To4(); ip4 != nil {
			out = append(out, ip4)
		}
	}
	return out
}

// defaultRouteIP returns the local address the OS would use to reach the internet.
// Dialing UDP sends no packets; it only asks the OS to pick a route.
func defaultRouteIP() net.IP {
	c, err := net.Dial("udp4", "8.8.8.8:53")
	if err != nil {
		return nil
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).IP.To4()
}

func usableCandidate(d pcap.Interface) bool {
	desc := strings.ToLower(describe(d) + " " + d.Name)
	for _, s := range skipDescription {
		if strings.Contains(desc, s) {
			return false
		}
	}
	for _, ip := range ipv4s(d) {
		if !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
			return true
		}
	}
	return false
}

// pickInterface resolves the configured interface ("auto", or part of a name/description).
func pickInterface(want string) (pcap.Interface, error) {
	devs, err := pcap.FindAllDevs()
	if err != nil {
		return pcap.Interface{}, fmt.Errorf("cannot list network interfaces (is Npcap installed?): %w", err)
	}
	if want == "" || strings.EqualFold(want, "auto") {
		if ip := defaultRouteIP(); ip != nil {
			for _, d := range devs {
				for _, a := range ipv4s(d) {
					if a.Equal(ip) {
						return d, nil
					}
				}
			}
		}
		for _, d := range devs {
			if usableCandidate(d) {
				return d, nil
			}
		}
		return pcap.Interface{}, errors.New("no connected network interface found (run `pcap-agent list-interfaces`)")
	}
	var matches []pcap.Interface
	for _, d := range devs {
		if strings.EqualFold(d.Name, want) || strings.EqualFold(d.Description, want) {
			return d, nil
		}
		if strings.Contains(strings.ToLower(d.Name+" "+d.Description), strings.ToLower(want)) {
			matches = append(matches, d)
		}
	}
	switch len(matches) {
	case 1:
		return matches[0], nil
	case 0:
		return pcap.Interface{}, fmt.Errorf("no interface matches %q (run `pcap-agent list-interfaces`)", want)
	default:
		return pcap.Interface{}, fmt.Errorf("%d interfaces match %q; use a more specific name", len(matches), want)
	}
}

// probeInterface opens the interface briefly to confirm it can be captured and gives Ethernet frames.
func probeInterface(dev pcap.Interface) error {
	h, err := pcap.OpenLive(dev.Name, snapLen, false, readTimeout)
	if err != nil {
		return fmt.Errorf("cannot open %s: %w (run as Administrator?)", describe(dev), err)
	}
	defer h.Close()
	if h.LinkType() != layers.LinkTypeEthernet {
		return fmt.Errorf("%s gives %v frames, not Ethernet; choose another interface", describe(dev), h.LinkType())
	}
	return nil
}

func listInterfaces() error {
	devs, err := pcap.FindAllDevs()
	if err != nil {
		return fmt.Errorf("cannot list network interfaces (is Npcap installed?): %w", err)
	}
	auto, autoErr := pickInterface("auto")
	for i, d := range devs {
		mark := " "
		if autoErr == nil && d.Name == auto.Name {
			mark = "*"
		}
		var ips []string
		for _, ip := range ipv4s(d) {
			ips = append(ips, ip.String())
		}
		fmt.Printf("%s %2d. %s\n      name: %s\n      ipv4: %s\n", mark, i+1, describe(d), d.Name, strings.Join(ips, ", "))
	}
	if autoErr == nil {
		fmt.Printf("\n* = picked by \"interface\": \"auto\"\n")
	} else {
		fmt.Printf("\nauto: %v\n", autoErr)
	}
	return nil
}

// ---------------------------------------------------------------- server exclusion filter

// serverFilter builds a BPF filter that drops the agent's own uploads, so they are not captured
// and uploaded again (each file would otherwise contain the previous upload, growing without end).
func serverFilter(serverURL string) string {
	u, err := url.Parse(serverURL)
	if err != nil {
		return ""
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"https": "443", "http": "80"}[u.Scheme]
	}
	ips, err := net.LookupIP(u.Hostname())
	if err != nil || len(ips) == 0 {
		return ""
	}
	var hosts []string
	seen := map[string]bool{}
	for _, ip := range ips {
		s := ip.String()
		if !seen[s] {
			seen[s] = true
			hosts = append(hosts, "host "+s)
		}
	}
	sort.Strings(hosts)
	return fmt.Sprintf("not (tcp port %s and (%s))", port, strings.Join(hosts, " or "))
}

// ---------------------------------------------------------------- capture loop

type capturer struct {
	cfg     Config
	dir     string
	closed  chan<- struct{} // signalled when a finished file is ready to upload
	devName string
}

// recoverParts publishes .part files left behind by a crash or power loss.
func recoverParts(dir string) {
	parts, _ := filepath.Glob(filepath.Join(dir, "*"+pcapSuffix+partSuffix))
	for _, p := range parts {
		if st, err := os.Stat(p); err == nil && st.Size() > 24 {
			os.Rename(p, strings.TrimSuffix(p, partSuffix))
			log.Printf("Recovered unfinished capture %s", filepath.Base(p))
		} else {
			os.Remove(p)
		}
	}
}

func (c *capturer) run(ctx context.Context) {
	os.MkdirAll(c.dir, 0o700)
	recoverParts(c.dir)
	for ctx.Err() == nil {
		err := c.captureSession(ctx)
		if ctx.Err() != nil {
			return
		}
		if errors.Is(err, errInterfaceChanged) {
			continue // reopen on the new interface right away
		}
		log.Printf("Capture stopped: %v; retrying in %s", err, reopenDelay)
		select {
		case <-ctx.Done():
			return
		case <-time.After(reopenDelay):
		}
	}
}

// captureSession opens the interface and writes rotating files until an error, an interface
// change (auto mode) or shutdown.
func (c *capturer) captureSession(ctx context.Context) error {
	dev, err := pickInterface(c.cfg.Interface)
	if err != nil {
		return err
	}
	h, err := pcap.OpenLive(dev.Name, snapLen, c.cfg.Promiscuous, readTimeout)
	if err != nil {
		return fmt.Errorf("cannot open %s (%s): %w", describe(dev), dev.Name, err)
	}
	defer h.Close()
	// CICFlowMeter only decodes Ethernet frames; anything else would be silently dropped later.
	if h.LinkType() != layers.LinkTypeEthernet {
		return fmt.Errorf("interface %s gives %v frames, not Ethernet; choose another interface", describe(dev), h.LinkType())
	}
	filter := serverFilter(c.cfg.ServerURL)
	if filter != "" {
		if err := h.SetBPFFilter(filter); err != nil {
			log.Printf("Could not exclude upload traffic (%v); continuing without the filter", err)
			filter = ""
		}
	}
	c.devName = dev.Name
	log.Printf("Capturing on %s (%s), %ds files, filter: %s", describe(dev), dev.Name, c.cfg.IntervalSeconds, orNone(filter))

	interval := time.Duration(c.cfg.IntervalSeconds) * time.Second
	loc, _ := time.LoadLocation(fileTimeZone)
	var (
		f        *os.File
		w        *pcapgo.Writer
		partPath string
		packets  int
		rotateAt time.Time
	)
	closeFile := func() {
		if f == nil {
			return
		}
		f.Close()
		if packets == 0 {
			os.Remove(partPath) // nothing captured: do not upload an empty file
		} else if err := os.Rename(partPath, strings.TrimSuffix(partPath, partSuffix)); err != nil {
			log.Printf("Cannot finish %s: %v", partPath, err)
		} else {
			select {
			case c.closed <- struct{}{}:
			default:
			}
		}
		f, w = nil, nil
	}
	defer closeFile()
	openFile := func(now time.Time) error {
		name := fmt.Sprintf("%s_%s_%s%s%s", c.cfg.UserID, c.cfg.ComputerID, now.In(loc).Format("20060102_150405"), pcapSuffix, partSuffix)
		partPath = filepath.Join(c.dir, name)
		var err error
		if f, err = os.OpenFile(partPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600); err != nil {
			return err
		}
		w = pcapgo.NewWriter(f)
		packets = 0
		rotateAt = now.Add(interval)
		return w.WriteFileHeader(snapLen, layers.LinkTypeEthernet)
	}
	if err := openFile(time.Now()); err != nil {
		return err
	}

	lastAutoCheck := time.Now()
	for {
		if ctx.Err() != nil {
			return nil
		}
		data, ci, err := h.ReadPacketData()
		now := time.Now()
		switch {
		case err == nil:
			if werr := w.WritePacket(ci, data); werr != nil {
				return fmt.Errorf("writing %s: %w", partPath, werr)
			}
			packets++
		case errors.Is(err, pcap.NextErrorTimeoutExpired):
		default:
			return fmt.Errorf("reading packets from %s: %w (adapter disconnected?)", describe(dev), err)
		}
		if !now.Before(rotateAt) {
			closeFile()
			// In auto mode, follow the user if they switch networks (e.g. Wi-Fi to Ethernet).
			if strings.EqualFold(c.cfg.Interface, "auto") && now.Sub(lastAutoCheck) >= time.Minute {
				lastAutoCheck = now
				if d, err := pickInterface("auto"); err == nil && d.Name != dev.Name {
					log.Printf("Default network changed to %s; switching interface", describe(d))
					return errInterfaceChanged
				}
			}
			if err := openFile(now); err != nil {
				return err
			}
		}
	}
}

var errInterfaceChanged = errors.New("interface changed")

func orNone(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}

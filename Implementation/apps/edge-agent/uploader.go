package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	maxBackoff   = 5 * time.Minute
	rejectedDir  = "rejected"
	keepRejected = 20
)

type uploader struct {
	cfg    Config
	dir    string
	client *http.Client
	wake   <-chan struct{}

	backoff      time.Duration
	nextTry      time.Time
	lastAuthWarn time.Time
}

func newUploader(cfg Config, dir string, wake <-chan struct{}) *uploader {
	return &uploader{cfg: cfg, dir: dir, wake: wake, client: &http.Client{Timeout: 5 * time.Minute}}
}

// closedFiles returns finished captures, oldest first (names end in a UTC timestamp).
func closedFiles(dir string) []string {
	files, _ := filepath.Glob(filepath.Join(dir, "*"+pcapSuffix))
	sort.Strings(files)
	return files
}

func (u *uploader) run(ctx context.Context) {
	tick := time.NewTicker(time.Duration(u.cfg.UploadEverySeconds) * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-u.wake:
		}
		if !time.Now().Before(u.nextTry) {
			u.cycle(ctx)
		}
		u.prune() // also while backing off, so an outage never fills the disk
	}
}

type uploadResult int

const (
	uploaded   uploadResult = iota
	rejected                // server refused this file; do not retry it
	authFailed              // server refused the upload key
	retryLater              // network error, timeout, 429 or 5xx
)

func (u *uploader) cycle(ctx context.Context) {
	for _, path := range closedFiles(u.dir) {
		if ctx.Err() != nil {
			return
		}
		res, err := u.upload(ctx, path)
		switch res {
		case uploaded:
			os.Remove(path)
			u.backoff = 0
		case rejected:
			log.Printf("Server rejected %s: %v; moved to %s/", filepath.Base(path), err, rejectedDir)
			u.reject(path)
		case authFailed:
			if time.Since(u.lastAuthWarn) > time.Hour {
				log.Printf("Server refused the upload (%v). Check the upload key with `pcap-agent check`; re-run the installer or `pcap-agent configure` to fix it.", err)
				u.lastAuthWarn = time.Now()
			}
			u.delay(maxBackoff)
			return
		case retryLater:
			if u.backoff == 0 {
				u.backoff = 15 * time.Second
			} else {
				u.backoff = min(u.backoff*2, maxBackoff)
			}
			log.Printf("Upload of %s failed: %v; retrying in %s", filepath.Base(path), err, u.backoff)
			u.delay(u.backoff)
			return
		}
	}
}

func (u *uploader) delay(d time.Duration) { u.nextTry = time.Now().Add(d) }

func (u *uploader) upload(ctx context.Context, path string) (uploadResult, error) {
	f, err := os.Open(path)
	if err != nil {
		return rejected, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return rejected, err
	}
	endpoint := strings.TrimRight(u.cfg.ServerURL, "/") + "/api/v1/captures/" + url.PathEscape(u.cfg.UserID) + "/" +
		url.PathEscape(u.cfg.ComputerID) + "/" + url.PathEscape(filepath.Base(path))
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, endpoint, f)
	if err != nil {
		return rejected, err
	}
	req.ContentLength = st.Size()
	if u.cfg.UploadKey != "" {
		req.Header.Set("X-Upload-Key", u.cfg.UploadKey)
	}
	req.Header.Set("Content-Type", "application/vnd.tcpdump.pcap")
	req.Header.Set("User-Agent", "pcap-agent/"+version)

	resp, err := u.client.Do(req)
	if err != nil {
		return retryLater, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	msg := fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return uploaded, nil
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return authFailed, msg
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return retryLater, msg
	case resp.StatusCode == http.StatusNotFound:
		return retryLater, errors.New("upload endpoint not found (wrong server URL?)")
	default:
		return rejected, msg
	}
}

func (u *uploader) reject(path string) {
	dir := filepath.Join(u.dir, rejectedDir)
	os.MkdirAll(dir, 0o700)
	os.Rename(path, filepath.Join(dir, filepath.Base(path)))
	old, _ := filepath.Glob(filepath.Join(dir, "*"))
	sort.Strings(old)
	for len(old) > keepRejected {
		os.Remove(old[0])
		old = old[1:]
	}
}

// prune keeps at most MaxFiles closed captures while the server is unreachable (oldest go first).
func (u *uploader) prune() {
	if u.cfg.MaxFiles <= 0 {
		return
	}
	files := closedFiles(u.dir)
	if excess := len(files) - u.cfg.MaxFiles; excess > 0 {
		for _, p := range files[:excess] {
			os.Remove(p)
		}
		log.Printf("%d capture(s) over max_files=%d were not uploaded; deleted the oldest", excess, u.cfg.MaxFiles)
	}
}

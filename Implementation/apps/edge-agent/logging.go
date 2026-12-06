package main

import (
	"io"
	"log"
	"os"
	"path/filepath"
	"sync"
)

// rotatingFile is a minimal size-capped log file: agent.log rolls over to agent.log.1 at maxBytes.
type rotatingFile struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
	f        *os.File
	size     int64
}

func openRotatingFile(path string, maxBytes int64) (*rotatingFile, error) {
	r := &rotatingFile{path: path, maxBytes: maxBytes}
	return r, r.open()
}

func (r *rotatingFile) open() error {
	if err := os.MkdirAll(filepath.Dir(r.path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(r.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	st, _ := f.Stat()
	r.f, r.size = f, st.Size()
	return nil
}

func (r *rotatingFile) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.size+int64(len(p)) > r.maxBytes {
		r.f.Close()
		os.Remove(r.path + ".1")
		os.Rename(r.path, r.path+".1")
		if err := r.open(); err != nil {
			return 0, err
		}
	}
	n, err := r.f.Write(p)
	r.size += int64(n)
	return n, err
}

// setupLogging sends log output to <home>/agent.log (5 MB x 2) and, when interactive, the console.
func setupLogging(home string, toConsole bool) {
	log.SetFlags(log.LstdFlags)
	rf, err := openRotatingFile(filepath.Join(home, "agent.log"), 5<<20)
	if err != nil {
		log.Printf("cannot open log file: %v (logging to console only)", err)
		return
	}
	if toConsole {
		log.SetOutput(io.MultiWriter(os.Stderr, rf))
	} else {
		log.SetOutput(rf)
	}
}

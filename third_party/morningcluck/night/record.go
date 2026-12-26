// Package night stores what the watcher saw during one night and turns it into a paper.
// Everything here is plain Go so it can be tested on any OS.
package night

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"
)

// Record kinds.
const (
	KindWatch   = "watch"   // watch started (Interval, Version, Admin)
	KindEnd     = "end"     // watch stopped cleanly (Note = reason)
	KindTick    = "tick"    // still alive (written about once a minute)
	KindGap     = "gap"     // no snapshot for Secs seconds before T (sleep, hibernation, pause)
	KindRunning = "running" // process already running when the watch began
	KindStart   = "start"   // process appeared during the night
	KindConn    = "conn"    // a connection appeared (Pre = already open at start)
	KindListen  = "listen"  // a listening socket appeared (Pre = already listening at start)
	KindError   = "error"   // a snapshot failed (Note)
)

// Record is one line of the night file (JSON lines).
type Record struct {
	T        time.Time `json:"t"`
	K        string    `json:"k"`
	PID      uint32    `json:"pid,omitempty"`
	Name     string    `json:"name,omitempty"`
	Exe      string    `json:"exe,omitempty"` // full path; empty when Windows would not tell us
	Proto    string    `json:"proto,omitempty"`
	Addr     string    `json:"addr,omitempty"` // remote for conn, local for listen
	Pre      bool      `json:"pre,omitempty"`
	Interval string    `json:"interval,omitempty"`
	Version  string    `json:"v,omitempty"`
	Admin    bool      `json:"admin,omitempty"`
	Secs     int64     `json:"secs,omitempty"`
	Note     string    `json:"note,omitempty"`
}

// Writer appends records and flushes after every batch, so a crash loses at most one batch.
type Writer struct {
	f   *os.File
	buf *bufio.Writer
	enc *json.Encoder
}

// Create opens (or creates) a night file for appending.
func Create(path string) (*Writer, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	b := bufio.NewWriter(f)
	return &Writer{f: f, buf: b, enc: json.NewEncoder(b)}, nil
}

// Write adds records and flushes them to disk.
func (w *Writer) Write(rs ...Record) error {
	for _, r := range rs {
		if err := w.enc.Encode(r); err != nil {
			return err
		}
	}
	if err := w.buf.Flush(); err != nil {
		return err
	}
	return nil
}

// Close flushes and closes the file.
func (w *Writer) Close() error {
	ferr := w.buf.Flush()
	cerr := w.f.Close()
	if ferr != nil {
		return ferr
	}
	return cerr
}

// ReadResult is a parsed night file.
type ReadResult struct {
	Records []Record
	Broken  int // lines that could not be parsed (e.g. cut off by a crash)
}

// Read parses a night file. Broken lines are counted, never silently dropped.
func Read(r io.Reader) (ReadResult, error) {
	var res ReadResult
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var rec Record
		if err := json.Unmarshal(line, &rec); err != nil {
			res.Broken++
			continue
		}
		res.Records = append(res.Records, rec)
	}
	if err := sc.Err(); err != nil {
		return res, fmt.Errorf("read night file: %w", err)
	}
	return res, nil
}

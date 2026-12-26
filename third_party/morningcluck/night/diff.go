package night

import (
	"sort"
	"time"
)

// Proc is a running process.
type Proc struct {
	PID  uint32
	Name string // executable file name, always known
	Exe  string // full path, empty if Windows would not tell us
}

// Socket is one row of the TCP/UDP tables.
type Socket struct {
	Proto  string // tcp, tcp6, udp, udp6
	Local  string // ip:port
	Remote string // ip:port, empty for UDP and listeners
	Listen bool
	PID    uint32
}

// Snapshot is what the PC looked like at one moment.
type Snapshot struct {
	T       time.Time
	Procs   map[uint32]Proc
	Sockets []Socket
}

// Differ turns successive snapshots into records of what is new.
type Differ struct {
	prev     *Snapshot
	prevKeys map[string]bool
}

func sockKey(s Socket) string {
	return s.Proto + "|" + s.Local + "|" + s.Remote + "|" + itoa(s.PID)
}

func itoa(n uint32) string {
	if n == 0 {
		return "0"
	}
	var b [10]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func procRec(t time.Time, kind string, p Proc) Record {
	return Record{T: t, K: kind, PID: p.PID, Name: p.Name, Exe: p.Exe}
}

func sockRec(t time.Time, s Socket, procs map[uint32]Proc, pre bool) Record {
	p := procs[s.PID]
	r := Record{T: t, PID: s.PID, Name: p.Name, Exe: p.Exe, Proto: s.Proto, Pre: pre}
	if s.Listen {
		r.K, r.Addr = KindListen, s.Local
	} else {
		r.K, r.Addr = KindConn, s.Remote
	}
	if r.Name == "" {
		r.Name = specialName(s.PID)
	}
	return r
}

func specialName(pid uint32) string {
	switch pid {
	case 0:
		return "System Idle Process"
	case 4:
		return "System"
	}
	return "(process already gone)"
}

// Next compares a snapshot with the previous one and returns the new things.
// The first snapshot returns everything, marked as already there.
func (d *Differ) Next(s Snapshot) []Record {
	var out []Record
	keys := make(map[string]bool, len(s.Sockets))
	for _, sk := range s.Sockets {
		keys[sockKey(sk)] = true
	}
	pids := make([]uint32, 0, len(s.Procs))
	for pid := range s.Procs {
		pids = append(pids, pid)
	}
	sort.Slice(pids, func(i, j int) bool { return pids[i] < pids[j] })

	first := d.prev == nil
	for _, pid := range pids {
		p := s.Procs[pid]
		if first {
			out = append(out, procRec(s.T, KindRunning, p))
			continue
		}
		old, ok := d.prev.Procs[pid]
		if !ok || old.Name != p.Name { // new pid, or pid reused by another program
			out = append(out, procRec(s.T, KindStart, p))
		}
	}
	for _, sk := range s.Sockets {
		if first || !d.prevKeys[sockKey(sk)] {
			out = append(out, sockRec(s.T, sk, s.Procs, first))
		}
	}
	d.prev, d.prevKeys = &s, keys
	return out
}

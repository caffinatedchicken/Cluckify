package night

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"
)

// Scope of a remote address.
const (
	ScopeInternet = "internet"
	ScopeLAN      = "lan"
	ScopeSelf     = "self" // loopback: the PC talking to itself
)

// AddrScope classifies "ip:port" without any lookup.
func AddrScope(addr string) string {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return ScopeInternet
	}
	ip := ap.Addr().Unmap()
	switch {
	case ip.IsLoopback():
		return ScopeSelf
	case ip.IsPrivate(), ip.IsLinkLocalUnicast(), ip.IsLinkLocalMulticast(), ip.IsMulticast():
		return ScopeLAN
	}
	return ScopeInternet
}

// Program returns how a record's program is shown.
func Program(r Record) string {
	if r.Exe != "" {
		return r.Exe
	}
	switch r.PID {
	case 0, 4:
		return r.Name
	}
	return r.Name + " (path hidden by Windows)"
}

// ephemeral reports whether a port is in Windows' temporary (dynamic) range.
func ephemeral(addr string) bool {
	ap, err := netip.ParseAddrPort(addr)
	return err == nil && ap.Port() >= 49152
}

// UDPTemp sums one program's UDP sockets on temporary ports.
type UDPTemp struct {
	Program          string
	Ports            map[uint16]bool
	MinPort, MaxPort uint16
}

// ProgramConns sums the new connections of one program.
type ProgramConns struct {
	Program             string
	Internet, LAN, Self int
	Remotes             map[string]int // non-loopback remote ip:port -> times seen
	First, Last         time.Time
}

// Started sums how often one program started.
type Started struct {
	Program string
	Count   int
	First   time.Time
}

// Gap is a stretch with no snapshots.
type Gap struct {
	From, To time.Time
}

// Summary is everything the paper says, before any wording.
type Summary struct {
	Start, End    time.Time
	CleanEnd      bool
	EndNote       string
	Interval      string
	Version       string
	Admin         bool
	Broken        int
	Errors        int
	Gaps          []Gap
	Conns         []ProgramConns
	NewListeners  []Record // TCP listeners and UDP on fixed ports
	UDPTemp       []UDPTemp
	PreListeners  int
	PreConns      int
	Running       int
	Starts        []Started
	TotalNewConns int
}

// Summarize builds a summary. It never invents anything: every number comes from records.
func Summarize(res ReadResult) Summary {
	s := Summary{Broken: res.Broken}
	conns := map[string]*ProgramConns{}
	starts := map[string]*Started{}
	udp := map[string]*UDPTemp{}
	for _, r := range res.Records {
		if s.Start.IsZero() || r.T.Before(s.Start) {
			s.Start = r.T
		}
		if r.T.After(s.End) {
			s.End = r.T
		}
		switch r.K {
		case KindWatch:
			s.Interval, s.Version, s.Admin = r.Interval, r.Version, r.Admin
		case KindEnd:
			s.CleanEnd, s.EndNote = true, r.Note
		case KindError:
			s.Errors++
		case KindGap:
			s.Gaps = append(s.Gaps, Gap{From: r.T.Add(-time.Duration(r.Secs) * time.Second), To: r.T})
		case KindRunning:
			s.Running++
		case KindStart:
			p := Program(r)
			st := starts[p]
			if st == nil {
				st = &Started{Program: p, First: r.T}
				starts[p] = st
			}
			st.Count++
		case KindListen:
			switch {
			case r.Pre:
				s.PreListeners++
			case strings.HasPrefix(r.Proto, "udp") && ephemeral(r.Addr):
				p := Program(r)
				u := udp[p]
				if u == nil {
					u = &UDPTemp{Program: p, Ports: map[uint16]bool{}}
					udp[p] = u
				}
				port := netip.MustParseAddrPort(r.Addr).Port()
				u.Ports[port] = true
				if u.MinPort == 0 || port < u.MinPort {
					u.MinPort = port
				}
				if port > u.MaxPort {
					u.MaxPort = port
				}
			default:
				s.NewListeners = append(s.NewListeners, r)
			}
		case KindConn:
			if r.Pre {
				s.PreConns++
				continue
			}
			s.TotalNewConns++
			p := Program(r)
			pc := conns[p]
			if pc == nil {
				pc = &ProgramConns{Program: p, Remotes: map[string]int{}, First: r.T}
				conns[p] = pc
			}
			pc.Last = r.T
			switch AddrScope(r.Addr) {
			case ScopeSelf:
				pc.Self++
			case ScopeLAN:
				pc.LAN++
				pc.Remotes[r.Addr]++
			default:
				pc.Internet++
				pc.Remotes[r.Addr]++
			}
		}
	}
	for _, pc := range conns {
		s.Conns = append(s.Conns, *pc)
	}
	sort.Slice(s.Conns, func(i, j int) bool {
		a, b := s.Conns[i], s.Conns[j]
		if a.Internet != b.Internet {
			return a.Internet > b.Internet
		}
		if a.LAN+a.Self != b.LAN+b.Self {
			return a.LAN+a.Self > b.LAN+b.Self
		}
		return a.Program < b.Program
	})
	for _, st := range starts {
		s.Starts = append(s.Starts, *st)
	}
	sort.Slice(s.Starts, func(i, j int) bool {
		if s.Starts[i].Count != s.Starts[j].Count {
			return s.Starts[i].Count > s.Starts[j].Count
		}
		return s.Starts[i].Program < s.Starts[j].Program
	})
	for _, u := range udp {
		s.UDPTemp = append(s.UDPTemp, *u)
	}
	sort.Slice(s.UDPTemp, func(i, j int) bool {
		if len(s.UDPTemp[i].Ports) != len(s.UDPTemp[j].Ports) {
			return len(s.UDPTemp[i].Ports) > len(s.UDPTemp[j].Ports)
		}
		return s.UDPTemp[i].Program < s.UDPTemp[j].Program
	})
	sort.Slice(s.NewListeners, func(i, j int) bool { return s.NewListeners[i].T.Before(s.NewListeners[j].T) })
	return s
}

// topRemotes returns up to n remotes, most seen first.
func topRemotes(m map[string]int, n int) []string {
	type kv struct {
		k string
		v int
	}
	var l []kv
	for k, v := range m {
		l = append(l, kv{k, v})
	}
	sort.Slice(l, func(i, j int) bool {
		if l[i].v != l[j].v {
			return l[i].v > l[j].v
		}
		return l[i].k < l[j].k
	})
	var out []string
	for i := 0; i < len(l) && i < n; i++ {
		s := l[i].k
		if l[i].v > 1 {
			s += fmt.Sprintf(" x%d", l[i].v)
		}
		out = append(out, s)
	}
	return out
}

func dur(d time.Duration) string {
	d = d.Round(time.Minute)
	h, m := int(d.Hours()), int(d.Minutes())%60
	if h == 0 {
		return fmt.Sprintf("%d min", m)
	}
	return fmt.Sprintf("%d h %d min", h, m)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// Render writes the first edition: facts only, no jokes yet.
func Render(s Summary) string {
	var b strings.Builder
	line := strings.Repeat("=", 72)
	thin := strings.Repeat("-", 72)
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }

	w(line)
	w("THE MORNING CLUCK  -  %s  -  %s", Edition(s.Start.Local()), s.End.Local().Format("Monday 2 January 2006"))
	w("First edition: facts only. The jokes have to be earned first.")
	w(line)
	if s.Start.IsZero() {
		w("Nothing was recorded. Did the watcher run?")
		return b.String()
	}
	w("Watched %s - %s (%s), a snapshot every %s.",
		s.Start.Local().Format("Mon 15:04"), s.End.Local().Format("Mon 15:04"), dur(s.End.Sub(s.Start)), orUnknown(s.Interval))
	if !s.CleanEnd {
		w("The watch did not say goodbye (closed window, crash or shutdown).")
		w("This paper covers until the last thing written, %s.", s.End.Local().Format("15:04:05"))
	}
	for _, g := range s.Gaps {
		w("Not watching %s - %s (%s): the PC slept or the watcher was paused.",
			g.From.Local().Format("15:04"), g.To.Local().Format("15:04"), dur(g.To.Sub(g.From)))
	}
	if s.Errors > 0 {
		w("%s failed. Those moments are not in this paper.", plural(s.Errors, "snapshot", "snapshots"))
	}

	w("")
	w("CONNECTIONS THAT OPENED DURING THE WATCH")
	w(thin)
	if len(s.Conns) == 0 {
		w("None seen.")
	}
	for _, pc := range s.Conns {
		w("%s", pc.Program)
		var parts []string
		if pc.Internet > 0 {
			parts = append(parts, fmt.Sprintf("%d to the internet", pc.Internet))
		}
		if pc.LAN > 0 {
			parts = append(parts, fmt.Sprintf("%d on the local network", pc.LAN))
		}
		if pc.Self > 0 {
			parts = append(parts, fmt.Sprintf("%d to itself (loopback)", pc.Self))
		}
		w("    %s, %s - %s", strings.Join(parts, ", "), pc.First.Local().Format("15:04"), pc.Last.Local().Format("15:04"))
		if top := topRemotes(pc.Remotes, 4); len(top) > 0 {
			more := ""
			if len(pc.Remotes) > len(top) {
				more = fmt.Sprintf(" (+%d more addresses)", len(pc.Remotes)-len(top))
			}
			w("    %s%s", strings.Join(top, ", "), more)
		}
	}
	if s.PreConns > 0 {
		w("(%s were already open when the watch began - not counted above.)", plural(s.PreConns, "connection", "connections"))
	}

	w("")
	w("NEW LISTENING SOCKETS (something started waiting for connections)")
	w(thin)
	if len(s.NewListeners) == 0 {
		w("None.")
	}
	for _, l := range mergeListeners(s.NewListeners) {
		w("%s  %-9s %-28s %s", l.t.Local().Format("15:04"), l.proto, l.addrs, l.program)
	}
	if s.PreListeners > 0 {
		w("(%s were already listening when the watch began.)", plural(s.PreListeners, "socket", "sockets"))
	}

	if len(s.UDPTemp) > 0 {
		w("")
		w("UDP ON TEMPORARY PORTS (usually DNS lookups, QUIC/HTTP3 or discovery - not servers)")
		w(thin)
		for _, u := range s.UDPTemp {
			w("%4d ports  %5d-%-5d  %s", len(u.Ports), u.MinPort, u.MaxPort, u.Program)
		}
	}

	w("")
	w("PROGRAMS THAT STARTED DURING THE WATCH")
	w(thin)
	if len(s.Starts) == 0 {
		w("None.")
	}
	const maxStarts = 40
	for i, st := range s.Starts {
		if i == maxStarts {
			w("... and %d more programs.", len(s.Starts)-maxStarts)
			break
		}
		w("%4dx  first %s  %s", st.Count, st.First.Local().Format("15:04"), st.Program)
	}
	w("(%s were already running when the watch began.)", plural(s.Running, "process", "processes"))

	w("")
	w(thin)
	w("WHAT THIS PAPER CANNOT SEE")
	w("- Connections that open and close between two snapshots are missed.")
	w("- Addresses are numbers only: looking them up would itself be network traffic.")
	w("- It sees that a program connected, never what it sent or why.")
	if s.Admin {
		w("- Ran with admin rights. Protected Windows processes hide their path even then.")
	} else {
		w("- Ran without admin rights, so some program paths are hidden.")
	}
	if s.Broken > 0 {
		w("- %s in the night file could not be read (probably cut off).", plural(s.Broken, "line", "lines"))
	}
	w("Nothing seen is not the same as nothing happened. Nothing here left your PC.")
	if s.Version != "" {
		w("The Morning Cluck %s", s.Version)
	}
	return b.String()
}

func orUnknown(s string) string {
	if s == "" {
		return "(unknown)"
	}
	return s
}

type listener struct {
	t            time.Time
	proto, addrs string
	program      string
}

// mergeListeners shows tcp+tcp6 (or udp+udp6) on the same port of the same program as one line.
func mergeListeners(rs []Record) []listener {
	var out []listener
	idx := map[string]int{}
	for _, r := range rs {
		port := ""
		if ap, err := netip.ParseAddrPort(r.Addr); err == nil {
			port = fmt.Sprint(ap.Port())
		}
		key := Program(r) + "|" + strings.TrimSuffix(r.Proto, "6") + "|" + port
		if i, ok := idx[key]; ok && port != "" {
			l := &out[i]
			if !strings.Contains(l.proto, r.Proto) {
				l.proto += "+" + r.Proto
			}
			l.addrs += ", " + r.Addr
			continue
		}
		idx[key] = len(out)
		out = append(out, listener{t: r.T, proto: r.Proto, addrs: r.Addr, program: Program(r)})
	}
	return out
}

// Edition names the paper after when the watch began. The name stays "The Morning Cluck":
// you read it when you are done watching, whatever the clock says.
func Edition(t time.Time) string {
	switch h := t.Hour(); {
	case h >= 5 && h < 11:
		return "Morning edition"
	case h >= 11 && h < 17:
		return "Afternoon edition"
	case h >= 17 && h < 23:
		return "Evening edition"
	}
	return "Night edition"
}

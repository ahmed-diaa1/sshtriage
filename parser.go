package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"time"
)

// Event is one line of an sshd log that we understood.
type Event struct {
	Time    time.Time
	Kind    string // failed, accepted, invalid, disconnect, sudo, sudo_failed
	User    string
	IP      string
	Method  string // password, publickey, keyboard-interactive
	Invalid bool   // the username does not exist on this host
	Target  string // for sudo: the account the command ran as
	Command string // for sudo: the command that was run
	Raw     string
}

// sshd writes its messages with a syslog prefix, and the prefix differs by
// distribution: "Jan  2 03:04:05 host sshd[123]: msg" on rsyslog and
// "2026-01-02T03:04:05.123456+00:00 host sshd[123]: msg" from journald.
// Both are handled, because the second form is what you get on any system
// that ships logs with systemd-journal-remote.
var (
	prefixRFC3164 = regexp.MustCompile(`^([A-Z][a-z]{2} [ 0-9][0-9] [0-9]{2}:[0-9]{2}:[0-9]{2})\s+\S+\s+sshd(?:-session)?\[[0-9]+\]:\s*(.*)$`)
	prefixRFC3339 = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}))\s+\S+\s+sshd(?:-session)?\[[0-9]+\]:\s*(.*)$`)
	prefixBare    = regexp.MustCompile(`^sshd(?:-session)?\[[0-9]+\]:\s*(.*)$`)

	reFailedPassword = regexp.MustCompile(`^Failed password for (invalid user )?(\S+) from (\S+) port (\d+)`)
	reAcceptedPass   = regexp.MustCompile(`^Accepted (password|publickey|keyboard-interactive/pam) for (\S+) from (\S+) port (\d+)`)
	reInvalidUser    = regexp.MustCompile(`^Invalid user (\S+) from (\S+)`)
	reDisconnect     = regexp.MustCompile(`^(Disconnected from|Connection closed by) (?:authenticating user |invalid user )?(\S+)? ?(?:(\S+) )?port`)
	// The "sudo:" tag is consumed by the prefix pattern, so the message arrives
	// either with it still attached or already stripped, depending on the log.
	reSudo         = regexp.MustCompile(`^(?:sudo:\s+)?(\S+)\s+:\s+(.*)$`)
	sudoPrefix3164 = regexp.MustCompile(`^([A-Z][a-z]{2} [ 0-9][0-9] [0-9]{2}:[0-9]{2}:[0-9]{2})\s+\S+\s+sudo(?:\[\d+\])?:\s+(.*)$`)
	sudoPrefix3339 = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}))\s+\S+\s+sudo(?:\[\d+\])?:\s+(.*)$`)
	reSudoAuthFail = regexp.MustCompile(`^(?:sudo:\s+)?pam_unix\(sudo:auth\): authentication failure;.*?\buser=(\S+)`)
)

// ParseLine turns one log line into an Event. ok is false for lines that are
// not sshd authentication events, which is most of a real log file.
func ParseLine(line string, now time.Time) (Event, bool) {
	line = strings.TrimRight(line, "\r\n")
	if strings.TrimSpace(line) == "" {
		return Event{}, false
	}
	// sudo writes its own program tag, so it needs its own prefix before the
	// sshd patterns get a chance to reject the line.
	if m := sudoPrefix3339.FindStringSubmatch(line); m != nil {
		ts := now
		if t, err := time.Parse(time.RFC3339Nano, m[1]); err == nil {
			ts = t
		}
		if ev, ok := parseSudo(m[2], ts, line); ok {
			return ev, true
		}
		return Event{}, false
	}
	if m := sudoPrefix3164.FindStringSubmatch(line); m != nil {
		ts := now
		if t, err := time.Parse("Jan _2 15:04:05 2006", m[1]+" "+fmt.Sprint(now.Year())); err == nil {
			ts = t
		}
		if ev, ok := parseSudo(m[2], ts, line); ok {
			return ev, true
		}
		return Event{}, false
	}

	ts := now
	msg := line
	if m := prefixRFC3339.FindStringSubmatch(line); m != nil {
		if t, err := time.Parse(time.RFC3339Nano, m[1]); err == nil {
			ts = t
		}
		msg = m[2]
	} else if m := prefixRFC3164.FindStringSubmatch(line); m != nil {
		// RFC 3164 has no year, so the year of the file has to be assumed.
		// Parsing against the current year is right for a log being read now
		// and wrong across a new year boundary, which the report notes.
		if t, err := time.Parse("Jan _2 15:04:05 2006", m[1]+" "+fmt.Sprint(now.Year())); err == nil {
			ts = t
		}
		msg = m[2]
	} else if m := prefixBare.FindStringSubmatch(line); m != nil {
		msg = m[1]
	}

	if m := reFailedPassword.FindStringSubmatch(msg); m != nil {
		return Event{Time: ts, Kind: "failed", Invalid: m[1] != "", User: m[2], IP: m[3], Method: "password", Raw: line}, true
	}
	if m := reAcceptedPass.FindStringSubmatch(msg); m != nil {
		return Event{Time: ts, Kind: "accepted", User: m[2], IP: m[3], Method: m[1], Raw: line}, true
	}
	if m := reInvalidUser.FindStringSubmatch(msg); m != nil {
		return Event{Time: ts, Kind: "invalid", Invalid: true, User: m[1], IP: m[2], Raw: line}, true
	}
	if ev, ok := parseSudo(msg, ts, line); ok {
		return ev, true
	}
	if m := reDisconnect.FindStringSubmatch(msg); m != nil {
		ip := m[3]
		if ip == "" {
			ip = m[2]
		}
		return Event{Time: ts, Kind: "disconnect", IP: ip, Raw: line}, true
	}
	return Event{}, false
}

// ParseFile reads a log file and returns the events it recognised, plus how
// many lines it read in total so the report can say what it skipped.
func ParseFile(r io.Reader, now time.Time) (events []Event, total int, err error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		total++
		if ev, ok := ParseLine(sc.Text(), now); ok {
			events = append(events, ev)
		}
	}
	return events, total, sc.Err()
}

// canonicalIP normalises an address so "2001:db8::1" and "2001:0db8:0:0:0:0:0:1"
// count as one host.
func canonicalIP(s string) string {
	if ip := net.ParseIP(s); ip != nil {
		return ip.String()
	}
	return s
}

// parseSudo reads a sudo message once the syslog prefix has been removed.
func parseSudo(msg string, ts time.Time, raw string) (Event, bool) {
	if m := reSudo.FindStringSubmatch(msg); m != nil {
		ev := Event{Time: ts, Kind: "sudo", User: m[1], Raw: raw}
		for _, part := range strings.Split(m[2], ";") {
			part = strings.TrimSpace(part)
			if v, ok := strings.CutPrefix(part, "USER="); ok {
				ev.Target = v
			}
			if v, ok := strings.CutPrefix(part, "COMMAND="); ok {
				ev.Command = v
			}
		}
		return ev, true
	}
	if m := reSudoAuthFail.FindStringSubmatch(msg); m != nil {
		return Event{Time: ts, Kind: "sudo_failed", User: m[1], Raw: raw}, true
	}
	return Event{}, false
}

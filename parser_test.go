package main

import (
	"os"
	"testing"
	"time"
)

var testNow = time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC)

func TestParseLineKinds(t *testing.T) {
	tests := []struct {
		name string
		line string
		kind string
		user string
		ip   string
		inv  bool
	}{
		{
			name: "rsyslog failed password",
			line: "Jan  2 03:04:05 web01 sshd[1201]: Failed password for root from 203.0.113.7 port 51462 ssh2",
			kind: "failed", user: "root", ip: "203.0.113.7",
		},
		{
			name: "rsyslog failed password for an invalid user",
			line: "Jan  2 03:04:05 web01 sshd[1201]: Failed password for invalid user admin from 203.0.113.7 port 51422 ssh2",
			kind: "failed", user: "admin", ip: "203.0.113.7", inv: true,
		},
		{
			name: "journald timestamp",
			line: "2026-01-02T03:04:05.123456+00:00 web01 sshd[1201]: Failed password for root from 203.0.113.7 port 51462 ssh2",
			kind: "failed", user: "root", ip: "203.0.113.7",
		},
		{
			name: "accepted publickey",
			line: "Jan  2 07:11:40 web01 sshd[2210]: Accepted publickey for deploy from 198.51.100.22 port 40122 ssh2",
			kind: "accepted", user: "deploy", ip: "198.51.100.22",
		},
		{
			name: "invalid user line",
			line: "Jan  2 03:04:06 web01 sshd[1201]: Invalid user admin from 203.0.113.7",
			kind: "invalid", user: "admin", ip: "203.0.113.7", inv: true,
		},
		{
			name: "ipv6 source",
			line: "Jan  2 03:04:06 web01 sshd[1201]: Failed password for root from 2001:db8::1 port 5000 ssh2",
			kind: "failed", user: "root", ip: "2001:db8::1",
		},
		{
			name: "no syslog prefix at all",
			line: "sshd[42]: Accepted password for root from 203.0.113.9 port 1 ssh2",
			kind: "accepted", user: "root", ip: "203.0.113.9",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ev, ok := ParseLine(tt.line, testNow)
			if !ok {
				t.Fatalf("line was not recognised: %s", tt.line)
			}
			if ev.Kind != tt.kind || ev.User != tt.user || ev.IP != tt.ip || ev.Invalid != tt.inv {
				t.Fatalf("got %+v", ev)
			}
		})
	}
}

func TestParseLineIgnoresUnrelatedLines(t *testing.T) {
	lines := []string{
		"Jan  2 03:04:05 web01 sshd[1201]: Received disconnect from 203.0.113.7 port 51462:11: Bye Bye",
		"Jan  2 10:00:00 web01 systemd[1]: Started Session 12 of user deploy.",
		"Jan  2 03:04:05 web01 sshd[1201]: pam_unix(sshd:session): session opened for user root by (uid=0)",
		"",
		"   ",
	}
	for _, l := range lines {
		if ev, ok := ParseLine(l, testNow); ok {
			t.Errorf("line should not have been an auth event: %q -> %+v", l, ev)
		}
	}
}

func TestParseLineUsesLogTimestamp(t *testing.T) {
	ev, ok := ParseLine("Jan  2 03:04:05 web01 sshd[1201]: Failed password for root from 203.0.113.7 port 1 ssh2", testNow)
	if !ok {
		t.Fatal("not recognised")
	}
	want := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if !ev.Time.Equal(want) {
		t.Errorf("time = %s, want %s", ev.Time, want)
	}
}

func TestParseFileCountsEveryLine(t *testing.T) {
	f, err := os.Open("testdata/auth.log")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	events, total, err := ParseFile(f, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if total != 17 {
		t.Errorf("read %d lines, want 17", total)
	}
	if len(events) != 15 {
		t.Errorf("recognised %d events, want 15", len(events))
	}
}

func TestParseSudoCommand(t *testing.T) {
	line := "Jan  2 10:00:01 web01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/systemctl restart nginx"
	ev, ok := ParseLine(line, testNow)
	if !ok {
		t.Fatal("sudo line not recognised")
	}
	if ev.Kind != "sudo" || ev.User != "deploy" || ev.Target != "root" {
		t.Fatalf("got %+v", ev)
	}
	if ev.Command != "/bin/systemctl restart nginx" {
		t.Errorf("command = %q", ev.Command)
	}
}

func TestParseSudoAuthFailure(t *testing.T) {
	line := "Jan  2 10:00:30 web01 sudo: pam_unix(sudo:auth): authentication failure; logname=deploy uid=1000 euid=0 tty=/dev/pts/0 ruser=deploy rhost= user=deploy"
	ev, ok := ParseLine(line, testNow)
	if !ok {
		t.Fatal("sudo auth failure not recognised")
	}
	if ev.Kind != "sudo_failed" || ev.User != "deploy" {
		t.Fatalf("got %+v", ev)
	}
}

func TestParseSudoWithJournaldPrefix(t *testing.T) {
	line := "2026-01-02T10:00:01.500000+00:00 web01 sudo[4123]:   deploy : TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id"
	ev, ok := ParseLine(line, testNow)
	if !ok || ev.Kind != "sudo" || ev.Command != "/usr/bin/id" {
		t.Fatalf("got %+v ok=%v", ev, ok)
	}
}

func TestOtherSyslogLinesAreIgnored(t *testing.T) {
	lines := []string{
		"Jan  2 10:00:00 web01 CRON[2210]: (root) CMD (/usr/bin/backup)",
		"Jan  2 10:00:00 web01 systemd[1]: Started Session 4 of user deploy.",
	}
	for _, l := range lines {
		if ev, ok := ParseLine(l, testNow); ok {
			t.Errorf("line should not be an auth event: %q -> %+v", l, ev)
		}
	}
}

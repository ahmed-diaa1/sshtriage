package main

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func loadFixture(t *testing.T) []Event {
	t.Helper()
	f, err := os.Open("testdata/auth.log")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	events, _, err := ParseFile(f, testNow)
	if err != nil {
		t.Fatal(err)
	}
	return events
}

func TestAnalyseGroupsByAddress(t *testing.T) {
	s := Analyse(loadFixture(t), 17, DefaultThresholds())
	if len(s.Hosts) != 3 {
		t.Fatalf("hosts = %d, want 3: %+v", len(s.Hosts), s.Hosts)
	}
	// The address that logged in comes first, whatever the failure count.
	if s.Hosts[0].IP != "203.0.113.7" {
		t.Errorf("first host = %s, want 203.0.113.7", s.Hosts[0].IP)
	}
	if s.Hosts[0].Successes != 1 {
		t.Errorf("successes = %d, want 1", s.Hosts[0].Successes)
	}
}

func TestAnalyseFlagsBruteForceAndLoginAfterFailures(t *testing.T) {
	s := Analyse(loadFixture(t), 17, DefaultThresholds())
	var h *HostReport
	for i := range s.Hosts {
		if s.Hosts[i].IP == "203.0.113.7" {
			h = &s.Hosts[i]
		}
	}
	if h == nil {
		t.Fatal("203.0.113.7 missing from the report")
	}
	joined := strings.Join(h.Alerts, "; ")
	if !strings.Contains(joined, "failed logins") {
		t.Errorf("no brute force alert: %v", h.Alerts)
	}
	if !strings.Contains(joined, "logged in after") {
		t.Errorf("no alert for a login after failures: %v", h.Alerts)
	}
	if !strings.Contains(joined, "distinct usernames") {
		t.Errorf("no enumeration alert: %v", h.Alerts)
	}
}

func TestAnalyseQuietAddressGetsNoAlerts(t *testing.T) {
	s := Analyse(loadFixture(t), 17, DefaultThresholds())
	for _, h := range s.Hosts {
		if h.IP == "192.0.2.55" {
			if len(h.Alerts) != 0 {
				t.Errorf("192.0.2.55 got alerts: %v", h.Alerts)
			}
			return
		}
	}
	t.Fatal("192.0.2.55 missing from the report")
}

func TestThresholdsAreHonoured(t *testing.T) {
	// A high brute force threshold silences the alert but not the count.
	th := DefaultThresholds()
	th.BruteForce = 100
	s := Analyse(loadFixture(t), 17, th)
	for _, h := range s.Hosts {
		for _, a := range h.Alerts {
			if strings.Contains(a, "failed logins") {
				t.Errorf("brute force alert with a threshold of 100: %s", a)
			}
		}
	}
}

func TestCanonicalIPCollapsesTheSameHost(t *testing.T) {
	events := []Event{
		{Kind: "failed", IP: "2001:db8::1", User: "root"},
		{Kind: "failed", IP: "2001:0db8:0:0:0:0:0:1", User: "root"},
	}
	s := Analyse(events, 2, DefaultThresholds())
	if len(s.Hosts) != 1 {
		t.Fatalf("hosts = %d, want 1: %+v", len(s.Hosts), s.Hosts)
	}
	if s.Hosts[0].Failures != 2 {
		t.Errorf("failures = %d, want 2", s.Hosts[0].Failures)
	}
}

func TestTextAndJSONReportsAgree(t *testing.T) {
	s := Analyse(loadFixture(t), 17, DefaultThresholds())
	var text bytes.Buffer
	if err := s.WriteText(&text); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"lines read", "203.0.113.7", "ADDRESS", "logged in after"} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("text report is missing %q:\n%s", want, text.String())
		}
	}

	var js bytes.Buffer
	if err := s.WriteJSON(&js); err != nil {
		t.Fatal(err)
	}
	var back Summary
	if err := json.Unmarshal(js.Bytes(), &back); err != nil {
		t.Fatalf("json does not round-trip: %v", err)
	}
	if len(back.Hosts) != len(s.Hosts) || back.Events != s.Events {
		t.Errorf("json lost data: %+v", back)
	}
}

func TestEmptyLogIsNotAnError(t *testing.T) {
	s := Analyse(nil, 0, DefaultThresholds())
	var text bytes.Buffer
	if err := s.WriteText(&text); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text.String(), "No sshd authentication events found") {
		t.Errorf("empty report should say so:\n%s", text.String())
	}
}

func TestAnalyseGroupsSudoByAccount(t *testing.T) {
	events := []Event{
		{Kind: "sudo", User: "deploy", Target: "root", Command: "/bin/systemctl restart nginx"},
		{Kind: "sudo", User: "deploy", Target: "root", Command: "/usr/bin/apt update"},
		{Kind: "sudo_failed", User: "deploy"},
	}
	s := Analyse(events, 3, DefaultThresholds())
	if len(s.Privileged) != 1 {
		t.Fatalf("privileged = %+v", s.Privileged)
	}
	u := s.Privileged[0]
	if u.User != "deploy" || u.Count != 2 || u.Failures != 1 {
		t.Errorf("got %+v", u)
	}
	if len(u.Commands) != 2 || len(u.Targets) != 1 {
		t.Errorf("commands = %v targets = %v", u.Commands, u.Targets)
	}

	var text bytes.Buffer
	if err := s.WriteText(&text); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text.String(), "PRIVILEGED COMMANDS") {
		t.Errorf("report does not mention sudo:\n%s", text.String())
	}
}

func TestAnalyseRepeatsOfTheSameCommandAreCollapsed(t *testing.T) {
	events := []Event{
		{Kind: "sudo", User: "ops", Target: "root", Command: "/usr/bin/id"},
		{Kind: "sudo", User: "ops", Target: "root", Command: "/usr/bin/id"},
	}
	s := Analyse(events, 2, DefaultThresholds())
	if len(s.Privileged) != 1 || len(s.Privileged[0].Commands) != 1 {
		t.Errorf("privileged = %+v", s.Privileged)
	}
	if s.Privileged[0].Count != 2 {
		t.Errorf("count = %d", s.Privileged[0].Count)
	}
}

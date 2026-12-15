package main

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"
	"time"
)

// Thresholds decide when an address is worth a human's attention. They are
// flags because the right number depends on the host: 10 failures is noise on
// an internet-facing jump box and an incident on an internal build server.
type Thresholds struct {
	BruteForce   int // failures from one address before it is called a brute force
	SuccessAfter int // failures before a success that make the success suspicious
	UserEnum     int // distinct usernames from one address before it is called enumeration
}

func DefaultThresholds() Thresholds {
	return Thresholds{BruteForce: 10, SuccessAfter: 5, UserEnum: 5}
}

// HostReport is one source address and everything the log says about it.
type HostReport struct {
	IP        string         `json:"ip"`
	Failures  int            `json:"failures"`
	Successes int            `json:"successes"`
	Invalid   int            `json:"invalid_user_attempts"`
	Users     map[string]int `json:"users,omitempty"`
	Accounts  []string       `json:"accounts_logged_in,omitempty"`
	Methods   []string       `json:"methods,omitempty"`
	FirstSeen time.Time      `json:"first_seen"`
	LastSeen  time.Time      `json:"last_seen"`
	Alerts    []string       `json:"alerts,omitempty"`
}

// PrivilegedUse is one account's sudo activity.
type PrivilegedUse struct {
	User     string   `json:"user"`
	Targets  []string `json:"ran_as,omitempty"`
	Commands []string `json:"commands,omitempty"`
	Count    int      `json:"commands_run"`
	Failures int      `json:"auth_failures"`
}

// Summary is the whole report.
type Summary struct {
	Lines      int             `json:"lines_read"`
	Events     int             `json:"auth_events"`
	FirstEvent time.Time       `json:"first_event"`
	LastEvent  time.Time       `json:"last_event"`
	Hosts      []HostReport    `json:"hosts"`
	Privileged []PrivilegedUse `json:"sudo,omitempty"`
	Notes      []string        `json:"notes,omitempty"`
}

// Analyse groups the events by source address and applies the rules.
func Analyse(events []Event, totalLines int, th Thresholds) Summary {
	byIP := map[string]*HostReport{}
	users := map[string]map[string]struct{}{}
	methods := map[string]map[string]struct{}{}
	accounts := map[string]map[string]struct{}{}

	s := Summary{Lines: totalLines, Events: len(events)}
	sudo := map[string]*PrivilegedUse{}
	for _, ev := range events {
		if s.FirstEvent.IsZero() || ev.Time.Before(s.FirstEvent) {
			s.FirstEvent = ev.Time
		}
		if ev.Time.After(s.LastEvent) {
			s.LastEvent = ev.Time
		}
		if ev.Kind == "sudo" || ev.Kind == "sudo_failed" {
			// sudo lines carry no address, so they are grouped by account
			// instead of by source host.
			u := sudo[ev.User]
			if u == nil {
				u = &PrivilegedUse{User: ev.User}
				sudo[ev.User] = u
			}
			if ev.Kind == "sudo_failed" {
				u.Failures++
			} else {
				u.Count++
				if ev.Target != "" {
					u.Targets = appendUnique(u.Targets, ev.Target)
				}
				if ev.Command != "" {
					u.Commands = appendUnique(u.Commands, ev.Command)
				}
			}
			continue
		}
		ip := canonicalIP(ev.IP)
		if ip == "" {
			continue
		}
		h := byIP[ip]
		if h == nil {
			h = &HostReport{IP: ip, Users: map[string]int{}, FirstSeen: ev.Time, LastSeen: ev.Time}
			byIP[ip] = h
			users[ip] = map[string]struct{}{}
			methods[ip] = map[string]struct{}{}
			accounts[ip] = map[string]struct{}{}
		}
		if ev.Time.Before(h.FirstSeen) {
			h.FirstSeen = ev.Time
		}
		if ev.Time.After(h.LastSeen) {
			h.LastSeen = ev.Time
		}
		switch ev.Kind {
		case "failed":
			h.Failures++
			if ev.Invalid {
				h.Invalid++
			}
			if ev.User != "" {
				h.Users[ev.User]++
				users[ip][ev.User] = struct{}{}
			}
		case "accepted":
			h.Successes++
			if ev.User != "" {
				accounts[ip][ev.User] = struct{}{}
			}
			if ev.Method != "" {
				methods[ip][ev.Method] = struct{}{}
			}
		case "invalid":
			h.Invalid++
			if ev.User != "" {
				h.Users[ev.User]++
				users[ip][ev.User] = struct{}{}
			}
		}
	}

	for ip, h := range byIP {
		if h.Failures >= th.BruteForce {
			h.Alerts = append(h.Alerts, fmt.Sprintf("%d failed logins", h.Failures))
		}
		if h.Successes > 0 && h.Failures >= th.SuccessAfter {
			h.Alerts = append(h.Alerts, fmt.Sprintf("logged in after %d failures", h.Failures))
		}
		if len(users[ip]) >= th.UserEnum {
			h.Alerts = append(h.Alerts, fmt.Sprintf("tried %d distinct usernames", len(users[ip])))
		}
		for m := range methods[ip] {
			h.Methods = append(h.Methods, m)
		}
		for a := range accounts[ip] {
			h.Accounts = append(h.Accounts, a)
		}
		sort.Strings(h.Methods)
		sort.Strings(h.Accounts)
		s.Hosts = append(s.Hosts, *h)
	}

	for _, u := range sudo {
		s.Privileged = append(s.Privileged, *u)
	}
	sort.Slice(s.Privileged, func(i, j int) bool {
		if s.Privileged[i].Count != s.Privileged[j].Count {
			return s.Privileged[i].Count > s.Privileged[j].Count
		}
		return s.Privileged[i].User < s.Privileged[j].User
	})

	// An address that got in is the first thing a human should look at, then
	// the ones with alerts, then the noisy rest by volume.
	sort.Slice(s.Hosts, func(i, j int) bool {
		a, b := s.Hosts[i], s.Hosts[j]
		if (a.Successes > 0) != (b.Successes > 0) {
			return a.Successes > 0
		}
		if len(a.Alerts) != len(b.Alerts) {
			return len(a.Alerts) > len(b.Alerts)
		}
		if a.Failures != b.Failures {
			return a.Failures > b.Failures
		}
		return a.IP < b.IP
	})
	return s
}

// WriteText prints the report a human reads in a terminal.
func (s Summary) WriteText(w io.Writer) error {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "lines read\t%d\n", s.Lines)
	fmt.Fprintf(tw, "auth events\t%d\n", s.Events)
	if !s.FirstEvent.IsZero() {
		fmt.Fprintf(tw, "window\t%s to %s\n", s.FirstEvent.Format(time.RFC3339), s.LastEvent.Format(time.RFC3339))
	}
	fmt.Fprintf(tw, "source addresses\t%d\n\n", len(s.Hosts))
	if err := tw.Flush(); err != nil {
		return err
	}

	if len(s.Hosts) == 0 && len(s.Privileged) == 0 {
		_, err := fmt.Fprintln(w, "No sshd authentication events found.")
		return err
	}

	tw = tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	if len(s.Hosts) > 0 {
		fmt.Fprintln(tw, "ADDRESS\tFAIL\tOK\tINVALID\tACCOUNTS\tUSERS\tLAST SEEN\tFLAGS")
	}
	for _, h := range s.Hosts {
		accounts := "-"
		if len(h.Accounts) > 0 {
			accounts = strings.Join(h.Accounts, ",")
		}
		flags := "-"
		if len(h.Alerts) > 0 {
			flags = strings.Join(h.Alerts, "; ")
		}
		fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%s\t%d\t%s\t%s\n",
			h.IP, h.Failures, h.Successes, h.Invalid, accounts, len(h.Users),
			h.LastSeen.Format("2006-01-02 15:04:05"), flags)
	}
	if err := tw.Flush(); err != nil {
		return err
	}

	if len(s.Privileged) > 0 {
		fmt.Fprintf(w, "\nPRIVILEGED COMMANDS\n")
		for _, u := range s.Privileged {
			line := fmt.Sprintf("  %-20s %d commands", u.User, u.Count)
			if len(u.Targets) > 0 {
				line += " as " + strings.Join(u.Targets, ",")
			}
			if u.Failures > 0 {
				line += fmt.Sprintf(", %d failed auth", u.Failures)
			}
			fmt.Fprintln(w, line)
			for _, c := range u.Commands {
				fmt.Fprintf(w, "  %-20s %s\n", "", c)
			}
		}
	}

	for _, n := range s.Notes {
		fmt.Fprintf(w, "\nnote: %s\n", n)
	}
	return nil
}

// WriteJSON prints the same report for something else to read.
func (s Summary) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(s)
}

// appendUnique adds a value the first time it appears, keeping the report from
// repeating the same command a hundred times.
func appendUnique(list []string, value string) []string {
	for _, existing := range list {
		if existing == value {
			return list
		}
	}
	return append(list, value)
}

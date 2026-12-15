// sshtriage reads sshd logs and says which addresses to look at first.
package main

import (
	"flag"
	"fmt"
	"os"
	"time"
)

func main() {
	var (
		jsonOut = flag.Bool("json", false, "print the report as JSON")
		brute   = flag.Int("brute", 0, "failures from one address before it is flagged (default 10)")
		after   = flag.Int("after", 0, "failures before a successful login that make it suspicious (default 5)")
		enum    = flag.Int("enum", 0, "distinct usernames from one address before it is flagged (default 5)")
		now     = flag.String("now", "", "assume this date (YYYY-MM-DD) for log lines that carry no year")
	)
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "usage: sshtriage [flags] logfile [logfile...]\n\n")
		fmt.Fprintf(flag.CommandLine.Output(), "Reads sshd authentication lines and reports, per source address, the\n")
		fmt.Fprintf(flag.CommandLine.Output(), "failed and successful logins, the accounts involved and what looks wrong.\n")
		fmt.Fprintf(flag.CommandLine.Output(), "Reads standard input when no file is given.\n\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	if *showVersion {
		fmt.Println(version)
		return
	}

	th := DefaultThresholds()
	if *brute > 0 {
		th.BruteForce = *brute
	}
	if *after > 0 {
		th.SuccessAfter = *after
	}
	if *enum > 0 {
		th.UserEnum = *enum
	}

	base := time.Now()
	if *now != "" {
		t, err := time.Parse("2006-01-02", *now)
		if err != nil {
			fmt.Fprintf(os.Stderr, "sshtriage: -now wants YYYY-MM-DD: %v\n", err)
			os.Exit(2)
		}
		base = t
	}

	files := flag.Args()
	var events []Event
	total := 0
	if len(files) == 0 {
		ev, n, err := ParseFile(os.Stdin, base)
		if err != nil {
			fmt.Fprintf(os.Stderr, "sshtriage: reading stdin: %v\n", err)
			os.Exit(1)
		}
		events, total = ev, n
	}
	for _, name := range files {
		f, err := os.Open(name)
		if err != nil {
			fmt.Fprintf(os.Stderr, "sshtriage: %v\n", err)
			os.Exit(1)
		}
		ev, n, err := ParseFile(f, base)
		f.Close()
		if err != nil {
			fmt.Fprintf(os.Stderr, "sshtriage: reading %s: %v\n", name, err)
			os.Exit(1)
		}
		events = append(events, ev...)
		total += n
	}

	summary := Analyse(events, total, th)
	if total > 0 && len(events) == 0 {
		summary.Notes = append(summary.Notes, "no sshd authentication lines were recognised; check that this is an sshd log and not a shell history")
	}
	if summary.Events > 0 && summary.FirstEvent.Year() == base.Year() {
		summary.Notes = append(summary.Notes, "log lines without a year were dated using the current year; pass -now to pin a different one")
	}

	if *jsonOut {
		if err := summary.WriteJSON(os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "sshtriage: %v\n", err)
			os.Exit(1)
		}
		return
	}
	if err := summary.WriteText(os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "sshtriage: %v\n", err)
		os.Exit(1)
	}
}

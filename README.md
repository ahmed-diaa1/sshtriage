# sshtriage

Someone hands you an `auth.log` and asks what happened. The answer is usually in the first few lines of `grep`, but which `grep` depends on the question: who is hammering the box, did any of them get in, which accounts were guessed, and is the noise coming from one address or fifty. Everyone rewrites that pipeline under time pressure and gets a slightly different answer.

sshtriage reads sshd authentication lines and prints one row per source address: failures, successes, accounts that logged in, how many usernames were tried, and a flag on the rows that deserve attention first.

```
$ sshtriage /var/log/auth.log
lines read        17
auth events       15
window            2026-01-02T03:04:05Z to 2026-01-02T09:30:00Z
source addresses  3

ADDRESS        FAIL  OK  INVALID  ACCOUNTS  USERS  LAST SEEN            FLAGS
203.0.113.7    10    1   6        root      6      2026-01-02 03:05:02  10 failed logins; logged in after 10 failures; tried 6 distinct usernames
198.51.100.22  1     1   0        deploy    1      2026-01-02 07:12:01   -
192.0.2.55     0     0   0        -         0      2026-01-02 09:30:00   -
```

```
PRIVILEGED COMMANDS
  deploy               2 commands as root, 1 failed auth
                       /bin/systemctl restart nginx
                       /usr/bin/apt update
```

That first row of the table is the whole point. Ten failures, six usernames, and then a successful root login from the same address: the spray worked, and everything after it in the log is the intruder's session.

## Building it

```
go build -o sshtriage .
```

No dependencies outside the standard library, so there is nothing to install and nothing to keep updated.

## Using it

```
sshtriage [flags] logfile [logfile...]
cat auth.log | sshtriage
sshtriage -json /var/log/auth.log | jq '.hosts[0]'
```

Flags:

| Flag | Default | Meaning |
|---|---|---|
| `-json` | off | print the report as JSON instead of a table |
| `-brute` | 10 | failures from one address before it is flagged |
| `-after` | 5 | failures before a successful login that make the success suspicious |
| `-enum` | 5 | distinct usernames from one address before it is flagged |
| `-now` | today | the date to assume for log lines that carry no year |
| `-version` | off | print the version and exit |

The thresholds are flags because the right number depends on the host. Ten failures is background noise on an internet-facing jump box and worth a call on an internal build server.

## What it recognises

The three shapes sshd lines come in, because all three turn up in practice:

```
Jan  2 03:04:05 web01 sshd[1201]: Failed password for root from 203.0.113.7 port 51462 ssh2
2026-01-02T03:04:05.123456+00:00 web01 sshd[1201]: Failed password for root from 203.0.113.7 port 51462 ssh2
sshd[42]: Accepted password for root from 203.0.113.9 port 1 ssh2
```

and these messages within them:

- `Failed password for <user>` and `Failed password for invalid user <user>`
- `Accepted password|publickey|keyboard-interactive/pam for <user>`
- `Invalid user <user> from <ip>`
- `Connection closed by <ip>` and `Disconnected from <ip>`, counted so a noisy scanner with no login attempts still shows up

and, from the same log file, sudo:

- `sudo: user : TTY=... ; USER=root ; COMMAND=/bin/...`, grouped by the account that ran it, with the commands and any failed sudo authentication

Addresses are normalised, so `2001:db8::1` and `2001:0db8:0:0:0:0:0:1` are one host and not two.

## The rules

Three, each one a sentence you can argue with:

1. An address with at least `-brute` failures is flagged, because that is a spray.
2. An address that logs in after at least `-after` failures is flagged, because that is a spray that worked. This is the flag that matters most and the one a failure count alone will never show you.
3. An address that tries at least `-enum` distinct usernames is flagged, because that is username enumeration rather than one person mistyping a password.

Rows are ordered by what a human should read first: any address that logged in, then the flagged ones, then the rest by volume. Within the table the `ACCOUNTS` column lists what actually logged in, which is the difference between "someone tried" and "someone is in".

## Limits

The year is missing from RFC 3164 timestamps, so lines in that format are dated with the current year unless `-now` says otherwise. A log that spans a new year boundary will therefore sort its January lines into the wrong year. The report prints a note when it has assumed a year.

sshd and sudo are parsed. `pam_unix` session lines, cron, and the output of `last` or `lastb` are not, and the tool does not read wtmp or journald's binary format. Export the log to a file first.

Nothing here correlates across hosts, and nothing is looked up against threat intelligence. It is a triage aid for one host's log, meant to be read in the first five minutes, not a SIEM.

## Tests

```
go test ./...
```

The parser tests cover each line shape, the lines that must be ignored, timestamp handling and the total line count. The report tests cover grouping, each of the three rules, the thresholds being honoured, IPv6 normalisation, the empty log, and the JSON round-trip. `testdata/auth.log` is a small synthetic log with a spray that succeeds, a clean publickey login and a scanner that never tries a password.

## Licence

No licence yet. If you want to use this, open an issue and I will add one.

# Port Check

A command-line tool that checks which TCP ports on a computer answer, tells open, closed and filtered apart, reads what each service says first, and saves a log of every scan.

**Built for:** Workora Cyber Security, Task 2 (Port Status Checker)

## Practice scan output

```
Port Check: 127.0.0.1 (this computer), 11 ports, timeout 3 s, 200 at a time

PORT   STATE     SERVICE      TIME  BANNER
6100   closed    -           0.00s
6101   open      -           0.00s  SSH-2.0-PracticeSSH_1.0
6102   open      -           0.00s  220 Practice FTP service ready
6103   open      -           0.00s  220 mail.practice.test ESMTP Practice ready
6104   open      -           0.00s  HTTP/1.0 200 OK (PracticeWeb/1.0)
6105   open      -           0.00s
6106   closed    -           0.00s
6107   closed    -           0.00s
6108   closed    -           0.00s
6109   closed    -           0.00s
6110   closed    -           0.00s

11 ports in 2.0 seconds: 5 open, 6 closed, 0 filtered, 0 errors
Log saved to scan-log.txt
```

## What it does

- Reads ports and ranges such as 22,80,8000-8010, and names any mistake in them
- Says whether the target is this computer, the local network or the internet, and asks for permission before it scans the internet
- Tries up to 500 ports at the same time, with a timeout for each
- Tells open, closed and filtered apart, and reports other network errors with their reason
- Reads what each open port says first (its banner) and makes it safe to print
- Saves a log with the time, the target, the settings, the totals and every port that answered

## Run it

1. Install Python 3.10 or newer.
2. Start the practice services: `python practice_server.py`, and leave that terminal open.
3. In a second terminal, scan them: `python portcheck.py 127.0.0.1 --ports 6100-6110 --banner --log scan-log.txt`.
4. Run the checks: `python check.py`.

## How I checked it

- `python check.py` runs the checks that came with the task.
- Also tried: `--ports 80,http` is rejected and names `http`; with the practice services stopped, ports 6101-6105 show closed; scanning 203.0.113.5 without `--i-have-permission` is refused.

### Check results

```
Checking your code

  PASS  The practice services start and greet whoever connects (done for you)
  PASS  port_ranges(), summary() and table() lay out the results (done for you)
  PASS  parse_ports(): single ports, lists and ranges, sorted, each port once
  PASS  parse_ports(): a bad piece is a ValueError that names it
  PASS  resolve(): this computer, the local network or the internet
  PASS  probe(): connected is open, refused is closed, no answer is filtered
  PASS  probe(): other network errors are error with the reason; the time and service are kept
  PASS  probe() on this computer: a listening port is open, a free port is closed
  PASS  scan(): many ports at the same time, returned in port order
  PASS  scan(): one worker still works, and no ports means no results
  PASS  clean_banner(): the first line with text, printable and at most 60 characters
  PASS  clean_banner(): web servers add their name; control codes become harmless
  PASS  scan() with banners on reads what each practice service says
  PASS  write_log(): the start time with its time zone, the target, the settings and the totals
  PASS  write_log(): one line per open, filtered or error port; closed ports as ranges
  PASS  portcheck.py scans the practice services, saves a log, and asks before scanning the internet

16 of 16 checks passed.
Your code does everything the checker tests. Now work through the test plan in the guide.
```

## Use it responsibly

I scan only my own computer, or a machine I have written permission to test. The tool asks for --i-have-permission before it scans an address on the internet, and the practice services listen on 127.0.0.1 only.

## What this project taught me

This project shows how a TCP connection attempt tells open, closed and filtered ports apart, and how threads let many ports be checked at once. The trickier parts are choosing a timeout and cleaning banners so they are safe to print. A next step would be to add IPv6 support.

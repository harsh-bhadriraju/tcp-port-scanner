# Interview preparation: TCP Port Scanner

A study guide for explaining this project. Keep the code open next to it and find every part that is mentioned.

## 1. What problem does it solve?

You cannot protect a service that you have forgotten. This tool shows which TCP ports are open and what answers there.

## 2. Why did I build it?

Write this answer in your own words, because an interviewer will notice a memorized one. Two honest starting points: what did you find when you scanned your own computer? Compare the result with nmap.

## 3. How does the architecture work?

`cli.py` checks the input and the permission. `scanner.py` connects to the ports with many threads and returns results. The report functions write text, JSON or CSV.

## 4. Important components

- **`scanner.py`** All network code, without printing.
- **`cli.py`** Options, safety check and reports.

## 5. Important functions

- **`parse_ports()`** Turns `22,80,8000-8010` into numbers and rejects mistakes.
- **`is_local_target()`** Decides whether `--authorized` is needed.
- **`scan_port()`** Connects and translates the result into open, closed or filtered.
- **`read_banner()`** Waits for a greeting, then sends one harmless HTTP request.
- **`scan()`** Runs many checks at the same time.

## 6. Detection logic

A completed connection means open. A refusal means closed, because a computer answered. No answer within the timeout means filtered, often by a firewall.

## 7. Technologies and reasons

- **socket:** Shows what really happens, without a library in between.
- **ThreadPoolExecutor:** The program mostly waits for the network, so threads help a lot.
- **argparse:** Standard command line options.

## 8. Which security problems does it address?

It helps to find exposed services and clear text protocols. It does not look for vulnerabilities.

## 9. Limitations

- TCP only
- A full connect scan is easy to see in logs
- No operating system detection
- A slow network can look like a firewall

## 10. What would I improve next?

Compare two reports to show newly opened ports, which is useful for regular checks.

## 11. Ten interview questions

**1. What is the difference between closed and filtered?**

Closed means that a host answered with a refusal. Filtered means no answer, usually because a firewall dropped the packet.

**2. Connect scan or SYN scan?**

A connect scan finishes the handshake and needs no special rights. A SYN scan stops halfway, needs raw sockets and is a little quieter.

**3. Why threads and not processes?**

The work is waiting for the network, not calculating, so Python's global lock is no problem.

**4. What is a banner?**

Text that a service sends about itself, for example `SSH-2.0-OpenSSH_9.6`.

**5. Can banners be trusted?**

No. They can be changed. They can also contain control characters, so those are removed before printing.

**6. Is port scanning legal?**

It depends on the country and on permission. I only scan systems that I own or have written permission for.

**7. Why does the tool ask for `--authorized`?**

To make a mistake less likely. It is a reminder, not real protection.

**8. How would a defender notice this scan?**

Many connections from one address to many ports in a short time. My network-ids project detects similar traffic.

**9. What is missing compared with nmap?**

UDP, SYN scans, operating system detection and a large service database.

**10. How do you test a scanner without scanning anyone?**

The tests start small servers on the local computer and scan those.

## 12. Five changes to make yourself

1. Add an option that scans only the 20 most common ports.
2. Show how long each connection took.
3. Write a script that compares two JSON reports.
4. Add a delay option for slower scans, and explain why it matters.
5. Scan a virtual machine before and after enabling its firewall.

Commit each change yourself, with a message that says what you changed and why.

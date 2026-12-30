# DNSAutomation

Scripts for automating DNS work.

## dns-precheck.py

Runs DNS checks on a list of names before and after a DNS change, and compares the two runs. It only reads DNS and never changes a record.

For each name it:

- looks up the A, AAAA, CNAME, MX, TXT, NS and SOA records, on one or more DNS servers, and flags servers that give different answers
- finds the zone the name belongs to and contacts each of the zone's name servers over UDP and TCP, to check that each one is authoritative
- checks that all name servers return the same SOA serial
- saves the results as JSON, so a later run can be compared with them

### Setup

Requires Python 3.8 or later.

```
pip install -r requirements.txt
```

### Usage

Put the names to check in `domains.txt`, one per line. Blank lines and lines starting with `#` are ignored.

```
python dns-precheck.py -f domains.txt                        # use the system DNS servers
python dns-precheck.py -f domains.txt -r 10.1.1.1            # ask a specific server, e.g. Infoblox
python dns-precheck.py -f domains.txt -r 10.1.1.1 8.8.8.8    # compare two servers
python dns-precheck.py -f domains.txt -t A AAAA CNAME        # only these record types
python dns-precheck.py www.example.com mail.example.com      # names on the command line
```

Before and after a change:

```
python dns-precheck.py -f domains.txt --save pre.json        # before the change
python dns-precheck.py -f domains.txt --compare pre.json     # after: lists records that changed
```

| Option | Meaning |
|---|---|
| `-f FILE` | file with one name per line |
| `-r IP [IP ...]` | DNS servers to query (default: the system's) |
| `-t TYPE [TYPE ...]` | record types to look up |
| `--timeout SEC` | seconds to wait for each query (default 3) |
| `--port N` | DNS port (default 53) |
| `--workers N` | how many names to check at once (default 10) |
| `--ipv6` | also test name servers over IPv6 |
| `--save FILE` | save the results as JSON |
| `--compare FILE` | compare this run with a saved one |

Exit codes: `0` no failures, `1` at least one check failed, `2` usage or input error.

On Windows, when `-r` is not given, the script only uses the DNS servers of network adapters that are connected. Servers left behind by disconnected adapters, such as an old VPN, are skipped.

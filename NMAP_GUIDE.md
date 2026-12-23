# ft_nmap study guide: nmap and the network behind it

This guide explains what you need to know to understand this project and defend
it. Read it in order the first time. Later, use section 13 (defense questions)
and section 14 (cheat sheet) to revise.

## Contents

1. [What a port scanner does](#1-what-a-port-scanner-does)
2. [Network basics](#2-network-basics)
3. [The IPv4 header](#3-the-ipv4-header)
4. [TCP](#4-tcp)
5. [UDP](#5-udp)
6. [ICMP](#6-icmp)
7. [Port states](#7-port-states)
8. [The six scans](#8-the-six-scans)
9. [The real nmap command](#9-the-real-nmap-command)
10. [How ft_nmap works, step by step](#10-how-ft_nmap-works-step-by-step)
11. [Threads and speed](#11-threads-and-speed)
12. [Practice lab](#12-practice-lab)
13. [Defense questions and answers](#13-defense-questions-and-answers)
14. [Cheat sheet](#14-cheat-sheet)

---

## 1. What a port scanner does

A machine has one IP address but runs many network programs. Each program
listens on a **port**, a number from 1 to 65535. A port scanner finds out which
ports have a program behind them.

The method is always the same:

1. Send a packet to a port. This packet is called a **probe**.
2. Look at the reply, or notice that there is none.
3. Deduce the state of the port.

You never ask "are you open?". You send something, and the rules of TCP, UDP and
ICMP force the target to react differently when the port is open, closed or
protected by a firewall. The whole project relies on this idea.

> Only scan your own machines, or machines you have permission to scan.

---

## 2. Network basics

### Layers

A packet is made of headers placed one inside the other:

```text
+-----------------+-------------+------------------+---------+
| Ethernet header | IPv4 header | TCP / UDP / ICMP |  data   |
|    14 bytes     |  20+ bytes  |      header      |         |
+-----------------+-------------+------------------+---------+
```

| Layer | Example | Question it answers | In this project |
|---|---|---|---|
| Link | Ethernet, Wi-Fi, loopback | Which machine on my local network? | Skipped when reading replies |
| Network | IPv4, ICMP | Which machine in the world? | The kernel writes our IP header |
| Transport | TCP, UDP | Which program on that machine? | **We write this header ourselves** |
| Application | HTTP, SSH, DNS | What do the programs say? | Not used: our probes carry no data |

ICMP travels inside IP like TCP and UDP do, but it has no ports. It carries
network error and control messages.

### IP addresses, interfaces and loopback

- An **interface** is a network connection of your machine: `eth0` (cable),
  `wlan0` (Wi-Fi), `lo` (loopback).
- **Loopback** (`127.0.0.1`, interface `lo`) is a virtual interface. A packet
  sent there comes straight back to your machine.
- When you contact **your own** address, even the one of `eth0`, Linux sends the
  packet through `lo`. A capture on `eth0` would see nothing. This is why
  [capture.c](srcs/capture.c) uses `lo` when the target is one of our addresses.

### Hostname, FQDN and DNS

- A **hostname** is a name for a machine: `localhost`, `myserver`.
- An **FQDN** (Fully Qualified Domain Name) is the complete name:
  `www.example.com`.
- **DNS** translates a name into an IP address. We use `getaddrinfo()` with
  `AF_INET`, which means "IPv4 only". If a name has several addresses, we use
  the first one.

### Ports and services

A TCP connection is identified by four values: source IP, source port,
destination IP and destination port. For a web request, the destination port is
80 and the source port is a random high number chosen by the client.

TCP and UDP ports are **separate**: 53/tcp and 53/udp are two different ports.

| Port | Service | Port | Service |
|---|---|---|---|
| 21 | ftp | 80 | http |
| 22 | ssh | 110 | pop3 |
| 23 | telnet | 143 | imap2 (IMAP) |
| 25 | smtp | 443 | https |
| 53 | domain (DNS) | 3306 | mysql |

The names come from the file `/etc/services`, which `getservbyport()` reads.
This is only the **usual** service for that port. If you run SSH on port 80, we
still print `http`. Finding the real program needs version detection
(`nmap -sV`), which is a bonus.

### Byte order

The number 80 is `0x0050` and takes two bytes. Networks send the big byte first
(**big-endian**): `00 50`. Most PCs store the small byte first
(**little-endian**): `50 00`. So we must convert:

| Function | Meaning |
|---|---|
| `htons()` | host to network, 16 bits (ports) |
| `htonl()` | host to network, 32 bits (addresses, sequence numbers) |
| `ntohs()`, `ntohl()` | the opposite direction |

If you forget `htons(80)`, you scan port 20480 (`0x5000`) instead.

---

## 3. The IPv4 header

```text
 0      4      8              16                              31
+------+------+---------------+--------------------------------+
| Ver  | IHL  |      TOS      |          Total length          |
+------+------+---------------+--------------------------------+
|       Identification        | Flags |    Fragment offset     |
+---------------+-------------+--------------------------------+
|      TTL      |  Protocol   |        Header checksum         |
+---------------+-------------+--------------------------------+
|                      Source address                          |
+--------------------------------------------------------------+
|                    Destination address                       |
+--------------------------------------------------------------+
```

The fields that matter here:

- **IHL**: header length, in 4-byte words. `5` means 20 bytes. The header can
  have options, so its size must be **calculated**, never assumed.
- **Protocol**: what comes next. `1` = ICMP, `6` = TCP, `17` = UDP.
- **TTL**: decreases at each router. At 0 the packet is dropped, so packets
  cannot turn around forever.
- **Fragment offset**: used when a big packet is cut in pieces. We ignore
  fragments, because only the first piece contains the ports.

We open our raw sockets without the `IP_HDRINCL` option, so the **kernel builds
this header** when we send. When we receive, we read it ourselves in
`parse_reply()`.

---

## 4. TCP

TCP is **connected** and **reliable**: both sides open a connection first, and
lost data is sent again.

### The TCP header

```text
+-------------------------------+------------------------------+
|          Source port          |       Destination port       |
+-------------------------------+------------------------------+
|                       Sequence number                        |
+--------------------------------------------------------------+
|                    Acknowledgement number                    |
+--------+----------+-----------+------------------------------+
| Offset | Reserved |   Flags   |            Window            |
+--------+----------+-----------+------------------------------+
|           Checksum            |        Urgent pointer        |
+-------------------------------+------------------------------+
```

- **Offset** (`doff`) is the header length in 4-byte words. Our probes have no
  options, so it is 5 (20 bytes).
- **Window** is how much data we can receive. We send 1024.

### The flags

The flags are single bits in byte 13 of the header:

| Flag | Value | Meaning |
|---|---|---|
| FIN | `0x01` | I have finished sending |
| SYN | `0x02` | I want to open a connection |
| RST | `0x04` | Stop: this connection is refused or does not exist |
| PSH | `0x08` | Give the data to the program now |
| ACK | `0x10` | I confirm what I received |
| URG | `0x20` | There is urgent data |

### The three-way handshake

A normal connection to an open port:

```text
client                          server
  | -------- SYN --------------> |   "can we talk?"
  | <------- SYN + ACK --------- |   "yes, and you?"
  | -------- ACK --------------> |   "yes"
  |        connection open       |
```

To a closed port:

```text
client                          server
  | -------- SYN --------------> |
  | <------- RST + ACK --------- |   "nobody is listening here"
```

### The two rules that make the scans work

The TCP standard (RFC 793, now RFC 9293) says:

1. **Closed port:** any packet that is not a RST receives a **RST**.
2. **Open (listening) port:** a packet with no SYN, no ACK and no RST is
   **dropped silently**.

SYN scan uses the handshake. NULL, FIN and XMAS scans use rule 2.

---

## 5. UDP

UDP has **no connection**, no confirmation and no flags. Its header is 8 bytes:

```text
+-------------------------------+------------------------------+
|          Source port          |       Destination port       |
+-------------------------------+------------------------------+
|            Length             |           Checksum           |
+-------------------------------+------------------------------+
```

This makes UDP hard to scan:

- **Closed port:** the target's kernel sends an ICMP "port unreachable" error.
- **Open port:** the program receives our empty packet. It usually does not
  understand it and says **nothing**.
- **Firewall:** the packet is dropped, so also **nothing**.

Silence therefore means "open or filtered", and we cannot tell which.

**ICMP rate limiting:** Linux limits how many ICMP errors it sends to one
machine, to about one per second after a small burst. If you test 200 closed UDP
ports at once, only a few answers come back and the others look
`Open|Filtered`. The program is not broken: the target chose not to answer. The
real nmap slows down for this reason. Loopback does not have this limit.

---

## 6. ICMP

Routers and hosts use ICMP to report problems. We care about **type 3,
destination unreachable**. Its **code** gives the reason:

| Code | Meaning | Our result |
|---|---|---|
| 0 | Network unreachable | Filtered |
| 1 | Host unreachable | Filtered |
| 2 | Protocol unreachable | Filtered |
| 3 | **Port unreachable** | **Closed for UDP**, Filtered for TCP |
| 9, 10 | Network / host prohibited by the administrator | Filtered |
| 13 | Communication prohibited (firewall) | Filtered |

An ICMP error has no ports of its own. How do we know which probe caused it? The
error contains a **copy of the start of our original packet**:

```text
+-----------+-------------+-----------------------+----------------------+
| IP header | ICMP header | copy of OUR IP header | first bytes of OUR   |
|           |   8 bytes   |                       | TCP / UDP header     |
+-----------+-------------+-----------------------+----------------------+
```

The ports are at the start of the TCP/UDP header, so they are in the copy.
`parse_icmp()` reads them there. Also, an ICMP error can come from a **router**
and not from the target, so our filter accepts ICMP from any address.

---

## 7. Port states

| State | Meaning |
|---|---|
| **Open** | A program is listening and answered |
| **Closed** | The machine answered, but no program is listening |
| **Filtered** | Something, usually a firewall, blocks us. We cannot know |
| **Unfiltered** | The port is reachable, but open or closed is unknown (ACK scan only) |
| **Open\|Filtered** | No answer, and for this scan silence can mean both |

**Closed and Filtered are different.** Closed means we received a "no".
Filtered means nobody answered, or we received an "access denied" error.

A firewall can block in two ways:

- **DROP**: throws the packet away silently. We wait until the timeout.
- **REJECT**: refuses with an error, which is an ICMP message by default in
  iptables. We know quickly.

---

## 8. The six scans

### Summary table

| Scan | Flags sent | Open port | Closed port | No reply |
|---|---|---|---|---|
| SYN | SYN | SYN+ACK → Open | RST → Closed | Filtered |
| NULL | none | silence | RST → Closed | Open\|Filtered |
| FIN | FIN | silence | RST → Closed | Open\|Filtered |
| XMAS | FIN+PSH+URG | silence | RST → Closed | Open\|Filtered |
| ACK | ACK | RST → Unfiltered | RST → Unfiltered | Filtered |
| UDP | (no flags) | UDP reply → Open, or silence | ICMP 3/3 → Closed | Open\|Filtered |

For every scan, the other ICMP errors of section 6 give Filtered.

### SYN scan: the most useful one

It is called a "half-open" scan because the handshake never finishes:

```text
us                             target (open port)
 | -------- SYN --------------> |
 | <------- SYN + ACK --------- |   → Open
 | -------- RST --------------> |   sent by OUR KERNEL, not by our code
```

Why does our kernel send a RST? We built the SYN with a raw socket, so the
kernel knows nothing about it. It receives a SYN+ACK for a connection it never
opened, and applies the TCP rules. This suits us: it closes the half-open
connection on the target.

It is the only TCP scan here that can say **Open** with certainty.

### NULL, FIN and XMAS scans

They send packets that make no sense outside a connection. A closed port answers
RST and an open port ignores them. XMAS has its name because the flags are "lit
up like a Christmas tree".

- **Interest:** they can pass some simple firewalls that only block SYN packets.
- **Limit 1:** they can never prove that a port is open.
- **Limit 2:** some systems, like Windows, answer RST in every case. All ports
  then look Closed.

### ACK scan: it tests the firewall, not the port

An unexpected ACK receives a RST from an open port **and** from a closed port.
So it can never say open or closed. It only says whether the packet reached the
machine: a RST means Unfiltered, silence means Filtered.

It is useful against **stateful** firewalls, which remember the connections.
They block an ACK that belongs to no known connection.

### UDP scan

See section 5. It is slow and often uncertain, but some important services
(DNS, DHCP, SNMP) use UDP.

### Combining the results: the conclusion

With several scans, one port has several results. We keep the first one that
matches in this order:

```text
Open > Closed (TCP) > Filtered > Open|Filtered > Closed (UDP) > Unfiltered
```

- **Open** is first: one clear proof is enough.
- **Closed (TCP)** is next: a RST is a real answer.
- **Closed (UDP)** is lower: a closed UDP port says nothing about the TCP port
  with the same number, so it must not hide a filtered TCP port.
- **Unfiltered** is last, because it gives the least information.

The code is `get_conclusion()` in [main.c](srcs/main.c).

---

## 9. The real nmap command

The program must never call nmap. But you can run nmap yourself to **compare**
your results, and you should know its main options.

### Our options and nmap's

| ft_nmap | nmap | Role |
|---|---|---|
| `--ip 10.0.0.1` | `10.0.0.1` | Target |
| `--file ips.txt` | `-iL ips.txt` | Targets from a file |
| `--ports 1-100,443` | `-p 1-100,443` | Ports |
| `--scan SYN` | `-sS` | SYN scan |
| `--scan NULL` | `-sN` | NULL scan |
| `--scan FIN` | `-sF` | FIN scan |
| `--scan XMAS` | `-sX` | XMAS scan |
| `--scan ACK` | `-sA` | ACK scan |
| `--scan UDP` | `-sU` | UDP scan |
| `--speedup 100` | no equivalent (`-T4` is the closest) | Speed |

### Other nmap options to know

| Option | Role |
|---|---|
| `-Pn` | Do not check first if the host is alive. **Use it to compare with ft_nmap**, which never checks |
| `-n` | No reverse DNS |
| `-sT` | Scan with a normal `connect()`. Needs no root, but opens full connections |
| `-sn` | Only find live hosts, no port scan |
| `-sV` | Detect the version of the services |
| `-O` | Detect the operating system |
| `-T0` to `-T5` | Speed, from very slow to very aggressive |
| `--reason` | Show **why** a port has its state (`syn-ack`, `reset`, `no-response`) |
| `--packet-trace` | Show each packet sent and received |

`--reason` and `--packet-trace` are the best options for learning.

### Comparing both programs

```sh
sudo nmap -Pn -n -sS -p 20-100 --reason 127.0.0.1
sudo ./ft_nmap --ip 127.0.0.1 --ports 20-100 --scan SYN
```

nmap groups the boring ports in one line ("Not shown: 80 closed ports"). We
print them all.

### Main differences

| | nmap | ft_nmap |
|---|---|---|
| Default ports | The 1000 most common | 1-1024 |
| Default scan | SYN as root, connect otherwise | All six |
| Checks if the host is alive | Yes | No |
| How it is fast | Many probes in flight, with a speed that adapts | Several threads, one probe each at a time |
| Timeout | Adapts to the network | Fixed |

---

## 10. How ft_nmap works, step by step

```text
parse_args.c   read the options, resolve the names
     |
  main.c       for each target: start the timer, scan, print the tables
     |
 threads.c     give the jobs (port + scan type) to the workers
     |
  scan.c       one job: send, wait, retry, decide
   /    \
packet.c  capture.c
 build     pcap: capture
 and send  and read replies
```

### Step 1: find our source address

`get_source_ip()` in [packet.c](srcs/packet.c) calls `connect()` on a UDP socket,
then `getsockname()`. A UDP `connect()` sends **no packet**: the kernel only
chooses the route and the source address. We need this address for the checksum.

### Step 2: open the capture

`scanner_init()` in [capture.c](srcs/capture.c) prepares libpcap:

| Call | Role |
|---|---|
| `pcap_findalldevs` | Find the interface that has our address |
| `pcap_create`, `pcap_activate` | Open the capture on this interface |
| `pcap_set_immediate_mode` | Give us packets at once instead of in groups |
| `pcap_datalink` | Give the type of link header, to know how many bytes to skip |
| `pcap_setnonblock` | Never block while reading |
| `pcap_compile`, `pcap_setfilter` | Install the filter |

The capture is opened **before** sending. Otherwise a fast reply could arrive
while nobody is listening.

The filter is written in the **BPF** language, the same as tcpdump:

```text
icmp or (src host 10.0.0.1 and (tcp or udp) and dst portrange 33000-33127)
```

The **kernel** applies it, so useless packets never reach our program.

### Step 3: build the probe

A **raw socket** (`SOCK_RAW`) lets us write the TCP or UDP header ourselves. A
normal socket cannot send a lone FIN or a packet without flags.

`build_tcp()` fills the 20 bytes and sets the flags of the scan. Raw sockets need
**root** (or the `CAP_NET_RAW` capability), because they allow forged packets.

### Step 4: compute the checksum

The checksum detects damaged packets. A target silently drops a packet with a
wrong checksum, and we would believe that the port is filtered.

1. Set the checksum field to 0.
2. Add all the 16-bit words.
3. If the sum is more than 16 bits, add the extra part back.
4. Invert all the bits.

```text
0xF000 + 0x2001 = 0x11001
0x1001 + 0x1    = 0x1002
~0x1002         = 0xEFFD
```

For TCP and UDP, the sum also includes a **pseudo-header**: source IP,
destination IP, a zero byte, protocol and length. It is **never sent**. It lets
the target detect a packet delivered to the wrong address.

In UDP, a checksum of 0 means "no checksum". If the result is 0, we send
`0xFFFF`.

### Step 5: wait for the reply

`wait_reply()` uses `poll()` with our own deadline. pcap also has a read timeout,
but it does not guarantee a return when no packet arrives, so the program could
hang.

### Step 6: recognise OUR reply

The capture can see other traffic. `parse_reply()` checks the following:

1. It is a valid, non-fragmented IPv4 packet.
2. It comes from the target and goes to our address.
3. Its source port is the scanned port.
4. Its destination port is our source port.

Each new probe uses another source port, so a late reply to an old probe is not
taken for the current one. Every length is checked **before** reading, because a
short packet could otherwise make us read outside the buffer.

### Step 7: retry, then decide

Packets can get lost, so we send each probe up to twice:

| Scan | Wait per try | Total for a silent port |
|---|---|---|
| TCP scans | 500 ms | 1 s |
| UDP | 1000 ms | 2 s |

After that, `no_reply_result()` gives Filtered or Open|Filtered, as in the table
of section 8.

---

## 11. Threads and speed

### Why threads help

Scanning is mostly **waiting**. While one thread waits, the others can work. The
gain does not come from the processor: 250 threads are useful even with 4 cores.

An example with 1024 silent ports and a SYN scan (1 s per port):

| Threads | Calculation | Time |
|---|---|---|
| 0 | 1024 × 1 s | about 17 min |
| 250 | 1024 / 250, so 5 rounds of 1 s | about 5 s |

If the target answers at once, the scan is fast even without threads.

### How the work is shared

- A **job** is one port with one scan type. 1024 ports × 6 scans = 6144 jobs.
- Each worker takes the next job, scans, writes the result, and starts again.
  A slow port only blocks one worker.
- `--speedup 0` runs the same code in the main thread, without creating any.

### What is shared, what is not

| Data | Protection |
|---|---|
| `next_job`, `error` | The **mutex** `lock` |
| `results` | None needed: each job writes in its own slot |
| pcap handle, raw sockets | None needed: each thread has its own |
| Source ports | None needed: each thread has its own range |

Source ports 33000 to 64999 are divided between the threads. With 250 threads,
each one has 128 ports.

**Race condition:** without the mutex, two threads could read `next_job = 5` at
the same time and do the same job. The mutex allows one thread at a time.

**Deadlock:** threads that wait for each other forever. We have only one mutex
and we never wait for the network while holding it, so this cannot happen here.

---

## 12. Practice lab

Everything runs on your own machine. Use several terminals.

### Lab 1: open and closed

```sh
python3 -m http.server 8000
```

```sh
sudo ./ft_nmap --ip 127.0.0.1 --ports 8000-8001 --speedup 12
```

Port 8000 must be Open and 8001 Closed. Look at ACK: it says Unfiltered for
both.

### Lab 2: see the packets

Start the capture first, then run the scan again in another terminal:

```sh
sudo tcpdump -i lo -n 'port 8000 or port 8001 or icmp'
```

tcpdump shows the flags in brackets:

| tcpdump | Flags |
|---|---|
| `[S]` | SYN |
| `[S.]` | SYN+ACK (the dot means ACK) |
| `[R]`, `[R.]` | RST, RST+ACK |
| `[F]` | FIN |
| `[FPU]` | XMAS |
| `[none]` | NULL |
| `[.]` | ACK |

Find the RST that our kernel sends after `[S.]`. tcpdump can also show
"incorrect" checksums on `lo` for packets from the kernel. This is normal: the
kernel does not finish the checksum on loopback.

### Lab 3: a firewall

```sh
sudo iptables -A INPUT -i lo -p tcp --dport 8000 -j DROP
sudo ./ft_nmap --ip 127.0.0.1 --ports 8000 --speedup 6
sudo iptables -D INPUT -i lo -p tcp --dport 8000 -j DROP
```

The port is now Filtered, although the server still runs. The last line removes
the rule: **do not forget it**. Then try again with
`-j REJECT --reject-with icmp-admin-prohibited` in place of `-j DROP`, and
notice that the scan is much faster.

### Lab 4: speed

Put the DROP rule back on a range (`--dport 8000:8050`), then compare the times
with `--scan SYN` and `--speedup 0`, `10` and `50`. Remove the rule afterwards.

### Lab 5: your own IP

```sh
ip -4 addr
```

Scan the address of your real interface. Run tcpdump on `lo`, then on the real
interface: the packets are only on `lo`.

---

## 13. Defense questions and answers

**Why does the program need root?**
Raw sockets and packet capture are privileged. They allow forging packets and
reading traffic.

**Why use pcap and not `recv()`?**
With a normal socket, the kernel handles the TCP replies itself and never shows
them to us. pcap gives a copy of the packets, with ICMP errors and a filter. The
subject also asks for it.

**Does pcap send the packets?**
No. Raw sockets send, pcap only receives.

**Who builds the IP header?**
The kernel. We build the TCP or UDP header.

**What is the difference between Closed and Filtered?**
Closed: the machine answered "no". Filtered: no answer, or an ICMP error from
something that blocks us.

**Why does ACK never say Open?**
Open and closed ports both answer RST to an unexpected ACK.

**Why is silence Filtered for SYN but Open|Filtered for FIN?**
An open port must answer a SYN, so silence means that something blocked it. An
open port ignores a FIN, so silence can also mean open.

**Why are UDP results often Open|Filtered?**
UDP programs often ignore an empty packet, and Linux limits its ICMP errors.

**Why does the result of a fast UDP scan change with `--speedup`?**
The target sends about one ICMP error per second. A slow scan receives more of
them.

**What is the pseudo-header?**
Extra fields (IP addresses, protocol, length) used in the checksum but never
sent.

**How do you match a reply with a probe?**
By the addresses and both ports. For ICMP, with the copy of our packet inside
the error.

**What happens if a packet is lost?**
We send it a second time before deciding.

**Why one pcap handle per thread?**
Each thread reads only its own replies, so we need no lock and no sorting between
threads.

**What if there are more threads than jobs?**
We create only as many threads as there are jobs.

**What if one target of the file fails?**
The error is printed, the next targets are scanned, and the exit code is 255.

**Is the service name always true?**
No. It is the usual service for the port, from `/etc/services`.

**The subject shows 20 ports for `70-90`. Why do you print 21?**
Both ends are included: 90 - 70 + 1 = 21.

**Is a SYN scan invisible?**
No. No full connection is made, so the application often logs nothing, but
firewalls and intrusion detection systems see it easily.

---

## 14. Cheat sheet

```text
SYN   → SYN+ACK: Open     RST: Closed      silence: Filtered
NULL  →                   RST: Closed      silence: Open|Filtered
FIN   →                   RST: Closed      silence: Open|Filtered
XMAS  →                   RST: Closed      silence: Open|Filtered
ACK   →                   RST: Unfiltered  silence: Filtered
UDP   → UDP: Open         ICMP 3/3: Closed silence: Open|Filtered
other ICMP unreachable errors: Filtered

IP protocols:  ICMP 1    TCP 6    UDP 17
TCP flags:     FIN 01  SYN 02  RST 04  PSH 08  ACK 10  URG 20 (hex)
Header sizes:  Ethernet 14   IPv4 20+   TCP 20+   UDP 8   ICMP 8
```

| Word | Meaning |
|---|---|
| Probe | A packet sent to test a port |
| Raw socket | A socket where we write the protocol header ourselves |
| BPF | The filter language used by pcap and tcpdump |
| Handshake | The SYN, SYN+ACK, ACK exchange that opens a TCP connection |
| Stateful firewall | A firewall that remembers connections |
| Loopback | The virtual interface to talk to your own machine |
| TTL | The number of routers a packet can still cross |
| Mutex | A lock that lets one thread at a time use shared data |

### To go further

- `man nmap`, `man 7 raw`, `man 7 ip`, `man pcap`, `man pcap-filter`
- [Nmap book: port scanning techniques](https://nmap.org/book/man-port-scanning-techniques.html)
- RFC 791 (IP), RFC 792 (ICMP), RFC 768 (UDP), RFC 9293 (TCP), RFC 1071 (checksum)
- [ARCHITECTURE.md](ARCHITECTURE.md) for the internal design of this project

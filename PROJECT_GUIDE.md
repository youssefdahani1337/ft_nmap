# ft_nmap code guide: the project step by step

This guide explains the **code**. It is for someone who knows C and has read
[NMAP_GUIDE.md](NMAP_GUIDE.md). The network theory is not repeated here: when
you see "guide §8", it means section 8 of that file.

We follow the program in the order it runs, from `main()` to the last line it
prints. Keep the source files open next to this guide.

## Contents

- [The project in one minute](#the-project-in-one-minute)
- [Step 0: build and run](#step-0-build-and-run)
- [Step 1: the files](#step-1-the-files)
- [Step 2: the data structures](#step-2-the-data-structures)
- [Step 3: main](#step-3-main)
- [Step 4: reading the arguments](#step-4-reading-the-arguments)
- [Step 5: preparing a target scan](#step-5-preparing-a-target-scan)
- [Step 6: the workers](#step-6-the-workers)
- [Step 7: opening a scanner](#step-7-opening-a-scanner)
- [Step 8: scanning one port](#step-8-scanning-one-port)
- [Step 9: building and sending the probe](#step-9-building-and-sending-the-probe)
- [Step 10: waiting for the reply](#step-10-waiting-for-the-reply)
- [Step 11: understanding the reply](#step-11-understanding-the-reply)
- [Step 12: printing the results](#step-12-printing-the-results)
- [A complete example](#a-complete-example)
- [Errors and memory](#errors-and-memory)
- [The tests](#the-tests)
- [How to change something](#how-to-change-something)
- [Check that you understood](#check-that-you-understood)

---

## The project in one minute

```text
for each target:
    make a list of jobs          (one job = one port + one scan type)
    start the workers            (one worker = one thread)
        each worker, while there are jobs:
            take a job
            send a packet
            wait for the reply
            write the result in a table
    wait for all the workers
    print the table
```

The rest of the code is the detail of these lines.

---

## Step 0: build and run

```sh
sudo apt install libpcap-dev
make
sudo ./ft_nmap --ip 127.0.0.1 --ports 20-25 --scan SYN --speedup 5
```

The [Makefile](Makefile) compiles each `srcs/X.c` into `objs/X.o`, then links
them with `-lpcap -pthread`. All objects depend on the headers, so changing a
`.h` file recompiles everything. Changing nothing recompiles nothing.

---

## Step 1: the files

| Read in this order | Its job |
|---|---|
| [ft_nmap.h](includes/ft_nmap.h) | The configuration structures |
| [main.c](srcs/main.c) | Start, loop on the targets, print |
| [parse_args.c](srcs/parse_args.c) | Read and check the options |
| [threads.h](includes/threads.h), [threads.c](srcs/threads.c) | Share the work between threads |
| [scan.h](includes/scan.h), [scan.c](srcs/scan.c) | Scan one port with one scan type |
| [packet.h](includes/packet.h), [packet.c](srcs/packet.c) | Build and send a packet |
| [capture.c](srcs/capture.c) | Receive packets and understand them |

Each header includes the previous one: `threads.h` → `scan.h` → `packet.h` →
`ft_nmap.h`. This is why `main.c` only includes `threads.h`.

Who calls who:

```text
main
 ├─ parse_args            read the options
 ├─ print_config
 └─ scan_all              loop on the targets
     └─ scan_target       one target
         ├─ run_scan      create the workers
         │   └─ worker    loop on the jobs
         │       ├─ scanner_init    open the capture and the sockets
         │       └─ scan_port       one job
         │           ├─ build_tcp / build_udp
         │           ├─ send_probe
         │           └─ wait_reply
         │               └─ drain_packets
         │                   └─ parse_reply
         ├─ get_dns_info  only with --dns
         └─ print_report  → print_results
```

---

## Step 2: the data structures

If you understand these structures, you understand half of the project.

### `t_scan_type`: the bit flags

```c
	SCAN_SYN  = 1 << 0,
	SCAN_NULL = 1 << 1,
	SCAN_ACK  = 1 << 2,
```

Each scan has its own bit, so **one number can hold several scans**:

| Operation | Code | Result |
|---|---|---|
| Add a scan | `scans \|= SCAN_UDP` | The UDP bit becomes 1 |
| Test a scan | `scans & SCAN_UDP` | Not 0 if UDP was requested |
| All scans | `SCAN_ALL` | The six bits are 1 |

`SYN + UDP` is `000001 | 100000 = 100001`.

### `t_nmap`: what the user asked

It is filled once by `parse_args()`. After that nobody changes it, so all the
threads can read it without a lock.

| Field | Content |
|---|---|
| `targets`, `nb_targets` | The machines to scan (allocated array) |
| `ports`, `nb_ports` | The ports, sorted, without duplicates |
| `scans` | The bit flags above |
| `speedup` | The number of threads |

### `t_port_result`: the results of one port

```c
typedef struct s_port_result
{
	uint16_t	port;
	t_result	res[NB_SCAN_TYPES];
}	t_port_result;
```

There is one box per scan type. The order of the boxes is given by
`g_scan_order`:

```c
	SCAN_SYN, SCAN_NULL, SCAN_FIN, SCAN_XMAS, SCAN_ACK, SCAN_UDP
```

So `res[0]` is always SYN and `res[5]` is always UDP. This is also the printing
order. A scan that was not requested keeps the value `RES_NONE`.

### `t_probe`: what we sent

It holds the source and destination addresses, both ports and the scan type. It
is the "identity card" of a packet, used to recognise its reply.

### `t_scanner`: the tools of one thread

It holds a pcap handle (to receive), a TCP raw socket and a UDP raw socket (to
send), and a range of source ports. **Each thread has its own scanner.**

### `t_job_ctx`: what the threads share

It holds the list of jobs, the next job to do (`next_job`), the `error` flag and
the mutex (`lock`).

### `t_worker`: one thread

It holds a pointer to the shared `t_job_ctx`, its own `t_scanner` and its thread
id.

```text
t_worker 0 ──┐                 ┌── cfg      (read only)
t_worker 1 ──┼──> t_job_ctx ───┼── results  (one box per job)
t_worker 2 ──┘                 └── next_job, error, lock
  each one has its own t_scanner
```

---

## Step 3: main

File: [main.c](srcs/main.c)

`main()` does five things:

1. `srand()`: prepares the random numbers, used for the TCP sequence numbers.
2. `parse_args()`: fills `cfg`. On an error, it exits the program itself.
3. `print_config()`: prints the "Scan Configurations" block.
4. `scan_all()`: does the scans.
5. `free_config()`: frees the memory.

It returns 0 on success and 255 on error.

`FT_NMAP_PARSE_ONLY` is an environment variable for our tests: when it exists,
the program stops before the scan, so we can test the options without root.

`scan_all()` first opens a raw socket and closes it at once. It is only a check:
without root, the user gets one clear message instead of one per target. Then:

```c
	for (size_t t = 0; t < cfg->nb_targets; t++)
		if (scan_target(cfg, &cfg->targets[t], results, file) < 0)
			ret = -1;
```

There is no `break`: a target that fails does not stop the next ones. The
`results` array is allocated once and reused for each target.

---

## Step 4: reading the arguments

File: [parse_args.c](srcs/parse_args.c)

### `getopt_long()`

This libc function reads the options for us. We give it a table of the long
options and call it in a loop. At each call it returns the letter of the option
found, and `optarg` points to its value. `--ports` and `--port` have the same
letter `p`, so they do the same thing.

The variables `ports_given`, `ip_given`... detect an option written twice.

### Numbers: `parse_long()`

`atoi("12abc")` returns 12 without any error. This is dangerous, so we use
`strtol()`, which tells us where it stopped:

```c
	if (errno || *end != '\0' || val < min || val > max)
		return (-1);
```

If `*end` is not the end of the string, there was something after the number, so
we refuse it.

### Ports: `parse_ports()`

For `1,5-7,6`:

1. `strtok_r()` cuts the string at the commas: `1`, `5-7`, `6`.
2. `strchr(tok, '-')` finds the ranges.
3. For each port, we put a 1 in the array `seen[65536]`.
4. We read `seen` from 1 to 65535 and copy the marked ports.

The array solves two problems at once: port 6 is marked twice but counted once,
and the final list is automatically sorted.

`strtok_r()` writes in the string that it cuts. We work on a copy (`strdup`) to
keep `argv` intact for the error messages.

### Scans: `parse_scans()`

It cuts at `/`, `,` or space, compares each word with the table `g_scans`, and
adds the bit with `|=`.

### Targets: `add_target()`

`getaddrinfo()` accepts an address or a name and gives an IPv4 address. The
result must be freed with `freeaddrinfo()`. Then the array grows by one:

```c
	tmp = realloc(cfg->targets, sizeof(t_target) * (cfg->nb_targets + 1));
	if (!tmp)
```

Why `tmp`? If `realloc` fails, it returns `NULL` but the old memory still exists.
Writing `targets = realloc(targets, ...)` would lose the old pointer: a leak.

`load_targets_file()` reads the file line by line with `getline()`, removes the
spaces, skips the empty lines and the comments (`#`), and calls `add_target()`.
A name that cannot be resolved only gives a warning.

### Default values

No `--ports` gives 1-1024. No `--scan` gives `SCAN_ALL`. No `--speedup` gives 0.

---

## Step 5: preparing a target scan

File: [threads.c](srcs/threads.c), function `run_scan()`

### The jobs are not really a list

We need one job for each (port, scan) pair. Instead of allocating a list, we
number the jobs from 0 and calculate:

```c
		port_i = (int)(job / ctx->nb_scans);
		slot = ctx->scan_slot[job % ctx->nb_scans];
```

With ports `80, 81` and scans `SYN, UDP`, `nb_scans` is 2 and `scan_slot` is
`{0, 5}` (the boxes of SYN and UDP):

| Job | `job / 2` | Port | `job % 2` | Box | Scan |
|---|---|---|---|---|---|
| 0 | 0 | 80 | 0 | 0 | SYN |
| 1 | 0 | 80 | 1 | 5 | UDP |
| 2 | 1 | 81 | 0 | 0 | SYN |
| 3 | 1 | 81 | 1 | 5 | UDP |

It is the same calculation as going through a 2D array with one index.

### What `run_scan()` does

1. `init_ctx()`: counts the jobs and empties the results.
2. `worker_count()`: chooses the number of workers, never more than the jobs.
3. `open_workers()`: allocates the workers and gives each one a range of source
   ports.
4. With `--speedup 0`, it calls `worker()` directly. Otherwise it creates the
   threads with `pthread_create()`.
5. `pthread_join()`: waits for all the threads.
6. `close_workers()`: closes what is still open and frees the memory.

`open_workers()` opens the scanner of worker 0 **before** creating any thread. If
something is wrong (no route, no permission), we learn it immediately and print
one error instead of 250.

---

## Step 6: the workers

File: [threads.c](srcs/threads.c), functions `worker()` and `take_job()`

Each thread runs this loop:

```c
	while ((job = take_job(ctx)) >= 0)
```

`take_job()` returns the number of the job, `-1` when there is nothing left, or
`-2` if the mutex fails. The important part is short:

```c
	if (!ctx->error && ctx->next_job < ctx->nb_jobs)
```

then `next_job++`, between `pthread_mutex_lock()` and `pthread_mutex_unlock()`.

Why is the lock necessary? `next_job++` is three operations: read, add, write.
Without a lock, two threads can read the same value and do the same job.

The lock is **not** held during the scan. Otherwise only one thread could work at
a time, and the threads would be useless.

Writing the result needs no lock:

```c
		ctx->results[port_i].res[slot] = res;
```

Each job has its own box, so two threads never write in the same place. The main
thread reads the results only after `pthread_join()`, when nobody writes any
more.

If a job has a serious error, `set_error()` puts `error` at 1. The other threads
see it at their next `take_job()` and stop cleanly.

`take_job()` also prints the progress dots, 50 at most. We are already under the
lock there.

---

## Step 7: opening a scanner

File: [capture.c](srcs/capture.c), function `scanner_init()`

In order:

1. `get_source_ip()`: which of our addresses is used to reach the target?
2. Choose the interface: `lo` if the target is ourselves, otherwise
   `find_device()` searches the interface that has our address.
3. `open_handle()`: opens the pcap capture on this interface.
4. `link_header_len()`: how many bytes come before the IP header? 14 for
   Ethernet, but not for all interfaces.
5. `pcap_setnonblock()`: reading never blocks.
6. `set_filter()`: the kernel only gives us the interesting packets.
7. `open_raw_socket()` twice: TCP and UDP.

If one step fails, `scanner_close()` closes only what was opened. This works
because the sockets start at `-1` and the handle at `NULL`, so we know what
exists.

---

## Step 8: scanning one port

File: [scan.c](srcs/scan.c), function `scan_port()`

This is the heart of the program. Here is its logic without the details:

```text
fill the probe (addresses, ports, scan type)
at most 1 + retries times (2 by default):
    build the packet
    send it
    wait for the reply
    if there is a reply: finished
no reply at all: use no_reply_result()
```

Two details are important.

**The source port.** `next_sport()` gives a new one for each job. If it is equal
to the scanned port, we take the next one:

```c
	if (p.sport == dport)	/* on loopback we would take our own probe for a reply */
		p.sport = next_sport(sc);
```

On loopback, the capture also sees the packets that **we send**. With the same
port on both sides, our UDP probe would look exactly like a reply, and we would
say "Open" by mistake.

**Silence is a result.** It depends on the scan type (guide §8):

```c
	if (scan == SCAN_SYN || scan == SCAN_ACK)
		return (RES_FILTERED);
	return (RES_OPEN_FILTERED);		/* NULL, FIN, XMAS, UDP */
```

---

## Step 9: building and sending the probe

File: [packet.c](srcs/packet.c)

### A struct placed on a buffer

```c
	struct tcphdr	*tcp = (struct tcphdr *)buf;
```

`buf` is only an array of bytes. With this cast, we see the same bytes as a TCP
header. Writing `tcp->dest` writes bytes 2 and 3 of `buf`. We do not have to
calculate the positions ourselves.

Then we fill the fields:

```c
	tcp->source = htons(sport);
	tcp->dest = htons(dport);
```

`htons()` is needed because the network uses the other byte order (guide §2). A
`switch` then sets the flags: one flag for SYN, FIN and ACK, three for XMAS, none
for NULL.

### The checksum

It is calculated **last**, when all the fields are ready, because it depends on
them:

```c
	tcp->check = 0;						/* must be 0 while computing */
	tcp->check = l4_checksum(src, dst, IPPROTO_TCP, buf, TCP_PROBE_LEN);
```

Three small functions share the work: `sum16()` adds, `fold()` adds the extra
part back and inverts, and `l4_checksum()` adds the pseudo-header. The struct
`pseudo_hdr` has `__attribute__((packed))`, which forbids the compiler to add
padding bytes between the fields.

### Sending

`send_probe()` calls `sendto()`. There are two kinds of errors:

- **Only this packet is lost** (a local firewall, no route, a full queue):
  `is_lost_probe()` says yes, we return 0 and continue. No reply will come, so
  the port is treated as silent.
- **Something is really broken**: we return -1 and the scan of this target stops.

---

## Step 10: waiting for the reply

File: [capture.c](srcs/capture.c), functions `wait_reply()` and `drain_packets()`

```text
start = now
loop:
    if the time is over: stop
    drain_packets(): read all the packets already here
        one is our reply? finished
    poll(): sleep until a packet arrives, 50 ms at most
last look, then give up
```

`poll()` is important: the thread **sleeps** and uses no processor while it
waits. A loop without it would use 100% of a core.

We measure time with `CLOCK_MONOTONIC`. Unlike the normal clock, it never jumps
when the system corrects the date.

`wait_reply()` returns 0 even if nothing came. The result is then `RES_NONE`, and
`scan_port()` decides what to do. It returns -1 only for a real error.

---

## Step 11: understanding the reply

File: [capture.c](srcs/capture.c), function `parse_reply()`

A packet is an array of bytes. To read it, we move a pointer from header to
header:

```text
data                data + link_len       ip + ihl
 |                   |                     |
 v                   v                     v
 +-------------------+---------------------+----------------+
 | link header       | IP header           | TCP/UDP/ICMP   |
 +-------------------+---------------------+----------------+
```

### Example by hand

Here are the useful bytes of a reply from an open port 80:

```text
IP header:   45 .. .. .. .. .. .. .. .. 06 ...
TCP header:  00 50  80 e8  .. .. .. ..  .. .. .. ..  60 12 ...
```

| Bytes | Code | Meaning |
|---|---|---|
| `45` | `ip[0] >> 4` | 4: this is IPv4 |
| `45` | `(ip[0] & 0x0F) * 4` | 5 × 4 = 20: size of the IP header |
| `06` | `ip[9]` | 6: this is TCP |
| `00 50` | `rd16(tcp)` | Source port 80: the one we scanned |
| `80 e8` | `rd16(tcp + 2)` | Destination port 33000: ours |
| `12` | `tcp[13]` | `0x10 + 0x02`: ACK + SYN |

The scan was SYN and the reply is SYN+ACK, so the port is **Open**.

`rd16()` builds a 16-bit number from two bytes in network order, so we do not
need `ntohs()` here.

### The three functions

| Function | Reads | Can answer |
|---|---|---|
| `parse_tcp()` | The flags | Open, Closed, Unfiltered |
| `parse_udp()` | The ports | Open |
| `parse_icmp()` | The error code and the copy of our probe | Closed, Filtered |

Each one returns `RES_NONE` when the packet is not for us, and we continue to
wait.

### Always check the length first

```c
	if (p->scan == SCAN_UDP || len < 20)
		return (RES_NONE);
```

The packet comes from the network, so we cannot trust it. Without these checks, a
short packet would make us read outside the buffer.

---

## Step 12: printing the results

File: [main.c](srcs/main.c)

`print_results()` calls `print_table()` twice: once for the open ports, once for
the others. For each port:

1. `get_conclusion()` turns up to six results into one (guide §8).
2. `get_service_name()` searches the name with `getservbyport()`.
3. `print_port_row()` prints three results per line, and the conclusion at the
   end of the last one.

The alignment uses this `printf` feature:

```c
	fprintf(fd, "%*s%s\n", RESULTS_WIDTH - width, "", result_name(conclusion));
```

`%*s` takes the width from an argument. Printing an empty string with a width of
10 prints 10 spaces. `width` is known because `printf()` returns the number of
characters that it printed.

### The bonus options

| Option | Where it acts |
|---|---|
| `--dns` | `get_dns_info()` in [dns.c](srcs/dns.c) writes the text, `print_report()` prints it |
| `--open` | `print_results()` skips the second table |
| `--timeout`, `--retries` | `scan_port()` uses `cfg->timeout` and `cfg->retries` |
| `--output` | `scan_target()` calls `print_report()` twice: with `stdout`, then with the file |

This is why the printing functions take a `FILE *fd`: the same code writes on the
screen and in the file. The file is opened before the scan, so a bad path fails
at once.

---

## A complete example

```sh
sudo ./ft_nmap --ip 127.0.0.1 --ports 80,81 --scan SYN/UDP --speedup 3
```

Suppose that a web server listens on port 80 and nothing on 81.

**1. Parsing.** `ports = {80, 81}`, `scans = SCAN_SYN | SCAN_UDP`, `speedup = 3`,
and one target.

**2. Jobs.** 2 ports × 2 scans = 4 jobs, as in the table of step 5.

**3. Workers.** 3 workers share 32000 source ports, so 10666 each:

| Worker | Source ports |
|---|---|
| 0 | 33000 to 43665 |
| 1 | 43666 to 54331 |
| 2 | 54332 to 64997 |

**4. Scan.** One possible order (the real one changes at each run):

| Worker | Job | Sends | Receives | Writes |
|---|---|---|---|---|
| 0 | 0 | SYN to 80 | SYN+ACK | `results[0].res[0]` = Open |
| 1 | 1 | UDP to 80 | ICMP 3/3 | `results[0].res[5]` = Closed |
| 2 | 2 | SYN to 81 | RST+ACK | `results[1].res[0]` = Closed |
| 0 | 3 | UDP to 81 | ICMP 3/3 | `results[1].res[5]` = Closed |

**5. End.** `take_job()` returns -1 to everyone, each thread closes its scanner,
and `pthread_join()` returns.

**6. Conclusion.** Port 80 has one Open, so it is **Open**. Port 81 is
**Closed**.

---

## Errors and memory

### The convention

Almost all functions return **0 for success and -1 for error**. The function that
finds the problem prints the message, and the callers only pass the error up:

```text
send_probe -1 → scan_port -1 → worker: set_error → run_scan -1 → exit code 255
```

`parse_args.c` is different: it calls `fail()`, which frees the memory and exits.
This is simple and safe, because no thread and no socket exists yet.

### Who frees what

| Resource | Created in | Released in |
|---|---|---|
| Targets and their names | `add_target()` | `free_config()` |
| `results` | `scan_all()` | `scan_all()` |
| Array of workers | `open_workers()` | `close_workers()` |
| pcap handle, sockets | `scanner_init()` | `scanner_close()` |
| Mutex | `run_scan()` | `run_scan()` |

---

## The tests

| Command | Tests | Root |
|---|---|---|
| `make test_packet` | Packet building and checksums | No |
| `make test_reply` | Understanding replies, with hand-made packets | No |
| `make test_edge` | Strange options and files | No |
| `make test` | All of the above and the option parsing | No |
| `sudo make test_live` | Real scans on loopback, firewall, threads, valgrind | Yes |

`parse_reply()` only takes bytes and a probe, and never touches the network. This
is why `test_reply.c` can test it without root.

---

## How to change something

| I want to... | Look at |
|---|---|
| Change the timeouts or the number of tries | `--timeout` and `--retries`, or their defaults: `TCP_TIMEOUT_MS`, `UDP_TIMEOUT_MS` in `scan.h`, `DEFAULT_RETRIES` in `ft_nmap.h` |
| Add an option | `long_opts` and the `switch` in `parse_args()`, a field in `t_nmap`, and `print_usage()` |
| Change the table | `print_port_row()` and `print_table()` in `main.c` |
| Change the order of the conclusions | `get_conclusion()` in `main.c` |
| Change how a reply is understood | `parse_tcp()`, `parse_udp()`, `parse_icmp()` in `capture.c` |
| Send data in the UDP probes | `build_udp()` in `packet.c` |

**Adding a scan type** touches more places. For example, a Maimon scan (FIN+ACK):

1. `ft_nmap.h`: add the flag, add it to `SCAN_ALL`, and increase `NB_SCAN_TYPES`.
2. `parse_args.c`: add it to `g_scans` and `g_scan_order`. **UDP must stay
   last**, because `get_conclusion()` depends on it.
3. `packet.c`: add a `case` in `build_tcp()`.
4. `capture.c` and `scan.c`: check that the reply and the silence have the right
   meaning.
5. Update the help text and the tests.

---

## Check that you understood

Try to answer before you open the solution.

<details>
<summary>1. With ports 1-1024 and all the scans, which port and scan is job 13?</summary>

`13 / 6 = 2`, so the third port: port 3. `13 % 6 = 1`, so box 1: NULL.
</details>

<details>
<summary>2. Why does writing in <code>results</code> need no mutex, but <code>next_job</code> does?</summary>

Each job writes in its own box. `next_job` is one variable that all the threads
change.
</details>

<details>
<summary>3. What happens if we forget to set <code>tcp->check</code> to 0 before the calculation?</summary>

In general, the old value is added to the sum and the checksum is wrong. The
target drops the packet and the port looks silent. Here `memset()` already puts
0, but the line makes the rule visible.
</details>

<details>
<summary>4. Why open the capture before sending?</summary>

The reply can arrive in a few microseconds. If the capture is not ready, we miss
it.
</details>

<details>
<summary>5. The user asks for 250 threads, 2 ports and one scan. How many threads are created?</summary>

2, because there are only 2 jobs.
</details>

<details>
<summary>6. Why does <code>wait_reply()</code> return 0 when no reply came?</summary>

Silence is not an error. It is an information that `scan_port()` turns into a
result.
</details>

<details>
<summary>7. What would happen if the mutex stayed locked during <code>scan_port()</code>?</summary>

One thread would scan at a time. The results would be correct, but 250 threads
would be as slow as one.
</details>

### Three exercises

1. Scan a silent port with `--retries 0`, then with `--retries 3`, and compare the
   time. Find where `scan_port()` uses the value.
2. In `scan_port()`, print the source port of each probe, and find the same ports
   with `tcpdump`.
3. Explain the whole path of a UDP probe to a closed port, aloud, without looking
   at the code. If you can do it, you are ready for the defense.

Undo your changes after exercise 2.

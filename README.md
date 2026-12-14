# Network Security Lab 02
Second lab of the M.Sc. Network Security course on passive fingerprinting of hosts and applications from network captures: TCP/IP stack behavior to
distinguish hosts behind a NAT, and TLS analysis to identify malware over encrypted traffic.

# TASK 1: Who is behind the NAT? (`tshark`)

```bash
tshark -r capture-4.pcap -Y "http.request" -T fields -e tcp.stream -e frame.time_relative -e http.request.method -e http.request.uri -e http.request.line > anchor_stream.txt
```
Extracts all HTTP requests with their TCP stream IDs, timestamps, methods, URIs, and header lines so you can locate the `POST /admin/login` packet.
Inspecting the saved file reveals `tcp.stream` `148` as the anchor stream for the admin PC.

```bash
tshark -r capture-4.pcap -Y "tcp.flags.syn == 1 and tcp.flags.ack == 0" -T fields -e tcp.stream -e ip.ttl -e tcp.window_size_value -e tcp.options.mss_val -e tcp.options.wscale.shift > syn_parameters.txt
```
Isolates initial client SYN packets (excluding server SYN-ACKs) and records each stream's initial TTL, window size, MSS, and window scale shift.
Checking line `148` in `syn_parameters.txt` identifies the admin PC's signature (`ip.ttl == 63`, `tcp.window_size_value == 64240`, `tcp.options.mss_val == 1380`, `tcp.options.wscale.shift == 9`).

```bash
tshark -r capture-4.pcap -Y "tcp.flags.syn == 1 and tcp.flags.ack == 0 and ip.ttl == 63 and tcp.window_size_value == 64240 and tcp.options.mss_val == 1380 and tcp.options.wscale.shift == 9" -T fields -e tcp.stream > admin_syn_streams.txt
```
Filters the entire capture for client SYN packets matching the anchor stream's exact p0f-style parameters.
Outputs the matching `tcp.stream` numbers into `admin_syn_streams.txt` for all connections from the same PC.

```bash
tshark -r capture-4.pcap -Y "http.request and tcp.stream in {3, 12, 38, 49, 66, 78, 81, 87, 94, 97, 119, 124, 125, 126, 140, 143, 148, 152, 161, 170, 179, 190}" -T fields -e http.request.line | tr ',' '\n' | grep "X-Trace" > admin_x_traces.txt
```
Restricts traffic to HTTP requests inside the matched TCP streams, splits comma-separated header lines, and keeps only `X-Trace` headers.
Writes the extracted `X-Trace` lines from the admin PC's HTTP requests into `admin_x_traces.txt`.

```bash
sort -u admin_x_traces.txt | sed -E 's/X-Trace: [1-8]-([0-9a-f]{6}).*/\1/' | tr -d '\n' | awk '{print "netsec{"$0"}"}'
```
Deduplicates and orders the trace lines, extracts each 6-character hex token via regex, and joins them without newlines.
Prints the 48-character concatenated hex string wrapped inside `netsec{...}`.

# TASK 2: Which app is calling home? (`tshark`)

```bash
tshark -r capture-5.pcap -Y "tls.handshake.type == 1" -T fields -e tcp.stream -e tls.handshake.extensions_server_name -e tls.handshake.ja4 | grep "syncbridge.example" > ja4_anchor.txt
```

Filters for TLS `ClientHello` packets (`tls.handshake.type == 1`), extracts each stream ID, SNI, and JA4 fingerprint, and filters for connections targeting `syncbridge.example`.
Inspecting `ja4_anchor.txt` reveals the target TLS client's unique JA4 signature (`t13d1516h2_8daaf6152771_9829734ff3cf`).

```bash
tshark -r capture-5.pcap -Y "tls.handshake.ja4 == t13d1516h2_8daaf6152771_9829734ff3cf" -T fields -e tcp.stream -e tls.handshake.extensions_server_name > extracted_snis.txt
```

Queries `capture-5.pcap` for all TLS handshakes matching the extracted JA4 fingerprint and records their TCP stream IDs alongside the requested SNIs.
Outputs the matched stream numbers and server names in capture order into `extracted_snis.txt`.

```bash
sed -E 's/^[0-9]+[[:space:]]+([0-9a-f]{6}).*/\1/' extracted_snis.txt | tr -d '\n' | awk '{print "netsec{"$0"}"}'
```

Strips the leading stream number and trailing domain suffix to isolate each 6-character hex token from the SNIs, then concatenates them without newlines.
Prints the resulting 48-character hex token wrapped inside `netsec{...}`.
# Process Activity and Packet Capture

## A first recording

1. Open **Live monitor**. Enable **Files** and **Network activity** for correlation. Run as administrator for ETW. The process counter sampler also works without elevation, subject to Windows access checks.
2. Open **Process activity • 500 ms** to choose 100, 250, 500, 1000 or 2000 ms. Adjust the incoming byte threshold, private-memory increase and maximum ratio of observed file writes to received bytes. Region inventory is optional and off by default.
3. Choose **Start watching**, wait for the collectors, then run the program. **Process Activity** lists individual lifetimes. Search by name, PID or path. Click a heading to sort, scroll sideways for the other columns and select a row for details. Right-click a change with a named program to jump to the process.
4. **Focus tree** samples the selected processes and their descendants at 100 ms and other processes at 2 s. **Tree only** filters the table. Focus also restricts optional address-space walks. Exited rows keep their last observation and summary.
5. In **Timeline**, drag to select a period, scroll to zoom, right-drag to pan and hover to inspect all three tracks. **Show in Live changes** applies the time range to the current watch. Use the time button to clear it. **Sources** shows the recorded evidence for a saved session.
6. Stop watching. Use **Save activity** to create a `.dsact` file. **Open Live session** reopens the timeline and recorded traffic metadata. The live archive is independent of the snapshot format. Live HTML and Changes by program HTML include a searchable activity section. Live CSV and JSON reports get a matching `.activity.csv` or `.activity.json` companion. The direct activity exports include the samples, events, windows and quality.

The CLI supports the same counters and optional inventory. It never starts raw capture.

```powershell
.\DeltaScope-cli.exe monitor --duration 60 --activity watch.dsact --interval-ms 500 --no-copies
.\DeltaScope-cli.exe monitor --duration 30 --activity watch.json --program example.exe --by-program changes.html --regions --no-copies
```

## Reading identifier events

Start as administrator with **Registry** and **File and ID reads** enabled. Leave **ID alerts** on **Log only** for a quiet recording, or choose **Access denied** or **All observations**. The alert banner follows the program filter. Repeated alerts for a given process instance and outcome are limited to one per minute. The source log can contain repeated queries. Some libraries request values during program startup.

1. In **Changes**, select **Identifier access** to inspect the program, PID, result and match confidence. The status line indicates if WMI tracing is unavailable.
2. In **Process Activity**, use **ID access** to find processes with recorded events, including exited ones. Select an instance and open **Identifiers**. The totals cover the recording. Only recent observations fit the bounded history. A selection in **Timeline** filters the detail list.
3. Enable **Network activity** to check for subsequent outbound connections and transfers. In the Process activity menu set a window from 1 to 30 seconds. The default is 5 seconds. **Correlations** shows the latest matching pair per window with its two source timestamps. A local connection also counts. The correlation has low confidence and never establishes the contents or purpose of a transfer.

| What the event identifies | What it establishes |
|---|---|
| Recognized registry key and value | The query returned the displayed status. A successful query may only have checked the value size. |
| Value name only | A similarly named value could belong to a different key. Keys opened before tracing can remain unresolved. |
| Key open, enumeration or multiple-value request | A key was involved. Individual fields are unknown. These events do not trigger network correlations. |
| Local WMI client | A request for a recognized class or property, or an observed failure. An observed request alone has an unknown result. |
| Settings file open | The program tried to open a matching filename. This can be a metadata check or an attempt to write. An open alone never triggers a network correlation. |
| Settings file read | A request to read a matching file. The result and the exact field remain unknown. |

Cached values, direct device APIs, firmware and TPM calls, remote WMI clients, protected processes and delegated operations can leave gaps. An empty history cannot establish that an application collected nothing. The identifier events omit the underlying values. Other enabled traces can still record private program names, file paths, commands or destinations. Keep sessions private.

The **Global Device ID (GDID)** registry observation refers to a query for IdentityCRL's LID. The inventory derives a candidate from that value. Windows reporting the query does not validate any Microsoft service identifier.

```powershell
DeltaScope-cli identity now --summary --session-context
DeltaScope-cli monitor --reads --program example.exe --id-alerts denied --activity watch.dsact --id-window-ms 5000 --log events.csv --duration 60
```

## Reading the evidence

- Identity uses PID and creation FILETIME, with parent PID, image path and observed exit. A provisional identity indicates missing creation evidence. A program that starts and exits between samples can have events and no memory readings. A polling-only watch can miss it entirely.
- Before and after each counter sample, DeltaScope checks the cached handle with [GetProcessId](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocessid) and [GetProcessTimes](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesstimes). If the identity check fails, the whole reading is discarded, including any region scan. A missing reading interrupts the memory and I/O deltas. The next enumeration can reopen the process. A lost handle alone does not establish an exit.
- Working set measures resident pages. Private usage and commit can coincide. The Windows lifetime peaks and the peaks observed during the watch are separate. A signature and SHA-256 can be calculated from the on-disk executable in **Overview** while it is available. That file could have changed since start.
- Optional [VirtualQueryEx](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualqueryex) walks retain region metadata only. Scans are staggered with a time and region budget. A partial pass cannot release regions in the comparison. Brief changes can go unseen. JIT engines and browsers also create executable pages.
- [GetProcessIoCounters](https://learn.microsoft.com/en-us/windows/desktop/api/winbase/nf-winbase-getprocessiocounters) covers generic I/O, including operations unrelated to files. File totals sum observed ETW request sizes. Requests may be duplicated, cached, delayed, cancelled or unresolved. File changes attributed by the existing watcher supply additional path evidence. Physical media writes are unavailable.
- The process timeline uses ETW transfer counts where available. Packet volumes remain separate to avoid counting the same transfer twice. A capture can supply frame volumes in the absence of ETW. DNS names are observed associations. Shared addresses can serve many domains.
- Windows of 1, 5, 10 and 30 seconds and the process lifetime are descriptive. A similar number of bytes in RAM and on the network cannot establish where data went, whether it ran, or whether another process stored it. See **Correlations** for observations, limitations and related processes.
- The clock is anchored to UTC FILETIME with monotonic elapsed milliseconds. Source timestamps retain FILETIME. Delayed events are assigned to event time. Wall-clock changes can skew the mapping. Rates are bytes per second. Old samples are merged with their peaks and interval sums. Older sources can expire while totals remain. Session limits include 8,192 process rows, up to 4,096 samples and 8,192 source buckets per process with lower targets as more processes arrive, 128 findings per row and a global region budget. Gaps, missing readings and dropped events reduce coverage.

## Capturing packets

**Packet Capture** is a foreground, opt-in feature. It is never activated by the background watcher.

1. Enable capture. **Metadata only** uses Windows network events or polled TCP connections. Polling has no byte counts. Raw exports are unavailable in this mode.
2. For **Packet headers** or **Full packets**, select a single capture source and at least one process instance or full executable path. Separate multiple paths with semicolons. Select an executable path before launch to follow future instances. Optionally include descendants. IP, port, direction, TCP/UDP and minimum per-packet or event size filters further restrict the selection.
3. Headers stop at the TCP or UDP header boundary, capped at 32–1024 bytes including link-layer headers. Full mode requires a separate acknowledgement on each start. Raw packets may contain confidential data. Encrypted bytes remain encrypted. DeltaScope installs no root certificate, service or driver and makes no firewall changes.
4. Choose storage size, then **Start capture**. The default is 500 decimal MB. At the limit the writer stops, or keeps the two most recent half-size segments if rotation is enabled. Earlier files are removed by rotation. The limit covers raw segment files, excluding user-requested exports. Pause cuts collection and marks a gap. Stop before exporting.
5. In **Process Activity → Traffic**, expand a destination and right-click a connection to see its details, copy a display filter, select a time range or export a connection, process, process tree or remote host. **Packet Capture** exports the authorized session or selected period. Save before starting another run. Raw files stay under `%LOCALAPPDATA%\DeltaScope\Captures` in a folder restricted to the current account and SYSTEM. The capture directory is excluded from Live file changes. Network drives and volumes without persistent file permissions cannot be used for traffic exports.
6. The export directory contains PCAPNG when raw packets exist, plus session and process JSON, connection CSV, correlations and capture statistics. Select **Anonymized metadata** to write only transport, volume and quality measures. It omits free text, identities, IP addresses, timestamps and raw packets. Other archives and reports can contain paths and network addresses. Treat them as private.

### Sources and limits

- The [Pktmon streaming API](https://learn.microsoft.com/en-us/windows/win32/pktmon/packetmonitor/nf-packetmonitor-packetmonitorcreaterealtimestream) is discovered at runtime. The presence of pktmon.exe alone is insufficient. Choose a networking component or adapter. Components can see different frames. Loopback can be absent, offloading can change packet sizes and the stream is limited to 9,000 bytes. Windows can require administrator privileges.
- An existing Npcap installation is optional. DeltaScope loads its system DLL at runtime and requests non-promiscuous capture. Its loopback adapter is useful for localhost. Access depends on the installed driver settings. No Npcap SDK, binary, driver or installer ships with DeltaScope. Consult [Npcap redistribution terms](https://npcap.com/oem/redist) before changing packaging. The new Rust serialization dependencies use MIT or Apache-2.0 licenses.
- The capture worker inspects a bounded transient queue for local attribution. It checks TCP tuples, UDP bindings, direction, observation times, ETW and process lifetimes before retaining data. It can wait up to 2.8 seconds for delayed attribution when the queue has room. Stopping ends intake immediately and drains queued frames. Confirmed means recent matching trace evidence or a TCP owner observed on both sides of the timestamp. A matching TCP close can corroborate an observed owner only for control packets without payload. A weaker single-owner match can retain headers only. Unknown, ambiguous and unselected packets are excluded from raw exports. A metadata session can retain unconfirmed rows. Coverage can be incomplete for reused ports, shared sockets, VPNs, short flows, NAT, virtual switches and clock changes. The selected interface determines what is visible.
- Ethernet, raw IP and loopback TCP/UDP are supported. Fragments without a usable transport context and unsupported link types are skipped. Passive DNS, HTTP/1.x responses, TLS records, SNI, visible certificate fingerprints and long QUIC headers require suitable bytes. The parser does not reassemble entire application streams. TCP overlap uses unwrapped sequence intervals per direction. Truncation, unobserved segments, duplicate observations, midstream starts and bounded history limit the estimate. Packet and payload counts are distinct from file sizes.
- [PCAPNG](https://www.ietf.org/ietf-ftp/internet-drafts/draft-ietf-opsawg-pcapng-06.html) records use original timestamps, 100 ns units, per-link interface descriptions and packet comments. Treat process attribution as DeltaScope metadata. Wireshark display filters match network tuples. Reused tuples can match more than one process, so export the scoped file for a specific instance. Exact packet times determine packet inclusion. Ranged metadata uses retained buckets. Session-wide quality figures can include observations outside an export.

## Local validation

Run on an isolated Windows checkout. The HTTP test launches two child processes against one loopback server and a short-lived child. Each client downloads 30 MiB. One writes and deletes a scratch file and the other keeps the data in memory. The HTTPS fixture uses a temporary leaf certificate pinned by its client without installation. The raw loopback probe requires an available provider that actually exposes localhost.

```powershell
cargo test --locked --lib -- activity:: capture::
cargo test --locked --lib activity::collect::tests::own_region_inventory -- --ignored --nocapture
cargo test --locked --lib activity::tests::local_http_activity -- --ignored --nocapture
cargo test --locked --lib activity::tests::local_dual_stack -- --ignored --nocapture
cargo test --locked --lib activity::tests::local_https -- --ignored --nocapture
cargo test --locked --lib capture::windows_sources -- --ignored --nocapture
cargo test --locked --lib capture::tests::pktmon_loopback -- --ignored --nocapture
cargo test --locked --lib capture::tests::npcap_targeted_loopback -- --ignored --nocapture
```

The last command explicitly starts full and header-only capture on an existing Npcap loopback adapter. It requires administrator access to ETW. Two instances of the same executable contact a test server on a temporary localhost port. Only the selected instance can reach the exported file. The test checks a 30 MiB HTTP response, both directions of UDP, the excluded client's marker and the absence of application data in header mode. Set `DELTASCOPE_TEST_WITH_FILES=1` to watch a scratch directory in the same test. The full-mode client saves and deletes the response there while the header-mode client processes it in memory. The test removes its working segments on success. With `DELTASCOPE_TEST_FIXTURES` set, it also saves `Full.pcapng` and `Headers.pcapng` for offline inspection. Treat these as local test artifacts.

To inspect synthetic test fixtures, point `DELTASCOPE_TEST_FIXTURES` at an empty local directory before the packet writer test. Inspect `complete.pcapng` and `selected.pcapng` with Wireshark, `capinfos -I` and `tshark -n -r selected.pcapng -q -z conv,tcp -z conv,udp`. Fixture generation is compiled only in tests.

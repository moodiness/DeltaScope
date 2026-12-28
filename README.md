# DeltaScope

Sees everything that changes on a Windows PC: files, registry, drivers, services, tasks, processes,
DLLs, ports, certificates and more. Portable, no installation: `DeltaScope.exe` opens the window,
`DeltaScope-cli.exe` runs the same commands in a terminal or a script.

## Download

The latest version is on [the releases page](https://github.com/moodiness/DeltaScope/releases/latest).
Download `DeltaScope-<version>-windows-x64.zip` (Windows 10 or 11, 64-bit), or
`DeltaScope-<version>-windows-arm64.zip` for a PC with an ARM processor (Snapdragon...), extract
it anywhere and start `DeltaScope.exe`, or `DeltaScope-cli.exe` from a terminal: there is nothing
to install. `SHA256SUMS`, next to the zips, gives their SHA-256, which `Get-FileHash` shows in
PowerShell. The programs are not signed: the first time, Windows SmartScreen may say that it
protected the PC; "More info", then "Run anyway", starts them.

New versions: at its first start, the window asks whether to check once a day for one. DeltaScope
then asks GitHub (api.github.com) for the number of the latest version, nothing else, and points
to its page when it is newer; it downloads and installs nothing. "Check once a day" and "Check for
a new version", in the ☰ menu, change this or check at once; `DeltaScope-cli check-update` checks
from a terminal.

## What it does

- **[Identity](#identity)** lists Windows, account, privacy, Microsoft, hardware and application
  identifiers. Save a private baseline before reinstalling Windows and check which values survived.
- **Snapshots** of the whole PC, compared later with another snapshot or with the current state.
  - Files: every file of every fixed drive (or the folders you choose), hidden and system files
    included, read by a parallel folder walk. As administrator the NTFS master file table is read
    directly instead, which also gives the alternate data streams, the real creation dates and the
    permissions of every file and folder (its owner and who may do what with it). As administrator
    a snapshot also reads the EFI system partition, the hidden partition without a drive letter
    where the PC finds the programs that start Windows (`\EFI\Microsoft\Boot\bootmgfw.efi`), which
    bootkits change ("Read the EFI system partition", `--no-efi`).
  - Registry: the whole registry, every key and value, each key once, with its permissions (owner
    and who may do what): HKCU (its classes included), every hive of HKLM (SOFTWARE, SYSTEM, the
    driver database DRIVERS, HARDWARE, and the boot configuration BCD00000000 as administrator) and
    the other profiles loaded in HKU (the system account, the service accounts as administrator,
    other users signed in). SAM and SECURITY, where password hashes and secrets are kept, are never
    read. HKCR and HKCC are views of keys read there.
  - System: services with every detail (program, DLL loaded by svchost, start mode and delayed
    start, triggers, what Windows does when they fail and the program it then runs, dependencies,
    privileges, protection, permissions), drivers and the drivers actually loaded in the kernel,
    scheduled tasks, autostart entries, local accounts and groups (who is an administrator; never a
    password), running processes and their DLLs, open ports, firewall rules, trusted certificates,
    installed programs and Store apps, WMI subscriptions, antivirus exclusions, hosts file,
    environment variables. The few services and drivers that Windows hides from standard users are
    read from the registry, so that they are seen without administrator rights too.
  - Group Policy: every setting saved by the Local Group Policy Editor (gpedit.msc), for the
    computer, all users, administrators, non-administrators and single users, with the name of the
    policy, the startup, shutdown, logon and logoff scripts, and the advanced audit policy set there
    (readable without administrator rights).
  - Security policy (secpol.msc, Security Settings in gpedit.msc): password and account lockout
    policies, the security options by the names the editor gives them (User Account Control, LAN
    Manager authentication level, anonymous access...), and as administrator the user rights and
    the audit policy. Read through the Windows functions made for this, never from SAM or SECURITY:
    no password or secret is ever read.
  - What protects the PC: Secure Boot, memory integrity and the other virtualization-based
    protections, LSA protection, the vulnerable driver blocklist, Smart App Control, BitLocker, the
    antivirus and firewall in use and their state, Defender's real-time and tamper protection,
    SmartScreen. The network settings: proxies, DNS servers per adapter, DNS policy rules, DNS over
    HTTPS, shared folders. The installed Windows updates. The event logs (on or off, size, when each
    one was last cleared), the shadow copies of the drives and the space they may use, and the
    browser extensions (Chromium browsers and Firefox) with where each one comes from.
  - Autostart entries in most of the places Autoruns looks: Explorer shell extensions and shell
    service objects, Browser Helper Objects, Active Setup, per-user COM objects (COM hijacking),
    Winsock providers, print monitors, LSA and credential providers, Office add-ins, file type
    hijacks, debuggers, codecs, KnownDLLs and more, each with the module it loads and its signature.
  - Where code hides from the other lists: the file system filters loaded (drivers that see every
    file opened, read and written, with their altitude, instances and driver file; as
    administrator), the trust providers and subject interface packages Windows calls to decide
    whether a file is signed (replacing one makes unsigned files look signed, to Windows and to
    DeltaScope), and, as administrator, the processes whose memory holds code that no file
    explains: a program or DLL copied into memory rather than loaded from a file, a program
    replaced in memory after it started (process hollowing), memory both writable and executable
    in a program that does not compile code as it runs (.NET, Java, browsers and Electron apps are
    left out). A signed program that loads DLLs of its own from memory by design (WireGuard), or
    that holds 64 KB or less of writable and executable memory (its own hooks), and a program that
    holds 1 MB or less of it while it draws with an NVIDIA or AMD OpenGL driver (which compiles code
    into such memory), is shown but not as a point of interest. Only the first kilobyte of a region
    is read, to recognize a program's header, and the whole look is stopped after 20 s. A program
    whose folder was renamed after Windows first ran it is not taken for a replaced one when its
    headers in memory are those of its file. To look at that code, "Save the code to
    files…" in the details of a finding (as administrator, `DeltaScope-cli save-memory`) writes,
    for each of its processes that still runs, every program or DLL loaded from memory (as it is in
    memory, and rebuilt in the layout of a file, which antivirus engines and disassemblers read
    like the original), the program found at the image base of a hollowed process, and its writable
    and executable memory, with "Saved code.txt" listing each file with its address, size and
    SHA-256 (256 MB per file, 1 GB and 200 files per process at most; unreadable pages are written
    as zeros). Code downloaded over an encrypted connection cannot be read off the network, but
    once received it is in clear in the memory of the program that runs it. Antivirus software may
    delete these files as soon as they are written. The saved credentials of Credential Manager
    (target, type, user name, how long they are kept, when last written; never the password). The
    WSL distributions of each account (version, folder, state, default user, virtual disk) and,
    with the option "Read the files of WSL distributions (starts them)" (off by default,
    `--wsl-files`), the files where Linux starts programs in the current account's distributions:
    cron jobs, systemd units, init scripts, the scripts run at sign-in, ld.so.preload, accounts,
    sudo rules and the SSH keys allowed to sign in, each with its size, date and SHA-256.
  - What was done on the PC: the commands typed in PowerShell and in the Run box, and the files
    opened recently (Office, the Recent items of Explorer, the jump lists of the taskbar and the
    Start menu), with the drive each file was on (a removable drive by its label and serial
    number). The devices connected now or before (USB keys and disks, phones, keyboards, monitors,
    printers...), with when each was first plugged in, last plugged in and last removed. The BITS
    jobs: the downloads Windows runs in the background, and the program a job starts when its
    transfer ends, a discreet way to run a program again and again. As administrator, the files
    opened and the BITS jobs of every account.
  - The programs that ran and the important events of the logs (see below), and the digital
    signature, hashes, version and download address of every program the system items start or
    load, as the PC judged them: a snapshot can be checked on any other PC.
- **Programs run**: the traces Windows keeps of the programs that ran. Prefetch (the last 8 run
  times and the number of runs, as administrator), BAM/DAM (the last run of each program per
  account, as administrator), UserAssist (programs started from Explorer, per account), the
  compatibility cache (ShimCache) and, as administrator, Amcache, the inventory of programs Windows
  keeps for its compatibility checks, with the SHA-1, product, publisher, version, size and link
  date of each program and when Windows recorded it (recent versions of Windows 11 keep them in a
  database next to Amcache.hve, `InventoryApplicationFile.db`, read too), and, on Windows 11 22H2
  and later, the Program Compatibility Assistant (PCA, in `Windows\appcompat\pca`): the last launch
  of each program started from Explorer ("Launched (PCA)"), and what it noticed about the programs
  it watched (an installer that failed...). PCA keeps its lists when the event logs are cleared or
  Prefetch is off. ShimCache and Amcache tell that a program was on the PC, not that it ran: a
  program only they list says so. Amcache is kept open by Windows: it is copied with its logs into
  a temporary folder, read there, and the copy deleted.
  A comparison shows the programs run since the first snapshot, and flags those run from a
  temporary folder or a place where programs do not belong, and tools attackers often use
  (mshta, certutil, bitsadmin, vssadmin, wbadmin, PsExec, ProcDump, Mimikatz, cmstp).
- **Network use by program** (as administrator): how much each program sent and received over
  the network, per day, for the last 30 days, with the accounts and the kind of network (Wi-Fi and
  its name, Ethernet, mobile broadband, VPN), from the System Resource Usage Monitor (SRUM), which
  Windows writes every hour in `System32\sru\SRUDB.dat`. Even a program long gone is still there.
  The database is kept open by Windows: it is copied with its logs into a temporary folder, brought
  up to date and read there, and the copy deleted (a few seconds). A comparison shows the new days
  of each program, and flags a program that no longer exists, in a folder writable without
  administrator rights, that sent 10 MB or more in a day, and a program in a temporary or download
  folder that sent 100 MB or more. The live monitor does not watch it (it takes too long to read).
- **Folders opened** (the ShellBags): every folder someone opened in Explorer or in an Open or Save
  dialog, which Windows remembers to show it the same way next time, even after the folder was
  deleted or its drive unplugged: folders of every drive, network shares, phones and cameras, and
  the shell's own folders (This PC, Control Panel...), with when each was last opened when Windows
  tells it, the account, and whether the folder is on a removable or network drive or no longer
  exists. The current user's, and as administrator those of the other users signed in. A
  comparison shows the folders opened for the first time, and flags folders of an administrative
  share of another PC (C$, ADMIN$).
- **Program crashes**: the reports Windows Error Reporting keeps of the programs that crashed or
  stopped responding, which stay after the event logs are cleared and when Prefetch is off: when,
  the program and its version, what happened (stopped working, stopped responding...), the module
  the crash happened in, the exception code with what the common ones mean (access violation,
  security check failure or fail fast, heap corruption, stack overflow, breakpoint) and where in
  the module, and the report folder. Read from `ReportArchive` and `ReportQueue` in
  `%ProgramData%\Microsoft\Windows\WER` and in each account's `AppData\Local\Microsoft\Windows\WER`
  (the current account's, and as administrator those of every account); the newest 2,000 reports.
  The memory dumps next to some reports are not read, and nothing is sent. A crash in code that
  belongs to no DLL or program file (Windows names the module "unknown", or a "StackHash" bucket
  called from no module either) is flagged: code injected into a program often crashes this way.
  In a program that compiles code as it runs (a browser engine, .NET, Java), its own compiled code
  can crash this way too: the crash says so ("Compiles code"). A comparison shows only the new
  crashes that are flagged; the others come and go.
- **Important events** of the event logs, the last 30 days: services installed, logs cleared,
  scheduled tasks created or changed, accounts created, changed, given a new password by another
  account or added to powerful groups (Administrators, Backup Operators, Remote Desktop
  Users...), Remote Desktop logons, logons with explicit credentials, failed logons (per day and
  account; 10 or more is flagged), Microsoft Defender detections, protections turned off and
  exclusions added, PowerShell scripts that show strong signs (AMSI bypass, Mimikatz, a download
  run at once, code run in memory, hidden code), the audit policy changed (flagged when auditing is
  turned off), the system time changed (flagged when a program other than the time service moved
  it by 5 minutes or more), network shares accessed (per day, share and account; flagged for C$ or
  ADMIN$ from another PC), the start type of services changed (flagged when Microsoft Defender, the
  firewall, Security Center, the event log or Sysmon is disabled), and the processes created, with
  their command line, when Windows audits them (Audit Process Creation; the newest 300, flagged
  when they start a script host or an encoded or downloading PowerShell command). When Sysmon is
  installed, what it saw: processes created and network connections (the newest 300 of each),
  drivers loaded (flagged when unsigned), threads started in another process, the memory of lsass
  read, WMI event filters and consumers, and process tampering (all flagged). Processes created,
  network connections and the other frequent events are noise in comparisons unless flagged. The
  Security and Sysmon logs can only be read as administrator. When a log was cleared and a shadow
  copy of its drive was made before (a restore point, a backup, or the one DeltaScope keeps with a
  snapshot), the important events the clearing erased are read back from the copy of the log in it
  (as administrator; the 4 newest shadow copies made before the clearing): each one says which
  shadow copy it comes from and when the log was cleared ("Read back from"), and the clearing says
  how many it erased that were found ("Read back"). The events written between the shadow copy and
  the clearing are lost. Older clearings found in those copies are shown, and read back, the same
  way.
- **Timeline**: what happened on a PC day by day, from one snapshot: files created and modified,
  folders created, registry keys changed, programs run, important events, files opened, commands
  typed, devices plugged in and removed, BITS transfers, and program crashes ("Timeline" in
  "Browse snapshot", `DeltaScope-cli timeline`).
- **Suspicious files**, whatever changed: names that hide their real extension (right-to-left
  characters, `invoice.pdf.exe`), programs in places where programs do not belong or named like a
  Windows program somewhere else, hidden programs, programs hidden in alternate data streams, and
  programs whose creation date was set back, to hide a new program among old ones: the master file
  table keeps the date a file really appeared (as administrator), and a program is flagged when it
  came on its own among older files of its folder. Installers and archives also set back the dates
  of the files they write, but write many at once: on a PC with a million files, 3,700 had their
  dates set back and 1 was flagged. `check` also lists them for a snapshot of files only. A
  program, script or driver present in both snapshots whose creation date moved back, or got
  further behind the day it appeared in its folder, is flagged too, with its dates before and
  after (Windows Update replaces its own files by others with older dates: those are left out).
- **Permissions** of files, folders (as administrator, with the master file table) and registry
  keys: a comparison shows a "Permissions" change, readable ("Owner: Administrators · Full
  control: SYSTEM, Administrators · Read and run: Users"), when what was set on the item itself
  changed: its owner, whether it inherits from its parent, or its own entries. A change made on a
  folder or key shows there, not again on everything that inherits it. Write, modify, full
  control, change permissions or take ownership newly given to Everyone, Users, Authenticated
  Users, Interactive, Guests or Anonymous is a point of interest on programs, scripts and drivers,
  on folders of Windows and of installed programs, and on the registry keys that start programs or
  set security (services, Run keys, Image File Execution Options, Winlogon, LSA...): any account
  could then get administrator rights.
- **Files hidden from Windows** (as administrator): a rootkit hides its files by filtering what
  Windows lists to programs, but the master file table, read straight from the disk, still has
  them. A snapshot compares the two in the folders of the Windows drive where malware settles
  (Windows and its drivers and tasks, the programs, ProgramData, and the AppData, Temp, Downloads
  and Startup folders of every profile), and lists what only the disk shows.
- **History of an item**: "History" on a change, a file, a folder, a registry key or value shows
  what it was in each saved snapshot of the PC and what changed from one to the next
  (`DeltaScope-cli history`). About 0.1 s for six snapshots.
- **What changed in a text file**: "Show the changes" on a modified file shows the lines removed and
  added, with their numbers, against an earlier version kept by the live monitor or found in a
  shadow copy: UTF-8, UTF-16 and ANSI files, files up to 16 MB. "Copy as a diff" gives them as
  `diff -u` writes them. `DeltaScope-cli diff` compares two files, `compare --diffs` prints the
  lines changed in each modified text file that has an earlier version.
- **[Process Activity and Packet Capture](docs/process-activity.md)** in Live monitor follow individual process lifetimes, memory, network transfers and file activity on synchronized charts. Save a Live session to inspect exited processes. Optional, targeted packet capture can export PCAPNG with attribution metadata when an installed Windows provider supplies raw frames.
- **Network activity per program** ("Network activity" in the live monitor, `DeltaScope-cli
  network`): which programs talk to which hosts, as it happens. As administrator, every TCP and UDP
  packet is counted per program and per host, sent and received, with the names each program looks
  up and the addresses found, from the Windows kernel's event trace: even a connection of a few
  milliseconds is seen. Without administrator rights, the TCP connections are read every 2
  seconds: the programs and their hosts, without what they carry. Connections within the PC
  (loopback) are shown on request. A recorded installation also says which hosts it talked to.
- **Network history**: the background watch writes down each day which program talked to which
  host and port, when first and last, how many times and, as administrator, how many bytes each
  way (`Background log\Network 2026-12-18.csv`, 30 days kept). It notifies when a program uses the
  network for the first time; the very first time it runs, it learns for 10 minutes what already
  uses the network, without notifying. "Show" in "Network activity" picks a day, `DeltaScope-cli
  network-log` prints one.
- **Processes started** ("Processes started" in the live monitor): every process started while
  watching, with its command line, the process that started it, when it started and ended, and its
  signature. As administrator the kernel's event trace tells of each process as it starts, with its
  command line, even of one that ends at once; otherwise the list of processes is read twice a
  second.
- **DLLs and drivers loaded** ("DLLs and drivers" in the live monitor, as administrator): every DLL
  each process loads while watching, once per process, with where it is in memory and its
  signature, and every driver loaded into the kernel. Points of interest, each path once: a driver
  loaded (its signature checked and compared with the LOLDrivers list), a DLL loaded from a folder
  writable without administrator rights, and a DLL that has the name of a Windows DLL (one in
  System32) loaded from another folder, a way to make a signed program run planted code (DLL
  side-loading; the C and C++ runtimes and other DLLs programs commonly bring along are left out).
- **Threads started in another program** (as administrator): a program that starts a thread in
  another one runs its code inside it (code injection). Each one is a point of interest, with both
  programs, the address the thread starts at and the DLL it falls in (or none: code the program
  wrote into memory). Left out: the first thread of a new process, the threads Windows starts that
  way on its own (System, the console's Ctrl+C handlers from csrss.exe), DeltaScope's own, and the
  same two processes again.
- **Identifier access** in the live monitor shows registry queries, supported local WMI requests
  and attempts to open or read selected application settings files. Run as administrator and enable **Registry**
  and **File and ID reads** before starting the program. Each event includes a source, a result
  and the confidence in the match. A known value name without a resolved key is a weak clue.
  A denied key open or a list of values does not identify a particular field. The event omits the
  value, the raw WMI query and file contents. **ID alerts** can flag denials or all observations.
  Only alerts are throttled, once per process and result each minute. Logging remains bounded.
  In **Process Activity**, filter by **ID access** and open **Identifiers**. Enable **Network
  activity** to see subsequent outbound activity for the same instance under **Correlations**.
  [Reading ID events](docs/process-activity.md#reading-identifier-events) explains the limits.
- **Files read** ("File and ID reads" in the live monitor, an option off by default, `DeltaScope-cli monitor
  --reads`; as administrator): every file the programs named in the program filter read, and the
  sensitive files any program reads: the passwords, cookies and keys saved by Chrome, Edge, Brave,
  Opera and Firefox, password vaults (`*.kdbx`), the registry hives SAM, SECURITY and SYSTEM and
  their backups, the Active Directory database (`NTDS.dit`), Windows' protected secrets (DPAPI keys,
  saved credentials, the credential vault), SSH keys, certificates and keys (`*.pfx`, `*.p12`,
  `*.pem`, `*.key`) and Outlook mailboxes. Reads are added up per program and file (bytes, number of
  reads, first and last time). A sensitive file read by a program it does not belong to (the
  browser for its own files, Windows for its hives, Microsoft Defender and Windows Search for
  everything...) is a point of interest: "Read the passwords saved by the browser". With the option
  on, the background watch (run as administrator) follows the sensitive files too. DeltaScope never
  reads these files itself. A file already open when watching started is not named, so its reads
  are not seen.
- **Scripts run** ("Scripts" in the live monitor, as administrator): what the antimalware scans
  (AMSI) saw, PowerShell, VBScript and JScript, Office macros and .NET assemblies loaded from
  memory, and the script blocks PowerShell writes (all of them when its "script block logging"
  policy is on, otherwise the ones it finds suspicious itself). Text is kept up to 64 KB per
  script (AMSI gives at most 32 KB), binary content by its size and SHA-256; the same text run
  again by the same program is one line. A script that starts a script host the way malware does,
  runs code it downloads or decodes, or tries to turn off the antimalware scan, or that the
  antimalware program finds malicious, is a point of interest.
- **Acting on a program**, from "Processes started" and "Network activity", always after a
  question: end one of its processes, or block it in Windows Firewall (as administrator: two rules,
  in and out, named "DeltaScope: block ..." in the group "DeltaScope"; "Remove the firewall block"
  deletes them). The processes Windows cannot run without, and DeltaScope itself, are never ended.
- **Your own alert rules** ("Alert rules" in the ☰ menu, `alert-rules.txt`): one folder, file or
  registry key per line, with `*`, `**` and `?` as for the noise rules. A change that matches one
  is a point of interest, named after the rule, in comparisons and the live monitor, and the
  background watch notifies it, even with "Notify points of interest" off. The rules apply a few
  seconds after the file is saved.
- **Hidden changes**: a file whose contents changed while its size and modification date stayed the
  same (a way to hide a change) is found through the NTFS change journal of its drive, without
  administrator rights, and so is a file replaced by another one with the same size and date.
  Files a program keeps open are read one by one, so their real size and date are compared.
- **Which program did it** (as administrator): the live monitor and recordings name the program that
  made each change, traced by the Windows kernel, with the program that started it. They can show
  only the changes of chosen programs, or hide them: type them in "Filter by program" (a name such
  as `setup` or `setup.exe`, `*` and `?` as wildcards, a folder or a process number; a minus sign
  hides: `-svchost.exe`), or right-click a change. Reports then say which programs were kept.
  A comparison of two snapshots of this PC names them too for the changes the background watch saw
  between them (from its log, see below): all the programs that changed a file, key or value, the
  most recent first, with the time of the last change ("Changed at"). The note above the list says
  which hours the log covers: changes made while the watch was not running name no program. A
  folder or key added or deleted whole is named only when the watch logged the folder or key
  itself.
- **Changes by program** groups the files, folders, registry keys, values and system items each
  program created, modified, renamed or deleted. Repeated changes to the same item appear on one
  line with a count and the first and last times seen. Use **Export** in the live monitor or in
  results that name programs to save an interactive HTML report or a CSV file. **Logs by program…**
  opens the same report for one or more daily logs or CSV exports of the live monitor.
- **Recording an installation**: "Record an installation" (or `DeltaScope-cli record setup.exe`)
  takes a snapshot, runs the program, waits for it and every program it starts, takes another
  snapshot and shows what changed. As administrator, changes made meanwhile by other programs are
  set apart.
- **Bringing deleted files back**: a comparison says where a deleted or changed file can be found
  again: in the Recycle Bin, in a shadow copy of its drive (restore points, as administrator), in
  the shadow copy DeltaScope can keep with each snapshot (an option, as administrator), or in a copy
  kept by the live monitor. "Bring back" puts it back, never over a file that is there again, and
  so does the undo script.
- **Copies of new files**: the live monitor copies each new file (not noise), and each new program or
  script anywhere, as soon as nothing writes to it any more, and every version of the files you
  list in "Files to always keep". A program that deletes what it dropped cannot take it away. Copies
  end in `.kept` so that they cannot run by mistake, and are kept 7 days, 2 GB at most.
- **Known vulnerable and malicious drivers**: the security check, comparisons and the live monitor
  flag drivers, loaded kernel modules and `.sys` files whose SHA-256 or Authenticode hash is in the
  LOLDrivers list. The list is built in; `DeltaScope-cli update-driver-list` or the Update button
  (in the Snapshots tab and above each security check) downloads the latest one. DeltaScope goes
  online only then, and for the check for new versions if you allow it (see Download). The window
  points out a list not updated for 30 days.
- **Watching in the background**, from an icon in the notification area: a log of the changes per
  day (30 days kept), copies of new files, a notification for each point of interest, and a
  snapshot each day (the last 7 kept). It can start with Windows (an option, for your account only),
  with administrator rights too: then, set up from DeltaScope run as administrator, a scheduled
  task ("DeltaScope background watch") starts at sign-in a copy of DeltaScope kept in
  `C:\Program Files\DeltaScope background watch`, which only administrators can change, with the
  data of the DeltaScope that set it up. After an update of DeltaScope, "Update the copy" replaces it.
  Its log also names the programs behind the changes of a comparison of two snapshots taken while
  it ran, the daily snapshots included.
- **Renames and moves**: a file or folder that was renamed or moved is one change ("Renamed from",
  "Moved from"), not a deletion plus an addition, empty folders included; a moved folder also lists
  what changed inside it. On NTFS, files and folders are followed by their file ID, which a rename
  or a move on the same drive keeps; elsewhere, and when comparing two folders, by name, size and
  date. Changes of folder attributes (hidden, read-only, system) are shown too. A renamed local
  account is recognized by its SID.
- **Opening a snapshot on its own**, without comparing it, for example one taken on a friend's PC:
  "Open" in the Snapshots tab, "Open a snapshot file...", a `.dsnap` file dropped on the window, or
  `DeltaScope.exe "file.dsnap"`. The "Browse snapshot" tab shows its system items with the
  security check below (what deserves a look), its folders and files (size, dates, attributes,
  alternate data streams, what each folder holds) and its registry keys and values, with an
  address bar that also takes Registry Editor's addresses and a search by name, with `*` and `?`
  as wildcards (`*.sys`), in the values' data too. A snapshot keeps the data of values up to 1 KB;
  larger ones only by a hash. About half a second for a snapshot of a million files. A snapshot
  from another PC is read as it is. It keeps the digital signatures and hashes of the
  programs its system items start or load, checked against the list of known vulnerable drivers
  too; the other files of that PC cannot be checked, and nothing can be opened in Explorer or
  Registry Editor. Columns are widened by dragging their borders. Several lines can be selected
  (Ctrl+click, Shift+click, Shift+arrows, Ctrl+A) to copy their paths or, in a snapshot of this PC,
  to delete them (below).
- **Deleting from this PC**: in a snapshot of this PC, the files, folders, registry keys and values
  selected can be deleted ("Delete from this PC...", or the Delete key), after a question that says
  what will go, what is no longer there and what changed since the snapshot. Files and folders go
  to the Recycle Bin. Registry keys and values are first saved in a `.reg` file in `Registry
  backups` (open it to put them back). What Windows needs is refused: drives and hives, the folders
  and keys Windows cannot run without (System32\drivers, config, DriverStore, WinSxS, the keys of
  the services, the Run keys, Winlogon, CLSID...; what is in them can be deleted), the main
  folders of the profiles, DeltaScope and its data. A snapshot of another account cannot touch
  that account's HKCU.
- **Security check** of the PC as it is now, without a snapshot: everything that starts with Windows
  (autostart entries, services, drivers, scheduled tasks, WMI subscriptions), the drivers loaded in
  the kernel and the running programs and DLLs, with their signatures. It flags what deserves a
  look: program hijacks (Image File Execution Options, SilentProcessExit), AppInit and AppCert DLLs,
  a replaced Windows shell, unsigned programs started by Windows, unsigned drivers in the kernel,
  programs started from folders anyone can write to, encoded PowerShell commands, disabled
  protections (Defender, firewall, Security Center, Windows Update), antivirus exclusions, the
  Guest or built-in Administrator account enabled, services that accounts other than
  administrators can reconfigure, services and drivers that Windows hides even from administrators
  (a way to hide one), programs run when a service fails, service DLLs in folders anyone can write
  to, Group Policy scripts, passwords stored with reversible encryption, powerful rights granted to
  every user or directly to a user account, User Account Control turned off, LM or NTLMv1
  authentication, anonymous access to accounts, shares and named pipes, file system filters whose
  driver is missing, unsigned or of an unknown service, trust providers outside Windows' own folders or
  not signed by Microsoft, code in memory that no file explains, a library preloaded into every program
  of a WSL distribution...
- **Live monitor**: the same, as it happens. File changes on every drive (shown about 0.3 s after
  they happen; a file saved three times in a row shows "changed 3 times"), registry keys and values
  (about 0.15 s), processes, services, drivers, kernel drivers and ports (checked every 2 s), and
  the other system items, such as DLLs, tasks, autostart entries and local accounts, every 15 s
  (less often when reading them takes long; reading the code in memory of every process took
  0.1 s on GitHub's test machines; the files of WSL distributions are only read by snapshots,
  never by the monitor). Files and programs are watched at once; the registry
  needs a few seconds to read its starting point (about 4 s for 420,000 keys): from its second
  start, it takes the plan of its watches from the last one instead of counting every key again.
  With nothing changing it uses no CPU. A hive that Windows unloads and loads again (a user signing
  out and in) is not reported as deleted and added: only what really changed in it is. A hive that
  Windows loads after the start (HKLM\DRIVERS when it needs it, the profile of a user who signs in)
  is watched from then on. As administrator, the event trace that names the programs also shows
  the DLLs and drivers loaded, the threads started in another program, the scripts run and, as an
  option, the files read (see above); their points of interest are changes like the others, in the
  list, the exports, the command line and the background watch's log and notifications. The status
  line says how many events the trace read, and how many Windows could not deliver when the PC is
  very busy.
- **Speed on recent processors**: on processors with performance and efficient cores (Intel since
  the 12th generation), the window and the command line ask Windows not to slow them down: on the
  efficient cores, reading the registry takes twice as long. The background watch leaves that to
  Windows.
- **Folder and backup comparison**, optionally byte by byte (finds damaged copies even when the
  size and date are identical).
- **Points of interest**: autostart locations, security settings, executables in system folders or
  in folders writable without administrator rights, new drivers, certificates, antivirus
  exclusions, boot options that weaken security (test signing, integrity checks off, debuggers,
  safe mode, hypervisor off), new local accounts, accounts enabled or left without a password, new
  members of the Administrators, Remote Desktop Users and other groups that control the PC, a
  service that now loads another DLL, runs a program when it fails, lost its protection or can be
  reconfigured by anyone, a service or driver now hidden even from administrators, security
  services disabled, Group Policy settings that touch Defender, the firewall, User Account Control
  or what starts automatically, a weaker password or lockout policy, a powerful user right given
  to one more account, less auditing, a protection turned off, a proxy or DNS server set, a new
  shared folder, an update uninstalled, an event log cleared or turned off, shadow copies deleted
  or left without space, a browser extension forced by a policy or installed by another program, a
  COM object or file type taken over, contents changed without changing the size and date, a known
  vulnerable driver, a program run from a temporary folder, a log cleared, a service installed
  that runs a script, Defender turned off or given an exclusion, a Remote Desktop logon, many
  failed logons, a new file system filter or a changed altitude, a trust provider changed or
  outside Windows' own folders, code that appears in a process's memory without a file, a new
  saved Remote Desktop or Windows credential, a new WSL distribution or one that now starts as
  root, a new or changed cron job, systemd unit, startup script or SSH key in one, a creation date
  set back, a name that hides its extension, a boot program added or changed in the EFI system
  partition (Windows updates change `bootmgfw.efi` too: its digital signature tells which), write
  access given to every user on a program, a folder of Windows or of an installed program, or a
  sensitive registry key...
- **Digital signatures** of new and modified executables, DLLs and drivers (embedded signatures
  and Windows catalogs, offline), with publisher, version, SHA-256 and the address a file was
  downloaded from.
- **Noise filtering**: caches, logs, telemetry and indexes are classified as noise and hidden on
  request. Add your own rules in `custom-noise-rules.txt` ("Noise rules" in the ☰ menu).
- **Reports**: interactive HTML, CSV, JSON. **Undo script**: PowerShell that reverts the changes
  shown: it removes what was added, puts back registry values, moves renamed and moved files and
  folders back, restores folder attributes, creates deleted empty folders again, disables local
  accounts that were added (without deleting them), puts group members back and the password,
  lockout and audit policies (net accounts, auditpol). What cannot be scripted safely (Group
  Policy settings, user rights) is listed to be done by hand. It only simulates unless run with
  `-Apply`.

## Identity

Open **Identity** to scan this PC. Select a row to see what the field means and what might change
it. **Reveal this row** shows the value, its source and the device, profile or program it belongs
to. **Show all values** also lets you search values and paths. You can copy individual values or
open their history in saved snapshots.

To check what a new installation kept, choose **Save private baseline…** and save the `.dsid`
on another drive. After setup, open **Identity**, scan this PC and choose **Compare with baseline…**
to select the earlier file. The two PC names can differ. **Open inventory…** also lets you use a
saved `.dsid` or `.dsnap` in place of the current scan. A baseline contains the entire inventory,
including hidden values and rows outside the current filter. It is unencrypted. Use a new file
name each time.

- **System Identity** covers Windows device name, Device ID (SQM MachineId on supported builds),
  Machine GUID, Product ID, OS product content ID, Windows Update, account and group SIDs,
  user profiles, advertising settings, the non-roaming user ID when Windows exposes it, local
  Microsoft account and organization registrations, licensed product and application IDs, SMBIOS, disks, partitions,
  volumes, adapters, network profiles and Plug and Play devices. Windows may reuse the same
  container for many devices. Some values identify a model, installation, profile or service.
  The [publisher system ID](https://learn.microsoft.com/en-us/uwp/api/windows.system.profile.systemidentification.getsystemidforpublisher)
  is the value Windows returns to DeltaScope. A TPM or UEFI source can survive a clean install.
  A registry-backed ID can change. Inspect the source and compare actual values.
- **Global Device ID (GDID)** appears under **Microsoft**. Search for `GDID` and select
  **Reveal this row** to inspect the local candidate. Microsoft documents
  [GlobalDeviceId](https://learn.microsoft.com/en-us/windows/deployment/update/wufb-reports-schema-ucdostatus)
  as an internal identifier in Windows Update reports. DeltaScope reads only the named `LID` value
  under `HKCU\Software\Microsoft\IdentityCRL\ExtendedProperties` for this check. It converts
  a 16-digit hexadecimal string starting with `0018` to `g:` followed by its decimal value.
  This is a local inference. Different Windows profiles can yield different candidates.
  DeltaScope does not contact Microsoft to confirm the association. An absent value appears
  as **Not present** and an unsupported format as **Unavailable**.
- **Microsoft** also includes the Store's primary web account ID and the tenant ID and domain
  recorded in [Windows Autopilot diagnostics](https://learn.microsoft.com/en-us/autopilot/troubleshooting-faq).
  Those tenant fields can be empty on an unmanaged PC.
- **Windows** includes installation timestamps in UTC, the Windows prefetch BootId counter,
  build and update details, language and time zone. BootId can change on startup and is not
  a unique hardware identifier. **Privacy** and **Network** include local settings for Secure
  Boot, Remote Desktop, the proxy and time synchronization. Effective policy can differ.
  **Live context** shows the current session's display count, remote session flag, power
  status and approximate idle time on request. None of these live readings enter the inventory.
- **Hardware and network** include selected SMBIOS fields directly from firmware, numeric
  monitor serials and manufacturer codes from EDID, storage adapter serials when available,
  GPT partition type GUIDs, device classes, driver keys, parent instances, bus and location
  paths, audio endpoints and local Bluetooth radios. Network details include interface LUIDs,
  temporary interface indices, local IPv4 and IPv6 addresses and DHCPv6 client and association
  IDs by adapter. Addresses can change during normal use. DeltaScope contacts no external IP
  service and does not search for nearby Bluetooth devices.
- **Hardware** lists the motherboard SKU separately from the system SKU. On PCs with a
  compatible NVIDIA driver, DeltaScope reads the **NVIDIA GPU UUID** through the driver's
  NVML library in the Windows system directory. This is the UUID shown by
  [NVIDIA SMI](https://docs.nvidia.com/deploy/nvidia-smi/index.html) with `-L`.
  The GPU device instance ID remains available independently. Additional fields describe the
  processor, RAM, GPU driver, firmware, monitor and audio devices, disk capacity and the
  profile volume. ACPI collection lists table signatures without reading table contents.
- **TPM** rows in **Hardware** show the SHA-256 hash of the endorsement public key and the
  source, issuer, serial number and thumbprint of the first manufacturer certificate, falling
  back to the first additional certificate. When Windows detects a TPM, DeltaScope runs the
  built-in [Get-TpmEndorsementKeyInfo](https://learn.microsoft.com/en-us/powershell/module/trustedplatformmodule/get-tpmendorsementkeyinfo)
  command in Windows PowerShell with profiles disabled. It requests only public information.
  Windows can expose the hash without a certificate. An absent TPM gives **Not present**,
  while a blocked query or timeout gives **Unavailable**. Where supported, the Windows
  Platform Crypto Provider supplies the public EK and SRK blobs. The SRK fingerprint uses
  the exact returned public bytes. DeltaScope does not provision the TPM, open any private
  key or generate an attestation.
- **Network** shows configured IPv4 and IPv6 default gateways per adapter. **ARP cache entry**
  shows IPv4 to MAC mappings already cached by Windows, including static broadcast and multicast
  entries. Reveal a row for its interface index, IP address and MAC address. The scan reads up
  to 16,384 cache entries, skipping unresolved mappings, and sends no probes. Private inventories
  can therefore contain other devices' addresses. These entries can expire between scans.
- **Application Identifiers** shows Windows AppContainer SIDs and named settings in Chromium
  browsers, Firefox-family profiles, Thunderbird and Code-family editors. An AppContainer SID
  can identify the same application on many PCs. The scan also checks selected branches under
  `HKCU\Software` and `HKLM\Software` and common application settings files. A recognized name
  such as `InstallId` or `DeviceGuid` with a GUID or hexadecimal value is a **candidate**. It may
  be shared or left behind by removed software. Its presence does not establish tracking.
  Local candidates also include the installation UUID in Claude Desktop's ant-did file and
  the top-level userID in Claude Code's configuration, when available in a recognized format.
  Neither establishes an account identity or the field received by a service.
- **Coverage** summarizes the full inventory irrespective of the selected filters. A field counts
  once per group. Identical value strings count once even across different groups. A row can hold
  a list or a setting. None of these totals measures the number of unique devices or people.
  Expand the coverage menu to see access errors and scan limits. To inspect an affected location,
  select **Unavailable** and reveal the row. Remote service records, private application formats
  and fields outside the selected sources can remain unknown.
- The registry search is limited to 150,000 keys, 32 levels, 20,000 matches and eight seconds.
  Individual named browser and editor files have an 8 MiB limit. Additional discovery checks
  common configuration names in the current user's Roaming, Local and LocalLow application data
  folders and in ProgramData. It searches up to four levels on fixed drives, skipping links,
  offline placeholders, credential folders and caches. This pass has its own limits of eight
  seconds, 24,000 folders, 500,000 entries, 5,000 matches and 48 MiB across files up to 2 MiB each.
- **Unchanged** and **Changed** compare the same named field and context. **Added** and **Removed**
  mean a value was found on one side. A new disk number, adapter name or profile path can change
  which rows match. **Not present** means an optional value was absent. **Unavailable** covers
  access errors, incomplete sources and missing or placeholder hardware serials. **Not recorded**
  means the earlier scan did not cover that field or an inventory is partial. When opening older snapshots,
  DeltaScope uses only their saved header, account and registry data. It never substitutes the
  viewing PC's current values.

**Export…** writes the filtered rows as CSV or JSON. Masked exports hide values, paths and
contexts even when the screen shows them. Private exports contain those details. Regular comparison
reports mask identity rows and recognized individual registry values. Other sections of a general
report, raw registry data, history, file paths and snapshot headers can still identify a person or PC.

## Command line

```
DeltaScope-cli identity --summary
DeltaScope-cli identity --find GDID
DeltaScope-cli identity --find "NVIDIA GPU UUID"
DeltaScope-cli identity --find "TPM EK"
DeltaScope-cli identity --find "Default gateway"
DeltaScope-cli identity --find "ARP cache"
DeltaScope-cli identity --save E:\before.dsid
DeltaScope-cli identity now --before E:\before.dsid --json masked.json
DeltaScope-cli identity latest --before previous --changes --csv changed.csv
DeltaScope-cli identity --find "Machine GUID" --show-values
DeltaScope-cli history "Windows > Machine GUID" --category identity --all-pcs
DeltaScope-cli snap "Before install"
DeltaScope-cli snap "After install"
DeltaScope-cli compare previous latest --html report.html
DeltaScope-cli compare latest now
DeltaScope-cli compare previous latest --diffs
DeltaScope-cli compare previous latest --program setup.exe --verbose
DeltaScope-cli folders D:\Photos E:\Backup\Photos --content
DeltaScope-cli check --html security.html
DeltaScope-cli check "Friend's PC.dsnap" --html friend.html
DeltaScope-cli show "Friend's PC.dsnap"
DeltaScope-cli show "Friend's PC.dsnap" "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
DeltaScope-cli show "Friend's PC.dsnap" C:\Windows\System32\drivers --find "*.sys" --sort size
DeltaScope-cli timeline "Friend's PC.dsnap"
DeltaScope-cli timeline "Friend's PC.dsnap" --day 2026-12-18 --only programs,events
DeltaScope-cli timeline "Friend's PC.dsnap" --only opened,commands,devices,bits
DeltaScope-cli history C:\Windows\System32\drivers\etc\hosts --changes
DeltaScope-cli history Spooler --category services
DeltaScope-cli diff "settings before.ini" settings.ini
DeltaScope-cli network --duration 60
DeltaScope-cli network-log --days
DeltaScope-cli network-log 2026-12-18 --find chrome
DeltaScope-cli monitor --log changes.csv
DeltaScope-cli monitor --by-program programs.html
DeltaScope-cli by-program --html latest.html
DeltaScope-cli by-program 2026-12-18 changes.csv --csv by-program.csv --find setup
DeltaScope-cli monitor --program setup.exe --program msiexec.exe
DeltaScope-cli monitor --reads --program setup.exe
DeltaScope-cli record "C:\Downloads\setup.exe"
DeltaScope-cli save-memory svchost.exe 1234 --out "D:\Saved code"
DeltaScope-cli snap "Before cleanup" --shadow-copy
DeltaScope-cli snap "With WSL" --wsl-files
DeltaScope-cli update-driver-list
DeltaScope-cli check-update
DeltaScope-cli help
```

`snap` and `record` read the EFI system partition as administrator, with the drives of the
settings (not with `--root`); `--no-efi` leaves it out.

`show` lists what a snapshot holds without comparing it: with only the file, a summary; with a
folder or a registry key, what is in it. `--find` searches below it by name (`*` and `?` as
wildcards), `--in-data` in the values' data too; `--sort size|modified|created`; `--limit` (1000 by
default). `check` followed by a snapshot runs the security check on its system items.

`timeline` counts what happened each day; `--day` lists that day, newest first. `history` takes a
file, a folder or a registry key (`--value` for one of its values, `--category services` and the
like for a system item) and reads every saved snapshot of this PC. `network` prints each new host
a program talks to, then, at Ctrl+C or after `--duration`, what each program sent and received
(`--program` and `--hide-program` as for `monitor`, `--local` for the connections within the PC).
For `identity`, `--summary` prints coverage and any gaps without listing individual rows.
`--show-values` reveals values in the terminal only. Add `--export-values` to
write a private CSV or JSON. Use `--before` without `--changes` to keep unchanged IDs in the list.

With registry monitoring enabled, `monitor --reads` reports queries for identifiers in the live
event stream. It also follows the files read (as administrator): the files the `--program`
programs read and the sensitive files any program reads; a sensitive file read by a program it
does not belong to is printed as it happens, and at Ctrl+C or after `--duration` each program's
files are listed, the most read first, with bytes, reads, first and last time.
`network-log` prints a day of the network history the background watch wrote (today by default):
each program, busiest first, with its hosts, and the programs seen on the network for the first
time that day. `--days` lists the days kept, `--find` keeps the programs and hosts that contain a
text.

`by-program` reads the latest background log by default. Give it dates, CSV files from **Export**
or `monitor --log`, or a mix of both. Use `--find` to filter by program path and `--verbose` to
list items in the terminal. The terminal hides noise unless you pass `--include-noise`. The HTML
report has a noise switch and the CSV marks noise in its own column. For a report directly from
`monitor`, `record` or `compare`, add `--by-program programs.html`. Changes without a known program
appear under “(program not traced)”.

`compare` takes `--program` and `--hide-program` as `monitor` does, for the changes whose program
the background watch's log names. `save-memory` (as administrator) takes process IDs or program
file names (`svchost.exe` or `svchost`: every running process of that program) and saves the code
the security check finds in their memory, one folder per process ("svchost.exe 1234", with "Saved
code.txt"), in `--out` or a new "Saved code <date time>" folder of the current folder.

`DeltaScope-cli.exe` is the console version: the terminal waits for each command and gets its exit
code (0 success, 1 error, 2 bad arguments). In PowerShell, from its folder, type `.\DeltaScope-cli`.
`DeltaScope.exe` accepts the same commands, but a terminal does not wait for it.

Undo scripts only simulate unless run with `-Apply`. If PowerShell refuses to run scripts:
`powershell -ExecutionPolicy Bypass -File "Undo changes.ps1"` (then the same with `-Apply`).

## Administrator or not

Without administrator rights everything works, but protected folders and registry keys are skipped
and files are read with a parallel folder walk (about 1 s for a million files once Windows has them
in cache). As administrator, NTFS drives are read straight from their master file table, which also
lists alternate data streams (hidden data attached to files, such as the "downloaded from" mark).
It takes about 2 s for a million files, whether Windows has them in cache or not, and gives the
exact size and date of files kept open or with several names (hard links), which a folder walk can
see out of date. So comparing a snapshot taken as administrator with one taken without shows those
files as changed: compare snapshots taken the same way. Only the master file table gives the
permissions of files (each one read once per volume, through the backup privilege of
administrators): a comparison with a snapshot that does not have them compares no file permissions,
and says so. The EFI system partition is read as administrator only; a comparison with a snapshot
that did not read it leaves its files out, and says so. Registry permissions are read either way,
for the keys the account can open.

Some registry hives can only be read as administrator (the boot configuration, the profiles of the
service accounts), and Windows loads HKLM\DRIVERS only when it needs it and the profile of a user
only while that user is signed in. A comparison only compares the parts of the registry that both
snapshots read, and says which ones it left out. In the same way, the user rights and the audit
policy can only be read as administrator: they are compared only when both snapshots have them.
Windows also hides some scheduled tasks from standard users, and lets only administrators list the
DLLs loaded by services and by programs run as administrator: a snapshot taken as administrator
notes which ones the same user does not see without administrator rights, and a comparison with a
snapshot taken without them leaves those out, and says how many. A snapshot taken as administrator
by an earlier version has no such notes for the DLLs: a comparison then leaves out the DLLs that
only it lists, and says so.

Only administrators can see which program made each change, list and make shadow copies, and read
the Security and Sysmon event logs and whether LSA protection runs. Programs run: the Prefetch
files, BAM, Amcache and PCA can only be read as administrator; UserAssist and the compatibility
cache are read either way. The network use by program (SRUM) can only be read as administrator,
and the folders opened and program crashes of other accounts too. Amcache.hve and SRUDB.dat are
kept open by Windows: they are read through Windows when it shares them, otherwise straight from
the disk (NTFS drives), into a temporary folder that is deleted afterwards; the originals are
never written to.
Windows writes no Prefetch files when the SysMain service is disabled, and no UserAssist entries
when "Let Windows track app launches" is off: the snapshot says so.
Network activity: as administrator every packet is counted and the names looked up are seen;
otherwise the connections are read every 2 seconds (Windows lets only administrators read the DNS
cache, so hosts are then shown by their address).
Many sites can share an address: a host keeps the name it had when the program talked to it (the
name the program looked up for that address, else the last name looked up for it then), and
lookups made later by other programs do not change it.
The DLLs and drivers loaded, the threads started in another program, the files read and the
scripts run come from the event trace: administrators only. PowerShell writes every script block
only when its "script block logging" policy is on (Group Policy: Administrative Templates >
Windows Components > Windows PowerShell); otherwise its scripts are seen through the antimalware
scans, which need an antimalware program that uses AMSI, such as Microsoft Defender.
Files hidden from Windows can only be looked for as administrator, since the disk is read
directly, and only administrators can block a program in the firewall. Processes started: without
administrator rights, a process that lives less than half a second can be missed, and the command
lines of other accounts' processes cannot be read. The files opened and the BITS jobs of other
accounts are read as administrator only. Windows keeps no Recent items when "Show recently opened
items in Start, Jump Lists and File Explorer" is off: the snapshot says so.

File system filters and code in memory can only be read as administrator: a comparison with a
snapshot taken without administrator rights leaves them out, and says so. Saved credentials are
those of the account DeltaScope runs as (Windows gives each account only its own): two snapshots
taken by different accounts do not compare them. The WSL distributions of the other accounts are
read as administrator, while those accounts are signed in, and their files are never read (WSL
shares only the current account's distributions). A file the distribution does not let Windows
read is listed with "(could not be read)". When only one of two snapshots read the files of a
distribution, they are not compared. Trust providers are read either way.

## Bringing files back and copies

The Recycle Bin is read at each comparison, and so are the shadow copies as administrator. The
shadow copy made with a snapshot (option "Keep a shadow copy of the drive with each snapshot") is
deleted with the snapshot; Windows also deletes old shadow copies when it needs the space. The
live monitor's copies are in `Kept files` (with `index.tsv`, which lists where each copy came
from), the background logs in `Background log`.

## Data

Snapshots, settings, noise rules, alert rules, `error.log`, the `.reg` files of what was deleted
(`Registry backups`), the background logs and network history (`Background log`) and the plan of
the live monitor's registry watches (`registry-watch-plan.tsv`, and
`registry-watch-plan-admin.tsv` as administrator: the keys it watches, made again every week) are
kept next to the executable when that folder is writable, otherwise in `Documents\DeltaScope`:
"Data folder", in the ☰ menu, opens it.

Keep snapshots private. **System** records system and application identifiers in full, commands
typed in PowerShell and the Run box, recently opened files and device serial numbers. It checks
selected settings even when the full file or registry inventory is off. Untick **System** or pass
`--no-system` to leave out these system items. Registry data, file paths, permissions and the
snapshot header can still contain identifiers. The dedicated `.dsid` baseline includes only the
identity inventory and is also private.

Snapshots are in format 6 since 1.5.0: it adds the NTFS security ID of every file and folder
(master file table only), the number of each registry key's permissions, a section with the
owners and access lists these refer to (once per volume and once for the registry, with the names
of the accounts they give), and which root is the EFI system partition. DeltaScope 1.4 and older
refuse format 6 snapshots; 1.5.0 reads every older format, whose snapshots have no permissions, so
none are compared. Format 5 (1.0.0 to 1.4) has the layout of format 4. The development versions
that came before 1.0.0, numbered 2.0 to 2.5, wrote formats 2 to 4: their snapshots are still read
and compared. The separate 2.6 build also writes format 4. When comparing it with format 6,
DeltaScope leaves out permissions and categories that 2.6 did not record.
Format 4 (2.4 and 2.5) added how far each file's creation date was set back and when each
registry key last changed, and a snapshot also keeps the facts of the programs its system items
start or load, the programs run and the important events. Format 3 added the NTFS file IDs and
the dates and attributes of folders, and since 2.3 which files the NTFS change journal saw written
and the shadow copies made with them. In format 2, renames are found by name, size and date. What
an older snapshot lacks is left out of comparisons, which say so: snapshots taken by 2.0 lack the
details of services and drivers, Group Policy and the security policy, and those that 2.0 and 2.1
took without administrator rights lack the services and drivers that Windows hides from standard
users.

## Building

Rust (MSVC toolchain) and the Visual Studio Build Tools:

```
cargo build --release
```

The programs are `target\release\DeltaScope.exe` and `target\release\DeltaScope-cli.exe`, for the
processor of the PC that builds them. The released ones link the C runtime statically, so that
they run without the Visual C++ redistributable: to build them the same way, set
`$env:RUSTFLAGS = "-C target-feature=+crt-static"` in PowerShell first. For an ARM PC from an x64
one: the Visual Studio component "MSVC ARM64 build tools", `rustup target add
aarch64-pc-windows-msvc`, then `cargo build --release --target aarch64-pc-windows-msvc` (the
programs are then in `target\aarch64-pc-windows-msvc\release`).

On GitHub, `.github/workflows/build.yml` builds both programs for x64 and ARM64, each on a machine
of its processor, and runs the tests (`cargo test --lib`) on both, on every push to the main
branch, on pull requests and on demand. Each run keeps the programs, this README and the licenses
as the artifacts "DeltaScope-windows-x64" and "DeltaScope-windows-arm64".

Releases come from the commit messages, written as Conventional Commits (`feat: ...`, `fix: ...`):
Release Please keeps a pull request open that sets the next version in `Cargo.toml` and
`Cargo.lock` and adds the changes to `CHANGELOG.md`. Merging it tags the version and creates the
release, to which the Build workflow adds `DeltaScope-<version>-windows-x64.zip` and
`DeltaScope-<version>-windows-arm64.zip` (the programs, this README and the licenses) with their
SHA-256 in `SHA256SUMS`. A tag pushed by hand (`v` followed by the version in `Cargo.toml`) is
published the same way. The version that the programs show and that their properties give comes
from `Cargo.toml` alone. Dependabot proposes the updates of the dependencies and of the actions
every week.

## Credits

The list of vulnerable and malicious drivers comes from the LOLDrivers project
(https://www.loldrivers.io), under the Apache License 2.0: see `assets/loldrivers-LICENSE.txt`.
`assets/loldrivers.txt` is the list built in; `DeltaScope-cli update-driver-list` saves the latest
one in the same format, as `loldrivers.txt` in the data folder.

## License

DeltaScope is licensed under either of the Apache License, Version 2.0 (`LICENSE-APACHE`) or the
MIT license (`LICENSE-MIT`), at your option. Unless you say otherwise, any contribution you submit
for inclusion in DeltaScope is licensed the same way, without any other terms or conditions.

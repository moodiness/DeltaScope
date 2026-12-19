# Security policy

## Supported versions

Security fixes go into the latest release only.

## Reporting a vulnerability

Report it privately, from the Security tab of the repository: "Report a vulnerability"
(https://github.com/moodiness/DeltaScope/security/advisories/new). Please do not open a public
issue for it.

Say which version you used (it is in the window title, and in the Details tab of the programs'
properties), what you did, what happened and what you expected, with the files needed to
reproduce it. A snapshot holds the details of a PC: attach one only if you can share them.

## What counts

DeltaScope reads the whole PC, often as administrator, and opens files that come from elsewhere:
snapshots taken on other PCs, a `drivers.json` downloaded beforehand, the list of drivers it
downloads from www.loldrivers.io, the answer of GitHub when it checks for a new version. A
vulnerability is, for example:

- a snapshot or a list of drivers that makes DeltaScope run code, or write where it should not;
- an HTML report that runs a script coming from the data it shows;
- an undo script that does more than it says;
- a way to make DeltaScope, run as administrator, use something that a standard user put in place.

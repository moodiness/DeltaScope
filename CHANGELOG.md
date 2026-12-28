# Changelog

## [1.13.0](https://github.com/moodiness/DeltaScope/compare/v1.12.1...v1.13.0) (2026-12-28)


### Features

* **identity:** expand the Windows inventory and track identifier access by process ([#33](https://github.com/moodiness/DeltaScope/issues/33)) ([5f48759](https://github.com/moodiness/DeltaScope/commit/5f487596ad75ff4e3d577d36a6f545b36535bc14))

## [1.12.1](https://github.com/moodiness/DeltaScope/compare/v1.12.0...v1.12.1) (2026-12-28)


### Bug Fixes

* **monitor:** prevent process counters from crossing process lifetimes ([#31](https://github.com/moodiness/DeltaScope/issues/31)) ([6d96fb2](https://github.com/moodiness/DeltaScope/commit/6d96fb2d19cce7b61b641b85d8cc0958c2495ad1))

## [1.12.0](https://github.com/moodiness/DeltaScope/compare/v1.11.0...v1.12.0) (2026-12-24)


### Features

* **monitor:** track process activity and export targeted packet captures ([#29](https://github.com/moodiness/DeltaScope/issues/29)) ([7cf5fda](https://github.com/moodiness/DeltaScope/commit/7cf5fda87ae742f58ef0d31d20aef0445fb2c0a8))

## [1.11.0](https://github.com/moodiness/DeltaScope/compare/v1.10.0...v1.11.0) (2026-12-22)


### Features

* **identity:** inventory and compare Windows identifiers ([88bdd14](https://github.com/moodiness/DeltaScope/commit/88bdd1498984d32d683e41a921fad712c78c824a))

## [1.10.0](https://github.com/moodiness/DeltaScope/compare/v1.9.0...v1.10.0) (2026-12-20)


### Features

* **reports:** group changes by program ([ba24b92](https://github.com/moodiness/DeltaScope/commit/ba24b924e709caf6be29c20c26ba247c74d41c92))

## [1.9.0](https://github.com/moodiness/DeltaScope/compare/v1.8.1...v1.9.0) (2026-12-20)


### Features

* **background:** start the background watch with Windows with administrator rights ([2ecbb66](https://github.com/moodiness/DeltaScope/commit/2ecbb665ca6dbb638c3e636d84171235dfe5e705))

## [1.8.1](https://github.com/moodiness/DeltaScope/compare/v1.8.0...v1.8.1) (2026-12-20)


### Bug Fixes

* **network:** a host keeps the name it had when the program talked to it ([93c9133](https://github.com/moodiness/DeltaScope/commit/93c9133bccf7cd9bce34e99e455928f94ca53475))

## [1.8.0](https://github.com/moodiness/DeltaScope/compare/v1.7.0...v1.8.0) (2026-12-20)


### Features

* **crashes:** list the crash reports Windows keeps, and flag crashes in code that belongs to no file ([c494241](https://github.com/moodiness/DeltaScope/commit/c4942410f778bd02418c4fc4063e9ebbcc10d9df))
* **executed:** read the Program Compatibility Assistant's records of programs run ([c9eb421](https://github.com/moodiness/DeltaScope/commit/c9eb4215f3c033116982cd13a7e0c2bc1289ebdd))

## [1.7.0](https://github.com/moodiness/DeltaScope/compare/v1.6.0...v1.7.0) (2026-12-20)


### Features

* **compare:** name the programs of a comparison's changes from the background watch's log ([2f523f9](https://github.com/moodiness/DeltaScope/commit/2f523f97f505d827bf09ec431ec73b50014ceee5))
* **memory:** save the code found in the memory of a process to files ([c95a025](https://github.com/moodiness/DeltaScope/commit/c95a025416c3ce915254d5cf6cf1105adc3c0a4c))


### Bug Fixes

* **memory:** stop flagging renamed program folders and OpenGL drivers ([06efbb6](https://github.com/moodiness/DeltaScope/commit/06efbb6c8f88ccb99107e8a06414e79dc05d6bea))
* **monitor:** never name DeltaScope as the writer of a file it copies ([1603821](https://github.com/moodiness/DeltaScope/commit/160382148d0677141cc46c5099e69d834b2b1e0e))

## [1.6.0](https://github.com/moodiness/DeltaScope/compare/v1.5.0...v1.6.0) (2026-12-19)


### Features

* **events:** read back the events a log clearing erased from older shadow copies ([5f9a97d](https://github.com/moodiness/DeltaScope/commit/5f9a97decabce797a4ae7778e7889dd932459d21))


### Bug Fixes

* **events:** compare the dates of shadow copies in local time ([0ee7511](https://github.com/moodiness/DeltaScope/commit/0ee75119f5886bcb37c6b0bc7b3f9c77ef190a39))

## [1.5.0](https://github.com/moodiness/DeltaScope/compare/v1.4.0...v1.5.0) (2026-12-19)


### Features

* compare permissions, read the EFI system partition and flag dates set back on changed files ([1796b76](https://github.com/moodiness/DeltaScope/commit/1796b7600708d3951ca3adf00cfd5eec49335a05))
* **monitor:** trace DLL and driver loads, threads started in another program, files read and scripts run ([51e643d](https://github.com/moodiness/DeltaScope/commit/51e643df251e8c7308fbb5f64857711c3917a203))
* read Amcache, SRUM, ShellBags, more event kinds and Sysmon in snapshots ([10c2086](https://github.com/moodiness/DeltaScope/commit/10c2086116e07ab91babb72161257e63cf71ec00))
* trace WSL distributions, file system filters, saved credentials, code in memory and trust providers ([4e55fa1](https://github.com/moodiness/DeltaScope/commit/4e55fa1024cdfd17cde1622978fe4b4364aaffa7))

## [1.4.0](https://github.com/moodiness/DeltaScope/compare/v1.3.0...v1.4.0) (2026-12-19)


### Features

* **cli:** check for a new version from a terminal ([2fce1d0](https://github.com/moodiness/DeltaScope/commit/2fce1d065c9d9340fb43aa4b2d524193d3a3932a))

## [1.3.0](https://github.com/moodiness/DeltaScope/compare/v1.2.0...v1.3.0) (2026-12-19)


### Features

* check for new versions once a day, if the user agrees ([f53712d](https://github.com/moodiness/DeltaScope/commit/f53712dac1741ee0833f0de437cb1152c8a279c2))


### Bug Fixes

* **gui:** keep the top bar from overlapping in narrow windows ([ce744f1](https://github.com/moodiness/DeltaScope/commit/ce744f1c6b66abca15d99c2f7515072a172b1fab))

## [1.2.0](https://github.com/moodiness/DeltaScope/compare/v1.1.0...v1.2.0) (2026-12-19)


### Features

* build for ARM64 PCs (Windows on ARM) ([c681abd](https://github.com/moodiness/DeltaScope/commit/c681abdc609a9d7aca916c0625b0dc9e3e5f26ff))

## [1.1.0](https://github.com/moodiness/DeltaScope/compare/v1.0.1...v1.1.0) (2026-12-19)


### Features

* show the driver list update above each security check and flag an old list ([caf077c](https://github.com/moodiness/DeltaScope/commit/caf077c849da47fd3e966b2f5f782b322601f736))

## [1.0.1](https://github.com/moodiness/DeltaScope/compare/v1.0.0...v1.0.1) (2026-12-19)


### Bug Fixes

* **deps:** update windows, egui and the other dependencies ([319e974](https://github.com/moodiness/DeltaScope/commit/319e9749608f1c2bf6ab646d81ee7b5c8864e553))

# Changelog

Versions follow [semantic versioning](https://semver.org).

## 1.0.1 - 2026-12-22

### Fixed

- The agent could hang when it was stopped, and then had to be killed before it could start again. It took two stop
  signals in quick succession, which `sudo` can send.

## 1.0.0 - 2026-12-22

A rewrite. Nothing of the 0.1.0 database can be carried over.

### Added

- Devices, with maker, names, history and an alert for one that is new.
- Site names per device, from DNS, TLS and HTTP.
- Alerts for port scans, sweeps, address conflicts, blocklisted addresses and domains, traffic spikes and your own
  thresholds. They can be acknowledged, resolved, muted and annotated, and repeats are counted.
- Notifications to a Slack, Mattermost or Discord webhook, next to email.
- Long ranges on every chart: an hour, a day, a week, a month.
- Interfaces, capture filter, pause and history length on the Settings page.
- Import of `.pcap` and `.pcapng` files, a demo mode, and Docker.
- Limits on what made-up addresses and names can add, with an alert when there were more.
- Light and dark themes and a phone layout.

### Changed

- Capturing runs in its own process, the only one with administrator rights. The web interface has none.
- One SQLite file replaces Redis and Postgres. Old packets and history are removed by themselves.
- Every page needs an account. Only staff accounts can change things.
- Pages load nothing from other servers and run under a strict content security policy.
- Eight pinned packages instead of 83.

## 0.1.0 - 2024-12-03

The original prototype, built between 19 November and 3 December 2024 and kept in the history of this
repository (tag `v0.1.0`): packet sniffing, system stats, network analysis, email alerts and CSV/JSON
export. Its commits were cleaned before being published here: captured data, compiled files, keys and
email addresses are removed, and every author is the maintainer's GitHub address. Dates and messages
are the original ones.

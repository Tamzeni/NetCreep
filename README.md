# NetCreep

[![Tests](https://github.com/Tamzeni/NetCreep/actions/workflows/tests.yml/badge.svg)](https://github.com/Tamzeni/NetCreep/actions/workflows/tests.yml)

**NetCreep** shows what is happening on your own network: which devices are on it, who they talk to, how much
they use, and when something looks wrong. It runs on one machine, keeps everything in one local file and sends
nothing anywhere unless you set up notifications.

![The dashboard, with made-up data](docs/dashboard.png)

## Features

- **Devices** - every device it hears, with its maker, the name it gives itself, a name you give it, first and
  last seen, and its traffic over time. A device it has not met before raises an alert, except in the first
  hour of capturing, when everything it meets counts as known.
- **Traffic** - speed by protocol over an hour, a day, a week or a month, compared with the time before, and the
  biggest senders, receivers and ports.
- **Sites** - which site names each device asked for, read from DNS questions, the start of TLS connections and
  plain HTTP. You can switch this off.
- **Packets** - the headers of the latest packets, live, with filters by address, port and protocol, and export to
  CSV or JSON. Contents are never stored.
- **Alerts** - port scans, network sweeps, two devices claiming one address (ARP spoofing), traffic to anything on
  your blocklist, unusual traffic spikes, and your own thresholds for CPU, memory, disk and speed. The same problem
  is counted once, not repeated. Acknowledge, resolve or mute it, and add a note.
- **Notifications** - by email or to a Slack, Mattermost or Discord webhook, from the severity you choose.
- **Capture control** - pick the interfaces, set a tcpdump filter, pause and resume from the browser.
- **Capture files** - import a `.pcap` or `.pcapng` file, from one interface or `tcpdump -i any`.
- **Light and dark**, on a desktop or a phone, usable with a keyboard.

## What it can and cannot see

A switch or a Wi-Fi access point only passes a machine its own traffic and what is sent to everybody. So on an
ordinary computer NetCreep sees that computer's traffic in full, and of the other devices only their broadcasts
(enough to notice that they exist). To see the whole network, run it on the router, or on a machine connected to a
switch's mirror port.

It watches and tells. It does not block anything.

**Only monitor networks you own or have permission to monitor.** Recording other people's traffic without it is
illegal in many places, and the people on your own network deserve to know.

## Install

You need Linux or macOS and Python 3.12 or newer. On Linux also `libpcap` (`sudo apt install libpcap0.8`), used
for capture filters.

```sh
git clone https://github.com/Tamzeni/NetCreep.git
cd NetCreep
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python manage.py migrate
.venv/bin/python manage.py createsuperuser
```

NetCreep is two processes. The web interface runs as you:

```sh
.venv/bin/python manage.py web
```

The agent, which captures, needs administrator rights:

```sh
sudo .venv/bin/python manage.py agent
```

Open <http://localhost:8000> and sign in.

### Docker (Linux)

```sh
docker compose up --build --detach
docker compose exec web python manage.py createsuperuser
```

### Just looking

This fills an empty database with made-up data. Nothing is captured.

```sh
export NETCREEP_DATA_DIR=/tmp/netcreep-demo
.venv/bin/python manage.py migrate
.venv/bin/python manage.py demo
.venv/bin/python manage.py createsuperuser
.venv/bin/python manage.py web
```

### A capture file

```sh
.venv/bin/python manage.py agent --read capture.pcap
```

When the agent next runs it removes history older than the days you keep (30 at first), and the oldest packets over
the number you keep (100,000 at first). To study an older file next to a running agent, import it into a folder of its
own, set with `NETCREEP_DATA_DIR` as above.

## Settings

Capture, thresholds, the blocklist and how much to keep are on the Settings page. The rest is optional and goes in
`.env`; [.env.example](.env.example) lists all of it. Restart both processes after changing it; with Docker, run
`docker compose up --detach` again.

**Accounts.** Everybody needs one. An ordinary account can look; a staff account can change things; a superuser can
also manage accounts, under Users.

**Opening it to other machines.** The commands above only listen on the machine itself, on purpose: the data says
who visited what. To reach it from elsewhere use a VPN or an SSH tunnel, or put it behind a reverse proxy with HTTPS
and set `NETCREEP_ALLOWED_HOSTS`, `NETCREEP_TRUSTED_ORIGINS`, `NETCREEP_TRUSTED_PROXY` and `NETCREEP_HTTPS=true`.

**Your data** is in the `data` folder, readable by you alone. Delete the folder to start over.

## How it works

```mermaid
flowchart LR
  net([Network]) --> capture[Capture<br>raw frames] --> parse[Parser<br>headers and names]
  parse --> agent[Agent<br>counts, detects, tidies up]
  agent --> db[(SQLite)]
  agent --> notify([Email or webhook])
  db <--> web[Web interface<br>Django] <--> browser([Browser])
```

The agent is the only part with administrator rights and it opens no port. The web interface has none, and the two
meet only in the database. Frames are read by hand-written parsing that treats every byte as hostile, and the pages load
nothing from other servers.

Addresses and names on a network are easy to make up, so what they can add is limited: at most 100 new devices, 1000
new sites and 20 new alerts of each kind are recorded one by one in a minute, and after the first hour one alert says
so when there were more. When packets come faster than the machine can follow, the dashboard says how many were missed.

Built with [Django](https://www.djangoproject.com), [Scapy](https://scapy.net),
[psutil](https://github.com/giampaolo/psutil), [Waitress](https://github.com/Pylons/waitress) and
[WhiteNoise](https://github.com/evansd/whitenoise).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security problems as described in [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)

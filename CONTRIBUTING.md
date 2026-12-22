# Contributing

Thanks for taking an interest. Bug reports, fixes and ideas are welcome.

- **Bugs and ideas:** open an issue using one of the templates.
- **Changes:** open a pull request against `main`; direct pushes are not allowed. Keep it small
  and focused, one logical change per pull request.
- **Dependencies:** please do not add new ones without discussing it in an issue first.
- **Commits:** conventional commits with a sentence-case subject, for example
  `fix(agent): Keep capturing after an interface disappears`.

Security problems: see [SECURITY.md](SECURITY.md), not the issue tracker.

By contributing you agree that your contribution is licensed under the MIT License, see [LICENSE](LICENSE).

## Running the checks

```sh
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/ruff check . && .venv/bin/ruff format .
.venv/bin/python manage.py test
```

A pull request also captures real traffic on Linux and macOS, builds the Docker image, and opens every page in a
browser (light and dark, desktop and phone). The pictures are attached to the run as `pages`.

## Leak scan

Every commit is scanned for secrets, personal details and captured traffic (emails, phone numbers,
home folder paths, real MAC and public IP addresses, databases, packet captures, `.env` files). Turn
the same check on locally, so a leak is stopped before it is committed:

```sh
brew install gitleaks
git config core.hooksPath .githooks
```

The rules are in `.gitleaks.toml`. In tests and examples use private addresses, the documentation
ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and MAC addresses starting `02:00:00`.
Words that may not even be named here go in `~/.config/netcreep/private-terms.txt`, one per line,
on your own machine.

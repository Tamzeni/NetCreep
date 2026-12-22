# Security policy

## Reporting a vulnerability

Please report security problems privately through GitHub: open the repository's **Security** tab
and choose **Report a vulnerability**. Do not open a public issue for a security problem.

Include the version or commit, what you found and the steps to reproduce it. Reports are
acknowledged within 5 business days. Remove real addresses, device names and site names from
anything you attach.

## Scope

The code in this repository: the web interface, the capture agent and the packet parsing. Packets
come from strangers, so anything a crafted packet can do to the agent or to the pages that show it
is in scope. Issues in the dependencies (Django, Scapy and the others in `requirements.txt`) belong
with those projects, but reports about how NetCreep uses them are welcome.

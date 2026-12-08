# Security policy

## Reporting a vulnerability

Email henryyu0505@gmail.com with "PathPulse security" in the subject. Please
don't open a public issue for a vulnerability.

Include the component (agent, collector, dashboard, install scripts or systemd
units), the release or commit, and the steps to reproduce. I aim to reply
within a week. Fixes ship in the next release, and the changelog credits the
reporter unless you would rather not be named.

## Supported versions

Only the latest release gets fixes.

## Scope

In scope: everything in this repository. The threat model in
[pathpulse/docs/threat-model.md](pathpulse/docs/threat-model.md) lists what
PathPulse defends against and the limits it accepts in V1.

Out of scope:
- attacks that need root on the monitored host;
- the public demo's availability: it runs on a small VM with no rate limiting,
  so please don't load-test it.

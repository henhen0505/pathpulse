# Install test: PathPulse on a fresh Ubuntu 24.04 VM

Thanks for trying this. It takes about 15 minutes. You install the PathPulse
agent from a release, check it, run a small fault lab, and send back the
checklist at the end. You don't need to read the code.

## What you need

- A fresh **Ubuntu 24.04 x86-64 virtual machine** you can throw away
  afterwards: a cloud VM (AWS, GCP, Azure, ...) or a local one (VirtualBox,
  UTM, Hyper-V, ...). Not a container and not WSL: the agent loads eBPF
  programs into the VM's own kernel.
- `sudo` on it, and outbound HTTPS to github.com.
- The release version you were asked to test, e.g. `0.9.0-rc1`.

The agent observes every outbound TCP connect on the VM, so use a VM that
runs nothing private.

Note the time when you start.

## 1. Download and verify

```sh
V=0.9.0-rc1   # the version you were asked to test
curl -fsSLO https://github.com/henhen0505/pathpulse/releases/download/v$V/pathpulse_${V}_linux_amd64.tar.gz
curl -fsSLO https://github.com/henhen0505/pathpulse/releases/download/v$V/SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
```

The last command must print `pathpulse_..._linux_amd64.tar.gz: OK`. If it
doesn't, stop and report it.

## 2. Install and start

```sh
tar -xzf pathpulse_${V}_linux_amd64.tar.gz
cd pathpulse_${V}_linux_amd64
sudo ./deploy/install.sh
sudo systemctl start pathpulse
systemctl status pathpulse --no-pager
```

`install.sh` creates a system user `pathpulse`, installs
`/usr/local/bin/pathpulse` and the systemd unit, and creates
`/etc/pathpulse/env` (optional collector settings; leave it as it is). The
status should say `active (running)`.

## 3. Check the host

```sh
sudo pathpulse doctor
```

Every line should say PASS, except `load/attach`, which is skipped while the
agent is running. The last line should say READY. Copy the whole output into
the checklist either way.

## 4. Run the fault lab

```sh
sudo ./scripts/fault-lab.sh
```

It runs for about a minute and a half. A process named `checkout` calls two
local services, `inventory` (10.203.1.2:8080) and `payments`
(10.203.2.2:8443). After a healthy baseline, the lab drops 30% of the packets
to payments for 60 seconds, then removes the fault. It prints a `top` table
near the end of each phase.

What you should see:
- **baseline:** both `checkout` rows with RETRANS 0;
- **fault:** `checkout -> 10.203.2.2:8443` first, with RETRANS above zero and
  a MEAN CONNECT in the hundreds of milliseconds, while inventory stays at
  RETRANS 0 and well under a millisecond;
- **recovery:** both rows clean again.

Other rows (system services, your SSH session) may appear; that is the agent
seeing the VM's real traffic.

Optional: in a second SSH session, `sudo watch -n 1 pathpulse top` shows the
same table live while the lab runs. It covers the current five-second
window, so it empties and refills every five seconds.

Optional: run the delay variant, which adds 150 ms instead of dropping
packets. Payments then shows a MEAN CONNECT about 150 ms higher, but no
retransmits, so it doesn't rank first:

```sh
sudo ./scripts/fault-lab.sh --fault delay --seconds 30
```

If the lab says `tc netem is not available`, run
`sudo apt-get install -y linux-modules-extra-$(uname -r)` and try again, and
note it in the checklist.

## 5. Hosted history (optional)

Your own agent does not send anything anywhere: collector output is off
unless `/etc/pathpulse/env` is filled in.

## 6. Clean up

Delete the VM, or uninstall:

```sh
sudo systemctl disable --now pathpulse
sudo rm /etc/systemd/system/pathpulse.service /usr/local/bin/pathpulse
sudo rm -r /etc/pathpulse
sudo systemctl daemon-reload
sudo userdel pathpulse
```

If you interrupted the fault lab, `sudo ./scripts/fault-lab.sh --cleanup`
removes what it left behind.

## Checklist to send back

Copy this, fill it in, and send it to the person who asked you to test.

```text
Release version:
VM: provider / image / vCPUs / RAM:
uname -r:
Minutes from start to the end of step 4:

1. Checksum printed OK                          yes / no
2. install.sh finished without errors          yes / no
   systemctl status said active (running)      yes / no
3. doctor: all PASS but load/attach, READY     yes / no
   (paste the full doctor output below)
4. fault lab ran to "done"                     yes / no
   needed linux-modules-extra                  yes / no
   during the fault, payments ranked first     yes / no
   inventory stayed at RETRANS 0               yes / no
   after recovery, both rows clean             yes / no
   (paste the three tables below)
6. uninstall left nothing behind (or VM deleted) yes / no

What was confusing, slow, or wrong:

doctor output:

fault lab output:
```

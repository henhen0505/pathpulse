# PathPulse benchmark protocol

Pre-registered 2026-12-06, before any VM run. This is the protocol for PathPulse's one overhead claim, PP-4. It fixes what is claimed, how the hosts are prepared, what is run, how the result is decided, and what is published. Edits after the first VM run are limited to three things, each its own commit: the pinned values (section 4), the pilot record (section 5), and the results table (section 9).

Commands were checked against `cmd/pathpulse-bench` as it stood when this file was written. The tool is the authority for flag names, mode names and JSON keys. If a flag here disagrees with the tool, the tool is right and this file gets fixed before the pilot.

## 1. What is claimed and what is not

**PP-4.** With the agent running at 1,000 new TCP connections per second on one host:

- agent overhead is below 3% of one CPU,
- the daemon's peak resident set (`VmHWM`) is below 75 MiB, and
- there is no unexplained event loss.

All three must hold on both claim instances. A miss on any of them is published as a miss.

**Method in short.** The CPU figure is the difference in system-wide busy time (from `/proc/stat`) between paired agent-on and agent-off arms of the same load, 60 s steady each, in randomized order. A paired agent-off against agent-off run (A/A) measures the noise floor. The upper bound is a 95% t interval, raised by two terms: the CPU the agent saved by dropping dials below the target rate, and a priced bound on work the agent skipped (events it lost, hook runs the kernel skipped). Each term is computed by `overhead-report`.

**Measured configuration.** Loopback self-target (the load generator dials a listener on 127.0.0.1), fixed rate `fixed:1000`, daemon started as shipped (`pathpulse run`, collector off, no `--window`, no `--ring-poll-interval`).

**Not claimed.**

- PP-3, attribution under load (that each event carries the right process and destination).
- Any kernel other than the one in section 2, and anything about preemptible kernels.
- The NIC path (IRQ, softirq, real retransmits). Loopback only.
- Any rate other than 1,000/s: no loss curve above it, no closed-loop throughput.
- Memory over hours. RSS is the peak of fresh daemons over arms of about two minutes.

**Reduction from the original plan.** The protocol was written as four kernel setups with three fresh instances each, plus a soak. On 2026-12-06 it was reduced for time to one kernel setup with two instances, no soak, and no closed-loop arm. The three other setups were pre-registered and are not run. Nothing measured here transfers to them.

## 2. Platform

| Item | Value |
|---|---|
| Instance type | AWS c7a.large (2 vCPU) |
| Region | to be recorded at provisioning |
| AMI ID | to be recorded at provisioning |
| OS | Ubuntu 24.04 |
| Kernel setup | A: Ubuntu 24.04 GA 6.8.0 generic kernel, voluntary preemption |
| Kernel release | exact `uname -r`, to be recorded at provisioning. An earlier plan named 6.8.0-149-generic; the release actually installed is what counts |
| Claim instances | K = 2, fresh, one boot each, same AMI |
| Pilot instances | separate from the claim instances, same AMI |

The kernel record has to contain, for both claim instances and identical between them (the summary refuses a mismatch): release, flavor (`generic`), runtime preempt mode, `CONFIG_PREEMPT_RCU`, `CONFIG_PREEMPT_DYNAMIC`, `CONFIG_PREEMPT_LAZY`, `CONFIG_HZ`, `CONFIG_IRQ_TIME_ACCOUNTING`, `CONFIG_VIRT_CPU_ACCOUNTING_GEN`, `CONFIG_NO_HZ_FULL` and the runtime `nohz_full` list. `pathpulse-bench` writes all of these into every report; the manual checks in section 3 put them in the transcript as well.

The clocksource must be one of `tsc`, `kvm-clock`, `hyperv_clocksource_tsc_page`, `arch_sys_counter` (the bench refuses others). The observed value is recorded for each instance.

**Why A.** Voluntary preemption does not preempt a task inside the fentry and fexit programs on `tcp_v4_connect`. A skipped connect hook counts as harm in this protocol and ends the headline with no replacement allowed (section 8), so the setup with the least chance of a skip gives the best chance of a result. The cost is external validity: the claim covers the Ubuntu GA generic kernel, not the AWS-flavored one, and says nothing about lazy or full preemption, where the connect hooks can be skipped and this protocol did not measure how often.

## 3. Host preparation

### 3.1 AMI

One AMI serves the pilot and both claim instances. It is built once and not changed afterwards.

- `/etc/machine-id` is empty on the image, so each instance generates its own at first boot. The summary needs two distinct 32-hex machine ids.
- `/var/lib/pathpulse-bench` does not exist. It is where the run ledger lives, and a stale one would spend roles.
- `snapd` and `unattended-upgrades` are disabled. Nothing else may update or reboot the host mid-run.
- Kernel packages are held with `apt-mark hold`, so the release cannot change.
- No other eBPF agent runs. This includes AWS GuardDuty runtime monitoring and any APM or security agent.
- Go 1.27.1 and `make` are installed (the version `docs/DEVELOPMENT.md` pins). The bench records the Go version, and the summary refuses verdicts analyzed by a different one.

### 3.2 Sysctls

Set in `/etc/sysctl.d/99-pathpulse-bench.conf` on the AMI and checked at the start of every session. The bench records these at the start and end of each run and refuses a change.

| Sysctl | Value |
|---|---|
| `net.ipv4.tcp_max_tw_buckets` | 131072 (the bench needs at least 120,000 for 1,000/s) |
| `net.ipv4.tcp_tw_reuse` | 2 |
| `net.ipv4.ip_local_port_range` | `32768 60999` |
| `kernel.bpf_stats_enabled` | 0 at all times except during the BPF cost calibration (section 6) |

### 3.3 Manual checks

Run these at the start of every session on every instance, in a transcript (section 6), with the daemon stopped. The expected value is in the comment above each command. A different value stops the session.

```sh
# i-0123456789abcdef0 form, equal to the id in the instance log
cat /sys/devices/virtual/dmi/id/board_asset_tag

# the recorded release; same on both claim instances
uname -r

# [voluntary] selected
cat /sys/kernel/debug/sched/preempt

# recorded in the transcript; same on both claim instances
grep -E '^CONFIG_(PREEMPT_RCU|PREEMPT_DYNAMIC|PREEMPT_LAZY|HZ|IRQ_TIME_ACCOUNTING|VIRT_CPU_ACCOUNTING_GEN|NO_HZ_FULL)[= ]' "/boot/config-$(uname -r)"
cat /sys/devices/system/cpu/nohz_full

# one of tsc, kvm-clock, hyperv_clocksource_tsc_page, arch_sys_counter
cat /sys/devices/system/clocksource/clocksource0/current_clocksource

# 131072, 2, "32768	60999", 0
sysctl -n net.ipv4.tcp_max_tw_buckets net.ipv4.tcp_tw_reuse net.ipv4.ip_local_port_range kernel.bpf_stats_enabled

# 0
sysctl -n net.ipv4.tcp_abort_on_overflow

# 1
cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns

# absent
command -v criu || echo absent

# disabled or masked, then inactive, for both services
systemctl is-enabled snapd.service unattended-upgrades.service
systemctl is-active snapd.service unattended-upgrades.service

# absent
test -e /var/lib/pathpulse-bench && echo present || echo absent

# 0 (needs linux-tools for the running kernel): no cgroup connect4 program
sudo bpftool cgroup tree /sys/fs/cgroup | grep -Eci 'connect4|inet4_connect'

# 0: no other tracing eBPF agent, daemon stopped
sudo bpftool prog show | grep -Ec '^[0-9]+: (tracing|kprobe|tracepoint|raw_tracepoint|lsm)'
```

The bench itself records only `criu` and the AppArmor value. The cgroup connect4 and `tcp_abort_on_overflow` checks, and the no-other-agent check, exist only here. They are the reason the transcript is part of the record.

One more check runs off the box after the session, on the copied transcript, so the command is not inside it. The ground-truth subcommand is a pilot tool and must not appear in a claim session:

```sh
# 0
grep -c 'pathpulse-bench ground-truth' transcript.txt
```

(The loss run, `rate-sweep --loss-tolerance`, performs its own ground-truth join. That is a different thing and is part of the claim.)

## 4. Builds and the pin commit

Two values and one constant do not exist yet. They come from the pilot (section 5) and are committed together in one **pin commit**:

- `protocolStealLimitPct`, with `protocolStealLimitPinned = true` (`cmd/pathpulse-bench/overhead_gates.go`),
- `protocolLossTolerance` (`cmd/pathpulse-bench/overhead_report_lossrun.go`),
- `protocolInstancesPerSetup = 2` (`cmd/pathpulse-bench/overhead_summary.go`).

The commit also fills the table below, with the pilot basis for each value. It contains nothing else. Until it exists every verdict carries `protocol_not_pinned` and cannot be published. A verdict whose analyzer was built from another revision than the bench that produced the reports carries `analyzer_revision_mismatch` and cannot be published either.

**Everything is built from the pin commit before any claim run:** the bench, the daemon, and the analyzer (`overhead-report` and `overhead-summary` are the same binary as the bench). The tree must be clean, and the build must stamp the VCS revision. Do not pass `-buildvcs=false`: an unstamped or modified binary is refused as dirty.

```sh
git checkout <pin-commit>
git status --porcelain                  # empty
cd pathpulse
make build build-bench                  # bin/pathpulse, bin/pathpulse-collector, bin/pathpulse-bench
go version -m bin/pathpulse bin/pathpulse-bench | grep -E 'vcs\.(revision|modified)'
                                        # revision = pin commit, modified = false, for both
sha256sum internal/bpf/connect_bpfel.o
```

The BPF object `internal/bpf/connect_bpfel.o` is committed and embedded in the daemon. It is not regenerated on the VM. Its SHA256 is recorded below. The agent counter rules (`statRules` in `cmd/pathpulse-bench/agent_gates.go`, which classify every daemon counter) are those at the pin commit, and a copy of the table goes in the results archive.

### Pinned values

| Value | Pinned | Pilot basis |
|---|---|---|
| Pin commit SHA | not yet pinned | |
| `protocolStealLimitPct` | not yet pinned | |
| `protocolLossTolerance` T | not yet pinned | |
| `protocolInstancesPerSetup` | 2 | fixed by this protocol |
| Blocks per on-off and per A/A run | not yet pinned | |
| `connect_bpfel.o` SHA256 | not yet pinned | |
| Kernel release | not yet recorded | |
| AMI ID, region | not yet recorded | |
| Go version | not yet recorded | |

## 5. Pilot

The pilot runs on separate instances from the same AMI and never on a claim instance. The run ledger is per machine and spends each role once, so a claim instance cannot be warmed up. It is built from the repository head before the pin commit, and its SHA is recorded. Every pilot verdict is expected to be unpublishable; the pilot reads the raw reports.

### 5.1 What to run

On a pilot instance, after section 3, with the 20-block maximum so the block-count rule has data. `--steal-limit-pct 100` keeps every block, so the steal values are readable from the arms.

```sh
sudo ./bin/pathpulse-bench overhead --mode on-off --agent-bin ./bin/pathpulse \
    --load fixed:1000 --blocks 20 --warmup 10s --steady 60s --settle-tw 100 \
    --steal-limit-pct 100 --instance-type c7a.large --out pilot-onoff.json

sudo ./bin/pathpulse-bench overhead --mode aa \
    --load fixed:1000 --blocks 20 --warmup 10s --steady 60s --settle-tw 100 \
    --steal-limit-pct 100 --instance-type c7a.large --out pilot-aa.json
```

Loss pilot: four invocations of three repeats each (12 repeats, at least 10 are required), each against a fresh daemon. The tolerance is deliberately loose, so the status does not hide the counts; the values of interest are read from the report.

```sh
sudo mkdir -p /run/pathpulse
sudo ./bin/pathpulse run --http 127.0.0.1:7780 --socket /run/pathpulse/pathpulse.sock &
sudo ./bin/pathpulse-bench rate-sweep --agent-pid "$(pgrep -nx pathpulse)" \
    --http http://127.0.0.1:7780 --daemon-socket /run/pathpulse/pathpulse.sock \
    --rates 1000 --repeats 3 --warmup 5s --steady 30s --cooldown 5s \
    --loss-tolerance 1000 --instance-type c7a.large --out pilot-loss-1.json
sudo pkill -TERM -x pathpulse    # then repeat with a fresh daemon and --out pilot-loss-2.json ... 4
```

BPF cost calibration, once, to check that it prices on this host (repeat the daemon start; the daemon must have no live subscriber):

```sh
sudo sysctl -w kernel.bpf_stats_enabled=1
sudo ./bin/pathpulse run --http 127.0.0.1:7780 --socket /run/pathpulse/pathpulse.sock &
sudo ./bin/pathpulse-bench rate-sweep --agent-pid "$(pgrep -nx pathpulse)" \
    --http http://127.0.0.1:7780 --daemon-socket /run/pathpulse/pathpulse.sock \
    --rates 1000 --repeats 3 --warmup 5s --steady 30s --cooldown 5s \
    --cost-calibration --instance-type c7a.large --out pilot-cost.json
sudo pkill -TERM -x pathpulse
sudo sysctl -w kernel.bpf_stats_enabled=0
```

The pilot may also run the closed-load ground-truth diagnostic (`pathpulse-bench ground-truth`, flags in `docs/runbook.md`). It exists only for pilot instances.

### 5.2 How the two pins are chosen

**Steal limit.** For each pilot block take the largest `steal_pct_of_total` over its arms. Pin the smallest value, rounded up to 0.1, at which at most 1 block in 20 would be excluded. If every arm shows zero steal, pin 0. The limit may not exceed 0.5 (percent of total CPU, which is 1 point of one CPU on 2 vCPUs, a third of the budget). If the pilot needs more, the setup is unfit for this claim: stop, and publish the pilot.

**Loss tolerance T.** Let d be the largest of `|missing_attempts_clean|` and `|backlog_change_events_steady|` over all pilot loss repeats that have no agent finding (criterion f below). Pin T = max(1, 2d), in attempts. T may not exceed 30, which is 0.1% of the 30,000 attempts in a 30 s steady window. If the pilot needs more, stop and publish the pilot. T applies to the observer path only; the ground-truth join is exact.

**Blocks.** One even number N from 12 to 20, the same for the on-off and the A/A run (the analyzer does not check that they match, so the protocol does). Let s be the standard deviation of the per-block paired difference in the pilot A/A. N is the smallest even number in 12 to 20 for which t(0.975, N - 3) x s / sqrt(N - 2) is at most 0.5 points of one CPU. That assumes two blocks are excluded and leaves margin under the 1-point A/A cap in section 7. If no N up to 20 passes, criterion c fails.

### 5.3 Exit criteria

All must hold before the pin commit. They decide whether this host and design can carry claim data. They are not gate values and are never loosened to pass.

- a. **Rate.** At least 10 on arms and 10 off arms, none with `rate_off_target`. Every arm within 0.2% of 1,000 attempts/s. Pacer drops (`window_pacer_dropped`) reported per side; an on arm that dropped more than 120 dials in its 60 s window is a finding.
- b. **Load integrity.** Zero dial errors and zero TIME_WAIT overflow in every arm and every loss repeat.
- c. **Noise floor.** The A/A half-width at the chosen N is at most 1 point of one CPU (a third of the budget).
- d. **Arm length.** Every on arm, from load start until its window history is read, is at most 115 s. Components: warmup 10 s, steady 60 s, load drain, 2 s census settle, census (timeout 30 s), and the wait for the open 5 s window to complete (one window plus 5 s margin). The daemon keeps 24 windows (120 s); a longer arm loses its first windows and its ground-truth check reports inputs missing.
- e. **Connect hooks.** No `recursion_misses_connect_entry` or `recursion_misses_connect_exit` in any on arm or loss repeat.
- f. **Agent findings.** Over at least 10 loss repeats: zero `metadata_insert_fail_delta` and zero connect-hook recursion misses in every repeat's outer bracket, in the steady window or the drain. A nonzero value is an agent fix, never a tolerance. (`state_change` misses are reported and priced by the skipped-work term; retransmit misses fall under T.)
- g. **Ground truth.** At least one fixed-rate on arm with `ground_truth_cpu.status` equal to `pass`, and at least one loss repeat with `ground_truth.status` equal to `pass`. `inputs_missing` is not a pass. Any on arm that is not `pass` is explained before the pin commit.
- h. **Calibration.** The pilot cost calibration produces `skipped_work.status` of `computed` when run through `overhead-report`.
- i. **Pins.** Steal limit, T and N each satisfy their rule in 5.2.

If a criterion fails, no claim run starts. The fix and a repeat pilot are recorded, and the failed pilot is published.

### 5.4 Negative control (optional)

On a pilot instance with the pre-fix agent (`76350ba`, built as in the "Pre-fix negative control" part of `docs/runbook.md`), run the loss command above at `--rates 1000` with `--loss-tolerance <T>`. It must fail on misattribution, `one_to_one` or `started_outcome_disagree`. A run with subscriber drops counts as not run. If the control is not run, the write-up makes no misattribution claim. PP-3 is not claimed either way.

### 5.5 Pilot record

Any pilot result from another kernel setup is reported alongside this one. The pilot record (pilot commit SHA, instance ids, reports, the choices made under 5.2, and each criterion's outcome) is added to this file in its own commit before the pin commit.

## 6. Claim runs

Two fresh instances, one at a time or in parallel, each with its own transcript and ledger. Every command below runs on the instance unless stated. N, S and T are the pinned values from section 4.

### 6.1 Order, per instance

1. Append an entry to the instance log (section 8), off the box, before the first run.
2. Start the session transcript: `script -f transcript-<instance-id>.txt`.
3. Section 3.3 checks, daemon stopped.
4. Fixed on-off run.
5. Fixed A/A run.
6. Loss run.
7. `kernel.bpf_stats_enabled=1`, then the BPF cost calibration, then back to 0.
8. Copy the records off the box. End the transcript.

Once the first run has started, read the ledger id and put it in the instance log:

```sh
sudo head -n 1 /var/lib/pathpulse-bench/ledger.jsonl    # the ledger_id field
```

### 6.2 Commands

Do not pass `--seed`: the arm order is derived from the boot id, and an explicit seed makes the result unpublishable. Do not pass `--allow-dirty`, `--quick`, `--window`, `--ring-poll-interval` or `--collector-url`. Do not run a rate-sweep without `--loss-tolerance` or `--cost-calibration` on a claim instance: it is not a claim role and could be used to peek.

```sh
# 4. fixed on-off
sudo ./bin/pathpulse-bench overhead --mode on-off --agent-bin ./bin/pathpulse \
    --load fixed:1000 --blocks N --warmup 10s --steady 60s --settle-tw 100 \
    --steal-limit-pct S --instance-type c7a.large --out onoff.json

# 5. fixed A/A
sudo ./bin/pathpulse-bench overhead --mode aa \
    --load fixed:1000 --blocks N --warmup 10s --steady 60s --settle-tw 100 \
    --steal-limit-pct S --instance-type c7a.large --out aa.json

# 6. loss run: shipped daemon, one command line for every role
sudo mkdir -p /run/pathpulse
sudo ./bin/pathpulse run --http 127.0.0.1:7780 --socket /run/pathpulse/pathpulse.sock &
sudo ./bin/pathpulse-bench rate-sweep --agent-pid "$(pgrep -nx pathpulse)" \
    --http http://127.0.0.1:7780 --daemon-socket /run/pathpulse/pathpulse.sock \
    --rates 1000 --repeats 3 --warmup 5s --steady 30s --cooldown 5s \
    --loss-tolerance T --instance-type c7a.large --out loss.json
sudo pkill -TERM -x pathpulse

# 7. BPF cost calibration: fresh daemon, no live subscriber
sudo sysctl -w kernel.bpf_stats_enabled=1
sudo ./bin/pathpulse run --http 127.0.0.1:7780 --socket /run/pathpulse/pathpulse.sock &
sudo ./bin/pathpulse-bench rate-sweep --agent-pid "$(pgrep -nx pathpulse)" \
    --http http://127.0.0.1:7780 --daemon-socket /run/pathpulse/pathpulse.sock \
    --rates 1000 --repeats 3 --warmup 5s --steady 30s --cooldown 5s \
    --cost-calibration --instance-type c7a.large --out cost.json
sudo pkill -TERM -x pathpulse
sudo sysctl -w kernel.bpf_stats_enabled=0
```

The loss run and the calibration use the rate-sweep defaults (3 repeats of 5 s warmup, 30 s steady, 5 s cooldown), self-target, and the 10 Hz `/top` observer, which the bench sets itself. The calibration refuses any other shape before it spends its role. The code does not fix the loss run's repeats or durations; this protocol fixes them at the same values.

The ten-second warmup, the 60 s steady window and the settle values are the defaults, written out so the reports record them and so the on-off and A/A runs match.

### 6.3 Records to copy off the box

Copy these before the instance is released, and hash them:

- `onoff.json`, `aa.json`, `loss.json`, `cost.json`
- the ledger, `/var/lib/pathpulse-bench/ledger.jsonl`
- the session transcript
- the `.partial` file of any run that did not finish

The instance log lives off the boxes and in git.

### 6.4 Analysis

Run on one machine, with one bench binary built from the pin commit (same Go version), for both instances. Both commands read files only.

```sh
./bin/pathpulse-bench overhead-report --onoff onoff.json --aa aa.json \
    --loss-run loss.json --bpf-cost-calibration cost.json \
    --ledger ledger.jsonl --out verdict-1.json

./bin/pathpulse-bench overhead-summary --setup A=verdict-1.json,verdict-2.json \
    --instance-log instances.jsonl --out summary.json
```

The budget stays at its default of 3. Any other `--budget-pct` is refused as outside the claim.

### 6.5 Rules

- **A role is run once.** If a run fails, is killed, or looks wrong, it is not rerun. The ledger records every run, and a second run of a role that recorded a block makes the verdict unpublishable (`role_spent`).
- **After a killed run, reboot or replace the instance** before anything else runs on it. A replacement is only possible for the reasons in section 8.
- **Nothing between runs** except the steps above. No peeking at partial results to decide whether to continue.
- **Arm length** stays at or under 115 s (section 5.3 d).

## 7. Decision rules

Decided per instance by `overhead-report`, then combined by `overhead-summary`. The budget is 3% of one CPU.

**CPU, per instance.** The adjusted upper bound is the 95% t upper bound plus the rate-shortfall adjustment plus the skipped-work bound (JSON keys `ci_high`, `rate_shortfall_adjustment_pct`, `skipped_work_bound_pct`, `adjusted_ci_high`).

- **Within budget:** both adjusted upper bounds (the t bound and the period-adjusted crossover bound) are below 3%, the sign-flip and crossover cross-checks agree with the t result, and the A/A half-width is at most 1 point of one CPU (`aa_precision`).
- **Exceeds budget:** the 95% lower bound is above 3%. This needs no A/A precision condition.
- Anything else is inconclusive, and a result that cannot be shown within budget is not reported as within.

**Across the two instances.**

- **CPU within** only if both instances are within (an intersection-union of two one-sided tests; each test has size at most 2.5%, so no multiplicity adjustment is needed).
- **CPU exceeds** if either instance exceeds. This is a union over two instances; its family-wise error is at most 5%.
- The random-effects estimate across two instances has 1 degree of freedom (t = 12.71). The summary prints it, labeled secondary. It is never quoted.

**Memory.** The largest `VmHWM` over all on arms of the fixed on-off runs, both instances, is below 75 MiB (78,643,200 bytes). RSS is the daemon's `VmHWM` in fresh daemons. BPF map memory is reported separately and is not part of RSS.

**Loss.** The loss run supports `no_unexplained_loss_supported`, with no agent finding in the loss repeats, zero dial errors, zero TIME_WAIT overflow, and the ground-truth join passing. "No unexplained loss" allows counted drops, so the event-loss fraction is quoted with it. The ground-truth join is exact; the observer path allows T attempts.

**PP-4** holds only if CPU is within, memory is below 75 MiB, and loss is supported, on both instances: an AND over all three on both. If CPU exceeds, or memory is at or above 75 MiB, or loss is not supported, on either instance, PP-4 is not met. Otherwise PP-4 is not shown.

The scope is the two measured instances. Under exchangeability a third instance has a one in three chance of exceeding the larger of two means.

## 8. Replacement

An instance may be replaced only for reasons that are not the agent's and do not set aside a result against the claim. The off-box instance log lists every instance launched for a claim run, with its outcome. Each line is one JSON object with `instance_id` (`i-` plus 8 to 17 hex digits), `setup` (`A`), `launched_at` (RFC 3339), `ledger_id` (32 hex, filled in after the first run), `outcome` (`used` or `replaced`), and for a replaced one `reasons` and `evidence`. Unknown fields are refused. Ledger ids must be distinct.

The reasons form a closed set. The summary refuses anything else:

- `instance_launch_failed`: the instance never ran. No ledger id, no evidence.
- `instance_lost`: the instance was lost mid-run.
  - Without a ledger id (it never recorded a run): no evidence.
  - With a ledger id: the last off-box ledger copy, the report of every run the ledger shows complete, the verdict if the fixed on-off and A/A runs are both complete, and an AWS record of one of `system_status_check_failed`, `scheduled_retirement` or `health_event`. An instance status check failure is refused, because it points at the guest OS where the agent could be the cause.
- `claim_run_incomplete`: a claim run did not finish. Must be the only reason. Evidence: the ledger copy and the reports its end lines hash. A run with no end line counts only if it is an A/A run (no agent). An end status of `error` is refused. A partial counts only if its `fail_code` is `interrupted` (a deliberate signal), the arm running had no agent and was past its pre-check, and the absent-agent check on the failure path passed; for a loss run, no repeat was running and the daemon answered a health read right after.
- Class E codes in a completed, unpublishable verdict: `too_few_valid_blocks`, `sysctl_changed`, `tw_buckets_below_protocol`, `aa_ci_excludes_zero`, `gate_constants_not_protocol`. Evidence: exactly one verdict file, each of whose reasons is one a replacement may rest on, and in which the logged code appears.
- Run reason codes whose cause is fixed as environment or harness in `cmd/pathpulse-bench/overhead_reasons.go`, with the same evidence, when the verdict shows them as harness block failures on an arm without the agent.

Evidence files are named relative to the log's directory, with their SHA256, and every hash must match.

**Never replaceable:**

- any agent-class result: loss findings, ground-truth mismatches, `agent_residual`, `agent_impossible`, `agent_harm_unlisted`, `agent_inputs_missing`, `host_tcp_repair`, a failed on-arm gate;
- any result-dependent code, such as `aa_half_width_exceeds`, `signflip_disagrees`, `crossover_disagrees`;
- any `anomaly_` code;
- codes whose cause depends on whether the agent was present: `rate_off_target`, `dial_errors`, `cpu_us_per_success`, `load_not_drained`, `tw_overflow`;
- any protocol code (`role_spent`, `ledger_missing`, `seed_explicit`, `bpf_cost_calibration_missing`, `bpf_cost_calibration_invalid`, and the rest);
- a single connect-hook recursion miss in an on arm. With one setup and two instances, one miss ends the headline.

A replacement does not remove evidence against the claim. A valid CPU result that is not favorable, and every on-arm `VmHWM`, from a replaced instance count in the setup's headline and memory result, and the replaced entry is published.

## 9. Publication

**Everything is published whatever it shows, a miss included.** That covers the pilot, the claim instances, replaced instances and their reasons, and the raw reports, ledgers, transcripts and instance log, each with its SHA256.

**When `overhead-summary` refuses** (for instance after a loss failure, which makes the verdict unpublishable, or after any agent- or harness-cause finding in a block, none of which a replacement can fix), no summary exists. In that case publish each instance's verdict as it is, with its `unpublishable_reasons` verbatim, and state which parts of PP-4 are shown, which are not, and which are missed. Quote a number from a verdict only from a section whose own `publishable` flag is true. Do not recombine instances by hand into a headline.

**The write-up must say:**

- four kernel setups were pre-registered and three were not run (a scope cut on 2026-12-06);
- the claim covers only the named kernel release, flavor, preempt mode, PREEMPT_RCU/DYNAMIC/LAZY settings, HZ and accounting config;
- on preemptible kernels the connect hooks can be skipped, this protocol counts that as harm, and it did not measure it;
- the bound covers the two measured instances;
- any pilot result from another setup.

### Results

Not yet run. This table is filled in a separate commit after the claim runs.

| Instance | CPU mean, % of one CPU | 95% CI | Adjusted upper bound | A/A half-width | CPU verdict | Max VmHWM | Event-loss fraction | Loss | PP-4 |
|---|---|---|---|---|---|---|---|---|---|
| 1 | not yet run | | | | | | | | |
| 2 | not yet run | | | | | | | | |
| Both | not yet run | | | | | | | | |

## 10. Limitations

1. One kernel setup. The three other pre-registered setups were not run, and nothing transfers to preemptible kernels.
2. Two instances. The bound covers those two. The random-effects estimate over two has 1 degree of freedom and says nothing useful.
3. Loopback only. The NIC path (IRQ, softirq, real retransmits) was not measured.
4. Fixed 1,000/s only. There is no loss curve above it and no closed-loop throughput, although `docs/PROJECT_SCOPE.md` lists both.
5. RSS is the daemon's `VmHWM` in fresh daemons over arms of about two minutes, not hours. BPF map memory is reported separately and is not in RSS.
6. "No unexplained loss" allows counted drops, so the event-loss fraction is quoted. The ground-truth join is exact; the observer path allows T attempts.
7. PP-3, attribution under load, is not claimed, and the misattribution checks' power on this kernel was not shown unless the optional negative control was run.
8. CPU is system-wide busy time from tick-sampled accounting. A random arm phase should turn aliasing into variance rather than bias, but that is reasoning, not a measurement.
9. The skipped-work bound prices missed `state_change` runs and lost events but does not prevent them, and its event cost is prorated to the CPU span.
10. A single connect-hook miss, or any agent finding, ends the headline, and no replacement can undo it.
11. A loss failure means no summary. Results are then published per verdict.
12. The census lists at most 1,000 old entries. A longer list is truncated, and truncation counts as inputs missing, not as a pass.
13. The dead-join dumps do not check the `NLMSG_DONE` errno or `DUMP_INTR`. That can only produce false "dead" entries, so a `dead_unclaimed` finding is checked as a possible artifact before it is called harm.
14. The host exclusions (cgroup connect4 programs, TCP_REPAIR and CRIU, AppArmor user namespaces, `tcp_abort_on_overflow`) are checked by hand. The bench records only CRIU and the AppArmor value.
15. Nothing enforces keeping the ground-truth subcommand off claim instances. The transcript grep in section 3.3 is the check.
16. The steal limit and T come from a pilot on the same setup, on different instances.
17. The strict ground-truth path has not yet passed end to end. It has stopped at `pid_namespace` under WSL, so its first full run is on the VM pilot.
18. The protocol was four setups with three instances each, and was reduced for time on 2026-12-06.

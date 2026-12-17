# Combined LTE / 5G home-routed mobility: lab release candidate

**Status:** integration candidate, not an accepted release. The common
branch is `inter-plmn-hr-ho-5g-lte`. Its history contains the N2/N14
baseline and the S10 work. Existing 5GC configuration must remain intact.
LTE positive handover is disabled by default; enable only in an isolated
authorized lab, with a known test subscriber. Do not deploy on a live
operator network. The current LTE profile is one IPv4 PDN/default EBI,
distinct IPv4 SGWs, no data forwarding. Recovery from ambiguous
post-execution failures is not complete.

## Build and regression gates

On a Linux host with the dependencies in `.github/workflows/s10-ci.yml`:

```sh
git clone --branch inter-plmn-hr-ho-5g-lte https://github.com/mbound/open5gs.git
cd open5gs
git rev-parse HEAD
meson setup build --buildtype=debugoptimized --prefix=/opt/open5gs-hr
ninja -C build -j4
meson test -C build --suite unit --print-errorlogs
```

Record the exact SHA on both EPCs. For integrated tests use a disposable
host with MongoDB, TUN and inter-PLMN hostname mapping as in
`.github/workflows/meson-ci.yml`. Run the full suite, preserving its exit
status and logs. A test failure is not a pass merely because its child
processes are contained. The 5GC HR-N2 test requires all FQDNs in
`configs/inter-plmn-hr-n2-hosts.txt` and the loopback topology in
`configs/inter-plmn-hr-n2.yaml.in`.

After clean compilation and review, install into the separate prefix
with `sudo meson install -C build` on each lab host; use the installed
configuration templates as starting points. Back up existing subscriber
DBs and configs; do not overwrite a working production installation.
Use separate config/log/PID/database paths for separate instances.

## Hosted two-EPC software integration harness

The Linux-only native driver `tests/transfer/inter-plmn-s10-test.c`
uses the existing test UE/eNB S1AP and EPS NAS builders, with separate
SCTP associations and GTP-U sockets for each MME. The supervisor
`tests/transfer/s10-lab.py` starts two real MME/SGW-C/SGW-U sets,
a home HSS/PCRF and a retained SMF/P-GW/UPF, using separate
loopback endpoints and a fresh MongoDB database name. The lab tests
only synthetic credentials and uses local TUN ICMP, not Internet
connectivity.

The [dedicated GitHub Actions workflow](../../.github/workflows/s10-integration.yml)
runs three independent Linux jobs:

| Mode | Required result |
|---|---|
| prepare | Target S11 and S1 admission, deliberate relocation rejection, confirmed target scoped deletion and surviving source traffic |
| reject | Target eNB sends Handover Failure; source receives preparation failure, target SGW rolls back, original source traffic survives |
| positive | A→B→A, PDCP status relay, Notify, Complete/Ack, S11/S8 MBR, target TAU Accept/Complete, source release and real GTP-U echo on both legs |

The native driver asserts S1AP outcome and procedure, NAS message type,
EBI and the received SGW S1-U endpoint; it checks G-PDU echo reply IP
and RAN TEID before/after mobility. An independent pcap reader checks
GTPv2-C message directions, accepted/rejected causes, the initial
PGW control F-TEID retained by both SGWs, no new Create Session at
the home PGW, and no destructive Delete Session to that PGW.
These checks do not prove TCP continuity or radio-layer behavior.

To run locally **only on a disposable Linux VM** with MongoDB
available on loopback and no conflicting Open5GS processes:

```sh
sudo ip tuntap add name ogstun mode tun
sudo ip addr add 10.45.0.1/16 dev ogstun
sudo ip link set ogstun up
# Install python3-yaml and tcpdump in addition to the build dependencies.
meson setup build --buildtype=debugoptimized
ninja -C build -j4
sudo /usr/bin/python3 tests/transfer/s10-lab.py --build build \
  --mode prepare --out build/s10-prepare
sudo /usr/bin/python3 tests/transfer/s10-lab.py --build build \
  --mode reject --out build/s10-reject
sudo /usr/bin/python3 tests/transfer/s10-lab.py --build build \
  --mode positive --out build/s10-positive
```

Each output directory must be new. Each run is bounded; NF logs and
the synthetic GTP-C capture are retained, and failures are not converted
to success. The supervisor terminates only its own child process groups.
Do not run the lab against an existing EPC or production MongoDB.
The dedicated job does not add a TUN-dependent test to the generic
cross-platform Meson suite. First-run validation is required.

Still to add: cancellation/reordering/loss matrix, deliberate PFCP
failure injection, continuous TCP flow, endurance/resource accounting,
and multiple PDNs/dedicated bearers. Transparent RRC containers are
opaque fixtures, not a radio or RRC simulation.

## LTE topology (example addresses, not assigned defaults)

| NF | EPC A (home, 001-01, TAC 100) | EPC B (visited, 001-02, TAC 200) |
|---|---|---|
| MME S1/S10/S11 | 10.10.10.11 | 10.10.20.11 |
| SGW-C S11/S5/S8/PFCP | 10.10.10.12 | 10.10.20.12 |
| SGW-U S1-U/S5/S8-U/PFCP | 10.10.10.13 | 10.10.20.13 |
| P-GW-C (SMF) | 10.10.10.14 | Not used for A subscriber |
| P-GW-U (UPF) | 10.10.10.15 | Not used for A subscriber |
| HSS | 10.10.10.16 | Remote HSS-A for A subscriber |

Use locally assigned, mutually routable addresses, not the examples
without adapting them. SGW-C/SGW-U remain distinct per EPC. The home
P-GW owns the IP pool (e.g. 10.45.0.0/16); only that P-GW routes the
subscriber data network. Use different GUMMEIs, eNB IDs and TACs.
Provision matching USIM/subscriber credentials on HSS-A, a single
IPv4 APN `internet` and one default bearer. Disable IMS for the initial
data-only test. Use protected RF conditions and assigned test PLMNs.

Configure freeDiameter routing from both MMEs to HSS-A for the home
IMSI, including matching peer identities and authorized realms. Confirm
AIR/AIA and ULR/ULA on each MME independently. Configure both MMEs
to select the home P-GW statically for this APN (DNS home-PLMN
derivation for roaming is not yet implemented). Do not point the
visited MME at an unrelated local P-GW for this subscriber.

### MME A configuration fragment

Merge into the existing `mme` YAML; retain the normal freeDiameter,
security, metrics, and other sections. Do not create duplicate keys.

```yaml
mme:
  s1ap:
    server:
      - address: 10.10.10.11
  gtpc:
    server:
      - address: 10.10.10.11
    client:
      sgwc:
        - address: 10.10.10.12
      smf:
        - address: 10.10.10.14
      mme:
        - address: 10.10.20.11
          prepare_only: true
          experimental_handover: false
          equivalent_plmn: false
          authorized_imsi: ["001010000000001"]
          authorized_apn: internet
          tai:
            - plmn_id:
                mcc: 001
                mnc: 02
              tac: 200
  gummei:
    - plmn_id:
        mcc: 001
        mnc: 01
      mme_gid: 1
      mme_code: 1
  tai:
    - plmn_id:
        mcc: 001
        mnc: 01
      tac: 100
```

For B use its own MME and SGW-C addresses, GUMMEI group/code 2,
serving PLMN 001-02/TAC 200; set reciprocal S10 peer to A and its
target TAI 001-01/TAC 100; keep the home P-GW at 10.10.10.14 and
the authorized IMSI/APN identical. Configure both SGW-Cs with their
local PFCP SGW-U peers and both user planes with routable GTP-U addresses.

On retained P-GW-A:

```yaml
smf:
  s10_sgw_peers:
    - 10.10.10.12
    - 10.10.20.12
```

This opt-in enables the restricted cross-SGW path-switch transaction
and verifies the old/new SGW peers. It is not cryptographic
authentication. Restrict GTP-C and S6a to authorized endpoints, and
use protected inter-core transport where applicable.

| Interface | Connectivity |
|---|---|
| S1-MME | eNB to local MME SCTP/36412 |
| S1-U | eNB to local SGW-U UDP/2152 |
| S10 | MME A to B UDP/2123 |
| S11 | MME to local SGW-C UDP/2123 |
| S5/S8-C | SGW-C to home P-GW-C UDP/2123 |
| S5/S8-U | SGW-U to home P-GW-U UDP/2152 |
| S6a | both MMEs to HSS-A Diameter TCP/SCTP, normally 3868 |
| PFCP | local SGW-C/U and SMF/UPF UDP/8805 |

## Ordered physical test gates

1. **Baseline:** ordinary attach/traffic through A and B independently;
   verify the same home anchor selection (not the same IP across separate
   attaches). Run the existing 5GC lab baseline independently.
2. **Preparation-only:** configure reciprocal peers as above. Trigger
   S1 HO using the RAN's supported neighbor configuration (same-PLMN
   inter-MME first if necessary); verify S10 request, S11 staged SGW
   resources, S1AP admission and deliberate rollback. Source retains
   traffic; no Handover Command or S8 path switch.
3. **Positive lab test:** only after gates 1–2 and clean compile/unit
   results, set `prepare_only: false`, `experimental_handover: true`
   on both peers. For the equivalent-PLMN profile set
   `equivalent_plmn: true` explicitly on both; reattach before testing
   and verify NAS Attach Accept/HRL contents. For authorized
   non-equivalent PLMN testing leave equivalence false; do not assume the
   RAN supports that connected-mode scenario.
4. Trigger A→B while an established TCP flow and continuous ping run;
   verify same PAA, PDN/P-GW TEID, EBI, NAS security and bidirectional
   traffic. Confirm Handover Notify, S10 Complete/Ack, S11/S8 Modify
   Bearer, PFCP, scoped source deletion, ULR/ULA, TAU/new GUTI and no
   replacement PDN. Repeat B→A only after source retirement is confirmed.
5. Exercise cancellation, target admission failure, malformed/late
   responses, PFCP timeout and stale source deletion. Stop on any
   uncertain ownership; collect traces rather than issuing arbitrary
   session deletion. Recovery is an outstanding acceptance gate.
6. Verify idle/paging/service request/detach and ordinary EPC/X2 and
   5GC N2/N14 mobility; record context counts and repeat handovers.
   No declaration of full support until positive and negative tests pass.

Capture on both hosts, including the home gateway:
```sh
sudo tcpdump -i any -s 0 -w mobility.pcap \
  'sctp port 36412 or udp port 2123 or udp port 2152 or udp port 8805 or port 3868'
```
Capture on authorized lab networks only; traces contain subscriber
identities and potentially sensitive user traffic. Save redacted test
evidence and logs in the appropriate GitHub branch; do not commit keys,
subscriber secrets or unredacted packet captures.

## Acceptance and rollback

Use the prior lab-tested N2/N14 branch or known-good build/config for
rollback. Preserve both original branch refs. A combined branch is a
source integration checkpoint, not proof of working radio handover.
Require green build/unit tests, ordinary EPC/5GC regressions and physical
two-EPC tests before claiming lab acceptance. Multiple PDNs, dedicated
bearers, IPv6, direct/indirect forwarding, full HSS roaming-policy and
automatic ambiguous-outcome recovery remain outside this candidate's
verified scope. NSA/N26 support is not implied by the branch name.


## 5G SA equivalent PLMN policy

The AMF supports an explicit, optional subscriber-scoped policy:

```yaml
amf:
  equivalent_plmn:
    - serving_plmn: {mcc: "999", mnc: "70"}
      plmn: [{mcc: "001", mnc: "01"}]
      authorized_supi: ["imsi-999700000000020"]
```

On the V-AMF configure the reciprocal entry with serving PLMN 001-01
and equivalent PLMN 999-70. Preserve two- versus three-digit MNCs with
quoted strings. No PDU session or DNN is needed for this policy.
The serving PLMN must be locally configured in plmn_support; remote
equivalent PLMNs need not be served by this AMF. Each serving entry
permits up to 15 unique equivalent PLMNs and 32 exact IMSI SUPIs.
No policy, unmatched SUPI or invalid security context means no
equivalent PLMNs advertised. Configure only mutually authorized
subscriber/network combinations. Equivalence is not an authorization
to roam and does not bypass existing access, authentication, slice
or session checks. The target AMF resolves the same subscriber against
its local policy after N14 import; peer-provided equivalence is not
blindly trusted. Existing subscriber RAT restrictions are conservatively
applied to the serving and all equivalent PLMNs. This is a static lab
policy, not dynamic UDM per-PLMN subscription or full forbidden/service
area restriction support.

The NAS Registration Accept (TS 24.501 5.3.14 and 8.2.7.1) and NGAP
Mobility Restriction List (TS 38.413 9.3.1.85) derive from the same
policy. Both initial context setup variants, Handover Request and
changed-policy Downlink NAS Transport carry MRL as applicable. The
native inter-PLMN HR N2 test now checks the decoded equivalent list
during initial registration and both handovers/registration updates.
The original RAN/UE and home-routed user-plane acceptance gates remain
mandatory. Build and live test outcomes must be verified in CI.

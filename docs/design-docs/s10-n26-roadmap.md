# EPC S10, EN-DC (NSA Option 3), and N26 implementation plan

Status (3 December 2026): Source MME sends Forward Relocation Requests and target admission preflight exists. The target SGW preparation and delayed activation code is now implemented on the S10 branch. **Positive MME admission, S1AP execution and end-to-end session continuity remain incomplete. December code is not build-validated.**
Baseline: [upstream integration RC1](https://github.com/mbound/open5gs/tree/integration/upstream-2026-11-05-rc1), commit `b5c8abdd05a9a2f487b8c61e72cbf67425375fd6`.
Development branch: `feature/s10-gtpv2-control-plane`.

## Scope and architecture

Implement LTE/EPC inter-MME S1-based handover over **S10** first. Keep this separate from the already implemented 5GC **N14** inter-AMF N2 handover. Add the EPS side of 5G NSA Option 3/EN-DC as an EPC and E-UTRAN integration concern, not as a new core-to-RAN N2 interface. Then implement **N26** for AMF–MME 5GS/EPS interworking, reusing the GTPv2-C transport and relevant message codecs but not assuming S10 and N26 have identical mandatory IEs or security context semantics.

Primary references: 3GPP TS 23.401 (EPS mobility); TS 29.274 (GTPv2-C message types/IEs; S10/N26); TS 36.413 (S1AP); TS 36.423 (X2AP, EN-DC applicability); TS 23.502 §4.11 (5GS/EPS interworking); TS 33.401 and TS 33.501 (security and context/key mappings).

### Existing Open5GS entry points

- `lib/gtp/v2/message.h`: now includes generated mobility codecs for types 128–140; transfer of the MM Context as structured EPS security state is still missing.
- `src/mme/s1ap-handler.c`: current S1 handover path resolves a target eNB locally. Extend to select another MME from target TAI and route a Forward Relocation Request over S10.
- `src/mme/mme-sm.c`, `src/mme/mme-gtp-path.c`: EPC state machine and existing S11/Gn dispatch; introduce a dedicated S10 control-plane path, peer configuration, and transaction correlation.
- `src/mme/mme-context.h`: persisted NAS, KASME/KeNB and EPS bearer state must be exported/imported with ownership, lifetime and replay-counter semantics.
- `src/sgwc`, `src/sgwu`, `src/smf`, `src/upf`: reuse existing S11/S5/S8/PFCP forwarding and bearer setup rather than introducing independent packet-anchor state.

## Incremental milestones

### Implemented S10 codec checkpoint (12 November 2026)

- TS 29.274 V19.6.0 codec generation now covers GTPv2-C mobility messages
  128–140: Identification, Context, Forward Relocation, Forward Access
  Context and Relocation Cancel families.
- Generated message structures and descriptors support repeated EPS PDN
  Connections (up to `OGS_MAX_NUM_OF_SESS`) and nested bearer contexts
  (up to `OGS_BEARER_PER_UE`), including additional repeated bearer lists.
- The existing GTPv2 message build/parse dispatch is extended, rather than
  adding a disconnected proprietary S10 parser.
- Unit tests cover Forward Relocation, two PDN connections, three nested
  bearers, MM Context as an opaque IE, Context Response, Relocation Cancel
  Response and full GTPv2 packet-header parsing.
- Full Meson/Ninja release-mode build and all four unit suites passed on
  `rdc-worker-02`; generator output was reproduced from the versioned
  `lib/gtp/v2/support/r19.6.0/29274-j60.docx` source.

**Limitations:** The MM Context IE is currently transported as opaque bytes:
KASME/NAS security state serialization and validation are not implemented.
Neither S10 peer connectivity nor UE context migration or RAN handover is
implemented. Codec round-trips alone do not establish interoperability.

### S10 MME transport groundwork (12 November 2026)

- The MME now accepts an optional `mme.gtpc.client.mme` peer list
  with `address`, `port` (default GTP-C port 2123), and `family`.
  A commented configuration example is in `configs/open5gs/mme.yaml.in`.
- Dedicated `mme_s10_peer_t` objects and receive events separate
  explicit S10 peer endpoints from S11 SGW endpoints.
- Source-address matching limits the S10 receive path to configured
  peers; overlapping S11/S10 peer IP/port addresses are rejected.
- **Initial receive-only stub (now superseded by the 13 November checkpoint):**
  S10 messages were decoded and discarded without responses or mobility
  handling. No per-UE state was allocated.
- GTP-C receive now rejects datagrams shorter than the basic header.

This was peer-transport groundwork. See below for transaction processing
and target-TAI routing, which are now partially implemented.

### S10 transaction, reject-path and target-TAI checkpoint (13 November 2026)

The S10 codec and peer layers have been connected to the existing
`lib/gtp/xact.c` GTPv2-C transaction engine, keeping S10 peer
transactions **isolated from S11 SGW and UE-session state**.

Implemented:

- GTPv2-C transaction stage classification for Identification,
  Context Request/Response/Acknowledge, Forward Relocation,
  Forward Relocation Complete, Forward Access Context and
  Relocation Cancel (message types 128–140). The three-message
  Context Request → Context Response → Context Acknowledge
  exchange now correlates the final acknowledgement against the
  remote-originator transaction rather than a local S11 transaction.
- Configured S10 peer endpoints respond to GTP Echo Requests.
  Unsupported mobility requests receive an explicit **Service Not
  Supported** cause in the corresponding GTPv2 response/acknowledgement
  message. Responses use the sender F-TEID where available;
  **the incoming header TEID is never mistaken for the remote TEID**.
  Unsolicited responses are ignored.
- Duplicate requests are handled by the transaction engine's
  cached-response replay and holding timers. Rejected Context
  Transfers clean up on Context Acknowledge.
- Static target-TAI selection via `mme.gtpc.client.mme[].tai`, matching
  exact MCC, **MNC length**, and LTE TAC. Unknown target TAI is not
  assigned an arbitrary peer. Duplicate target TAIs and overlapping
  S10/S11 or S10/S10 remote endpoints are rejected.
- Loopback UDP unit tests verify actual Echo Response, Forward
  Relocation rejection, sender F-TEID/response TEID, cause,
  sequence numbers, Context Response replay and Context
  Acknowledge cleanup. Additional unit tests exercise transaction
  stages and exact TAI peer lookup. Full Meson/Ninja build and
  all four unit executables pass on `rdc-worker-02`.

**Still not implemented:** any S10 request that can transfer a UE or
execute a handover; EPS security context export/import, local S10 TEID
allocation and lifecycle, remote-MME selection wired into
S1AP Handover Required, bearer/PDN reconstruction and S-GW switching,
rollback/cancel handling, and live two-MME/two-eNB validation.
Static source IP/port allowlisting is **not** cryptographic peer
authentication. Production or inter-operator S10 requires secure
inter-node transport (e.g. IPsec according to operator deployment)
and proper trust boundaries.

### M1-A: Codec and transport foundation

- Add TS 29.274 mobility message types 128–140, including Context Request/Response/Acknowledge, Forward Relocation Request/Response/Complete, Forward Access Context Notification/Acknowledge, and Relocation Cancel.
- Define typed IE/message structures and codecs with bounds checking, unknown-IE tolerance where permitted, and complete failure-cause handling.
- Add S10 peer configuration and selection (PLMN/TAI → peer MME), local UDP GTPv2-C endpoint, transaction correlation/retransmission, timer policy, and per-peer TEID allocation.
- Include tests for malformed/truncated IEs, duplicate transactions, unknown TEIDs, timeouts, forward-relocation and context message round trips.

**Gate:** transport + codec tests pass; no UE state/production S1 behavior changed beyond dispatch and configuration.

### M1-B: LTE inter-MME S1 handover MVP, including inter-PLMN

**Priority P0 — this is the current implementation target.** Inter-PLMN
operation and session continuity are not a later optional milestone.
The normative procedure is 3GPP TS 23.401 §5.5.1.2.2, with S10
GTPv2-C IEs defined in TS 29.274 §§7.3.1–7.3.4, EPC security in
TS 33.401, and S1AP procedures in TS 36.413.

#### MVP deployment and acceptance scope

The first end-to-end environment comprises two MMEs and two eNBs in
**different PLMNs**, distinct S-GWs (SGW relocation mandatory in this
initial profile), and a **common home P-GW** reachable by both S-GWs via
the appropriate S5/S8 arrangements. Start with a UE that is allowed to
roam, one IPv4 PDN connection, one active default EPS bearer, and a
conventional S1-based handover. Do not accept an apparent 'handover
success' that actually re-establishes the PDN connection and reallocates
the IP. This is a scoped initial profile, not an assertion that all
inter-PLMN configurations share the same HPLMN.

**Acceptance condition**: a continuous bidirectional IP flow survives
PLMN-A/eNB-A/MME-A/SGW-A → PLMN-B/eNB-B/MME-B/SGW-B, preserving the
same P-GW anchor, UE PAA/IP address and PDN session, then survives
handover in the reverse direction. Packet loss during the interruption
must be measured; the required result is *session continuity*, not a
claim of strictly zero lost packets.

#### Progress checkpoint — 28 November 2026 (M1-B context building)

Added \`src/mme/mme-s10-context.[ch]\` and tests on \`rdc-worker-02\`
through the Heimdall Worker 02 connector (the older Remote Desktop
Commander connection is offline). The restricted EPS MM Context
encoder/decoder handles current native KASME/eKSI, DL/UL NAS COUNT,
NH/NCC, selected NAS algorithms and UE/MS capability octets;
rejects old keys and authentication vectors, malformed/unsupported
fields and truncation; and derives NAS keys on import.
A two-octet DRX parameter is included per TS 29.274 §8.38.

The initial IPv4 PDN Connection builder carries the **existing** UE
IPv4 PAA, APN, linked EBI, bearer QoS, and the source P-GW S5/S8
control and user-plane F-TEIDs. Decoder/validator rejects unsupported
additional bearers. Unit tests exercise EPS MM Context and grouped
Forward Relocation PDN Connection build/parse round-trips with matching
original PAA and P-GW TEID.

\`ninja -C build src/mme/libmme.a\` and \`ninja -C build
tests/unit/unit\` passed, and \`meson test -C build --no-rebuild --suite
unit\` passed all four test executables.

**Not operational yet:** these are reusable context construction
functions, not yet wired to the live source/target S10 relocation state
machine, S1AP remote-MME handover, S11 inter-SGW session relocation or
S5/S8 P-GW continuity. No two-MME live handover test has passed.

#### Mandatory source-MME procedure

1. In `src/mme/s1ap-handler.c`, parse the target eNB Global ID and
   selected target TAI from the **S1AP Handover Required** message.
   Retain the existing local-eNB/intra-MME path unchanged when
   appropriate. For remote TAI, select `mme_s10_peer_find_by_tai()`,
   enforce inter-PLMN roaming authorization, and reject unknown or
   ambiguous targets. Do not assume target eNB belongs to the source
   MME's locally attached eNB list.
2. Create a **per-UE S10 source relocation object** with an immutable
   source UE reference, target TAI/PLMN/eNB ID, S10 peer, transaction ID,
   source/target S10 control TEIDs, target SGW identity, bearer
   admission, and a rollback/cleanup timer. Its lifecycle must not
   depend on a dangling raw pointer after UE removal.
3. Serialize a proper **MM Context (EPS Security Context)** from the
   live security state (KASME/eKSI, NAS UL/DL COUNT, capabilities,
   selected algorithms, NH and NCC as specified), following TS 29.274
   §8.38 / TS 33.401. Do not memcpy a C struct into a vendor-defined
   opaque MM Context IE, and do not use `mme_ue_memento_t` as the
   on-wire format: that memento explicitly does not preserve NCC.
   Protect keys as sensitive data and never log them.
4. Serialize the linked **PDN Connection** including APN, PDN Type/PAA,
   P-GW S5/S8-C F-TEID and address, EBI and bearer QoS, S-GW bearer
   parameters, AMBR and the remaining mandatory/conditional IEs per
   TS 29.274. The initially supported profile is one IPv4 PDN and one
   default EBI; reject additional unsupported sessions/bearers
   explicitly rather than silently dropping them.
5. Build and send **Forward Relocation Request** (133) with sender S10
   control-plane F-TEID, subscriber/session context, selected PLMN,
   target ID, Source-to-Target RAN transparent container and cause.
   Start GTPv2-C transaction/timer handling using the existing shared
   engine. Do not issue a source S1AP Handover Command until a
   successful, admitted target response has been received.
6. Consume **Forward Relocation Response** (134), checking the cause,
   matching source transaction and TEIDs, admitted EBI(s), target
   transparent container and forwarding information. On rejection or
   timeout, send S1AP Handover Preparation Failure and keep the
   source S1-U/PDN session intact.
7. On a successful target response, issue **S1AP Handover Command** to
   the source eNB. Coordinate forwarding/status transfer; retain
   source-side context until the matching Forward Relocation Complete
   exchange and cleanup conditions have been satisfied.
8. Support source S1AP Handover Cancel with S10 Relocation Cancel,
   including idempotent rollback; delayed/duplicate S10 responses
   must not resurrect a canceled UE context.

#### Source-MME Forward Relocation checkpoint — 28 November 2026

Added a complete *message-body construction and transmission attempt*
for the constrained S10 IPv4 profile. Implemented modules:

- \`mme-s10-build.[ch]\`: Forward Relocation Request (133) with source
  IMSI, source S10 CP F-TEID, source SGW S11 CP F-TEID, restricted native
  EPS MM Context, original IPv4 PDN/PAA, existing home-PGW S5/S8 CP/UP
  F-TEIDs, target Macro eNB ID, selected TAI/PLMN, Source-to-Target
  E-UTRAN transparent container (F-Container type 3), and S1AP F-Cause.
  A target-side \`preflight\` checks exact PLMN/TAC/eNB, mandatory F-TEIDs,
  source RAN container, session anchor and supported security profile
  before any target UE allocation.
- \`mme-s10-source.[ch]\`: initiates a GTPv2-C local-originator transaction
  to a statically configured S10 peer, assigns a per-UE S10 control TEID,
  correlates source response with transaction and S1AP UE identity, and
  handles timeouts without deleting or re-establishing the source PDN.
- \`s1ap-handler.c\`: if the selected target Macro eNB is not attached to
  this MME, the Handover Required now parses its selected TAI and
  dispatches to a matching statically configured S10 peer. Existing
  intra-MME handover is unchanged. Unconfigured/unsupported targets fail
  closed with S1AP Handover Preparation Failure.
- \`mme-s10-handler.c\`: routes matched Forward Relocation Responses back
  to the source procedure. Negative responses cause preparation failure
  without disturbing the source bearer. An accepted response is still
  rejected locally rather than prematurely releasing bearer state.
- \`tests/unit/mme-s10-build-test.c\`: builds/parses the full constrained
  request body and verifies sender TEID, PLMN and Macro eNB/TAC,
  E-UTRAN transparent container, S1AP F-Cause, and refusal of wrong
  targets or additional PDN connections.

**Validation:** target MME library and unit-test executable compile, and
all four unit suites pass on \`rdc-worker-02\` through Heimdall Worker 02.
A two-MME live S10 packet exchange and actual UE/eNB mobility remain
untested.

**Not an operational handover:** the target-MME admission procedure still
returns Service Not Supported, and positive response handling is gated.
The target S1AP Handover Request/ACK, S11 inter-SGW session relocation,
S5/S8 anchor switching, subsequent Forward Relocation Complete, source
release, cancellation and reverse-handover are not implemented. Do not
claim session continuity or end-to-end S10 MVP completion from these
unit tests. The static peer allowlist is not transport authentication:
a protected inter-PLMN S10 trust boundary remains mandatory.

#### Progress checkpoint — 3 December 2026 (offline development)

Recovered branch at `a114a7aa933d59319c916fdd1f9866a806398033`.
All changes committed directly to GitHub; no unique state held on a
worker.

- Owned target-side PDN snapshot: original PAA, APN, EBI, bearer QoS,
  P-GW control/user-plane F-TEIDs and APN-AMBR; explicit PDN-type/AMBR
  encoding and defensive decoding of malformed/unsupported IEs.
- Source S1 selection verifies global eNB PLMN and selected TAI, not
  merely the numeric eNB ID, before taking the intra-MME path.
- Live receiver preflights target served TAI, established S1 association,
  target identity and transferred security/session context before
  rejecting unsupported positive relocation. No target UE allocated.
- Preparation-only S11 Create Session Request body builder uses the
  retained P-GW F-TEIDs, original PAA, target serving network and
  explicit UE time zone; no eNB endpoint or Operation Indication.
  It is deliberately not connected to live transmission yet.
- Added regression cases for malformed context, snapshot lifetime,
  original PAA/anchor/EBI and S11 CSR wire fields.

**Code-level finding:** `src/sgwc/sxa-handler.c` currently uses
Operation Indication to trigger immediate S5 Modify Bearer during
X2/TAU relocation. Without it, the ordinary CSR path sends S5 Create
Session. Neither is the S1 preparation procedure. TS 23.401
§5.5.1.2.2 step 4 reserves target SGW resources without switching the
P-GW path; steps 15–17 switch the path after Handover Notify.
TS 29.274 Table 7.2.1-2 assigns S11 P-GW S5/S8-U F-TEID instance 3
(`s5_s8_u_pgw_f_teid`); the existing local X2/TAU implementation
uses instance 2. Keep legacy compatibility isolated from the new
standards-based path. Do not send the new CSR to an unmodified SGW-C.

**Next dependency:** implement preparation-only SGW-C session/PFCP
establishment, explicit staged state, activation upon target S11
Modify Bearer (including S5/S8 Modify Bearer and response
correlation), and scoped deletion on cancel or source retirement.
Then connect target MME provisional context/EBI import, S1AP
Handover Request/ACK, source command and completion/cancel handlers.
The positive response remains gated until this sequence is connected.

**Validation:** December code and tests have not been compiled or run.
Worker offline; local execution environment cannot resolve GitHub to
obtain checkout/dependencies. No push workflow was observed for the
routing checkpoint. The November passing results do not validate
these changes. No successful inter-PLMN LTE handover is claimed.
Review and run Meson/Ninja/unit tests before enabling the live path.

References:
- https://itecspec.com/3gpp/23.401/s/5.5.1.2.2
- https://itecspec.com/3gpp/29.274/s/7.2.1

#### Progress checkpoint — 3 December 2026 (SGW two-phase relocation)

Resumed from GitHub commit `5c3b7ea73648f2e921c396e3fdaf384719f33590`.
No unique changes reside on a remote worker.

Implemented in the SGW-C:

- `s1-relocation.h`: shared classifier and strict one-IPv4-PDN,
  one-default-EBI CSR preflight, identifying the existing P-GW
  user-plane F-TEID in instance 3. Reject missing or malformed PAA,
  F-TEIDs, unsupported OI/target-eNB endpoint and extra bearers before
  IMSI collision handling. Legacy internal instance-2 X2/TAU remains
  on its previous path.
- `context.[ch]`: explicit PREPARING, STAGED, ACTIVATING, CANCELING
  and UNCERTAIN states; retained target serving PLMN, S11 and S5
  activation transaction IDs and cancellation ID. Reject relocation
  collisions with live SGW sessions; an empty retired UE does not
  block a reverse handover.
- `s11-handler.c`: reserve target bearer with the original P-GW
  uplink F-TEID and PAA, then establish PFCP resources locally.
  Validate single-bearer activation, ownership and target eNB F-TEID
  before switching the target downlink FAR. Cancellation of a staged
  leg is local PFCP deletion only.
- `sxa-handler.c`: acknowledge successful preparation via S11 without
  sending S5/S8 signalling. On target S11 Modify Bearer, wait for the
  local PFCP downlink activation, then send a fresh S5/S8 Modify Bearer
  to the existing P-GW TEID. Its sender F-TEID and bearer instance 1
  contain the target SGW control/user-plane endpoints, not the eNB
  endpoint. Carry target Serving Network and available ULI.
- `s5c-handler.c`: correlate the new relocation action using the
  local expected TEID and both transactions. Construct the S11
  response with the retained EBI and target S1-U SGW endpoint.
  Only a matching accepted S5/S8 response returns the leg to ordinary
  active operation; ambiguous/rejected results quarantine the leg.
- `pfcp-path.c`: send failure to the MME on preparation, activation
  or local cancellation timeout, keeping unknown UP-SEID preparation
  and ambiguous P-GW outcomes protected against destructive cleanup.
- Extended `tests/unit/mme-s10-build-test.c` to test the actual SGW-C
  classifier/validator with the target MME CSR builder, including
  malformed F-TEID, PAA omission, additional bearer, nonzero initial
  TEID and incompatible indications.

**Validation status:** no new build or test execution. Heimdall Worker 02
returns a terminated session; local checkout cannot resolve GitHub,
and Meson is not installed. Static inspection and GitHub commit/tree
comparison only. Before promotion, build SGW-C and MME and run the
unit and real two-SGW/P-GW integration tests.

**Remaining limitations:** the MME still rejects positive S10 handover.
The new preparation builder has not been connected to live S11
transmission. Distinct SGWs are mandatory in this profile. The
instance-3 classifier intentionally rejects other standards profiles
(e.g. OI-based relocation) pending compatibility work; the existing
internal X2/TAU instance-2 path remains unchanged. Recovery of a lost
PFCP establishment response without a known UP SEID, and reconciliation
after uncertain S5 activation, still require implementation and testing.
The existing P-GW Modify Bearer handler mutates its endpoint before PFCP
completion; its atomicity/rollback, authorization and stale source SGW
deletion guard still require review. No interoperability or successful
session continuity is asserted.

Next: connect provisional target MME UE/session/bearer import (including
exact EBI ownership and security/FSM state), S11 preparation response,
S1AP Handover Request/ACK, source positive response and Handover Command;
implement Handover Notify and S10 complete/cancel, then validate
S11/S5/S8 path activation and source scoped cleanup in both directions.

References: TS 23.401 5.5.1.2.2 and TS 29.274 7.2.1, 7.2.2, 7.2.7,
7.2.8 and 7.2.9. 
- https://itecspec.com/3gpp/23.401/s/5.5.1.2.2
- https://itecspec.com/3gpp/29.274/s/7.2.1
- https://itecspec.com/3gpp/29.274/s/7.2.7

#### Hosted CI and target-context checkpoint (3 December 2026)

- Lean GitHub Actions run [47245100528](https://github.com/mbound/open5gs/actions/runs/47245100528) compiled the EPC and passed all four unit suites at `490265d`, including the SGW staging/activation code and exact EBI allocator. This is a compile/unit gate only, not an end-to-end mobility test.
- Corrected EPS MM Context DRXI-dependent encoding, added used UE-AMBR, and implemented source NH/NCC advance. Added tests for DRXI and NCC wrap.
- Target-side allocation helper creates an isolated S1/MME/SGW context, validates TBCD IMSI and target eNB/TAI, rejects duplicate IMSI owners including unpublished provisional contexts, imports the EPS security and existing IPv4 PDN, and reserves the transferred EBI. Unstaged allocation can be discarded without touching the source PDN.
- Added preparation-only S11 response validation (exact EBI, accepted causes, new SGW endpoints, no replacement PAA or PGW), plus positive S10 Forward Relocation Response encoder/decoder for the no-forwarding profile and negative regression cases.
- These new helpers are **not wired into live positive handover**. Do not enable success before transaction ownership, admission, timers, rollback, completion and source retirement are implemented. Subscriber authorization is a prerequisite, not implied by target allocation. IMSI publication remains deferred.
- Latest code checkpoint before this documentation edit: `b2b5867`. Hosted CI for this revision has not yet been confirmed successful; earlier runs were superseded by subsequent commits. The independent full Meson workflow has unresolved failures and is not a passing regression gate.

#### Mandatory target-MME procedure

1. Authorize the source peer and verify the target PLMN/TAI before
   accepting Forward Relocation Request; parse and validate the complete
   MM Context and PDN Connection. Reject malformed or unsupported
   security/session state and release all provisional allocations.
2. Allocate a target **MME UE context** with its own MME S11/S10 TEIDs,
   its own eNB UE and SGW UE references, and correctly imported NAS/EPS
   security state. Ensure transfer of NH/NCC and NAS counters, and
   security key lifetime handling, before issuing radio procedures.
3. Select a target S-GW in the visited PLMN and prepare S11/S5/S8
   bearer transfer while **retaining the home P-GW address/TEID and
   original PAA**. An ordinary new-session Create Session flow that
   chooses a new P-GW or assigns a new UE IP is not acceptable.
   Verify how `src/sgwc`, `src/smf`, and PGW/UPF handling perform
   inter-SGW relocation and S8 path changes; add missing support there
   rather than hiding it in the MME.
4. Send **S1AP Handover Request** to the target eNB. Import admitted
   E-RAB forwarding endpoints from Handover Request Acknowledge;
   send S10 Forward Relocation Response with admitted EBI(s), target
   transparent container, target S10 F-TEID and outcome/cause.
5. Only on **S1AP Handover Notify** start the completion sequence.
   TS 23.401 §5.5.1.2.2 steps 14–17 specifies Forward Relocation
   Complete Notification/Acknowledge, followed by S11/S5/S8 Modify
   Bearer and the P-GW downlink path switch. Source resources remain
   subject to the specified holding timer and scoped SGW-only deletion;
   source cleanup must never delete the retained P-GW PDN.
6. On target eNB rejection, SGW/PGW failure, cancellation, duplicate
   transaction or timer expiry, unwind the provisional target context
   without disrupting the source session. Ensure repeated notification
   does not trigger a second SGW relocation or duplicate EBI.

#### Concrete implementation touchpoints

| Module | Required change | Status |
| --- | --- | --- |
| `src/mme/mme-s10-handler.[ch]` | Replace rejection-only flow with source/target Forward Relocation, Complete and Cancel handlers | Experimental positive preparation, completion, cancel and status transfer wired; live validation pending |
| `src/mme/mme-s10-build.[ch]` | Encode real MM Context, PDN Connection and transaction-specific IEs | FR request/response and S11 preparation codecs; live dispatch wired |
| `src/mme/mme-context.[ch]` | Add bounded per-UE S10 relocation context and TEID ownership/lookup | Provisional allocation, exact EBI import, source/target transaction state and identity publication wired |
| `src/mme/s1ap-handler.c` | Dispatch remote target TAI to S10; handle source/target S1AP outcomes | Remote dispatch, ACK, Notify, Cancel, Status Transfer and S1 release/reset routing wired |
| `src/mme/s1ap-build.c` | Adapt Handover Request/Command builders for a target MME UE context and imported eNB information | Staged E-RAB and no-forwarding indication wired |
| `src/mme/mme-s11-[build,handler].c` | Use transferred S-GW/P-GW/EBI context for target-path activation | Live staging/activation and scoped rollback/source retirement wired |
| `src/sgwc`, `src/smf`, `src/sgwu`, `src/upf` | Support required inter-SGW relocation and home-routed P-GW continuity | SGW-C two-phase preparation/activation code committed; PGW atomicity, recovery and validation pending |
| `tests/handover` and `tests/transfer` | Two-MME/eNB integration tests with two PLMNs and a home P-GW | Not created |

The previously implemented S10 codec, configured peer routing, Echo,
negative response and basic transaction matching remain the *foundation*,
not evidence that Forward Relocation succeeds.

#### 4 December 2026 — experimental positive-path checkpoint

Source and target MME state machines are connected to S1AP and GTPv2-C.
Target SGW staging precedes radio admission; the positive relocation
response carries target RAN information, and Notify gates completion
and S11/S8 path activation. Source retirement uses scoped SGW deletion,
not ordinary home-PDN deletion. PDCP status transfer is relayed via
Forward Access Context Notification/Acknowledge. The first authenticated
post-handover TAU initiates S6a ULR and allocates a target GUTI; ULA is
checked for the transferred APN before TAU Accept.

Per-peer settings under `mme.gtpc.client.mme`:

- Default (both flags false): reject positive relocation; transport and
  preflight remain available.
- `prepare_only: true`: stage the SGW and target RAN, then deliberately
  reject and roll back; no source Handover Command.
- `experimental_handover: true` (with prepare_only false): enable the
  restricted positive path on both participating MMEs. Trusted lab
  networks only. Both enabled modes now require a per-peer exact IMSI list (maximum 32), one APN, and configured peer TAIs. Configure the same authorized subscriber/APN on both sides. This is a static lab policy, not full HSS-driven roaming authorization.

Example fragment for MME A (replace addresses and TAI with MME B's
actual configured values, and configure the reciprocal entry on B):

```yaml
mme:
  gtpc:
    client:
      mme:
        - address: 10.10.20.2
          experimental_handover: true
          authorized_imsi: ["001010000000001"]
          authorized_apn: internet
          tai:
            - plmn_id:
                mcc: 001
                mnc: 02
              tac: 2
```

This checkpoint is **implementation, not acceptance**. It supports the
one IPv4 PDN, one default EBI, different SGW, no direct/indirect data
forwarding profile only. Latest code is not yet certified by compilation
or two-EPC execution. Outstanding work: pre-handover roaming/subscription
authorization, P-GW atomicity and failure recovery, cancellation and
late/reordered messages, timer reconciliation, PDCP status validation,
early TAU retransmission, multi-PDN/IPv6/dedicated bearers, and automated
bidirectional live integration. Ambiguous post-radio execution outcomes
are quarantined rather than blindly deleting the retained session;
automatic recovery of quarantined contexts remains incomplete.

#### 4 December — PGW ownership and NAS concurrency hardening

- S5/S8 inter-SGW Modify Bearer now validates the new CP and UP endpoints,
  the existing default EBI and serving network before staging a PFCP
  update. The committed SGW CP peer, TEID, UP endpoint, serving PLMN and
  local FAR remain unchanged until the matching PFCP acceptance. A
  negative, missing or ambiguous PFCP result quarantines the PDN rather
  than guessing the actual UPF state. This is a restricted one-bearer,
  IPv4-peer path and may reject legacy inter-SGW procedures outside
  that profile; run X2/TAU regression before promotion.
- Delete Session from a stale SGW peer is rejected even if Sender
  F-TEID is omitted. Initial-TEID Create Session replacement is blocked
  while the existing PDN's relocation is pending or uncertain.
- Per-peer IMSI/APN allowlist is enforced at source and target before
  initiating enabled relocation; a missing policy is a configuration
  error. Unit test added for exact subscriber identity and APN matching.
- Authenticated early TAU on the target is buffered during completion/
  activation and dispatched after activation without a second MAC check.
  The first relocated ULR sets bit 9 or bit 10 depending on whether the
  PLMN changed (TS 29.272 5.2.1.1.2 and 7.3.7); the initial-attach
  indicator remains clear.
- The prior live S10 checkpoint failed compilation on nonexistent
  EMM/ESM header names; corrected to the common MME FSM header. Build
  and test evidence for the new changes is still pending.

Remaining: prove PFCP success/failure/timeout behavior and recover
quarantined contexts; complete cancellation before the target TEID is
known, late-message handling, independent wire conformance, EPLMN/HRL,
full HSS-driven roaming authorization and two-EPC integration. The
positive path remains explicitly experimental.

#### 4 December — cross-layer review checkpoint

The prior lean build (47275933375) failed on a constant-address
assertion in ASN.1 transparent-container copying. Both source and
target now use OCTET_STRING_fromBuf with checked allocation results.
A new code build is required before acceptance.

- An eNB cancellation received while the source Forward Relocation
  transaction is pending suppresses Handover Command. If a valid
  positive response supplies the target TEID, issue Relocation Cancel;
  otherwise acknowledge the eNB cancellation without commanding the UE
  to move. A target preparation timeout is still needed for a lost
  response or unreachable peer.
- Target Cancel Response is deferred until scoped target SGW deletion
  succeeds; timeout or failure produces a negative result. S1 release
  is then requested. Confirmation of the subsequent RAN release and
  cancellation after radio execution remain acceptance-test items.
- The home P-GW requires explicit opt-in for the restricted atomic
  cross-SGW switch. Configure **both** SGW-C IPv4 addresses on the
  retained home P-GW:

```yaml
smf:
  s10_sgw_peers:
    - 10.10.10.2
    - 10.10.20.2
```

  These are example addresses, not defaults. If enabled, both the
  current and proposed SGW peers must be authorized. Without this list,
  ordinary EPC Modify Bearer behavior is retained (the experimental
  S10 atomicity guarantee does not apply). Protect GTP-C using the lab
  network boundary and appropriate authenticated transport; an IP
  allowlist is not cryptographic peer authentication.

Quality gate: no acceptance of `inter-plmn-hr-ho-5g-lte` as a validated release before the
full S10 compile/unit gate and positive/negative two-EPC test pass. The branch may be
created as an explicitly unvalidated integration candidate to carry out these tests.
Explicitly exercise target-SGW CSR rejection, malformed accepted CSR,
cancel before/after FR response, lost Complete Ack, missing PFCP reply,
stale SGW deletion, TAU before/after activation, rapid A-B-A, and ordinary
attach/X2/TAU regressions. No successful live S10 run is claimed.

#### 4 December — integration candidate and RAN mobility policy

- Explicit per-peer `equivalent_plmn: true` requires
  `experimental_handover: true`, not preparation-only mode. The shared
  NAS/S1AP helper advertises only authorized IMSI/APN-specific peer
  PLMNs, omits the serving PLMN and deduplicates entries across TAIs.
  Attach Accept, TAU Accept, Initial Context Setup, Handover Request
  and Downlink NAS Transport include the relevant optional IEs when
  the equivalent list is nonempty. This is a restricted static policy,
  not full roaming/access restriction or forbidden-TA implementation.
  Authorized non-equivalent peers are not implicitly declared equivalent.
- Full CI at `d68a783` compiled and executed both platforms. Linux
  registration teardown aborted, with subsequent port collisions;
  macOS failed inter-PLMN N2 test startup due to missing NRF hostnames.
  CI now provisions the repository host mapping and macOS loopback
  aliases, isolates test process groups, and retains per-platform logs.
  A nonzero test result remains a failure. The registration shutdown
  defect itself is not claimed fixed.
- Lean CI now includes AMF/NRF/SEPP as well as EPC targets and runs on
  the common branch. See [integration deployment runbook](inter-plmn-hr-ho-lab.md).
- New EPLMN implementation and CI environment changes still need
  compile/unit and runtime evidence. Neither live LTE S10 nor new
  inter-PLMN N2 validation is asserted.

#### 17 December 2026 — native two-EPC harness passes all three modes

At `76f35bc54` the harness `tests/transfer/s10-lab.py` passed `prepare`
(14 GTPv2-C packets, home PGW control TEID retained), `reject` (14
packets, target admission failure with source traffic surviving) and
`positive` (36 packets, A→B→A with bidirectional GTP-U echo on both
legs, driver `BIDIRECTIONAL PASS`). Environment: Ubuntu 24.04 privileged
container on a 16-vCPU Linux host, local `ogstun`, `mongo:7` on loopback,
`meson setup --buildtype=debugoptimized`. This is software integration
evidence with synthetic eNBs; it does not prove radio behaviour, TCP
continuity or the physical test gates.

#### Tests required before MVP is declared finished

- Positive: A→B handover, B→A reverse handover, same PAA/IP and P-GW
  anchor, same EBI, completed user-plane path switch and cleanup.
- Validation: transferred MM Context matches TS 29.274, security/NAS
  counters and NH/NCC are preserved, replay protection works.
- Negative: unauthorized source/target PLMN, wrong target TAI/eNB,
  malformed MM Context, missing PDN/bearer context, unknown S10 TEID,
  unsupported APN/PDN type, duplicate or out-of-order relocation
  messages, source cancel, target eNB reject, target S-GW failure,
  response timeout, source MME disconnect, late target Handover Notify.
- Regression: original intra-MME S1 and X2 handover, EPC attach,
  5G SA inter-AMF/N2 home-routed handover, and all existing GTPv2 tests.
- Measurements: ping/TCP continuity, interruption time and packet
  loss, retained PAA, PGW and per-bearer TEID traces; source/target
  MME/SGW context counts must return to baseline after cleanup.

**Exit gate:** all positive and mandatory negative cases run against
two real Open5GS MMEs and user-plane components. A successful
compile or GTP codec test is insufficient.

### M2: NSA Option 3/EN-DC interoperability

- Verify EPC/eNB S1-MME signaling and subscription/feature negotiation with an EN-DC capable E-UTRAN master node; validate bearer handling, secondary-node procedures and RAN-facing integration.
- Reuse the existing LTE EPC attach and bearer path, adding only demonstrated missing core control-plane behavior.
- Treat EPC↔5GC system transition as separate **N26** work; EN-DC by itself does not add an AMF.

**Gate:** test EPC anchor continuity across master-node handover with secondary NR connectivity and ordinary LTE-only fallback.

### M3: N26 AMF↔MME interworking

- Build the AMF-side GTPv2-C control-plane peer and map NAS/security contexts per TS 33.401/33.501 rather than copying keys or counters blindly.
- Support EPS→5GS and 5GS→EPS connected-mode mobility; handle SGW/PGW-C–SMF mapping, bearer/QFI mappings and network-triggered update paths.
- Scope initial interworking to supported IP PDU/PDN types and session continuity assumptions; reject unsupported cases explicitly.
- Add registration/TAU and idle mobility cases after connected-mode handover.

**Gate:** end-to-end EPS→5GS→EPS UE session preservation, correct NAS re-keying and counters, supported QoS mapping, cancellation/rollback, and no leaks.

### M4: Inter-PLMN N26 and advanced roaming extensions

**Inter-PLMN LTE/S10 handover is part of M1-B, not deferred here.** M4 covers additional N26-specific inter-PLMN interworking, advanced EPC roaming cases (multiple PDNs/dedicated bearers, local breakout, alternative P-GW anchors), dynamic peer discovery and broader operator interoperability. Do not conflate EPC home-routed roaming with the existing 5GC V-SMF/H-SMF architecture.

## Historical execution blocker — 17 November 2026

`rdc-worker-02`, the designated Open5GS implementation/test worker, was
offline when M1-B execution was resumed (last seen ~49 hours earlier).
Accordingly no new M1-B C implementation, compilation, lab test or MVP
completion is asserted in this checkpoint. At that historical checkpoint the GitHub branch was at
`b167847ee0acb1236ecd7cda14a06b6845303f40`; subsequent checkpoints above supersede it. Do not treat planning/architecture review as an
implemented handover.

## Compatibility and promotion

- The existing `inter-plmn-hr-n2-ho` branch is the historical lab-tested 5G SA/N2/N14 baseline. At the 4 December integration checkpoint, GitHub comparison showed that baseline (`1963d1126f65cf3908e0e6dc7b5d39a6ac0489a7`) is already an ancestor of the S10 branch, with zero commits behind it. The canonical integration candidate `inter-plmn-hr-ho-5g-lte` can therefore be created directly from the S10 tip, preserving both histories without a redundant merge. Retain the old branches for comparison and rollback. Combined EPC/5GC regressions and physical two-EPC S10 acceptance remain mandatory. `main` is not the integration target.
- Use targeted feature branches and keep 5GC, EPC and mixed-mode regression suites in CI.
- **5GC regression gate:** On 5 November the worker ran the two 5GC
  mobility tests; both aborted before handover due to unresolved
  `*.5gc.mnc070.mcc999.3gppnetwork.org` service hostnames, not a proven
  mobility defect. The repository includes `configs/inter-plmn-hr-n2-hosts.txt`.
  Fix lab host resolution and rerun before promoting RC1.
- The spec corpus and expertise/reference materials are in `mbound/3gpp-oran-standards-tools`; use its `3gpp-specs` MCP lookup to check exact IE optionality, message tables and release-specific variants before finalizing codecs.

## Standards and source links

- ETSI/3GPP TS 29.274: https://www.etsi.org/deliver/etsi_ts/129200_129299/129274/
- ETSI/3GPP TS 23.401: https://www.etsi.org/deliver/etsi_ts/123400_123499/123401/
- ETSI/3GPP TS 23.502: https://www.etsi.org/deliver/etsi_ts/123500_123599/123502/
- 3GPP reference tools: https://github.com/mbound/3gpp-oran-standards-tools

/*
 * Copyright (C) 2026 by Open5GS contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef MME_S10_BUILD_H
#define MME_S10_BUILD_H

#include "mme-s10-context.h"

#define MME_S10_TARGET_ID_MACRO_LEN 9
#define MME_S10_TRANSPARENT_MAX_LEN 4096

/* Valid only for the one-IPv4-PDN/one-default-EBI MVP profile.
 * Returns a self-contained encoded GTPv2-C message body (the caller
 * supplies the GTPv2-C header through the standard transaction engine).
 */
ogs_pkbuf_t *mme_s10_build_forward_relocation_request(
        const mme_ue_t *source,
        const mme_sess_t *session,
        const ogs_eps_tai_t *target_tai,
        uint32_t target_enb_id,
        const ogs_ip_t *source_s10_ip, uint32_t source_s10_teid,
        const ogs_ip_t *source_sgw_ip, uint32_t source_sgw_teid,
        const uint8_t *source_to_target, size_t container_len,
        const S1AP_Cause_t *s1ap_cause);

/* Decode target identification before resolving it against local S1
 * associations. Output is valid only on OGS_OK. */
int mme_s10_parse_macro_target(const ogs_tlv_octet_t *ie,
        ogs_eps_tai_t *tai, uint32_t *enb_id);

/* Admission preflight only: fail closed on missing or wrong PLMN/TAI,
 * unsupported security or PDN context. Does NOT allocate a UE.
 */
int mme_s10_preflight_forward_relocation(
        const ogs_gtp2_forward_relocation_request_t *req,
        const ogs_eps_tai_t *expected_tai,
        uint32_t expected_enb_id);

/* Step 4 of TS 23.401 5.5.1.2.2. The target SGW must stage local
 * bearers without contacting the P-GW during preparation. This
 * message must not be sent until that SGW path is implemented. */
ogs_pkbuf_t *mme_s10_build_sgw_preparation_request(
        const mme_s10_pdn_snapshot_t *pdn,
        const uint8_t *imsi, size_t imsi_len,
        const ogs_plmn_id_t *serving_plmn,
        const ogs_ip_t *mme_ip, uint32_t mme_teid,
        const ogs_gtp2_ue_timezone_t *timezone);

typedef struct mme_s10_sgw_preparation_s {
    uint32_t s11_teid;
    ogs_ip_t s11_ip;
    uint32_t s1u_teid;
    ogs_ip_t s1u_ip;
} mme_s10_sgw_preparation_t;

int mme_s10_decode_sgw_preparation_response(
        const ogs_gtp2_create_session_response_t *rsp,
        const mme_s10_pdn_snapshot_t *pdn,
        mme_s10_sgw_preparation_t *prepared);

/* Positive response after target SGW and eNB admission, no forwarding. */
ogs_pkbuf_t *mme_s10_build_forward_relocation_response(
        const ogs_ip_t *local_ip, uint32_t local_teid, uint8_t ebi,
        const uint8_t *container, size_t container_len);

typedef struct mme_s10_admission_s {
    uint32_t remote_teid;
    ogs_ip_t remote_ip;
    size_t container_len;
    uint8_t container[MME_S10_TRANSPARENT_MAX_LEN];
} mme_s10_admission_t;

int mme_s10_decode_forward_relocation_response(
        const ogs_gtp2_forward_relocation_response_t *rsp, uint8_t ebi,
        mme_s10_admission_t *admission);

/* Local allocation only, after peer and subscriber authorization.
 * Does not register an IMSI in the active hash, send S11 or S1AP, or
 * transfer ownership of the old PDN. Caller owns the provisional UE. */
mme_ue_t *mme_s10_allocate_target_ue(
        const ogs_gtp2_forward_relocation_request_t *req,
        mme_enb_t *enb, const ogs_eps_tai_t *tai,
        mme_s10_pdn_snapshot_t *snapshot);

/* Only valid BEFORE any S11 resource allocation or S1AP transmission. */
void mme_s10_discard_unstaged_target_ue(mme_ue_t *ue);

#endif

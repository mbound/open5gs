/*
 * Copyright (C) 2026 by Open5GS contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef MME_S10_CONTEXT_H
#define MME_S10_CONTEXT_H

#include "mme-context.h"

/* 3GPP TS 29.274 §8.38, MM Context IE type 107 (EPS).
 * The GTPv2 TLV header is supplied by lib/gtp; these functions deal
 * strictly with the IE value. This restricted S10 profile carries the
 * CURRENT native EPS security context only, without authentication
 * quadruplets/quintuplets, old EPS context or optional AMBR information.
 */
#define MME_S10_MM_CONTEXT_MAX_LEN 256

/* Storage owns the backing buffers referenced by the grouped GTPv2 IE.
 * Keep it alive until ogs_gtp2_build_msg() has completed. */
typedef struct mme_s10_pdn_storage_s {
    uint8_t apn[OGS_MAX_APN_LEN + 1];
    ogs_gtp2_f_teid_t pgw_control;
    ogs_gtp2_f_teid_t pgw_user;
    ogs_gtp2_bearer_qos_t qos;
    char qos_encoded[GTP2_BEARER_QOS_LEN];
} mme_s10_pdn_storage_t;

/* The MVP explicitly supports one IPv4 PDN with one default EPS bearer,
 * anchored at the existing P-GW (no new PAA or P-GW selection). */
int mme_s10_build_ipv4_pdn(const mme_sess_t *sess,
        ogs_gtp2_tlv_pdn_connection_t *pdn,
        mme_s10_pdn_storage_t *storage);
int mme_s10_validate_ipv4_pdn(
        const ogs_gtp2_tlv_pdn_connection_t *pdn);

int mme_s10_mm_context_encode(
        const mme_ue_t *ue, uint8_t *buffer, size_t capacity, size_t *written);
int mme_s10_mm_context_decode(
        mme_ue_t *ue, const uint8_t *buffer, size_t length);

#endif

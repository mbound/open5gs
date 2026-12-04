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
 * quadruplets/quintuplets, old EPS context; supports optional UE AMBR.
 */
#define MME_S10_MM_CONTEXT_MAX_LEN 256

/* Storage owns the backing buffers referenced by the grouped GTPv2 IE.
 * Keep it alive until ogs_gtp2_build_msg() has completed. */
typedef struct mme_s10_pdn_storage_s {
    uint8_t apn[OGS_MAX_APN_LEN + 1];
    ogs_gtp2_f_teid_t pgw_control;
    ogs_gtp2_f_teid_t pgw_user;
    ogs_gtp2_bearer_qos_t qos;
    ogs_gtp2_ambr_t ambr;
    char qos_encoded[GTP2_BEARER_QOS_LEN];
} mme_s10_pdn_storage_t;

/* The MVP explicitly supports one IPv4 PDN with one default EPS bearer,
 * anchored at the existing P-GW (no new PAA or P-GW selection). */
int mme_s10_build_ipv4_pdn(const mme_sess_t *sess,
        ogs_gtp2_tlv_pdn_connection_t *pdn,
        mme_s10_pdn_storage_t *storage);
/* Owned, decoded target-side snapshot: independent of the receive
 * packet and suitable for provisional target MME/SGW preparation.
 * Addresses are in network byte order; TEIDs and rates are host order.
 * No session or bearer is allocated by the decoder. */
typedef struct mme_s10_pdn_snapshot_s {
    char apn[OGS_MAX_APN_LEN + 1];
    uint32_t ipv4_address;
    uint8_t ebi;
    ogs_ip_t pgw_control_ip;
    uint32_t pgw_control_teid;
    ogs_ip_t pgw_user_ip;
    uint32_t pgw_user_teid;
    ogs_gtp2_bearer_qos_t qos;
    bool ambr_present;
    uint64_t ambr_uplink;
    uint64_t ambr_downlink;
} mme_s10_pdn_snapshot_t;

/* On failure the output snapshot is unchanged. */
int mme_s10_decode_ipv4_pdn(
        const ogs_gtp2_tlv_pdn_connection_t *pdn,
        mme_s10_pdn_snapshot_t *snapshot);

int mme_s10_validate_ipv4_pdn(
        const ogs_gtp2_tlv_pdn_connection_t *pdn);

/* Source MME generates the next NH/NCC pair once per new S1 relocation. */
int mme_s10_advance_next_hop(mme_ue_t *ue);

/* Install an already established default PDN in a fresh target UE.
 * No gateway selection, NAS activation or peer signalling is performed. */
mme_sess_t *mme_s10_import_pdn(mme_ue_t *ue,
        const mme_s10_pdn_snapshot_t *pdn);

/* Decode a TBCD IMSI without accepting invalid digits or noncanonical
 * padding. Caller provides OGS_MAX_IMSI_BCD_LEN + 1 output bytes. */
/* Static lab authorization, not a replacement for HSS/roaming agreement. */
bool mme_s10_peer_authorizes(const mme_s10_peer_t *peer,
        const char *imsi, const char *apn);

/* One common policy for NAS and S1AP; omit serving PLMN and
 * deduplicate peer TAIs. Return number of authorized equivalents. */
int mme_s10_collect_eplmns(ogs_list_t *peers,
        const ogs_plmn_id_t *serving, const char *imsi, const char *apn,
        ogs_plmn_id_t out[OGS_NAS_MAX_PLMN]);
int mme_s10_ue_eplmns(mme_ue_t *ue,
        ogs_plmn_id_t out[OGS_NAS_MAX_PLMN]);

int mme_s10_decode_imsi(const uint8_t *imsi, size_t len, char *digits);

int mme_s10_mm_context_encode(
        const mme_ue_t *ue, uint8_t *buffer, size_t capacity, size_t *written);
int mme_s10_mm_context_decode(
        mme_ue_t *ue, const uint8_t *buffer, size_t length);

#endif

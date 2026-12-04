/* Copyright (C) 2026 by Open5GS contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef SGWC_S1_RELOCATION_H
#define SGWC_S1_RELOCATION_H

#include "ogs-gtp.h"

/* Instance 3 indicates an existing PGW user-plane endpoint. Treat
 * even unsupported/malformed variants as relocation candidates, never
 * as initial attach. The legacy internal instance-2 path stays separate. */
static inline bool sgwc_s1_relocation_requested(
        const ogs_gtp2_create_session_request_t *req)
{
    int i;
    for (i = 0; i < OGS_BEARER_PER_UE; i++)
        if (req->bearer_contexts_to_be_created[i].s5_s8_u_pgw_f_teid.presence)
            return true;
    return false;
}

/* A nonzero existing P-GW endpoint in instance 3, without OI or a
 * target eNB endpoint, identifies the restricted S1 preparation profile.
 * Reject other instance-3 profiles rather than falling back to new PDN
 * establishment. Keep the legacy instance-2 X2/TAU path unchanged. */
static inline uint32_t sgwc_relocation_fteid(const ogs_gtp2_tlv_f_teid_t *ie,
        uint8_t interface_type)
{
    ogs_gtp2_f_teid_t f = {0};
    ogs_ip_t ip = {0};

    if (!ie->presence || !ie->data ||
            (ie->len != OGS_GTP2_F_TEID_IPV4_LEN &&
             ie->len != OGS_GTP2_F_TEID_IPV4V6_LEN) ||
            ie->len > sizeof(f))
        return 0;
    memcpy(&f, ie->data, ie->len);
    if (f.interface_type != interface_type || !f.ipv4 ||
            ie->len != (f.ipv6 ? OGS_GTP2_F_TEID_IPV4V6_LEN :
                OGS_GTP2_F_TEID_IPV4_LEN) ||
            ogs_gtp2_f_teid_to_ip(&f, &ip) != OGS_OK || !ip.addr)
        return 0;
    return be32toh(f.teid);
}

static inline bool sgwc_s1_preparation_valid(const ogs_gtp2_message_t *message)
{
    const ogs_gtp2_create_session_request_t *req =
        &message->create_session_request;
    const ogs_gtp2_tlv_bearer_context_t *b =
        &req->bearer_contexts_to_be_created[0];
    ogs_paa_t paa = {0};
    int i;

    if (message->h.teid != 0 || req->indication_flags.presence ||
            !req->imsi.presence || !req->imsi.data ||
            !req->imsi.len || req->imsi.len > OGS_MAX_IMSI_LEN ||
            !req->access_point_name.presence || !req->access_point_name.data ||
            !req->access_point_name.len ||
            req->access_point_name.len > OGS_MAX_APN_LEN ||
            !req->ue_time_zone.presence || !req->ue_time_zone.data ||
            req->ue_time_zone.len != sizeof(ogs_gtp2_ue_timezone_t) ||
            !req->rat_type.presence ||
            req->rat_type.u8 != OGS_GTP2_RAT_TYPE_EUTRAN ||
            !req->serving_network.presence || !req->serving_network.data ||
            req->serving_network.len != OGS_PLMN_ID_LEN ||
            !req->pdn_type.presence ||
            req->pdn_type.u8 != OGS_PDU_SESSION_TYPE_IPV4 ||
            !req->pdn_address_allocation.presence ||
            !req->pdn_address_allocation.data ||
            req->pdn_address_allocation.len != OGS_PAA_IPV4_LEN ||
            !b->presence || !b->eps_bearer_id.presence ||
            b->eps_bearer_id.u8 < 5 || b->eps_bearer_id.u8 > 15 ||
            !b->bearer_level_qos.presence || !b->bearer_level_qos.data ||
            b->bearer_level_qos.len != GTP2_BEARER_QOS_LEN ||
            b->s1_u_enodeb_f_teid.presence ||
            b->s5_s8_u_sgw_f_teid.presence ||
            !sgwc_relocation_fteid(&req->sender_f_teid_for_control_plane,
                OGS_GTP2_F_TEID_S11_MME_GTP_C) ||
            !sgwc_relocation_fteid(&req->pgw_s5_s8_address_for_control_plane_or_pmip,
                OGS_GTP2_F_TEID_S5_S8_PGW_GTP_C) ||
            !sgwc_relocation_fteid(&b->s5_s8_u_pgw_f_teid,
                OGS_GTP2_F_TEID_S5_S8_PGW_GTP_U))
        return false;
    memcpy(&paa, req->pdn_address_allocation.data, OGS_PAA_IPV4_LEN);
    if (paa.session_type != OGS_PDU_SESSION_TYPE_IPV4 || !paa.addr)
        return false;
    for (i = 1; i < OGS_BEARER_PER_UE; i++)
        if (req->bearer_contexts_to_be_created[i].presence)
            return false;
    return true;
}

#endif

/*
 * Copyright (C) 2026 by Open5GS contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "mme-s10-build.h"

#define S10_GTP2_TARGET_MACRO_ENB 1
#define S10_F_CONTAINER_EUTRAN 3

static bool same_plmn(const ogs_plmn_id_t *a, const ogs_plmn_id_t *b)
{
    return !memcmp(a, b, OGS_PLMN_ID_LEN);
}

static bool is_usable_fteid(const ogs_gtp2_tlv_f_teid_t *ie,
        uint8_t interface_type)
{
    const ogs_gtp2_f_teid_t *f;
    uint32_t teid;

    if (!ie || !ie->presence || !ie->data ||
            ie->len < OGS_GTP2_F_TEID_IPV4_LEN)
        return false;

    f = (const ogs_gtp2_f_teid_t *)ie->data;
    if (f->interface_type != interface_type || !f->ipv4)
        return false;

    /* Use memcpy to avoid any assumptions about packed alignment. */
    memcpy(&teid, (const uint8_t *)ie->data + 1, sizeof(teid));
    return teid != 0;
}

/* 3GPP TS 29.274 §8.51.3: 1 byte target type, 3 PLMN,
 * 20-bit Macro eNodeB ID in 3 octets, followed by a 16-bit TAC. */
static int build_macro_target(uint8_t *out, const ogs_eps_tai_t *tai,
        uint32_t enb_id)
{
    ogs_nas_plmn_id_t nas_plmn = {0};

    if (!out || !tai || enb_id > 0xfffffU)
        return OGS_ERROR;

    out[0] = S10_GTP2_TARGET_MACRO_ENB;
    ogs_nas_from_plmn_id(&nas_plmn, &tai->plmn_id);
    memcpy(out + 1, &nas_plmn, OGS_PLMN_ID_LEN);
    out[4] = (enb_id >> 16) & 0x0f;
    out[5] = (enb_id >> 8) & 0xff;
    out[6] = enb_id & 0xff;
    out[7] = tai->tac >> 8;
    out[8] = tai->tac & 0xff;
    return OGS_OK;
}

int mme_s10_parse_macro_target(const ogs_tlv_octet_t *ie,
        ogs_eps_tai_t *tai, uint32_t *enb_id)
{
    ogs_nas_plmn_id_t nas_plmn;
    const uint8_t *b;

    if (!ie || !ie->presence || !ie->data ||
            ie->len != MME_S10_TARGET_ID_MACRO_LEN || !tai || !enb_id)
        return OGS_ERROR;
    b = ie->data;
    if (b[0] != S10_GTP2_TARGET_MACRO_ENB || (b[4] & 0xf0))
        return OGS_ERROR;

    memcpy(&nas_plmn, b + 1, OGS_PLMN_ID_LEN);
    ogs_nas_to_plmn_id(&tai->plmn_id, &nas_plmn);
    tai->tac = ((uint16_t)b[7] << 8) | b[8];
    *enb_id = ((uint32_t)b[4] << 16) | ((uint32_t)b[5] << 8) | b[6];
    return OGS_OK;
}

/* TS 29.274 §8.49: F-Cause value is 1 octet RAN cause subcategory
 * followed by one octet S1AP cause value (not the ASN.1 PER blob). */
static int build_s1ap_f_cause(
        uint8_t result[2], const S1AP_Cause_t *cause)
{
    long value;
    if (!cause || !result)
        return OGS_ERROR;
    switch (cause->present) {
    case S1AP_Cause_PR_radioNetwork:
        value = cause->choice.radioNetwork;
        break;
    case S1AP_Cause_PR_transport:
        value = cause->choice.transport;
        break;
    case S1AP_Cause_PR_nas:
        value = cause->choice.nas;
        break;
    case S1AP_Cause_PR_protocol:
        value = cause->choice.protocol;
        break;
    case S1AP_Cause_PR_misc:
        value = cause->choice.misc;
        break;
    default:
        return OGS_ERROR;
    }
    if (value < 0 || value > UINT8_MAX)
        return OGS_ERROR;
    result[0] = cause->present - S1AP_Cause_PR_radioNetwork;
    result[1] = value;
    return OGS_OK;
}

ogs_pkbuf_t *mme_s10_build_forward_relocation_request(
        const mme_ue_t *source,
        const mme_sess_t *session,
        const ogs_eps_tai_t *target_tai,
        uint32_t target_enb_id,
        const ogs_ip_t *source_s10_ip, uint32_t source_s10_teid,
        const ogs_ip_t *source_sgw_ip, uint32_t source_sgw_teid,
        const uint8_t *source_to_target, size_t container_len,
        const S1AP_Cause_t *s1ap_cause)
{
    ogs_gtp2_message_t *msg = NULL;
    ogs_gtp2_forward_relocation_request_t *req;
    ogs_gtp2_f_teid_t sender = {0}, sgw = {0};
    mme_s10_pdn_storage_t pdn_storage;
    uint8_t security[MME_S10_MM_CONTEXT_MAX_LEN];
    uint8_t target_id[MME_S10_TARGET_ID_MACRO_LEN];
    uint8_t fcause[2];
    uint8_t transparent[MME_S10_TRANSPARENT_MAX_LEN + 1];
    ogs_nas_plmn_id_t selected_plmn = {0};
    ogs_pkbuf_t *pkbuf = NULL;
    size_t security_len = 0;
    int sender_len = 0, sgw_len = 0;
    int rv;

    if (!source || !session || !target_tai || !source_s10_ip ||
        !source_sgw_ip || !source_to_target ||
        !source_s10_ip->ipv4 || !source_sgw_ip->ipv4 ||
        !s1ap_cause || !source_s10_teid || !source_sgw_teid ||
        !source->imsi_len || source->imsi_len > OGS_MAX_IMSI_LEN ||
        !container_len || container_len > MME_S10_TRANSPARENT_MAX_LEN)
        return NULL;

    msg = ogs_calloc(1, sizeof(*msg));
    if (!msg) return NULL;
    msg->h.type = OGS_GTP2_FORWARD_RELOCATION_REQUEST_TYPE;
    req = &msg->forward_relocation_request;

    req->imsi.presence = 1;
    req->imsi.data = (void *)source->imsi;
    req->imsi.len = source->imsi_len;

    sender.interface_type = OGS_GTP2_F_TEID_S10_MME_GTP_C;
    sender.teid = htobe32(source_s10_teid);
    rv = ogs_gtp2_ip_to_f_teid((ogs_ip_t *)source_s10_ip,
            &sender, &sender_len);
    if (rv != OGS_OK)
        goto done;
    req->sender_s_f_teid_for_control_plane.presence = 1;
    req->sender_s_f_teid_for_control_plane.data = &sender;
    req->sender_s_f_teid_for_control_plane.len = sender_len;

    sgw.interface_type = OGS_GTP2_F_TEID_S11_S4_SGW_GTP_C;
    sgw.teid = htobe32(source_sgw_teid);
    rv = ogs_gtp2_ip_to_f_teid((ogs_ip_t *)source_sgw_ip,
            &sgw, &sgw_len);
    if (rv != OGS_OK)
        goto done;
    req->sgw_s11_s4_ip_address_and_teid_for_control_plane.presence = 1;
    req->sgw_s11_s4_ip_address_and_teid_for_control_plane.data = &sgw;
    req->sgw_s11_s4_ip_address_and_teid_for_control_plane.len = sgw_len;

    rv = mme_s10_build_ipv4_pdn(session,
            &req->mme_sgsn_amf_ue_eps_pdn_connections[0],
            &pdn_storage);
    if (rv != OGS_OK)
        goto done;

    if (mme_s10_mm_context_encode(source, security, sizeof(security),
                &security_len) != OGS_OK)
        goto done;
    req->mme_sgsn_amf_ue_mm_context.presence = 1;
    req->mme_sgsn_amf_ue_mm_context.data = security;
    req->mme_sgsn_amf_ue_mm_context.len = security_len;

    if (build_macro_target(target_id, target_tai, target_enb_id) != OGS_OK)
        goto done;
    req->target_identification.presence = 1;
    req->target_identification.data = target_id;
    req->target_identification.len = sizeof(target_id);

    ogs_nas_from_plmn_id(&selected_plmn, &target_tai->plmn_id);
    req->selected_plmn_id.presence = 1;
    req->selected_plmn_id.data = &selected_plmn;
    req->selected_plmn_id.len = sizeof(selected_plmn);

    if (build_s1ap_f_cause(fcause, s1ap_cause) != OGS_OK)
        goto done;
    req->s1_ap_cause.presence = 1;
    req->s1_ap_cause.data = fcause;
    req->s1_ap_cause.len = sizeof(fcause);

    transparent[0] = S10_F_CONTAINER_EUTRAN;
    memcpy(transparent + 1, source_to_target, container_len);
    req->e_utran_transparent_container.presence = 1;
    req->e_utran_transparent_container.data = transparent;
    req->e_utran_transparent_container.len = container_len + 1;

    /* The resulting packet is a GTPv2-C message BODY. All temporary
     * backing buffers remain alive until the builder returns. */
    pkbuf = ogs_gtp2_build_msg(msg);

done:
    /* Avoid retaining or logging KASME/NH in intermediate stack buffers. */
    memset(security, 0, sizeof(security));
    ogs_free(msg);
    return pkbuf;
}

int mme_s10_preflight_forward_relocation(
        const ogs_gtp2_forward_relocation_request_t *req,
        const ogs_eps_tai_t *expected_tai,
        uint32_t expected_enb_id)
{
    ogs_eps_tai_t target_tai = {0};
    uint32_t target_enb = 0;
    mme_ue_t *ue = NULL;
    const ogs_gtp2_tlv_pdn_connection_t *pdn;
    const uint8_t *b;
    int ret = OGS_ERROR;
    int i;

    if (!req || !expected_tai || !req->imsi.presence ||
        !req->imsi.data || req->imsi.len == 0 ||
        req->imsi.len > OGS_MAX_IMSI_LEN ||
        expected_enb_id > 0xfffffU ||
        mme_s10_parse_macro_target(&req->target_identification,
            &target_tai, &target_enb) != OGS_OK ||
        !same_plmn(&target_tai.plmn_id, &expected_tai->plmn_id) ||
        target_tai.tac != expected_tai->tac ||
        target_enb != expected_enb_id ||
        !is_usable_fteid(&req->sender_s_f_teid_for_control_plane,
                OGS_GTP2_F_TEID_S10_MME_GTP_C) ||
        !is_usable_fteid(&req->sgw_s11_s4_ip_address_and_teid_for_control_plane,
                OGS_GTP2_F_TEID_S11_S4_SGW_GTP_C) ||
        !req->s1_ap_cause.presence || !req->s1_ap_cause.data ||
        req->s1_ap_cause.len != 2 ||
        ((const uint8_t *)req->s1_ap_cause.data)[0] > 4 ||
        !req->selected_plmn_id.presence ||
        !req->selected_plmn_id.data ||
        req->selected_plmn_id.len != OGS_PLMN_ID_LEN)
        return OGS_ERROR;

    b = req->selected_plmn_id.data;
    {
        ogs_nas_plmn_id_t nas_plmn;
        ogs_plmn_id_t selected_plmn = {0};
        memcpy(&nas_plmn, b, OGS_PLMN_ID_LEN);
        ogs_nas_to_plmn_id(&selected_plmn, &nas_plmn);
        if (!same_plmn(&selected_plmn, &expected_tai->plmn_id))
            return OGS_ERROR;
    }
    if (!req->e_utran_transparent_container.presence ||
        !req->e_utran_transparent_container.data ||
        req->e_utran_transparent_container.len < 2 ||
        req->e_utran_transparent_container.len >
            MME_S10_TRANSPARENT_MAX_LEN + 1 ||
        ((uint8_t *)req->e_utran_transparent_container.data)[0] !=
            S10_F_CONTAINER_EUTRAN)
        return OGS_ERROR;

    pdn = &req->mme_sgsn_amf_ue_eps_pdn_connections[0];
    if (mme_s10_validate_ipv4_pdn(pdn) != OGS_OK)
        return OGS_ERROR;
    for (i = 1; i < OGS_MAX_NUM_OF_SESS; i++)
        if (req->mme_sgsn_amf_ue_eps_pdn_connections[i].presence)
            return OGS_ERROR;

    if (!req->mme_sgsn_amf_ue_mm_context.presence ||
        !req->mme_sgsn_amf_ue_mm_context.data ||
        req->mme_sgsn_amf_ue_mm_context.len >
            MME_S10_MM_CONTEXT_MAX_LEN)
        return OGS_ERROR;

    ue = ogs_calloc(1, sizeof(*ue));
    if (!ue)
        return OGS_ERROR;
    ret = mme_s10_mm_context_decode(ue,
            req->mme_sgsn_amf_ue_mm_context.data,
            req->mme_sgsn_amf_ue_mm_context.len);

    /* This temporary UE must never be inserted into an active MME.
     * Its keying material is sensitive; zero it before freeing. */
    memset(ue->kasme, 0, sizeof(ue->kasme));
    memset(ue->nh, 0, sizeof(ue->nh));
    memset(ue->knas_int, 0, sizeof(ue->knas_int));
    memset(ue->knas_enc, 0, sizeof(ue->knas_enc));
    ogs_free(ue);
    return ret;
}

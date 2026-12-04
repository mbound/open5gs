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
    ogs_gtp2_f_teid_t f = {0};
    ogs_ip_t ip = {0};

    if (!ie || !ie->presence || !ie->data ||
            (ie->len != OGS_GTP2_F_TEID_IPV4_LEN &&
             ie->len != OGS_GTP2_F_TEID_IPV4V6_LEN) ||
            ie->len > sizeof(f))
        return false;
    memcpy(&f, ie->data, ie->len);
    return f.interface_type == interface_type && f.ipv4 && f.teid &&
        ie->len == (f.ipv6 ? OGS_GTP2_F_TEID_IPV4V6_LEN :
            OGS_GTP2_F_TEID_IPV4_LEN) &&
        ogs_gtp2_f_teid_to_ip(&f, &ip) == OGS_OK && ip.addr;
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
    ogs_nas_plmn_id_t selected_plmn = {0}, serving_plmn = {0};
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

    /* Current and target PLMN are distinct in an inter-PLMN HO. */
    ogs_nas_from_plmn_id(&serving_plmn, &source->tai.plmn_id);
    req->serving_network.presence = 1;
    req->serving_network.data = &serving_plmn;
    req->serving_network.len = sizeof(serving_plmn);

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
    char imsi[OGS_MAX_IMSI_BCD_LEN + 1];

    if (!req || !expected_tai || !req->imsi.presence ||
        !req->imsi.data || req->imsi.len == 0 ||
        req->imsi.len > OGS_MAX_IMSI_LEN ||
        mme_s10_decode_imsi(req->imsi.data, req->imsi.len, imsi) != OGS_OK ||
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

/* Build a preparation-only S11 Create Session Request. The existing
 * P-GW is identified by its transferred F-TEIDs, not selected again.
 * No eNB endpoint exists yet; OI must not trigger the X2/TAU path
 * switch. The target SGW requires a corresponding preparation path. */
ogs_pkbuf_t *mme_s10_build_sgw_preparation_request(
        const mme_s10_pdn_snapshot_t *pdn,
        const uint8_t *imsi, size_t imsi_len,
        const ogs_plmn_id_t *serving_plmn,
        const ogs_ip_t *mme_ip, uint32_t mme_teid,
        const ogs_gtp2_ue_timezone_t *timezone)
{
    ogs_gtp2_message_t *msg;
    ogs_gtp2_create_session_request_t *req;
    ogs_gtp2_tlv_bearer_context_t *bearer;
    ogs_gtp2_f_teid_t mme = {0}, pgw_c = {0}, pgw_u = {0};
    ogs_gtp2_bearer_qos_t qos;
    ogs_nas_plmn_id_t plmn = {0};
    ogs_gtp2_ambr_t ambr = {0};
    ogs_paa_t paa = {0};
    char apn[OGS_MAX_APN_LEN + 1];
    char qos_buf[GTP2_BEARER_QOS_LEN];
    int mme_len, pgw_c_len, pgw_u_len;
    size_t apn_len;
    ogs_pkbuf_t *packet = NULL;

    if (!pdn || !imsi || !imsi_len || imsi_len > OGS_MAX_IMSI_LEN ||
            !serving_plmn || !mme_ip || !mme_ip->ipv4 || !mme_ip->addr ||
            !mme_teid || !timezone || !pdn->ipv4_address ||
            !pdn->pgw_control_ip.ipv4 || !pdn->pgw_control_ip.addr ||
            !pdn->pgw_user_ip.ipv4 || !pdn->pgw_user_ip.addr ||
            !pdn->pgw_control_teid || !pdn->pgw_user_teid ||
            pdn->ebi < 5 || pdn->ebi > 15 ||
            pdn->ambr_uplink / 1000 > UINT32_MAX ||
            pdn->ambr_downlink / 1000 > UINT32_MAX)
        return NULL;
    apn_len = strnlen(pdn->apn, sizeof(pdn->apn));
    if (!apn_len || apn_len >= sizeof(pdn->apn))
        return NULL;

    msg = ogs_calloc(1, sizeof(*msg));
    if (!msg)
        return NULL;
    msg->h.type = OGS_GTP2_CREATE_SESSION_REQUEST_TYPE;
    req = &msg->create_session_request;
    bearer = &req->bearer_contexts_to_be_created[0];

    mme.interface_type = OGS_GTP2_F_TEID_S11_MME_GTP_C;
    mme.teid = htobe32(mme_teid);
    pgw_c.interface_type = OGS_GTP2_F_TEID_S5_S8_PGW_GTP_C;
    pgw_c.teid = htobe32(pdn->pgw_control_teid);
    pgw_u.interface_type = OGS_GTP2_F_TEID_S5_S8_PGW_GTP_U;
    pgw_u.teid = htobe32(pdn->pgw_user_teid);

    if (ogs_gtp2_ip_to_f_teid((ogs_ip_t *)mme_ip,
                &mme, &mme_len) != OGS_OK ||
            ogs_gtp2_ip_to_f_teid((ogs_ip_t *)&pdn->pgw_control_ip,
                &pgw_c, &pgw_c_len) != OGS_OK ||
            ogs_gtp2_ip_to_f_teid((ogs_ip_t *)&pdn->pgw_user_ip,
                &pgw_u, &pgw_u_len) != OGS_OK)
        goto done;

    req->imsi.presence = 1;
    req->imsi.data = (void *)imsi;
    req->imsi.len = imsi_len;
    req->rat_type.presence = 1;
    req->rat_type.u8 = OGS_GTP2_RAT_TYPE_EUTRAN;
    ogs_nas_from_plmn_id(&plmn, serving_plmn);
    req->serving_network.presence = 1;
    req->serving_network.data = &plmn;
    req->serving_network.len = sizeof(plmn);
    req->sender_f_teid_for_control_plane.presence = 1;
    req->sender_f_teid_for_control_plane.data = &mme;
    req->sender_f_teid_for_control_plane.len = mme_len;
    req->pgw_s5_s8_address_for_control_plane_or_pmip.presence = 1;
    req->pgw_s5_s8_address_for_control_plane_or_pmip.data = &pgw_c;
    req->pgw_s5_s8_address_for_control_plane_or_pmip.len = pgw_c_len;
    req->access_point_name.presence = 1;
    req->access_point_name.data = apn;
    req->access_point_name.len = ogs_fqdn_build(apn, pdn->apn, apn_len);
    if (!req->access_point_name.len ||
            req->access_point_name.len > sizeof(apn))
        goto done;
    req->pdn_type.presence = 1;
    req->pdn_type.u8 = OGS_PDU_SESSION_TYPE_IPV4;
    paa.session_type = OGS_PDU_SESSION_TYPE_IPV4;
    paa.addr = pdn->ipv4_address;
    req->pdn_address_allocation.presence = 1;
    req->pdn_address_allocation.data = &paa;
    req->pdn_address_allocation.len = OGS_PAA_IPV4_LEN;

    if (pdn->ambr_present) {
        ambr.uplink = htobe32(pdn->ambr_uplink / 1000);
        ambr.downlink = htobe32(pdn->ambr_downlink / 1000);
        req->aggregate_maximum_bit_rate.presence = 1;
        req->aggregate_maximum_bit_rate.data = &ambr;
        req->aggregate_maximum_bit_rate.len = sizeof(ambr);
    }
    req->ue_time_zone.presence = 1;
    req->ue_time_zone.data = (void *)timezone;
    req->ue_time_zone.len = sizeof(*timezone);

    bearer->presence = 1;
    bearer->eps_bearer_id.presence = 1;
    bearer->eps_bearer_id.u8 = pdn->ebi;
    /* TS 29.274 Table 7.2.1-2: PGW endpoint is instance 3,
     * unlike the legacy local X2/TAU implementation (instance 2). */
    bearer->s5_s8_u_pgw_f_teid.presence = 1;
    bearer->s5_s8_u_pgw_f_teid.data = &pgw_u;
    bearer->s5_s8_u_pgw_f_teid.len = pgw_u_len;
    qos = pdn->qos;
    bearer->bearer_level_qos.presence = 1;
    ogs_gtp2_build_bearer_qos(&bearer->bearer_level_qos,
            &qos, qos_buf, sizeof(qos_buf));

    packet = ogs_gtp2_build_msg(msg);
done:
    ogs_free(msg);
    return packet;
}


static bool accepted(const ogs_gtp2_tlv_cause_t *ie)
{
    return ie && ie->presence && ie->data && ie->len >= 2 &&
        ((const uint8_t *)ie->data)[0] == OGS_GTP2_CAUSE_REQUEST_ACCEPTED;
}

static int decode_endpoint(const ogs_gtp2_tlv_f_teid_t *ie,
        uint8_t interface_type, ogs_ip_t *ip, uint32_t *teid)
{
    ogs_gtp2_f_teid_t f = {0};
    if (!is_usable_fteid(ie, interface_type))
        return OGS_ERROR;
    memcpy(&f, ie->data, ie->len);
    *teid = be32toh(f.teid);
    return ogs_gtp2_f_teid_to_ip(&f, ip);
}

static bool same_ip(const ogs_ip_t *a, const ogs_ip_t *b)
{
    return a->ipv4 == b->ipv4 && a->ipv6 == b->ipv6 &&
        a->addr == b->addr &&
        (!a->ipv6 || !memcmp(a->addr6, b->addr6, OGS_IPV6_LEN));
}

/* TS 29.274 7.2.2: optional PAA/PGW fields must not replace the
 * transferred anchor during preparation. */
int mme_s10_decode_sgw_preparation_response(
        const ogs_gtp2_create_session_response_t *rsp,
        const mme_s10_pdn_snapshot_t *pdn,
        mme_s10_sgw_preparation_t *prepared)
{
    mme_s10_sgw_preparation_t out = {0};
    const ogs_gtp2_tlv_bearer_context_t *b;
    ogs_ip_t ip = {0};
    uint32_t teid = 0;
    ogs_paa_t paa = {0};
    int i;

    if (!rsp || !pdn || !prepared || !accepted(&rsp->cause) ||
            rsp->bearer_contexts_marked_for_removal.presence)
        return OGS_ERROR;
    b = &rsp->bearer_contexts_created[0];
    if (!b->presence || !b->eps_bearer_id.presence ||
            b->eps_bearer_id.u8 != pdn->ebi || !accepted(&b->cause) ||
            decode_endpoint(&rsp->sender_f_teid_for_control_plane,
                OGS_GTP2_F_TEID_S11_S4_SGW_GTP_C,
                &out.s11_ip, &out.s11_teid) != OGS_OK ||
            decode_endpoint(&b->s1_u_enodeb_f_teid,
                OGS_GTP2_F_TEID_S1_U_SGW_GTP_U,
                &out.s1u_ip, &out.s1u_teid) != OGS_OK)
        return OGS_ERROR;
    for (i = 1; i < OGS_BEARER_PER_UE; i++)
        if (rsp->bearer_contexts_created[i].presence)
            return OGS_ERROR;
    if (rsp->pdn_address_allocation.presence) {
        if (!rsp->pdn_address_allocation.data ||
                rsp->pdn_address_allocation.len != OGS_PAA_IPV4_LEN)
            return OGS_ERROR;
        memcpy(&paa, rsp->pdn_address_allocation.data, OGS_PAA_IPV4_LEN);
        if (paa.session_type != OGS_PDU_SESSION_TYPE_IPV4 ||
                paa.addr != pdn->ipv4_address)
            return OGS_ERROR;
    }
    if (rsp->pgw_s5_s8_s2a_s2b_f_teid_for_pmip_based_interface_or_for_gtp_based_control_plane_interface.presence &&
            (decode_endpoint(&rsp->pgw_s5_s8_s2a_s2b_f_teid_for_pmip_based_interface_or_for_gtp_based_control_plane_interface,
                OGS_GTP2_F_TEID_S5_S8_PGW_GTP_C, &ip, &teid) != OGS_OK ||
             teid != pdn->pgw_control_teid ||
             !same_ip(&ip, &pdn->pgw_control_ip)))
        return OGS_ERROR;
    /* CSR response instance 2 is PGW S5/S8-U (Table 7.2.2-2). */
    if (b->s5_s8_u_sgw_f_teid.presence &&
            (decode_endpoint(&b->s5_s8_u_sgw_f_teid,
                OGS_GTP2_F_TEID_S5_S8_PGW_GTP_U, &ip, &teid) != OGS_OK ||
             teid != pdn->pgw_user_teid ||
             !same_ip(&ip, &pdn->pgw_user_ip)))
        return OGS_ERROR;
    if (b->bearer_level_qos.presence ||
            rsp->aggregate_maximum_bit_rate.presence)
        return OGS_ERROR;
    *prepared = out;
    return OGS_OK;
}

ogs_pkbuf_t *mme_s10_build_forward_relocation_response(
        const ogs_ip_t *local_ip, uint32_t local_teid, uint8_t ebi,
        const uint8_t *container, size_t container_len)
{
    ogs_gtp2_message_t *msg;
    ogs_gtp2_forward_relocation_response_t *rsp;
    ogs_gtp2_cause_t cause = {0};
    ogs_gtp2_indication_t indication = {0};
    ogs_gtp2_f_teid_t f = {0};
    uint8_t transparent[MME_S10_TRANSPARENT_MAX_LEN + 1];
    int len;
    ogs_pkbuf_t *packet;

    if (!local_ip || !local_ip->ipv4 || !local_ip->addr || !local_teid ||
            ebi < MIN_EPS_BEARER_ID || ebi > MAX_EPS_BEARER_ID ||
            !container || !container_len ||
            container_len > MME_S10_TRANSPARENT_MAX_LEN)
        return NULL;
    f.interface_type = OGS_GTP2_F_TEID_S10_MME_GTP_C;
    f.teid = htobe32(local_teid);
    if (ogs_gtp2_ip_to_f_teid((ogs_ip_t *)local_ip, &f, &len) != OGS_OK)
        return NULL;
    msg = ogs_calloc(1, sizeof(*msg));
    if (!msg)
        return NULL;
    msg->h.type = OGS_GTP2_FORWARD_RELOCATION_RESPONSE_TYPE;
    rsp = &msg->forward_relocation_response;
    cause.value = OGS_GTP2_CAUSE_REQUEST_ACCEPTED;
    rsp->cause.presence = 1;
    rsp->cause.data = &cause;
    rsp->cause.len = sizeof(cause);
    rsp->sender_s_f_teid_for_control_plane.presence = 1;
    rsp->sender_s_f_teid_for_control_plane.data = &f;
    rsp->sender_s_f_teid_for_control_plane.len = len;
    indication.sgw_change_indication = 1;
    rsp->indication_flags.presence = 1;
    rsp->indication_flags.data = &indication;
    rsp->indication_flags.len = sizeof(indication);
    rsp->list_of_set_up_bearers[0].presence = 1;
    rsp->list_of_set_up_bearers[0].eps_bearer_id.presence = 1;
    rsp->list_of_set_up_bearers[0].eps_bearer_id.u8 = ebi;
    transparent[0] = S10_F_CONTAINER_EUTRAN;
    memcpy(transparent + 1, container, container_len);
    rsp->e_utran_transparent_container.presence = 1;
    rsp->e_utran_transparent_container.data = transparent;
    rsp->e_utran_transparent_container.len = container_len + 1;
    packet = ogs_gtp2_build_msg(msg);
    ogs_free(msg);
    return packet;
}

int mme_s10_decode_forward_relocation_response(
        const ogs_gtp2_forward_relocation_response_t *rsp, uint8_t ebi,
        mme_s10_admission_t *admission)
{
    mme_s10_admission_t out = {0};
    ogs_gtp2_indication_t indication = {0};
    const ogs_gtp2_tlv_bearer_context_t *b;
    const uint8_t *container;
    int i;
    if (!rsp || !admission || !accepted(&rsp->cause) ||
            !rsp->indication_flags.presence || !rsp->indication_flags.data ||
            !rsp->indication_flags.len ||
            rsp->indication_flags.len > sizeof(indication) ||
            decode_endpoint(&rsp->sender_s_f_teid_for_control_plane,
                OGS_GTP2_F_TEID_S10_MME_GTP_C,
                &out.remote_ip, &out.remote_teid) != OGS_OK)
        return OGS_ERROR;
    memcpy(&indication, rsp->indication_flags.data, rsp->indication_flags.len);
    if (!indication.sgw_change_indication)
        return OGS_ERROR;
    b = &rsp->list_of_set_up_bearers[0];
    if (!b->presence || !b->eps_bearer_id.presence ||
            b->eps_bearer_id.u8 != ebi)
        return OGS_ERROR;
    if (b->s1_u_enodeb_f_teid.presence || b->s4_u_sgsn_f_teid.presence ||
            b->s5_s8_u_sgw_f_teid.presence || b->s5_s8_u_pgw_f_teid.presence)
        return OGS_ERROR;
    for (i = 1; i < OGS_BEARER_PER_UE; i++)
        if (rsp->list_of_set_up_bearers[i].presence)
            return OGS_ERROR;
    if (!rsp->e_utran_transparent_container.presence ||
            !rsp->e_utran_transparent_container.data ||
            rsp->e_utran_transparent_container.len < 2 ||
            rsp->e_utran_transparent_container.len >
                MME_S10_TRANSPARENT_MAX_LEN + 1)
        return OGS_ERROR;
    container = rsp->e_utran_transparent_container.data;
    if (container[0] != S10_F_CONTAINER_EUTRAN)
        return OGS_ERROR;
    out.container_len = rsp->e_utran_transparent_container.len - 1;
    memcpy(out.container, container + 1, out.container_len);
    *admission = out;
    return OGS_OK;
}

void mme_s10_discard_unstaged_target_ue(mme_ue_t *ue)
{
    enb_ue_t *ran;
    sgw_ue_t *sgw;
    if (!ue)
        return;
    sgw = sgw_ue_find_by_id(ue->sgw_ue_id);
    /* After an S11 request is sent, a transaction-aware cancellation
     * path is required even before the remote TEID is learned. */
    ogs_assert(!sgw || !sgw->sgw_s11_teid);
    ran = enb_ue_find_by_id(ue->enb_ue_id);
    if (ran) {
        ogs_assert(ran->enb_ue_s1ap_id == INVALID_UE_S1AP_ID);
        enb_ue_deassociate_mme_ue(ran, ue);
        enb_ue_remove(ran);
    }
    memset(ue->kasme, 0, sizeof(ue->kasme));
    memset(ue->nh, 0, sizeof(ue->nh));
    memset(ue->knas_int, 0, sizeof(ue->knas_int));
    memset(ue->knas_enc, 0, sizeof(ue->knas_enc));
    mme_ue_remove(ue);
}

mme_ue_t *mme_s10_allocate_target_ue(
        const ogs_gtp2_forward_relocation_request_t *req,
        mme_enb_t *enb, const ogs_eps_tai_t *tai,
        mme_s10_pdn_snapshot_t *snapshot)
{
    char imsi[OGS_MAX_IMSI_BCD_LEN + 1];
    mme_s10_pdn_snapshot_t pdn;
    enb_ue_t *ran;
    mme_ue_t *ue, *existing;
    int i;

    if (!req || !enb || !tai || !snapshot ||
            !enb->state.s1_setup_success || !enb->enb_id_presence ||
            !same_plmn(&enb->plmn_id, &tai->plmn_id) ||
            mme_find_served_tai((ogs_eps_tai_t *)tai) < 0 ||
            mme_s10_preflight_forward_relocation(req, tai,
                enb->enb_id) != OGS_OK ||
            mme_s10_decode_imsi(req->imsi.data, req->imsi.len, imsi) != OGS_OK ||
            mme_s10_decode_ipv4_pdn(
                &req->mme_sgsn_amf_ue_eps_pdn_connections[0], &pdn) != OGS_OK)
        return NULL;
    for (i = 0; i < enb->num_of_supported_ta_list; i++) {
        const ogs_eps_tai_t *candidate = &enb->supported_ta_list[i];
        if (candidate->tac == tai->tac &&
                same_plmn(&candidate->plmn_id, &tai->plmn_id))
            break;
    }
    if (i == enb->num_of_supported_ta_list)
        return NULL;

    /* Never invoke the ordinary IMSI migration path on an incoming
     * relocation. That could overwrite an active PDN owner. Include
     * provisional contexts that have not entered the IMSI hash. */
    ogs_list_for_each(&mme_self()->mme_ue_list, existing)
        if (existing->imsi_len &&
                strcmp(existing->imsi_bcd, imsi) == 0)
            return NULL;

    ran = enb_ue_add(enb, INVALID_UE_S1AP_ID);
    if (!ran)
        return NULL;
    ran->saved.tai = *tai;
    ue = mme_ue_add(ran);
    if (!ue) {
        enb_ue_remove(ran);
        return NULL;
    }
    enb_ue_associate_mme_ue(ran, ue);
    ue->tai = *tai;
    ogs_cpystrn(ue->imsi_bcd, imsi, sizeof(ue->imsi_bcd));
    memcpy(ue->imsi, req->imsi.data, req->imsi.len);
    ue->imsi_len = req->imsi.len;

    if (mme_s10_mm_context_decode(ue,
                req->mme_sgsn_amf_ue_mm_context.data,
                req->mme_sgsn_amf_ue_mm_context.len) != OGS_OK ||
            !mme_s10_import_pdn(ue, &pdn)) {
        mme_s10_discard_unstaged_target_ue(ue);
        return NULL;
    }
    *snapshot = pdn;
    return ue;
}

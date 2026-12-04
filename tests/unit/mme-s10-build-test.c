/*
 * Copyright (C) 2026 by Open5GS contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "mme/mme-s10-build.h"
#include "sgwc/s1-relocation.h"
#include "core/abts.h"

static void s10_forward_relocation_body_test(abts_case *tc, void *data)
{
    mme_ue_t *ue = NULL;
    mme_sess_t *sess = NULL;
    mme_bearer_t *bearer = NULL;
    ogs_session_t *session = NULL;
    ogs_gtp2_message_t *decoded = NULL;
    ogs_pkbuf_t *packet = NULL;
    ogs_eps_tai_t target = {0}, wrong = {0};
    ogs_ip_t source_ip = {0}, sgw_ip = {0};
    uint8_t imsi[] = { 0x01, 0x01, 0x10, 0x00, 0x00, 0x00, 0x00, 0xf1 };
    uint8_t ran[] = { 0x32, 0x11, 0x98, 0x00 };
    S1AP_Cause_t cause = {0};

    const ogs_gtp2_forward_relocation_request_t *r;
    uint32_t teid;
    int i, rc;

    ue = ogs_calloc(1, sizeof(*ue));
    sess = ogs_calloc(1, sizeof(*sess));
    bearer = ogs_calloc(1, sizeof(*bearer));
    session = ogs_calloc(1, sizeof(*session));
    decoded = ogs_calloc(1, sizeof(*decoded));
    ABTS_TRUE(tc, ue && sess && bearer && session && decoded);
    if (!ue || !sess || !bearer || !session || !decoded)
        goto done;

    ue->security_context_available = 1;
    ue->nas_eps.mme.tsc = 0;
    ue->nas_eps.mme.ksi = 2;
    ue->selected_int_algorithm = 2;
    ue->selected_enc_algorithm = 2;
    ue->ul_count_accepted = 1;
    ue->ul_count.i32 = 0x1122;
    ue->dl_count = 0x3344;
    ue->nhcc = 3;
    ue->ue_network_capability.length = 2;
    ue->ue_network_capability.eea = 0xf0;
    ue->ue_network_capability.eia = 0xf0;
    memcpy(ue->imsi, imsi, sizeof(imsi));
    ue->imsi_len = sizeof(imsi);
    for (i = 0; i < OGS_SHA256_DIGEST_SIZE; i++) {
        ue->kasme[i] = i;
        ue->nh[i] = i ^ 0xAA;
    }

    ogs_list_init(&sess->bearer_list);
    ogs_list_add(&sess->bearer_list, bearer);
    sess->session = session;
    session->name = "internet";
    session->qos.index = 9;
    session->qos.arp.priority_level = 8;
    sess->paa.session_type = OGS_PDU_SESSION_TYPE_IPV4;
    sess->paa.addr = htobe32(0x0a140a14);
    sess->pgw_s5c_ip.ipv4 = 1;
    sess->pgw_s5c_ip.addr = htobe32(0xc000020a);
    sess->pgw_s5c_teid = 0x34567;
    bearer->ebi = 5;
    bearer->pgw_s5u_ip.ipv4 = 1;
    bearer->pgw_s5u_ip.addr = htobe32(0xc000020b);
    bearer->pgw_s5u_teid = 0x11223344;

    ogs_plmn_id_build(&ue->tai.plmn_id, 999, 71, 2);
    ogs_plmn_id_build(&target.plmn_id, 999, 70, 2);
    target.tac = 0x1234;
    source_ip.ipv4 = 1;
    source_ip.addr = htobe32(0xc633640a);
    sgw_ip.ipv4 = 1;
    sgw_ip.addr = htobe32(0xc633640b);

    cause.present = S1AP_Cause_PR_radioNetwork;
    cause.choice.radioNetwork = S1AP_CauseRadioNetwork_handover_desirable_for_radio_reason;
    packet = mme_s10_build_forward_relocation_request(ue, sess,
            &target, 0xabcde, &source_ip, 0x314159,
            &sgw_ip, 0x271828, ran, sizeof(ran), &cause);
    ABTS_PTR_NOTNULL(tc, packet);
    if (!packet)
        goto done;
    rc = ogs_tlv_parse_msg(&decoded->forward_relocation_request,
            &ogs_gtp2_tlv_desc_forward_relocation_request,
            packet, OGS_TLV_MODE_T1_L2_I1);
    ABTS_INT_EQUAL(tc, OGS_OK, rc);
    if (rc != OGS_OK)
        goto done;
    r = &decoded->forward_relocation_request;

    ABTS_INT_EQUAL(tc, 1, r->serving_network.presence);
    ABTS_INT_EQUAL(tc, 1, r->mme_sgsn_amf_ue_mm_context.presence);
    ABTS_INT_EQUAL(tc, 1, r->target_identification.presence);
    ABTS_INT_EQUAL(tc, 9, r->target_identification.len);
    ABTS_INT_EQUAL(tc, 1,
            ((const uint8_t *)r->target_identification.data)[0]);
    ABTS_INT_EQUAL(tc, 0x0a,
            ((const uint8_t *)r->target_identification.data)[4]);
    ABTS_INT_EQUAL(tc, 0xbc,
            ((const uint8_t *)r->target_identification.data)[5]);
    ABTS_INT_EQUAL(tc, 0xde,
            ((const uint8_t *)r->target_identification.data)[6]);
    ABTS_INT_EQUAL(tc, 0x12,
            ((const uint8_t *)r->target_identification.data)[7]);
    ABTS_INT_EQUAL(tc, 0x34,
            ((const uint8_t *)r->target_identification.data)[8]);
    ABTS_INT_EQUAL(tc, 1, r->s1_ap_cause.presence);
    ABTS_INT_EQUAL(tc, 2, r->s1_ap_cause.len);
    ABTS_INT_EQUAL(tc, 0, ((const uint8_t *)r->s1_ap_cause.data)[0]);
    ABTS_INT_EQUAL(tc, cause.choice.radioNetwork,
            ((const uint8_t *)r->s1_ap_cause.data)[1]);
    ABTS_INT_EQUAL(tc, 3,
            ((const uint8_t *)r->e_utran_transparent_container.data)[0]);
    ABTS_INT_EQUAL(tc, sizeof(ran)+1,
            r->e_utran_transparent_container.len);
    ABTS_INT_EQUAL(tc, OGS_GTP2_F_TEID_S10_MME_GTP_C,
            ((ogs_gtp2_f_teid_t *)
                r->sender_s_f_teid_for_control_plane.data)->interface_type);
    memcpy(&teid, (const uint8_t *)
            r->sender_s_f_teid_for_control_plane.data+1,
            sizeof(teid));
    ABTS_INT_EQUAL(tc, 0x314159, be32toh(teid));

    ABTS_INT_EQUAL(tc, OGS_OK,
            mme_s10_preflight_forward_relocation(r, &target, 0xabcde));
    ABTS_INT_EQUAL(tc, OGS_ERROR,
            mme_s10_preflight_forward_relocation(r, &target, 0xabcdf));
    ogs_plmn_id_build(&wrong.plmn_id, 999, 70, 3);
    wrong.tac = target.tac;
    ABTS_INT_EQUAL(tc, OGS_ERROR,
            mme_s10_preflight_forward_relocation(r, &wrong, 0xabcde));
    wrong = target;
    wrong.tac++;
    ABTS_INT_EQUAL(tc, OGS_ERROR,
            mme_s10_preflight_forward_relocation(r, &wrong, 0xabcde));

    /* Unsupported additional PDN must never disappear during transfer. */
    decoded->forward_relocation_request.
        mme_sgsn_amf_ue_eps_pdn_connections[1].presence = 1;
    ABTS_INT_EQUAL(tc, OGS_ERROR,
            mme_s10_preflight_forward_relocation(
                &decoded->forward_relocation_request, &target, 0xabcde));

done:
    if (packet) ogs_pkbuf_free(packet);
    if (sess && bearer)
        ogs_list_remove(&sess->bearer_list, bearer);
    if (session) ogs_free(session);
    if (sess) ogs_free(sess);
    if (bearer) ogs_free(bearer);
    if (ue) {
        memset(ue->kasme, 0, sizeof(ue->kasme));
        memset(ue->nh, 0, sizeof(ue->nh));
        ogs_free(ue);
    }
    if (decoded) ogs_free(decoded);
}


static void s10_sgw_preparation_body_test(abts_case *tc, void *data)
{
    mme_s10_pdn_snapshot_t pdn = {0};
    ogs_plmn_id_t plmn;
    ogs_ip_t mme = {0};
    ogs_gtp2_ue_timezone_t timezone = {0};
    ogs_gtp2_message_t *decoded = NULL;
    ogs_pkbuf_t *packet = NULL;
    ogs_gtp2_create_session_request_t *r;
    ogs_gtp2_tlv_bearer_context_t *b;
    uint8_t imsi[] = {0x01, 0x01, 0x10, 0x00, 0x00, 0x00, 0x00, 0xf1};
    uint32_t teid;
    int rc;

    strcpy(pdn.apn, "internet");
    pdn.ipv4_address = htobe32(0x0a140a14);
    pdn.ebi = 5;
    pdn.pgw_control_ip.ipv4 = 1;
    pdn.pgw_control_ip.addr = htobe32(0xc000020a);
    pdn.pgw_control_teid = 0x34567;
    pdn.pgw_user_ip.ipv4 = 1;
    pdn.pgw_user_ip.addr = htobe32(0xc000020b);
    pdn.pgw_user_teid = 0x11223344;
    pdn.qos.qci = 9;
    pdn.qos.priority_level = 8;
    pdn.ambr_present = true;
    pdn.ambr_uplink = 1000000;
    pdn.ambr_downlink = 2000000;
    ogs_plmn_id_build(&plmn, 999, 70, 2);
    mme.ipv4 = 1;
    mme.addr = htobe32(0xc633640a);

    decoded = ogs_calloc(1, sizeof(*decoded));
    ABTS_PTR_NOTNULL(tc, decoded);
    if (!decoded)
        return;
    packet = mme_s10_build_sgw_preparation_request(&pdn, imsi,
            sizeof(imsi), &plmn, &mme, 0x314159, &timezone);
    ABTS_PTR_NOTNULL(tc, packet);
    if (!packet)
        goto done;
    rc = ogs_tlv_parse_msg(&decoded->create_session_request,
            &ogs_gtp2_tlv_desc_create_session_request,
            packet, OGS_TLV_MODE_T1_L2_I1);
    ABTS_INT_EQUAL(tc, OGS_OK, rc);
    if (rc != OGS_OK)
        goto done;

    r = &decoded->create_session_request;
    b = &r->bearer_contexts_to_be_created[0];
    ABTS_TRUE(tc, sgwc_s1_relocation_requested(r));
    ABTS_TRUE(tc, sgwc_s1_preparation_valid(decoded));

    /* Production SGW-C classifier and validator must reject rather
     * than silently establish a replacement PDN. */
    decoded->h.teid = 1;
    ABTS_TRUE(tc, !sgwc_s1_preparation_valid(decoded));
    decoded->h.teid = 0;
    r->indication_flags.presence = 1;
    ABTS_TRUE(tc, !sgwc_s1_preparation_valid(decoded));
    r->indication_flags.presence = 0;
    r->bearer_contexts_to_be_created[1].presence = 1;
    ABTS_TRUE(tc, !sgwc_s1_preparation_valid(decoded));
    r->bearer_contexts_to_be_created[1].presence = 0;
    b->s1_u_enodeb_f_teid.presence = 1;
    ABTS_TRUE(tc, !sgwc_s1_preparation_valid(decoded));
    b->s1_u_enodeb_f_teid.presence = 0;
    r->pdn_address_allocation.presence = 0;
    ABTS_TRUE(tc, !sgwc_s1_preparation_valid(decoded));
    r->pdn_address_allocation.presence = 1;
    b->s5_s8_u_pgw_f_teid.len--;
    ABTS_TRUE(tc, !sgwc_s1_preparation_valid(decoded));
    b->s5_s8_u_pgw_f_teid.len++;
    b->s5_s8_u_pgw_f_teid.presence = 0;
    ABTS_TRUE(tc, !sgwc_s1_relocation_requested(r));
    ABTS_TRUE(tc, !sgwc_s1_preparation_valid(decoded));
    r->bearer_contexts_to_be_created[1].s5_s8_u_pgw_f_teid.presence = 1;
    ABTS_TRUE(tc, sgwc_s1_relocation_requested(r));
    ABTS_TRUE(tc, !sgwc_s1_preparation_valid(decoded));
    r->bearer_contexts_to_be_created[1].s5_s8_u_pgw_f_teid.presence = 0;
    b->s5_s8_u_pgw_f_teid.presence = 1;
    ABTS_TRUE(tc, sgwc_s1_preparation_valid(decoded));

    ABTS_INT_EQUAL(tc, 1, b->presence);
    ABTS_INT_EQUAL(tc, 5, b->eps_bearer_id.u8);
    ABTS_INT_EQUAL(tc, 0, b->s1_u_enodeb_f_teid.presence);
    ABTS_INT_EQUAL(tc, 0, b->s5_s8_u_sgw_f_teid.presence);
    ABTS_INT_EQUAL(tc, 1, b->s5_s8_u_pgw_f_teid.presence);
    ABTS_INT_EQUAL(tc, 0, r->indication_flags.presence);
    ABTS_INT_EQUAL(tc, 1, r->ue_time_zone.presence);
    ABTS_INT_EQUAL(tc, 1, r->pdn_address_allocation.presence);
    ABTS_INT_EQUAL(tc, OGS_PAA_IPV4_LEN, r->pdn_address_allocation.len);
    if (r->pdn_address_allocation.presence &&
            r->pdn_address_allocation.len == OGS_PAA_IPV4_LEN) {
        ogs_paa_t paa = {0};
        memcpy(&paa, r->pdn_address_allocation.data, OGS_PAA_IPV4_LEN);
        ABTS_INT_EQUAL(tc, pdn.ipv4_address, paa.addr);
    }
    if (b->s5_s8_u_pgw_f_teid.presence) {
        const ogs_gtp2_f_teid_t *f = b->s5_s8_u_pgw_f_teid.data;
        ABTS_INT_EQUAL(tc, OGS_GTP2_F_TEID_S5_S8_PGW_GTP_U,
                f->interface_type);
        memcpy(&teid, (const uint8_t *)f + 1, sizeof(teid));
        ABTS_INT_EQUAL(tc, pdn.pgw_user_teid, be32toh(teid));
    }
    if (r->pgw_s5_s8_address_for_control_plane_or_pmip.presence) {
        const ogs_gtp2_f_teid_t *f =
            r->pgw_s5_s8_address_for_control_plane_or_pmip.data;
        ABTS_INT_EQUAL(tc, OGS_GTP2_F_TEID_S5_S8_PGW_GTP_C,
                f->interface_type);
        memcpy(&teid, (const uint8_t *)f + 1, sizeof(teid));
        ABTS_INT_EQUAL(tc, pdn.pgw_control_teid, be32toh(teid));
    }
    ABTS_INT_EQUAL(tc, 1, r->aggregate_maximum_bit_rate.presence);
    pdn.pgw_user_teid = 0;
    ABTS_TRUE(tc, mme_s10_build_sgw_preparation_request(&pdn, imsi,
                sizeof(imsi), &plmn, &mme, 0x314159, &timezone) == NULL);
done:
    if (packet) ogs_pkbuf_free(packet);
    ogs_free(decoded);
}

static void s10_positive_admission_test(abts_case *tc, void *data)
{
    ogs_ip_t local = {0};
    uint8_t ran[] = {0x12, 0x34, 0x56};
    ogs_gtp2_message_t *msg = ogs_calloc(1, sizeof(*msg));
    ogs_pkbuf_t *packet = NULL;
    mme_s10_admission_t admission = {0};
    ogs_gtp2_forward_relocation_response_t *r;
    ABTS_PTR_NOTNULL(tc, msg);
    if (!msg) return;
    local.ipv4 = 1;
    local.addr = htobe32(0xc0000201);
    packet = mme_s10_build_forward_relocation_response(
            &local, 0x12345678, 7, ran, sizeof(ran));
    ABTS_PTR_NOTNULL(tc, packet);
    if (!packet) goto done;
    r = &msg->forward_relocation_response;
    ABTS_INT_EQUAL(tc, OGS_OK, ogs_tlv_parse_msg(r,
                &ogs_gtp2_tlv_desc_forward_relocation_response,
                packet, OGS_TLV_MODE_T1_L2_I1));
    ABTS_INT_EQUAL(tc, OGS_OK,
            mme_s10_decode_forward_relocation_response(r, 7, &admission));
    ABTS_INT_EQUAL(tc, 0x12345678, admission.remote_teid);
    ABTS_INT_EQUAL(tc, local.addr, admission.remote_ip.addr);
    ABTS_INT_EQUAL(tc, sizeof(ran), admission.container_len);
    ABTS_INT_EQUAL(tc, 0, memcmp(ran, admission.container, sizeof(ran)));
    ABTS_INT_EQUAL(tc, OGS_ERROR,
            mme_s10_decode_forward_relocation_response(r, 5, &admission));
    r->sender_s_f_teid_for_control_plane.len--;
    ABTS_INT_EQUAL(tc, OGS_ERROR,
            mme_s10_decode_forward_relocation_response(r, 7, &admission));
    r->sender_s_f_teid_for_control_plane.len++;
    r->indication_flags.presence = 0;
    ABTS_INT_EQUAL(tc, OGS_ERROR,
            mme_s10_decode_forward_relocation_response(r, 7, &admission));
    ABTS_INT_EQUAL(tc, 0x12345678, admission.remote_teid);
done:
    if (packet) ogs_pkbuf_free(packet);
    ogs_free(msg);
}

static void s10_sgw_preparation_response_test(abts_case *tc, void *data)
{
    ogs_gtp2_message_t *msg = ogs_calloc(1, sizeof(*msg));
    mme_s10_pdn_snapshot_t pdn = {0};
    mme_s10_sgw_preparation_t prepared = {0};
    ogs_gtp2_f_teid_t s11 = {0}, s1u = {0};
    ogs_gtp2_cause_t cause = {0};
    ogs_paa_t paa = {0};
    ogs_ip_t ip = {0};
    int s11_len, s1u_len;
    ogs_gtp2_create_session_response_t *r;
    ogs_gtp2_tlv_bearer_context_t *b;
    ABTS_PTR_NOTNULL(tc, msg);
    if (!msg) return;
    r = &msg->create_session_response;
    b = &r->bearer_contexts_created[0];
    pdn.ebi = 7;
    pdn.ipv4_address = htobe32(0x0a140a14);
    ip.ipv4 = 1;
    ip.addr = htobe32(0xc0000201);
    s11.interface_type = OGS_GTP2_F_TEID_S11_S4_SGW_GTP_C;
    s11.teid = htobe32(0x12345678);
    s1u.interface_type = OGS_GTP2_F_TEID_S1_U_SGW_GTP_U;
    s1u.teid = htobe32(0x11223344);
    ABTS_INT_EQUAL(tc, OGS_OK, ogs_gtp2_ip_to_f_teid(&ip, &s11, &s11_len));
    ABTS_INT_EQUAL(tc, OGS_OK, ogs_gtp2_ip_to_f_teid(&ip, &s1u, &s1u_len));
    cause.value = OGS_GTP2_CAUSE_REQUEST_ACCEPTED;
    r->cause.presence = b->cause.presence = 1;
    r->cause.data = b->cause.data = &cause;
    r->cause.len = b->cause.len = sizeof(cause);
    r->sender_f_teid_for_control_plane.presence = 1;
    r->sender_f_teid_for_control_plane.data = &s11;
    r->sender_f_teid_for_control_plane.len = s11_len;
    b->presence = b->eps_bearer_id.presence = 1;
    b->eps_bearer_id.u8 = pdn.ebi;
    b->s1_u_enodeb_f_teid.presence = 1;
    b->s1_u_enodeb_f_teid.data = &s1u;
    b->s1_u_enodeb_f_teid.len = s1u_len;
    ABTS_INT_EQUAL(tc, OGS_OK,
            mme_s10_decode_sgw_preparation_response(r, &pdn, &prepared));
    ABTS_INT_EQUAL(tc, 0x12345678, prepared.s11_teid);
    ABTS_INT_EQUAL(tc, 0x11223344, prepared.s1u_teid);
    b->eps_bearer_id.u8 = 5;
    ABTS_INT_EQUAL(tc, OGS_ERROR,
            mme_s10_decode_sgw_preparation_response(r, &pdn, &prepared));
    b->eps_bearer_id.u8 = 7;
    paa.session_type = OGS_PDU_SESSION_TYPE_IPV4;
    paa.addr = pdn.ipv4_address;
    r->pdn_address_allocation.presence = 1;
    r->pdn_address_allocation.data = &paa;
    r->pdn_address_allocation.len = OGS_PAA_IPV4_LEN;
    ABTS_INT_EQUAL(tc, OGS_OK,
            mme_s10_decode_sgw_preparation_response(r, &pdn, &prepared));
    paa.addr ^= htobe32(1);
    ABTS_INT_EQUAL(tc, OGS_ERROR,
            mme_s10_decode_sgw_preparation_response(r, &pdn, &prepared));
    paa.addr = pdn.ipv4_address;
    b->s1_u_enodeb_f_teid.len--;
    ABTS_INT_EQUAL(tc, OGS_ERROR,
            mme_s10_decode_sgw_preparation_response(r, &pdn, &prepared));
    b->s1_u_enodeb_f_teid.len++;
    r->bearer_contexts_created[1].presence = 1;
    ABTS_INT_EQUAL(tc, OGS_ERROR,
            mme_s10_decode_sgw_preparation_response(r, &pdn, &prepared));
    ABTS_INT_EQUAL(tc, 0x12345678, prepared.s11_teid);
    ogs_free(msg);
}

abts_suite *test_mme_s10_build(abts_suite *suite)
{
    suite = ADD_SUITE(suite)
    abts_run_test(suite, s10_forward_relocation_body_test, NULL);
    abts_run_test(suite, s10_sgw_preparation_body_test, NULL);
    abts_run_test(suite, s10_positive_admission_test, NULL);
    abts_run_test(suite, s10_sgw_preparation_response_test, NULL);
    return suite;
}

/*
 * Copyright (C) 2026 by Open5GS contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "mme/mme-s10-context.h"
#include "core/abts.h"

static void s10_eps_security_context_test(abts_case *tc, void *data)
{
    mme_ue_t *source, *target;
    uint8_t encoded[MME_S10_MM_CONTEXT_MAX_LEN] = {0};
    uint8_t tampered[MME_S10_MM_CONTEXT_MAX_LEN] = {0};
    size_t written = 0;
    int i;

    source = ogs_calloc(1, sizeof(*source));
    target = ogs_calloc(1, sizeof(*target));
    ABTS_PTR_NOTNULL(tc, source);
    ABTS_PTR_NOTNULL(tc, target);
    if (!source || !target)
        goto cleanup;

    source->security_context_available = 1;
    source->nas_eps.mme.ksi = 2;
    source->nas_eps.mme.tsc = 0;
    source->selected_int_algorithm = 2;
    source->selected_enc_algorithm = 2;
    source->dl_count = 0x000234;
    source->ul_count.i32 = 0x003456;
    source->ul_count_accepted = true;
    source->nhcc = 6;
    source->ambr.uplink = 15000000;
    source->ambr.downlink = 50000000;
    source->ue_network_capability.length = 2;
    source->ue_network_capability.eea = 0xF0;
    source->ue_network_capability.eia = 0xF0;
    source->ms_network_capability.length = 2;
    for (i = 0; i < OGS_SHA256_DIGEST_SIZE; i++) {
        source->kasme[i] = i + 1;
        source->nh[i] = i ^ 0xA5;
    }

    ABTS_INT_EQUAL(tc, OGS_OK,
            mme_s10_mm_context_encode(
                source, encoded, sizeof(encoded), &written));
    ABTS_TRUE(tc, written >= 80);
    /* MM Context type 107 VALUE starts with Security Mode 4 and NHI=1. */
    ABTS_INT_EQUAL(tc, 0x92, encoded[0]);
    ABTS_INT_EQUAL(tc, 2, encoded[1]); /* UAMBRI, no old context/vectors */
    ABTS_INT_EQUAL(tc, 0x22, encoded[2]); /* 128-EIA2, 128-EEA2 */
    ABTS_INT_EQUAL(tc, 0x00, encoded[3]);
    ABTS_INT_EQUAL(tc, 0x02, encoded[4]);
    ABTS_INT_EQUAL(tc, 0x34, encoded[5]);
    ABTS_INT_EQUAL(tc, source->nh[0], encoded[41]); /* DRXI=0 */
    ABTS_INT_EQUAL(tc, 6, encoded[73]); /* NCC */
    ABTS_INT_EQUAL(tc, 0x3a, encoded[76]); /* 15000 kbps */
    ABTS_INT_EQUAL(tc, 0x98, encoded[77]);
    ABTS_INT_EQUAL(tc, OGS_OK,
            mme_s10_mm_context_decode(target, encoded, written));
    ABTS_INT_EQUAL(tc, source->nas_eps.mme.ksi,
            target->nas_eps.mme.ksi);
    ABTS_INT_EQUAL(tc, source->nhcc, target->nhcc);
    ABTS_INT_EQUAL(tc, source->dl_count, target->dl_count);
    ABTS_INT_EQUAL(tc, source->ul_count.i32, target->ul_count.i32);
    ABTS_INT_EQUAL(tc, 0,
            memcmp(source->kasme, target->kasme, sizeof(source->kasme)));
    ABTS_INT_EQUAL(tc, 0,
            memcmp(source->nh, target->nh, sizeof(source->nh)));
    ABTS_INT_EQUAL(tc, source->ue_network_capability.eea,
            target->ue_network_capability.eea);
    ABTS_INT_EQUAL(tc, 2, target->selected_int_algorithm);
    ABTS_TRUE(tc, target->security_context_available);
    ABTS_INT_EQUAL(tc, source->ambr.uplink, target->ambr.uplink);
    ABTS_INT_EQUAL(tc, source->ambr.downlink, target->ambr.downlink);

    /* DRXI=1 adds exactly two octets following KASME. */
    memcpy(tampered, encoded, 41);
    tampered[0] |= 8;
    tampered[41] = 0x12;
    tampered[42] = 0x34;
    memcpy(tampered + 43, encoded + 41, written - 41);
    ABTS_INT_EQUAL(tc, OGS_OK,
            mme_s10_mm_context_decode(target, tampered, written + 2));
    ABTS_INT_EQUAL(tc, source->nhcc, target->nhcc);
    ABTS_INT_EQUAL(tc, 0, memcmp(source->nh, target->nh, sizeof(source->nh)));

    /* A newly derived next hop must advance NCC and wrap modulo eight. */
    source->nhcc = 7;
    ABTS_INT_EQUAL(tc, OGS_OK, mme_s10_advance_next_hop(source));
    ABTS_INT_EQUAL(tc, 0, source->nhcc);
    ABTS_TRUE(tc, memcmp(source->nh, target->nh, sizeof(source->nh)) != 0);

    /* No partial writes are permitted when input is malformed. */
    ABTS_INT_EQUAL(tc, OGS_ERROR,
            mme_s10_mm_context_decode(target, encoded, written - 1));
    memcpy(tampered, encoded, written);
    tampered[1] = 1; /* old security context is unsupported */
    ABTS_INT_EQUAL(tc, OGS_ERROR,
            mme_s10_mm_context_decode(target, tampered, written));
    memcpy(tampered, encoded, written);
    tampered[0] = 0; /* invalid security context type */
    ABTS_INT_EQUAL(tc, OGS_ERROR,
            mme_s10_mm_context_decode(target, tampered, written));

    source->ul_count.i32 = 0x1000000;
    ABTS_INT_EQUAL(tc, OGS_ERROR,
            mme_s10_mm_context_encode(
                source, encoded, sizeof(encoded), &written));
    source->ul_count.i32 = 0x1234;
    source->nas_eps.mme.ksi = OGS_NAS_KSI_NO_KEY_IS_AVAILABLE;
    ABTS_INT_EQUAL(tc, OGS_ERROR,
            mme_s10_mm_context_encode(
                source, encoded, sizeof(encoded), &written));

cleanup:
    if (source) {
        memset(source->kasme, 0, sizeof(source->kasme));
        ogs_free(source);
    }
    if (target) {
        memset(target->kasme, 0, sizeof(target->kasme));
        ogs_free(target);
    }
}

/* Validate that a real existing home-PGW anchor and allocated PAA
 * survive the grouped Forward Relocation codec unchanged. */
static void s10_ipv4_pdn_context_test(abts_case *tc, void *data)
{
    mme_sess_t *sess;
    mme_bearer_t *bearer;
    ogs_session_t *session;
    mme_s10_pdn_storage_t storage;
    ogs_gtp2_message_t *tx, *rx;
    ogs_pkbuf_t *pkbuf = NULL;
    uint32_t pgw_teid;
    mme_s10_pdn_snapshot_t snapshot = {0}, previous;
    int rc;

    sess = ogs_calloc(1, sizeof(*sess));
    bearer = ogs_calloc(1, sizeof(*bearer));
    session = ogs_calloc(1, sizeof(*session));
    tx = ogs_calloc(1, sizeof(*tx));
    rx = ogs_calloc(1, sizeof(*rx));
    ABTS_PTR_NOTNULL(tc, sess);
    ABTS_PTR_NOTNULL(tc, bearer);
    ABTS_PTR_NOTNULL(tc, session);
    ABTS_PTR_NOTNULL(tc, tx);
    ABTS_PTR_NOTNULL(tc, rx);
    if (!sess || !bearer || !session || !tx || !rx)
        goto cleanup;

    ogs_list_init(&sess->bearer_list);
    ogs_list_add(&sess->bearer_list, bearer);
    sess->session = session;
    session->name = "internet";
    session->qos.index = 9;
    session->qos.arp.priority_level = 8;
    session->ambr.uplink = 15000000;
    session->ambr.downlink = 50000000;
    sess->paa.session_type = OGS_PDU_SESSION_TYPE_IPV4;
    sess->paa.addr = htobe32(0x0a141e28);
    sess->pgw_s5c_ip.ipv4 = 1;
    sess->pgw_s5c_ip.addr = htobe32(0xc000020a);
    sess->pgw_s5c_teid = 0x11223344;
    bearer->ebi = 5;
    bearer->pgw_s5u_ip.ipv4 = 1;
    bearer->pgw_s5u_ip.addr = htobe32(0xc000020b);
    bearer->pgw_s5u_teid = 0x55667788;

    tx->h.type = OGS_GTP2_FORWARD_RELOCATION_REQUEST_TYPE;
    ABTS_INT_EQUAL(tc, OGS_OK,
        mme_s10_build_ipv4_pdn(sess,
            &tx->forward_relocation_request.mme_sgsn_amf_ue_eps_pdn_connections[0],
            &storage));
    ABTS_INT_EQUAL(tc, OGS_OK,
        mme_s10_validate_ipv4_pdn(
            &tx->forward_relocation_request.mme_sgsn_amf_ue_eps_pdn_connections[0]));
    pkbuf = ogs_gtp2_build_msg(tx);
    ABTS_PTR_NOTNULL(tc, pkbuf);
    if (!pkbuf)
        goto cleanup;

    rc = ogs_tlv_parse_msg(&rx->forward_relocation_request,
            &ogs_gtp2_tlv_desc_forward_relocation_request,
            pkbuf, OGS_TLV_MODE_T1_L2_I1);
    ABTS_INT_EQUAL(tc, OGS_OK, rc);
    if (rc == OGS_OK) {
        ogs_gtp2_tlv_pdn_connection_t *got =
            &rx->forward_relocation_request.mme_sgsn_amf_ue_eps_pdn_connections[0];
        ogs_gtp2_tlv_f_teid_t *pgw =
            &got->pgw_s5_s8_ip_address_for_control_plane_or_pmip;

        ABTS_INT_EQUAL(tc, 1, got->presence);
        ABTS_INT_EQUAL(tc, OGS_OK,
            mme_s10_validate_ipv4_pdn(got));
        ABTS_INT_EQUAL(tc, 0, memcmp(got->ipv4_address.data,
                    &sess->paa.addr, sizeof(sess->paa.addr)));
        ABTS_INT_EQUAL(tc, 5, got->linked_eps_bearer_id.u8);
        ABTS_INT_EQUAL(tc, 5, got->bearer_contexts[0].eps_bearer_id.u8);
        memcpy(&pgw_teid, (uint8_t *)pgw->data + 1, sizeof(pgw_teid));
        ABTS_INT_EQUAL(tc, sess->pgw_s5c_teid, be32toh(pgw_teid));
        ABTS_INT_EQUAL(tc, OGS_OK,
                mme_s10_decode_ipv4_pdn(got, &snapshot));
        ABTS_INT_EQUAL(tc, 0, strcmp("internet", snapshot.apn));
        ABTS_INT_EQUAL(tc, sess->paa.addr, snapshot.ipv4_address);
        ABTS_INT_EQUAL(tc, 5, snapshot.ebi);
        ABTS_INT_EQUAL(tc, sess->pgw_s5c_teid, snapshot.pgw_control_teid);
        ABTS_INT_EQUAL(tc, sess->pgw_s5c_ip.addr, snapshot.pgw_control_ip.addr);
        ABTS_INT_EQUAL(tc, bearer->pgw_s5u_teid, snapshot.pgw_user_teid);
        ABTS_INT_EQUAL(tc, bearer->pgw_s5u_ip.addr, snapshot.pgw_user_ip.addr);
        ABTS_INT_EQUAL(tc, 9, snapshot.qos.qci);
        ABTS_TRUE(tc, snapshot.ambr_present);
        ABTS_TRUE(tc, snapshot.ambr_uplink == 15000000);
        ABTS_TRUE(tc, snapshot.ambr_downlink == 50000000);

        /* Corrupt decoded IEs, preserving snapshot on every failure. */
        memcpy(&previous, &snapshot, sizeof(previous));
        pgw->len--;
        ABTS_INT_EQUAL(tc, OGS_ERROR,
                mme_s10_decode_ipv4_pdn(got, &snapshot));
        pgw->len++;
        got->bearer_contexts[0].bearer_level_qos.len--;
        ABTS_INT_EQUAL(tc, OGS_ERROR,
                mme_s10_decode_ipv4_pdn(got, &snapshot));
        got->bearer_contexts[0].bearer_level_qos.len++;
        got->ipv6_address.presence = 1;
        ABTS_INT_EQUAL(tc, OGS_ERROR,
                mme_s10_decode_ipv4_pdn(got, &snapshot));
        got->ipv6_address.presence = 0;
        got->aggregate_maximum_bit_rate.len--;
        ABTS_INT_EQUAL(tc, OGS_ERROR,
                mme_s10_decode_ipv4_pdn(got, &snapshot));
        got->aggregate_maximum_bit_rate.len++;
        got->apn.len--;
        ABTS_INT_EQUAL(tc, OGS_ERROR,
                mme_s10_decode_ipv4_pdn(got, &snapshot));
        got->apn.len++;
        ABTS_INT_EQUAL(tc, 0, memcmp(&previous, &snapshot, sizeof(snapshot)));

        /* Snapshot must survive release of the receive packet. */
        ogs_pkbuf_free(pkbuf);
        pkbuf = NULL;
        ABTS_INT_EQUAL(tc, 0, strcmp("internet", snapshot.apn));
        ABTS_INT_EQUAL(tc, 0x11223344, snapshot.pgw_control_teid);
        ABTS_INT_EQUAL(tc, 0x55667788, snapshot.pgw_user_teid);
    }

    /* The MVP must reject a second dedicated EPS bearer rather than
     * silently dropping it while claiming seamless session continuity. */
    tx->forward_relocation_request.mme_sgsn_amf_ue_eps_pdn_connections[0].
        bearer_contexts[1].presence = 1;
    ABTS_INT_EQUAL(tc, OGS_ERROR,
        mme_s10_validate_ipv4_pdn(
            &tx->forward_relocation_request.mme_sgsn_amf_ue_eps_pdn_connections[0]));
    ogs_list_remove(&sess->bearer_list, bearer);
    ogs_list_add(&sess->bearer_list, bearer);
    bearer->ebi = 0;
    ABTS_INT_EQUAL(tc, OGS_ERROR,
        mme_s10_build_ipv4_pdn(sess,
            &tx->forward_relocation_request.mme_sgsn_amf_ue_eps_pdn_connections[0],
            &storage));

cleanup:
    if (pkbuf)
        ogs_pkbuf_free(pkbuf);
    if (sess && bearer)
        ogs_list_remove(&sess->bearer_list, bearer);
    if (sess) ogs_free(sess);
    if (bearer) ogs_free(bearer);
    if (session) ogs_free(session);
    if (tx) ogs_free(tx);
    if (rx) ogs_free(rx);
}

static void s10_imsi_validation_test(abts_case *tc, void *data)
{
    uint8_t imsi[] = {0x99, 0x79, 0x10, 0x00, 0x00, 0x00, 0x00, 0xf1};
    char digits[OGS_MAX_IMSI_BCD_LEN + 1] = {0};
    ABTS_INT_EQUAL(tc, OGS_OK, mme_s10_decode_imsi(imsi, sizeof(imsi), digits));
    ABTS_INT_EQUAL(tc, 0, strcmp("999701000000001", digits));
    imsi[7] = 0x11; /* Sixteen digits are not an IMSI */
    ABTS_INT_EQUAL(tc, OGS_ERROR, mme_s10_decode_imsi(imsi, sizeof(imsi), digits));
    imsi[7] = 0xf1;
    imsi[1] = 0xf9; /* Padding before the last octet */
    ABTS_INT_EQUAL(tc, OGS_ERROR, mme_s10_decode_imsi(imsi, sizeof(imsi), digits));
    ABTS_INT_EQUAL(tc, 0, strcmp("999701000000001", digits));
}

static void s10_peer_authorization_test(abts_case *tc, void *data)
{
    mme_s10_peer_t peer = {0};
    ABTS_TRUE(tc, !mme_s10_peer_authorizes(&peer, "001010000000001", "internet"));
    peer.num_authorized_imsi = 2;
    ogs_cpystrn(peer.authorized_imsi[0], "001010000000001",
            sizeof(peer.authorized_imsi[0]));
    ogs_cpystrn(peer.authorized_imsi[1], "001020000000002",
            sizeof(peer.authorized_imsi[1]));
    ogs_cpystrn(peer.authorized_apn, "internet", sizeof(peer.authorized_apn));
    ABTS_TRUE(tc, mme_s10_peer_authorizes(&peer, "001010000000001", "internet"));
    ABTS_TRUE(tc, mme_s10_peer_authorizes(&peer, "001020000000002", "INTERNET"));
    ABTS_TRUE(tc, !mme_s10_peer_authorizes(&peer, "001010000000003", "internet"));
    ABTS_TRUE(tc, !mme_s10_peer_authorizes(&peer, "001010000000001", "ims"));
    ABTS_TRUE(tc, !mme_s10_peer_authorizes(&peer, "00101000000000", "internet"));
}

static void s10_eplmn_policy_test(abts_case *tc, void *data)
{
    ogs_list_t peers;
    mme_s10_peer_t a = {0}, b = {0};
    ogs_plmn_id_t serving, target, out[OGS_NAS_MAX_PLMN];
    const char *imsi = "001010000000001";
    ogs_list_init(&peers);
    ogs_plmn_id_build(&serving, 1, 1, 2);
    ogs_plmn_id_build(&target, 1, 2, 2);
    a.experimental_handover = true;
    a.equivalent_plmn = true;
    a.num_of_tai = 3;
    a.tai[0].plmn_id = serving;
    a.tai[1].plmn_id = target;
    a.tai[2].plmn_id = target;
    a.tai[2].tac = 3;
    a.num_authorized_imsi = 1;
    ogs_cpystrn(a.authorized_imsi[0], imsi, sizeof(a.authorized_imsi[0]));
    ogs_cpystrn(a.authorized_apn, "internet", sizeof(a.authorized_apn));
    b.experimental_handover = true;
    b.num_of_tai = 1;
    ogs_plmn_id_build(&b.tai[0].plmn_id, 1, 3, 2);
    b.num_authorized_imsi = 1;
    ogs_cpystrn(b.authorized_imsi[0], imsi, sizeof(b.authorized_imsi[0]));
    ogs_cpystrn(b.authorized_apn, "internet", sizeof(b.authorized_apn));
    ogs_list_add(&peers, &a);
    ogs_list_add(&peers, &b);
    ABTS_INT_EQUAL(tc, 1, mme_s10_collect_eplmns(&peers,
                &serving, imsi, "internet", out));
    ABTS_INT_EQUAL(tc, 0, memcmp(&target, &out[0], OGS_PLMN_ID_LEN));
    ABTS_INT_EQUAL(tc, 0, mme_s10_collect_eplmns(&peers,
                &serving, imsi, "ims", out));
    ABTS_INT_EQUAL(tc, 0, mme_s10_collect_eplmns(&peers,
                &serving, "001010000000002", "internet", out));
    a.prepare_only = true;
    ABTS_INT_EQUAL(tc, 0, mme_s10_collect_eplmns(&peers,
                &serving, imsi, "internet", out));
    a.prepare_only = false;
    b.equivalent_plmn = true;
    ABTS_INT_EQUAL(tc, 2, mme_s10_collect_eplmns(&peers,
                &serving, imsi, "internet", out));
}

abts_suite *test_mme_s10_context(abts_suite *suite)
{
    suite = ADD_SUITE(suite)
    abts_run_test(suite, s10_eps_security_context_test, NULL);
    abts_run_test(suite, s10_ipv4_pdn_context_test, NULL);
    abts_run_test(suite, s10_imsi_validation_test, NULL);
    abts_run_test(suite, s10_peer_authorization_test, NULL);
    abts_run_test(suite, s10_eplmn_policy_test, NULL);
    return suite;
}

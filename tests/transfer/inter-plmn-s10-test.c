/* SPDX-License-Identifier: AGPL-3.0-or-later
 * Native S10 integration driver. Real EPC daemons are supervised externally.
 * UE and eNB signalling reuse the Open5GS test framework; no RF or external
 * network service is required. Adapted from tests/handover/epc-s1-test.c.
 */
#include "test-app.h"
#include <poll.h>

static void phase(const char *name)
{
    printf("S10-HARNESS: %s\n", name);
    fflush(stdout);
}

static ogs_pkbuf_t *read_s1(ogs_socknode_t *node)
{
    struct pollfd p = { .fd = node->sock->fd, .events = POLLIN };
    ogs_pkbuf_t *packet;
    ogs_assert(poll(&p, 1, 15000) > 0 && (p.revents & POLLIN));
    packet = testsctp_read(node, 0);
    ogs_assert(packet && packet->len);
    return packet;
}

static void send_s1(ogs_socknode_t *node, ogs_pkbuf_t *packet)
{
    ogs_assert(packet);
    ogs_assert(testenb_s1ap_send(node, packet) == OGS_OK);
}

/* Assert outcome as well as procedure code: a failure must never count
 * as a successful Handover Command. Retain the native NAS decoder. */
static void expect_s1(ogs_socknode_t *node, test_ue_t *ue,
        int outcome, long procedure)
{
    ogs_pkbuf_t *packet = read_s1(node);
    ogs_s1ap_message_t msg;
    long code = -1;
    ogs_assert(ogs_s1ap_decode(&msg, packet) == OGS_OK);
    if (msg.present == S1AP_S1AP_PDU_PR_initiatingMessage)
        code = msg.choice.initiatingMessage->procedureCode;
    else if (msg.present == S1AP_S1AP_PDU_PR_successfulOutcome)
        code = msg.choice.successfulOutcome->procedureCode;
    else if (msg.present == S1AP_S1AP_PDU_PR_unsuccessfulOutcome)
        code = msg.choice.unsuccessfulOutcome->procedureCode;
    if (msg.present != outcome || code != procedure)
        ogs_error("Expected S1AP outcome=%d procedure=%ld, received %d/%ld",
                outcome, procedure, msg.present, code);
    ogs_assert(msg.present == outcome && code == procedure);
    ogs_s1ap_free(&msg);
    tests1ap_recv(ue, packet);
}

static void set_location(test_ue_t *ue, const ogs_eps_tai_t *tai,
        uint32_t enb)
{
    ue->e_tai = *tai;
    ue->e_cgi.plmn_id = tai->plmn_id;
    ue->e_cgi.cell_id = (enb << 8) | 1;
}

/* Existing same-MME simulator only reads the target MME ID. Here the
 * Handover Request must supply the actual new SGW S1-U endpoint. */
static void read_target_request(ogs_socknode_t *node, test_ue_t *ue,
        test_bearer_t *bearer, uint32_t expected_sgw)
{
    ogs_pkbuf_t *packet = read_s1(node);
    ogs_s1ap_message_t msg;
    S1AP_HandoverRequest_t *req;
    int i, seen = 0;
    ogs_assert(ogs_s1ap_decode(&msg, packet) == OGS_OK);
    ogs_assert(msg.present == S1AP_S1AP_PDU_PR_initiatingMessage);
    ogs_assert(msg.choice.initiatingMessage->procedureCode ==
            S1AP_ProcedureCode_id_HandoverResourceAllocation);
    req = msg.choice.initiatingMessage->value.choice.HandoverRequest;
    ogs_assert(req);
    for (i = 0; i < OGS_ASN_LIST_COUNT(req->protocolIEs); i++) {
        S1AP_HandoverRequestIEs_t *ie = OGS_ASN_LIST_GET(req->protocolIEs, i);
        if (ie->id == S1AP_ProtocolIE_ID_id_E_RABToBeSetupListHOReq) {
            S1AP_E_RABToBeSetupListHOReq_t *list =
                ie->value.choice.E_RABToBeSetupListHOReq;
            S1AP_E_RABToBeSetupItemHOReqIEs_t *item;
            S1AP_E_RABToBeSetupItemHOReq_t *erab;
            ogs_assert(list && OGS_ASN_LIST_COUNT(list) == 1);
            item = OGS_ASN_LIST_GET(list, 0);
            erab = item->value.choice.E_RABToBeSetupItemHOReq;
            ogs_assert(erab && erab->e_RAB_ID == bearer->ebi);
            ogs_assert(erab->gTP_TEID.size == 4);
            memcpy(&bearer->sgw_s1u_teid, erab->gTP_TEID.buf, 4);
            bearer->sgw_s1u_teid = be32toh(bearer->sgw_s1u_teid);
            ogs_assert(bearer->sgw_s1u_teid);
            ogs_assert(ogs_asn_BIT_STRING_to_ip(&erab->transportLayerAddress,
                        &bearer->sgw_s1u_ip) == OGS_OK);
            ogs_assert(bearer->sgw_s1u_ip.ipv4 &&
                    bearer->sgw_s1u_ip.addr == expected_sgw);
            seen++;
        }
    }
    ogs_assert(seen == 1);
    ogs_s1ap_free(&msg);
    tests1ap_recv(ue, packet);
}

/* Test a real ICMP echo through the home UPF's local TUN address.
 * Ignore End Markers, require a G-PDU with expected UE IP and RAN TEID. */
static void ping_path(ogs_socknode_t *node, test_bearer_t *bearer,
        uint32_t paa)
{
    int attempt;
    for (attempt = 0; attempt < 12; attempt++) {
        struct pollfd p = { .fd = node->sock->fd, .events = POLLIN };
        ogs_assert(test_gtpu_send_ping(node, bearer, "10.45.0.1") == OGS_OK);
        if (poll(&p, 1, 750) > 0 && (p.revents & POLLIN)) {
            ogs_pkbuf_t *packet = test_gtpu_read(node);
            const uint8_t *d = packet->data;
            uint32_t teid = 0, dest = 0;
            size_t offset = 8;
            bool matched = false;
            if (packet->len >= 8 && d[1] == OGS_GTPU_MSGTYPE_GPDU) {
                memcpy(&teid, d + 4, 4);
                if (d[0] & 7) offset += 4;
                /* EPS G-PDU in this profile has no extension chain. */
                if (!(d[0] & 4) && packet->len >= offset + 28 &&
                        (d[offset] >> 4) == 4 &&
                        (d[offset] & 15) == 5 && d[offset + 9] == 1) {
                    memcpy(&dest, d + offset + 16, 4);
                    matched = be32toh(teid) == bearer->enb_s1u_teid &&
                        dest == paa && d[offset + 20] == 0;
                }
            }
            ogs_pkbuf_free(packet);
            if (matched) return;
        }
    }
    ogs_fatal("No matching ICMP echo reply on expected S1-U leg");
    ogs_assert_if_reached();
}

static void handover(test_ue_t *ue, test_bearer_t *bearer,
        ogs_socknode_t *from, ogs_socknode_t *to, ogs_socknode_t *gtpu_to,
        const ogs_eps_tai_t *target, uint32_t target_enb,
        ogs_sockaddr_t *target_addr, uint32_t target_sgw,
        bool prepare_only, bool reject_target, uint32_t paa)
{
    ogs_eps_tai_t old_tai = ue->e_tai;
    ogs_ip_t old_sgw_ip = bearer->sgw_s1u_ip;
    uint32_t old_sgw_teid = bearer->sgw_s1u_teid;
    uint32_t old_enb_teid = bearer->enb_s1u_teid;
    ogs_sockaddr_t *old_addr = bearer->enb_s1u_addr;
    uint32_t source_mme = ue->mme_ue_s1ap_id;
    uint32_t source_enb = ue->enb_ue_s1ap_id;
    uint32_t target_mme, target_id;
    uint8_t kasme[OGS_SHA256_DIGEST_SIZE];
    uint8_t ebi = bearer->ebi;
    ogs_pkbuf_t *packet;

    memcpy(kasme, ue->kasme, sizeof(kasme));
    ue->e_tai = *target; /* Handover Required builder uses target TAI */
    packet = test_s1ap_build_handover_required(ue, S1AP_HandoverType_intralte,
            S1AP_ENB_ID_PR_macroENB_ID, target_enb,
            S1AP_Cause_PR_radioNetwork, S1AP_CauseRadioNetwork_time_critical_handover);
    ue->e_tai = old_tai;
    send_s1(from, packet);
    phase("await target Handover Request");
    read_target_request(to, ue, bearer, target_sgw);
    target_mme = ue->mme_ue_s1ap_id;
    if (reject_target) {
        send_s1(to, test_s1ap_build_handover_failure(ue,
                    S1AP_Cause_PR_radioNetwork,
                    S1AP_CauseRadioNetwork_ho_failure_in_target_EPC_eNB_or_target_system));
        ue->mme_ue_s1ap_id = source_mme;
        ue->enb_ue_s1ap_id = source_enb;
        expect_s1(from, ue, S1AP_S1AP_PDU_PR_unsuccessfulOutcome,
                S1AP_ProcedureCode_id_HandoverPreparation);
        bearer->sgw_s1u_ip = old_sgw_ip;
        bearer->sgw_s1u_teid = old_sgw_teid;
        phase("target eNB rejected admission; source preserved");
        return;
    }
    bearer->enb_s1u_addr = target_addr;
    bearer->enb_s1u_addr6 = NULL;
    bearer->enb_s1u_teid = old_enb_teid + 1;
    send_s1(to, test_s1ap_build_handover_request_ack_no_forwarding(ue));
    target_id = ue->enb_ue_s1ap_id;
    ue->mme_ue_s1ap_id = source_mme;
    ue->enb_ue_s1ap_id = source_enb;
    if (prepare_only) {
        expect_s1(from, ue, S1AP_S1AP_PDU_PR_unsuccessfulOutcome,
                S1AP_ProcedureCode_id_HandoverPreparation);
        ue->mme_ue_s1ap_id = target_mme;
        ue->enb_ue_s1ap_id = target_id;
        expect_s1(to, ue, S1AP_S1AP_PDU_PR_initiatingMessage,
                S1AP_ProcedureCode_id_UEContextRelease);
        send_s1(to, test_s1ap_build_ue_context_release_complete(ue));
        ue->mme_ue_s1ap_id = source_mme;
        ue->enb_ue_s1ap_id = source_enb;
        bearer->sgw_s1u_ip = old_sgw_ip;
        bearer->sgw_s1u_teid = old_sgw_teid;
        bearer->enb_s1u_teid = old_enb_teid;
        bearer->enb_s1u_addr = old_addr;
        phase("preparation rejected and target RAN released");
        return;
    }
    expect_s1(from, ue, S1AP_S1AP_PDU_PR_successfulOutcome,
            S1AP_ProcedureCode_id_HandoverPreparation);
    send_s1(from, test_s1ap_build_enb_status_transfer(ue));
    ue->mme_ue_s1ap_id = target_mme;
    ue->enb_ue_s1ap_id = target_id;
    expect_s1(to, ue, S1AP_S1AP_PDU_PR_initiatingMessage,
            S1AP_ProcedureCode_id_MMEStatusTransfer);
    set_location(ue, target, target_enb);
    send_s1(to, test_s1ap_build_handover_notify(ue));
    phase("radio execution; await target GTP-U path");
    ping_path(gtpu_to, bearer, paa);

    memset(&ue->tau_request_param, 0, sizeof(ue->tau_request_param));
    ue->tau_request_param.ue_network_capability = 1;
    ue->tau_request_param.eps_bearer_context_status = (1U << ebi);
    packet = testemm_build_tau_request(ue, true,
            OGS_NAS_EPS_UPDATE_TYPE_TA_UPDATING, true, true);
    send_s1(to, test_s1ap_build_uplink_nas_transport(ue, packet));
    ue->emm_message_type = 0;
    expect_s1(to, ue, S1AP_S1AP_PDU_PR_initiatingMessage,
            S1AP_ProcedureCode_id_downlinkNASTransport);
    ogs_assert(ue->emm_message_type == OGS_NAS_EPS_TRACKING_AREA_UPDATE_ACCEPT);
    send_s1(to, test_s1ap_build_uplink_nas_transport(ue,
                testemm_build_tau_complete(ue)));
    ue->mme_ue_s1ap_id = source_mme;
    ue->enb_ue_s1ap_id = source_enb;
    expect_s1(from, ue, S1AP_S1AP_PDU_PR_initiatingMessage,
            S1AP_ProcedureCode_id_UEContextRelease);
    send_s1(from, test_s1ap_build_ue_context_release_complete(ue));
    ue->mme_ue_s1ap_id = target_mme;
    ue->enb_ue_s1ap_id = target_id;
    ogs_assert(bearer->ebi == ebi && bearer->sess->ue_ip.addr == paa);
    ogs_assert(!memcmp(kasme, ue->kasme, sizeof(kasme)));
    ogs_assert(TEST_SECURITY_CONTEXT_IS_VALID(ue));
    ping_path(gtpu_to, bearer, paa);
    phase("TAU and source retirement complete");
}

static void run_s10(abts_case *tc, void *data)
{
    int rv;
    ogs_socknode_t *a, *b, *gtpu1, *gtpu2;
    ogs_pkbuf_t *emmbuf, *esmbuf, *sendbuf;
    test_ue_t *test_ue;
    test_sess_t *sess;
    test_bearer_t *bearer;
    bson_t *doc;
    uint32_t paa;
    ogs_eps_tai_t tai_a = {0}, tai_b = {0};
    ogs_nas_5gs_mobile_identity_suci_t mobile_identity_suci = {0};
    bool prepare_only = getenv("S10_PREPARE_ONLY") &&
        !strcmp(getenv("S10_PREPARE_ONLY"), "1");
    bool reject_target = getenv("S10_REJECT_TARGET") &&
        !strcmp(getenv("S10_REJECT_TARGET"), "1");

    ogs_plmn_id_build(&tai_a.plmn_id, 999, 70, 2);
    tai_a.tac = 1;
    ogs_plmn_id_build(&tai_b.plmn_id, 999, 71, 2);
    tai_b.tac = 2;
    test_self()->e_tai = tai_a;
    mobile_identity_suci.h.supi_format = OGS_NAS_5GS_SUPI_FORMAT_IMSI;
    mobile_identity_suci.h.type = OGS_NAS_5GS_MOBILE_IDENTITY_SUCI;
    mobile_identity_suci.routing_indicator2 = 0xf;
    mobile_identity_suci.routing_indicator3 = 0xf;
    mobile_identity_suci.routing_indicator4 = 0xf;
    mobile_identity_suci.protection_scheme_id = OGS_PROTECTION_SCHEME_NULL;
    /* MSIN 3746000006 encoded as low-nibble-first TBCD. */
    test_ue = test_ue_add_by_suci(&mobile_identity_suci, "7364000060");
    ogs_assert(test_ue && !strcmp(test_ue->imsi, "999703746000006"));
    set_location(test_ue, &tai_a, 0x1f2);
    test_ue->nas.ksi = OGS_NAS_KSI_NO_KEY_IS_AVAILABLE;
    test_ue->nas.value = OGS_NAS_ATTACH_TYPE_EPS_ATTACH;
    test_ue->k_string = "465b5ce8b199b49faa5f0a2ee238a6bc";
    test_ue->opc_string = "e8ed289deba952e4283b54e88e6183ca";
    sess = test_sess_add_by_apn(test_ue, "internet", OGS_GTP2_RAT_TYPE_EUTRAN);
    ogs_assert(sess);
    a = testsctp_client("127.0.0.2", OGS_S1AP_SCTP_PORT);
    b = testsctp_client("127.0.2.2", OGS_S1AP_SCTP_PORT);
    ogs_assert(a && b);
    gtpu1 = test_gtpu_server(1, AF_INET);
    gtpu2 = test_gtpu_server(2, AF_INET);
    ogs_assert(gtpu1 && gtpu2);
    send_s1(a, test_s1ap_build_s1_setup_request(S1AP_ENB_ID_PR_macroENB_ID, 0x1f2));
    expect_s1(a, NULL, S1AP_S1AP_PDU_PR_successfulOutcome, S1AP_ProcedureCode_id_S1Setup);
    test_self()->e_tai = tai_b;
    send_s1(b, test_s1ap_build_s1_setup_request(S1AP_ENB_ID_PR_macroENB_ID, 0x43));
    expect_s1(b, NULL, S1AP_S1AP_PDU_PR_successfulOutcome, S1AP_ProcedureCode_id_S1Setup);
    test_self()->e_tai = tai_a;
    doc = test_db_new_simple(test_ue);
    ogs_assert(doc && test_db_insert_ue(test_ue, doc) == OGS_OK);
    phase("two distinct eNBs admitted; attach on A");
    /* Send Attach Request */
    memset(&sess->pdn_connectivity_param,
            0, sizeof(sess->pdn_connectivity_param));
    sess->pdn_connectivity_param.eit = 1;
    sess->pdn_connectivity_param.pco = 1;
    sess->pdn_connectivity_param.request_type =
        OGS_NAS_EPS_REQUEST_TYPE_INITIAL;
    esmbuf = testesm_build_pdn_connectivity_request(
            sess, false, OGS_NAS_EPS_PDN_TYPE_IPV4);
    ogs_assert(esmbuf);

    memset(&test_ue->attach_request_param,
            0, sizeof(test_ue->attach_request_param));
    test_ue->attach_request_param.guti = 1;
    test_ue->attach_request_param.last_visited_registered_tai = 1;
    test_ue->attach_request_param.drx_parameter = 1;
    test_ue->attach_request_param.tmsi_status = 1;
    test_ue->attach_request_param.mobile_station_classmark_2 = 1;
    test_ue->attach_request_param.additional_update_type = 1;
    test_ue->attach_request_param.ue_usage_setting = 1;
    test_ue->attach_request_param.old_guti_type = 1;
    emmbuf = testemm_build_attach_request(test_ue, esmbuf, true, false);
    ogs_assert(emmbuf);

    memset(&test_ue->initial_ue_param, 0, sizeof(test_ue->initial_ue_param));
    test_ue->initial_ue_param.gummei_id = 1;
    test_ue->initial_ue_param.gummei.mme_gid = 2;
    test_ue->initial_ue_param.gummei.mme_code = 1;
    sendbuf = test_s1ap_build_initial_ue_message(
            test_ue, emmbuf, S1AP_RRC_Establishment_Cause_mo_Signalling, false);
    ogs_assert(sendbuf);
    rv = testenb_s1ap_send(a, sendbuf);
    ogs_assert(rv == OGS_OK);

    /* Receive Identity Request */
    test_ue->emm_message_type = 0;
    expect_s1(a, test_ue, S1AP_S1AP_PDU_PR_initiatingMessage,
            S1AP_ProcedureCode_id_downlinkNASTransport);
    ogs_assert(test_ue->emm_message_type == OGS_NAS_EPS_IDENTITY_REQUEST);

    /* Send Identity response */
    emmbuf = testemm_build_identity_response(test_ue);
    ogs_assert(emmbuf);
    sendbuf = test_s1ap_build_uplink_nas_transport(test_ue, emmbuf);
    ogs_assert(sendbuf);
    rv = testenb_s1ap_send(a, sendbuf);
    ogs_assert(rv == OGS_OK);

    /* Receive Authentication Request */
    test_ue->emm_message_type = 0;
    expect_s1(a, test_ue, S1AP_S1AP_PDU_PR_initiatingMessage,
            S1AP_ProcedureCode_id_downlinkNASTransport);
    ogs_assert(test_ue->emm_message_type == OGS_NAS_EPS_AUTHENTICATION_REQUEST);

    /* Send Authentication response */
    emmbuf = testemm_build_authentication_response(test_ue);
    ogs_assert(emmbuf);
    sendbuf = test_s1ap_build_uplink_nas_transport(test_ue, emmbuf);
    ogs_assert(sendbuf);
    rv = testenb_s1ap_send(a, sendbuf);
    ogs_assert(rv == OGS_OK);

    /* Receive Security mode Command */
    test_ue->emm_message_type = 0;
    expect_s1(a, test_ue, S1AP_S1AP_PDU_PR_initiatingMessage,
            S1AP_ProcedureCode_id_downlinkNASTransport);
    ogs_assert(test_ue->emm_message_type == OGS_NAS_EPS_SECURITY_MODE_COMMAND);

    /* Send Security mode complete */
    test_ue->mobile_identity_imeisv_presence = true;
    emmbuf = testemm_build_security_mode_complete(test_ue);
    ogs_assert(emmbuf);
    sendbuf = test_s1ap_build_uplink_nas_transport(test_ue, emmbuf);
    ogs_assert(sendbuf);
    rv = testenb_s1ap_send(a, sendbuf);
    ogs_assert(rv == OGS_OK);

    /* Receive ESM Information Request */
    test_ue->esm_message_type = 0;
    expect_s1(a, test_ue, S1AP_S1AP_PDU_PR_initiatingMessage,
            S1AP_ProcedureCode_id_downlinkNASTransport);
    ogs_assert(test_ue->esm_message_type == OGS_NAS_EPS_ESM_INFORMATION_REQUEST);

    /* Send ESM Information Response */
    esmbuf = testesm_build_esm_information_response(sess);
    ogs_assert(esmbuf);
    sendbuf = test_s1ap_build_uplink_nas_transport(test_ue, esmbuf);
    ogs_assert(sendbuf);
    rv = testenb_s1ap_send(a, sendbuf);
    ogs_assert(rv == OGS_OK);

    /* Receive Initial Context Setup Request +
     * Attach Accept +
     * Activate Default Bearer Context Request */
    expect_s1(a, test_ue, S1AP_S1AP_PDU_PR_initiatingMessage,
            S1AP_ProcedureCode_id_InitialContextSetup);
    ogs_assert(test_ue->emm_message_type == OGS_NAS_EPS_ATTACH_ACCEPT);

    /* Send UE Capability Info Indication */
    sendbuf = tests1ap_build_ue_radio_capability_info_indication(test_ue);
    ogs_assert(sendbuf);
    rv = testenb_s1ap_send(a, sendbuf);
    ogs_assert(rv == OGS_OK);

    /* Send Initial Context Setup Response */
    sendbuf = test_s1ap_build_initial_context_setup_response(test_ue);
    ogs_assert(sendbuf);
    rv = testenb_s1ap_send(a, sendbuf);
    ogs_assert(rv == OGS_OK);

    /* Send Attach Complete + Activate default EPS bearer cotext accept */
    test_ue->nr_cgi.cell_id = 0x1234502;
    bearer = test_bearer_find_by_ue_ebi(test_ue, 5);
    ogs_assert(bearer);
    esmbuf = testesm_build_activate_default_eps_bearer_context_accept(
            bearer, false);
    ogs_assert(esmbuf);
    emmbuf = testemm_build_attach_complete(test_ue, esmbuf);
    ogs_assert(emmbuf);
    sendbuf = test_s1ap_build_uplink_nas_transport(test_ue, emmbuf);
    ogs_assert(sendbuf);
    rv = testenb_s1ap_send(a, sendbuf);
    ogs_assert(rv == OGS_OK);

    /* Receive EMM information */
    test_ue->emm_message_type = 0;
    expect_s1(a, test_ue, S1AP_S1AP_PDU_PR_initiatingMessage,
            S1AP_ProcedureCode_id_downlinkNASTransport);
    ogs_assert(test_ue->emm_message_type == OGS_NAS_EPS_EMM_INFORMATION);
    ogs_assert(ogs_list_count(&sess->bearer_list) == 1);
    bearer = test_bearer_find_by_ue_ebi(test_ue, 5);
    ogs_assert(bearer && sess->ue_ip.ipv4 && !sess->ue_ip.ipv6);
    paa = sess->ue_ip.addr;
    ogs_assert(paa);
    ping_path(gtpu1, bearer, paa);
    phase("initial home PDN traffic verified");
    handover(test_ue, bearer, a, b, gtpu2, &tai_b, 0x43,
            test_self()->gnb2_addr, inet_addr("127.0.2.6"), prepare_only, reject_target, paa);
    if (prepare_only || reject_target) {
        ping_path(gtpu1, bearer, paa);
    } else {
        /* Source release complete is asynchronous. Let the retired MME
         * process it before requesting the reverse relocation. */
        ogs_msleep(300);
        handover(test_ue, bearer, b, a, gtpu1, &tai_a, 0x1f2,
                test_self()->gnb1_addr, inet_addr("127.0.0.6"), false, false, paa);
    }
    ABTS_INT_EQUAL(tc, OGS_OK, test_db_remove_ue(test_ue));
    test_gtpu_close(gtpu2);
    test_gtpu_close(gtpu1);
    testenb_s1ap_close(b);
    testenb_s1ap_close(a);
    test_ue_remove(test_ue);
    phase(reject_target ? "REJECTION PASS" :
            prepare_only ? "PREPARATION PASS" : "BIDIRECTIONAL PASS");
}

static void initialize(const char *const argv[])
{
    ogs_assert(ogs_app_initialize(NULL, NULL, argv) == OGS_OK);
    test_epc_init();
}

static void terminate(void)
{
    test_epc_final();
    ogs_app_terminate();
}

int main(int argc, const char *const argv[])
{
    abts_suite *suite = NULL;
    atexit(terminate);
    test_app_run(argc, argv, "sample.yaml", initialize);
    suite = ADD_SUITE(suite);
    abts_run_test(suite, run_s10, NULL);
    return abts_report(suite);
}

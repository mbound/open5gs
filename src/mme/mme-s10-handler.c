/*
 * Copyright (C) 2026 by Open5GS contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "mme-s10-handler.h"
#include "mme-s10-source.h"
#include "s1ap-build.h"
#include "s1ap-path.h"
#include "mme-s11-build.h"
#include "mme-timer.h"
#include "mme-event.h"
#include "mme-sm.h"

/* A response's TEID is the sender's control-plane TEID, NOT the TEID in
 * the incoming GTP-C header. Zero is used if no valid sender F-TEID is
 * available (TS 29.274 §5.5.2); never fabricate a remote TEID. */
static uint32_t sender_teid(const ogs_gtp2_tlv_f_teid_t *ie)
{
    uint32_t network_teid;

    if (!ie || !ie->presence || !ie->data ||
            ie->len < OGS_GTP2_F_TEID_HDR_LEN)
        return 0;

    memcpy(&network_teid, (const uint8_t *)ie->data + 1,
            sizeof(network_teid));
    return be32toh(network_teid);
}

/* Resolve the exact target against the local MME and S1 association
 * before any UE or bearer allocation. A numeric eNB ID is not globally
 * unique. A configured S10 endpoint is only a transport allowlist, not
 * proof that its subscriber is authorized to roam. */
static uint8_t forward_relocation_preflight(
        const ogs_gtp2_message_t *message)
{
    const ogs_gtp2_forward_relocation_request_t *req =
        &message->forward_relocation_request;
    ogs_eps_tai_t tai = {0};
    uint32_t enb_id = 0;
    mme_enb_t *enb;
    int i;

    if (message->h.teid != 0 ||
            mme_s10_parse_macro_target(&req->target_identification,
                &tai, &enb_id) != OGS_OK)
        return OGS_GTP2_CAUSE_INVALID_MESSAGE_FORMAT;
    if (mme_find_served_tai(&tai) < 0)
        return OGS_GTP2_CAUSE_CONTEXT_NOT_FOUND;

    enb = mme_enb_find_by_enb_id(enb_id);
    if (!enb || !enb->state.s1_setup_success ||
            memcmp(&enb->plmn_id, &tai.plmn_id, OGS_PLMN_ID_LEN))
        return OGS_GTP2_CAUSE_CONTEXT_NOT_FOUND;

    for (i = 0; i < enb->num_of_supported_ta_list; i++) {
        const ogs_eps_tai_t *candidate = &enb->supported_ta_list[i];
        if (candidate->tac == tai.tac &&
                !memcmp(&candidate->plmn_id, &tai.plmn_id, OGS_PLMN_ID_LEN))
            break;
    }
    if (i == enb->num_of_supported_ta_list)
        return OGS_GTP2_CAUSE_CONTEXT_NOT_FOUND;

    if (mme_s10_preflight_forward_relocation(req, &tai, enb_id) != OGS_OK)
        return OGS_GTP2_CAUSE_MANDATORY_IE_INCORRECT;

    /* No successful response until subscriber/roaming authorization,
     * target UE allocation, SGW staging and eNB admission are connected. */
    return OGS_GTP2_CAUSE_SERVICE_NOT_SUPPORTED;
}


/* Do not use the generic S11 timeout or response paths: they can delete
 * the retained P-GW PDN. The only permissible rollback is SGW-local. */
static void target_timeout(ogs_gtp_xact_t *xact, void *data);

static mme_ue_t *target_for_s11(ogs_gtp_xact_t *xact)
{
    mme_ue_t *ue = mme_ue_find_by_id(OGS_POINTER_TO_UINT(xact->data));
    sgw_ue_t *sgw;
    if (!ue || ue->s10.s11_xact_id != xact->id ||
            ue->mme_s11_teid != xact->local_teid)
        return NULL;
    sgw = sgw_ue_find_by_id(ue->sgw_ue_id);
    return sgw && sgw->gnode == xact->gnode ? ue : NULL;
}

static ogs_gtp_xact_t *target_fr(mme_ue_t *ue)
{
    ogs_gtp_xact_t *xact = ogs_gtp_xact_find_by_id(ue->s10.fr_xact_id);
    if (!xact || xact->gnode != ue->s10.peer ||
            xact->xid != ue->s10.fr_xid ||
            xact->org != OGS_GTP_REMOTE_ORIGINATOR ||
            xact->seq[0].type != OGS_GTP2_FORWARD_RELOCATION_REQUEST_TYPE ||
            xact->step != 1)
        return NULL;
    return xact;
}

static void reject_target(mme_ue_t *ue, uint8_t cause)
{
    ogs_gtp_xact_t *xact = target_fr(ue);
    ue->s10.fr_xact_id = OGS_INVALID_POOL_ID;
    if (xact)
        ogs_gtp2_send_error_message(xact, ue->s10.remote_teid,
                OGS_GTP2_FORWARD_RELOCATION_RESPONSE_TYPE, cause);
}

/* The relocation cancel response acknowledges target resource release,
 * not simply receipt of the request. Keep the independent transaction
 * until SGW rollback has completed or timed out. */
static void respond_cancel(mme_ue_t *ue, uint8_t cause)
{
    ogs_gtp_xact_t *xact;
    if (ue->s10.cancel_xact_id == OGS_INVALID_POOL_ID)
        return;
    xact = ogs_gtp_xact_find_by_id(ue->s10.cancel_xact_id);
    ue->s10.cancel_xact_id = OGS_INVALID_POOL_ID;
    if (xact && xact->gnode == ue->s10.peer &&
            xact->xid == ue->s10.cancel_xid &&
            xact->org == OGS_GTP_REMOTE_ORIGINATOR &&
            xact->seq[0].type == OGS_GTP2_RELOCATION_CANCEL_REQUEST_TYPE &&
            xact->step == 1)
        ogs_gtp2_send_error_message(xact, ue->s10.remote_teid,
                OGS_GTP2_RELOCATION_CANCEL_RESPONSE_TYPE, cause);
}

static void finish_rollback(mme_ue_t *ue)
{
    enb_ue_t *ran = enb_ue_find_by_id(ue->enb_ue_id);
    ue->s10.state = MME_S10_TARGET_ROLLED_BACK;
    respond_cancel(ue, OGS_GTP2_CAUSE_REQUEST_ACCEPTED);
    if (ran && ran->enb_ue_s1ap_id != INVALID_UE_S1AP_ID) {
        /* Local UE teardown only after target SGW deletion is confirmed. */
        if (s1ap_send_ue_context_release_command(ran,
                    S1AP_Cause_PR_radioNetwork,
                    S1AP_CauseRadioNetwork_handover_cancelled,
                    S1AP_UE_CTX_REL_UE_CONTEXT_REMOVE, 0) == OGS_OK)
            return;
    }
    if (ran) {
        enb_ue_deassociate_mme_ue(ran, ue);
        enb_ue_remove(ran);
    }
    mme_ue_remove(ue);
}

void mme_s10_target_abort(mme_ue_t *ue, uint8_t cause)
{
    sgw_ue_t *sgw;
    mme_sess_t *sess;
    enb_ue_t *ran;
    ogs_gtp2_header_t h = {0};
    ogs_gtp_xact_t *xact;
    ogs_pkbuf_t *packet;

    if (!ue || ue->s10.state == MME_S10_TARGET_NONE ||
            ue->s10.state == MME_S10_TARGET_CANCEL_PENDING ||
            ue->s10.state == MME_S10_TARGET_ROLLED_BACK ||
            ue->s10.state == MME_S10_TARGET_SGW_ABORT_PENDING)
        return;
    if (ue->s10.radio_executed ||
            ue->s10.state == MME_S10_TARGET_COMPLETE_PENDING ||
            ue->s10.state == MME_S10_TARGET_ACTIVATING) {
        /* After radio execution the P-GW path might already have moved. */
        ue->s10.state = MME_S10_TARGET_UNCERTAIN;
        return;
    }
    reject_target(ue, cause);
    ran = enb_ue_find_by_id(ue->enb_ue_id);
    if (ran)
        ogs_timer_stop(ran->t_s1_holding);
    if (ue->s10.state == MME_S10_TARGET_SGW_PENDING &&
            ue->s10.s11_xact_id != OGS_INVALID_POOL_ID) {
        /* Still await the CSR response to obtain the SGW's control TEID. */
        ue->s10.state = MME_S10_TARGET_SGW_ABORT_PENDING;
        return;
    }
    sgw = sgw_ue_find_by_id(ue->sgw_ue_id);
    sess = mme_sess_first(ue);
    if (!sgw || !sgw->sgw_s11_teid || !sess) {
        /* A lost CSR response may mean the SGW allocated resources.
         * Retain the context and quarantine the IMSI rather than guessing. */
        ue->s10.state = MME_S10_TARGET_UNCERTAIN;
        respond_cancel(ue, OGS_GTP2_CAUSE_SYSTEM_FAILURE);
        ogs_error("S10 target preparation outcome unknown; IMSI quarantined");
        return;
    }
    packet = mme_s11_build_delete_session_request(
            OGS_GTP2_DELETE_SESSION_REQUEST_TYPE, sess,
            OGS_GTP_DELETE_IN_S10_ROLLBACK);
    if (!packet)
        goto uncertain;
    h.type = OGS_GTP2_DELETE_SESSION_REQUEST_TYPE;
    h.teid = sgw->sgw_s11_teid;
    xact = ogs_gtp_xact_local_create(sgw->gnode, &h, packet,
            target_timeout, OGS_UINT_TO_POINTER(ue->id));
    if (!xact)
        goto uncertain;
    xact->delete_action = OGS_GTP_DELETE_IN_S10_ROLLBACK;
    xact->local_teid = ue->mme_s11_teid;
    ue->s10.s11_xact_id = xact->id;
    ue->s10.state = MME_S10_TARGET_CANCEL_PENDING;
    if (ogs_gtp_xact_commit(xact) == OGS_OK)
        return;
uncertain:
    ue->s10.state = MME_S10_TARGET_UNCERTAIN;
    ue->s10.s11_xact_id = OGS_INVALID_POOL_ID;
    respond_cancel(ue, OGS_GTP2_CAUSE_SYSTEM_FAILURE);
    ogs_error("S10 scoped rollback not confirmed; retaining target context");
}

static void target_timeout(ogs_gtp_xact_t *xact, void *data)
{
    mme_ue_t *ue = target_for_s11(xact);
    if (!ue)
        return;
    ue->s10.s11_xact_id = OGS_INVALID_POOL_ID;
    reject_target(ue, OGS_GTP2_CAUSE_REMOTE_PEER_NOT_RESPONDING);
    ue->s10.state = MME_S10_TARGET_UNCERTAIN;
    respond_cancel(ue, OGS_GTP2_CAUSE_REMOTE_PEER_NOT_RESPONDING);
    ogs_error("S10 target S11 timeout; retained provisional context");
}

static bool trusted_preparation_peer(ogs_gtp_node_t *gnode,
        const ogs_gtp2_forward_relocation_request_t *req)
{
    mme_s10_peer_t *peer = mme_s10_peer_find_by_addr(&gnode->addr);
    ogs_gtp2_f_teid_t f = {0};
    ogs_ip_t ip = {0}, remote = {0};
    ogs_nas_plmn_id_t nas;
    ogs_plmn_id_t plmn;
    mme_s10_pdn_snapshot_t pdn;
    char imsi[OGS_MAX_IMSI_BCD_LEN + 1];
    int i;
    if (!peer || &peer->gnode != gnode || (!peer->prepare_only && !peer->experimental_handover) ||
            !req->serving_network.presence || !req->serving_network.data ||
            req->serving_network.len != OGS_PLMN_ID_LEN ||
            !req->sender_s_f_teid_for_control_plane.data ||
            req->sender_s_f_teid_for_control_plane.len != OGS_GTP2_F_TEID_IPV4_LEN)
        return false;
    if (mme_s10_decode_imsi(req->imsi.data, req->imsi.len, imsi) != OGS_OK ||
            mme_s10_decode_ipv4_pdn(
                &req->mme_sgsn_amf_ue_eps_pdn_connections[0], &pdn) != OGS_OK ||
            !mme_s10_peer_authorizes(peer, imsi, pdn.apn))
        return false;
    memcpy(&f, req->sender_s_f_teid_for_control_plane.data,
            req->sender_s_f_teid_for_control_plane.len);
    if (ogs_gtp2_f_teid_to_ip(&f, &ip) != OGS_OK ||
            ogs_sockaddr_to_ip(&gnode->addr, NULL, &remote) != OGS_OK ||
            !ip.ipv4 || !remote.ipv4 || ip.addr != remote.addr)
        return false;
    memcpy(&nas, req->serving_network.data, sizeof(nas));
    ogs_nas_to_plmn_id(&plmn, &nas);
    for (i = 0; i < peer->num_of_tai; i++)
        if (!memcmp(&peer->tai[i].plmn_id, &plmn, OGS_PLMN_ID_LEN))
            return true;
    return false;
}

static int begin_target_preparation(ogs_gtp_xact_t *fr,
        const ogs_gtp2_forward_relocation_request_t *req)
{
    ogs_eps_tai_t tai;
    uint32_t enb_id;
    mme_enb_t *enb;
    mme_ue_t *ue;
    enb_ue_t *ran;
    sgw_ue_t *sgw;
    mme_s10_pdn_snapshot_t pdn;
    ogs_ip_t local = {0};
    ogs_gtp2_ue_timezone_t timezone = {0};
    struct timeval now;
    struct tm tm;
    const uint8_t *fcause = req->s1_ap_cause.data;
    ogs_gtp2_header_t h = {0};
    ogs_gtp_xact_t *xact;
    ogs_pkbuf_t *packet;

    if (!trusted_preparation_peer(fr->gnode, req) ||
            mme_s10_parse_macro_target(&req->target_identification,
                &tai, &enb_id) != OGS_OK ||
            !ogs_gtp_self()->gtpc_addr ||
            ogs_sockaddr_to_ip(ogs_gtp_self()->gtpc_addr, NULL, &local) != OGS_OK)
        return OGS_ERROR;
    enb = mme_enb_find_by_enb_id(enb_id);
    ue = mme_s10_allocate_target_ue(req, enb, &tai, &pdn);
    if (!ue)
        return OGS_ERROR;
    ran = enb_ue_find_by_id(ue->enb_ue_id);
    sgw = sgw_ue_find_by_id(ue->sgw_ue_id);
    if (!ran || !sgw || !sgw->gnode || !ue->ambr.uplink || !ue->ambr.downlink)
        goto local_failure;
    /* This profile always relocates SGW; never stage on the source SGW. */
    {
        ogs_gtp2_f_teid_t old = {0};
        ogs_ip_t old_ip = {0}, target_ip = {0};
        const ogs_gtp2_tlv_f_teid_t *ie =
            &req->sgw_s11_s4_ip_address_and_teid_for_control_plane;
        memcpy(&old, ie->data, ie->len);
        if (ogs_gtp2_f_teid_to_ip(&old, &old_ip) != OGS_OK ||
                ogs_sockaddr_to_ip(&sgw->gnode->addr, NULL, &target_ip) != OGS_OK ||
                !target_ip.ipv4 || old_ip.addr == target_ip.addr)
            goto local_failure;
    }
    if (OCTET_STRING_fromBuf(&ue->container,
                (const char *)req->e_utran_transparent_container.data + 1,
                req->e_utran_transparent_container.len - 1) != 0)
        goto local_failure;
    ran->handover_type = S1AP_HandoverType_intralte;
    ue->s10.cause_group = S1AP_Cause_PR_radioNetwork + fcause[0];
    ue->s10.cause_value = fcause[1];
    ogs_gettimeofday(&now);
    ogs_localtime(now.tv_sec, &tm);
    timezone.timezone = OGS_GTP2_TIME_TO_BCD(labs(tm.tm_gmtoff) / 900);
    if (tm.tm_gmtoff < 0)
        timezone.timezone |= 0x08;
    packet = mme_s10_build_sgw_preparation_request(&pdn,
            ue->imsi, ue->imsi_len, &tai.plmn_id, &local,
            ue->mme_s11_teid, &timezone);
    if (!packet)
        goto local_failure;
    h.type = OGS_GTP2_CREATE_SESSION_REQUEST_TYPE;
    xact = ogs_gtp_xact_local_create(sgw->gnode, &h, packet,
            target_timeout, OGS_UINT_TO_POINTER(ue->id));
    if (!xact)
        goto local_failure;
    xact->create_action = OGS_GTP_CREATE_IN_S10_PREPARATION;
    xact->local_teid = ue->mme_s11_teid;
    {
        ogs_plmn_id_t old_plmn;
        ogs_nas_to_plmn_id(&old_plmn, req->serving_network.data);
        ue->s10_location_update_flags =
            memcmp(&old_plmn, &tai.plmn_id, OGS_PLMN_ID_LEN) ?
            OGS_DIAM_S6A_ULR_INTER_PLMN_INTER_MME_HO :
            OGS_DIAM_S6A_ULR_INTRA_PLMN_INTER_MME_HO;
    }
    ue->s10.peer = fr->gnode;
    ue->s10.experimental_handover =
        mme_s10_peer_find_by_addr(&fr->gnode->addr)->experimental_handover;
    ue->s10.remote_teid = sender_teid(&req->sender_s_f_teid_for_control_plane);
    ue->s10.fr_xact_id = fr->id;
    ue->s10.fr_xid = fr->xid;
    ue->s10.s11_xact_id = xact->id;
    ue->s10.state = MME_S10_TARGET_SGW_PENDING;
    if (ogs_gtp_xact_commit(xact) != OGS_OK) {
        ue->s10.s11_xact_id = OGS_INVALID_POOL_ID;
        mme_s10_target_abort(ue, OGS_GTP2_CAUSE_SYSTEM_FAILURE);
    }
    return OGS_OK;
local_failure:
    mme_s10_discard_unstaged_target_ue(ue);
    return OGS_ERROR;
}

void mme_s10_target_s11_response(ogs_gtp_xact_t *xact,
        ogs_gtp2_message_t *message)
{
    mme_ue_t *ue = target_for_s11(xact);
    mme_sess_t *sess;
    mme_bearer_t *bearer;
    sgw_ue_t *sgw;
    enb_ue_t *ran;
    mme_s10_pdn_snapshot_t pdn = {0};
    mme_s10_sgw_preparation_t prepared;
    ogs_gtp2_create_session_response_t *rsp = &message->create_session_response;
    ogs_pkbuf_t *packet;
    S1AP_Cause_t cause = {0};
    bool header_matches = ue && message->h.teid == ue->mme_s11_teid;
    bool abort_pending;
    int rv = ogs_gtp_xact_commit(xact);
    if (!ue || (ue->s10.state != MME_S10_TARGET_SGW_PENDING &&
                ue->s10.state != MME_S10_TARGET_SGW_ABORT_PENDING))
        return;
    abort_pending = ue->s10.state == MME_S10_TARGET_SGW_ABORT_PENDING;
    ue->s10.state = MME_S10_TARGET_SGW_PENDING;
    ue->s10.s11_xact_id = OGS_INVALID_POOL_ID;
    sess = mme_sess_first(ue);
    bearer = sess ? mme_default_bearer_in_sess(sess) : NULL;
    ran = enb_ue_find_by_id(ue->enb_ue_id);
    sgw = sgw_ue_find_by_id(ue->sgw_ue_id);
    if (rv != OGS_OK || !header_matches || !bearer || !sgw || !sess)
        goto failed;
    pdn.ebi = bearer->ebi;
    pdn.ipv4_address = sess->paa.addr;
    pdn.pgw_control_ip = sess->pgw_s5c_ip;
    pdn.pgw_control_teid = sess->pgw_s5c_teid;
    pdn.pgw_user_ip = bearer->pgw_s5u_ip;
    pdn.pgw_user_teid = bearer->pgw_s5u_teid;
    if (mme_s10_decode_sgw_preparation_response(rsp, &pdn, &prepared) != OGS_OK)
        goto failed;
    {
        ogs_ip_t configured = {0};
        if (ogs_sockaddr_to_ip(&sgw->gnode->addr, NULL, &configured) != OGS_OK ||
                !configured.ipv4 || configured.addr != prepared.s11_ip.addr)
            goto failed;
    }
    sgw->sgw_s11_teid = prepared.s11_teid;
    bearer->sgw_s1u_teid = prepared.s1u_teid;
    bearer->sgw_s1u_ip = prepared.s1u_ip;
    if (abort_pending || !ran || !target_fr(ue))
        goto failed;
    cause.present = ue->s10.cause_group;
    cause.choice.radioNetwork = ue->s10.cause_value;
    /* The existing bearer is EPS-active at the source. Do not promote
     * target ESM yet: the builder explicitly includes staged bearers. */
    ue->s10.state = MME_S10_TARGET_RAN_PENDING;
    packet = s1ap_build_handover_request(ran, &ran->handover_type,
            &cause, &ue->container);
    if (!packet || s1ap_send_to_enb_ue(ran, packet) != OGS_OK)
        goto failed;
    ogs_timer_start(ran->t_s1_holding, ogs_time_from_sec(5));
    return;
failed:
    mme_s10_target_abort(ue, OGS_GTP2_CAUSE_SYSTEM_FAILURE);
}

void mme_s10_target_rollback_response(ogs_gtp_xact_t *xact,
        ogs_gtp2_message_t *message)
{
    mme_ue_t *ue = target_for_s11(xact);
    const ogs_gtp2_tlv_cause_t *cause = &message->delete_session_response.cause;
    uint8_t value = cause->presence && cause->data && cause->len >= 2 ?
        ((const uint8_t *)cause->data)[0] : 0;
    bool header_matches = ue && message->h.teid == ue->mme_s11_teid;
    int rv = ogs_gtp_xact_commit(xact);
    if (!ue || ue->s10.state != MME_S10_TARGET_CANCEL_PENDING)
        return;
    ue->s10.s11_xact_id = OGS_INVALID_POOL_ID;
    if (rv == OGS_OK &&
            ((header_matches && value == OGS_GTP2_CAUSE_REQUEST_ACCEPTED) ||
             ((header_matches || !message->h.teid) &&
              value == OGS_GTP2_CAUSE_CONTEXT_NOT_FOUND))) {
        CLEAR_SESSION_CONTEXT(ue);
        finish_rollback(ue);
    } else {
        ue->s10.state = MME_S10_TARGET_UNCERTAIN;
        respond_cancel(ue, OGS_GTP2_CAUSE_SYSTEM_FAILURE);
        ogs_error("S10 target rollback rejected; retaining provisional UE");
    }
}

bool mme_s10_target_s1_timeout(enb_ue_t *ran)
{
    mme_ue_t *ue = mme_ue_find_by_id(ran->mme_ue_id);
    if (!ue || (ue->s10.state != MME_S10_TARGET_RAN_PENDING &&
                ue->s10.state != MME_S10_TARGET_COMMAND_READY))
        return false;
    mme_s10_target_abort(ue, OGS_GTP2_CAUSE_REMOTE_PEER_NOT_RESPONDING);
    return true;
}

bool mme_s10_target_ran_ack(enb_ue_t *ran, uint32_t enb_ue_id,
        const struct S1AP_E_RABAdmittedList *admitted,
        const S1AP_Target_ToSource_TransparentContainer_t *container)
{
    mme_ue_t *ue = mme_ue_find_by_id(ran->mme_ue_id);
    mme_sess_t *sess;
    mme_bearer_t *bearer;
    S1AP_E_RABAdmittedItemIEs_t *item;
    S1AP_E_RABAdmittedItem_t *erab;
    if (!ue || ue->s10.state == MME_S10_TARGET_NONE)
        return false;
    if (ue->s10.state != MME_S10_TARGET_RAN_PENDING) {
        /* A delayed admission may arrive while scoped deletion is pending.
         * Remember the RAN ID so confirmed rollback can release that leg. */
        if (ue->s10.state == MME_S10_TARGET_CANCEL_PENDING ||
                ue->s10.state == MME_S10_TARGET_UNCERTAIN)
            ran->enb_ue_s1ap_id = enb_ue_id;
        return true;
    }
    ran->enb_ue_s1ap_id = enb_ue_id;
    sess = mme_sess_first(ue);
    bearer = sess ? mme_default_bearer_in_sess(sess) : NULL;
    if (!bearer || !admitted || OGS_ASN_LIST_COUNT(admitted) != 1 ||
            !container || !container->buf || !container->size ||
            container->size > MME_S10_TRANSPARENT_MAX_LEN)
        goto failed;
    item = OGS_ASN_LIST_GET(admitted, 0);
    erab = item ? item->value.choice.E_RABAdmittedItem : NULL;
    if (!erab || erab->e_RAB_ID != bearer->ebi ||
            erab->gTP_TEID.size != sizeof(bearer->target_s1u_teid) ||
            !erab->gTP_TEID.buf ||
            ogs_asn_BIT_STRING_to_ip(&erab->transportLayerAddress,
                &bearer->target_s1u_ip) != OGS_OK)
        goto failed;
    memcpy(&bearer->target_s1u_teid, erab->gTP_TEID.buf,
            sizeof(bearer->target_s1u_teid));
    bearer->target_s1u_teid = be32toh(bearer->target_s1u_teid);
    if (!bearer->target_s1u_teid || !bearer->target_s1u_ip.ipv4)
        goto failed;
    ue->s10.state = MME_S10_TARGET_ADMITTED;

    ogs_info("S10 target SGW and eNB admitted EBI[%u]", bearer->ebi);
    if (ue->s10.experimental_handover) {
        ogs_gtp_xact_t *fr = target_fr(ue);
        ogs_gtp2_header_t h = {0};
        ogs_ip_t local = {0};
        ogs_pkbuf_t *packet;
        if (!fr || !ogs_gtp_self()->gtpc_addr ||
                ogs_sockaddr_to_ip(ogs_gtp_self()->gtpc_addr, NULL, &local) != OGS_OK)
            goto failed;
        packet = mme_s10_build_forward_relocation_response(&local, ue->id,
                bearer->ebi, container->buf, container->size);
        if (!packet)
            goto failed;
        h.type = OGS_GTP2_FORWARD_RELOCATION_RESPONSE_TYPE;
        h.teid = ue->s10.remote_teid;
        if (ogs_gtp_xact_update_tx(fr, &h, packet) != OGS_OK)
            goto failed;
        ue->s10.fr_xact_id = OGS_INVALID_POOL_ID;
        ue->s10.state = MME_S10_TARGET_COMMAND_READY;
        if (ogs_gtp_xact_commit(fr) != OGS_OK) {
            /* Response may have left the socket. Await Notify or timeout. */
            ogs_warn("S10 positive response send outcome uncertain");
        }
        ogs_timer_start(ran->t_s1_holding, ogs_time_from_sec(15));
        return true;
    }
    mme_s10_target_abort(ue, OGS_GTP2_CAUSE_SERVICE_NOT_SUPPORTED);
    return true;
failed:
    mme_s10_target_abort(ue, OGS_GTP2_CAUSE_REQUEST_REJECTED_REASON_NOT_SPECIFIED);
    return true;
}


static void completion_timeout(ogs_gtp_xact_t *xact, void *data)
{
    mme_ue_t *ue = mme_ue_find_by_id(OGS_POINTER_TO_UINT(data));
    if (!ue || ue->s10.complete_xact_id != xact->id ||
            ue->s10.peer != xact->gnode)
        return;
    ue->s10.complete_xact_id = OGS_INVALID_POOL_ID;
    ue->s10.state = MME_S10_TARGET_UNCERTAIN;
    ogs_error("S10 completion acknowledgement lost; target quarantined");
}

bool mme_s10_target_notify(enb_ue_t *ran, uint32_t enb_ue_id,
        const S1AP_TAI_t *tai, const S1AP_EUTRAN_CGI_t *cgi)
{
    mme_ue_t *ue = mme_ue_find_by_id(ran->mme_ue_id);
    mme_sess_t *sess;
    mme_bearer_t *bearer;
    ogs_eps_tai_t reported = {0};
    ogs_e_cgi_t ecgi = {0};
    ogs_gtp2_header_t h = {0};
    ogs_gtp2_message_t *msg;
    ogs_gtp2_indication_t indication = {0};
    ogs_gtp_xact_t *xact;
    ogs_pkbuf_t *packet;

    if (!ue || ue->s10.state == MME_S10_TARGET_NONE)
        return false;
    if (ue->s10.state != MME_S10_TARGET_COMMAND_READY)
        return true;
    if (ran->enb_ue_s1ap_id == enb_ue_id)
        ue->s10.radio_executed = true;
    if (ran->enb_ue_s1ap_id != enb_ue_id || !tai || !cgi ||
            tai->pLMNidentity.size != OGS_PLMN_ID_LEN ||
            tai->tAC.size != sizeof(reported.tac) ||
            cgi->pLMNidentity.size != OGS_PLMN_ID_LEN ||
            cgi->cell_ID.size != sizeof(ecgi.cell_id) ||
            !tai->pLMNidentity.buf || !tai->tAC.buf ||
            !cgi->pLMNidentity.buf || !cgi->cell_ID.buf)
        goto uncertain;
    memcpy(&reported.plmn_id, tai->pLMNidentity.buf, OGS_PLMN_ID_LEN);
    memcpy(&reported.tac, tai->tAC.buf, sizeof(reported.tac));
    reported.tac = be16toh(reported.tac);
    memcpy(&ecgi.plmn_id, cgi->pLMNidentity.buf, OGS_PLMN_ID_LEN);
    memcpy(&ecgi.cell_id, cgi->cell_ID.buf, sizeof(ecgi.cell_id));
    ecgi.cell_id = be32toh(ecgi.cell_id) >> 4;
    if (reported.tac != ue->tai.tac ||
            memcmp(&reported.plmn_id, &ue->tai.plmn_id, OGS_PLMN_ID_LEN) ||
            memcmp(&ecgi.plmn_id, &reported.plmn_id, OGS_PLMN_ID_LEN))
        goto uncertain;
    sess = mme_sess_first(ue);
    bearer = sess ? mme_default_bearer_in_sess(sess) : NULL;
    if (!bearer || !bearer->target_s1u_teid ||
            !bearer->target_s1u_ip.ipv4)
        goto uncertain;
    ran->saved.tai = reported;
    ran->saved.e_cgi = ecgi;
    ue->tai = reported;
    ue->e_cgi = ecgi;
    ue->enb_ostream_id = ran->enb_ostream_id;
    ue->ue_location_timestamp = ogs_time_now();
    bearer->enb_s1u_teid = bearer->target_s1u_teid;
    bearer->enb_s1u_ip = bearer->target_s1u_ip;
    ogs_timer_stop(ran->t_s1_holding);
    /* Radio execution is known: do not roll back the target SGW or
     * source P-GW on any subsequent ambiguous outcome. */
    ue->s10.state = MME_S10_TARGET_COMPLETE_PENDING;
    msg = ogs_calloc(1, sizeof(*msg));
    if (!msg)
        goto uncertain;
    msg->h.type = OGS_GTP2_FORWARD_RELOCATION_COMPLETE_NOTIFICATION_TYPE;
    msg->forward_relocation_complete_notification.indication_flags.presence = 1;
    msg->forward_relocation_complete_notification.indication_flags.data = &indication;
    msg->forward_relocation_complete_notification.indication_flags.len = sizeof(indication);
    packet = ogs_gtp2_build_msg(msg);
    ogs_free(msg);
    if (!packet)
        goto uncertain;
    h.type = OGS_GTP2_FORWARD_RELOCATION_COMPLETE_NOTIFICATION_TYPE;
    h.teid = ue->s10.remote_teid;
    xact = ogs_gtp_xact_local_create(ue->s10.peer, &h, packet,
            completion_timeout, OGS_UINT_TO_POINTER(ue->id));
    if (!xact)
        goto uncertain;
    xact->local_teid = ue->id;
    ue->s10.complete_xact_id = xact->id;
    if (ogs_gtp_xact_commit(xact) == OGS_OK)
        return true;
uncertain:
    ogs_timer_stop(ran->t_s1_holding);
    ue->s10.state = MME_S10_TARGET_UNCERTAIN;
    return true;
}

static void target_complete_ack(ogs_gtp_node_t *gnode,
        ogs_gtp2_message_t *message)
{
    ogs_gtp_xact_t *xact = NULL, *s11;
    mme_ue_t *ue;
    mme_sess_t *sess;
    mme_bearer_t *bearer;
    sgw_ue_t *sgw;
    ogs_pkbuf_t *packet;
    ogs_gtp2_header_t h = {0};
    const ogs_gtp2_tlv_cause_t *cause =
        &message->forward_relocation_complete_acknowledge.cause;
    bool matched;
    int rv = ogs_gtp_xact_receive(gnode, &message->h, &xact);
    if (rv != OGS_OK || !xact)
        return;
    ue = mme_ue_find_by_id(OGS_POINTER_TO_UINT(xact->data));
    matched = ue && ue->s10.complete_xact_id == xact->id &&
        ue->s10.peer == gnode && message->h.teid == ue->id &&
        xact->seq[0].type == OGS_GTP2_FORWARD_RELOCATION_COMPLETE_NOTIFICATION_TYPE;
    rv = ogs_gtp_xact_commit(xact);
    if (!matched || ue->s10.state != MME_S10_TARGET_COMPLETE_PENDING)
        return;
    ue->s10.complete_xact_id = OGS_INVALID_POOL_ID;
    if (rv != OGS_OK || !cause->presence || !cause->data ||
            cause->len < 2 ||
            ((const uint8_t *)cause->data)[0] != OGS_GTP2_CAUSE_REQUEST_ACCEPTED)
        goto uncertain;
    sgw = sgw_ue_find_by_id(ue->sgw_ue_id);
    sess = mme_sess_first(ue);
    bearer = sess ? mme_default_bearer_in_sess(sess) : NULL;
    if (!sgw || !bearer || !sgw->sgw_s11_teid)
        goto uncertain;
    ogs_list_init(&ue->bearer_to_modify_list);
    ogs_list_add(&ue->bearer_to_modify_list, &bearer->to_modify_node);
    packet = mme_s11_build_modify_bearer_request(
            OGS_GTP2_MODIFY_BEARER_REQUEST_TYPE, ue, 1);
    if (!packet)
        goto uncertain;
    h.type = OGS_GTP2_MODIFY_BEARER_REQUEST_TYPE;
    h.teid = sgw->sgw_s11_teid;
    s11 = ogs_gtp_xact_local_create(sgw->gnode, &h, packet,
            target_timeout, OGS_UINT_TO_POINTER(ue->id));
    if (!s11)
        goto uncertain;
    s11->modify_action = OGS_GTP_MODIFY_IN_S1_RELOCATION;
    s11->local_teid = ue->mme_s11_teid;
    ue->s10.s11_xact_id = s11->id;
    ue->s10.state = MME_S10_TARGET_ACTIVATING;
    if (ogs_gtp_xact_commit(s11) == OGS_OK)
        return;
uncertain:
    ue->s10.state = MME_S10_TARGET_UNCERTAIN;
}

void mme_s10_target_activation_response(ogs_gtp_xact_t *xact,
        ogs_gtp2_message_t *message)
{
    mme_ue_t *ue = target_for_s11(xact);
    ogs_gtp2_modify_bearer_response_t *rsp = &message->modify_bearer_response;
    ogs_gtp2_tlv_bearer_context_t *bc = &rsp->bearer_contexts_modified[0];
    mme_sess_t *sess;
    mme_bearer_t *bearer;
    mme_event_t event = {0};
    bool matched = ue && message->h.teid == ue->mme_s11_teid;
    int i, rv = ogs_gtp_xact_commit(xact);
    if (!ue || ue->s10.state != MME_S10_TARGET_ACTIVATING)
        return;
    ue->s10.s11_xact_id = OGS_INVALID_POOL_ID;
    sess = mme_sess_first(ue);
    bearer = sess ? mme_default_bearer_in_sess(sess) : NULL;
    if (rv != OGS_OK || !matched || !bearer ||
            !rsp->cause.presence || !rsp->cause.data || rsp->cause.len < 2 ||
            ((const uint8_t *)rsp->cause.data)[0] != OGS_GTP2_CAUSE_REQUEST_ACCEPTED ||
            !bc->presence || !bc->eps_bearer_id.presence ||
            bc->eps_bearer_id.u8 != bearer->ebi ||
            !bc->cause.presence || !bc->cause.data || bc->cause.len < 2 ||
            ((const uint8_t *)bc->cause.data)[0] != OGS_GTP2_CAUSE_REQUEST_ACCEPTED ||
            rsp->bearer_contexts_marked_for_removal.presence)
        goto uncertain;
    for (i = 1; i < OGS_BEARER_PER_UE; i++)
        if (rsp->bearer_contexts_modified[i].presence)
            goto uncertain;
    if (mme_ue_publish_s10_identity(ue) != OGS_OK)
        goto uncertain;
    /* Transition FSMs with context IDs, not synthetic NAS activation.
     * The target obtains an actual local GUTI on the subsequent TAU. */
    event.mme_ue_id = ue->id;
    event.bearer_id = bearer->id;
    ogs_fsm_tran(&bearer->sm, esm_state_active, &event);
    ogs_fsm_tran(&ue->sm, emm_state_registered, &event);
    ue->s10_location_update_pending = true;
    ue->s10.state = MME_S10_TARGET_NONE;
    ogs_info("S10 target path activated; original PAA and EBI retained");
    if (ue->s10_early_tau) {
        mme_event_t *early = NULL;
        if (ue->s10_early_tau_enb_id == ue->enb_ue_id &&
                enb_ue_find_by_id(ue->enb_ue_id))
            early = mme_event_new(MME_EVENT_EMM_MESSAGE);
        if (early) {
            early->enb_ue_id = ue->enb_ue_id;
            early->mme_ue_id = ue->id;
            early->nas_type = ue->s10_early_tau_nas_type;
            early->s1ap_code = S1AP_ProcedureCode_id_uplinkNASTransport;
            early->pkbuf = ue->s10_early_tau;
            if (ogs_queue_push(ogs_app()->queue, early) != OGS_OK) {
                ogs_pkbuf_free(early->pkbuf);
                mme_event_free(early);
            }
        } else {
            ogs_pkbuf_free(ue->s10_early_tau);
        }
        ue->s10_early_tau = NULL;
    }
    return;
uncertain:
    ue->s10.state = MME_S10_TARGET_UNCERTAIN;
    ogs_error("S10 target activation not confirmed; no destructive rollback");
}

static bool target_cancel(ogs_gtp_xact_t *xact, ogs_gtp2_message_t *message)
{
    mme_ue_t *ue = mme_ue_find_by_id(message->h.teid);
    const ogs_gtp2_tlv_imsi_t *imsi = &message->relocation_cancel_request.imsi;
    if (!ue || ue->s10.peer != xact->gnode ||
            ue->s10.state != MME_S10_TARGET_COMMAND_READY ||
            !imsi->presence || !imsi->data || imsi->len != ue->imsi_len ||
            memcmp(imsi->data, ue->imsi, imsi->len))
        return false;
    ue->s10.cancel_xact_id = xact->id;
    ue->s10.cancel_xid = xact->xid;
    mme_s10_target_abort(ue, OGS_GTP2_CAUSE_REQUEST_REJECTED_REASON_NOT_SPECIFIED);
    return true;
}

/* Deliver the E-UTRAN F-Container as MME Status Transfer. */
static bool target_status_transfer(ogs_gtp_xact_t *xact,
        ogs_gtp2_message_t *message)
{
    mme_ue_t *ue = mme_ue_find_by_id(message->h.teid);
    enb_ue_t *ran;
    ogs_gtp2_tlv_f_container_t *ie =
        &message->forward_access_context_notification.e_utran_transparent_container;
    S1AP_ENB_StatusTransfer_TransparentContainer_t decoded = {0};
    ogs_pkbuf_t *packet;
    uint8_t cause = OGS_GTP2_CAUSE_MANDATORY_IE_INCORRECT;
    if (!ue || ue->s10.peer != xact->gnode ||
            (ue->s10.state != MME_S10_TARGET_COMMAND_READY &&
             ue->s10.state != MME_S10_TARGET_COMPLETE_PENDING &&
             ue->s10.state != MME_S10_TARGET_ACTIVATING))
        return false;
    ran = enb_ue_find_by_id(ue->enb_ue_id);
    if (ran && ie->presence && ie->data && ie->len > 1 &&
            ie->len <= MME_S10_TRANSPARENT_MAX_LEN + 1 &&
            ((uint8_t *)ie->data)[0] == 3) {
        packet = ogs_pkbuf_alloc(NULL, ie->len - 1);
        if (packet) {
            ogs_pkbuf_put_data(packet, (uint8_t *)ie->data + 1, ie->len - 1);
            if (ogs_asn_decode(
                        &asn_DEF_S1AP_ENB_StatusTransfer_TransparentContainer,
                        &decoded, sizeof(decoded), packet) == OGS_OK &&
                    s1ap_send_mme_status_transfer(ran, &decoded) == OGS_OK)
                cause = OGS_GTP2_CAUSE_REQUEST_ACCEPTED;
            ogs_asn_free(&asn_DEF_S1AP_ENB_StatusTransfer_TransparentContainer,
                    &decoded);
            ogs_pkbuf_free(packet);
        }
    }
    ogs_gtp2_send_error_message(xact, ue->s10.remote_teid,
            OGS_GTP2_FORWARD_ACCESS_CONTEXT_ACKNOWLEDGE_TYPE, cause);
    return true;
}

void mme_s10_handle_message(
        ogs_gtp_node_t *gnode, ogs_gtp2_message_t *message)
{
    ogs_gtp_xact_t *xact = NULL;
    uint8_t response_type = 0;
    uint8_t reject_cause = OGS_GTP2_CAUSE_SERVICE_NOT_SUPPORTED;
    uint32_t remote_teid = 0;
    int rv;

    ogs_assert(gnode);
    ogs_assert(message);

    /* S10 mobility is isolated from ordinary S11 transactions. */
    switch (message->h.type) {
    case OGS_GTP2_ECHO_REQUEST_TYPE:
        break;
    case OGS_GTP2_FORWARD_RELOCATION_RESPONSE_TYPE:
        mme_s10_handle_forward_relocation_response(gnode, message);
        return;
    case OGS_GTP2_FORWARD_RELOCATION_COMPLETE_ACKNOWLEDGE_TYPE:
        target_complete_ack(gnode, message);
        return;
    case OGS_GTP2_FORWARD_ACCESS_CONTEXT_ACKNOWLEDGE_TYPE:
        mme_s10_source_status_ack(gnode, message);
        return;
    case OGS_GTP2_RELOCATION_CANCEL_RESPONSE_TYPE:
        mme_s10_source_cancel_response(gnode, message);
        return;
    case OGS_GTP2_ECHO_RESPONSE_TYPE:
        /* Echo transmission/response correlation can be enabled when
         * proactive S10 peer liveness probing is implemented. */
        ogs_debug("Unsolicited S10 Echo Response");
        return;
    case OGS_GTP2_IDENTIFICATION_REQUEST_TYPE:
        response_type = OGS_GTP2_IDENTIFICATION_RESPONSE_TYPE;
        break;
    case OGS_GTP2_CONTEXT_REQUEST_TYPE:
        response_type = OGS_GTP2_CONTEXT_RESPONSE_TYPE;
        remote_teid = sender_teid(&message->context_request.
                s3_s16_s10_n26_address_and_teid_for_control_plane);
        break;
    case OGS_GTP2_FORWARD_RELOCATION_REQUEST_TYPE:
        response_type = OGS_GTP2_FORWARD_RELOCATION_RESPONSE_TYPE;
        remote_teid = sender_teid(&message->forward_relocation_request.
                sender_s_f_teid_for_control_plane);
        break;
    case OGS_GTP2_FORWARD_RELOCATION_COMPLETE_NOTIFICATION_TYPE:
        response_type = OGS_GTP2_FORWARD_RELOCATION_COMPLETE_ACKNOWLEDGE_TYPE;
        break;
    case OGS_GTP2_FORWARD_ACCESS_CONTEXT_NOTIFICATION_TYPE:
        response_type = OGS_GTP2_FORWARD_ACCESS_CONTEXT_ACKNOWLEDGE_TYPE;
        break;
    case OGS_GTP2_RELOCATION_CANCEL_REQUEST_TYPE:
        response_type = OGS_GTP2_RELOCATION_CANCEL_RESPONSE_TYPE;
        break;
    case OGS_GTP2_CONTEXT_ACKNOWLEDGE_TYPE:
        /* A rejecting Context Response remains in the transaction engine
         * until the initiator sends Context Acknowledge or it times out.
         * Correlate the ACK and close the context transaction promptly. */
        break;
    default:
        /* Do not allocate a transaction for an unsolicited response:
         * pending S10 local-originator procedures do not exist yet. */
        ogs_warn("Ignoring unsupported S10 type [%d]", message->h.type);
        return;
    }

    rv = ogs_gtp_xact_receive(gnode, &message->h, &xact);
    if (rv == OGS_RETRY)
        return; /* Duplicate: transaction engine resends previous response */
    if (rv != OGS_OK || !xact) {
        ogs_warn("Unable to correlate S10 transaction type [%d]",
                message->h.type);
        return;
    }

    if (message->h.type == OGS_GTP2_ECHO_REQUEST_TYPE) {
        ogs_gtp2_send_echo_response(xact,
                message->echo_request.recovery.presence ?
                message->echo_request.recovery.u8 : 0, 0);
    } else if (message->h.type == OGS_GTP2_CONTEXT_ACKNOWLEDGE_TYPE) {
        ogs_gtp_xact_commit(xact);
    } else {
        if (message->h.type == OGS_GTP2_FORWARD_RELOCATION_COMPLETE_NOTIFICATION_TYPE &&
                mme_s10_source_complete(xact, message))
            return;
        if (message->h.type == OGS_GTP2_FORWARD_ACCESS_CONTEXT_NOTIFICATION_TYPE &&
                target_status_transfer(xact, message))
            return;
        if (message->h.type == OGS_GTP2_RELOCATION_CANCEL_REQUEST_TYPE &&
                target_cancel(xact, message))
            return;
        if (message->h.type == OGS_GTP2_FORWARD_RELOCATION_REQUEST_TYPE) {
            reject_cause = forward_relocation_preflight(message);
            if (reject_cause == OGS_GTP2_CAUSE_SERVICE_NOT_SUPPORTED &&
                    begin_target_preparation(xact,
                        &message->forward_relocation_request) == OGS_OK)
                return;
        }
        ogs_warn("S10 mobility type [%d] not enabled; rejecting",
                message->h.type);
        ogs_gtp2_send_error_message(xact, remote_teid, response_type,
                reject_cause);
    }
}

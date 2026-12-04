/*
 * Copyright (C) 2026 by Open5GS contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "mme-s10-source.h"
#include "s1ap-path.h"
#include "mme-s11-build.h"

static void source_timeout(ogs_gtp_xact_t *xact, void *data)
{
    enb_ue_t *source = NULL;
    ogs_pool_id_t enb_ue_id = OGS_POINTER_TO_UINT(data);
    int rv;

    if (!xact || !enb_ue_id)
        return;
    source = enb_ue_find_by_id(enb_ue_id);
    if (!source || source->s10_xact_id != xact->id)
        return; /* removed or superseded source UE */
    source->s10_xact_id = OGS_INVALID_POOL_ID;
    if (source->s10_cancel_requested) {
        source->s10_cancel_requested = false;
        s1ap_send_handover_cancel_ack(source);
        return;
    }
    /* Fail closed on S10 timeout, retaining source S1 and PDN state. */
    rv = s1ap_send_handover_preparation_failure(source,
            S1AP_Cause_PR_radioNetwork,
            S1AP_CauseRadioNetwork_tS1relocprep_expiry);
    if (rv != OGS_OK)
        ogs_error("Cannot report S10 preparation timeout");
}

int mme_s10_start_forward_relocation(
        enb_ue_t *source_ue, const ogs_eps_tai_t *tai,
        uint32_t target_enb_id,
        const uint8_t *container, size_t container_len,
        const S1AP_Cause_t *cause)
{
    mme_s10_peer_t *peer;
    mme_ue_t *ue;
    mme_sess_t *sess;
    sgw_ue_t *sgw;
    ogs_ip_t source_s10_ip = {0}, source_sgw_ip = {0};
    ogs_gtp2_header_t h = {0};
    ogs_gtp_xact_t *xact;
    ogs_pkbuf_t *pkbuf;
    int rv;

    if (!source_ue || !tai || !container || !container_len ||
            source_ue->s10_xact_id != OGS_INVALID_POOL_ID)
        return OGS_ERROR;

    peer = mme_s10_peer_find_by_tai(tai);
    if (!peer)
        return OGS_ERROR;
    ue = mme_ue_find_by_id(source_ue->mme_ue_id);
    if (!ue || ue->s10_source.state != MME_S10_SOURCE_NONE ||
            !ENB_UE_IS_SERVING(ue, source_ue) ||
            !SECURITY_CONTEXT_IS_VALID(ue) ||
            !SESSION_CONTEXT_IS_AVAILABLE(ue) ||
            !ACTIVE_EPS_BEARERS_IS_AVAIABLE(ue))
        return OGS_ERROR;
    sess = mme_sess_first(ue);
    if (!sess || mme_sess_next(sess) ||
            ((peer->prepare_only || peer->experimental_handover) &&
             (!sess->session || !mme_s10_peer_authorizes(peer, ue->imsi_bcd, sess->session->name))))
        return OGS_ERROR;
    sgw = sgw_ue_find_by_id(ue->sgw_ue_id);
    if (!sgw || !sgw->gnode || !sgw->sgw_s11_teid ||
            !ogs_gtp_self()->gtpc_addr)
        return OGS_ERROR;

    rv = ogs_sockaddr_to_ip(ogs_gtp_self()->gtpc_addr,
            NULL, &source_s10_ip);
    if (rv != OGS_OK || !source_s10_ip.ipv4)
        return OGS_ERROR;
    rv = ogs_sockaddr_to_ip(&sgw->gnode->addr, NULL, &source_sgw_ip);
    if (rv != OGS_OK || !source_sgw_ip.ipv4)
        return OGS_ERROR;

    /* TS 33.401: fresh NH/NCC is generated at the source MME.
     * Once handed to the transaction engine, never reuse this pair for
     * a different relocation, even if the first attempt is rejected. */
    if (mme_s10_advance_next_hop(ue) != OGS_OK)
        return OGS_ERROR;

    /* The UE pool ID is unique per MME and serves as an S10 CP TEID
     * in this constrained profile. It must not be used for S11 lookup. */
    pkbuf = mme_s10_build_forward_relocation_request(
            ue, sess, tai, target_enb_id,
            &source_s10_ip, ue->id,
            &source_sgw_ip, sgw->sgw_s11_teid,
            container, container_len, cause);
    if (!pkbuf)
        return OGS_ERROR;

    h.type = OGS_GTP2_FORWARD_RELOCATION_REQUEST_TYPE;
    h.teid = 0; /* Initial request, target has not allocated a TEID. */
    xact = ogs_gtp_xact_local_create(
            &peer->gnode, &h, pkbuf, source_timeout,
            OGS_UINT_TO_POINTER(source_ue->id));
    if (!xact)
        return OGS_ERROR; /* transaction engine owns/releases packet */
    xact->local_teid = ue->id;
    xact->enb_ue_id = source_ue->id;
    source_ue->s10_cancel_requested = false;
    source_ue->s10_xact_id = xact->id;

    rv = ogs_gtp_xact_commit(xact);
    if (rv != OGS_OK) {
        source_ue->s10_xact_id = OGS_INVALID_POOL_ID;
        return OGS_ERROR;
    }
    ogs_info("S10 Forward Relocation Request started for target TAC=%u",
            tai->tac);
    return OGS_OK;
}

void mme_s10_handle_forward_relocation_response(
        ogs_gtp_node_t *gnode, ogs_gtp2_message_t *message)
{
    ogs_gtp_xact_t *xact = NULL;
    enb_ue_t *source = NULL;
    uint8_t cause = 0;
    mme_ue_t *ue = NULL;
    mme_sess_t *sess = NULL;
    mme_bearer_t *bearer = NULL;
    mme_s10_peer_t *peer = NULL;
    mme_s10_admission_t admission;
    bool can_command = false;
    int rv;

    ogs_assert(gnode);
    ogs_assert(message);

    rv = ogs_gtp_xact_receive(gnode, &message->h, &xact);
    if (rv != OGS_OK || !xact)
        return;
    if (xact->org != OGS_GTP_LOCAL_ORIGINATOR ||
            xact->seq[0].type != OGS_GTP2_FORWARD_RELOCATION_REQUEST_TYPE) {
        ogs_warn("S10 Forward Relocation response does not match a request");
        ogs_gtp_xact_commit(xact);
        return;
    }
    source = enb_ue_find_by_id(xact->enb_ue_id);
    if (!source || source->s10_xact_id != xact->id) {
        ogs_gtp_xact_commit(xact);
        return;
    }

    if (message->forward_relocation_response.cause.presence &&
            message->forward_relocation_response.cause.len >= 1 &&
            message->forward_relocation_response.cause.data)
        cause = *(uint8_t *)message->forward_relocation_response.cause.data;

    if (cause == OGS_GTP2_CAUSE_REQUEST_ACCEPTED &&
            message->h.teid != xact->local_teid) {
        ogs_warn("S10 accepted relocation with mismatched local TEID");
        cause = 0;
    }
    ue = mme_ue_find_by_id(source->mme_ue_id);
    peer = mme_s10_peer_find_by_addr(&gnode->addr);
    sess = ue ? mme_sess_first(ue) : NULL;
    bearer = sess ? mme_default_bearer_in_sess(sess) : NULL;
    if (cause == OGS_GTP2_CAUSE_REQUEST_ACCEPTED && ue && peer &&
            &peer->gnode == gnode && peer->experimental_handover &&
            bearer && ENB_UE_IS_SERVING(ue, source) &&
            mme_s10_decode_forward_relocation_response(
                &message->forward_relocation_response, bearer->ebi,
                &admission) == OGS_OK) {
        ogs_ip_t remote = {0};
        can_command = ogs_sockaddr_to_ip(&gnode->addr, NULL, &remote) == OGS_OK &&
            remote.ipv4 && remote.addr == admission.remote_ip.addr;
    }
    source->s10_xact_id = OGS_INVALID_POOL_ID;
    rv = ogs_gtp_xact_commit(xact);
    if (rv != OGS_OK)
        ogs_warn("S10 response transaction commit failed");

    if (source->s10_cancel_requested) {
        source->s10_cancel_requested = false;
        if (rv == OGS_OK && can_command) {
            /* Target has allocated its TEID. Send Relocation Cancel
             * instead of Handover Command; the UE stays at source. */
            ue->s10_source.peer = gnode;
            ue->s10_source.remote_teid = admission.remote_teid;
            ue->s10_source.state = MME_S10_SOURCE_COMMAND_SENT;
            mme_s10_source_cancel(source);
        } else {
            s1ap_send_handover_cancel_ack(source);
        }
        return;
    }

    if (rv == OGS_OK && can_command) {
        sgw_ue_t *sgw = sgw_ue_find_by_id(ue->sgw_ue_id);
        if (sgw && OCTET_STRING_fromBuf(&ue->container,
                    (const char *)admission.container,
                    admission.container_len) == 0) {
            source->handover_type = S1AP_HandoverType_intralte;
            ue->s10_source.peer = gnode;
            ue->s10_source.remote_teid = admission.remote_teid;
            ue->s10_source.state = MME_S10_SOURCE_COMMAND_SENT;
            if (s1ap_send_handover_command(source) == OGS_OK) {
                ogs_timer_start(sgw->t_s11_holding, ogs_time_from_sec(15));
                return;
            }
            ue->s10_source.state = MME_S10_SOURCE_UNCERTAIN;
        }
    }
    ogs_warn("S10 relocation response cause=%u; preparation rejected",
            cause);
    rv = s1ap_send_handover_preparation_failure(source,
            S1AP_Cause_PR_radioNetwork,
            S1AP_CauseRadioNetwork_ho_failure_in_target_EPC_eNB_or_target_system);
    if (rv != OGS_OK)
        ogs_error("Cannot report S10 handover preparation failure");
}


static mme_ue_t *source_for_xact(ogs_gtp_xact_t *xact)
{
    mme_ue_t *ue = mme_ue_find_by_id(OGS_POINTER_TO_UINT(xact->data));
    if (!ue || ue->s10_source.xact_id != xact->id)
        return NULL;
    return ue;
}

static void retirement_timeout(ogs_gtp_xact_t *xact, void *data)
{
    mme_ue_t *ue = source_for_xact(xact);
    if (!ue)
        return;
    ue->s10_source.state = MME_S10_SOURCE_UNCERTAIN;
    ue->s10_source.xact_id = OGS_INVALID_POOL_ID;
    ogs_error("S10 source retirement outcome unknown; not deleting home PDN");
}

bool mme_s10_source_complete(ogs_gtp_xact_t *xact,
        ogs_gtp2_message_t *message)
{
    mme_ue_t *ue = mme_ue_find_by_id(message->h.teid);
    sgw_ue_t *sgw;
    if (!ue || ue->s10_source.peer != xact->gnode ||
            !ue->s10_source.remote_teid ||
            (ue->s10_source.state != MME_S10_SOURCE_COMMAND_SENT &&
             ue->s10_source.state != MME_S10_SOURCE_RETIRING &&
             ue->s10_source.state != MME_S10_SOURCE_DELETE_PENDING))
        return false;
    sgw = sgw_ue_find_by_id(ue->sgw_ue_id);
    if (!sgw)
        return false;
    /* A duplicate with a different sequence number must not restart
     * the holding timer or initiate a second scoped deletion. */
    ogs_gtp2_send_error_message(xact, ue->s10_source.remote_teid,
            OGS_GTP2_FORWARD_RELOCATION_COMPLETE_ACKNOWLEDGE_TYPE,
            OGS_GTP2_CAUSE_REQUEST_ACCEPTED);
    if (ue->s10_source.state == MME_S10_SOURCE_COMMAND_SENT) {
        ue->s10_source.state = MME_S10_SOURCE_RETIRING;
        ogs_timer_start(sgw->t_s11_holding,
                ogs_local_conf()->time.handover.duration);
    }
    return true;
}

bool mme_s10_source_holding_expire(mme_ue_t *ue)
{
    sgw_ue_t *sgw;
    mme_sess_t *sess;
    ogs_gtp2_header_t h = {0};
    ogs_gtp_xact_t *xact;
    ogs_pkbuf_t *packet;
    if (!ue || ue->s10_source.state == MME_S10_SOURCE_NONE)
        return false;
    if (ue->s10_source.state == MME_S10_SOURCE_COMMAND_SENT) {
        /* UE may already have moved; never release the retained PGW
         * because a completion notification was lost. */
        ue->s10_source.state = MME_S10_SOURCE_UNCERTAIN;
        ogs_error("S10 source completion timed out");
        return true;
    }
    if (ue->s10_source.state != MME_S10_SOURCE_RETIRING)
        return true;
    sgw = sgw_ue_find_by_id(ue->sgw_ue_id);
    sess = mme_sess_first(ue);
    if (!sgw || !sgw->sgw_s11_teid || !sess || mme_sess_next(sess))
        goto uncertain;
    packet = mme_s11_build_delete_session_request(
            OGS_GTP2_DELETE_SESSION_REQUEST_TYPE, sess,
            OGS_GTP_DELETE_IN_S10_SOURCE_RETIREMENT);
    if (!packet)
        goto uncertain;
    h.type = OGS_GTP2_DELETE_SESSION_REQUEST_TYPE;
    h.teid = sgw->sgw_s11_teid;
    xact = ogs_gtp_xact_local_create(sgw->gnode, &h, packet,
            retirement_timeout, OGS_UINT_TO_POINTER(ue->id));
    if (!xact)
        goto uncertain;
    xact->delete_action = OGS_GTP_DELETE_IN_S10_SOURCE_RETIREMENT;
    xact->local_teid = ue->mme_s11_teid;
    ue->s10_source.xact_id = xact->id;
    ue->s10_source.state = MME_S10_SOURCE_DELETE_PENDING;
    if (ogs_gtp_xact_commit(xact) == OGS_OK)
        return true;
uncertain:
    ue->s10_source.state = MME_S10_SOURCE_UNCERTAIN;
    ue->s10_source.xact_id = OGS_INVALID_POOL_ID;
    return true;
}

void mme_s10_source_retirement_response(ogs_gtp_xact_t *xact,
        ogs_gtp2_message_t *message)
{
    mme_ue_t *ue = source_for_xact(xact);
    const ogs_gtp2_tlv_cause_t *cause = &message->delete_session_response.cause;
    uint8_t value = cause->presence && cause->data && cause->len >= 2 ?
        ((const uint8_t *)cause->data)[0] : 0;
    bool matched = ue && xact->local_teid == ue->mme_s11_teid &&
        (message->h.teid == ue->mme_s11_teid ||
         (!message->h.teid && value == OGS_GTP2_CAUSE_CONTEXT_NOT_FOUND));
    int rv = ogs_gtp_xact_commit(xact);
    enb_ue_t *ran;
    if (!ue || ue->s10_source.state != MME_S10_SOURCE_DELETE_PENDING) {
        ogs_warn("S10 source retirement response has no matching pending UE");
        return;
    }
    ue->s10_source.xact_id = OGS_INVALID_POOL_ID;
    if (rv != OGS_OK || !matched ||
            (value != OGS_GTP2_CAUSE_REQUEST_ACCEPTED &&
             value != OGS_GTP2_CAUSE_CONTEXT_NOT_FOUND)) {
        ue->s10_source.state = MME_S10_SOURCE_UNCERTAIN;
        ogs_error("S10 source retirement not confirmed: commit=%d matched=%d cause=%u",
                rv, matched, value);
        return;
    }
    ogs_info("S10 source SGW retirement confirmed");
    CLEAR_SESSION_CONTEXT(ue);
    mme_sess_remove_all(ue);
    ran = enb_ue_find_by_id(ue->enb_ue_id);
    if (ran && s1ap_send_ue_context_release_command(ran,
                S1AP_Cause_PR_radioNetwork,
                S1AP_CauseRadioNetwork_successful_handover,
                S1AP_UE_CTX_REL_UE_CONTEXT_REMOVE, 0) == OGS_OK)
        return;
    if (ran) {
        enb_ue_deassociate_mme_ue(ran, ue);
        enb_ue_remove(ran);
    }
    mme_ue_remove(ue);
}

bool mme_s10_source_cancel(enb_ue_t *ran)
{
    mme_ue_t *ue = mme_ue_find_by_id(ran->mme_ue_id);
    ogs_gtp2_message_t *msg;
    ogs_gtp2_header_t h = {0};
    ogs_gtp_xact_t *xact;
    ogs_pkbuf_t *packet;
    sgw_ue_t *sgw;
    if (!ue)
        return false;
    if (ran->s10_xact_id != OGS_INVALID_POOL_ID) {
        ran->s10_cancel_requested = true;
        return true;
    }
    if (ue->s10_source.state == MME_S10_SOURCE_NONE)
        return false;
    if (ue->s10_source.state != MME_S10_SOURCE_COMMAND_SENT)
        return true;
    msg = ogs_calloc(1, sizeof(*msg));
    if (!msg)
        goto uncertain;
    msg->h.type = OGS_GTP2_RELOCATION_CANCEL_REQUEST_TYPE;
    msg->relocation_cancel_request.imsi.presence = 1;
    msg->relocation_cancel_request.imsi.data = ue->imsi;
    msg->relocation_cancel_request.imsi.len = ue->imsi_len;
    packet = ogs_gtp2_build_msg(msg);
    ogs_free(msg);
    if (!packet)
        goto uncertain;
    h.type = OGS_GTP2_RELOCATION_CANCEL_REQUEST_TYPE;
    h.teid = ue->s10_source.remote_teid;
    xact = ogs_gtp_xact_local_create(ue->s10_source.peer, &h, packet,
            retirement_timeout, OGS_UINT_TO_POINTER(ue->id));
    if (!xact)
        goto uncertain;
    xact->local_teid = ue->id;
    ue->s10_source.xact_id = xact->id;
    ue->s10_source.state = MME_S10_SOURCE_CANCEL_PENDING;
    sgw = sgw_ue_find_by_id(ue->sgw_ue_id);
    if (sgw)
        ogs_timer_stop(sgw->t_s11_holding);
    if (ogs_gtp_xact_commit(xact) == OGS_OK)
        return true;
uncertain:
    ue->s10_source.state = MME_S10_SOURCE_UNCERTAIN;
    return true;
}

void mme_s10_source_cancel_response(ogs_gtp_node_t *gnode,
        ogs_gtp2_message_t *message)
{
    ogs_gtp_xact_t *xact = NULL;
    mme_ue_t *ue;
    enb_ue_t *ran;
    const ogs_gtp2_tlv_cause_t *cause = &message->relocation_cancel_response.cause;
    int rv = ogs_gtp_xact_receive(gnode, &message->h, &xact);
    if (rv != OGS_OK || !xact)
        return;
    ue = source_for_xact(xact);
    rv = ogs_gtp_xact_commit(xact);
    if (!ue || ue->s10_source.state != MME_S10_SOURCE_CANCEL_PENDING)
        return;
    ue->s10_source.xact_id = OGS_INVALID_POOL_ID;
    if (rv == OGS_OK && message->h.teid == ue->id &&
            cause->presence && cause->data && cause->len >= 2 &&
            ((const uint8_t *)cause->data)[0] == OGS_GTP2_CAUSE_REQUEST_ACCEPTED) {
        memset(&ue->s10_source, 0, sizeof(ue->s10_source));
        ran = enb_ue_find_by_id(ue->enb_ue_id);
        if (ran)
            s1ap_send_handover_cancel_ack(ran);
    } else
        ue->s10_source.state = MME_S10_SOURCE_UNCERTAIN;
}

/* Status transfer is separate from the relocation completion transaction. */
static void status_timeout(ogs_gtp_xact_t *xact, void *data)
{
    ogs_warn("S10 Forward Access Context acknowledgement timed out");
}

bool mme_s10_source_status_transfer(enb_ue_t *ran,
        S1AP_ENB_StatusTransfer_TransparentContainer_t *container)
{
    mme_ue_t *ue = mme_ue_find_by_id(ran->mme_ue_id);
    uint8_t encoded[MME_S10_TRANSPARENT_MAX_LEN + 1] = {0};
    asn_enc_rval_t er;
    ogs_gtp2_message_t *msg;
    ogs_gtp2_header_t h = {0};
    ogs_pkbuf_t *packet;
    ogs_gtp_xact_t *xact;
    if (!ue || ue->s10_source.state == MME_S10_SOURCE_NONE)
        return false;
    if (ue->s10_source.state != MME_S10_SOURCE_COMMAND_SENT &&
            ue->s10_source.state != MME_S10_SOURCE_RETIRING)
        return true;
    /* Encode the received ASN.1 object without taking ownership of it. */
    encoded[0] = 3; /* E-UTRAN F-Container type */
    er = aper_encode_to_buffer(
            &asn_DEF_S1AP_ENB_StatusTransfer_TransparentContainer,
            NULL, container, encoded + 1, sizeof(encoded) - 1);
    if (er.encoded <= 0 || (er.encoded + 7) / 8 > (long)sizeof(encoded) - 1)
        return true;
    msg = ogs_calloc(1, sizeof(*msg));
    if (!msg)
        return true;
    msg->h.type = OGS_GTP2_FORWARD_ACCESS_CONTEXT_NOTIFICATION_TYPE;
    msg->forward_access_context_notification.e_utran_transparent_container.presence = 1;
    msg->forward_access_context_notification.e_utran_transparent_container.data = encoded;
    msg->forward_access_context_notification.e_utran_transparent_container.len =
        1 + (er.encoded + 7) / 8;
    packet = ogs_gtp2_build_msg(msg);
    ogs_free(msg);
    if (!packet)
        return true;
    h.type = OGS_GTP2_FORWARD_ACCESS_CONTEXT_NOTIFICATION_TYPE;
    h.teid = ue->s10_source.remote_teid;
    xact = ogs_gtp_xact_local_create(ue->s10_source.peer, &h, packet,
            status_timeout, OGS_UINT_TO_POINTER(ue->id));
    if (xact) {
        xact->local_teid = ue->id;
        if (ogs_gtp_xact_commit(xact) != OGS_OK)
            ogs_warn("Cannot transmit S10 status transfer");
    }
    return true;
}

void mme_s10_source_status_ack(ogs_gtp_node_t *gnode,
        ogs_gtp2_message_t *message)
{
    ogs_gtp_xact_t *xact = NULL;
    if (ogs_gtp_xact_receive(gnode, &message->h, &xact) != OGS_OK || !xact)
        return;
    if (xact->org == OGS_GTP_LOCAL_ORIGINATOR &&
            xact->seq[0].type == OGS_GTP2_FORWARD_ACCESS_CONTEXT_NOTIFICATION_TYPE &&
            message->h.teid == xact->local_teid)
        ogs_debug("S10 Forward Access Context response received");
    ogs_gtp_xact_commit(xact);
}

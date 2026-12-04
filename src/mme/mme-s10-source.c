/*
 * Copyright (C) 2026 by Open5GS contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "mme-s10-source.h"
#include "s1ap-path.h"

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
    if (!ue || !ENB_UE_IS_SERVING(ue, source_ue) ||
            !SECURITY_CONTEXT_IS_VALID(ue) ||
            !SESSION_CONTEXT_IS_AVAILABLE(ue) ||
            !ACTIVE_EPS_BEARERS_IS_AVAIABLE(ue))
        return OGS_ERROR;
    sess = mme_sess_first(ue);
    if (!sess || mme_sess_next(sess))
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
    source->s10_xact_id = OGS_INVALID_POOL_ID;
    rv = ogs_gtp_xact_commit(xact);
    if (rv != OGS_OK)
        ogs_warn("S10 response transaction commit failed");

    /* This phase does not yet implement target-MME S1AP admission and
     * SGW relocation. An accepted response must still fail closed instead
     * of prematurely issuing S1AP Handover Command and dropping PDN. */
    ogs_warn("S10 relocation response cause=%u; full HO not enabled",
            cause);
    rv = s1ap_send_handover_preparation_failure(source,
            S1AP_Cause_PR_radioNetwork,
            S1AP_CauseRadioNetwork_ho_failure_in_target_EPC_eNB_or_target_system);
    if (rv != OGS_OK)
        ogs_error("Cannot report S10 handover preparation failure");
}

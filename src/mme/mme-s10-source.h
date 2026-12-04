/*
 * Copyright (C) 2026 by Open5GS contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef MME_S10_SOURCE_H
#define MME_S10_SOURCE_H

#include "mme-s10-build.h"

/* Sends a validated source Forward Relocation Request (133).
 * Positive handover is restricted to explicitly opted-in peers.
 * An unsupported response or timeout fails the S1AP handover preparation
 * without deleting or re-establishing the source PDN connection.
 */
int mme_s10_start_forward_relocation(
        enb_ue_t *source_ue, const ogs_eps_tai_t *tai,
        uint32_t target_enb_id,
        const uint8_t *container, size_t container_len,
        const S1AP_Cause_t *cause);

/* Dispatch only responses to locally initiated source handovers. */
void mme_s10_handle_forward_relocation_response(
        ogs_gtp_node_t *gnode, ogs_gtp2_message_t *message);
/* Complete notification is accepted only from the admitted S10 peer. */
bool mme_s10_source_complete(ogs_gtp_xact_t *xact,
        ogs_gtp2_message_t *message);
bool mme_s10_source_holding_expire(mme_ue_t *ue);
void mme_s10_source_retirement_response(ogs_gtp_xact_t *xact,
        ogs_gtp2_message_t *message);
bool mme_s10_source_cancel(enb_ue_t *ran);
void mme_s10_source_cancel_response(ogs_gtp_node_t *gnode,
        ogs_gtp2_message_t *message);
bool mme_s10_source_status_transfer(enb_ue_t *ran,
        S1AP_ENB_StatusTransfer_TransparentContainer_t *container);
void mme_s10_source_status_ack(ogs_gtp_node_t *gnode,
        ogs_gtp2_message_t *message);
#endif

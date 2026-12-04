/*
 * Copyright (C) 2026 by Open5GS contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef MME_S10_HANDLER_H
#define MME_S10_HANDLER_H

#include "mme-context.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Receive a decoded GTPv2-C mobility packet from a configured S10 MME.
 * S10 handover is NOT enabled: all requests except Echo are rejected.
 * This path must not use S11 UE/bearer or SGW transactions. */
void mme_s10_handle_message(
        ogs_gtp_node_t *gnode, ogs_gtp2_message_t *message);

/* Target preparation handlers; all return/consume only their own S11
 * transactions and never call the ordinary attach response path. */
void mme_s10_target_s11_response(ogs_gtp_xact_t *xact,
        ogs_gtp2_message_t *message);
void mme_s10_target_rollback_response(ogs_gtp_xact_t *xact,
        ogs_gtp2_message_t *message);
void mme_s10_target_abort(mme_ue_t *ue, uint8_t cause);
bool mme_s10_target_s1_timeout(enb_ue_t *ran);
void mme_s10_target_activation_response(ogs_gtp_xact_t *xact,
        ogs_gtp2_message_t *message);
bool mme_s10_target_notify(enb_ue_t *ran, uint32_t enb_ue_id,
        const S1AP_TAI_t *tai, const S1AP_EUTRAN_CGI_t *cgi);
bool mme_s10_target_ran_ack(enb_ue_t *ran, uint32_t enb_ue_id,
        const struct S1AP_E_RABAdmittedList *admitted,
        const S1AP_Target_ToSource_TransparentContainer_t *container);

#ifdef __cplusplus
}
#endif
#endif

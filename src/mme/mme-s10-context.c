/*
 * Copyright (C) 2026 by Open5GS contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "mme-s10-context.h"

/* Layout is 3GPP TS 29.274 V19.6.0 Figure 8.38-5, value of IE type 107.
 * Do not use a C struct memcpy as an on-wire security context.
 * In inter-PLMN transfers the old EPS security context and unused
 * authentication vectors must not be transferred.
 */
#define S10_EPS_SECURITY_MODE 4
#define S10_MM_NHI 0x10
#define S10_MM_KSI_MASK 0x07
#define S10_MM_ENSCT_NATIVE 0x01
#define S10_MM_NAS_COUNT_MAX 0xffffffU
#define S10_MM_KASME_LEN 32
#define S10_MM_NH_LEN 32

typedef struct s10_cursor_s {
    uint8_t *buf;
    size_t len;
    size_t off;
} s10_cursor_t;

static bool put_bytes(s10_cursor_t *cursor, const void *src, size_t n)
{
    if (!cursor || !src || cursor->off > cursor->len ||
            n > cursor->len - cursor->off)
        return false;
    memcpy(cursor->buf + cursor->off, src, n);
    cursor->off += n;
    return true;
}

static bool put_u8(s10_cursor_t *cursor, uint8_t v)
{
    return put_bytes(cursor, &v, sizeof(v));
}

static bool put_count24(s10_cursor_t *cursor, uint32_t value)
{
    uint8_t v[3] = {
        (uint8_t)(value >> 16),
        (uint8_t)(value >> 8),
        (uint8_t)value
    };
    if (value > S10_MM_NAS_COUNT_MAX)
        return false;
    return put_bytes(cursor, v, sizeof(v));
}

static bool get_bytes(s10_cursor_t *cursor, void *dest, size_t n)
{
    if (!cursor || !dest || cursor->off > cursor->len ||
            n > cursor->len - cursor->off)
        return false;
    memcpy(dest, cursor->buf + cursor->off, n);
    cursor->off += n;
    return true;
}

static bool get_u8(s10_cursor_t *cursor, uint8_t *v)
{
    return get_bytes(cursor, v, 1);
}

static bool get_count24(s10_cursor_t *cursor, uint32_t *value)
{
    uint8_t b[3];
    if (!get_bytes(cursor, b, sizeof(b)))
        return false;
    *value = (uint32_t)b[0] << 16 | (uint32_t)b[1] << 8 | b[2];
    return true;
}

static bool put_capability(s10_cursor_t *cursor,
        const void *value, size_t capacity, uint8_t length)
{
    if (length > capacity || !put_u8(cursor, length))
        return false;
    return length == 0 || put_bytes(cursor, value, length);
}

static bool get_capability(s10_cursor_t *cursor,
        void *value, size_t capacity, uint8_t *length)
{
    uint8_t n = 0;
    if (!get_u8(cursor, &n) || n > capacity)
        return false;
    memset(value, 0, capacity);
    if (n && !get_bytes(cursor, value, n))
        return false;
    *length = n;
    return true;
}

int mme_s10_mm_context_encode(
        const mme_ue_t *ue, uint8_t *buffer, size_t capacity, size_t *written)
{
    s10_cursor_t c = {buffer, capacity, 0};
    uint8_t ksi, enc, integ, ue_len, ms_len;

    if (!ue || !buffer || !written || capacity > MME_S10_MM_CONTEXT_MAX_LEN)
        return OGS_ERROR;
    *written = 0;
    if (!SECURITY_CONTEXT_IS_VALID(ue) ||
            ue->nas_eps.mme.tsc != 0 /* native context only */ ||
            !ue->ul_count_accepted ||
            ue->ul_count.i32 > S10_MM_NAS_COUNT_MAX ||
            ue->dl_count > S10_MM_NAS_COUNT_MAX)
        return OGS_ERROR;

    ksi = ue->nas_eps.mme.ksi;
    enc = ue->selected_enc_algorithm;
    integ = ue->selected_int_algorithm;
    ue_len = ue->ue_network_capability.length;
    ms_len = ue->ms_network_capability.length;
    if (ksi >= 7 || enc > 15 || integ == 0 || integ > 7 ||
        ue_len < 2 ||
        ue_len > sizeof(ue->ue_network_capability) - 1 ||
        ms_len > sizeof(ue->ms_network_capability) - 1)
        return OGS_ERROR;

    /* Octets 5-7: EPS mode, next hop, native eKSI and active algorithms. */
    if (!put_u8(&c, (S10_EPS_SECURITY_MODE << 5) | S10_MM_NHI |
                    (ksi & S10_MM_KSI_MASK)) ||
        !put_u8(&c, 0) /* zero vectors, no prior key, no AMBR */ ||
        !put_u8(&c, ((integ & 7) << 4) | (enc & 15)) ||
        !put_count24(&c, ue->dl_count) ||
        !put_count24(&c, ue->ul_count.i32) ||
        !put_bytes(&c, ue->kasme, S10_MM_KASME_LEN) ||
        /* TS 29.274 §8.38 Figure 8.38-5: DRX parameter, two octets
         * after KASME and before NH, even when DRX is unsupported. */
        !put_u8(&c, 0) || !put_u8(&c, 0) ||
        !put_bytes(&c, ue->nh, S10_MM_NH_LEN) ||
        !put_u8(&c, ue->nhcc & 7) ||
        !put_capability(&c, ((const uint8_t *)&ue->ue_network_capability) + 1,
                sizeof(ue->ue_network_capability) - 1, ue_len) ||
        !put_capability(&c, ((const uint8_t *)&ue->ms_network_capability) + 1,
                sizeof(ue->ms_network_capability) - 1, ms_len) ||
        /* MEI, access restrictions, voice domain preference. */
        !put_u8(&c, 0) || !put_u8(&c, 0) || !put_u8(&c, 0) ||
        /* UE Radio Capability for Paging: two-octet length. */
        !put_u8(&c, 0) || !put_u8(&c, 0) ||
        /* Extended restrictions, additional UE security, NR security. */
        !put_u8(&c, 0) || !put_u8(&c, 0) || !put_u8(&c, 0) ||
        /* APN rate control status length (two octets). */
        !put_u8(&c, 0) || !put_u8(&c, 0) ||
        /* Core Network Restrictions and UE Radio Capability ID lengths. */
        !put_u8(&c, 0) || !put_u8(&c, 0) ||
        !put_u8(&c, S10_MM_ENSCT_NATIVE))
        return OGS_ERROR;

    *written = c.off;
    return OGS_OK;
}

/* Decode to a temporary object: no partial modification on malformed input.
 * Caller must validate authorization, session context and GTP transaction
 * before installing the imported security context into an active UE.
 */
int mme_s10_mm_context_decode(
        mme_ue_t *ue, const uint8_t *buffer, size_t length)
{
    s10_cursor_t c = {(uint8_t *)buffer, length, 0};
    uint8_t mode_ksi, flags, algo, nhi_ncc, len, ensct;
    uint8_t kasme[S10_MM_KASME_LEN], nh[S10_MM_NH_LEN];
    ogs_nas_ue_network_capability_t ue_cap = {0};
    ogs_nas_ms_network_capability_t ms_cap = {0};
    uint32_t dl_count = 0, ul_count = 0;
    int i;

    if (!ue || !buffer || length > MME_S10_MM_CONTEXT_MAX_LEN)
        return OGS_ERROR;
    if (!get_u8(&c, &mode_ksi) ||
        (mode_ksi >> 5) != S10_EPS_SECURITY_MODE ||
        !(mode_ksi & S10_MM_NHI) ||
        (mode_ksi & 0x08) ||
        (mode_ksi & 7) >= 7 ||
        !get_u8(&c, &flags) || flags != 0 ||
        !get_u8(&c, &algo) || ((algo >> 4) & 7) == 0 ||
        !get_count24(&c, &dl_count) ||
        !get_count24(&c, &ul_count) ||
        !get_bytes(&c, kasme, sizeof(kasme)) ||
        !get_u8(&c, &flags) || flags != 0 ||
        !get_u8(&c, &flags) || flags != 0 ||
        !get_bytes(&c, nh, sizeof(nh)) ||
        !get_u8(&c, &nhi_ncc) || (nhi_ncc & ~7) ||
        !get_capability(&c, ((uint8_t *)&ue_cap)+1,
                sizeof(ue_cap)-1, &ue_cap.length) ||
        ue_cap.length < 2 ||
        !get_capability(&c, ((uint8_t *)&ms_cap)+1,
                sizeof(ms_cap)-1, &ms_cap.length))
        return OGS_ERROR;

    /* Optional fields of this deliberately restricted profile must be absent.
     * Reject any other profile rather than misparse it or silently discard
     * access restrictions which could weaken roaming authorization. */
    for (i = 0; i < 3; i++)
        if (!get_u8(&c, &len) || len != 0)
            return OGS_ERROR;
    for (i = 0; i < 2; i++)
        if (!get_u8(&c, &len) || len != 0)
            return OGS_ERROR;
    for (i = 0; i < 3; i++)
        if (!get_u8(&c, &len) || len != 0)
            return OGS_ERROR;
    for (i = 0; i < 2; i++)
        if (!get_u8(&c, &len) || len != 0)
            return OGS_ERROR;
    for (i = 0; i < 2; i++)
        if (!get_u8(&c, &len) || len != 0)
            return OGS_ERROR;
    if (!get_u8(&c, &ensct) ||
            ensct != S10_MM_ENSCT_NATIVE || c.off != c.len)
        return OGS_ERROR;

    memcpy(ue->kasme, kasme, sizeof(kasme));
    memcpy(ue->nh, nh, sizeof(nh));
    ue->nhcc = nhi_ncc & 7;
    ue->nas_eps.mme.ksi = mode_ksi & S10_MM_KSI_MASK;
    ue->nas_eps.mme.tsc = 0;
    ue->selected_int_algorithm = (algo >> 4) & 7;
    ue->selected_enc_algorithm = algo & 15;
    ue->dl_count = dl_count;
    ue->ul_count.i32 = ul_count;
    ue->ul_count_accepted = true;
    ue->security_context_available = 1;
    ue->mac_failed = 0;
    ue->ue_network_capability = ue_cap;
    ue->ms_network_capability = ms_cap;
    /* Re-derive NAS keys for the imported context, never carry over stale
     * keys from a previous UE attachment/security context. */
    ogs_kdf_nas_eps(OGS_KDF_NAS_INT_ALG,
            ue->selected_int_algorithm, ue->kasme, ue->knas_int);
    ogs_kdf_nas_eps(OGS_KDF_NAS_ENC_ALG,
            ue->selected_enc_algorithm, ue->kasme, ue->knas_enc);
    return OGS_OK;
}

/* Build TS 29.274 §8.39 PDN Connection for a restricted but real
 * home-routed IPv4 session. Source MME must pass the *existing* P-GW
 * F-TEIDs and IPv4 PAA; creating a new PAA would break IP continuity.
 *
 * This does not yet perform S11 S-GW relocation. It only constructs
 * a grouped IE from an already-established session.
 */
int mme_s10_build_ipv4_pdn(const mme_sess_t *sess,
        ogs_gtp2_tlv_pdn_connection_t *pdn,
        mme_s10_pdn_storage_t *storage)
{
    const mme_bearer_t *bearer;
    const ogs_session_t *session;
    int len;
    size_t apn_len;

    if (!sess || !pdn || !storage || !sess->session)
        return OGS_ERROR;
    session = sess->session;
    bearer = mme_bearer_first((mme_sess_t *)sess);
    if (!session->name || !bearer ||
            ogs_list_count((ogs_list_t *)&sess->bearer_list) != 1 ||
            sess->paa.session_type != OGS_PDU_SESSION_TYPE_IPV4 ||
            !sess->paa.addr || !sess->pgw_s5c_teid ||
            !sess->pgw_s5c_ip.ipv4 || !sess->pgw_s5c_ip.addr ||
            !bearer->pgw_s5u_teid || !bearer->pgw_s5u_ip.ipv4 ||
            !bearer->pgw_s5u_ip.addr ||
            bearer->ebi < MIN_EPS_BEARER_ID ||
            bearer->ebi > MAX_EPS_BEARER_ID)
        return OGS_ERROR;

    apn_len = strlen(session->name);
    if (!apn_len || apn_len >= sizeof(storage->apn))
        return OGS_ERROR;

    memset(storage, 0, sizeof(*storage));
    memset(pdn, 0, sizeof(*pdn));

    pdn->presence = 1;
    len = ogs_fqdn_build((char *)storage->apn,
            session->name, apn_len);
    if (len <= 0 || len > (int)sizeof(storage->apn))
        return OGS_ERROR;
    pdn->apn.presence = 1;
    pdn->apn.data = storage->apn;
    pdn->apn.len = len;

    /* UE PAA must remain unchanged across S10 and S5/S8 relocation. */
    pdn->ipv4_address.presence = 1;
    pdn->ipv4_address.data = (void *)&sess->paa.addr;
    pdn->ipv4_address.len = sizeof(sess->paa.addr);
    pdn->linked_eps_bearer_id.presence = 1;
    pdn->linked_eps_bearer_id.u8 = bearer->ebi;

    storage->pgw_control.interface_type =
        OGS_GTP2_F_TEID_S5_S8_PGW_GTP_C;
    storage->pgw_control.teid = htobe32(sess->pgw_s5c_teid);
    if (ogs_gtp2_ip_to_f_teid((ogs_ip_t *)&sess->pgw_s5c_ip,
                &storage->pgw_control, &len) != OGS_OK)
        return OGS_ERROR;
    pdn->pgw_s5_s8_ip_address_for_control_plane_or_pmip.presence = 1;
    pdn->pgw_s5_s8_ip_address_for_control_plane_or_pmip.data =
        &storage->pgw_control;
    pdn->pgw_s5_s8_ip_address_for_control_plane_or_pmip.len = len;

    pdn->bearer_contexts[0].presence = 1;
    pdn->bearer_contexts[0].eps_bearer_id.presence = 1;
    pdn->bearer_contexts[0].eps_bearer_id.u8 = bearer->ebi;

    storage->pgw_user.interface_type = OGS_GTP2_F_TEID_S5_S8_PGW_GTP_U;
    storage->pgw_user.teid = htobe32(bearer->pgw_s5u_teid);
    if (ogs_gtp2_ip_to_f_teid((ogs_ip_t *)&bearer->pgw_s5u_ip,
                &storage->pgw_user, &len) != OGS_OK)
        return OGS_ERROR;
    pdn->bearer_contexts[0].s5_s8_u_pgw_f_teid.presence = 1;
    pdn->bearer_contexts[0].s5_s8_u_pgw_f_teid.data = &storage->pgw_user;
    pdn->bearer_contexts[0].s5_s8_u_pgw_f_teid.len = len;

    storage->qos.qci = session->qos.index;
    storage->qos.priority_level = session->qos.arp.priority_level;
    storage->qos.pre_emption_capability =
        session->qos.arp.pre_emption_capability;
    storage->qos.pre_emption_vulnerability =
        session->qos.arp.pre_emption_vulnerability;
    pdn->bearer_contexts[0].bearer_level_qos.presence = 1;
    if (ogs_gtp2_build_bearer_qos(
                &pdn->bearer_contexts[0].bearer_level_qos,
                &storage->qos,
                storage->qos_encoded, sizeof(storage->qos_encoded)) <= 0)
        return OGS_ERROR;

    return OGS_OK;
}

/* Target admission guard: the target must not silently create a new
 * P-GW or assign a new IP address if the old PAA/anchor is incomplete.
 * Final PLMN/APN authorization and SGW relocation remain separate.
 */
int mme_s10_validate_ipv4_pdn(
        const ogs_gtp2_tlv_pdn_connection_t *pdn)
{
    const ogs_gtp2_tlv_bearer_context_t *bearer;
    const ogs_gtp2_tlv_f_teid_t *pgw_cp, *pgw_up;
    uint8_t ebi;
    int i;

    if (!pdn || !pdn->presence || !pdn->apn.presence ||
            !pdn->apn.len || !pdn->apn.data ||
            !pdn->ipv4_address.presence ||
            pdn->ipv4_address.len != 4 || !pdn->ipv4_address.data ||
            !pdn->linked_eps_bearer_id.presence)
        return OGS_ERROR;
    ebi = pdn->linked_eps_bearer_id.u8;
    if (ebi < MIN_EPS_BEARER_ID || ebi > MAX_EPS_BEARER_ID)
        return OGS_ERROR;

    pgw_cp = &pdn->pgw_s5_s8_ip_address_for_control_plane_or_pmip;
    if (!pgw_cp->presence || !pgw_cp->data ||
            pgw_cp->len < OGS_GTP2_F_TEID_IPV4_LEN ||
            (((ogs_gtp2_f_teid_t *)pgw_cp->data)->interface_type !=
                OGS_GTP2_F_TEID_S5_S8_PGW_GTP_C))
        return OGS_ERROR;
    bearer = &pdn->bearer_contexts[0];
    if (!bearer->presence || !bearer->eps_bearer_id.presence ||
            bearer->eps_bearer_id.u8 != ebi ||
            !bearer->bearer_level_qos.presence)
        return OGS_ERROR;

    pgw_up = &bearer->s5_s8_u_pgw_f_teid;
    if (!pgw_up->presence || !pgw_up->data ||
            pgw_up->len < OGS_GTP2_F_TEID_IPV4_LEN ||
            (((ogs_gtp2_f_teid_t *)pgw_up->data)->interface_type !=
                OGS_GTP2_F_TEID_S5_S8_PGW_GTP_U))
        return OGS_ERROR;
    for (i = 1; i < OGS_BEARER_PER_UE; i++)
        if (pdn->bearer_contexts[i].presence)
            return OGS_ERROR; /* no silent loss of dedicated bearers */
    return OGS_OK;
}

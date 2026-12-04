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
#define S10_MM_DRXI 0x08
#define S10_MM_UAMBRI 0x02
#define S10_MM_SAMBRI 0x80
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
    uint8_t ksi, enc, integ, ue_len, ms_len, flags = 0;
    uint32_t ambr_ul = 0, ambr_dl = 0;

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

    if (ue->ambr.uplink || ue->ambr.downlink) {
        if (!ue->ambr.uplink || !ue->ambr.downlink ||
                ue->ambr.uplink / 1000 > UINT32_MAX ||
                ue->ambr.downlink / 1000 > UINT32_MAX)
            return OGS_ERROR;
        flags |= S10_MM_UAMBRI;
        ambr_ul = htobe32(ue->ambr.uplink / 1000);
        ambr_dl = htobe32(ue->ambr.downlink / 1000);
    }

    /* Octets 5-7: EPS mode, next hop, native eKSI and active algorithms. */
    if (!put_u8(&c, (S10_EPS_SECURITY_MODE << 5) | S10_MM_NHI |
                    (ksi & S10_MM_KSI_MASK)) ||
        !put_u8(&c, flags) /* zero vectors, no old EPS context */ ||
        !put_u8(&c, ((integ & 7) << 4) | (enc & 15)) ||
        !put_count24(&c, ue->dl_count) ||
        !put_count24(&c, ue->ul_count.i32) ||
        !put_bytes(&c, ue->kasme, S10_MM_KASME_LEN) ||
        /* DRXI=0: omit DRX octets. NH follows KASME directly. */
        !put_bytes(&c, ue->nh, S10_MM_NH_LEN) ||
        !put_u8(&c, ue->nhcc & 7) ||
        ((flags & S10_MM_UAMBRI) &&
            (!put_bytes(&c, &ambr_ul, sizeof(ambr_ul)) ||
             !put_bytes(&c, &ambr_dl, sizeof(ambr_dl)))) ||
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
    uint8_t mode_ksi, flags, algo, nhi_ncc, len, ensct, drx[2];
    uint32_t ambr_ul = 0, ambr_dl = 0;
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
        (mode_ksi & 7) >= 7 ||
        !get_u8(&c, &flags) || (flags & ~S10_MM_UAMBRI) ||
        !get_u8(&c, &algo) || ((algo >> 4) & 7) == 0 ||
        !get_count24(&c, &dl_count) ||
        !get_count24(&c, &ul_count) ||
        !get_bytes(&c, kasme, sizeof(kasme)) ||
        ((mode_ksi & S10_MM_DRXI) && !get_bytes(&c, drx, sizeof(drx))) ||
        !get_bytes(&c, nh, sizeof(nh)) ||
        !get_u8(&c, &nhi_ncc) || (nhi_ncc & ~7))
        return OGS_ERROR;

    /* Figure 8.38-5: subscribed AMBR precedes used AMBR, if present. */
    if ((algo & S10_MM_SAMBRI) &&
            (!get_bytes(&c, &ambr_ul, sizeof(ambr_ul)) ||
             !get_bytes(&c, &ambr_dl, sizeof(ambr_dl))))
        return OGS_ERROR;
    if ((flags & S10_MM_UAMBRI) &&
            (!get_bytes(&c, &ambr_ul, sizeof(ambr_ul)) ||
             !get_bytes(&c, &ambr_dl, sizeof(ambr_dl))))
        return OGS_ERROR;
    if (!get_capability(&c, ((uint8_t *)&ue_cap)+1,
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
    ue->ambr.uplink = (uint64_t)be32toh(ambr_ul) * 1000;
    ue->ambr.downlink = (uint64_t)be32toh(ambr_dl) * 1000;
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

    /* AMBR is transferred in kbps, never silently wrap the wire field. */
    if (session->ambr.uplink / 1000 > UINT32_MAX ||
            session->ambr.downlink / 1000 > UINT32_MAX)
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
    pdn->pdn_type.presence = 1;
    pdn->pdn_type.u8 = OGS_PDU_SESSION_TYPE_IPV4;
    storage->ambr.uplink = htobe32(session->ambr.uplink / 1000);
    storage->ambr.downlink = htobe32(session->ambr.downlink / 1000);
    pdn->aggregate_maximum_bit_rate.presence = 1;
    pdn->aggregate_maximum_bit_rate.data = &storage->ambr;
    pdn->aggregate_maximum_bit_rate.len = sizeof(storage->ambr);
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

/* Decode an F-TEID without dereferencing beyond the received IE.
 * Preserve both addresses when advertised; the MVP requires IPv4. */
static int decode_pgw_fteid(const ogs_gtp2_tlv_f_teid_t *ie,
        uint8_t interface_type, ogs_ip_t *ip, uint32_t *teid)
{
    ogs_gtp2_f_teid_t f = {0};

    if (!ie->presence || !ie->data ||
            (ie->len != OGS_GTP2_F_TEID_IPV4_LEN &&
             ie->len != OGS_GTP2_F_TEID_IPV4V6_LEN) ||
            ie->len > sizeof(f))
        return OGS_ERROR;
    memcpy(&f, ie->data, ie->len);
    if (!f.ipv4 || f.interface_type != interface_type ||
            ie->len != (f.ipv6 ? OGS_GTP2_F_TEID_IPV4V6_LEN :
                OGS_GTP2_F_TEID_IPV4_LEN))
        return OGS_ERROR;
    *teid = be32toh(f.teid);
    if (!*teid || ogs_gtp2_f_teid_to_ip(&f, ip) != OGS_OK ||
            !ip->ipv4 || !ip->addr)
        return OGS_ERROR;
    return OGS_OK;
}

/* APN uses length-prefixed DNS labels, without a trailing root label.
 * Reject embedded NUL, dots inside labels and truncated labels before
 * passing a bounded, NUL-terminated name to the target MME. */
static int decode_pdn_apn(const ogs_gtp2_tlv_apn_t *ie,
        char apn[OGS_MAX_APN_LEN + 1])
{
    const uint8_t *p;
    size_t off = 0, used = 0, n, i;
    if (!ie->presence || !ie->data || !ie->len ||
            ie->len > OGS_MAX_APN_LEN)
        return OGS_ERROR;
    p = ie->data;
    while (off < ie->len) {
        n = p[off++];
        if (!n || n > 63 || n > ie->len - off ||
                used + n + (used != 0) > OGS_MAX_APN_LEN)
            return OGS_ERROR;
        if (used)
            apn[used++] = '.';
        for (i = 0; i < n; i++) {
            uint8_t c = p[off++];
            if (!c || c == '.')
                return OGS_ERROR;
            apn[used++] = c;
        }
    }
    apn[used] = '\0';
    return OGS_OK;
}

int mme_s10_decode_ipv4_pdn(
        const ogs_gtp2_tlv_pdn_connection_t *pdn,
        mme_s10_pdn_snapshot_t *snapshot)
{
    mme_s10_pdn_snapshot_t decoded = {0};
    const ogs_gtp2_tlv_bearer_context_t *bearer;
    ogs_gtp2_tlv_bearer_qos_t qos_ie;
    ogs_gtp2_ambr_t ambr;
    int i;

    if (!pdn || !snapshot || !pdn->presence ||
            decode_pdn_apn(&pdn->apn, decoded.apn) != OGS_OK ||
            !pdn->ipv4_address.presence ||
            pdn->ipv4_address.len != sizeof(decoded.ipv4_address) ||
            !pdn->ipv4_address.data || pdn->ipv6_address.presence ||
            (pdn->pdn_type.presence &&
             pdn->pdn_type.u8 != OGS_PDU_SESSION_TYPE_IPV4) ||
            !pdn->linked_eps_bearer_id.presence)
        return OGS_ERROR;
    memcpy(&decoded.ipv4_address, pdn->ipv4_address.data,
            sizeof(decoded.ipv4_address));
    decoded.ebi = pdn->linked_eps_bearer_id.u8;
    if (!decoded.ipv4_address || decoded.ebi < MIN_EPS_BEARER_ID ||
            decoded.ebi > MAX_EPS_BEARER_ID)
        return OGS_ERROR;
    if (decode_pgw_fteid(
                &pdn->pgw_s5_s8_ip_address_for_control_plane_or_pmip,
                OGS_GTP2_F_TEID_S5_S8_PGW_GTP_C,
                &decoded.pgw_control_ip, &decoded.pgw_control_teid) != OGS_OK)
        return OGS_ERROR;

    bearer = &pdn->bearer_contexts[0];
    if (!bearer->presence || !bearer->eps_bearer_id.presence ||
            bearer->eps_bearer_id.u8 != decoded.ebi ||
            !bearer->bearer_level_qos.presence ||
            !bearer->bearer_level_qos.data ||
            bearer->bearer_level_qos.len != GTP2_BEARER_QOS_LEN)
        return OGS_ERROR;
    qos_ie = bearer->bearer_level_qos;
    if (ogs_gtp2_parse_bearer_qos(&decoded.qos, &qos_ie) !=
            GTP2_BEARER_QOS_LEN)
        return OGS_ERROR;
    if (decode_pgw_fteid(&bearer->s5_s8_u_pgw_f_teid,
                OGS_GTP2_F_TEID_S5_S8_PGW_GTP_U,
                &decoded.pgw_user_ip, &decoded.pgw_user_teid) != OGS_OK)
        return OGS_ERROR;
    for (i = 1; i < OGS_BEARER_PER_UE; i++)
        if (pdn->bearer_contexts[i].presence)
            return OGS_ERROR;

    if (pdn->aggregate_maximum_bit_rate.presence) {
        if (!pdn->aggregate_maximum_bit_rate.data ||
                pdn->aggregate_maximum_bit_rate.len != sizeof(ambr))
            return OGS_ERROR;
        memcpy(&ambr, pdn->aggregate_maximum_bit_rate.data, sizeof(ambr));
        decoded.ambr_present = true;
        decoded.ambr_uplink = (uint64_t)be32toh(ambr.uplink) * 1000;
        decoded.ambr_downlink = (uint64_t)be32toh(ambr.downlink) * 1000;
    }
    *snapshot = decoded;
    return OGS_OK;
}

/* Admission guard: no allocations or changes to active UE state. */
int mme_s10_validate_ipv4_pdn(
        const ogs_gtp2_tlv_pdn_connection_t *pdn)
{
    mme_s10_pdn_snapshot_t snapshot;
    return mme_s10_decode_ipv4_pdn(pdn, &snapshot);
}


/* TS 33.401 §7.2.8.4.3 / Annex A.4. A retransmission must reuse
 * the same encoded message, not consume another NH/NCC pair. */
int mme_s10_advance_next_hop(mme_ue_t *ue)
{
    uint8_t next[OGS_SHA256_DIGEST_SIZE];
    if (!SECURITY_CONTEXT_IS_VALID(ue) || ue->nas_eps.mme.tsc != 0)
        return OGS_ERROR;
    ogs_kdf_nh_enb(ue->kasme, ue->nh, next);
    memcpy(ue->nh, next, sizeof(next));
    memset(next, 0, sizeof(next));
    ue->nhcc = (ue->nhcc + 1) & 7;
    return OGS_OK;
}

mme_sess_t *mme_s10_import_pdn(mme_ue_t *ue,
        const mme_s10_pdn_snapshot_t *pdn)
{
    mme_sess_t *sess;
    mme_bearer_t *bearer;
    ogs_session_t config = {0};

    if (!ue || !pdn || !ogs_list_empty(&ue->sess_list) ||
            !pdn->apn[0] || !memchr(pdn->apn, 0, sizeof(pdn->apn)) ||
            !pdn->ipv4_address || !pdn->pgw_control_ip.ipv4 ||
            !pdn->pgw_control_ip.addr || !pdn->pgw_control_teid ||
            !pdn->pgw_user_ip.ipv4 || !pdn->pgw_user_ip.addr ||
            !pdn->pgw_user_teid || pdn->ebi < MIN_EPS_BEARER_ID ||
            pdn->ebi > MAX_EPS_BEARER_ID || !pdn->qos.qci ||
            !pdn->qos.priority_level ||
            pdn->qos.ul_gbr || pdn->qos.dl_gbr ||
            pdn->qos.ul_mbr || pdn->qos.dl_mbr)
        return NULL;

    config.name = (char *)pdn->apn;
    config.session_type = OGS_PDU_SESSION_TYPE_IPV4;
    config.qos.index = pdn->qos.qci;
    config.qos.arp.priority_level = pdn->qos.priority_level;
    config.qos.arp.pre_emption_capability = pdn->qos.pre_emption_capability;
    config.qos.arp.pre_emption_vulnerability =
        pdn->qos.pre_emption_vulnerability;
    if (pdn->ambr_present) {
        config.ambr.uplink = pdn->ambr_uplink;
        config.ambr.downlink = pdn->ambr_downlink;
    }

    sess = mme_sess_add_for_relocation(ue, pdn->ebi);
    if (!sess)
        return NULL;
    mme_sess_set_session(sess, &config);
    sess->paa.session_type = OGS_PDU_SESSION_TYPE_IPV4;
    sess->paa.addr = pdn->ipv4_address;
    sess->pgw_s5c_ip = pdn->pgw_control_ip;
    sess->pgw_s5c_teid = pdn->pgw_control_teid;
    bearer = mme_default_bearer_in_sess(sess);
    ogs_assert(bearer);
    bearer->qos = config.qos;
    bearer->pgw_s5u_ip = pdn->pgw_user_ip;
    bearer->pgw_s5u_teid = pdn->pgw_user_teid;
    /* Leave ESM inactive until SGW preparation is acknowledged.
     * The relocation state machine, not NAS activation, promotes it. */
    return sess;
}

int mme_s10_decode_imsi(const uint8_t *imsi, size_t len, char *digits)
{
    char out[OGS_MAX_IMSI_BCD_LEN + 1] = {0};
    size_t n = 0, i;
    if (!imsi || !digits || !len || len > OGS_MAX_IMSI_LEN)
        return OGS_ERROR;
    for (i = 0; i < len; i++) {
        unsigned lo = imsi[i] & 15, hi = imsi[i] >> 4;
        if (lo > 9 || n >= OGS_MAX_IMSI_BCD_LEN)
            return OGS_ERROR;
        out[n++] = '0' + lo;
        if (hi == 15 && i == len - 1)
            break;
        if (hi > 9 || n >= OGS_MAX_IMSI_BCD_LEN)
            return OGS_ERROR;
        out[n++] = '0' + hi;
    }
    if (n < 5 || n > 15)
        return OGS_ERROR;
    memcpy(digits, out, n + 1);
    return OGS_OK;
}


bool mme_s10_peer_authorizes(const mme_s10_peer_t *peer,
        const char *imsi, const char *apn)
{
    int i;
    if (!peer || !imsi || !apn || !*imsi || !*apn ||
            !peer->authorized_apn[0] ||
            ogs_strcasecmp(peer->authorized_apn, apn) ||
            peer->num_authorized_imsi <= 0 ||
            peer->num_authorized_imsi > MME_S10_MAX_AUTHORIZED_IMSI)
        return false;
    for (i = 0; i < peer->num_authorized_imsi; i++)
        if (!strcmp(peer->authorized_imsi[i], imsi))
            return true;
    return false;
}


int mme_s10_collect_eplmns(ogs_list_t *peers,
        const ogs_plmn_id_t *serving, const char *imsi, const char *apn,
        ogs_plmn_id_t out[OGS_NAS_MAX_PLMN])
{
    mme_s10_peer_t *peer;
    int count = 0, i, j;
    if (!peers || !serving || !out || !imsi || !apn)
        return 0;
    ogs_list_for_each(peers, peer) {
        if (!peer->experimental_handover || !peer->equivalent_plmn ||
                peer->prepare_only ||
                !mme_s10_peer_authorizes(peer, imsi, apn) ||
                peer->num_of_tai <= 0 ||
                peer->num_of_tai > OGS_MAX_NUM_OF_TAI)
            continue;
        for (i = 0; i < peer->num_of_tai; i++) {
            const ogs_plmn_id_t *candidate = &peer->tai[i].plmn_id;
            if (!memcmp(serving, candidate, OGS_PLMN_ID_LEN))
                continue;
            for (j = 0; j < count; j++)
                if (!memcmp(&out[j], candidate, OGS_PLMN_ID_LEN))
                    break;
            if (j != count)
                continue;
            if (count == OGS_NAS_MAX_PLMN)
                return count;
            out[count++] = *candidate;
        }
    }
    return count;
}

int mme_s10_ue_eplmns(mme_ue_t *ue,
        ogs_plmn_id_t out[OGS_NAS_MAX_PLMN])
{
    mme_sess_t *sess;
    if (!ue)
        return 0;
    sess = mme_sess_first(ue);
    if (!sess || mme_sess_next(sess) || !sess->session ||
            !sess->session->name)
        return 0;
    return mme_s10_collect_eplmns(&mme_self()->s10_peer_list,
            &ue->tai.plmn_id, ue->imsi_bcd, sess->session->name, out);
}

/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "amf/context.h"
#include "amf/ngap-build.h"
#include "core/abts.h"

static void eplmn_policy_and_mrl(abts_case *tc, void *data)
{
    amf_context_t *ctx = amf_self();
    int saved_count = ctx->num_of_eplmn_policy;
    amf_eplmn_policy_t saved = ctx->eplmn_policy[0];
    amf_eplmn_policy_t *p = &ctx->eplmn_policy[0];
    amf_ue_t ue = {0};
    ran_ue_t ran = {0};
    ogs_plmn_id_t a, b, c, out[OGS_NAS_MAX_PLMN], decoded;
    ogs_nas_plmn_list_t nas;
    NGAP_MobilityRestrictionList_t *mrl;
    ogs_plmn_id_build(&a, 999, 70, 2);
    ogs_plmn_id_build(&b, 999, 71, 2);
    ogs_plmn_id_build(&c, 999, 71, 3);
    memset(p, 0, sizeof(*p));
    ctx->num_of_eplmn_policy = 1;
    p->serving_plmn = a;
    p->num_of_plmn = 2;
    p->plmn[0] = b;
    p->plmn[1] = c;
    p->num_of_supi = 1;
    ogs_cpystrn(p->supi[0], "imsi-999703746000006", sizeof(p->supi[0]));
    ue.supi = p->supi[0];
    ue.nr_tai.plmn_id = a;
    ue.rat_restrictions = OpenAPI_list_create();
    ABTS_INT_EQUAL(tc, 0, amf_ue_eplmns(&ue, &a, out));
    ue.security_context_available = 1;
    ue.nas.amf.ksi = 1;
    ABTS_INT_EQUAL(tc, 2, amf_ue_eplmns(&ue, &a, out));
    ABTS_INT_EQUAL(tc, 0, amf_ue_eplmns(&ue, &b, out));
    ABTS_TRUE(tc, amf_ue_build_eplmn_nas(&ue, &nas));
    ABTS_INT_EQUAL(tc, 6, nas.length);
    ogs_nas_to_plmn_id(&decoded, &nas.nas_plmn_id[1]);
    ABTS_INT_EQUAL(tc, 0, memcmp(&decoded, &c, OGS_PLMN_ID_LEN));
    ABTS_TRUE(tc, ngap_mrl_needed(&ran, &ue, &a, true));
    OpenAPI_list_add(ue.rat_restrictions, (void *)(intptr_t)OpenAPI_rat_type_EUTRA);
    mrl = ngap_build_mobility_restriction_list(&ran, &ue, &a);
    ogs_assert(mrl && mrl->equivalentPLMNs && mrl->rATRestrictions);
    ABTS_INT_EQUAL(tc, 2, mrl->equivalentPLMNs->list.count);
    ABTS_INT_EQUAL(tc, 0, memcmp(mrl->servingPLMN.buf, &a, OGS_PLMN_ID_LEN));
    ABTS_INT_EQUAL(tc, 0, memcmp(mrl->equivalentPLMNs->list.array[0]->buf,
                &b, OGS_PLMN_ID_LEN));
    ABTS_INT_EQUAL(tc, 3, mrl->rATRestrictions->list.count);
    ASN_STRUCT_FREE(asn_DEF_NGAP_MobilityRestrictionList, mrl);
    ABTS_TRUE(tc, !ngap_mrl_needed(&ran, &ue, &a, false));
    ue.supi = "imsi-999703746000007";
    ABTS_TRUE(tc, !amf_ue_build_eplmn_nas(&ue, &nas));
    ABTS_TRUE(tc, ngap_mrl_needed(&ran, &ue, &a, false));
    mrl = ngap_build_mobility_restriction_list(&ran, &ue, &a);
    ABTS_TRUE(tc, !mrl->equivalentPLMNs);
    ABTS_INT_EQUAL(tc, 1, mrl->rATRestrictions->list.count);
    ASN_STRUCT_FREE(asn_DEF_NGAP_MobilityRestrictionList, mrl);
    OpenAPI_list_free(ue.rat_restrictions);
    ctx->eplmn_policy[0] = saved;
    ctx->num_of_eplmn_policy = saved_count;
}

static void eplmn_parse(abts_case *tc, void *data)
{
    const char *cases[] = {
        "serving_plmn: {mcc: '999', mnc: '70'}\nplmn: [{mcc: '999', mnc: '71'}]\nauthorized_supi: ['imsi-999703746000006']\n",
        "serving_plmn: {mcc: '999', mnc: '70'}\nplmn: [{mcc: '999', mnc: '70'}]\nauthorized_supi: ['imsi-999703746000006']\n",
        "serving_plmn: {mcc: '999', mnc: '70'}\nplmn: [{mcc: '999', mnc: '71'}]\n",
        "serving_plmn: {mcc: '99', mnc: '70'}\nplmn: [{mcc: '999', mnc: '71'}]\nauthorized_supi: ['imsi-999703746000006']\n",
        "serving_plmn: {mcc: '999', mnc: '70'}\nplmn: [{mcc: '999', mnc: '71'}, {mcc: '999', mnc: '71'}]\nauthorized_supi: ['imsi-999703746000006']\n",
    };
    int i;
    for (i = 0; i < OGS_ARRAY_SIZE(cases); i++) {
        yaml_parser_t parser;
        yaml_document_t document;
        ogs_yaml_iter_t iter;
        amf_eplmn_policy_t p;
        ogs_assert(yaml_parser_initialize(&parser));
        yaml_parser_set_input_string(&parser,
                (const unsigned char *)cases[i], strlen(cases[i]));
        ogs_assert(yaml_parser_load(&parser, &document));
        ogs_yaml_iter_init(&iter, &document);
        ABTS_INT_EQUAL(tc, i == 0 ? OGS_OK : OGS_ERROR,
                amf_eplmn_parse_policy(&iter, &p));
        yaml_document_delete(&document);
        yaml_parser_delete(&parser);
    }
}

abts_suite *test_amf_eplmn(abts_suite *suite)
{
    suite = ADD_SUITE(suite)
    abts_run_test(suite, eplmn_policy_and_mrl, NULL);
    abts_run_test(suite, eplmn_parse, NULL);
    return suite;
}

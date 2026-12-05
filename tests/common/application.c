/*
 * Copyright (C) 2019,2020 by Sukchan Lee <acetcom@gmail.com>
 *
 * This file is part of Open5GS.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

#include "test-config-private.h"
#include "test-common.h"

static void run(int argc, const char *const argv[],
        const char *name, void (*init)(const char * const argv[]))
{
    int rv;
    bool user_config;

    /* '-f sample-XXXX.conf -e error' is always added */
    const char *argv_out[argc+5], *new_argv[argc+5];
    int argc_out;

    char conf_file[OGS_MAX_FILEPATH_LEN];
    
    user_config = false;
    for (argc_out = 0; argc_out < argc; argc_out++) {
        if (strcmp("-c", argv[argc_out]) == 0) {
            user_config = true; 
        }
        argv_out[argc_out] = argv[argc_out];
    }
    argv_out[argc_out] = NULL;

    if (!user_config) {
        /* buildroot/configs/XXX-conf.yaml */
        ogs_snprintf(conf_file, sizeof conf_file, "%s%s",
            MESON_BUILD_ROOT OGS_DIR_SEPARATOR_S
            "configs" OGS_DIR_SEPARATOR_S, name);
        argv_out[argc_out++] = "-c";
        argv_out[argc_out++] = conf_file;
        argv_out[argc_out] = NULL;
    }

    /* buildroot/src/open5gs-main */
    argv_out[0] = MESON_BUILD_ROOT OGS_DIR_SEPARATOR_S 
            "src" OGS_DIR_SEPARATOR_S "open5gs-main";

    rv = abts_main(argc_out, argv_out, new_argv);
    ogs_assert(rv == OGS_OK);

    (*init)(new_argv);
}

void test_app_run(int argc, const char *const argv[],
        const char *name, void (*init)(const char * const argv[]))
{
    int rv;

    run(argc, argv, name, init);

    rv = ogs_app_parse_local_conf("test");
    ogs_assert(rv == OGS_OK);

    test_context_init();

    rv = test_context_parse_config();
    ogs_assert(rv == OGS_OK);
}

#define MAX_CHILD_PROCESS               32
#define OGS_ARG_MAX                     256

static ogs_proc_t process[MAX_CHILD_PROCESS];
static char process_name[MAX_CHILD_PROCESS][32];
static int process_num = 0;

/* Only the log drain and wait run in the worker. The process slot and
 * command line are owned by the caller until fork/exec has consumed
 * them; no worker receives a pointer into a returning stack frame. */
static void child_main(void *data)
{
    ogs_proc_t *current = data;
    const char *name = process_name[current - process];
    FILE *out = ogs_proc_stdout(current);
    char buf[OGS_HUGE_LEN];
    int ret, out_return_code = 0;

    ogs_assert(out);
    while (fgets(buf, sizeof(buf), out)) {
        printf("[%s:%d] %s", name, current->index, buf);
        fflush(stdout);
    }

    ret = ogs_proc_join(current, &out_return_code);
    ogs_assert(ret == OGS_OK);
    if (out_return_code != 0)
        ogs_error("Test NF %s[%d] exited with code %d",
                name, current->index, out_return_code);
    ogs_assert(out_return_code == 0);

    ret = ogs_proc_destroy(current);
    ogs_assert(ret == OGS_OK);
}

ogs_thread_t *test_child_create(const char *name, int index, const char *const argv[])
{
    ogs_thread_t *child;
    ogs_proc_t *current;
    const char *commandLine[OGS_ARG_MAX];
    int i = 0;
    char command[OGS_MAX_FILEPATH_LEN];

    ogs_assert(process_num < MAX_CHILD_PROCESS);
    current = &process[process_num];
    ogs_cpystrn(process_name[process_num], name,
            sizeof(process_name[process_num]));
    /* ogs_proc_join() owns and frees nf_name; static metadata is kept
     * separately for logging and matching after the child has exited. */
    current->nf_name = ogs_strdup(process_name[process_num]);
    ogs_assert(current->nf_name);
    current->index = index;

    while (i < OGS_ARG_MAX - 1 && argv[i]) {
        commandLine[i] = argv[i];
        i++;
    }
    ogs_assert(!argv[i]);
    commandLine[i] = NULL;

    ogs_snprintf(command, sizeof(command), "%s%s%s%sd",
            MESON_BUILD_ROOT OGS_DIR_SEPARATOR_S "src" OGS_DIR_SEPARATOR_S,
            name, OGS_DIR_SEPARATOR_S "open5gs-", name);
    commandLine[0] = command;

    ogs_assert(ogs_proc_create(commandLine,
                ogs_proc_option_combined_stdout_stderr |
                ogs_proc_option_inherit_environment,
                current) == OGS_OK);
    process_num++;
    child = ogs_thread_create(child_main, current);
    ogs_assert(child);
    /* Preserve the existing stagger for NF startup, not for ownership. */
    ogs_msleep(50);
    return child;
}

void test_child_terminate(void)
{
    int i;
    ogs_proc_t *current = NULL;
    for (i = 0; i < process_num; i++) {
        current = &process[i];

        if (current->stdin_file != 0 &&  current->child != 0) {
            ogs_proc_terminate(current);
        }
    }
}

void test_child_terminate_with_name(char *name, int index)
{
    int i;
    ogs_proc_t *current = NULL;
    for (i = 0; i < process_num; i++) {
        current = &process[i];

        if (!strcmp(process_name[i], name) &&
                current->index == index &&
                current->stdin_file != 0 &&
                current->child != 0) {
                ogs_proc_terminate(current);
                break;
        }
    }
}
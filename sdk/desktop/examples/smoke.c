/* Powered by Citrus. A minimal C ABI lifecycle / query smoke example.
 * Pass an application-owned existing directory for SDK state as argv[1].
 * This fixture exposes no listeners, makes no intentional external requests.
 */
#include "citrus.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void check(int32_t rc, char **error) {
    if (rc != CITRUS_OK) {
        fprintf(stderr, "Citrus error %d: %s\n", (int)rc,
                *error ? *error : "(no detail)");
        citrus_free_string(*error);
        exit(EXIT_FAILURE);
    }
    citrus_free_string(*error);
    *error = NULL;
}

int main(int argc, char **argv) {
    char *error = NULL, *result = NULL;
    const char *yaml = "mixed-port: 0\nmode: rule\nlog-level: warning\n"
                       "dns:\n  enable: false\n"
                       "tun:\n  enable: false\n"
                       "proxy-groups:\n  - name: Example\n    type: select\n"
                       "    proxies: [DIRECT, REJECT]\n"
                       "rules:\n  - MATCH,Example\n";
    if (argc != 2 || citrus_abi_version() != 1) return EXIT_FAILURE;
    check(citrus_initialize(argv[1], &error), &error);
    check(citrus_validate_config(yaml, &error), &error);
    check(citrus_start(yaml, -1, &error), &error);
    check(citrus_select_proxy("Example", "DIRECT", &error), &error);
    check(citrus_proxies(&result, &error), &error);
    if (!result || !strstr(result, "Example")) {
        citrus_free_string(result);
        return EXIT_FAILURE;
    }
    puts(result);
    citrus_free_string(result);
    result = NULL;
    check(citrus_stop(&error), &error);
    check(citrus_state(&result, &error), &error);
    if (!result || strcmp(result, "stopped")) {
        citrus_free_string(result);
        return EXIT_FAILURE;
    }
    citrus_free_string(result);
    return EXIT_SUCCESS;
}

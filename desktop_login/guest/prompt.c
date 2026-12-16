// SPDX-License-Identifier: GPL-3.0-only
// Test-only synchronization for the isolated guest's XDM conversation.
// Never inspect the response or decide whether authentication succeeded.
#include <fcntl.h>
#include <security/pam_modules.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int prompt(int count, const struct pam_message **messages,
                  struct pam_response **responses, void *data) {
    const struct pam_conv *xdm = data;
    if (count != 1 || messages[0]->msg_style != PAM_PROMPT_ECHO_OFF ||
        strcmp(messages[0]->msg, "Please enter the PIN: ") != 0)
        return PAM_CONV_ERR;
    int fd = open("/run/hidden", O_WRONLY | O_CLOEXEC | O_NOFOLLOW | O_CREAT | O_EXCL, 0600);
    if (fd < 0)
        return PAM_CONV_ERR;
    int status = xdm->conv(count, messages, responses, xdm->appdata_ptr);
    unlink("/run/hidden");
    close(fd);
    return status;
}

static void release(pam_handle_t *handle, void *data, int status) {
    free(data);
}

PAM_EXTERN int pam_sm_authenticate(pam_handle_t *handle, int flags, int argc, const char **argv) {
    const void *service, *user, *item;
    if (pam_get_item(handle, PAM_SERVICE, &service) != PAM_SUCCESS || !service ||
        strcmp(service, "xdm") != 0 ||
        pam_get_item(handle, PAM_USER, &user) != PAM_SUCCESS || !user ||
        strcmp(user, "lab") != 0 || access("/run/required", F_OK) != 0 ||
        pam_get_item(handle, PAM_CONV, &item) != PAM_SUCCESS || !item)
        return PAM_SYSTEM_ERR;
    struct pam_conv *xdm = malloc(sizeof(*xdm));
    if (!xdm)
        return PAM_BUF_ERR;
    *xdm = *(const struct pam_conv *)item;
    if (pam_set_data(handle, "n15-guest", xdm, release) != PAM_SUCCESS) {
        free(xdm);
        return PAM_SYSTEM_ERR;
    }
    const struct pam_conv guarded = {prompt, xdm};
    if (pam_set_item(handle, PAM_CONV, &guarded) != PAM_SUCCESS)
        return PAM_SYSTEM_ERR;
    return PAM_IGNORE;
}

PAM_EXTERN int pam_sm_setcred(pam_handle_t *handle, int flags, int argc, const char **argv) {
    return PAM_IGNORE;
}

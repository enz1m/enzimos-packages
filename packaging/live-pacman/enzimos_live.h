/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef ALPM_ENZIMOS_LIVE_H
#define ALPM_ENZIMOS_LIVE_H

#include "alpm.h"

int alpm_enzimos_live_component(alpm_handle_t *handle, const char *name);
int alpm_enzimos_live_review(alpm_handle_t *handle, const char *digest);
int _alpm_live_enabled(alpm_handle_t *handle);
const char *_alpm_live_pin(alpm_handle_t *handle, alpm_pkg_t *pkg, const char *path);
const char *_alpm_live_pinned(alpm_handle_t *handle, alpm_pkg_t *pkg);
int _alpm_live_begin(alpm_handle_t *handle);
int _alpm_live_finish(alpm_handle_t *handle, int success);
void _alpm_live_free(alpm_list_t *pins);

#endif

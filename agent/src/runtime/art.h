#ifndef ADH_AGENT_RUNTIME_ART_H
#define ADH_AGENT_RUNTIME_ART_H

#ifdef __cplusplus
extern "C" {
#endif

void adh_cmd_art_dexfiles(int fd, const char *id);
void adh_cmd_art_dexfiles_paged(int fd, const char *id, int offset, int limit);

#ifdef __cplusplus
}
#endif

#endif

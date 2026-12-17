#ifndef MAILVAULT_H
#define MAILVAULT_H
int mailvault_run(const char *maildir, int smtp_port, int imap_port,
                  const char *cert, const char *key);
#endif

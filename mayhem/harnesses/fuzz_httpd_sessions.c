/* Clears the login session table of httpd/sessions.c (a fresh boot). Kept in
 * its own unit because sessions.h and the bench declare the table differently. */
#include <string.h>
#include "rtl837x_common.h"
#include "sessions.h"

void fuzz_httpd_reset_sessions(void)
{
	memset(session_id, 0, sizeof(session_id));
	memset(last_session_use, 0, sizeof(last_session_use));
}

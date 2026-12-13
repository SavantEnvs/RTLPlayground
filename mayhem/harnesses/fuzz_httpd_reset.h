/* Shared by fuzz_httpd.c and fuzz_net.c, after they include upstream's
 * httpd bench (test/test_httpd_tx.c). */
#include <stddef.h>
#include <stdint.h>

/* Globals of httpd.c the bench does not reset: put them back to their boot
 * values so each input starts from a freshly booted web server. */
extern uint32_t uptr;
extern uint16_t write_len, slen, o_idx, sent_len, len_left, cont_len, pre_acc;
extern uint16_t content_length, bindex, short_parsed;
extern uint32_t cont_addr, max_upload, now;
extern uint8_t outbuf[], boundary[], config_buf[], entry, config_upload, verify_crc;
extern uint8_t postbody_endpoint;
extern uint8_t *content_type;
extern uint8_t *session;

#define CONFIG_UPLOAD_BUF (CONFIG_LEN + 384)	/* as httpd.c */
void fuzz_httpd_reset_sessions(void);	/* fuzz_httpd_sessions.c */

static void reset_server(void)
{
	uptr = 0; write_len = 0; slen = 0; o_idx = 0; sent_len = 0; len_left = 0;
	cont_len = 0; pre_acc = 0; content_length = 0; bindex = 0; short_parsed = 0;
	cont_addr = 0; max_upload = 0; now = 0; entry = 0; config_upload = 0;
	verify_crc = 0; postbody_endpoint = 0; content_type = 0; session = 0;
	memset(outbuf, 0, TCP_OUTBUF_SIZE);
	memset(boundary, 0, 72);
	memset(config_buf, 0, CONFIG_UPLOAD_BUF);
	fuzz_httpd_reset_sessions();
	session_timeout = 3600;	/* SESSION_TIMEOUT_DEFAULT, private to httpd.c */
	fake_now = 0;
	cli_urgp = 0;
	flash_written_len = 0;
	flash_write_bad = flash_writes_past_area = 0;
}


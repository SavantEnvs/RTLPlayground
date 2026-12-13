/*
 * fuzz_httpd — HTTP requests to the switch's management web server.
 *
 * Drives the UNMODIFIED httpd/httpd.c, httpd/sessions.c and uip/uip.c through
 * uip_input(), exactly as rtlplayground.c's handle_rx() does for a TCP/IPv4
 * frame. The environment below those modules (flash, console, JSON page
 * senders, the simulated TCP client) is upstream's own host bench,
 * test/test_httpd_tx.c, included here with its main() renamed.
 *
 * Input layout:
 *   byte 0      bit 0: start with an authenticated session (as after a login);
 *               bits 1-3: extra uip_periodic() rounds after each segment
 *   bytes 1..   the request stream; the two-byte marker 0xff 0xfe splits it
 *               into separate TCP segments (at most 32, each <= the MSS).
 */
#define main rtlp_httpd_bench_main
#include "../../test/test_httpd_tx.c"
#undef main

#include <stddef.h>
#include <stdint.h>

#include "fuzz_httpd_reset.h"

#define MAX_SEGS 32

void fuzz_uip_reset_statics(void);	/* uip_unit.c */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 1)
		return 0;
	uint8_t flags = data[0];
	data++; size--;

	reset_server();
	fuzz_uip_reset_statics();	/* TCP ISS, IP ID, timer prescalers, ... */
	login_session_start();	/* uip_init + httpd_init + SYN/ACK handshake */
	authenticated = flags & 1;
	int rounds = (flags >> 1) & 7;

	size_t pos = 0;
	for (int seg = 0; seg < MAX_SEGS && pos < size; seg++) {
		size_t end = pos;
		while (end < size && !(end + 1 < size && data[end] == 0xff && data[end + 1] == 0xfe))
			end++;
		size_t len = end - pos;
		if (len > MSS_FULL)
			len = MSS_FULL;
		if (len)
			client_send(TCP_ACK | TCP_PSH, (const char *)data + pos, (int)len);
		pos = end + 2;
		client_ack(MSS_FULL);
		run_periodic(1 + rounds);
		fake_now += 100;
	}
	return 0;
}

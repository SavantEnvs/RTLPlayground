/*
 * fuzz_stp — BPDUs received on switch ports (rtl837x_stp.c stp_in()),
 * interleaved with the STP timers, as rtlplayground.c's handle_rx() and main
 * loop drive them.
 *
 * The UNMODIFIED rtl837x_stp.c / rtl837x_stp_cli.c are linked against
 * upstream's own STP simulator environment (test/stp/stp_sim.c, included with
 * its main() renamed; built with -fpack-struct=1 as test/stp/Makefile does).
 *
 * Input: a sequence of records
 *   byte 0      timer ticks to run after the frame
 *   bytes 1-2   frame length (big endian), clipped to what is left
 *   bytes 3..   the frame as received into uip_buf (RTL CPU tag included)
 * handle_rx() calls stp_in() only for frames to 01:80:c2:00:00:00, so other
 * frames are not delivered.
 */
#define main rtlp_stp_sim_main
#include "../../test/stp/stp_sim.c"
#undef main

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	reset_all();		/* stp_defaults() + stp_setup(), all simulator state cleared */
	links_set(0x1ff);
	tick(1);
	while (size >= 3) {
		uint8_t steps = data[0];
		size_t len = ((size_t)data[1] << 8) | data[2];
		data += 3; size -= 3;
		if (len > size)
			len = size;
		if (len <= UIP_CONF_BUFFER_ALLOC_SIZE && len >= 6
		    && !memcmp(data, "\x01\x80\xc2\x00\x00\x00", 6)) {
			memset(uip_buf, 0, sizeof(uip_buf));
			memcpy(uip_buf, data, len);
			uip_len = (uint16_t)len;
			stp_in();
		}
		data += len; size -= len;
		tick(steps);
	}
	return 0;
}

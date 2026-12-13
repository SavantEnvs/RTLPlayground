/*
 * fuzz_lacp — LACPDUs received on switch ports (rtl837x_lacp.c lacp_in()),
 * interleaved with the LACP timers, as rtlplayground.c's handle_rx() and main
 * loop drive them.
 *
 * The UNMODIFIED rtl837x_lacp.c is linked against upstream's own host bench
 * environment (test/test_lacp.c, included with its main() renamed).
 *
 * Input: a sequence of records
 *   byte 0      low nibble: timer ticks to run after the frame
 *   bytes 1-2   frame length (big endian), clipped to what is left
 *   bytes 3..   the frame as received into uip_buf (RTL CPU tag included)
 * handle_rx() calls lacp_in() only for frames to 01:80:c2:00:00:02, so other
 * frames are not delivered.
 */
#define main rtlp_lacp_bench_main
#include "../../test/test_lacp.c"
#undef main

extern uint16_t lacp_partner_key[10], lacp_partner_port[10], lacp_partner_sys_prio[10];
extern uint16_t lacp_partner_port_prio[10], lacp_periodic[10], lacp_timeout[10];
extern uint16_t lacp_rx_count[10], lacp_link_last;

static void fresh_switch(void)
{
	memset(lacp_rx_state, 0, sizeof(uint8_t) * 10);
	memset(lacp_partner_state, 0, sizeof(uint8_t) * 10);
	memset(lacp_partner_sys, 0, sizeof(uint8_t) * 10 * MAC_ADDR_LEN);
	memset(lacp_partner_key, 0, sizeof(lacp_partner_key));
	memset(lacp_partner_port, 0, sizeof(lacp_partner_port));
	memset(lacp_partner_sys_prio, 0, sizeof(lacp_partner_sys_prio));
	memset(lacp_partner_port_prio, 0, sizeof(lacp_partner_port_prio));
	memset(lacp_periodic, 0, sizeof(lacp_periodic));
	memset(lacp_timeout, 0, sizeof(lacp_timeout));
	memset(lacp_rx_count, 0, sizeof(lacp_rx_count));
	lacp_link_last = 0;
	memset(hw_members_lag, 0, sizeof(hw_members_lag));
	memset(last_tx, 0, sizeof(last_tx));
	memset(tx_count, 0, sizeof(tx_count));
	ticks = 0;
	hw_links = 0x03ff;
	lacp_init();
	lacp_lag_set(0, 0x0003);
	lacp_lag_set(1, 0x00f0);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	fresh_switch();
	while (size >= 3) {
		uint8_t steps = data[0] & 0x0f;
		size_t len = ((size_t)data[1] << 8) | data[2];
		data += 3; size -= 3;
		if (len > size)
			len = size;
		if (len <= UIP_CONF_BUFFER_ALLOC_SIZE && len >= 6
		    && !memcmp(data, "\x01\x80\xc2\x00\x00\x02", 6)) {
			memset(uip_buf, 0, sizeof(uip_buf));
			memcpy(uip_buf, data, len);
			uip_len = (uint16_t)len;
			lacp_in();
		}
		data += len; size -= len;
		step(steps);
	}
	return 0;
}

/*
 * fuzz_igmp — IPv4 multicast frames trapped to the CPU, as handed to
 * igmp_packet_handler() by rtlplayground.c's handle_rx().
 *
 * The UNMODIFIED rtl837x_igmp.c is linked against upstream's own host bench
 * environment (test/test_igmp.c, included with its main() renamed): register
 * file, VLAN/PVID/LAG/STP/link-state leaves of a 9-port RTL8373.
 *
 * Input: the received frame as the NIC delivers it into uip_buf (RTL CPU tag
 * included; the tag's port mask names the ingress port). handle_rx() calls
 * the handler for frames to 01:00:5e:xx:xx:xx, so frames to any other
 * destination are rejected as that caller's precondition.
 */
#define main rtlp_igmp_bench_main
#include "../../test/test_igmp.c"
#undef main

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	/* The NIC never delivers more than the buffer holds. */
	if (size < 3 || size > UIP_CONF_BUFFER_ALLOC_SIZE)
		return -1;
	if (data[0] != 0x01 || data[1] != 0x00 || data[2] != 0x5e)
		return -1;

	/* Fresh switch each input: no router ports learned, defaults restored. */
	for (int i = 0; i < 16; i++)
		pvid[i] = 1;
	memset(stp_state, 0, sizeof(stp_state));
	memset(lag_members, 0, sizeof(lag_members));
	stp_enabled = false;
	link_up = 0x3ff;
	iso_block = 0;
	machine_detected.isRTL8373 = 1;
	igmp_setup();
	igmp_enable();

	memset(uip_buf, 0, sizeof(uip_buf));
	memcpy(uip_buf, data, size);
	uip_len = (uint16_t)size;
	igmp_packet_handler();
	return 0;
}

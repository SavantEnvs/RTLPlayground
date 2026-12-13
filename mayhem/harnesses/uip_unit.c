/*
 * uip_unit — upstream's UNMODIFIED uip/uip.c, built into this unit so the
 * harnesses can reset the file-static state uip_init() leaves alone: the TCP
 * initial sequence number (advanced by every uip_periodic() pass), the IP ID
 * counter, the retransmit/idle timer prescalers and the fragment-drop log
 * window. Without the reset, a SYN-ACK's sequence number (and so whether an
 * input completes the handshake) would depend on every earlier input.
 */
#include "../../uip/uip.c"

void fuzz_uip_reset_statics(void)
{
	memset(iss, 0, sizeof(iss));
	ipid = 0;
	uip_rto_prescale = 0;
	uip_rto_age = 0;
#if UIP_IDLE_TIMEOUT
	uip_idle_prescale = 0;
	uip_idle_age = 0;
#endif
#if UIP_ACTIVE_OPEN
	lastport = 0;
#endif
#if UIP_LOGGING == 1
	fragdrop_mark = 0;
	fragdrop_count = 0;
#endif
#if UIP_REASSEMBLY
	memset(uip_reassbuf, 0, sizeof(uip_reassbuf));
	memset(uip_reassbitmap, 0, sizeof(uip_reassbitmap));
	uip_reasslen = 0;
	uip_reassflags = 0;
	uip_reasstmr = 0;
#endif
	c = 0;
	tmp16 = 0;
	memset(uip_conns, 0, sizeof(uip_conns));
#if UIP_UDP
	memset(uip_udp_conns, 0, sizeof(uip_udp_conns));
#endif
}

/*
 * fuzz_net — raw ARP/IPv4 frames received by the switch CPU, dispatched as
 * rtlplayground.c's handle_rx() does: ARP to uip_arp_arpin(), IPv4 to
 * uip_arp_ipin() + uip_input() (+ uip_split_output() for a reply). This
 * reaches uIP's IP/ICMP/TCP/UDP input, the web server on TCP/80 and the UDP
 * clients behind udp_apps.c: DHCP (port 68), DNS and NTP replies.
 *
 * The UNMODIFIED uip/uip.c, uip_arp.c, uip-split.c, httpd/, udp_apps.c,
 * dhcp.c, dns.c, ntp.c and syslog.c are linked against upstream's own httpd
 * bench environment (test/test_httpd_tx.c, included with its main() renamed
 * and its udp_callbacks() stub renamed so the firmware's real one is used).
 *
 * Input: byte 0 = rx_headers[1] (the NIC's RX flags, e.g. a bad-L4-checksum
 * mark), then records of 2-byte big-endian length + frame (RTL CPU tag and
 * VLAN tag included, as the NIC delivers it); after each frame, the
 * periodic TCP/UDP polls run once, as the main loop does.
 */
#define main rtlp_httpd_bench_main
#define udp_callbacks rtlp_bench_udp_callbacks
#include "../../test/test_httpd_tx.c"
#undef udp_callbacks
#undef main
#include "fuzz_httpd_reset.h"
#include "uip_arp.h"
#include "dhcp.h"
#include "dns.h"
#include "ntp.h"

extern struct dhcp_state dhcp_state;
void uip_split_output(void);
void fuzz_uip_reset_statics(void);	/* uip_unit.c */
void fuzz_uip_arp_reset_statics(void);	/* uip_arp_unit.c */
extern uint8_t rx_headers[];

/* rtlplayground.c's struct eth_in: dst, src, RTL tag, VLAN tag, EtherType.
 * The EtherType is compared byte-wise: which HTONS() a host translation unit
 * gets depends on whether it saw <endian.h> before uip.h. */
#define ETH_IN_LEN	(6 + 6 + RTL_TAG_SIZE + VLAN_TAG_SIZE + 2)
#define ETHERTYPE_IS(t)	(uip_buf[ETH_IN_LEN - 2] == ((t) >> 8) && uip_buf[ETH_IN_LEN - 1] == ((t) & 0xff))

static void poll_all(void)
{
	for (int i = 0; i < UIP_CONNS; i++) {
		uip_periodic(i);
		if (uip_len) { uip_split_output(); uip_len = 0; }
	}
	for (int i = 0; i < UIP_UDP_CONNS; i++) {
		uip_udp_periodic(i);
		if (uip_len) uip_len = 0;
	}
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 1)
		return 0;
	uint8_t rxflags = data[0];
	data++; size--;

	/* A freshly booted switch with DHCP running and a DNS lookup pending. */
	reset_server();
	memset(&dhcp_state, 0, sizeof(dhcp_state));
	memset(&dns_state, 0, sizeof(dns_state));
	memset(&ntp_state, 0, sizeof(ntp_state));
	fuzz_uip_reset_statics();	/* TCP ISS, IP ID, timer prescalers, ... */
	fuzz_uip_arp_reset_statics();
	uip_init();
	uip_arp_init();
	httpd_init();
	{	/* Static addressing as rtlplayground.c boots it (host, gateway,
		 * netmask), on 10.0.0.0/24, in network byte order (see
		 * ETHERTYPE_IS). A DHCP ACK rewrites all three (dhcp.c), and
		 * uip_init() resets none, so every input sets them again. */
		uint8_t *h = (uint8_t *)uip_hostaddr;
		uint8_t *g = (uint8_t *)uip_draddr;
		uint8_t *m = (uint8_t *)uip_netmask;
		h[0] = 10; h[1] = 0; h[2] = 0; h[3] = 1;
		g[0] = 10; g[1] = 0; g[2] = 0; g[3] = 254;
		m[0] = 255; m[1] = 255; m[2] = 255; m[3] = 0;
	}
	dhcp_start();
	dns_init();
	dns_state.server[0][0] = 10; dns_state.server[0][3] = 53;
	strcpy(dns_state.name, "example.com");
	dns_lookup();
	poll_all();		/* sends DHCPDISCOVER and the DNS query */

	while (size >= 2) {
		size_t len = ((size_t)data[0] << 8) | data[1];
		data += 2; size -= 2;
		if (len > size)
			len = size;
		if (len <= UIP_CONF_BUFFER_ALLOC_SIZE && len >= ETH_IN_LEN) {
			memset(uip_buf, 0, sizeof(uip_buf));
			memcpy(uip_buf, data, len);
			uip_len = (uint16_t)len;
			rx_headers[1] = rxflags;
			if (ETHERTYPE_IS(0x0806)) {
				uip_arp_arpin();
			} else if (ETHERTYPE_IS(0x0800)) {
				uip_arp_ipin();
				uip_input();
				if (uip_len)
					uip_split_output();
			}
			uip_len = 0;
			rx_headers[1] = 0;
		}
		data += len; size -= len;
		fake_now += 100;
		poll_all();
	}
	return 0;
}

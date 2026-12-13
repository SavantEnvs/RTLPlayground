/*
 * uip_arp_unit — upstream's UNMODIFIED uip/uip_arp.c, built into this unit so
 * fuzz_net can reset its file-static ARP table and clock: uip_arp_init() only
 * clears the table's IP addresses.
 */
#include "../../uip/uip_arp.c"

void fuzz_uip_arp_reset_statics(void)
{
	memset(arp_table, 0, sizeof(arp_table));
	memset(ipaddr, 0, sizeof(ipaddr));
	i = 0;
	c = 0;
	arptime = 0;
	tmpage = 0;
}

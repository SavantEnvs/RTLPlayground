/*
 * net_env.c — the leaves dhcp.c, dns.c, ntp.c, syslog.c and uip_arp.c need
 * beyond upstream's httpd bench (test/test_httpd_tx.c): console output (to
 * nowhere), the switch's MAC/hostname, and the SFRs get_random_32() fills.
 */
#include <stdint.h>
#include <string.h>
#include "rtl837x_common.h"
#include "rtl837x_sfr.h"
#include "uip.h"

/* rtl837x_sfr.h only declares the SFRs under the shim; this is their storage. */
volatile uint8_t SFR_DATA_24, SFR_DATA_16, SFR_DATA_8, SFR_DATA_0;

extern uint8_t sfr_data[4];

char hostname[24] = "rtlplayground";
struct uip_eth_addr uip_ethaddr = { .addr = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 } };

void print_byte(uint8_t v) { (void)v; }
void print_long(uint32_t v) { (void)v; }
void itoa(uint8_t v) { (void)v; }
void itoa_short(uint16_t v) { (void)v; }
void print_string_x(char *p) { (void)p; }
void print_ip(uint8_t *ptr) { (void)ptr; }
void reg_read_m(uint16_t reg) { (void)reg; memset(sfr_data, 0, 4); }

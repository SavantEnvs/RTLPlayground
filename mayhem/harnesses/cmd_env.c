/*
 * cmd_env.c — the environment cmd_parser.c links against on the host.
 *
 * Reuses upstream's host-test mocks (test/support.c: console sink, serial
 * ring; test/env_tables.c: machine, firmware globals, flash image; and
 * test/hw_mock.c, linked separately: register file and table engine). Those
 * two files also define a few buffers that cmd_parser.c itself owns in the
 * firmware; their copies are renamed here so the firmware's own definitions
 * are the ones every module uses. The remaining leaves (hardware, other
 * subsystems' CLI back ends) are no-ops below.
 */
#define cmd_buffer support_cmd_buffer
#define cmd_history support_cmd_history
#define cmd_history_ptr support_cmd_history_ptr
#define err_status support_err_status
#include "../../test/support.c"
#undef cmd_buffer
#undef cmd_history
#undef cmd_history_ptr
#undef err_status

#define vlan_names env_vlan_names
#define vlan_ptr env_vlan_ptr
#define port_names env_port_names
#define lacp_actor_state env_lacp_actor_state
#define lacp_partner_state env_lacp_partner_state
#define lacp_rx_state env_lacp_rx_state
#define lacp_partner_sys env_lacp_partner_sys
#define lacp_rx_count env_lacp_rx_count
#define lacp_port_lag env_lacp_port_lag
#define lacp_lag_ports env_lacp_lag_ports
#define lacp_agg_sys env_lacp_agg_sys
#define lacp_agg_valid env_lacp_agg_valid
#define lacp_members_last env_lacp_members_last
#include "../../test/env_tables.c"
#undef vlan_names
#undef vlan_ptr
#undef port_names
#undef lacp_actor_state
#undef lacp_partner_state
#undef lacp_rx_state
#undef lacp_partner_sys
#undef lacp_rx_count
#undef lacp_port_lag
#undef lacp_lag_ports
#undef lacp_agg_sys
#undef lacp_agg_valid
#undef lacp_members_last

#include "rtl837x_flash.h"
#include "rtl837x_cabletest.h"
#include "rtl837x_leds.h"
#include "rtl837x_lldp.h"
#include "rtl837x_trap.h"
#include "sfp.h"
#include "dhcp.h"
#include "dns.h"
#include "ntp.h"
#include "syslog.h"
#include "httpd/sessions.h"

extern uint8_t sfr_data[4];

/* globals owned by rtlplayground.c / httpd.c in the firmware */
volatile __xdata uint32_t ticks;
__xdata uint8_t flash_buf[FLASH_BUF_SIZE];
__xdata uint8_t igmpEnabled;
__xdata char passwd[21];
__xdata uint8_t uip_buf[UIP_CONF_BUFFER_ALLOC_SIZE];
__xdata uint16_t uip_len;
__xdata uint8_t sfp_speed[2];
__xdata struct dns_state dns_state;
__xdata struct ntp_state ntp_state;
__xdata struct phy_settings phy_settings;

/* hardware and other subsystems: no-ops */
void cabletest_run(void) { }
void cabletest_show(void) { }
void dhcp_start(void) { }
void dhcp_stop(void) { }
void dns_lookup(void) { }
void dns_show(void) { }
void flash_default_config(void) { }
void flash_read_jedecid(void) { }
void flash_read_security(void) { }
void flash_read_uid(void) { }
void handle_sfp(void) { }
void leds_dump(void) { }
void lldp_shutdown(uint16_t ports) { (void)ports; }
void ntp_show(void) { }
void ntp_show_time(void) { }
void ntp_start(void) { }
void ntp_stop(void) { }
void phy_set_duplex(void) { }
void phy_set_speed(void) { }
void phy_show(uint8_t port) { (void)port; }
void print_phy_data(void) { }
void print_sfr_data(void) { }
void reset_chip(void) { }
void sds_read(uint8_t sds_id, uint8_t page, uint8_t reg) { (void)sds_id; (void)page; (void)reg; memset(sfr_data, 0, 4); }
void sds_write_v(uint8_t sds_id, uint8_t page, uint8_t reg, uint16_t v) { (void)sds_id; (void)page; (void)reg; (void)v; }
void session_init(void) { }
bool sfp_print_info(uint8_t sfp) { (void)sfp; return false; }
void sfr_set_zero(void) { memset(sfr_data, 0, 4); }
void syslog_start(void) { }
void syslog_stop(void) { }
void tcpip_output(void) { }
void trap_rma_set(uint16_t reg, uint8_t act) { (void)reg; (void)act; }
void stp_setup(void) { }
void stp_off(void) { }
void stp_status(void) { }
void stp_port_admin(uint8_t port) { (void)port; }
void stp_prio_apply(void) { }
void stp_port_mcheck(uint8_t port) { (void)port; }
void stp_lag_map(void) { }
void stp_counters_clear(void) { }

/*
 * Boot state. Commands write firmware globals all over the linked modules
 * (addresses, MAC, session timeout, LAG tables, VLAN/port names, DNS/NTP/IGMP
 * state, the flash staging buffer, ...). cmd_env_boot() captures every
 * writable global the cmd-parser link defines (this TU's environment and the
 * firmware modules' own) on its first call, before any input has run, and
 * puts those boot values back on every later call, so each input starts from
 * the same freshly booted switch. The ASIC side (register file, tables) is
 * test/hw_mock.c's, reset by hw_reset(); the static scratch inside
 * rtl837x_igmp.c / rtl837x_lacp.c is reset by igmp_setup() / lacp_init().
 */
#include <stdlib.h>
#include "timer.h"

/* cmd_parser.c */
extern __xdata uint8_t vlan_names[VLAN_NAMES_SIZE];
extern __xdata uint16_t vlan_ptr;
extern __xdata char port_names[9][PORT_NAME_SIZE];
extern __xdata uint8_t gpio_last_value[8];
extern __xdata uint8_t hexvalue[4];
extern __xdata uint8_t cmd_buffer[CMD_BUF_SIZE];
extern __xdata char save_cmd;
extern __xdata uint8_t ip[4];
extern __xdata uint8_t mac_parse_result[6];
extern __xdata uint8_t syslog_port_was_on;
extern __xdata uint8_t cmd_words_len;
extern __xdata uint8_t cmd_words_b[15];
extern __xdata uint8_t cmd_history[CMD_HISTORY_SIZE];
extern __xdata uint16_t cmd_history_ptr;
extern __xdata uint8_t err_status;
extern __xdata uint16_t atoi_results_short;
extern __xdata uint8_t atoi_results_u8;
/* cmd_editor.c */
extern __xdata uint8_t l, cursor, cmd_line_len;
extern __xdata uint8_t current_cmdline[CMD_BUF_SIZE];
extern __xdata uint16_t history_editptr;
/* rtl837x_port.c */
extern __xdata uint32_t l2_head;
extern __xdata struct vlan_settings vlan_settings;
/* rtl837x_stp_cli.c */
extern __xdata uint32_t stp_cli_cost;
extern __xdata uint8_t stp_cli_val;
/* rtl837x_igmp.c */
extern __xdata uint16_t idx;
/* rtl837x_lacp.c */
extern __xdata uint8_t lacp_rxbody;
extern __xdata uint8_t lacp_actor_state[10], lacp_rx_state[10], lacp_partner_state[10];
extern __xdata uint8_t lacp_partner_sys[10][MAC_ADDR_LEN];
extern __xdata uint16_t lacp_partner_key[10], lacp_partner_port[10];
extern __xdata uint16_t lacp_partner_sys_prio[10], lacp_partner_port_prio[10];
extern __xdata uint16_t lacp_periodic[10], lacp_timeout[10];
extern __xdata uint8_t lacp_ntt[10];
extern __xdata uint16_t lacp_lag_ports[LACP_NUM_LAGS];
extern __xdata uint8_t lacp_port_lag[10];
extern __xdata uint8_t lacp_agg_sys[LACP_NUM_LAGS][MAC_ADDR_LEN];
extern __xdata uint8_t lacp_agg_valid[LACP_NUM_LAGS];
extern __xdata uint16_t lacp_members_last[LACP_NUM_LAGS];
extern __xdata uint16_t lacp_scratch_mask;
extern __xdata uint8_t lacp_scratch_flag, lacp_scratch_lag;
extern __xdata uint16_t lacp_rx_count[10];
extern __xdata uint16_t lacp_link_last;

struct boot_var { void *p; size_t n; void *saved; };
#define BV(x) { (void *)&(x), sizeof(x), NULL }
static struct boot_var boot_vars[] = {
	/* this TU: test/support.c */
	BV(sbuf_ptr), BV(sbuf), BV(cmd_available), BV(session_timeout),
	BV(out_buf), BV(out_len),
	/* this TU: test/env_tables.c */
	BV(hex), BV(machine_detected), BV(outbuf), BV(slen), BV(management_vlan),
	BV(cont_len), BV(cont_addr), BV(sfp_pins_last), BV(sfp_options),
	BV(sfp_module_vendor), BV(sfp_module_model), BV(sfp_module_serial),
	BV(hostname), BV(flash_region), BV(syslog_state), BV(dhcp_state),
	BV(stp_enabled), BV(lldp_enabled), BV(lldp_logical_port_status),
	BV(uip_hostaddr), BV(uip_draddr), BV(uip_netmask), BV(uip_ethaddr),
	BV(flash_image), BV(flash_bytes_read),
	BV(root_bridge), BV(stp_dbridge), BV(stp_bpdu_age), BV(stp_dpid),
	BV(stp_lag_mask), BV(stp_tc_count), BV(root_bridge_cost), BV(stp_dcost),
	BV(stp_pcost), BV(stp_ent_of), BV(stp_fwddelay_s), BV(stp_hello_s),
	BV(stp_maxage_s), BV(stp_pflags), BV(stp_pp2p), BV(stp_pprio),
	BV(stp_prio), BV(stp_root_port), BV(stp_rstp), BV(stp_txhold),
	BV(stp_bpdu_filter), BV(stp_pcost_short), BV(stp_root_fwd),
	BV(stp_root_maxage), BV(stp_legacy), BV(stp_link_prev),
	BV(stp_info_while), BV(stp_cnt), BV(stp_tc_secs), BV(sfp_buf),
	BV(lacpEnabled),
	/* this TU: the firmware globals defined above */
	BV(ticks), BV(flash_buf), BV(igmpEnabled), BV(passwd), BV(uip_buf),
	BV(uip_len), BV(sfp_speed), BV(dns_state), BV(ntp_state), BV(phy_settings),
	/* cmd_parser.c */
	BV(vlan_names), BV(vlan_ptr), BV(port_names), BV(gpio_last_value),
	BV(hexvalue), BV(cmd_buffer), BV(save_cmd), BV(ip), BV(mac_parse_result),
	BV(syslog_port_was_on), BV(cmd_words_len), BV(cmd_words_b),
	BV(cmd_history), BV(cmd_history_ptr), BV(err_status),
	BV(atoi_results_short), BV(atoi_results_u8),
	/* cmd_editor.c */
	BV(l), BV(cursor), BV(cmd_line_len), BV(current_cmdline), BV(history_editptr),
	/* rtl837x_port.c, rtl837x_stp_cli.c, rtl837x_igmp.c */
	BV(l2_head), BV(vlan_settings), BV(stp_cli_cost), BV(stp_cli_val), BV(idx),
	/* rtl837x_lacp.c */
	BV(lacp_rxbody), BV(lacp_actor_state), BV(lacp_rx_state),
	BV(lacp_partner_state), BV(lacp_partner_sys), BV(lacp_partner_key),
	BV(lacp_partner_port), BV(lacp_partner_sys_prio), BV(lacp_partner_port_prio),
	BV(lacp_periodic), BV(lacp_timeout), BV(lacp_ntt), BV(lacp_lag_ports),
	BV(lacp_port_lag), BV(lacp_agg_sys), BV(lacp_agg_valid),
	BV(lacp_members_last), BV(lacp_scratch_mask), BV(lacp_scratch_flag),
	BV(lacp_scratch_lag), BV(lacp_rx_count), BV(lacp_link_last),
};

void cmd_env_boot(void)
{
	static int captured;
	for (size_t i = 0; i < sizeof(boot_vars) / sizeof(boot_vars[0]); i++) {
		struct boot_var *b = &boot_vars[i];
		if (!captured) {
			b->saved = malloc(b->n);
			memcpy(b->saved, b->p, b->n);
		} else {
			memcpy(b->p, b->saved, b->n);
		}
	}
	captured = 1;
}

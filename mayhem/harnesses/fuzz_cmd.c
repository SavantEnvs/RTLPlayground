/*
 * fuzz_cmd — the switch's command language (cmd_parser.c).
 *
 * The same text reaches cmd_tokenize()/cmd_parser() three ways in the
 * firmware: a POST /cmd from the web UI (httpd.c -> execute_commands()), the
 * startup configuration read from flash at boot (execute_config()), and the
 * serial console. This target drives the first two with the UNMODIFIED
 * cmd_parser.c and the real setters it calls (port, VLAN, LAG, bandwidth,
 * storm, IGMP, LACP, DNS/NTP/STP CLI), on upstream's host register mock.
 *
 * Input: byte 0 (mod 3) selects the reader — 0: execute_commands() on the
 * NUL-terminated text, 1: execute_config() with the text as the
 * configuration region of flash, 2: the serial console, i.e. the bytes arrive
 * in the UART ring (sbuf) a few at a time, the line editor (cmd_editor.c
 * cmd_edit(): escape sequences, history, cursor moves) assembles lines, and
 * each completed line is tokenized and parsed as rtlplayground.c's idle loop
 * does. The rest is the text / byte stream.
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "rtl837x_common.h"
#include "rtl837x_flash.h"
#include "test/hw_mock.h"

void execute_commands(uint8_t *p);
void execute_config(void);
void out_reset(void);
void cmd_editor_init(void);
void cmd_edit(void);
void cmd_tokenize(void);
void cmd_parser(void);
extern uint8_t sbuf[SBUF_SIZE];
extern volatile uint8_t sbuf_ptr;
extern uint8_t l;		/* cmd_editor.c: ring read pointer */
extern uint8_t cmd_available;
extern uint8_t err_status;

/* rtlplayground.c idle(): run a line the editor completed */
static void console_poll(void)
{
	cmd_edit();
	if (cmd_available) {
		cmd_available = 0;
		cmd_tokenize();
		if (err_status == ERR_OK)
			cmd_parser();
	}
}

static void console_feed(const uint8_t *p, size_t n)
{
	sbuf_ptr = 0;
	memset(sbuf, 0, SBUF_SIZE);
	cmd_editor_init();
	for (size_t i = 0; i < n; i++) {
		/* as rtlplayground.c's isr_serial(): store and advance, no full check */
		sbuf[sbuf_ptr] = p[i];
		sbuf_ptr = (sbuf_ptr + 1) & SBUF_MASK;
		if ((i & 3) == 3)
			console_poll();
	}
	for (int i = 0; i < 4 && l != sbuf_ptr; i++)
		console_poll();
}

extern uint8_t flash_image[CONFIG_LEN];
void cmd_env_boot(void);
void igmp_setup(void);
void lacp_init(void);

static uint8_t text[CONFIG_LEN + 1];

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 1)
		return 0;
	uint8_t mode = data[0] % 3;
	data++; size--;
	/* A POST /cmd body and the config region are both bounded by CONFIG_LEN. */
	if (size > CONFIG_LEN)
		return -1;

	/*
	 * A freshly booted switch for every input: every writable global of the
	 * linked firmware and its environment back to its boot value
	 * (cmd_env.c), the ASIC mock cleared, and the IGMP and LACP engines
	 * re-initialised as rtlplayground.c's boot does (this also resets their
	 * file-static scratch).
	 */
	cmd_env_boot();
	hw_reset();
	lacp_init();
	igmp_setup();
	out_reset();

	if (mode == 0) {
		memcpy(text, data, size);
		text[size] = 0;
		execute_commands(text);
	} else if (mode == 2) {
		console_feed(data, size);
	} else {
		memset(flash_image, 0, CONFIG_LEN);
		memcpy(flash_image, data, size);
		execute_config();
	}
	return 0;
}

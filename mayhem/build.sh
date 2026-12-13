#!/usr/bin/env bash
#
# mayhem/build.sh — build RTLPlayground's fuzz targets and its host test suite.
#
# RTLPlayground is 8051 firmware (SDCC). Upstream's own host test suite (test/)
# compiles the firmware sources UNMODIFIED with a host compiler, behind a
# keyword shim (test/sdcc_shim.h) and hardware mocks; the fuzz targets use the
# same shim and mocks, so the fuzzed code is the firmware source itself, built
# with $SANITIZER_FLAGS and $DEBUG_FLAGS.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
H=mayhem/harnesses

# Host build of the firmware sources, as test/Makefile does it (-O1 also makes
# the firmware's plain `inline` helpers resolve, as there).
# -fno-sanitize=alignment: the firmware targets an 8-bit 8051, which has no
# alignment requirement; it overlays its packet structs (DHCP, IP, BPDU, ...) on
# uip_buf at whatever offset the frame puts them, by design. On the host that
# is reported as misaligned access on every frame, so this one UBSan check is
# off; ASan and the rest of UBSan stay on and halting.
FW_FLAGS=(-std=gnu11 -O1 -w -DRTLP_HOST_TEST -include test/sdcc_shim.h
          -Itest/stub -I. -Ihttpd -Iuip -I"$H/stub" -DSDCC_TOOLCHAIN='"host"')
SAN_RELAX=""
[ -z "$SANITIZER_FLAGS" ] || SAN_RELAX="-fno-sanitize=alignment"

# name -> firmware sources + environment linked with the harness
declare -A SRCS=(
  [fuzz_httpd]="$H/fuzz_httpd.c $H/fuzz_httpd_sessions.c httpd/httpd.c httpd/sessions.c $H/uip_unit.c timer.c"
  [fuzz_cmd]="$H/fuzz_cmd.c $H/cmd_env.c test/hw_mock.c cmd_parser.c cmd_editor.c rtl837x_port.c httpd/page_impl.c httpd/html_out.c machine.c rtl837x_bandwidth.c rtl837x_storm.c dns_cli.c ntp_cli.c rtl837x_stp_cli.c rtl837x_igmp.c rtl837x_lacp.c timer.c"
  [fuzz_igmp]="$H/fuzz_igmp.c rtl837x_igmp.c"
  [fuzz_lacp]="$H/fuzz_lacp.c rtl837x_lacp.c timer.c"
  [fuzz_stp]="$H/fuzz_stp.c rtl837x_stp.c rtl837x_stp_cli.c timer.c"
  [fuzz_net]="$H/fuzz_net.c $H/net_env.c $H/fuzz_httpd_sessions.c httpd/httpd.c httpd/sessions.c $H/uip_unit.c $H/uip_arp_unit.c uip/uip-split.c timer.c udp_apps.c dhcp.c dns.c ntp.c syslog.c"
)
# per-target extra flags: the STP code is built packed, as test/stp/Makefile does
declare -A EXTRA=( [fuzz_stp]="-fpack-struct=1" )

objdir=$(mktemp -d)
trap 'rm -rf "$objdir"' EXIT
# shellcheck disable=SC2086
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.c -o "$objdir/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$objdir/standalone_main.o"

for t in "${!SRCS[@]}"; do
  # shellcheck disable=SC2086
  $CC "${FW_FLAGS[@]}" ${EXTRA[$t]:-} $SANITIZER_FLAGS $SAN_RELAX $DEBUG_FLAGS $LIB_FUZZING_ENGINE \
      ${SRCS[$t]} "$objdir/lsan_off.o" -o "$SRC/$t"
  # shellcheck disable=SC2086
  $CC "${FW_FLAGS[@]}" ${EXTRA[$t]:-} $SANITIZER_FLAGS $SAN_RELAX $DEBUG_FLAGS \
      ${SRCS[$t]} "$objdir/lsan_off.o" "$objdir/standalone_main.o" -o "$SRC/$t-standalone"
done

# Upstream's host test suite, with upstream's own flags (test/Makefile and
# test/stp/Makefile; gcc as they specify). Built here, run by mayhem/test.sh.
TESTS=(test_cmd_editor test_port_tables test_page_json test_httpd_tx test_tick_gate
       test_health_idle test_timer test_cpu_vlan_full test_cpu_vlan_restricted
       test_cpu_vlan_8372 test_nic_rx test_lacp test_igmp test_uip_split)
make -C test -j"$MAYHEM_JOBS" "${TESTS[@]/#/build/}"
make -C test/stp CC=gcc build/stp_sim

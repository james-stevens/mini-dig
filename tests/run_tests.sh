#!/bin/sh
# Functional tests for mini-dig, including live queries to public resolvers.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
DIG=${DIG:-"$ROOT/dig"}
RESOLVER=${RESOLVER:-8.8.8.8}
RESOLVER2=${RESOLVER2:-1.1.1.1}
FAILS=0

pass() { printf 'PASS  %s\n' "$1"; }
fail() { printf 'FAIL  %s\n' "$1"; FAILS=$((FAILS + 1)); }

need_bin() {
	if [ ! -x "$DIG" ]; then
		echo "missing binary: $DIG" >&2
		exit 1
	fi
}

retry_query() {
	# retry_query <outfile> <args...>
	out=$1
	shift
	n=0
	while [ "$n" -lt 4 ]; do
		if "$DIG" "$@" >"$out" 2>&1; then
			return 0
		fi
		n=$((n + 1))
		sleep 1
	done
	return 1
}

expect_grep() {
	name=$1
	file=$2
	pattern=$3
	if grep -E -q -- "$pattern" "$file"; then
		pass "$name"
	else
		fail "$name"
		echo "---- $file ----"
		cat "$file"
		echo "---------------"
	fi
}

expect_not_grep() {
	name=$1
	file=$2
	pattern=$3
	if grep -E -q -- "$pattern" "$file"; then
		fail "$name"
		echo "---- $file ----"
		cat "$file"
		echo "---------------"
	else
		pass "$name"
	fi
}

need_bin
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# Usage / bad option
set +e
"$DIG" -Z >"$TMP/bad.out" 2>&1
bad_status=$?
set -e
if [ "$bad_status" -eq 255 ]; then
	pass "bad option exits 255"
else
	fail "bad option exits 255 (got $bad_status)"
fi
expect_grep "bad option prints usage" "$TMP/bad.out" "Usage: dig <opts> <name>"
expect_grep "usage lists -r" "$TMP/bad.out" "Set RD Flag"
expect_grep "usage lists -S" "$TMP/bad.out" "With DNSSEC"

# Live A lookup via @server (RD is set for @)
if retry_query "$TMP/a.out" @"$RESOLVER" example.com A; then
	expect_grep "A query status NOERROR" "$TMP/a.out" "status: NOERROR"
	expect_grep "A query sets RD with @server" "$TMP/a.out" "flags:.* rd"
	expect_grep "A query returns an A record" "$TMP/a.out" "IN[[:space:]]+A[[:space:]]+[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+"
	expect_not_grep "default query does not enable EDNS" "$TMP/a.out" "EDNS:"
else
	fail "live A query to $RESOLVER"
	cat "$TMP/a.out" || true
fi

# -s does not set RD by default
if retry_query "$TMP/s.out" -s "$RESOLVER" example.com A; then
	expect_grep "-s query prints flags" "$TMP/s.out" "flags:"
	expect_not_grep "-s without -r leaves RD unset" "$TMP/s.out" "flags:.* rd"
else
	fail "live -s query to $RESOLVER"
	cat "$TMP/s.out" || true
fi

# -s with -r sets RD
if retry_query "$TMP/sr.out" -s "$RESOLVER" -r example.com A; then
	expect_grep "-s -r sets RD" "$TMP/sr.out" "flags:.* rd"
	expect_grep "-s -r returns NOERROR" "$TMP/sr.out" "status: NOERROR"
else
	fail "live -s -r query to $RESOLVER"
fi

# Second public resolver, AAAA, short output
if retry_query "$TMP/aaaa.out" +short @"$RESOLVER2" example.com AAAA; then
	expect_grep "AAAA +short returns an IPv6 address" "$TMP/aaaa.out" "[0-9a-fA-F:]+"
	expect_not_grep "AAAA +short omits BIND headers" "$TMP/aaaa.out" "HEADER:"
else
	fail "live AAAA query to $RESOLVER2"
fi

# MX and SOA
if retry_query "$TMP/mx.out" @"$RESOLVER" example.com MX; then
	expect_grep "MX query returns MX" "$TMP/mx.out" "IN[[:space:]]+MX"
else
	fail "live MX query"
fi

if retry_query "$TMP/soa.out" @"$RESOLVER" example.com SOA; then
	expect_grep "SOA query returns SOA" "$TMP/soa.out" "IN[[:space:]]+SOA"
else
	fail "live SOA query"
fi

# TCP
if retry_query "$TMP/tcp.out" +tcp @"$RESOLVER" example.com A; then
	expect_grep "TCP query returns NOERROR" "$TMP/tcp.out" "status: NOERROR"
	expect_grep "TCP query returns an A record" "$TMP/tcp.out" "IN[[:space:]]+A[[:space:]]+[0-9]"
else
	fail "live TCP query"
fi

# EDNS / DNSSEC only when requested
if retry_query "$TMP/dnssec.out" -S @"$RESOLVER" example.com A; then
	expect_grep "-S enables EDNS" "$TMP/dnssec.out" "EDNS:"
	expect_grep "-S sets DNSSEC flag" "$TMP/dnssec.out" "flags: 8000"
else
	fail "live DNSSEC query"
fi

if retry_query "$TMP/edns.out" -z 1232 @"$RESOLVER" example.com A; then
	expect_grep "-z enables EDNS" "$TMP/edns.out" "EDNS:"
	expect_grep "-z leaves DNSSEC flag clear" "$TMP/edns.out" "flags: 0;"
else
	fail "live EDNS bufsize query"
fi

# Nagios mode
set +e
"$DIG" -N @"$RESOLVER" example.com A >"$TMP/nagios.out" 2>&1
nagios_status=$?
set -e
if [ "$nagios_status" -eq 0 ]; then
	pass "nagios mode success exit 0"
else
	fail "nagios mode success exit 0 (got $nagios_status)"
	cat "$TMP/nagios.out"
fi
expect_grep "nagios mode prints DNS OK" "$TMP/nagios.out" "DNS OK:"

set +e
"$DIG" -N @"$RESOLVER" nonexistent-mini-dig-test-xyz.invalid A >"$TMP/nx.out" 2>&1
nx_status=$?
set -e
if [ "$nx_status" -eq 1 ]; then
	pass "nagios NXDOMAIN exit 1"
else
	fail "nagios NXDOMAIN exit 1 (got $nx_status)"
	cat "$TMP/nx.out"
fi
expect_grep "nagios NXDOMAIN message" "$TMP/nx.out" "NXDOMAIN"

# resolv.conf path
if retry_query "$TMP/resolv.out" example.com A; then
	expect_grep "resolv.conf query sets RD" "$TMP/resolv.out" "flags:.* rd"
	expect_grep "resolv.conf query returns NOERROR" "$TMP/resolv.out" "status: NOERROR"
else
	fail "query using /etc/resolv.conf"
	cat "$TMP/resolv.out" || true
fi

if [ "$FAILS" -ne 0 ]; then
	echo "$FAILS test(s) failed"
	exit 1
fi
echo "All tests passed"

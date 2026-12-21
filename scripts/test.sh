#!/bin/bash
# Runs every test. Each live test has its own network, so they run at the same
# time. Run with sudo.
cd "$(dirname "$0")/.."
export PYTHONDONTWRITEBYTECODE=1
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
run() {
    local name=$1; shift
    /opt/aips-venv/bin/python -m pytest -q -p no:cacheprovider --basetemp="$work/$name" "$@" \
        > "$work/$name.log" 2>&1
}
names=(engine manual_block scan_is_blocked detect_mode syn_flood traffic_flows)
pids=()
run engine tests/test_engine.py tests/test_features.py tests/test_ml.py tests/test_dashboard.py & pids+=($!)
for name in "${names[@]:1}"; do
    run "$name" tests/test_live.py -k "$name" & pids+=($!)
done
failed=0
for i in "${!pids[@]}"; do
    wait "${pids[$i]}" || failed=1
    echo "== ${names[$i]}"; cat "$work/${names[$i]}.log"
done
[ $failed = 0 ] && echo "ALL PASSED" || echo "SOME TESTS FAILED"
exit $failed

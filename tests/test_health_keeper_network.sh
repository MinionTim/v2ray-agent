#!/usr/bin/env bash
set -euo pipefail

script="${1:-healthKeeper.sh}"
# Load only the timeout settings and probe function; do not run CLI or change configs.
eval "$(sed -n '/^readonly .*TIMEOUT=/p' "$script")"
eval "$(sed -n '/^check_domestic_tcp() {$/,/^}$/p' "$script")"
eval "$(sed -n '/^check_ip() {$/,/^}$/p' "$script")"

curl() {
    local args=("$@")
    [[ "${args[0]}" == -sS && "${args[1]}" == --connect-timeout && "${args[2]}" == 10 &&
       "${args[3]}" == --max-time && "${args[4]}" == 30 &&
       "${args[9]}" == 'https://villey.cn/check_port?domain=example.com&port=8480' ]] || return 99
    printf '%s' "$mock_http_status"
    return "$mock_curl_exit"
}

check_result() {
    mock_curl_exit=$1
    mock_http_status=$2
    local expected=$3 actual=0
    check_domestic_tcp example.com 8480 >/dev/null || actual=$?
    if [[ "$actual" != "$expected" ]]; then
        echo "FAIL: curl=$1 HTTP=$2 expected=$expected actual=$actual" >&2
        exit 1
    fi
}

check_result 0 200 0
check_result 0 404 0
check_result 0 500 1
check_result 0 503 1
check_result 28 000 1 # Request timeout
check_result 28 200 1 # Timeout after receiving response headers
check_result 6 000 1  # DNS failure
check_result 7 000 1  # Connection failure
check_result 0 000 1
check_result 0 '' 1
check_result 0 invalid 1

# Exercise the actual outside-check branch without network access or config changes.
jq() {
    if [[ "$2" == .inbounds\[0\].port ]]; then
        echo 8480
    else
        echo example.com
    fi
}
sleep() { :; }
should_send_daily_keepalive() { return 1; }
send_msg_by_bot() { notifications=$((notifications + 1)); }
nc() {
    [[ "$*" == '-z -w 10 example.com 8480' ]] || return 99
    return "$mock_nc_exit"
}

CHECK_FAILED=0
CHECK_RETRY_COUNT=0
HTTP_RETRY_COUNT=0
url=''
mock_curl_exit=0
mock_http_status=200
notifications=0
mock_nc_exit=0
check_ip >/dev/null
[[ "$outside_tcp" == '国外: TCP可用' && "$notifications" == 0 ]]

# nc reports a timeout/connection failure with a nonzero exit status.
mock_nc_exit=1
check_ip >/dev/null
[[ "$outside_tcp" == '国外: TCP不可用' && "$notifications" == 1 ]]

echo "healthKeeper network checks passed"

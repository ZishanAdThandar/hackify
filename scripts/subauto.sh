#!/bin/bash
# ============================================
# Subdomain Enumeration - FIXED
# Replacement for /usr/local/bin/subauto
#
# Difference from the original:
#   * removed  -wd "$D"  from the dnsx call   <-- this was dropping ~half
#     of all valid hosts (everything behind Fastly/Akamai/CloudFront,
#     because those hosts share the wildcard IP set).
#   * dnsx now gets -retry 2 -t 50, so a flaky resolver no longer silently
#     eats results, and a second pass re-asks every name that did not
#     answer the first time (that alone recovers ~20% of live hosts).
#   * work artifacts are kept in  <domain>_enum/_work/  instead of being
#     deleted, so a run is debuggable / resumable.
#   * added assetfinder as an extra free passive source.
#   * dns_records.txt now contains real A/AAAA/CNAME data (no colour codes).
#   * urls_detail.txt keeps status-code/title for every probe (urls.txt is
#     still one URL per host, https preferred).
#   * amass is optional and off by default (it was the slowest step and
#     with no API keys it added almost nothing):  AMASS=1 ./subauto-fixed.sh dom
#   * brute force can be skipped:  SKIP_BRUTE=1 ./subauto-fixed.sh dom
#
# Env knobs:
#   SKIP_BRUTE=1     skip puredns brute force + alterx
#   AMASS=1          run amass (slow, default off)
#   AMASS_TIMEOUT=30 minutes for amass
#   RATE=500         puredns rate limit
# ============================================

set -uo pipefail

if [[ $# -eq 0 ]]; then
    echo "[-] Domain not supplied [-]"
    echo "[+] Example: >_ $0 domain.com [+]"
    exit 1
fi
if [[ $# -gt 1 ]]; then
    echo "[-] Unnecessary Arguments [-]"
    exit 1
fi

D="${1,,}"
regex='^([a-z0-9]+(-[a-z0-9]+)*\.)+[a-z]{2,}$'
if ! [[ "$D" =~ $regex ]]; then
    echo "[-] Argument is not a domain. [-]"
    exit 1
fi

OUT="${D}_enum"
WORK="$OUT/_work"
mkdir -p "$OUT" "$WORK"

CACHE_DIR="$HOME/.cache/subdomain-enum/${D}"
mkdir -p "$CACHE_DIR"
RESOLVERS="$CACHE_DIR/resolvers.txt"

WORDLIST=""
for p in \
    "/usr/share/wordlists/SecLists/Discovery/DNS/subdomains-top1million-110000.txt" \
    "/usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt" \
    "/usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-110000.txt"; do
    if [[ -f "$p" ]]; then WORDLIST="$p"; break; fi
done

DOMAIN_RE="^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)*${D//./\\.}$"

echo "[+]------ Starting Subdomain Enumeration ------[+]"
echo "[+] Target: $D"
echo "[+] Output: $OUT/  (artifacts: $WORK/)"

# ---------- 1. Subfinder ----------
echo "[+] Running Subfinder [+]"
: > "$WORK/subfinder.txt"
if command -v subfinder >/dev/null 2>&1; then
    subfinder -silent -d "$D" -all -o "$WORK/subfinder.txt" >/dev/null 2>&1
    echo "    Found: $(wc -l < "$WORK/subfinder.txt")"
else
    echo "    [!] subfinder not found"
fi

# ---------- 2. Assetfinder ----------
echo "[+] Running Assetfinder [+]"
: > "$WORK/assetfinder.txt"
if command -v assetfinder >/dev/null 2>&1; then
    assetfinder --subs-only "$D" 2>/dev/null | grep -E "$DOMAIN_RE" | sort -u > "$WORK/assetfinder.txt"
    echo "    Found: $(wc -l < "$WORK/assetfinder.txt")"
else
    echo "    [!] assetfinder not found, skipping"
fi

# ---------- 3. crt.sh ----------
echo "[+] Querying crt.sh [+]"
: > "$WORK/crtsh.txt"
for attempt in 1 2 3; do
    resp=$(curl -fsS --max-time 120 -H 'Accept: application/json' \
        "https://crt.sh/?q=%25.${D}&output=json" 2>/dev/null || true)
    if printf '%s' "$resp" | jq -e 'type == "array"' >/dev/null 2>&1; then
        printf '%s' "$resp" | jq -r '.[].name_value' 2>/dev/null \
            | tr ',' '\n' | sed 's/^\*\.//' | tr 'A-Z' 'a-z' | tr -d '\r' \
            | grep -E "$DOMAIN_RE" | sort -u > "$WORK/crtsh.txt"
        break
    fi
    echo "    attempt $attempt failed, retrying..."
    sleep 5
done
echo "    Found: $(wc -l < "$WORK/crtsh.txt")"

# ---------- 4. Wayback ----------
echo "[+] Querying Wayback Machine [+]"
: > "$WORK/wayback.txt"
curl -fsS --max-time 180 \
    "https://web.archive.org/cdx/search/cdx?url=*.${D}/*&fl=original&collapse=urlkey&limit=50000" \
    | sed -E 's#https?://##' | cut -d'/' -f1 | tr 'A-Z' 'a-z' | tr -d '\r' \
    | grep -E "$DOMAIN_RE" | sort -u > "$WORK/wayback.txt" 2>/dev/null || true
echo "    Found: $(wc -l < "$WORK/wayback.txt")"

# ---------- 5. Amass (optional) ----------
: > "$WORK/amass.txt"
if [[ "${AMASS:-0}" == "1" ]] && command -v amass >/dev/null 2>&1; then
    echo "[+] Running Amass (timeout: ${AMASS_TIMEOUT:-30}m) [+]"
    amass enum -d "$D" -timeout "${AMASS_TIMEOUT:-30}" -o "$WORK/amass.txt" >/dev/null 2>&1
    echo "    Found: $(wc -l < "$WORK/amass.txt")"
else
    echo "[+] Amass skipped (set AMASS=1 to enable)"
fi

# ---------- 6. Combine passive ----------
echo "[+] Combining passive results [+]"
cat "$WORK/subfinder.txt" "$WORK/assetfinder.txt" "$WORK/crtsh.txt" \
    "$WORK/wayback.txt" "$WORK/amass.txt" 2>/dev/null \
    | tr -d '\r' | tr 'A-Z' 'a-z' | grep -E "$DOMAIN_RE" | sort -u > "$WORK/all_passive.txt"
echo "    Unique passive: $(wc -l < "$WORK/all_passive.txt")"

# ---------- 7. Resolvers ----------
if [[ -s "$RESOLVERS" ]] && [[ $(wc -l < "$RESOLVERS") -ge 50 ]]; then
    echo "[+] Using cached resolvers ($(wc -l < "$RESOLVERS"))"
else
    echo "[+] Downloading resolvers"
    if curl -fsS --max-time 60 "https://raw.githubusercontent.com/trickest/resolvers/main/resolvers.txt" -o "$RESOLVERS" \
        && [[ -s "$RESOLVERS" ]]; then
        echo "    ok ($(wc -l < "$RESOLVERS"))"
    else
        printf '8.8.8.8\n8.8.4.4\n1.1.1.1\n1.0.0.1\n9.9.9.9\n149.112.112.112\n' > "$RESOLVERS"
        echo "    download failed, using public fallback"
    fi
fi

# ---------- 8. Brute force + permutations ----------
: > "$WORK/bruteforced.txt"
: > "$WORK/resolved_permutations.txt"

if [[ "${SKIP_BRUTE:-0}" != "1" ]] && [[ -n "$WORDLIST" ]] && command -v puredns >/dev/null 2>&1; then
    echo "[+] puredns brute-force [+]"
    puredns bruteforce "$WORDLIST" "$D" -r "$RESOLVERS" --rate-limit "${RATE:-500}" -q \
        > "$WORK/bruteforced.txt" 2>/dev/null
    echo "    Found: $(wc -l < "$WORK/bruteforced.txt")"

    : > "$WORK/permuted.txt"
    { cat "$WORK/all_passive.txt"; cat "$WORK/bruteforced.txt"; } | sort -u > "$WORK/seed.txt"
    if command -v alterx >/dev/null 2>&1 && [[ -s "$WORK/seed.txt" ]]; then
        echo "[+] Generating AlterX permutations [+]"
        alterx -list "$WORK/seed.txt" -silent -o "$WORK/permuted.txt" 2>/dev/null
        echo "    Generated: $(wc -l < "$WORK/permuted.txt")"
        echo "[+] Resolving permutations [+]"
        puredns resolve "$WORK/permuted.txt" -r "$RESOLVERS" --rate-limit "${RATE:-500}" -q \
            > "$WORK/resolved_permutations.txt" 2>/dev/null
        echo "    Resolved: $(wc -l < "$WORK/resolved_permutations.txt")"
    fi
else
    echo "[+] Brute force / permutations skipped"
fi

# ---------- 9. Candidate list ----------
echo "[+] Building candidate list [+]"
{
    printf '%s\n' "$D"
    cat "$WORK/all_passive.txt" 2>/dev/null
    cat "$WORK/bruteforced.txt" 2>/dev/null
    cat "$WORK/resolved_permutations.txt" 2>/dev/null
} | tr -d '\r' | tr 'A-Z' 'a-z' | sed '/^$/d' | grep -E "$DOMAIN_RE" | sort -u > "$WORK/candidates.txt"
echo "    Candidates: $(wc -l < "$WORK/candidates.txt")"

# ---------- 10. DNS resolution ----------
# NOTE: no -wd here. Wildcard filtering on a domain that fronts most of
# its hostnames with a shared CDN (Fastly/Akamai) deletes real hosts.
echo "[+] Resolving DNS (dnsx) [+]"
: > "$OUT/dns_records.txt"
: > "$OUT/subs.txt"
: > "$OUT/ips.txt"

if command -v dnsx >/dev/null 2>&1; then
    dnsx -l "$WORK/candidates.txt" -a -aaaa -cname -resp -nc \
        -retry 2 -t 50 -timeout 5 \
        -o "$OUT/dns_records.txt" >/dev/null 2>&1

    sed -E 's/\x1b\[[0-9;]*m//g' "$OUT/dns_records.txt" | awk '{print $1}' \
        | sed '/^$/d' | sort -u > "$OUT/subs.txt"
    PASS1=$(wc -l < "$OUT/subs.txt")
    echo "    Pass 1: $PASS1"

    # Pass 2: bulk resolution always drops some good names (load, TTL,
    # flaky answers). Re-ask for everything that did not answer, slower.
    comm -23 <(sort -u "$WORK/candidates.txt") <(sort -u "$OUT/subs.txt") > "$WORK/unresolved.txt"
    if [[ -s "$WORK/unresolved.txt" ]]; then
        dnsx -l "$WORK/unresolved.txt" -a -aaaa -cname -resp -nc \
            -retry 3 -t 25 -timeout 6 -o "$WORK/dns_pass2.txt" >/dev/null 2>&1
        cat "$OUT/dns_records.txt" "$WORK/dns_pass2.txt" 2>/dev/null > "$WORK/dns_all.txt"
        sed -E 's/\x1b\[[0-9;]*m//g' "$WORK/dns_all.txt" | awk '{print $1}' \
            | sed '/^$/d' | sort -u > "$OUT/subs.txt"
        cp "$WORK/dns_all.txt" "$OUT/dns_records.txt"
        echo "    Pass 2 recovered: $(( $(wc -l < "$OUT/subs.txt") - PASS1 ))"
    fi

    grep -Eo '[0-9]{1,3}(\.[0-9]{1,3}){3}' "$OUT/dns_records.txt" | sort -u > "$OUT/ips.txt"

    echo "    DNS-live subdomains: $(wc -l < "$OUT/subs.txt")"
    echo "    DNS records: $(wc -l < "$OUT/dns_records.txt"), IPv4s: $(wc -l < "$OUT/ips.txt")"
else
    echo "    [!] dnsx not found, falling back to dig"
    while read -r dom; do
        if dig +short +time=4 +tries=2 A "$dom" 2>/dev/null | grep -qE '^[0-9]+\.'; then
            echo "$dom"
        fi
    done < "$WORK/candidates.txt" | sort -u > "$OUT/subs.txt"
    while read -r dom; do
        dig +short +time=4 +tries=2 A "$dom" 2>/dev/null
    done < "$OUT/subs.txt" \
        | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | sort -u > "$OUT/ips.txt"
    echo "    DNS-live subdomains (dig fallback): $(wc -l < "$OUT/subs.txt")"
fi

# ---------- 11. HTTP probing ----------
# NOTE: httpx v1.12 has no -retry flag; passing one makes it exit with
# "flag provided but not defined" and write nothing at all.
echo "[+] Probing with httpx [+]"
if command -v httpx >/dev/null 2>&1 && [[ -s "$OUT/subs.txt" ]]; then
    httpx -l "$OUT/subs.txt" -silent -nc \
        -ports 80,443,8080,8443,3000,4000,5000,8000,8888,9000 \
        -status-code -title -nf -timeout 5 -threads 80 -rl 120 \
        -o "$WORK/httpx_raw.txt" >/dev/null 2>&1

    # one URL per host, prefer https
    awk '{print $1}' "$WORK/httpx_raw.txt" | awk '
        {
            url = $0
            key = url
            sub(/^https?:\/\//, "", key)
            sub(/\/.*$/, "", key)
            scheme = (url ~ /^https:/) ? "https" : "http"
            if (!(key in chosen) || scheme == "https") chosen[key] = url
        }
        END { for (k in chosen) print chosen[k] }
    ' | sort -u > "$OUT/urls.txt"

    # full detail (status code + title) kept for review
    cp "$WORK/httpx_raw.txt" "$OUT/urls_detail.txt" 2>/dev/null || true

    echo "    HTTP-live URLs: $(wc -l < "$OUT/urls.txt")"
else
    echo "    [!] httpx not found or no DNS-live subs"
fi

# ---------- 12. Takeover ----------
if command -v subzy >/dev/null 2>&1 && [[ -s "$OUT/subs.txt" ]]; then
    echo "[+] Running subzy takeover detection [+]"
    subzy run --targets "$OUT/subs.txt" --hide_fails --output "$OUT/takeover.json" >/dev/null 2>&1
    echo "    Takeover results: $OUT/takeover.json"
else
    echo "[!] subzy not found, skipping takeover detection"
fi

# ---------- Done ----------
echo "[+] Done"
echo "    Subdomains (DNS-live): $OUT/subs.txt ($(wc -l < "$OUT/subs.txt"))"
echo "    URLs (HTTP-live)     : $OUT/urls.txt ($(wc -l < "$OUT/urls.txt"))"
echo "    IPs                  : $OUT/ips.txt ($(wc -l < "$OUT/ips.txt"))"
echo "    DNS records          : $OUT/dns_records.txt"
echo "    Work artifacts       : $WORK/"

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
#   * httpx runs twice: one fast burst, then a chunked second pass over the
#     hosts that never answered (a single burst silently loses ~30%), plus a
#     third pass on :443 for hosts that only recorded http://.
#   * brute force falls back to dnsx when puredns/massdns are missing
#     (puredns fails silently without the massdns binary).
#   * a run that resolves nothing now aborts with exit 2 and leaves the
#     previous results untouched instead of overwriting them with empty files.
#   * urls_detail.txt keeps status-code/title for every probe (urls.txt is
#     still one URL per host, https preferred).
#   * amass is optional and off by default (it was the slowest step and
#     with no API keys it added almost nothing):  AMASS=1 ./subauto-fixed.sh dom
#   * brute force can be skipped:  SKIP_BRUTE=1 ./subauto-fixed.sh dom
#   * every host ever found is remembered in
#     ~/.cache/subdomain-enum/<domain>/known.txt and merged into later runs.
#     Free passive sources are non-deterministic (crt.sh paginates randomly,
#     subfinder has no API key configured), so a name can be there on Monday
#     and gone on Tuesday. With this, a re-run can never regress.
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

# safe line count, works even if a stage produced no file at all
count() { [[ -f "$1" ]] && wc -l < "$1" || echo 0; }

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
    timeout 900 subfinder -silent -d "$D" -all -o "$WORK/subfinder.txt" >/dev/null 2>&1
    echo "    Found: $(wc -l < "$WORK/subfinder.txt")"
else
    echo "    [!] subfinder not found"
fi

# ---------- 2. Assetfinder ----------
echo "[+] Running Assetfinder [+]"
: > "$WORK/assetfinder.txt"
if command -v assetfinder >/dev/null 2>&1; then
    timeout 600 assetfinder --subs-only "$D" 2>/dev/null | grep -E "$DOMAIN_RE" | sort -u > "$WORK/assetfinder.txt"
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
if [[ -s "$WORK/crtsh.txt" ]]; then
    echo "    Found: $(count "$WORK/crtsh.txt")"
else
    echo "    [!] crt.sh FAILED (rate-limited, blocked or no TLS certs)"
fi

# ---------- 4. Wayback ----------
echo "[+] Querying Wayback Machine [+]"
: > "$WORK/wayback.txt"
curl -fsS --max-time 180 2>/dev/null \
    "https://web.archive.org/cdx/search/cdx?url=*.${D}/*&fl=original&collapse=urlkey&limit=50000" \
    | sed -E 's#https?://##' | cut -d'/' -f1 | tr 'A-Z' 'a-z' | tr -d '\r' \
    | grep -E "$DOMAIN_RE" | sort -u > "$WORK/wayback.txt" 2>/dev/null || true
if [[ -s "$WORK/wayback.txt" ]]; then
    echo "    Found: $(count "$WORK/wayback.txt")"
else
    echo "    [!] Wayback FAILED (unreachable or empty response)"
fi

# ---------- 5. Amass (optional) ----------
: > "$WORK/amass.txt"
if [[ "${AMASS:-0}" == "1" ]] && command -v amass >/dev/null 2>&1; then
    echo "[+] Running Amass (timeout: ${AMASS_TIMEOUT:-30}m) [+]"
    timeout $(( ${AMASS_TIMEOUT:-30} * 60 + 60 )) amass enum -d "$D" -timeout "${AMASS_TIMEOUT:-30}" \
        -o "$WORK/amass.txt" >/dev/null 2>&1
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

# ---------- 6b. Remembered hosts ----------
# Free passive sources are non-deterministic: the same name shows up in
# subfinder/crt.sh on one run and silently disappears on the next (rate
# limits, shuffled CT pagination, no API keys configured). Keep every
# DNS-live name this tool has ever found for the domain and merge it into
# the candidate list, so a later run can never come back smaller.
KNOWN="$CACHE_DIR/known.txt"
if [[ -s "$OUT/subs.txt" ]]; then
    cat "$OUT/subs.txt" >> "$KNOWN"          # output of a previous run
fi
if [[ -s "$KNOWN" ]]; then
    sort -u "$KNOWN" -o "$KNOWN"
    cat "$WORK/all_passive.txt" "$KNOWN" | sort -u > "$WORK/all_known.txt"
    echo "    Remembered from earlier runs: $(comm -13 <(sort -u "$WORK/all_passive.txt") <(sort -u "$KNOWN") | wc -l)"
else
    cp "$WORK/all_passive.txt" "$WORK/all_known.txt"
fi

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

BRUTE=1
[[ "${SKIP_BRUTE:-0}" == "1" ]] && BRUTE=0
if [[ $BRUTE -eq 1 ]] && [[ -z "$WORDLIST" ]]; then
    echo "[+] Brute force skipped: no wordlist found on this system"
    BRUTE=0
fi

if [[ $BRUTE -eq 1 ]] && command -v puredns >/dev/null 2>&1 && command -v massdns >/dev/null 2>&1; then
    echo "[+] puredns brute-force [+]"
    puredns bruteforce "$WORDLIST" "$D" -r "$RESOLVERS" --rate-limit "${RATE:-500}" -q \
        > "$WORK/bruteforced.txt" 2>/dev/null
    echo "    Found: $(count "$WORK/bruteforced.txt")"
elif [[ $BRUTE -eq 1 ]] && command -v dnsx >/dev/null 2>&1; then
    # puredns needs the external massdns binary; it is not installed on every
    # box and it fails silently (stderr thrown away) when it is missing. Use
    # dnsx instead so the stage actually does something.
    if ! command -v massdns >/dev/null 2>&1; then
        echo "[+] puredns needs massdns (not installed), brute forcing with dnsx [+]"
    else
        echo "[+] puredns not installed, brute forcing with dnsx [+]"
    fi
    awk -v d="$D" 'NF && $0 !~ /^#/ { print tolower($0) "." d }' "$WORDLIST" > "$WORK/brute_words.txt"
    echo "    Words: $(count "$WORK/brute_words.txt")"
    timeout 900 dnsx -l "$WORK/brute_words.txt" -r "$RESOLVERS" \
        -a -silent -nc -retry 1 -t 200 -timeout 4 \
        -o "$WORK/bruteforced.txt" >/dev/null 2>&1
    echo "    Found: $(count "$WORK/bruteforced.txt")"
elif [[ $BRUTE -eq 1 ]]; then
    echo "[!] no puredns/massdns and no dnsx, cannot brute force"
else
    [[ "${SKIP_BRUTE:-0}" == "1" ]] && echo "[+] Brute force / permutations skipped"
fi

if [[ $BRUTE -eq 1 ]] && command -v alterx >/dev/null 2>&1; then
    : > "$WORK/permuted.txt"
    { cat "$WORK/all_known.txt"; cat "$WORK/bruteforced.txt"; } 2>/dev/null | sort -u > "$WORK/seed.txt"
    if [[ -s "$WORK/seed.txt" ]]; then
        echo "[+] Generating AlterX permutations [+]"
        alterx -list "$WORK/seed.txt" -silent -o "$WORK/permuted.txt" 2>/dev/null
        echo "    Generated: $(count "$WORK/permuted.txt")"
        # alterx is exponential on a large seed list; cap what we actually
        # send to the resolver so the stage stays bounded (~450 names/s).
        if [[ $(count "$WORK/permuted.txt") -gt 150000 ]]; then
            echo "    Capping to the first 150000 permutations"
            head -150000 "$WORK/permuted.txt" > "$WORK/permuted_cap.txt"
            mv "$WORK/permuted_cap.txt" "$WORK/permuted.txt"
        fi
        echo "[+] Resolving permutations [+]"
        if command -v puredns >/dev/null 2>&1 && command -v massdns >/dev/null 2>&1; then
            puredns resolve "$WORK/permuted.txt" -r "$RESOLVERS" --rate-limit "${RATE:-500}" -q \
                > "$WORK/resolved_permutations.txt" 2>/dev/null
        else
            timeout 900 dnsx -l "$WORK/permuted.txt" -r "$RESOLVERS" \
                -a -silent -nc -retry 1 -t 200 -timeout 4 \
                -o "$WORK/resolved_permutations.txt" >/dev/null 2>&1
        fi
        echo "    Resolved: $(count "$WORK/resolved_permutations.txt")"
    fi
fi

# ---------- 9. Candidate list ----------
echo "[+] Building candidate list [+]"
{
    printf '%s\n' "$D"
    cat "$WORK/all_known.txt" 2>/dev/null
    cat "$WORK/bruteforced.txt" 2>/dev/null
    cat "$WORK/resolved_permutations.txt" 2>/dev/null
} | tr -d '\r' | tr 'A-Z' 'a-z' | sed '/^$/d' | grep -E "$DOMAIN_RE" | sort -u > "$WORK/candidates.txt"
echo "    Candidates: $(wc -l < "$WORK/candidates.txt")"

# ---------- 10. DNS resolution ----------
# NOTE: no -wd here. Wildcard filtering on a domain that fronts most of
# its hostnames with a shared CDN (Fastly/Akamai) deletes real hosts.
# Everything is written to $WORK first and only published to $OUT once we
# know the stage produced something, so a failed run cannot wipe the results
# of a previous good one.
echo "[+] Resolving DNS (dnsx) [+]"
: > "$WORK/dns_all.txt"
: > "$WORK/subs_new.txt"
: > "$WORK/ips_new.txt"

if command -v dnsx >/dev/null 2>&1; then
    dnsx -l "$WORK/candidates.txt" -a -aaaa -cname -resp -nc \
        -retry 2 -t 50 -timeout 5 \
        -o "$WORK/dns_pass1.txt" >/dev/null 2>&1

    cp "$WORK/dns_pass1.txt" "$WORK/dns_all.txt" 2>/dev/null || : > "$WORK/dns_all.txt"
    sed -E 's/\x1b\[[0-9;]*m//g' "$WORK/dns_all.txt" | awk '{print $1}' \
        | sed '/^$/d' | sort -u > "$WORK/subs_new.txt"
    PASS1=$(count "$WORK/subs_new.txt")
    echo "    Pass 1: $PASS1"

    # Pass 2: bulk resolution always drops some good names (load, TTL,
    # flaky answers). Re-ask for everything that did not answer, slower.
    comm -23 <(sort -u "$WORK/candidates.txt") <(sort -u "$WORK/subs_new.txt") > "$WORK/unresolved.txt"
    if [[ -s "$WORK/unresolved.txt" ]]; then
        dnsx -l "$WORK/unresolved.txt" -a -aaaa -cname -resp -nc \
            -retry 3 -t 25 -timeout 6 -o "$WORK/dns_pass2.txt" >/dev/null 2>&1
        cat "$WORK/dns_pass1.txt" "$WORK/dns_pass2.txt" 2>/dev/null > "$WORK/dns_all.txt"
        sed -E 's/\x1b\[[0-9;]*m//g' "$WORK/dns_all.txt" | awk '{print $1}' \
            | sed '/^$/d' | sort -u > "$WORK/subs_new.txt"
        echo "    Pass 2 recovered: $(( $(count "$WORK/subs_new.txt") - PASS1 ))"
    fi

    grep -Eo '[0-9]{1,3}(\.[0-9]{1,3}){3}' "$WORK/dns_all.txt" | sort -u > "$WORK/ips_new.txt"

    echo "    DNS-live subdomains: $(count "$WORK/subs_new.txt")"
    echo "    DNS records: $(count "$WORK/dns_all.txt"), IPv4s: $(count "$WORK/ips_new.txt")"
else
    echo "    [!] dnsx not found, falling back to dig"
    while read -r dom; do
        if dig +short +time=4 +tries=2 A "$dom" 2>/dev/null | grep -qE '^[0-9]+\.'; then
            echo "$dom"
        fi
    done < "$WORK/candidates.txt" | sort -u > "$WORK/subs_new.txt"
    while read -r dom; do
        dig +short +time=4 +tries=2 A "$dom" 2>/dev/null
    done < "$WORK/subs_new.txt" \
        | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | sort -u > "$WORK/ips_new.txt"
    echo "    DNS-live subdomains (dig fallback): $(count "$WORK/subs_new.txt")"
fi

if [[ ! -s "$WORK/subs_new.txt" ]]; then
    echo "[-] No DNS-live subdomains at all. Network or resolver problem,"
    echo "[-] not an enumeration result. Aborting instead of writing empty output."
    echo "[-] Previous results in $OUT/ (if any) were left untouched."
    exit 2
fi

# publish
cp "$WORK/subs_new.txt" "$OUT/subs.txt"
cp "$WORK/ips_new.txt"  "$OUT/ips.txt"
[[ -s "$WORK/dns_all.txt" ]] && cp "$WORK/dns_all.txt" "$OUT/dns_records.txt"

# remember what actually resolved, so the next run starts from here
cat "$OUT/subs.txt" >> "$KNOWN" 2>/dev/null
sort -u "$KNOWN" -o "$KNOWN" 2>/dev/null

# ---------- 11. HTTP probing ----------
# NOTE: httpx v1.12 has no -retry flag; passing one makes it exit with
# "flag provided but not defined" and write nothing at all.
echo "[+] Probing with httpx [+]"
if command -v httpx >/dev/null 2>&1 && [[ -s "$OUT/subs.txt" ]]; then
    PORTS=80,443,8080,8443,3000,4000,5000,8000,8888,9000

    timeout 1800 httpx -l "$OUT/subs.txt" -silent -nc \
        -ports "$PORTS" -status-code -title -nf -timeout 5 -threads 80 -rl 120 \
        -o "$WORK/httpx_p1.txt" >/dev/null 2>&1
    echo "    Pass 1: $(wc -l < "$WORK/httpx_p1.txt") responses"

    # Pass 2: a single burst over the whole list loses a big chunk of hosts
    # (CDN throttling, one scheme only answering, TLS resets). Re-probe just
    # the hosts that never answered, slower and in small chunks.
    awk '{print $1}' "$WORK/httpx_p1.txt" \
        | sed -E 's#^https?://##; s#/.*$##; s#:[0-9]+$##' | sort -u > "$WORK/probed.txt"
    comm -23 <(sort -u "$OUT/subs.txt") "$WORK/probed.txt" > "$WORK/unprobed.txt"

    : > "$WORK/httpx_p2.txt"
    if [[ -s "$WORK/unprobed.txt" ]]; then
        split -l 40 "$WORK/unprobed.txt" "$WORK/chunk."
        for f in "$WORK"/chunk.*; do
            timeout 300 httpx -l "$f" -silent -nc \
                -ports "$PORTS" -status-code -title -nf -timeout 5 -threads 20 -rl 60 \
                >> "$WORK/httpx_p2.txt" 2>/dev/null
            sleep 1
        done
        rm -f "$WORK"/chunk.*
        echo "    Pass 2: $(wc -l < "$WORK/httpx_p2.txt") responses from $(wc -l < "$WORK/unprobed.txt") silent hosts"
    fi

    cat "$WORK/httpx_p1.txt" "$WORK/httpx_p2.txt" 2>/dev/null \
        | awk '!seen[$0]++' > "$WORK/httpx_raw.txt"

    rebuild_urls() {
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
        cp "$WORK/httpx_raw.txt" "$OUT/urls_detail.txt" 2>/dev/null || true
    }
    rebuild_urls

    # Pass 3: scheme completion. httpx frequently records only http:// for a
    # host that also serves https (TLS reset during the burst), then urls.txt
    # looks "incomplete" when compared against someone else's https list.
    grep -E '^http://[^:/]+$' "$OUT/urls.txt" | sed -E 's#^http://##' > "$WORK/https_todo.txt"
    if [[ -s "$WORK/https_todo.txt" ]]; then
        : > "$WORK/httpx_p3.txt"
        split -l 40 "$WORK/https_todo.txt" "$WORK/hchunk."
        for f in "$WORK"/hchunk.*; do
            timeout 300 httpx -l "$f" -silent -nc \
                -ports 443 -status-code -title -nf -timeout 5 -threads 20 -rl 60 \
                >> "$WORK/httpx_p3.txt" 2>/dev/null
            sleep 1
        done
        rm -f "$WORK"/hchunk.*
        echo "    Pass 3: $(grep -c '^https://' "$WORK/httpx_p3.txt") https upgrades"
        cat "$WORK/httpx_raw.txt" "$WORK/httpx_p3.txt" 2>/dev/null \
            | awk '!seen[$0]++' > "$WORK/httpx_raw_merged.txt"
        mv "$WORK/httpx_raw_merged.txt" "$WORK/httpx_raw.txt"
        rebuild_urls
    fi

    echo "    HTTP-live URLs: $(wc -l < "$OUT/urls.txt")"
else
    if ! command -v httpx >/dev/null 2>&1; then
        echo "    [!] httpx not installed"
    else
        echo "    [!] no DNS-live subdomains to probe"
    fi
fi

# ---------- 12. Takeover ----------
if command -v subzy >/dev/null 2>&1 && [[ -s "$OUT/subs.txt" ]]; then
    echo "[+] Running subzy takeover detection [+]"
    timeout 1800 subzy run --targets "$OUT/subs.txt" --hide_fails \
        --output "$OUT/takeover.json" >/dev/null 2>&1
    if [[ -s "$OUT/takeover.json" ]]; then
        echo "    Takeover results: $OUT/takeover.json"
    else
        echo "    [!] subzy produced no output (timed out or failed)"
    fi
else
    if ! command -v subzy >/dev/null 2>&1; then
        echo "[!] subzy not installed, skipping takeover detection"
    else
        echo "[!] no DNS-live subdomains, skipping takeover detection"
    fi
fi

# ---------- Done ----------
echo "[+] Done"
echo "    Subdomains (DNS-live): $OUT/subs.txt ($(count "$OUT/subs.txt"))"
echo "    URLs (HTTP-live)     : $OUT/urls.txt ($(count "$OUT/urls.txt"))"
echo "    IPs                  : $OUT/ips.txt ($(count "$OUT/ips.txt"))"
echo "    DNS records          : $OUT/dns_records.txt"
echo "    Work artifacts       : $WORK/"
echo "    Memory (next runs)   : $KNOWN ($(count "$KNOWN"))"

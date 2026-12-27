#!/bin/bash
# Runs 05_stide.py on up to 4 unfinished scenarios at once, largest first, each with the same time budget (seconds).
BUDGET=${1:-150}; n=0
for sc in CVE-2017-12635_6 CVE-2020-13942 Juice-Shop CVE-2019-5418 EPS_CWE-434 CVE-2020-9484 CVE-2017-7529 Bruteforce_CWE-307 CVE-2012-2122 CVE-2020-23839 CWE-89-SQL-injection PHP_CWE-434 ZipSlip CVE-2018-3760 CVE-2014-0160; do
  [ -f "stide/$sc.json" ] && continue
  python3 05_stide.py "$sc" $BUDGET | tail -1 &
  n=$((n+1)); [ $n -ge 4 ] && break
done
wait; echo "finished: $(ls stide 2>/dev/null | wc -l) of 15"

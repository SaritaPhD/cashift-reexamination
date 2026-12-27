#!/bin/bash
# Runs 01_extract.py over all scenarios that are not finished, within a total time budget (seconds).
BUDGET=${1:-150}; START=$(date +%s)
for z in ../*.zip; do
  sc=$(basename "$z" .zip)
  case "$sc" in CAShift*|Attacks|Normal|Abnormal_data|wordpress*|step*) continue;; esac
  [ -f "features/$sc.json" ] && continue
  LEFT=$(( BUDGET - ( $(date +%s) - START ) )); [ $LEFT -lt 15 ] && break
  python3 01_extract.py "$sc" $LEFT | tail -1
done
echo "finished: $(ls features | wc -l) of 15"

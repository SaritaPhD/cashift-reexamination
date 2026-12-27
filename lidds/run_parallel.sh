#!/bin/bash
# Runs 01_extract.py on up to 4 unfinished scenarios at once, each with the same time budget (seconds).
BUDGET=${1:-150}; n=0
for z in ../*.zip; do
  sc=$(basename "$z" .zip)
  case "$sc" in CAShift*|Attacks|Normal|Abnormal_data|wordpress*|step*) continue;; esac
  [ -f "features/$sc.json" ] && continue
  python3 01_extract.py "$sc" $BUDGET | tail -1 &
  n=$((n+1)); [ $n -ge 4 ] && break
done
wait; echo "finished: $(ls features | wc -l) of 15"

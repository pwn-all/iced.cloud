#!/bin/bash
# Keys: build-file-rttMs-downMbit-upMbit-queueMs-lossPct-trial
cd ${ICED_WAN_DIR:-/root/iced-lab/wan}
failed=0
for key in "$@"; do
  IFS=- read -r b f rtt down up q loss n <<< "$key"
  if ! ./setup.sh shape $rtt $down $up $q $loss; then
    echo "$key FAILED: the network was not shaped"; failed=1; continue
  fi
  ./run.sh $b $f.bin "$key" >/dev/null || failed=1
  python3 -I sum.py "out/$key.json" || failed=1
done
exit $failed

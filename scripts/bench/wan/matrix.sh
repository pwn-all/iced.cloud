#!/bin/bash
# Keys: build-file-rttMs-downMbit-upMbit-queueMs-lossPct-trial
cd ${ICED_WAN_DIR:-/root/iced-lab/wan}
for key in "$@"; do
  IFS=- read -r b f rtt down up q loss n <<< "$key"
  ./setup.sh shape $rtt $down $up $q $loss
  ./run.sh $b $f.bin "$key" >/dev/null
  python3 -I sum.py "out/$key.json" 2>/dev/null || echo "$key FAILED"
done

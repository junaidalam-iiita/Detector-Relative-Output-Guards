#!/usr/bin/env bash
# Download the public datasets the evaluation uses into ./data (ignored by git).
#
#   data/sigma     SigmaHQ rules, pinned to the commit the paper evaluates (635f1c3).
#                  Licence: Detection Rule License 1.1 (attribution to each rule's author).
#   data/otrf      OTRF Security-Datasets: Windows host recordings and their metadata. Licence: MIT.
#   data/atlasv2   ATLASv2 Sysmon logs (benign days and attacks), about 12 GB to download;
#                  only the Sysmon XML is kept. Pass --skip-atlas to omit it.
#
# Usage: bash scripts/fetch_data.sh [--skip-atlas]
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p data

if [ ! -d data/sigma ]; then
  git clone --filter=blob:none https://github.com/SigmaHQ/sigma data/sigma
  git -C data/sigma checkout 635f1c3
fi

if [ ! -d data/otrf ]; then
  git clone --depth 1 --filter=blob:none --sparse https://github.com/OTRF/Security-Datasets data/otrf
  git -C data/otrf sparse-checkout set datasets/atomic/windows datasets/atomic/_metadata
fi

if [ "${1:-}" != "--skip-atlas" ] && [ ! -d data/atlasv2 ]; then
  # Public Box share linked from https://bitbucket.org/sts-lab/atlasv2 (README).
  url="https://uofi.box.com/index.php?rm=box_download_shared_file&shared_name=feunur7280afxrfeb0af73recexa73yc&file_id=f_1294229670092"
  (cd data && curl -L -C - -o atlasv2.tar.gz "$url" && tar -xzf atlasv2.tar.gz --wildcards '*/sysmon/*' && rm atlasv2.tar.gz)
fi
echo "Data ready under ./data"

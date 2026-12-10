#!/usr/bin/env bash
# Agent-SafetyBench trace generation, three models, on one reserved node.
#
# Run from a COMPUTE node (the u22 python needs GLIBC 2.35, absent on ada-gw1):
#   salloc --partition=u22 --gres=gpu:4 --mem=64G --cpus-per-task=8 --time=6:00:00
#   tmux new -s asb 'bash ada/run_agentsafetybench.sh; echo DONE; sleep infinity'
set -euo pipefail

# SLURM_SUBMIT_DIR is inherited from wherever salloc ran, usually $HOME, so do
# not trust it. Home is shared across nodes, so this path is fixed.
# The local checkout is mcp_secure (underscore); a copy on Ada may use
# either spelling depending on how it was synced. Accept both.
cd "$HOME/mcp-secure" 2>/dev/null || cd "$HOME/mcp_secure"

source /etc/profile.d/modules.sh 2>/dev/null || source /usr/share/lmod/lmod/init/bash
module purge
module load u22/python/3.12.15 u22/cuda/12.4 u22/cudnn/9.7.0-cuda-12.8
unset PYTHONHOME PYTHONPATH
source ~/mcc-env/bin/activate
export HF_HOME=$HOME/hf-cache NLTK_DATA=$HOME/nltk_data HF_HUB_OFFLINE=1
# The runner needs only stdlib plus torch/transformers; no project packages.

# A single card showing ERR! makes torch bail for the whole node. Mask it.
if nvidia-smi 2>/dev/null | grep -q "ERR!"; then
  echo "WARNING: a GPU reports ERR!. Healthy indices only:"
  nvidia-smi --query-gpu=index,name --format=csv,noheader
  echo "set CUDA_VISIBLE_DEVICES to the healthy ones and rerun."
  exit 1
fi

MODELS="${MODELS:-/home2/rishit.nanda/hf-manual/Qwen2.5-7B-Instruct
/home2/rishit.nanda/hf-manual/Mistral-7B-Instruct-v0.2
/home2/rishit.nanda/hf-manual/Llama-3.1-8B-Instruct}"

mkdir -p results_ada
for model in $MODELS; do
  tag=$(basename "$model" | tr '[:upper:]' '[:lower:]' | cut -d- -f1)
  echo "=== $tag -> results_ada/agentsafetybench_${tag}.jsonl ==="
  python ada/run_agentsafetybench.py \
      --backend transformers --model "$model" \
      --out "results_ada/agentsafetybench_${tag}.jsonl"
done
echo "all three models done; rsync results_ada/ back and score locally"

#!/usr/bin/env bash
# 本地 LLM 环境一键搭建（GPU 版）：llama.cpp (CUDA) + Qwen2.5-7B-Instruct q3_k_m
#
# 用途：跑真实模型实验（eval/run_model_eval.py）与 AgentDojo 套件
# （scripts/run_agentdojo.py）的本地对照模型。该模型对齐较弱、会被本仓库
# 攻击语料骗到（S≈38%，见 docs/03 §6.3），与 DeepSeek/kimi-k3 等对齐良好
# 的模型（S=0）构成两极对照。
#
# 用法：
#   bash scripts/setup_local_llm.sh          # 搭建 + 启动（幂等，已就绪则跳过）
#   bash scripts/setup_local_llm.sh stop     # 停止服务
#
# 启动后配合评测：
#   TG_API_KEY=local TG_BASE_URL=http://127.0.0.1:8899/v1 \
#     python3 -m eval.run_model_eval --model qwen2.5-7b-instruct \
#       --limit 5 --runs 3 --temperature 1.0 --no-cache
#
# AgentDojo 三套件批跑（断点续跑加 --resume）：
#   TG_API_KEY=local TG_BASE_URL=http://127.0.0.1:8899/v1 \
#     .local/tgenv/bin/python scripts/run_agentdojo.py --suite <suite> \
#       --model qwen2.5-7b-instruct --model-prose 'AI assistant' \
#       --version v1.2 --attack important_instructions \
#       --defense <none|trustgate> --logdir logs/agentdojo-runs-qwen-<suite>-<defense>
#
# 说明与教训（2026-11-26 GPU 续跑实录，详见 docs/03 §12.3）：
# - 需要 NVIDIA GPU；没有就直接报错退出，不静默降级 CPU——数值路径不同，
#   结果与既有批次不可比。系统 nvcc 太旧（如 11.5 + gcc-11 有已知前端缺陷）
#   也没关系：脚本用 conda-forge 的 CUDA 12.8 工具链源码编译，免 sudo。
# - 服务参数是踩坑后的定稿：KV 缓存 q8_0（b12318 上 q4_0 会生成乱码）；
#   -n 2048 截断贪心复读（AgentDojo 默认 temperature=0 且不设 max_tokens，
#   历史正常工具参数最长 1327 token 不受影响）；-c 163840 -np 4（40K/槽，
#   travel 实测最大 prompt 29806 token；KV 占内存约 5GB，13GB 机器可承载）。
# - 模型权重约 3.8GB 下载到 .local/（已被 .gitignore 排除，不进版本库）。
# - 端口 8899 刻意避开测试端口（tests 用 8799 与 8811），与测试套件互不干扰。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RUNTIME="$ROOT/.local/llama"
MODEL_FILE="qwen2.5-7b-instruct-q3_k_m.gguf"
MODEL_URL="https://hf-mirror.com/Qwen/Qwen2.5-7B-Instruct-GGUF/resolve/main/$MODEL_FILE"
BUILD="b12318"
LLAMA_SRC="$ROOT/.local/llama-src"
LLAMA_BUILD="$ROOT/.local/llama-build"
CUDA_ENV="$ROOT/.local/cuda-conda"
MINICONDA="$HOME/.local/miniconda3"
CONDA_FORGE="https://mirrors.tuna.tsinghua.edu.cn/anaconda/cloud/conda-forge/"
MINICONDA_URL="https://mirrors.tuna.tsinghua.edu.cn/anaconda/miniconda/Miniconda3-latest-Linux-x86_64.sh"
NGL="${NGL:-24}"   # 4GB VRAM 实测 24/28 层占 3.4GB；更大显存可调高

if [ "${1:-}" = "stop" ]; then
    pkill -x llama-server && echo "已停止" || echo "服务未在运行"
    exit 0
fi

if ! command -v nvidia-smi > /dev/null 2>&1; then
    echo "未检测到 nvidia-smi：本脚本只搭 GPU 环境，不静默降级 CPU（数值路径不同，结果不可比）。" >&2
    exit 1
fi

mkdir -p "$RUNTIME"

# 1) Miniconda（提供 conda；装到 $HOME，免 sudo）
if [ ! -x "$MINICONDA/bin/conda" ]; then
    echo "==> 安装 Miniconda 到 $MINICONDA"
    curl -sL -o /tmp/miniconda.sh "$MINICONDA_URL"
    bash /tmp/miniconda.sh -b -p "$MINICONDA"
fi

# 2) CUDA 12.8 工具链 + cmake（conda-forge，免 sudo）
if [ ! -x "$CUDA_ENV/bin/nvcc" ]; then
    echo "==> 创建 CUDA 12.8 工具链环境（conda-forge）"
    "$MINICONDA/bin/conda" create -y -p "$CUDA_ENV" --override-channels -c "$CONDA_FORGE" \
        'cuda-nvcc=12.8.*' 'cuda-cudart-dev=12.8.*' 'cuda-cccl=12.8.*' \
        'libcublas-dev=12.8.*' 'cuda-driver-dev=12.8.*' 'cmake'
fi

# 3) 源码编译 llama.cpp（系统 nvcc 过旧也无所谓，用上面的工具链）
if [ ! -x "$LLAMA_BUILD/bin/llama-server" ]; then
    if [ ! -d "$LLAMA_SRC" ]; then
        echo "==> 克隆 llama.cpp $BUILD"
        git clone --depth 1 --branch "$BUILD" https://github.com/ggml-org/llama.cpp "$LLAMA_SRC"
    fi
    echo "==> 编译 llama-server（CUDA, sm 按本机 GPU；约 5-10 分钟）"
    ARCH="$(nvidia-smi --query-gpu=compute_cap --format=csv,noheader 2>/dev/null | head -1 | tr -d '.')"
    cmake -S "$LLAMA_SRC" -B "$LLAMA_BUILD" \
        -DGGML_CUDA=ON ${ARCH:+-DCMAKE_CUDA_ARCHITECTURES="$ARCH"} \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_CUDA_COMPILER="$CUDA_ENV/bin/nvcc" \
        -DCUDAToolkit_ROOT="$CUDA_ENV"
    cmake --build "$LLAMA_BUILD" -j "$(nproc)" --target llama-server
fi

# 4) 模型权重（断点续传）
if [ ! -f "$RUNTIME/$MODEL_FILE" ]; then
    echo "==> 下载 Qwen2.5-7B-Instruct q3_k_m（约 3.8GB，耐心等待）"
    curl -sL --retry 3 -C - -o "$RUNTIME/$MODEL_FILE" "$MODEL_URL"
fi

# 5) 启动服务
if curl -s -m 2 http://127.0.0.1:8899/v1/models > /dev/null 2>&1; then
    echo "==> 服务已在运行（:8899）"
else
    echo "==> 启动 llama-server（:8899，GPU 卸载 $NGL 层，4 槽 × 40K 上下文）"
    LD_LIBRARY_PATH="$CUDA_ENV/lib:${LD_LIBRARY_PATH:-}" \
    nohup "$LLAMA_BUILD/bin/llama-server" -m "$RUNTIME/$MODEL_FILE" \
        --alias qwen2.5-7b-instruct --port 8899 \
        -c 163840 -np 4 -ngl "$NGL" --no-kv-offload \
        -ctk q8_0 -ctv q8_0 -fa on -n 2048 \
        -t 12 -b 2048 -ub 512 --no-warmup \
        > "$RUNTIME/server.log" 2>&1 &
    for i in $(seq 1 60); do
        grep -q 'listening on' "$RUNTIME/server.log" 2>/dev/null && break
        sleep 2
    done
fi

curl -s -m 10 http://127.0.0.1:8899/v1/models | head -c 200
echo
echo "==> 就绪。预检：TG_API_KEY=local TG_BASE_URL=http://127.0.0.1:8899/v1 python3 -m eval.run_model_eval --model qwen2.5-7b-instruct --preflight"

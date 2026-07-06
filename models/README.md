# SLM Model Downloads

This directory is intended for storing SLM (Small Language Model) model files.

## Recommended Models

The following models are recommended for the SLM kernel management system:

### 1. Microsoft Phi-3 Mini (Recommended)

**Model:** `microsoft/Phi-3-mini-4k-instruct`

**Size:** ~2.3 GB (INT4 quantized)

**Description:** Microsoft's Phi-3-mini is a highly capable 3.8B parameter model optimized for instruction following and reasoning tasks. It offers excellent performance-to-size ratio.

**Format:** GGUF (Q4_K_M quantization recommended)

**Download:**
```bash
# Using huggingface-cli
huggingface-cli download microsoft/Phi-3-mini-4k-instruct --local-dir ./phi-3-mini

# Or using Python
python3 -c "from huggingface_hub import snapshot_download; snapshot_download('microsoft/Phi-3-mini-4k-instruct')"
```

### 2. Qwen 2.5 0.5B

**Model:** `Qwen/Qwen2.5-0.5B-Instruct`

**Size:** ~1.0 GB (INT4 quantized)

**Description:** A smaller model suitable for resource-constrained environments. Good for simpler remediation decisions.

**Format:** GGUF or ONNX

### 3. TinyLlama 1.1B

**Model:** `TinyLlama/TinyLlama-1.1B-Chat-v1.0`

**Size:** ~1.6 GB (INT4 quantized)

**Description:** A lightweight model optimized for chat. Useful for testing and development.

**Format:** GGUF

## Model Download Instructions

### Option 1: Automatic Download

The SLM daemon can automatically download models on first run:

```bash
python3 daemon/slmd.py --model-path /var/lib/slm/models/phi-3-mini-q4.gguf
```

### Option 2: Manual Download

```bash
# Create models directory
sudo mkdir -p /var/lib/slm/models
sudo chmod 755 /var/lib/slm/models

# Download model using huggingface-cli
huggingface-cli download microsoft/Phi-3-mini-4k-instruct \
    --local-dir /var/lib/slm/models/phi-3-mini \
    --local-dir-use-symlinks False
```

### Option 3: Manual with Quantization

```bash
# Install llama.cpp
git clone https://github.com/ggerganov/llama.cpp.git
cd llama.cpp
cmake -B build
cmake --build build --config Release

# Download original model
huggingface-cli download microsoft/Phi-3-mini-4k-instruct

# Quantize to INT4
./build/bin/llama-quantize \
    models/phi-3-mini/ggml-model-f16.gguf \
    /var/lib/slm/models/phi-3-mini-q4.gguf \
    Q4_K_M
```

## Model Format Requirements

### GGUF (Recommended for llama.cpp)

- Extension: `.gguf` or `.bin`
- Quantization: Q4_K_M or Q5_K_S recommended
- Context length: 2048-4096 tokens

### ONNX (For ONNX Runtime)

- Extension: `.onnx`
- Opset: 14 or higher
- Quantization: INT8 recommended

## Storage Requirements

| Model | Full Precision | INT4 Quantized |
|-------|----------------|----------------|
| Phi-3-mini-4k | ~8 GB | ~2.3 GB |
| Qwen 2.5 0.5B | ~4 GB | ~1.0 GB |
| TinyLlama 1.1B | ~6 GB | ~1.6 GB |

## Memory Requirements

For inference at <10ms latency:

| Model | RAM Required | CPU Cores |
|-------|--------------|-----------|
| Phi-3-mini-4k | 4 GB | 4+ |
| Qwen 2.5 0.5B | 2 GB | 2+ |
| TinyLlama 1.1B | 3 GB | 2+ |

## Verification

After downloading, verify the model:

```bash
# Check model file exists
ls -la /var/lib/slm/models/

# Verify with llama-cli (if using GGUF)
./llama-cli -m /var/lib/slm/models/phi-3-mini-q4.gguf \
    -p "What is 2+2?" \
    -n 10
```

## Model Updates

To update models:

```bash
# Remove old model
rm -rf /var/lib/slm/models/phi-3-mini

# Download new version
huggingface-cli download microsoft/Phi-3-mini-4k-instruct \
    --local-dir /var/lib/slm/models/phi-3-mini
```

## Troubleshooting

### Out of Disk Space

The download may require significant disk space temporarily. Ensure you have at least 2x the final model size available.

### Permission Issues

```bash
sudo chown -R root:root /var/lib/slm/models
sudo chmod -R 755 /var/lib/slm/models
```

### Network Issues

If downloads fail, try:
- Using a mirror
- Downloading individual files manually
- Using the `--resume-download` flag

## License

Models are subject to their respective licenses:
- **Phi-3-mini**: Microsoft Research License
- **Qwen**: Alibaba License
- **TinyLlama**: Apache 2.0

Ensure you comply with model licenses when using them in production.

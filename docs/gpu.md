# GPU Confidential Computing

## Overview

COCOON workers use GPUs for AI inference inside TDX VMs. This requires:

1. **GPU Passthrough** - Gives the TDX guest direct access to GPU hardware (via VFIO)
2. **GPU Attestation** - Proves the GPU is in Confidential Computing mode
3. **Model Validation** - Verifies that the correct model is loaded

## Hardware Requirements

### Supported GPUs

**Minimum:**
- NVIDIA H100 or newer
- Confidential Computing (CC) support
- Updated VBIOS for attestation (requires NVIDIA support)

**Tested:**
- NVIDIA H200 NVL

**Note:** Consumer GPUs (RTX series) are not supported for production.

### VBIOS Update

**Required for GPU attestation** (proving GPU is in CC mode):

GPU attestation requires a CC-enabled VBIOS. Standard VBIOS versions may not support attestation features.

**How to update:**
Request a CC-enabled VBIOS from NVIDIA support, provide details and flash it per the instructions.

**Important:** VBIOS updates are only available through official NVIDIA support channels. This is not optional for production deployment.

## GPU Passthrough (VFIO)

### Concept

VFIO (Virtual Function I/O) allows TDX guest to access GPU hardware directly:
- Guest has direct GPU access (no hypervisor mediation)
- Near-native performance
- GPU memory isolated from host

### Host Setup

> [!IMPORTANT]
> On HGX hosts using shared partitions, **initialize the fabric before binding any GPU to VFIO**.
> After each host boot, run `sudo ./scripts/setup-nvidia-fabric --init` while all GPUs are idle and bound to the NVIDIA driver.
> The script needs `nvidia-smi` to map physical GPU IDs to PCI addresses. See [Multi-GPU Setup](#multi-gpu-setup) for partition selection and activation.

```bash
# List GPUs and check their readiness
./scripts/setup-gpu-vfio

# Prepare a GPU for passthrough
sudo ./scripts/setup-gpu-vfio --setup 0000:01:00.0

# Check the idle GPU as the user who will launch the worker
./scripts/setup-gpu-vfio --verify 0000:01:00.0
```

[`setup-gpu-vfio --setup`](../scripts/setup-gpu-vfio) enables CC, configures VFIO permissions and binds the GPU to `vfio-pci`. The launcher checks every selected GPU and stops if VFIO binding or CC mode cannot be verified.

Non-root checks use [NVIDIA's VFIO backend](https://github.com/NVIDIA/gpu-admin-tools#mmio-through-vfio-pci). The worker user needs access to `/dev/vfio/vfio` and the GPU's `/dev/vfio/<group>` device. Setup prefers the `kvm` group when available. Set `VFIO_DEVICE_GROUP` during setup to choose another group. If an existing `gpu-admin-tools` checkout lacks `--mmio-access-type vfio`, update it before launching.

After stopping the worker, run `sudo ./scripts/setup-gpu-vfio --restore 0000:01:00.0` to return the GPU to the host.

### QEMU Configuration

Without GPU passthrough, [`cocoon-launch`](../scripts/cocoon-launch) keeps the original single PCIe root port and default MMIO64 settings.

With GPU passthrough, it creates eight PCIe root ports and sets a 16 TiB MMIO64 window. On TDX workers, it fills unused ports with empty virtio serial controllers to keep the [measured ACPI layout](tdx-and-images.md#measurement-registers) consistent across GPU counts.

## GPU Attestation

### Basics

NVIDIA GPUs with CC support can generate hardware attestations similar to TDX:

1. GPU has hardware attestation key (burned into GPU)
2. GPU generates attestation including:
   - GPU model and VBIOS version
   - CC mode status (on/off)
   - Firmware measurements
3. Attestation signed by NVIDIA's root keys

### Verification at Boot

Implementation: [`reprodebian/gpu_attest/gpu_attest.py`](../reprodebian/gpu_attest/gpu_attest.py)

GPU attestation runs at guest boot only. Before the worker starts, `nvidia-tee.service` lists the GPUs visible through NVML and requires the driver to report **Not Ready**. It verifies each GPU in a fresh process with a new nonce and requires exactly one claim matching that nonce and the GPU's attestation certificate. Missing results or duplicate GPU identities block startup.

The guest checks the passthrough mode in each signed GPU report. A single Blackwell GPU may report single passthrough (SPT) or multiple passthrough (MPT). A single Hopper GPU must report SPT unless its report predates the feature flag. For a multi-GPU guest, every Blackwell GPU must report MPT. Mixed modes and PPCIe block startup.

After every GPU passes, the guest checks the visible UUIDs and architectures again and verifies CC mode and NVLink connectivity locally. The service confirms the driver is still **Not Ready**, sets it to **Ready** and reads the state back. A failed or unexpected readiness check blocks worker startup. The service never clears readiness.

After success, the service stays active. A repeated `systemctl start nvidia-tee.service` does nothing. The unit refuses manual stops and restarts. To attest again, reboot the guest after draining the worker. If startup fails while the driver is still **Not Ready**, resolve the error and retry with `systemctl start cocoon-ready.target spec.service` inside the guest.

**Policy:** See [`reprodebian/gpu_attest/attest_policy.json`](../reprodebian/gpu_attest/attest_policy.json)

Checks include:
- GPU architecture matches
- Attestation signature verified
- Certificate chains valid (not revoked)
- VBIOS and driver measurements match
- Nonce matches (prevents replay)

### Current Limitation

GPU attestation currently requires updated VBIOS. If VBIOS is outdated:
- Verification fails
- Guest won't start
- Contact NVIDIA support for VBIOS update

### Integration with COCOON

GPU verification happens at boot, result not currently included in TLS certificate user claims.

**Security note:** Malicious host could:
- Disable GPU (guest detects this and fails to start)
- Cannot affect correctness of successful computations
- Cannot fake GPU attestation (NVIDIA signature verification)

## Model Validation

Client needs to verify that the worker uses the correct model (not a cheaper/different one). Models are too large to include in TDX measurements.

**Solution:**

Models are built using [`scripts/build-model`](../scripts/build-model):

```bash
# Build model with automatic hash
./scripts/build-model google/gemma-3-270m

# Build specific commit
./scripts/build-model google/gemma-3-270m@abc123

# Verify against known hash
./scripts/build-model google/gemma-3-270m@abc123:def456...
```

**Build process:**
1. Downloads model from HuggingFace
2. Creates reproducible tar archive (sorted, normalized timestamps)
3. Generates dm-verity hash
4. Outputs: `model@commit:hash /path/to/tar`

**Caching and concurrency:**
- Skips tar creation if `.tar` exists for the same commit and model config
- Skips verity generation if `.hash` exists
- Per-model locking allows concurrent builds of different models
- Atomic writes prevent corruption on Ctrl-C

### Model config

A model can have a config with its engine settings in `models/<model>.json`, where every character of the model name except letters and digits is replaced with `_`, for example `models/Qwen_Qwen3_8B.json`. `build-model` puts it into the archive as `cocoon.json`, so the settings are covered by the model hash. An operator cannot change them, and a new config means a new model hash in the root contract.

```json
{
  "engine": "sglang",
  "args": ["--reasoning-parser", "qwen3"],
  "gpus": {
    "1": {"max_active_requests": 60, "args": ["--context-length", "32768"]},
    "4": {"max_active_requests": 200}
  }
}
```

| Field | Meaning |
|-------|---------|
| `engine` | `sglang` or `vllm`. One engine per model |
| `args` | Optional engine arguments for any number of GPUs |
| `gpus` | Settings for each supported number of GPUs, from 1 to 8 |
| `gpus.N.max_active_requests` | Number of requests the worker accepts at once |
| `gpus.N.args` | Optional engine arguments added after `args`. A flag cannot be in both lists |

The guest counts the GPUs itself and does not start the worker if the config has no section for that number. `cocoon-launch` makes the same check before launch. Unknown fields are errors. The worker sets the address, port, model path, served model name and tensor parallel size, so `args` cannot contain them. The engine version is fixed in the worker spec.

A model without a config runs on SGLang with 60 requests and any number of GPUs. Its hash is the same as before configs were introduced.

Check a config with `./spec/spec-worker/model-config models/<model>.json`. Add `--gpus N` to print the settings for `N` GPUs.

**How a worker proves the correct model:**

1. **dm-verity protection:** Model disk protected with dm-verity (host cannot tamper)
2. **Hash verification:** At QEMU startup, kernel verifies dm-verity hash
3. **Runtime vars:** MODEL_COMMIT and MODEL_VERITY_HASH passed to worker config

**Client verification:**
- Worker advertises model name with verity hash
- dm-verity ensures exact model content matches hash
- Host cannot tamper with model data without detection

**Benefit:** Single model archive can be shared by multiple workers on same host (read-only mount).

## Multi-GPU Setup

### One worker across multiple GPUs

Use up to eight Blackwell GPUs with CC, NVLink encryption (NVLE) and NVLink peer access between every pair. The guest accepts Hopper GPUs only in single-GPU mode.

For shared partitions on HGX, start with all GPUs idle and bound to the NVIDIA driver. Use [`setup-nvidia-fabric`](../scripts/setup-nvidia-fabric) to select a group.

1. Run `sudo ./scripts/setup-nvidia-fabric --init` before VFIO binding on each host boot. This records physical IDs and PCI addresses and switches Fabric Manager to shared mode.
2. Run `sudo ./scripts/setup-nvidia-fabric --list-partitions` and choose a partition matching the GPUs for this worker.
3. [Prepare each GPU for VFIO](#host-setup), then activate the partition with `sudo ./scripts/setup-nvidia-fabric --enable ID`. Replace `ID` with the listed partition ID.

For `--init` and `--reset`, `--config` must point to the file used by `nvidia-fabricmanager.service`. Fabric Manager can still be initializing after systemd reports it as running. In shared mode, the helper checks for supported partitions immediately. It retries temporary connection and readiness errors once per second for up to 30 seconds.

On HGX B200, the first start after switching from automatic to shared mode can return an empty list even after the fabric is configured. On this transition, the first successful query with an empty list triggers an immediate GPU idle check and one more restart in shared mode. After that restart, `--init` allows up to 30 seconds for partitions to appear. Running `--init` again with shared mode already configured and running does not restart the service.

To restore automatic mode, stop all GPU workloads and run `sudo ./scripts/setup-nvidia-fabric --reset`. The helper checks that all GPUs are idle, then starts or restarts Fabric Manager even if the file already contains `FABRIC_MODE=0`. It keeps the saved GPU map.

If startup or verification fails after a mode change, the helper stops Fabric Manager, restores the previous config and starts the service again only if it was running before. If it cannot confirm that the GPUs are idle or the service has stopped, it leaves the new config in place and reports where it saved the previous one.

List PCI addresses in the `[node]` section of `worker.conf` or repeat `--gpu` before the config path.

```ini
gpu = 0000:01:00.0, 0000:41:00.0
```

```bash
./scripts/cocoon-launch --gpu 0000:01:00.0 --gpu 0000:41:00.0 worker.conf
```

Both examples set `--tensor-parallel-size 2` for SGLang or vLLM. Choose a model that supports the selected parallel size.

### Separate workers

To run two independent workers, give each instance its own GPU.

```bash
# Worker 1 - GPU 0, instance 0
./scripts/cocoon-launch --instance 0 --gpu 0000:01:00.0 worker.conf

# Worker 2 - GPU 1, instance 1
./scripts/cocoon-launch --instance 1 --gpu 0000:41:00.0 worker.conf
```

Each instance gets its own VM, ports and persistent disk.

## Security Considerations

### What GPU Attestation Proves

- Specific GPU model (H200, not H100 or A100)
- CC mode enabled (confidential computing active)
- VBIOS and driver versions (firmware integrity)
- NVIDIA signatures valid (not tampered)

### What GPU Attestation Does Not Prove

- GPU cannot be disabled by host (availability not guaranteed)
- Absence of side channels (timing, power analysis)
- Model integrity (handled separately via config hash)

### Trust Model

**We trust:**
- NVIDIA GPU hardware
- NVIDIA attestation infrastructure (signing keys, RIM service)
- GPU firmware (verified via attestation)

**We do NOT trust:**
- Host OS
- GPU could be unplugged (but computation correctness unaffected)

## Next Steps

- For TDX attestation: [TDX and Images](tdx-and-images.md)
- For RA-TLS integration: [RA-TLS](ra-tls.md)
- For deployment: [Deployment](deployment.md)

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# Copyright (c) 2023 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
#
import argparse
import ctypes
import json
import multiprocessing
import os
import sys
import traceback

HOPPER_ARCH = 9
BLACKWELL_ARCH = 10


def log(message):
    print(f"[gpu_attest] {message}", flush=True)


def p2p_status_description(nvml, status):
    for name in ("OK", "CHIPSET_NOT_SUPPORTED", "GPU_NOT_SUPPORTED",
                 "IOH_TOPOLOGY_NOT_SUPPORTED", "DISABLED_BY_REGKEY",
                 "NOT_SUPPORTED", "UNKNOWN"):
        if getattr(nvml, f"NVML_P2P_STATUS_{name}", None) == status:
            return f"NVML_P2P_STATUS_{name} ({status})"
    return f"unrecognized NVML P2P status ({status})"


def check_nvlink_topology(nvml, attested):
    """Require the architecture's security mode and NVLink paths between GPUs.

    These are guest NVML observations, not signed NVLink/NVSwitch evidence.
    Hopper supports single-GPU CC only. Blackwell supports single-GPU CC or
    multi-GPU CC with NVLink encryption.
    """
    if not attested:
        raise RuntimeError("No GPU evidence available for NVLink checks")

    # nvml.h mode values. The pinned R550 Python binding predates the NVLE
    # constant, but exposes the required settings API.
    nvle_mode = 2
    architectures = set(attested.values())
    if architectures not in ({HOPPER_ARCH}, {BLACKWELL_ARCH}):
        raise RuntimeError("NVLink checks require a homogeneous Hopper or Blackwell GPU group")
    expected_uuids = list(attested)
    log(f"Attested GPU inventory: count={len(expected_uuids)}, architectures={sorted(architectures)}, UUIDs={expected_uuids}")

    settings = nvml.c_nvmlSystemConfComputeSettings_v1_t()
    status = nvml.nvmlSystemGetConfComputeSettings(ctypes.byref(settings))
    if status != nvml.NVML_SUCCESS:
        raise nvml.NVMLError(status)
    log(f"GPU security settings: ccFeature={settings.ccFeature}, multiGpuMode={settings.multiGpuMode}, "
        f"environment={settings.environment}, devToolsMode={settings.devToolsMode}")
    if settings.devToolsMode != 0 or settings.environment != 2:
        raise RuntimeError("GPU security checks require a production environment with DevTools disabled")

    handles = {}
    count = nvml.nvmlDeviceGetCount()
    log(f"NVML visible GPU count: {count}; expected: {len(attested)}")
    for index in range(count):
        handle = nvml.nvmlDeviceGetHandleByIndex(index)
        uuid = nvml.nvmlDeviceGetUUID(handle)
        architecture = nvml.nvmlDeviceGetArchitecture(handle)
        log(f"GPU index={index}: UUID={uuid}, architecture={architecture}")
        if uuid not in attested or uuid in handles:
            raise RuntimeError(f"Unexpected or duplicate GPU {uuid} after attestation")
        if architecture != attested[uuid]:
            raise RuntimeError(f"GPU {uuid}: visible architecture differs from attestation evidence")
        handles[uuid] = handle
    if count != len(attested):
        raise RuntimeError("Visible GPU inventory differs from attestation evidence")

    if count == 1:
        if settings.ccFeature != 1 or settings.multiGpuMode != 0:
            raise RuntimeError("A single GPU requires ordinary CC mode, not a multi-GPU mode")
        log(f"GPU {expected_uuids[0]}: production CC enabled; no inter-GPU NVLink required")
        return
    if architectures == {HOPPER_ARCH}:
        raise RuntimeError("Hopper supports single-GPU CC only; multi-GPU/PPCIe mode is not supported")
    if settings.ccFeature != 1 or settings.multiGpuMode != nvle_mode:
        raise RuntimeError(f"Blackwell requires CC and NVLink encryption (NVLE); driver reports mode {settings.multiGpuMode}")
    mode_name = "Blackwell NVLE (NVLink encrypted)"

    log(f"GPU security mode: {mode_name}; production environment, DevTools disabled")

    for uuid, handle in handles.items():
        active_links = 0
        log(f"GPU {uuid}: checking {nvml.NVML_NVLINK_MAX_LINKS} NVLink port indices")
        for link in range(nvml.NVML_NVLINK_MAX_LINKS):
            try:
                active = nvml.nvmlDeviceGetNvLinkState(handle, link)
            except (nvml.NVMLError_NotSupported, nvml.NVMLError_InvalidArgument) as error:
                # Some physical port indices do not exist on a given SKU.
                log(f"GPU {uuid} NVLink {link}: state unavailable: {type(error).__name__}: {error}")
                continue
            except nvml.NVMLError as error:
                raise RuntimeError(f"GPU {uuid} NVLink {link}: state query failed: {error}") from error
            if active == nvml.NVML_FEATURE_ENABLED:
                peer_type = nvml.nvmlDeviceGetNvLinkRemoteDeviceType(handle, link)
                peer_name = {nvml.NVML_NVLINK_DEVICE_TYPE_GPU: "GPU",
                             nvml.NVML_NVLINK_DEVICE_TYPE_SWITCH: "SWITCH"}.get(peer_type, "UNKNOWN")
                log(f"GPU {uuid} NVLink {link}: active, peer={peer_name} ({peer_type})")
                if peer_type not in (nvml.NVML_NVLINK_DEVICE_TYPE_GPU, nvml.NVML_NVLINK_DEVICE_TYPE_SWITCH):
                    raise RuntimeError(f"GPU {uuid} NVLink {link}: unexpected peer type {peer_type}")
                active_links += 1
            else:
                log(f"GPU {uuid} NVLink {link}: inactive (state={active})")
        if active_links == 0:
            raise RuntimeError(f"GPU {uuid}: no active NVLinks or NVLink state queries are unsupported")
        log(f"GPU {uuid}: {active_links} active NVLink(s)")

    log(f"Checking NVLink P2P paths: {count * (count - 1)} directed GPU pairs")
    for source, source_handle in handles.items():
        peers = []
        for target, target_handle in handles.items():
            if source == target:
                continue
            log(f"NVLink P2P {source} -> {target}: querying status")
            try:
                status = nvml.nvmlDeviceGetP2PStatus(source_handle, target_handle,
                                                   nvml.NVML_P2P_CAPS_INDEX_NVLINK)
            except nvml.NVMLError as error:
                raise RuntimeError(f"NVLink path query failed: {source} -> {target}: "
                                   f"{type(error).__name__}: {error} (NVML error {error.value})") from error
            description = p2p_status_description(nvml, status)
            log(f"NVLink P2P {source} -> {target}: {description}")
            if status != nvml.NVML_P2P_STATUS_OK:
                raise RuntimeError(f"NVLink path unavailable: {source} -> {target}: {description}")
            peers.append(target)
        log(f"GPU {source}: NVLink peers: {', '.join(peers)}")
    log(f"NVLink topology valid for {count} GPUs; mode: {mode_name}")


def visible_gpu_uuids(nvml):
    uuids = [nvml.nvmlDeviceGetUUID(nvml.nvmlDeviceGetHandleByIndex(i))
             for i in range(nvml.nvmlDeviceGetCount())]
    if not uuids or not all(uuids) or len(set(uuids)) != len(uuids):
        raise RuntimeError(f"Missing or duplicate GPU identities in NVML inventory: {uuids}")
    return uuids


def attest_gpu(index, uuid, result):
    """Run once in a fresh interpreter. Only report success after validating this GPU's claim."""
    from nv_attestation_sdk import attestation
    from verifier import cc_admin
    from verifier.config import BaseSettings
    from verifier.nvml import NvmlHandler

    nonce = os.urandom(32)
    client = attestation.Attestation()
    client.set_name("attest")
    client.set_nonce(nonce.hex())
    client.set_claims_version("3.0")
    client.add_verifier(attestation.Devices.GPU, attestation.Environment.LOCAL, "", "")

    # get_evidence() collects every GPU. Use the pinned verifier's collector for one index.
    cc_admin.init_nvml(ppcie_mode=False)
    try:
        # This also initializes the handle table used by NvmlHandler.
        if index >= NvmlHandler.get_number_of_gpus():
            raise RuntimeError(f"GPU {uuid} disappeared before attestation")
        gpu = NvmlHandler(index=index, nonce=nonce, settings=BaseSettings)
        if gpu.get_uuid() != uuid:
            raise RuntimeError(f"GPU index {index} changed from {uuid} to {gpu.get_uuid()}")
        if client.attest([gpu]) is not True:
            raise RuntimeError(f"GPU {uuid}: evidence verification failed")
    finally:
        NvmlHandler.close_nvml()

    ueid = validate_gpu_token(client, gpu, nonce.hex())
    result.send((gpu.get_gpu_architecture(), ueid, attested_gpu_mode(gpu)))


def validate_gpu_token(client, gpu, nonce):
    # nvtrust 2025.10.09.001 numbers claims within each call and uses the
    # attestation leaf certificate serial as the unique entity ID (UEID).
    uuid = gpu.get_uuid()
    token = client.get_token()
    _, verifiers = json.loads(token)
    if set(verifiers) != {"LOCAL_GPU_CLAIMS"}:
        raise RuntimeError(f"GPU {uuid}: unexpected attestation verifiers")
    _, claims = verifiers["LOCAL_GPU_CLAIMS"]
    if set(claims) != {"GPU-0"}:
        raise RuntimeError(f"GPU {uuid}: expected exactly one local GPU claim")

    # nvtrust's OCSP check converts the PyOpenSSL chain to cryptography in place.
    leaf = gpu.get_attestation_cert_chain()[0]
    ueid = str(leaf.serial_number if hasattr(leaf, "serial_number") else leaf.get_serial_number())
    with open(os.path.join(os.path.dirname(__file__), "attest_policy.json")) as json_file:
        policy = json.load(json_file)
    rules = policy["authorization-rules"]
    rules["overall-claims"]["eat_nonce"] = nonce
    rules["detached-claims"].update(eat_nonce=nonce, ueid=ueid)
    if client.validate_token(json.dumps(policy), token) is not True:
        raise RuntimeError(f"GPU {uuid}: attestation token policy validation failed")
    return ueid


def attested_gpu_mode(gpu):
    from verifier.attestation import AttestationReport
    from verifier.config import GPU_ARCHITECTURE_MAP

    # Claims v3 omit the mode. Reparse the same cached report nvtrust verified.
    settings = GPU_ARCHITECTURE_MAP[gpu.get_gpu_architecture()]
    report = AttestationReport(gpu.get_attestation_report(), settings)
    opaque = report.get_response_message().get_opaque_data()
    mode = opaque.get_data("OPAQUE_FIELD_ID_FEATURE_FLAG")
    if mode == b"":
        # The feature flag was introduced in opaque data version 1.
        if opaque.get_data("OPAQUE_FIELD_ID_OPAQUE_DATA_VERSION") in (b"", 0):
            return None
        raise RuntimeError(f"GPU {gpu.get_uuid()}: missing passthrough mode in attestation report")
    return mode


def attest_gpus(uuids):
    attested = {}
    ueids = set()
    # The local verifier retains mutable per-architecture state. Never reuse
    # a process, even for two GPUs of the same model.
    ctx = multiprocessing.get_context("spawn")
    for index, uuid in enumerate(uuids):
        log(f"Attesting GPU {index + 1}/{len(uuids)}: {uuid}")
        reader, writer = ctx.Pipe(duplex=False)
        with reader, writer:
            worker = ctx.Process(name=f"attest-{uuid}", target=attest_gpu, args=(index, uuid, writer))
            worker.start()
            writer.close()
            try:
                result = reader.recv()
            except EOFError:
                result = None
            finally:
                worker.join()
            if result is None:
                raise RuntimeError(f"GPU {uuid}: verifier returned no result (exit status {worker.exitcode})")
            if worker.exitcode != 0:
                raise RuntimeError(f"GPU {uuid}: verifier exited with status {worker.exitcode}")
        architecture, ueid, mode = result
        if ueid in ueids:
            raise RuntimeError(f"GPU {uuid}: duplicate attestation certificate identity")
        # Blackwell can report MPT even when only one GPU is assigned.
        if len(uuids) == 1:
            expected_modes = ("SPT", "MPT") if architecture == BLACKWELL_ARCH else ("SPT",)
        else:
            expected_modes = ("MPT",)
        legacy_hopper = len(uuids) == 1 and architecture == HOPPER_ARCH and mode is None
        if not legacy_hopper and mode not in expected_modes:
            raise RuntimeError(f"GPU {uuid}: expected attested passthrough mode {' or '.join(expected_modes)}, "
                               f"got {mode or 'no mode'}")
        ueids.add(ueid)
        attested[uuid] = architecture
        log(f"GPU {uuid}: evidence and token policy verified, passthrough mode={mode or 'legacy Hopper'}")

    return attested


def gpu_ready(nvml):
    state = nvml.nvmlSystemGetConfComputeGpusReadyState()
    if state not in (nvml.NVML_CC_ACCEPTING_CLIENT_REQUESTS_FALSE,
                     nvml.NVML_CC_ACCEPTING_CLIENT_REQUESTS_TRUE):
        raise RuntimeError(f"Unknown GPU Ready State: {state!r}")
    return state == nvml.NVML_CC_ACCEPTING_CLIENT_REQUESTS_TRUE


def main():
    parser = argparse.ArgumentParser(description="Attest the guest GPUs before worker startup")
    parser.add_argument("--set-ready", action="store_true",
                        help="Enable and confirm GPU readiness after all boot checks pass")
    args = parser.parse_args()

    import pynvml as nvml

    # Keep the same driver session open across the entire boot check.
    nvml.nvmlInit()
    try:
        uuids = visible_gpu_uuids(nvml)
        # Clearing readiness after the driver accepts requests is irreversible.
        if gpu_ready(nvml):
            raise RuntimeError("GPUs are already Ready. Refusing to re-attest or change readiness.")

        attested = attest_gpus(uuids)
        log("Checking NVLink topology and GPU security mode")
        check_nvlink_topology(nvml, attested)

        if gpu_ready(nvml):
            raise RuntimeError("GPUs became Ready before boot attestation completed")
        if args.set_ready:
            status = nvml.nvmlSystemSetConfComputeGpusReadyState(nvml.NVML_CC_ACCEPTING_CLIENT_REQUESTS_TRUE)
            if status != nvml.NVML_SUCCESS:
                raise nvml.NVMLError(status)
            if not gpu_ready(nvml):
                raise RuntimeError("Driver did not confirm GPU Ready State after attestation")
            log("GPU Ready State confirmed")
    finally:
        nvml.nvmlShutdown()

    log(f"FINAL RESULT: PASS; evidence, token policy, and GPU security/topology checks passed for {len(attested)} GPU(s)")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        log(f"FAILED: {type(error).__name__}: {error}")
        traceback.print_exc(file=sys.stdout)
        log("FINAL RESULT: FAIL")
        sys.exit(1)

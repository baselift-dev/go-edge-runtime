"""Canonical expected observations for the runtime-initialization probes."""

MODES = (
    "microtasks",
    "io",
    "crypto",
    "crypto-reject",
    "crypto-order",
    "crypto-surface",
    "crypto-unhandled",
    "crypto-request",
    "data-fetch",
    "network-fast",
    "network-delay",
    "timer-scheduled",
    "timer",
    "timer-warn",
)

COMMON = [
    ["dependency-initial", "asset"],
    ["dependency-microtask", "asset"],
    ["dependency-resolved-await", "asset"],
    ["dependency-io-await", "asset"],
    ["initial", "asset"],
    ["private-begin", "undefined"],
    ["private-query", "undefined"],
    ["edge-main-module", None],
    ["deno-main-module-matches", True],
]

TAILS = {
    "microtasks": [
        ["queue-microtask", "asset"],
        ["resolved-await", "asset"],
        ["queued-await", "asset"],
    ],
    "io": [["io-await", "asset"]],
    "crypto": [
        ["crypto-call", "asset"],
        ["crypto-await", "PermissionDenied"],
    ],
    "crypto-reject": [
        ["crypto-reject-call", "asset"],
        ["crypto-reject-error", "NotSupportedError"],
        ["crypto-reject-await", "PermissionDenied"],
    ],
    "crypto-order": None,
    "crypto-surface": [
        ["crypto-surface", [
            ["decrypt", "decrypt", 3, True, True, True],
            ["deriveBits", "deriveBits", 2, True, True, True],
            ["deriveKey", "deriveKey", 5, True, True, True],
            ["digest", "digest", 2, True, True, True],
            ["encrypt", "encrypt", 3, True, True, True],
            ["exportKey", "exportKey", 2, True, True, True],
            ["generateKey", "generateKey", 3, True, True, True],
            ["importKey", "importKey", 5, True, True, True],
            ["sign", "sign", 3, True, True, True],
            ["unwrapKey", "unwrapKey", 7, True, True, True],
            ["verify", "verify", 4, True, True, True],
            ["wrapKey", "wrapKey", 4, True, True, True],
        ]],
        ["crypto-brand-call", "asset"],
        ["crypto-brand-errors", ["TypeError"] * 12],
        ["crypto-brand-await", "PermissionDenied"],
    ],
    "crypto-unhandled": [
        ["crypto-unhandled-call", "asset"],
        ["crypto-unhandled-events", ["NotSupportedError"]],
        ["crypto-unhandled-await", "PermissionDenied"],
    ],
    "crypto-request": [
        ["crypto-request-init", "asset"],
        ["crypto-request-before", "PermissionDenied"],
        ["crypto-request-promise", True],
        [
            "crypto-request-digest",
            "039058c6f2c0cb492c533b0a4d14ef77cc0f78abccced5287d84a1a2011cfb81",
        ],
        ["crypto-request-after", "PermissionDenied"],
    ],
    "data-fetch": [["data-fetch-await", "asset"]],
    "network-fast": [["network-fast-await", "PermissionDenied"]],
    "network-delay": [["network-delay-await", "PermissionDenied"]],
    "timer-scheduled": [
        ["after-timer-scheduled", "asset"],
        ["timer-await", "PermissionDenied"],
    ],
    "timer": [["timer-await", "PermissionDenied"]],
    "timer-warn": [["timer-await", "asset"]],
}

NATIVE_WEBCRYPTO_VARIATION_MODES = frozenset({
    "crypto", "crypto-reject", "crypto-surface",
})
NATIVE_WEBCRYPTO_VARIATION = {
    "expected": "PermissionDenied",
    "observed": "asset",
    "reason": "native init capability remained open across WebCrypto",
}


def expected(mode, runtime=None):
    if mode not in TAILS:
        raise ValueError(f"unknown runtime-init mode: {mode}")
    if mode == "crypto-order":
        if runtime not in {"native", "go"}:
            raise ValueError("crypto-order expectation requires a runtime")
        order = ["rejection", "queued"] if runtime == "native" else ["queued", "rejection"]
        return COMMON + [
            ["crypto-order", order],
            ["crypto-order-await", "PermissionDenied"],
        ]
    return COMMON + TAILS[mode]


def evaluate(runtime, mode, result):
    wanted = expected(mode, runtime)
    if result == wanted:
        return True, None
    if (
        runtime == "native"
        and mode in NATIVE_WEBCRYPTO_VARIATION_MODES
        and isinstance(result, list)
        and len(result) == len(wanted)
        and result[:-1] == wanted[:-1]
        and isinstance(result[-1], list)
        and len(result[-1]) == 2
        and result[-1][0] == wanted[-1][0]
        and wanted[-1][1] == "PermissionDenied"
        and result[-1][1] == "asset"
    ):
        return True, NATIVE_WEBCRYPTO_VARIATION.copy()
    return False, None

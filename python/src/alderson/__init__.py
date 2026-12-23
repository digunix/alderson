"""Alderson zero-PyTorch ONNX streaming security sidecar."""

from alderson.canonicalizer import canonicalize_log, scrub_pii
from alderson.features import CONTEXT_FEATURE_DIM, EventContextMeta, OnlineBaselineTracker
from alderson.hooks import AlertHook, CallbackHook, HookConfig, HookDispatcher, hmac_sha256_hex
from alderson.runtime import AldersonConfig, AldersonDecision, AldersonEngine, AldersonSidecar, create_http_server
from alderson.syntax_verifier import SyntaxVerdict, verify_http_syntax

__all__ = [
    "CONTEXT_FEATURE_DIM",
    "EventContextMeta",
    "OnlineBaselineTracker",
    "AlertHook",
    "CallbackHook",
    "HookConfig",
    "HookDispatcher",
    "AldersonConfig",
    "AldersonDecision",
    "AldersonEngine",
    "AldersonSidecar",
    "SyntaxVerdict",
    "canonicalize_log",
    "create_http_server",
    "hmac_sha256_hex",
    "scrub_pii",
    "verify_http_syntax",
]

"""Alderson zero-PyTorch ONNX streaming security sidecar."""

from alderson.canonicalizer import canonicalize_log, scrub_pii
from alderson.features import CONTEXT_FEATURE_DIM, EventContextMeta, OnlineBaselineTracker
from alderson.runtime import AldersonConfig, AldersonDecision, AldersonEngine, AldersonSidecar, create_http_server
from alderson.syntax_verifier import SyntaxVerdict, verify_http_syntax

__all__ = [
    "CONTEXT_FEATURE_DIM",
    "EventContextMeta",
    "OnlineBaselineTracker",
    "AldersonConfig",
    "AldersonDecision",
    "AldersonEngine",
    "AldersonSidecar",
    "SyntaxVerdict",
    "canonicalize_log",
    "create_http_server",
    "scrub_pii",
    "verify_http_syntax",
]

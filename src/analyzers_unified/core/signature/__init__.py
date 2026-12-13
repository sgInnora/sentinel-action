#!/usr/bin/env python3

"""
APK签名v4分析模块

提供.idsig文件解析、Merkle树验证等功能
支持Android 15+的APK Signature Scheme v4

模块结构:
- idsig_parser: .idsig文件解析器
- merkle_tree_parser: Merkle树增量验证
"""

from .idsig_parser import IdSigHeader, IdSigParser, SignatureAlgorithmInfo, SigningInfoBlock
from .merkle_tree_parser import MerkleTreeNode, MerkleTreeParser
from .signature_verifier import SignatureSchemeResult, detect_signature_schemes


__all__ = [
    "IdSigParser",
    "IdSigHeader",
    "SigningInfoBlock",
    "SignatureAlgorithmInfo",
    "MerkleTreeParser",
    "MerkleTreeNode",
    "SignatureSchemeResult",
    "detect_signature_schemes",
]

#
# SPDX-License-Identifier: Apache-2.0
r"""
==========================================
B114: Test for uncontrolled decompression
==========================================

This plugin looks for decompression of untrusted data without a size limit,
which can be abused as a "decompression bomb": a small compressed payload that
expands into a huge amount of data and exhausts the available memory or disk.

It flags two patterns from the standard-library compression modules
(``gzip``, ``zlib``, ``bz2`` and ``lzma``):

- the one-shot ``decompress()`` helpers, which decompress their whole input in
  memory at once, and
- reading a compressed file object opened with ``open()`` via ``read()``
  without passing a size limit.

When such a call is found, Bandit reports a MEDIUM severity issue. The
confidence is LOW because Bandit cannot tell whether the data being
decompressed is actually untrusted.

:Example:

.. code-block:: none

    >> Issue: [B114:decompression_bomb] Use of gzip.decompress on untrusted
       data can expand into a decompression bomb and exhaust available memory.
       Severity: Medium   Confidence: Low
       CWE: CWE-409 (https://cwe.mitre.org/data/definitions/409.html)
       More Info: https://bandit.readthedocs.io/en/latest/plugins/b114_decompression_bomb.html
       Location: examples/decompression-bomb.py:6:0
    5   gzip.decompress(payload)
    6   zlib.decompress(payload)

.. seealso::

 - https://cwe.mitre.org/data/definitions/409.html
 - https://docs.python.org/3/library/gzip.html

.. versionadded:: 1.8.7

"""  # noqa: E501
import ast

import bandit
from bandit.core import issue
from bandit.core import test_properties as test

# One-shot helpers that decompress their whole input in memory with no limit.
DECOMPRESS_FUNCTIONS = (
    "gzip.decompress",
    "zlib.decompress",
    "bz2.decompress",
    "lzma.decompress",
)

# Modules whose open() returns a decompressing file object; reading it without
# a size argument expands the whole stream in memory.
COMPRESSED_OPEN_MODULES = ("gzip", "bz2", "lzma")


@test.checks("Call")
@test.test_id("B114")
def decompression_bomb(context):
    qualname = context.call_function_name_qual

    if qualname in DECOMPRESS_FUNCTIONS:
        return bandit.Issue(
            severity=bandit.MEDIUM,
            confidence=bandit.LOW,
            cwe=issue.Cwe.DATA_AMPLIFICATION,
            text=f"Use of {qualname} on untrusted data can expand into a "
            "decompression bomb and exhaust available memory.",
        )

    # <module>.open(...).read() with no size limit, e.g. gzip.open(path).read()
    node = context.node
    if (
        context.call_function_name == "read"
        and not node.args
        and not any(keyword.arg == "size" for keyword in node.keywords)
        and isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Call)
    ):
        opener = node.func.value.func
        if (
            isinstance(opener, ast.Attribute)
            and opener.attr == "open"
            and isinstance(opener.value, ast.Name)
            and opener.value.id in COMPRESSED_OPEN_MODULES
        ):
            return bandit.Issue(
                severity=bandit.MEDIUM,
                confidence=bandit.LOW,
                cwe=issue.Cwe.DATA_AMPLIFICATION,
                text=f"Reading from {opener.value.id}.open() without a size "
                "limit can expand into a decompression bomb and exhaust "
                "available memory.",
            )

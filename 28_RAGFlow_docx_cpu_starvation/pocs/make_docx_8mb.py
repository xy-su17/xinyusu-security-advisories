#!/usr/bin/env python3
"""Generate the 8 MB single-paragraph DOCX sample used for the RAGFlow ingestion CPU-starvation report.

Requirements: python-docx
The real OOXML structure is required; hand-built minimal OOXML is rejected by office_oxide.
"""
import sys
import docx

out = sys.argv[1] if len(sys.argv) > 1 else "docx_8.docx"
size_mb = int(sys.argv[2]) if len(sys.argv) > 2 else 8

d = docx.Document()
d.add_paragraph("A" * size_mb * 1024 * 1024)
d.save(out)
print(f"wrote {out} ({size_mb} MB single paragraph)")

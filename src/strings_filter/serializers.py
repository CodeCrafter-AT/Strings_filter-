"""Output serializers for terminal, JSON, CSV, and plain text."""

from __future__ import annotations

import csv
import io
import json
from typing import Any

from strings_filter import __version__
from strings_filter.models import FileScanResult


def serialize_results(
    results: list[FileScanResult],
    failures: list[dict[str, str]],
    fmt: str,
    show_offsets: bool = False,
    is_batch: bool = False,
) -> str:
    """Serialize one or more FileScanResult objects in the requested format."""
    norm = fmt.lower()
    if norm == "json":
        return _render_json(results, failures, is_batch=is_batch)
    if norm == "csv":
        return _render_csv(results)
    if norm == "text":
        return _render_text(results, show_offsets=show_offsets, is_batch=is_batch)
    if norm == "terminal":
        return _render_terminal(results, failures, show_offsets=show_offsets, is_batch=is_batch)
    raise ValueError(f"Unsupported output format: {fmt}")


def _render_terminal(
    results: list[FileScanResult],
    failures: list[dict[str, str]],
    show_offsets: bool,
    is_batch: bool,
) -> str:
    blocks: list[str] = []
    if is_batch:
        blocks.append(f"Batch Scan Summary: {len(results)} file(s) scanned, {len(failures)} failed")
        blocks.append("=" * 76)

    for res in results:
        st = res.stats
        cats = ", ".join(f"{k}:{v}" for k, v in st.category_counts.items()) or "none"
        blocks.append(f"File       : {res.file_name} ({res.file_path})")
        blocks.append(f"Size       : {res.file_size} bytes | Encodings: {', '.join(res.encodings_scanned)}")
        blocks.append(
            f"Stats      : raw={st.total_extracted_raw} (ascii={st.ascii_extracted}, "
            f"utf16le={st.utf16le_extracted}) | matched={st.returned_count} | "
            f"deduped={st.duplicates_removed}"
        )
        blocks.append(f"Indicators : {cats}")
        blocks.append("-" * 76)
        if not res.matches:
            blocks.append("  (no matching strings)")
        else:
            for m in res.matches:
                cat_tag = f"[{','.join(m.categories)}]" if m.categories else "[raw]"
                dup_tag = f" (x{m.occurrence_count})" if m.occurrence_count > 1 else ""
                if show_offsets:
                    blocks.append(
                        f"0x{m.offset:08x} ({m.offset}) [{m.encoding}] {cat_tag}{dup_tag} {m.value}"
                    )
                else:
                    blocks.append(f"[{m.encoding}] {cat_tag}{dup_tag} {m.value}")
        blocks.append("")

    if failures:
        blocks.append("Errors:")
        for fail in failures:
            blocks.append(f"  [ERROR] {fail['file']}: {fail['error']}")
    return "\n".join(blocks).rstrip()


def _render_json(
    results: list[FileScanResult],
    failures: list[dict[str, str]],
    is_batch: bool,
) -> str:
    if not is_batch and len(results) == 1 and not failures:
        payload: dict[str, Any] = {
            "tool_version": __version__,
            **results[0].to_dict(),
        }
        return json.dumps(payload, indent=2, ensure_ascii=False)

    batch_payload: dict[str, Any] = {
        "tool_version": __version__,
        "summary": {
            "files_succeeded": len(results),
            "files_failed": len(failures),
            "total_matches": sum(r.stats.returned_count for r in results),
        },
        "files": [r.to_dict() for r in results],
        "failures": failures,
    }
    return json.dumps(batch_payload, indent=2, ensure_ascii=False)


def _render_csv(results: list[FileScanResult]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(
        ["file_name", "file_size", "encoding", "offset", "hex_offset", "length", "categories", "occurrences", "string"]
    )
    for res in results:
        for m in res.matches:
            writer.writerow(
                [
                    res.file_name,
                    res.file_size,
                    m.encoding,
                    m.offset,
                    f"0x{m.offset:08x}",
                    m.length,
                    ";".join(m.categories),
                    m.occurrence_count,
                    m.value,
                ]
            )
    return buf.getvalue().rstrip("\n")


def _render_text(
    results: list[FileScanResult],
    show_offsets: bool,
    is_batch: bool,
) -> str:
    lines: list[str] = []
    for res in results:
        if is_batch:
            lines.append(f"# {res.file_path}")
        for m in res.matches:
            if show_offsets:
                lines.append(f"0x{m.offset:08x}\t{m.encoding}\t{m.value}")
            else:
                lines.append(m.value)
    return "\n".join(lines)

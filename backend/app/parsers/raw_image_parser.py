import re
from pathlib import Path
from typing import List

from app.parsers.base import (
    BaseParser,
    CorruptEvidenceError,
    DOMAIN_RE,
    IP_RE,
    ParsedArtifact,
    SHA256_RE,
    URL_RE,
)


class RawImageTriageParser(BaseParser):
    parser_id = "PARSER-RAW-01"
    name = "RAW/DD/IMG Read-Only Triage Parser"
    version = "1.0.0"
    supported_extensions = [".raw", ".dd", ".img"]
    description = (
        "Safely inspects RAW/DD/IMG disk/memory images in read-only mode: verifies sector/partition signatures "
        "(MBR/GPT) and extracts bounded printable ASCII IOC strings (IPs, URLs, domains, hashes, paths) with byte offsets."
    )

    MAX_SCAN_BYTES = 2 * 1024 * 1024  # Bounded 2 MB triage window
    PRINTABLE_RE = re.compile(rb"[\x20-\x7e]{6,256}")

    def can_parse(self, file_path: Path, extension: str) -> bool:
        return extension.lower() in {".raw", ".dd", ".img"}

    def parse(self, working_path: Path, source_label: str) -> List[ParsedArtifact]:
        size = working_path.stat().st_size
        if size < 16:
            raise CorruptEvidenceError("RAW forensic image is too small (<16 bytes) to be valid.")

        artifacts: List[ParsedArtifact] = []
        with open(working_path, "rb") as f:
            head = f.read(min(size, self.MAX_SCAN_BYTES))

        # Check MBR boot signature at offset 510..512 and GPT header at LBA1
        mbr_sig = len(head) >= 512 and head[510:512] == b"\x55\xaa"
        gpt_sig = len(head) >= 520 and head[512:520] == b"EFI PART"
        partition_layout = "GPT" if gpt_sig else ("MBR" if mbr_sig else "Raw Binary / Unpartitioned Triage")

        artifacts.append(
            ParsedArtifact(
                artifact_type="file_metadata",
                category="RAW Image",
                value=f"{working_path.name} ({partition_layout}, {size} bytes)",
                normalized_value=working_path.name.lower(),
                metadata_json={
                    "image_size_bytes": size,
                    "scan_window_bytes": len(head),
                    "partition_layout": partition_layout,
                    "mbr_signature_0x55aa": mbr_sig,
                    "gpt_signature": gpt_sig,
                    "note": "Read-only bounded binary triage; full filesystem mounting is not claimed.",
                },
                source_path=source_label,
                record_offset="offset:0x0000",
                event_time=None,
                timezone_info="UNSPECIFIED",
                event_time_sort=None,
                parser_id=self.parser_id,
                parser_version=self.version,
            )
        )

        # Bounded printable string scan for forensic observables (IPs, URLs, domains, hashes, suspicious paths)
        seen_values = set()
        for match in self.PRINTABLE_RE.finditer(head):
            if len(artifacts) >= 250:
                break
            text = match.group(0).decode("ascii", errors="ignore").strip()
            offset_hex = f"offset:0x{match.start():06x}"

            for url in URL_RE.findall(text):
                if url.lower() not in seen_values:
                    seen_values.add(url.lower())
                    artifacts.append(
                        ParsedArtifact(
                            artifact_type="url",
                            category="RAW Image",
                            value=url,
                            normalized_value=url.lower(),
                            metadata_json={"extracted_from": "raw_strings", "context": text[:160]},
                            source_path=source_label,
                            record_offset=offset_hex,
                            parser_id=self.parser_id,
                            parser_version=self.version,
                        )
                    )
            for ip in IP_RE.findall(text):
                if ip not in seen_values:
                    seen_values.add(ip)
                    artifacts.append(
                        ParsedArtifact(
                            artifact_type="network_connection",
                            category="RAW Image",
                            value=ip,
                            normalized_value=ip.lower(),
                            metadata_json={"extracted_from": "raw_strings", "dst_ip": ip, "context": text[:160]},
                            source_path=source_label,
                            record_offset=offset_hex,
                            parser_id=self.parser_id,
                            parser_version=self.version,
                        )
                    )
            for dom in DOMAIN_RE.findall(text):
                if dom.lower() not in seen_values:
                    seen_values.add(dom.lower())
                    artifacts.append(
                        ParsedArtifact(
                            artifact_type="dns_record",
                            category="RAW Image",
                            value=dom,
                            normalized_value=dom.lower(),
                            metadata_json={"extracted_from": "raw_strings", "domain": dom, "context": text[:160]},
                            source_path=source_label,
                            record_offset=offset_hex,
                            parser_id=self.parser_id,
                            parser_version=self.version,
                        )
                    )
            for h in SHA256_RE.findall(text):
                if h.lower() not in seen_values:
                    seen_values.add(h.lower())
                    artifacts.append(
                        ParsedArtifact(
                            artifact_type="file_metadata",
                            category="RAW Image",
                            value=h.lower(),
                            normalized_value=h.lower(),
                            metadata_json={"extracted_from": "raw_strings", "sha256": h.lower(), "context": text[:160]},
                            source_path=source_label,
                            record_offset=offset_hex,
                            parser_id=self.parser_id,
                            parser_version=self.version,
                        )
                    )
            if any(p in text.lower() for p in ("\\temp\\", "\\appdata\\", "/tmp/", "/dev/shm/", "runonce", "currentversion\\run")):
                if text.lower() not in seen_values:
                    seen_values.add(text.lower())
                    artifacts.append(
                        ParsedArtifact(
                            artifact_type="raw_string",
                            category="RAW Image",
                            value=text[:240],
                            normalized_value=text[:240].lower(),
                            metadata_json={"extracted_from": "raw_strings", "file_path": text[:240]},
                            source_path=source_label,
                            record_offset=offset_hex,
                            parser_id=self.parser_id,
                            parser_version=self.version,
                        )
                    )

        return artifacts

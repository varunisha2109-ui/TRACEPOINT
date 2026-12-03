from pathlib import Path
from typing import Any, Dict, List, Tuple

from app.parsers.auth_log_parser import AuthSystemLogParser
from app.parsers.base import BaseParser, CorruptEvidenceError, ParsedArtifact
from app.parsers.evtx_parser import EvtxExportParser
from app.parsers.filesystem_parser import FilesystemMetadataParser
from app.parsers.network_parser import NetworkActivityParser
from app.parsers.raw_image_parser import RawImageTriageParser
from app.parsers.registry_parser import RegistryExportParser
from app.parsers.zip_package_parser import ZipPackageParser


class ParserRegistry:
    def __init__(self):
        self.parsers: List[BaseParser] = [
            EvtxExportParser(),
            NetworkActivityParser(),
            RegistryExportParser(),
            FilesystemMetadataParser(),
            AuthSystemLogParser(),
            RawImageTriageParser(),
        ]
        self.zip_parser = ZipPackageParser(registry=self)
        self.parsers.append(self.zip_parser)

    def list_parsers(self) -> List[Dict[str, Any]]:
        return [p.info() for p in self.parsers]

    def compatible_parsers(self, file_path: Path, extension: str) -> List[BaseParser]:
        matched = [p for p in self.parsers if p.can_parse(file_path, extension)]
        if not matched and extension.lower() in {".log", ".txt"}:
            matched = [p for p in self.parsers if p.parser_id == "PARSER-AUTH-01"]
        return matched

    def compatible_parser_ids(self, file_path: Path, extension: str) -> List[str]:
        return [p.parser_id for p in self.compatible_parsers(file_path, extension)]

    def parse_file(self, working_path: Path, source_label: str) -> Tuple[List[ParsedArtifact], List[Dict[str, str]]]:
        ext = working_path.suffix.lower()
        candidates = self.compatible_parsers(working_path, ext)
        if not candidates:
            raise CorruptEvidenceError(
                f"No compatible parser found for '{working_path.name}' ({ext}). Check file format and structure."
            )

        all_artifacts: List[ParsedArtifact] = []
        executed: List[Dict[str, str]] = []
        last_error: Exception | None = None

        # Run highest-priority matching parser (avoid duplicate generic parses unless specialized)
        for parser in candidates:
            try:
                res = parser.parse(working_path, source_label)
                if res:
                    all_artifacts.extend(res)
                    executed.append({"parser_id": parser.parser_id, "name": parser.name, "version": parser.version})
                    # Specialized parser succeeded; break unless another specialized parser applies
                    break
            except CorruptEvidenceError as exc:
                last_error = exc
                continue

        if not all_artifacts and last_error is not None:
            raise last_error
        if not all_artifacts:
            raise CorruptEvidenceError(f"Parsing '{working_path.name}' produced zero valid artifacts.")

        return all_artifacts, executed


parser_registry = ParserRegistry()

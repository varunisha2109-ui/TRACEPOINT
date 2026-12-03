from pathlib import Path
import shutil
import tempfile
from typing import List

from app.parsers.base import BaseParser, CorruptEvidenceError, ParsedArtifact
from app.security import SecurityValidationError, safe_extract_zip


class ZipPackageParser(BaseParser):
    parser_id = "PARSER-ZIP-01"
    name = "Safe Evidence ZIP Package Inspector"
    version = "1.0.0"
    supported_extensions = [".zip"]
    description = "Safely unpacks ZIP evidence packages with zip-slip & zip-bomb guards and dispatches modular parsers on inner supported files."

    def __init__(self, registry=None):
        self.registry = registry

    def can_parse(self, file_path: Path, extension: str) -> bool:
        return extension.lower() == ".zip"

    def parse(self, working_path: Path, source_label: str) -> List[ParsedArtifact]:
        tmp_dir = Path(tempfile.mkdtemp(prefix="tp_zip_"))
        artifacts: List[ParsedArtifact] = []
        try:
            try:
                extracted_files = safe_extract_zip(working_path, tmp_dir)
            except SecurityValidationError as exc:
                raise CorruptEvidenceError(str(exc)) from exc

            if not extracted_files:
                raise CorruptEvidenceError("ZIP archive contained no supported inner evidence files.")

            for inner_file in extracted_files:
                inner_label = f"{source_label}!{inner_file.name}"
                if self.registry is not None:
                    inner_artifacts, _ = self.registry.parse_file(inner_file, inner_label)
                    artifacts.extend(inner_artifacts)
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

        if not artifacts:
            raise CorruptEvidenceError("No artifacts could be extracted from ZIP package entries.")
        return artifacts

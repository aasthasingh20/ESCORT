from app.ingest.base import ParsedRecord, ParseError, Parser
from app.ingest.generic import CsvParser, GenericJsonParser
from app.ingest.linux_auth import LinuxAuthParser
from app.ingest.sysmon import SysmonParser
from app.schema import Source

__all__ = ["ParseError", "ParsedRecord", "Parser", "get_parser"]


def get_parser(source: Source, **options) -> Parser:
    if source == Source.LINUX_AUTH:
        if "default_year" not in options:
            raise ValueError("linux_auth requires default_year (syslog timestamps carry no year)")
        return LinuxAuthParser(default_year=int(options["default_year"]))
    parsers = {
        Source.SYSMON: SysmonParser,
        Source.GENERIC_JSON: GenericJsonParser,
        Source.SYNTHETIC: GenericJsonParser,
        Source.CSV: CsvParser,
    }
    if source not in parsers:
        raise ValueError(f"no parser available for source {source.value!r}")
    return parsers[source]()

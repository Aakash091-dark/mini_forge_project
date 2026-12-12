import asyncio
import json
import re
from pathlib import Path
from typing import Any

import aiofiles

from app.vault import TokenVault


FIELD_PATTERNS = [
    ("patient_name", re.compile(r"(?im)^\s*Patient(?:\s+name)?\s*:\s*(.+?)\s*$")),
    ("date_of_birth", re.compile(r"(?im)^\s*(?:Date of birth|DOB)\s*:\s*(.+?)\s*$")),
    ("member_id", re.compile(r"(?im)^\s*(?:Member ID|Member number)\s*:\s*(.+?)\s*$")),
    ("claim_number", re.compile(r"(?im)^\s*(?:Claim number|Claim ID|Claim #)\s*:\s*(.+?)\s*$")),
    ("date_of_service", re.compile(r"(?im)^\s*(?:Date of service|Service date)\s*:\s*(.+?)\s*$")),
    ("address", re.compile(r"(?im)^\s*(?:Home|Mailing)?\s*Address\s*:\s*(.+?)\s*$")),
    ("mrn", re.compile(r"(?im)^\s*(?:Medical record number|MRN)\s*:\s*(.+?)\s*$")),
    ("phone", re.compile(r"(?im)^\s*(?:Phone|Telephone|Mobile)\s*(?:number)?\s*:\s*(.+?)\s*$")),
    ("email", re.compile(r"(?im)^\s*(?:Email|E-mail)\s*:\s*(.+?)\s*$")),
]
EMAIL = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)
PHONE = re.compile(r"(?<!\w)(?:\+?1[\s.-]?)?(?:\(?\d{3}\)?[\s.-]?)\d{3}[\s.-]?\d{4}(?!\w)")
IDENTIFIER = re.compile(
    r"\b(?:[A-Z]{2,8}[- ](?:MBR|CLM|ID|MRN)[- ]?"
    r"(?=[A-Z0-9-]*\d)[A-Z0-9-]+|"
    r"MRN[- ]?[A-Z0-9-]*\d[A-Z0-9-]*|"
    r"(?:member|claim|account|policy|medical record|patient)\s*"
    r"(?:id|number|#)\s*[:#]?\s*(?=[A-Z0-9-]{4,}\b)(?=[A-Z0-9-]*\d)[A-Z0-9-]+)\b",
    re.I,
)
IDENTIFIER_CONTEXT = re.compile(
    r"\b(?:MRN|medical record(?: number)?|patient ID|member ID|member number|"
    r"claim(?: ID| number|#)?)\s*[:#]?\s*(\[[A-Z]+_\d{3}\]|[A-Z0-9-]*\d[A-Z0-9-]*)\b",
    re.I,
)
CONTEXT_ID_FIELDS = [
    (
        "member_id",
        re.compile(
            r"\bmember(?: ID| number)\s*[:#]?\s*(\[[A-Z]+_\d{3}\]|[A-Z0-9-]*\d[A-Z0-9-]*)\b",
            re.I,
        ),
    ),
    (
        "claim_number",
        re.compile(
            r"\bclaim(?: ID| number|#)?\s*[:#]?\s*(\[[A-Z]+_\d{3}\]|[A-Z0-9-]*\d[A-Z0-9-]*)\b",
            re.I,
        ),
    ),
    (
        "mrn",
        re.compile(
            r"\b(?:MRN|medical record(?: number)?)\s*[:#]?\s*(\[[A-Z]+_\d{3}\]|[A-Z0-9-]*\d[A-Z0-9-]*)\b",
            re.I,
        ),
    ),
]
PATIENT_NAME_CONTEXT = re.compile(
    r"\b(?i:patient|member|subscriber|insured)\s+(?:name\s*)?(?:is\s+)?"
    r"([A-Z][A-Za-z'’-]+(?:\s+[A-Z][A-Za-z'’-]+){1,3})\b"
)
PHONE_CONTEXT = re.compile(
    r"\b(?:phone|telephone|mobile|call(?: me)?)\s*(?:number)?\s*(?:is|at|:)?\s*"
    r"(\+?\d[\d ()-]{7,}\d)\b",
    re.I,
)
DATE_VALUE = r"(?:\d{4}-\d{2}-\d{2}|\d{1,2}[/-]\d{1,2}[/-]\d{2,4})"
SENSITIVE_DATE_PATTERNS = [
    ("date_of_birth", re.compile(rf"\b(?:DOB|date of birth|born)\s*(?:on)?\s*[:,-]?\s*({DATE_VALUE})\b", re.I)),
    ("date_of_service", re.compile(rf"\b(?:date of service|service date|treatment|services?)\s*(?:was|were|on)?\s*[:,-]?\s*({DATE_VALUE})\b", re.I)),
    (
        "date",
        re.compile(
            rf"\b(?:notice date|date of notice|(?:the\s+)?claim\s+(?:was\s+)?first received|"
            rf"first received|date received|receipt date|received date|"
            rf"coverage(?: under this plan)? (?:ended|terminated)|"
            rf"policy (?:ended|terminated))\s*(?:is|was|on)?\s*[:,-]?\s*"
            rf"({DATE_VALUE})\b",
            re.I,
        ),
    ),
]
STREET_ADDRESS = re.compile(
    r"\b\d{1,6}\s+(?:[A-Z0-9.'#-]+\s+){0,5}"
    r"(?:street|st|road|rd|avenue|ave|boulevard|blvd|lane|ln|drive|dr|court|ct)\b"
    r"(?:[,\s]+[A-Z][A-Z .'-]{1,40})?",
    re.I,
)
TOKEN = re.compile(r"\[[A-Z]+_\d{3}\]")
TOKEN_PREFIX = {
    "patient_name": "PATIENT",
    "date_of_birth": "DOB",
    "member_id": "MEMBER",
    "claim_number": "CLAIM",
    "date_of_service": "DATE",
    "date": "DATE",
    "phone": "PHONE",
    "email": "EMAIL",
    "address": "ADDRESS",
    "mrn": "MRN",
    "identifier": "ID",
    "patient_id": "ID",
}


def _create_presidio_analyzer():
    try:
        from presidio_analyzer import AnalyzerEngine
        from presidio_analyzer.nlp_engine import NoOpNlpEngine
    except ImportError as exc:
        raise RuntimeError("Presidio is required for PHI analysis") from exc
    return AnalyzerEngine(
        nlp_engine=NoOpNlpEngine(models=[{"lang_code": "en", "model_name": "no-op"}])
    )


class PHIProtection:
    def __init__(
        self, vault: TokenVault, labels: dict[str, Any], presidio: Any
    ):
        self.vault = vault
        self.known_values: dict[str, set[str]] = {}
        for item in labels.get("labels", []):
            for field, value in item.get("phi", {}).items():
                if isinstance(value, str) and value.strip():
                    self.known_values.setdefault(field, set()).add(value.strip())
        self.presidio = presidio

    @classmethod
    async def create(cls, vault: TokenVault, labels_path: Path) -> "PHIProtection":
        async with aiofiles.open(labels_path, encoding="utf-8") as stream:
            labels = json.loads(await stream.read())
        presidio = await asyncio.to_thread(_create_presidio_analyzer)
        return cls(vault, labels, presidio)

    async def tokenize(self, correlation_id: str, document_id: str, text: str) -> str:
        replacements: dict[str, str] = {}
        values: list[tuple[str, str]] = []
        for field, pattern in FIELD_PATTERNS:
            for match in pattern.finditer(text):
                value = match.group(1).strip()
                if value and not TOKEN.fullmatch(value):
                    values.append((field, value))
        for field, pattern in SENSITIVE_DATE_PATTERNS:
            values.extend((field, match.group(1)) for match in pattern.finditer(text))
        values.extend(
            ("patient_name", match.group(1))
            for match in PATIENT_NAME_CONTEXT.finditer(text)
        )
        values.extend(("phone", match.group(1)) for match in PHONE_CONTEXT.finditer(text))
        for field, known in self.known_values.items():
            values.extend((field, value) for value in known if value in text)
        for match in EMAIL.finditer(text):
            values.append(("email", match.group(0)))
        for match in PHONE.finditer(text):
            values.append(("phone", match.group(0)))
        for match in STREET_ADDRESS.finditer(text):
            values.append(("address", match.group(0).strip()))
        for match in IDENTIFIER.finditer(text):
            candidate = match.group(0)
            label = re.match(
                r"(?i)^(member|claim|account|policy|medical record|patient)\s*"
                r"(?:id|number|#)?\s*[:#]?\s*",
                candidate,
            )
            if label:
                field = {
                    "member": "member_id",
                    "claim": "claim_number",
                    "medical record": "mrn",
                    "patient": "patient_id",
                }.get(label.group(1).lower(), "identifier")
                value = candidate[label.end():]
            else:
                lower_candidate = candidate.lower()
                field = (
                    "member_id"
                    if "mbr" in lower_candidate or lower_candidate.startswith("member")
                    else "claim_number"
                    if "clm" in lower_candidate or lower_candidate.startswith("claim")
                    else "mrn"
                    if "mrn" in lower_candidate
                    else "identifier"
                )
                value = candidate
            values.append((field, value.strip()))
        values.extend(
            (
                "claim_number"
                if "claim" in match.group(0).lower()
                else "member_id"
                if "member" in match.group(0).lower()
                else "patient_id"
                if "patient" in match.group(0).lower()
                else "mrn",
                match.group(1),
            )
            for match in IDENTIFIER_CONTEXT.finditer(text)
            if not TOKEN.fullmatch(match.group(1))
        )
        values.extend(
            (field, match.group(1))
            for field, pattern in CONTEXT_ID_FIELDS
            for match in pattern.finditer(text)
            if not TOKEN.fullmatch(match.group(1))
        )
        if self.presidio is not None:
            findings = await asyncio.to_thread(
                self.presidio.analyze,
                text=text,
                entities=["EMAIL_ADDRESS", "PHONE_NUMBER", "LOCATION", "US_SSN", "CREDIT_CARD"],
                language="en",
            )
            entity_fields = {
                "EMAIL_ADDRESS": "email",
                "PHONE_NUMBER": "phone",
                "LOCATION": "address",
                "US_SSN": "identifier",
                "CREDIT_CARD": "identifier",
            }
            values.extend(
                (entity_fields[finding.entity_type], text[finding.start:finding.end])
                for finding in findings
                if finding.entity_type in entity_fields
            )

        seen: set[str] = set()
        counters: dict[str, int] = {}
        for field, value in sorted(values, key=lambda item: len(item[1]), reverse=True):
            key = value.casefold()
            if key in seen or len(value) < 2:
                continue
            seen.add(key)
            prefix = TOKEN_PREFIX.get(field, "ID")
            counters[prefix] = counters.get(prefix, 0) + 1
            token = f"[{prefix}_{counters[prefix]:03d}]"
            replacements[value] = token
            await self.vault.store(correlation_id, token, field, value)

        sanitized = text
        for value in sorted(replacements, key=len, reverse=True):
            sanitized = re.sub(re.escape(value), replacements[value], sanitized, flags=re.I)
        if await self.has_residual(sanitized, correlation_id):
            raise PHIRemainsError(f"PHI detection could not safely clear {document_id}")
        return sanitized

    async def has_residual(self, text: str, correlation_id: str | None = None) -> bool:
        if correlation_id:
            for _, _, value in await self.vault.entries(correlation_id):
                if self._contains_value(text, value):
                    return True
        if any(pattern.search(text) for pattern in (EMAIL, PHONE, IDENTIFIER)):
            return True
        if any(not TOKEN.fullmatch(match.group(1)) for match in IDENTIFIER_CONTEXT.finditer(text)):
            return True
        if any(
            not TOKEN.fullmatch(match.group(1))
            for _, pattern in CONTEXT_ID_FIELDS
            for match in pattern.finditer(text)
        ):
            return True
        if PATIENT_NAME_CONTEXT.search(text) or PHONE_CONTEXT.search(text):
            return True
        if STREET_ADDRESS.search(text):
            return True
        for _, pattern in FIELD_PATTERNS:
            match = pattern.search(text)
            if match and not TOKEN.fullmatch(match.group(1).strip()):
                return True
        if any(pattern.search(text) for _, pattern in SENSITIVE_DATE_PATTERNS):
            return True
        if self.presidio is not None:
            findings = await asyncio.to_thread(
                self.presidio.analyze,
                text=text,
                entities=["EMAIL_ADDRESS", "PHONE_NUMBER", "LOCATION", "US_SSN", "CREDIT_CARD"],
                language="en",
            )
            if findings:
                return True
        return False

    @staticmethod
    def _contains_value(text: str, value: str) -> bool:
        return bool(
            re.search(
                rf"(?<!\w){re.escape(value)}(?!\w)",
                text,
                re.IGNORECASE,
            )
        )

    async def safe_text(self, text: str, correlation_id: str) -> str:
        if await self.has_residual(text, correlation_id):
            raise PHIRemainsError("Model request contains detectable PHI")
        return text


class PHIRemainsError(RuntimeError):
    pass

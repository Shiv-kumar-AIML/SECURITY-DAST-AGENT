"""
LLM Response Parsers - Structured output parsing for the enterprise DAST system.
"""

import json
import re
from dataclasses import dataclass, field
from typing import Optional, Any, Dict, List, Type, TypeVar


T = TypeVar("T")


@dataclass
class ParsedResponse:
    """Result of parsing an LLM response."""
    success: bool
    data: Optional[Dict[str, Any]] = None
    raw_text: str = ""
    error: str = ""
    confidence: float = 1.0


class LLMResponseParser:
    """
    Parser for LLM responses with JSON extraction and validation.
    """

    @staticmethod
    def extract_json(text: str) -> ParsedResponse:
        """
        Extract JSON from LLM response text.

        Handles:
        - Pure JSON responses
        - JSON in markdown code blocks
        - JSON mixed with explanatory text

        Args:
            text: Raw LLM response text

        Returns:
            ParsedResponse with extracted data
        """
        if not text or not text.strip():
            return ParsedResponse(
                success=False,
                raw_text=text,
                error="Empty response",
            )

        text = text.strip()

        # Try direct JSON parse first
        try:
            data = json.loads(text)
            return ParsedResponse(
                success=True,
                data=data,
                raw_text=text,
            )
        except json.JSONDecodeError:
            pass

        # Try extracting from markdown code block
        json_match = re.search(r"```(?:json)?\s*\n?(.*?)\n?```", text, re.DOTALL)
        if json_match:
            try:
                data = json.loads(json_match.group(1).strip())
                return ParsedResponse(
                    success=True,
                    data=data,
                    raw_text=text,
                )
            except json.JSONDecodeError:
                pass

        # Try finding JSON object in text
        brace_match = re.search(r"\{.*\}", text, re.DOTALL)
        if brace_match:
            try:
                data = json.loads(brace_match.group())
                return ParsedResponse(
                    success=True,
                    data=data,
                    raw_text=text,
                    confidence=0.8,  # Lower confidence for extracted JSON
                )
            except json.JSONDecodeError:
                pass

        # Try finding JSON array
        bracket_match = re.search(r"\[.*\]", text, re.DOTALL)
        if bracket_match:
            try:
                data = json.loads(bracket_match.group())
                return ParsedResponse(
                    success=True,
                    data={"items": data},
                    raw_text=text,
                    confidence=0.7,
                )
            except json.JSONDecodeError:
                pass

        return ParsedResponse(
            success=False,
            raw_text=text,
            error="Could not extract JSON from response",
        )

    @staticmethod
    def parse_strategy_response(text: str) -> ParsedResponse:
        """Parse strategy refinement response."""
        result = LLMResponseParser.extract_json(text)
        if not result.success:
            return result

        # Validate expected fields
        expected = ["priority_targets", "attack_order", "risk_assessment"]
        missing = [f for f in expected if f not in result.data]

        if missing:
            result.confidence *= 0.8
            result.data["_missing_fields"] = missing

        return result

    @staticmethod
    def parse_fp_classification(text: str) -> ParsedResponse:
        """Parse false positive classification response."""
        result = LLMResponseParser.extract_json(text)
        if not result.success:
            return result

        # Validate and normalize
        if "is_false_positive" not in result.data:
            # Try to infer from text
            if "false positive" in text.lower():
                result.data["is_false_positive"] = "not a false positive" not in text.lower()
            else:
                result.data["is_false_positive"] = False
                result.confidence *= 0.5

        if "confidence" not in result.data:
            result.data["confidence"] = result.confidence

        return result

    @staticmethod
    def parse_severity_assessment(text: str) -> ParsedResponse:
        """Parse severity assessment response."""
        result = LLMResponseParser.extract_json(text)
        if not result.success:
            # Try to extract severity from text
            severity_match = re.search(
                r"(CRITICAL|HIGH|MEDIUM|LOW|INFO)",
                text.upper(),
            )
            if severity_match:
                return ParsedResponse(
                    success=True,
                    data={"recommended_severity": severity_match.group(1)},
                    raw_text=text,
                    confidence=0.5,
                )
            return result

        # Validate severity value
        valid_severities = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
        if "recommended_severity" in result.data:
            sev = result.data["recommended_severity"].upper()
            if sev not in valid_severities:
                # Try to find closest match
                for valid in valid_severities:
                    if valid in sev:
                        result.data["recommended_severity"] = valid
                        break

        # Validate CVSS score
        if "cvss_score" in result.data:
            try:
                score = float(result.data["cvss_score"])
                result.data["cvss_score"] = max(0.0, min(10.0, score))
            except (ValueError, TypeError):
                result.data["cvss_score"] = 0.0

        return result

    @staticmethod
    def parse_correlation(text: str) -> ParsedResponse:
        """Parse finding correlation response."""
        result = LLMResponseParser.extract_json(text)
        if not result.success:
            return result

        # Ensure arrays exist
        for key in ["duplicate_groups", "attack_chains", "root_causes"]:
            if key not in result.data:
                result.data[key] = []

        return result

    @staticmethod
    def parse_remediation(text: str) -> ParsedResponse:
        """Parse remediation response."""
        result = LLMResponseParser.extract_json(text)
        if not result.success:
            # Try to extract remediation from plain text
            if len(text) > 50:
                return ParsedResponse(
                    success=True,
                    data={
                        "immediate_fix": text[:500],
                        "extracted_from_text": True,
                    },
                    raw_text=text,
                    confidence=0.4,
                )
            return result

        return result

    @staticmethod
    def parse_followup_tests(text: str) -> ParsedResponse:
        """Parse follow-up test suggestions."""
        result = LLMResponseParser.extract_json(text)
        if not result.success:
            return result

        # Ensure arrays exist
        for key in ["confirmation_tests", "escalation_tests", "bypass_techniques"]:
            if key not in result.data:
                result.data[key] = []

        return result

    @staticmethod
    def parse_bypass_payloads(text: str) -> ParsedResponse:
        """Parse bypass payload suggestions."""
        result = LLMResponseParser.extract_json(text)
        if not result.success:
            return result

        if "bypass_payloads" not in result.data:
            result.data["bypass_payloads"] = []

        return result

    @staticmethod
    def validate_response(
        response: ParsedResponse,
        required_fields: List[str],
        types: Optional[Dict[str, type]] = None,
    ) -> ParsedResponse:
        """
        Validate response has required fields with correct types.

        Args:
            response: ParsedResponse to validate
            required_fields: List of required field names
            types: Optional dict of field -> expected type

        Returns:
            ParsedResponse with validation results
        """
        if not response.success:
            return response

        missing = []
        type_errors = []

        for field in required_fields:
            if field not in response.data:
                missing.append(field)
            elif types and field in types:
                if not isinstance(response.data[field], types[field]):
                    type_errors.append(f"{field}: expected {types[field].__name__}")

        if missing:
            response.data["_validation_missing"] = missing
            response.confidence *= 0.7

        if type_errors:
            response.data["_validation_type_errors"] = type_errors
            response.confidence *= 0.8

        return response

    @staticmethod
    def get_field(
        response: ParsedResponse,
        field: str,
        default: Any = None,
    ) -> Any:
        """Safely get a field from response data."""
        if not response.success or not response.data:
            return default
        return response.data.get(field, default)

    @staticmethod
    def get_list(
        response: ParsedResponse,
        field: str,
    ) -> List[Any]:
        """Get a list field, ensuring it's always a list."""
        value = LLMResponseParser.get_field(response, field, [])
        if isinstance(value, list):
            return value
        return [value] if value else []

    @staticmethod
    def get_bool(
        response: ParsedResponse,
        field: str,
        default: bool = False,
    ) -> bool:
        """Get a boolean field with normalization."""
        value = LLMResponseParser.get_field(response, field, default)
        if isinstance(value, bool):
            return value
        if isinstance(value, str):
            return value.lower() in ("true", "yes", "1")
        return bool(value)

    @staticmethod
    def get_float(
        response: ParsedResponse,
        field: str,
        default: float = 0.0,
        min_val: Optional[float] = None,
        max_val: Optional[float] = None,
    ) -> float:
        """Get a float field with optional bounds."""
        value = LLMResponseParser.get_field(response, field, default)
        try:
            result = float(value)
            if min_val is not None:
                result = max(min_val, result)
            if max_val is not None:
                result = min(max_val, result)
            return result
        except (ValueError, TypeError):
            return default

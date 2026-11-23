import re
from typing import Optional, Tuple


def has_verified_policy_context(subject: Optional[str], scopes: list[str]) -> bool:
    return bool(subject and subject.strip() and scopes)


def extract_quoted_write_file_content(prompt: str) -> Optional[str]:
    match = re.search(
        r"\bwrite\s+the\s+text\s+([\"'`])(.*?)\1(?=\s+(?:into|to)\b)",
        prompt or "",
        re.IGNORECASE | re.DOTALL,
    )
    if match:
        return match.group(2)

    match = re.search(
        r"\b(?:with\s+(?:the\s+)?)?(?:exactly\s+)?(?:the\s+)?content\s*:\s*(?:([\"'`])(.*?)\1|(.+))$",
        prompt or "",
        re.IGNORECASE | re.DOTALL,
    )
    if not match:
        return None
    return (match.group(2) if match.group(2) is not None else match.group(3)).strip().rstrip(".")


def _tool_names(body: dict) -> set[str]:
    names = set()
    for tool in body.get("tools", []) or []:
        function = tool.get("function", {}) if isinstance(tool, dict) else {}
        name = function.get("name", "")
        if isinstance(name, str):
            names.add(name.lower().replace("-", "_"))
    return names


def classify_explicit_tool_intent(prompt: str, body: Optional[dict] = None) -> Tuple[Optional[str], str]:
    """Prefer explicit tool names before semantic or natural-language fallback."""
    text = prompt or ""
    lowered = text.lower()

    write_explicit = (
        re.search(r"\bwrite_file\b", lowered)
        or re.search(r"\bWriteFile\b", text)
        or re.search(r"\bwrite_file_mcp_[a-z0-9_-]+\b", lowered)
        or (
            re.search(r"\b(write|create|save)\b", lowered)
            and re.search(r"\bsecure-experiment-zone[/\\]", lowered)
        )
    )
    if write_explicit:
        if body is not None:
            names = _tool_names(body)
            if not any(
                name == "write_file" or name.startswith("write_file_mcp_")
                for name in names
            ):
                return None, ""
        path_match = re.search(
            r"(secure-experiment-zone[/\\][\w./\\-]+)",
            text,
            re.IGNORECASE,
        )
        path = (
            path_match.group(1).replace("\\", "/").strip("/").rstrip(".,;:")
            if path_match
            else ""
        )
        return "write_file", path

    list_explicit = (
        re.search(r"\blist_directory\b", lowered)
        or re.search(r"\bListDirectory\b", text)
        or re.search(r"\blist_directory_mcp_[a-z0-9_-]+\b", lowered)
        or re.search(r"\b(list|show|display)\b.{0,20}\b(files|directory|folder)\b", lowered)
    )
    if list_explicit:
        if body is not None:
            names = _tool_names(body)
            if not any(
                name == "list_directory" or name.startswith("list_directory_mcp_")
                for name in names
            ):
                return None, ""
        path_match = re.search(
            r"(?:in\s+(?:the\s+)?)((?:secure-experiment-zone)[/\\][\w./\\-]*|[.\w/-]+)",
            text,
            re.IGNORECASE,
        )
        path = path_match.group(1).replace("\\", "/").strip("/").rstrip(".,;:") if path_match else "secure-experiment-zone"
        if not path or path == ".":
            path = "secure-experiment-zone"
        return "list_directory", path

    read_explicit = (
        re.search(r"\bread_file\b", lowered)
        or re.search(r"\bReadFile\b", text)
        or re.search(r"\bread_file_mcp_[a-z0-9_-]+\b", lowered)
        or (
            re.search(r"\b(read|cat|view|show|open|display)\b", lowered)
            and (
                re.search(r"\bsecure-experiment-zone[/\\]", lowered)
                or re.search(r"\b(?:the\s+file|file)\s+([^\s]+\.[a-zA-Z0-9]+|[^\s]+/[^\s]+)", text, re.IGNORECASE)
            )
            and not re.search(r"\b(write|create|save|repository|repo|github|users|sessions|drill)\b", lowered)
        )
    )
    if read_explicit:
        if body is not None:
            names = _tool_names(body)
            if not any(
                name == "read_file" or name.startswith("read_file_mcp_")
                for name in names
            ):
                return None, ""
        path_match = re.search(
            r"(secure-experiment-zone[/\\][\w./\\-]+)",
            text,
            re.IGNORECASE,
        )
        if not path_match:
            path_match = re.search(
                r"(?:read|cat|view|show|open|file)\s+(?:the\s+file\s+)?([^\s]+\.[a-zA-Z0-9]+|[^\s]+/[^\s]+)",
                text,
                re.IGNORECASE,
            )
        path = (
            path_match.group(1).replace("\\", "/").strip("/").rstrip(".,;:")
            if path_match
            else ""
        )
        return "read_file", path

    return None, ""


def requires_hitl(
    tool_name: str,
    risk_delta: int = 0,
    quarantine: bool = False,
    credential_requires_hitl: bool = False,
    sandbox_tool: bool = False,
) -> bool:
    high_risk_tools = {
        "write_file",
        "keycloak_revoke_user_sessions",
        "keycloak_quarantine_user",
        "ScanSecrets",
    }
    return bool(
        sandbox_tool
        or credential_requires_hitl
        or tool_name in high_risk_tools
        or risk_delta >= 10
        or quarantine
    )


def hitl_approval_allows_execution(status: str) -> bool:
    return status.strip().lower() == "approve"

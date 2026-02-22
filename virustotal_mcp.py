"""
VirusTotal MCP Server

A Model Context Protocol server that enables LLMs to interact with the VirusTotal API
for malware analysis, URL scanning, file reputation checks, and threat intelligence.
"""

import os
import json
from typing import Optional, Dict, Any, Literal
from enum import Enum
from datetime import datetime
from contextlib import asynccontextmanager
from dotenv import load_dotenv
import httpx
from pydantic import BaseModel, Field, field_validator, ConfigDict
from mcp.server.fastmcp import FastMCP, Context
import sys
import logging

# Configure logging to stderr so it doesn't corrupt the MCP JSON stream
logging.basicConfig(
    level=logging.INFO,
    stream=sys.stderr, 
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)

# ============================================================================
# Configuration and Constants
# ============================================================================
load_dotenv()
API_BASE_URL = os.getenv("API_BASE_URL")
API_KEY_VAL = os.getenv("VIRUSTOTAL_API_KEY")
REQUEST_TIMEOUT = float(os.getenv("REQUEST_TIMEOUT", 30.0))


# ============================================================================
# Enums and Type Definitions
# ============================================================================

class ResponseFormat(str, Enum):
    """Output format for tool responses."""
    MARKDOWN = "markdown"
    JSON = "json"


# ============================================================================
# Pydantic Input Models
# ============================================================================

class FileUploadInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, validate_assignment=True, extra='forbid')
    file_path: str = Field(..., description="Absolute path to the file to upload", min_length=1)
    response_format: ResponseFormat = Field(default=ResponseFormat.MARKDOWN)


class FileReportInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, validate_assignment=True, extra='forbid')
    file_hash: str = Field(..., description="File hash (MD5, SHA-1, or SHA-256)", min_length=32, max_length=64)
    response_format: ResponseFormat = Field(default=ResponseFormat.MARKDOWN)

    @field_validator('file_hash')
    @classmethod
    def validate_hash(cls, v: str) -> str:
        v = v.lower().strip()
        if len(v) not in [32, 40, 64] or not all(c in '0123456789abcdef' for c in v):
            raise ValueError("Invalid hash format")
        return v


class URLScanInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, validate_assignment=True, extra='forbid')
    url: str = Field(..., description="URL to scan", min_length=1)
    response_format: ResponseFormat = Field(default=ResponseFormat.MARKDOWN)


class URLReportInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, validate_assignment=True, extra='forbid')
    url: str = Field(..., description="URL to retrieve report for")
    response_format: ResponseFormat = Field(default=ResponseFormat.MARKDOWN)


class DomainReportInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, validate_assignment=True, extra='forbid')
    domain: str = Field(..., description="Domain name to look up")
    response_format: ResponseFormat = Field(default=ResponseFormat.MARKDOWN)


class IPAddressReportInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, validate_assignment=True, extra='forbid')
    ip_address: str = Field(..., description="IP address (IPv4 or IPv6)")
    response_format: ResponseFormat = Field(default=ResponseFormat.MARKDOWN)


class CommentInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, validate_assignment=True, extra='forbid')
    resource_type: Literal["file", "url", "domain", "ip"] = Field(...)
    resource_id: str = Field(...)
    comment_text: str = Field(..., min_length=1, max_length=4000)


class SearchInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, validate_assignment=True, extra='forbid')
    query: str = Field(..., description="VirusTotal query syntax")
    limit: int = Field(default=20, ge=1, le=300)
    response_format: ResponseFormat = Field(default=ResponseFormat.MARKDOWN)


# ============================================================================
# Helper Functions
# ============================================================================

def _get_api_key() -> str:
    """Retrieve VirusTotal API key from environment."""
    if not API_KEY_VAL:
        raise ValueError(
            "VirusTotal API key not found. Please set the VIRUSTOTAL_API_KEY environment variable."
        )
    return API_KEY_VAL


def _get_auth_headers() -> Dict[str, str]:
    return {"x-apikey": _get_api_key(), "Accept": "application/json"}


def _handle_api_error(e: Exception) -> str:
    if isinstance(e, httpx.HTTPStatusError):
        status_code = e.response.status_code
        if status_code == 401:
            return "Error: Authentication failed. Please check your VIRUSTOTAL_API_KEY environment variable."
        elif status_code == 429:
            return "Error: Rate limit exceeded. Please wait before making more requests."
        return f"Error: API request failed with status {status_code}."
    return f"Error: Unexpected error occurred: {type(e).__name__}: {str(e)}"


def _format_timestamp(timestamp: Optional[int]) -> str:
    return datetime.fromtimestamp(timestamp).strftime("%Y-%m-%d %H:%M:%S UTC") if timestamp else "N/A"


def _format_stats(stats: Dict[str, int]) -> str:
    if not stats: return "No detections"
    mapping = {"malicious": "malicious", "suspicious": "suspicious", "undetected": "undetected", "harmless": "undetected"}
    parts = [f"{mapping.get(k, '')} {k.title()}: {v}" for k, v in stats.items() if v > 0]
    return " | ".join(parts) if parts else "No detections"


def _format_file_report_markdown(data: Dict[str, Any]) -> str:
    attr = data.get("data", {}).get("attributes", {})
    stats = _format_stats(attr.get("last_analysis_stats", {}))
    return f"""# File Analysis Report
- **SHA-256**: `{attr.get('sha256', 'N/A')}`
- **Type**: {attr.get('type_description', 'Unknown')}
- **Detections**: {stats}
- **Reputation**: {attr.get('reputation', 0)}
"""

def _format_url_report_markdown(data: Dict[str, Any]) -> str:
    attr = data.get("data", {}).get("attributes", {})
    return f"# URL Report\n- **URL**: `{attr.get('url')}`\n- **Detections**: {_format_stats(attr.get('last_analysis_stats'))}"

def _format_domain_report_markdown(data: Dict[str, Any]) -> str:
    attr = data.get("data", {}).get("attributes", {})
    return f"# Domain Report\n- **Domain**: `{data.get('data', {}).get('id')}`\n- **Detections**: {_format_stats(attr.get('last_analysis_stats'))}"

def _format_ip_report_markdown(data: Dict[str, Any]) -> str:
    attr = data.get("data", {}).get("attributes", {})
    return f"# IP Report\n- **IP**: `{data.get('data', {}).get('id')}`\n- **Detections**: {_format_stats(attr.get('last_analysis_stats'))}"


# ============================================================================
# Lifespan and Server Initialization
# ============================================================================

@asynccontextmanager
async def app_lifespan(app: FastMCP):
    """Manage HTTP client lifecycle by attaching it to the app instance."""
    try:
        _get_api_key()
    except ValueError as e:
        print(f"Warning: {e}", file=__import__('sys').stderr)
    
    async with httpx.AsyncClient(timeout=REQUEST_TIMEOUT) as client:
        app.http_client = client  # Store client in the app instance
        yield

mcp = FastMCP("virustotal_mcp", lifespan=app_lifespan)


# ============================================================================
# Tool Implementations
# ============================================================================

@mcp.tool()
async def virustotal_scan_file(params: FileUploadInput, ctx: Context) -> str:
    try:
        client = mcp.http_client # Access client from global app instance
        if not os.path.exists(params.file_path):
            return f"Error: File not found at {params.file_path}"
        
        await ctx.report_progress(0.3, "Uploading...")
        with open(params.file_path, 'rb') as f:
            response = await client.post(
                f"{API_BASE_URL}/files",
                headers=_get_auth_headers(),
                files={'file': (os.path.basename(params.file_path), f)}
            )
            response.raise_for_status()
        
        result = response.json()
        return json.dumps(result, indent=2) if params.response_format == ResponseFormat.JSON else "File uploaded successfully."
    except Exception as e:
        return _handle_api_error(e)


@mcp.tool()
async def virustotal_get_file_report(params: FileReportInput, ctx: Context) -> str:
    try:
        client = mcp.http_client
        response = await client.get(f"{API_BASE_URL}/files/{params.file_hash}", headers=_get_auth_headers())
        response.raise_for_status()
        result = response.json()
        return json.dumps(result, indent=2) if params.response_format == ResponseFormat.JSON else _format_file_report_markdown(result)
    except Exception as e:
        return _handle_api_error(e)


@mcp.tool()
async def virustotal_scan_url(params: URLScanInput, ctx: Context) -> str:
    try:
        client = mcp.http_client
        response = await client.post(f"{API_BASE_URL}/urls", headers=_get_auth_headers(), data={"url": params.url})
        response.raise_for_status()
        return "URL submitted for scanning."
    except Exception as e:
        return _handle_api_error(e)


@mcp.tool()
async def virustotal_get_url_report(params: URLReportInput, ctx: Context) -> str:
    try:
        import base64
        client = mcp.http_client
        url_id = base64.urlsafe_b64encode(params.url.encode()).decode().strip("=")
        response = await client.get(f"{API_BASE_URL}/urls/{url_id}", headers=_get_auth_headers())
        response.raise_for_status()
        result = response.json()
        return json.dumps(result, indent=2) if params.response_format == ResponseFormat.JSON else _format_url_report_markdown(result)
    except Exception as e:
        return _handle_api_error(e)


@mcp.tool()
async def virustotal_get_domain_report(params: DomainReportInput, ctx: Context) -> str:
    try:
        client = mcp.http_client
        response = await client.get(f"{API_BASE_URL}/domains/{params.domain}", headers=_get_auth_headers())
        response.raise_for_status()
        result = response.json()
        return json.dumps(result, indent=2) if params.response_format == ResponseFormat.JSON else _format_domain_report_markdown(result)
    except Exception as e:
        return _handle_api_error(e)


@mcp.tool()
async def virustotal_get_ip_report(params: IPAddressReportInput, ctx: Context) -> str:
    try:
        client = mcp.http_client
        response = await client.get(f"{API_BASE_URL}/ip_addresses/{params.ip_address}", headers=_get_auth_headers())
        response.raise_for_status()
        result = response.json()
        return json.dumps(result, indent=2) if params.response_format == ResponseFormat.JSON else _format_ip_report_markdown(result)
    except Exception as e:
        return _handle_api_error(e)


@mcp.tool()
async def virustotal_post_comment(params: CommentInput, ctx: Context) -> str:
    try:
        client = mcp.http_client
        endpoints = {"file": "files", "url": "urls", "domain": "domains", "ip": "ip_addresses"}
        res_id = params.resource_id
        if params.resource_type == "url":
            import base64
            res_id = base64.urlsafe_b64encode(res_id.encode()).decode().strip("=")
        
        response = await client.post(
            f"{API_BASE_URL}/{endpoints[params.resource_type]}/{res_id}/comments",
            headers=_get_auth_headers(),
            json={"data": {"type": "comment", "attributes": {"text": params.comment_text}}}
        )
        response.raise_for_status()
        return "Comment posted successfully."
    except Exception as e:
        return _handle_api_error(e)


@mcp.tool()
async def virustotal_search(params: SearchInput, ctx: Context) -> str:
    try:
        client = mcp.http_client
        response = await client.get(
            f"{API_BASE_URL}/intelligence/search",
            headers=_get_auth_headers(),
            params={"query": params.query, "limit": params.limit}
        )
        response.raise_for_status()
        result = response.json()
        return json.dumps(result, indent=2) if params.response_format == ResponseFormat.JSON else f"Found {len(result.get('data', []))} results."
    except Exception as e:
        return _handle_api_error(e)


if __name__ == "__main__":
    mcp.run()
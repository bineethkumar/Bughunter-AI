"""Explicitly supported offline security-tool metadata exports; no tool execution."""
from __future__ import annotations
import json
import xml.etree.ElementTree as ET

MAX_INPUT = 1_000_000
MAX_RECORDS = 1200

class ImportErrorSafe(ValueError):
    pass

def parse_export(kind: str, text: str) -> list[dict]:
    """Return ephemeral HTTP record metadata. Never output request/response bodies."""
    if not isinstance(text, str) or len(text.encode("utf-8")) > MAX_INPUT:
        raise ImportErrorSafe("Export must be UTF-8 text under 1 MB")
    if kind == "burp_xml":
        if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
            raise ImportErrorSafe("XML DTDs and entities are not supported")
        try:
            root = ET.fromstring(text)
        except ET.ParseError as exc:
            raise ImportErrorSafe("Invalid Burp XML export") from exc
        if root.tag != "items":
            raise ImportErrorSafe("Expected a Burp XML items root")
        records = []
        items = root.findall("item")
        if len(items) > MAX_RECORDS:
            raise ImportErrorSafe("Export exceeds the item limit")
        for entry in items:
            url = entry.findtext("url") or ""
            method = entry.findtext("method") or ""
            try:
                status = int(entry.findtext("status") or "0")
            except ValueError:
                continue
            records.append({
                "url":url, "method":method, "status":status,
                "content_type":entry.findtext("mimetype") or ""
            })
        return records

    if kind == "zap_json":
        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ImportErrorSafe("Invalid ZAP JSON export") from exc
        if not isinstance(payload, dict) or not isinstance(payload.get("messages"), list):
            raise ImportErrorSafe("Expected a JSON object containing messages[]")
        messages = payload["messages"]
        if len(messages) > MAX_RECORDS:
            raise ImportErrorSafe("Export exceeds the item limit")
        result = []
        for item in messages:
            if not isinstance(item, dict):
                continue
            try:
                status = int(item.get("status", 0))
            except (ValueError, TypeError):
                continue
            result.append({
                "url":item.get("url",""),"method":item.get("method",""),
                "status":status,"content_type":item.get("contentType","")
            })
        return result

    raise ImportErrorSafe("Unsupported export type; use burp_xml or zap_json")

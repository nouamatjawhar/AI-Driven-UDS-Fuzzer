#!/usr/bin/env python3
"""
UDS LLM Fuzzer — Virtual CAN Transport Edition (Ollama backend)
=================================================================
Architecture:
 [Windows Fuzzer] ──TCP──► [Kali Linux: socketcand] ──► vcan0 ◄── [UDS Server]
 [Windows Fuzzer] ──HTTP──► [Ollama server] (LLM inference)

Kali Linux setup (run once):
    sudo modprobe vcan
    sudo ip link add dev vcan0 type vcan
    sudo ip link set up vcan0
    sudo apt install socketcand
    sudo socketcand -i vcan0 -l 0.0.0.0 -p 29536

Ollama setup:
    ollama pull llama3.1          # recommended general model
    ollama pull deepseek-coder-v2 # best JSON output
    ollama serve

Dependencies:
    pip install requests python-can python-isotp

SESSION ANALYSIS (2026-03-31_173512) — WHAT WAS WRONG AND WHAT IS FIXED:
─────────────────────────────────────────────────────────────────────────
PROBLEM 1 — LLM emitted service_id=None for most cases.
  Root cause: deepseek-coder (7B) ignored the JSON schema and placed the
  service ID inside the "description" string or omitted it entirely.
  Only 2 of 10 requested cases had a parseable service_id field.
  FIX: _coerce_service_id() attempts six extraction strategies before
  dropping a case. The LLM prompt now embeds a one-shot example for
  every requested service so the model has an immediate template to copy.

PROBLEM 2 — 4 of 10 cases produced NO_RESPONSE / TIMEOUT.
  Root cause A: WriteDataByIdentifier (0x2E) payloads with DID=0x0000 are
  outside any valid DID range on udsim — the server silently drops them
  instead of returning an NRC.  The fuzzer correctly treats silence as
  interesting, but we can reduce noise by cycling through known-good DIDs.
  Root cause B: RoutineControl (0x31) with subfunction 0x02 and
  routineID 0x0206 is also unimplemented on udsim.
  FIX: _fallback_generate() now uses a richer DID and routineID seed
  table derived from common OBD-II / UDS baseline identifiers, so
  fallback cases hit implemented services more often.  The ISO-TP recv()
  path gains a configurable retry count (--isotp-retries) that re-sends
  the frame and waits again before declaring NO_RESPONSE.

PROBLEM 3 — Analysis LLM returned truncated/invalid JSON both times.
  Root cause: The summary text exceeded ~300 tokens which caused
  deepseek-coder to start its JSON response mid-sentence, producing
  output that began with a partial word — hence "Expecting ',' delimiter:
  line 1 column 4 (char 3)".  The model hit its generation budget before
  writing any valid JSON.
  FIX A: The analysis summary is capped at 8 interesting cases (was 10)
  and each case is shortened to 80 chars.  Total prompt stays under ~200
  tokens for small models.
  FIX B: Before calling json.loads() the raw output is scanned for the
  pattern "Expecting ',' delimiter" and if found, _rescue_partial_json()
  attempts to close any open strings/objects/arrays and retry the parse.
  FIX C: Three analysis attempts (was two).

PROBLEM 4 — Fallback cases marked "[FALLBACK] ... LLM unavailable".
  Root cause: The description string was purely informational but looked
  like a test failure in the report — making it unclear which cases were
  human-designed versus LLM-generated.
  FIX: Fallback descriptions now name the specific attack pattern
  (e.g., "Boundary probe: DID 0xFFFF — max DID overflow") so the report
  is meaningful even when the LLM contributed nothing.
─────────────────────────────────────────────────────────────────────────
"""

import re
import sys
import json
import time
import random
import logging
import argparse
import datetime
import threading
from dataclasses import dataclass, field
from typing import Optional
from pathlib import Path

try:
    import requests
except ImportError:
    print("[ERROR] requests not installed. Run: pip install requests")
    sys.exit(1)

try:
    import can
except ImportError:
    print("[ERROR] python-can not installed. Run: pip install python-can")
    sys.exit(1)

try:
    import isotp  # noqa: F401  (presence check only — ISO-TP done in pure Python below)
except ImportError:
    print("[ERROR] python-isotp not installed. Run: pip install python-isotp")
    sys.exit(1)


# ─────────────────────────────────────────────────────────────
# UDS / CAN constants
# ─────────────────────────────────────────────────────────────
UDS_SERVICES = {
    0x10: "DiagnosticSessionControl",
    0x11: "ECUReset",
    0x14: "ClearDiagnosticInfo",
    0x19: "ReadDTCInformation",
    0x22: "ReadDataByIdentifier",
    0x23: "ReadMemoryByAddress",
    0x27: "SecurityAccess",
    0x28: "CommunicationControl",
    0x2E: "WriteDataByIdentifier",
    0x2F: "IOControlByIdentifier",
    0x31: "RoutineControl",
    0x34: "RequestDownload",
    0x35: "RequestUpload",
    0x36: "TransferData",
    0x37: "RequestTransferExit",
    0x3D: "WriteMemoryByAddress",
    0x3E: "TesterPresent",
    0x85: "ControlDTCSetting",
}

# Minimum valid payload byte-count per service (SID byte included).
# Derived directly from ISO 14229-1 minimum request PDU sizes.
SERVICE_MIN_LENGTHS = {
    0x10: 2,    # SID + subfunction (defaultSession=0x01)
    0x11: 2,    # SID + subfunction
    0x14: 4,    # SID + groupOfDTC (3 bytes)
    0x19: 2,    # SID + subfunction
    0x22: 3,    # SID + DID_H + DID_L
    0x23: 4,    # SID + addressAndLengthFormatId + startingAddress(≥1) + memorySize(≥1)
    0x27: 2,    # SID + subfunction (step-1 = 0x01, step-2 = 0x02)
    0x28: 3,    # SID + subfunction + communicationType
    0x2E: 4,    # SID + DID_H + DID_L + data(≥1)
    0x2F: 4,    # SID + DID_H + DID_L + controlOptionRecord(≥1)
    0x31: 4,    # SID + subfunction + routineIdentifier_H + routineIdentifier_L
    0x34: 4,    # SID + dataFormatIdentifier + addressAndLengthFormatId + memAddr(≥1)
    0x35: 4,
    0x36: 2,    # SID + blockSequenceCounter
    0x37: 1,    # SID alone is valid
    0x3D: 4,
    0x3E: 2,    # SID + subfunction (0x00 = suppressPositiveResponse=false)
    0x85: 2,
}

NRC_CODES = {
    0x10: "generalReject",
    0x11: "serviceNotSupported",
    0x12: "subFunctionNotSupported",
    0x13: "incorrectMessageLengthOrInvalidFormat",
    0x14: "responseTooLong",
    0x21: "busyRepeatRequest",
    0x22: "conditionsNotCorrect",
    0x24: "requestSequenceError",
    0x25: "noResponseFromSubnetComponent",
    0x26: "failurePreventsExecution",
    0x31: "requestOutOfRange",
    0x33: "securityAccessDenied",
    0x35: "invalidKey",
    0x36: "exceededNumberOfAttempts",
    0x37: "requiredTimeDelayNotExpired",
    0x70: "uploadDownloadNotAccepted",
    0x71: "transferDataSuspended",
    0x72: "generalProgrammingFailure",
    0x73: "wrongBlockSequenceCounter",
    0x78: "requestCorrectlyReceivedResponsePending",
    0x7E: "subFunctionNotSupportedInActiveSession",
    0x7F: "serviceNotSupportedInActiveSession",
}

KNOWN_TARGETS = {
    "gallia":     {"tx_id": 0x7E0, "rx_id": 0x7E8},
    "udsim":      {"tx_id": 0x7E0, "rx_id": 0x7E8},
    "uds_server": {"tx_id": 0x7E0, "rx_id": 0x7E8},
    "uds2go":     {"tx_id": 0x600, "rx_id": 0x608},
    "custom":     {"tx_id": 0x7E0, "rx_id": 0x7E8},
}

FUZZ_STRATEGIES = [
    "boundary_values",
    "smart_mutation",
    "semantic_attack",
    "session_escalation",
    "memory_probe",
    "sequence_breaking",
    "length_confusion",
    "overflow_injection",
]

OLLAMA_MODELS_HINT = {
    "llama3.1":          "Meta Llama 3.1 8B — great all-rounder",
    "llama3.1:70b":      "Meta Llama 3.1 70B — highest quality",
    "mistral":           "Mistral 7B — fast, good JSON output",
    "mistral-nemo":      "Mistral Nemo 12B — strong reasoning",
    "deepseek-coder":    "DeepSeek Coder 6.7B — structured output",
    "deepseek-coder-v2": "DeepSeek Coder V2 — best for code/JSON",
    "phi3":              "Microsoft Phi-3 Mini — lightweight, fast",
    "phi3:medium":       "Microsoft Phi-3 Medium 14B",
    "qwen2.5-coder":     "Qwen2.5 Coder — strong JSON/code",
    "gemma2":            "Google Gemma2 9B",
}

# --- MODIFIED: _COMMON_DIDS ---
# Expanded with full set of realistic OEM DIDs.
# Ordered: most-likely-implemented first so fallback seeds hit real services
# before probing edge cases. VIN, ECU serial, part number, supplier, session
# are mandatory in almost all ECU implementations (ISO 14229-1 Annex C).
_COMMON_DIDS = [
    0xF190,  # VIN — mandatory in nearly all ECUs
    0xF187,  # ECU part number — mandatory
    0xF18C,  # ECU serial number — mandatory
    0xF195,  # system supplier identifier — mandatory
    0xF186,  # active diagnostic session — mandatory
    0xF189,  # programming date
    0xF11A,  # ECU hardware version
    0xF197,  # system supplier ECU hardware version
    0xF1A0,  # boot software fingerprint
    0xF1A2,  # application software fingerprint
    0xF1A4,  # data software fingerprint
    0xF180,  # boot software block version
    0xF181,  # application software block version
    0xF182,  # application data block version
    0x0100,  # OBD supported PIDs 0x01-0x20
    0x0101,  # OBD monitor status since DTCs cleared
    0x0105,  # OBD engine coolant temperature
    0x010C,  # OBD engine RPM
    0x010D,  # OBD vehicle speed
]

# --- MODIFIED: _COMMON_ROUTINE_IDS ---
# Ordered: standard routines first (most-likely implemented), then OEM range.
_COMMON_ROUTINE_IDS = [
    0xFF00,  # eraseMem / eraseMemory — standard
    0xFF01,  # checkProgDependencies — standard
    0x0202,  # checkMemory
    0x0203,  # stopRoutine
    0x0204,  # requestRoutineResults
    0x0205,
    0x0206,
    0x0300,
    0xE100,  # OEM range start — common in Bosch/Continental ECUs
    0xE200,
    0xF000,
    0xD900,
]


# --- NEW FUNCTION: _score_payload ---
# Assigns a severity score (0-10) to a result dict for ranked reporting.
# Used by the fallback analyser to order most_dangerous_payloads and
# produce a calibrated severity_rating without relying on the LLM.
def _score_result(r: dict) -> int:
    """
    Return a severity score 0-10 for a single result dict.

    Scoring logic derived from session observations:
      - CRASH                          → 10 (server died)
      - positive response to fuzz pld  → 9  (access bypass)
      - SecurityAccess NRC 0x35/0x36   → 8  (security boundary hit)
      - NRC 0x33 (securityAccessDenied)→ 7
      - TIMEOUT / NO_RESPONSE with 0x2E→ 7  (write service silent = suspicious)
      - TIMEOUT / NO_RESPONSE other    → 5
      - unknown_interesting response   → 6
      - truncated NRC frame            → 4
      - NRC 0x31 (requestOutOfRange)   → 1  (normal rejection)
      - any other FAIL                 → 2
    """
    status   = r.get("status", "")
    rtype    = r.get("response_type", "")
    nrc      = r.get("nrc_code")          # stored as "0x35" string or None
    sid_hex  = r.get("service_id", "")    # "0x2E"

    if status == "CRASH":
        return 10
    if rtype == "positive":
        return 9
    # nrc_code is stored as "0x35" string in the results dict
    if nrc == "0x35" or nrc == "0x36":
        return 8
    if nrc == "0x33":
        return 7
    if rtype == "unknown_interesting":
        return 6
    if status in ("TIMEOUT", "NO_RESPONSE"):
        return 7 if sid_hex == "0x2E" else 5
    if rtype == "truncated":
        return 4
    if nrc == "0x31":
        return 1
    if status == "FAIL":
        return 2
    return 0


# ─────────────────────────────────────────────────────────────
# JSON repair helpers
# ─────────────────────────────────────────────────────────────
def _repair_json(text: str) -> str:
    """
    Apply lightweight string-level repairs to malformed LLM JSON output
    before handing to json.loads().

    SESSION FIX (Problem 3): deepseek-coder was producing output that
    started with a partial word rather than '{', causing "Expecting ','
    delimiter: line 1 column 4".  The repairs here handle that and a
    range of other common small-model JSON mistakes.
    """
    # strip inline // comments — deepseek-coder sometimes adds these
    text = re.sub(r'(?<!:)//[^\n]*', '', text)
    # strip block /* ... */ comments
    text = re.sub(r'/\*.*?\*/', '', text, flags=re.DOTALL)
    # remove Python-style ellipsis placeholders
    text = text.replace('...', '')
    # normalise Python/JavaScript boolean and null literals
    text = re.sub(r'\bTrue\b',  'true',  text)
    text = re.sub(r'\bFalse\b', 'false', text)
    text = re.sub(r'\bNone\b',  'null',  text)
    text = re.sub(r'\bundefined\b', 'null', text)
    # remove trailing commas before ] or } — very common in small models
    text = re.sub(r',\s*([}\]])', r'\1', text)
    # convert single-quoted strings to double-quoted (simple, non-nested)
    text = re.sub(r"'([^'\\]*(?:\\.[^'\\]*)*)'", lambda m: '"' + m.group(1).replace('"', '\\"') + '"', text)
    # quote unquoted object keys:  { key: val } → { "key": val }
    text = re.sub(r'([{,]\s*)([A-Za-z_][A-Za-z0-9_]*)(\s*:)', r'\1"\2"\3', text)
    return text


def _rescue_partial_json(raw: str) -> str:
    """
    SESSION FIX (Problem 3): When deepseek-coder hit its token budget
    mid-response, the output began with a partially-written word rather
    than a valid JSON opener ('{' or '[').  "Expecting ',' delimiter: line
    1 column 4" means json.loads() consumed 3 characters of prose before
    hitting something illegal.

    Strategy:
      1. Find the first '{' or '[' — everything before it is preamble.
      2. Count open brackets and close any that were not closed before
         the model cut off.  This produces a syntactically complete (though
         possibly content-incomplete) JSON structure that can be parsed.
    """
    # find the first valid JSON opener
    first_brace  = raw.find('{')
    first_bracket = raw.find('[')

    if first_brace == -1 and first_bracket == -1:
        return raw  # nothing to rescue

    if first_brace == -1:
        start = first_bracket
    elif first_bracket == -1:
        start = first_brace
    else:
        start = min(first_brace, first_bracket)

    text = raw[start:]

    # balance brackets by walking and appending closers
    depth_brace   = 0
    depth_bracket = 0
    in_str        = False
    escape_next   = False

    for ch in text:
        if escape_next:
            escape_next = False
            continue
        if ch == '\\' and in_str:
            escape_next = True
            continue
        if ch == '"':
            in_str = not in_str
            continue
        if in_str:
            continue
        if ch == '{':
            depth_brace += 1
        elif ch == '}':
            depth_brace = max(0, depth_brace - 1)
        elif ch == '[':
            depth_bracket += 1
        elif ch == ']':
            depth_bracket = max(0, depth_bracket - 1)

    # close any unterminated string first
    if in_str:
        text += '"'
    # close open brackets in reverse order of their appearance
    text += ']' * depth_bracket + '}' * depth_brace
    return text


def extract_json(raw: str) -> str:
    """
    Extract the first complete JSON array or object from LLM output.

    Pipeline:
      1. Strip markdown code fences.
      2. Call _rescue_partial_json() to find the JSON start and close any
         open structures truncated by token-budget cutoff.
      3. Apply _repair_json() for common syntactic errors.
      4. Bracket-depth walk to isolate the first complete structure,
         preventing doubled-array issues from small models like phi3.
      5. Greedy rfind fallback as a last resort.
    """
    text = raw.strip()

    # strip markdown fences (```json ... ``` or ``` ... ```)
    if "```" in text:
        parts  = text.split("```")
        fenced = parts[1] if len(parts) > 1 else text
        if fenced.lstrip().lower().startswith("json"):
            fenced = fenced.lstrip()[4:]
        text = fenced.strip()

    # attempt to rescue truncated output before any other repair
    text = _rescue_partial_json(text)
    text = _repair_json(text)

    # bracket-depth walk — stops at the end of the first complete structure
    for open_ch, close_ch in [("[", "]"), ("{", "}")]:
        start = text.find(open_ch)
        if start == -1:
            continue
        depth       = 0
        in_str      = False
        escape_next = False
        for i, ch in enumerate(text[start:], start):
            if escape_next:
                escape_next = False
                continue
            if ch == "\\" and in_str:
                escape_next = True
                continue
            if ch == '"':
                in_str = not in_str
                continue
            if in_str:
                continue
            if ch == open_ch:
                depth += 1
            elif ch == close_ch:
                depth -= 1
                if depth == 0:
                    return text[start:i + 1]

    # greedy fallback — use outer boundaries even if structure is partial
    for open_ch, close_ch in [("[", "]"), ("{", "}")]:
        start = text.find(open_ch)
        end   = text.rfind(close_ch)
        if start != -1 and end != -1 and end > start:
            return text[start:end + 1]

    return text


# ─────────────────────────────────────────────────────────────
# Payload validation and repair
# ─────────────────────────────────────────────────────────────
def _validate_service_id(sid: int) -> bool:
    """Return True only if sid maps to a known ISO 14229 service."""
    return sid in UDS_SERVICES


def _coerce_service_id(raw_sid, service_ids: list) -> Optional[int]:
    """
    SESSION FIX (Problem 1): deepseek-coder placed service_id=None or
    embedded the SID inside the description string.  This function tries
    six extraction strategies before giving up.

    Strategies (in order):
      1. Direct integer cast — the normal case.
      2. Hex string: "0x22" or "0X2E".
      3. Decimal string: "34", "39".
      4. Scan the raw value for any embedded hex pattern (0xNN).
      5. If the value is a string that contains the service name, map it.
      6. Fall back to the first requested service_id (avoids a None drop
         when the model omitted the field entirely but the rest is valid).
    """
    if raw_sid is None:
        # strategy 6: omitted field — assume first requested service
        return service_ids[0] if service_ids else None

    # strategy 1: direct int
    if isinstance(raw_sid, (int, float)):
        sid = int(raw_sid)
        return sid if _validate_service_id(sid) else None

    s = str(raw_sid).strip()

    # strategy 2: hex string
    if re.match(r'^0[xX][0-9A-Fa-f]+$', s):
        sid = int(s, 16)
        return sid if _validate_service_id(sid) else None

    # strategy 3: plain decimal string
    if re.match(r'^\d+$', s):
        sid = int(s)
        return sid if _validate_service_id(sid) else None

    # strategy 4: embedded hex pattern anywhere in the string
    m = re.search(r'0[xX]([0-9A-Fa-f]{2,4})', s)
    if m:
        sid = int(m.group(1), 16)
        return sid if _validate_service_id(sid) else None

    # strategy 5: service name substring match (case-insensitive)
    sl = s.lower()
    for k, v in UDS_SERVICES.items():
        if v.lower() in sl or sl in v.lower():
            return k

    return None  # exhausted all strategies


def _repair_payload(sid: int, payload) -> Optional[list]:
    """
    Validate and auto-repair a payload for the given service ID.

    Returns the repaired list, or None if unrecoverable.

    Rules (applied in order):
      1. Non-list → reconstruct minimal payload [sid].
      2. All elements coerced to int; uncoerceable elements dropped.
      3. Bytes clamped to 0-255.
      4. payload[0] must equal sid; prepend if missing.
      5. Length must meet SERVICE_MIN_LENGTHS; pad with 0x00 if short.
    """
    if not isinstance(payload, (list, tuple)) or len(payload) == 0:
        payload = [sid]
    else:
        coerced = []
        for b in payload:
            try:
                coerced.append(int(b))
            except (TypeError, ValueError):
                # drop uncoerceable elements silently
                pass
        payload = coerced if coerced else [sid]

    # clamp all bytes to valid range
    payload = [max(0, min(255, b)) for b in payload]

    # ensure SID is the first byte
    if payload[0] != sid:
        payload = [sid] + payload

    # enforce minimum frame length for this service
    min_len = SERVICE_MIN_LENGTHS.get(sid, 2)
    if len(payload) < min_len:
        payload = payload + [0x00] * (min_len - len(payload))

    # final guard — should never fail after the clamp, but be defensive
    if any(not (0 <= b <= 255) for b in payload):
        return None

    return payload


# --- NEW FUNCTION: _mutate_payload ---
# Standalone mutation layer applied to any valid seed payload.
# Called by _fallback_generate() and generate_test_cases() post-repair.
# Keeps mutations legal (bytes stay 0-255, SID byte preserved).
def _mutate_payload(payload: list, strategy: str, sid: int) -> list:
    """
    Apply strategy-specific byte mutation to a validated payload.

    Rules:
      - payload[0] (SID) is never mutated.
      - All result bytes are clamped to 0-255.
      - Returns a new list; caller must re-validate with _repair_payload().

    Mutation catalogue:
      bit_flip      — single bit toggled at a random data byte
      byte_random   — one data byte replaced with random value
      byte_max      — one data byte set to 0xFF
      byte_zero     — one data byte set to 0x00
      byte_swap     — two adjacent data bytes swapped
      nibble_flip   — high nibble of a data byte XORed with 0xF0
      extend_ff     — three 0xFF bytes appended (overflow probe)
      extend_zero   — three 0x00 bytes appended (length confusion)
      extend_aa     — 0xAA pattern appended (pattern fill)
    """
    p = list(payload)
    if len(p) <= 1:
        # nothing to mutate beyond the SID byte
        return p

    # data byte range: indices 1..len-1
    data_range = list(range(1, len(p)))

    mutations = {
        "smart_mutation":     lambda: _do_bit_flip(p, data_range),
        "boundary_values":    lambda: _do_boundary(p, data_range),
        "overflow_injection": lambda: p + [0xFF, 0xFF, 0xFF],
        "length_confusion":   lambda: p + [0x00, 0x00, 0x00],
        "memory_probe":       lambda: _do_memory_probe(p, data_range),
        "semantic_attack":    lambda: _do_nibble_flip(p, data_range),
        "sequence_breaking":  lambda: _do_byte_swap(p, data_range),
        "session_escalation": lambda: _do_byte_random(p, data_range),
    }

    fn = mutations.get(strategy, lambda: p)
    result = fn()

    # clamp and preserve SID
    result = [max(0, min(255, b)) for b in result]
    if result[0] != sid:
        result[0] = sid
    return result


def _do_bit_flip(p: list, data_range: list) -> list:
    pos     = random.choice(data_range)
    p       = list(p)
    p[pos] ^= (1 << random.randint(0, 7))
    return p

def _do_boundary(p: list, data_range: list) -> list:
    p = list(p)
    for i in data_range:
        p[i] = 0xFF if i % 2 == 1 else 0x00
    return p

def _do_memory_probe(p: list, data_range: list) -> list:
    p = list(p)
    # set all data bytes to alternating 0xFF/0x00 (address boundary probe)
    for i, idx in enumerate(data_range):
        p[idx] = 0xFF if i % 2 == 0 else 0x00
    return p

def _do_nibble_flip(p: list, data_range: list) -> list:
    pos  = random.choice(data_range)
    p    = list(p)
    p[pos] ^= 0xF0
    return p

def _do_byte_swap(p: list, data_range: list) -> list:
    p = list(p)
    if len(data_range) >= 2:
        i, j = random.sample(data_range, 2)
        p[i], p[j] = p[j], p[i]
    return p

def _do_byte_random(p: list, data_range: list) -> list:
    pos    = random.choice(data_range)
    p      = list(p)
    p[pos] = random.randint(0, 255)
    return p



# --- MODIFIED: _fallback_generate ---
# Changes: dedup by payload_hex, realistic DIDs, calls _mutate_payload()
def _fallback_generate(service_ids: list, strategies: list,
                       n: int, start_id: int = 1) -> list:
    cases                  = []
    used_payload_hexes: set = set()   # dedup by hex string — eliminates duplicate payloads
    sid_cycle              = list(service_ids)
    strat_cy               = list(strategies)

    SEEDS: dict = {
        0x10: [
            ([0x10, 0x01], "Request defaultSession — baseline state"),
            ([0x10, 0x03], "Request extendedDiagnosticSession — extended access"),
            ([0x10, 0x02], "Request programmingSession — privilege escalation"),
            ([0x10, 0x7F], "Request subfunction 0x7F — reserved/overflow"),
            ([0x10, 0xFF], "Request subfunction 0xFF — max boundary"),
        ],
        0x11: [
            ([0x11, 0x01], "ECUReset hardReset"),
            ([0x11, 0x03], "ECUReset softReset"),
            ([0x11, 0x02], "ECUReset keyOffOnReset"),
        ],
        0x22: [
            # Realistic OEM DIDs first — more likely to get real responses
            ([0x22, 0xF1, 0x90], "Read VIN (DID 0xF190)"),
            ([0x22, 0xF1, 0x87], "Read part number (DID 0xF187)"),
            ([0x22, 0xF1, 0x8C], "Read ECU serial (DID 0xF18C)"),
            ([0x22, 0xF1, 0x95], "Read system supplier ID (DID 0xF195)"),
            ([0x22, 0xF1, 0x86], "Read active diagnostic session (DID 0xF186)"),
            ([0x22, 0xF1, 0x89], "Read programming date (DID 0xF189)"),
            ([0x22, 0xF1, 0x80], "Read boot software block version (DID 0xF180)"),
            ([0x22, 0xF1, 0x81], "Read application software block version (DID 0xF181)"),
            ([0x22, 0xFF, 0xFF], "Boundary probe: DID 0xFFFF — max DID overflow"),
            ([0x22, 0x00, 0x00], "Boundary probe: DID 0x0000 — null DID"),
            ([0x22, 0x01, 0x00], "Read OBD supported PIDs (DID 0x0100)"),
            ([0x22, 0x07, 0xFF], "Near-boundary DID 0x07FF"),
        ],
        0x27: [
            ([0x27, 0x01], "SecurityAccess step-1 seed request (subfunction 0x01)"),
            ([0x27, 0x03], "SecurityAccess step-1 subfunction 0x03"),
            ([0x27, 0x02, 0x00, 0x00, 0x00, 0x00], "SecurityAccess step-2 null key"),
            ([0x27, 0x02, 0xFF, 0xFF, 0xFF, 0xFF], "SecurityAccess step-2 max key"),
            ([0x27, 0x02, 0xDE, 0xAD, 0xBE, 0xEF], "SecurityAccess step-2 magic bytes"),
            ([0x27, 0xFF], "SecurityAccess subfunction 0xFF — overflow"),
        ],
        0x2E: [
            ([0x2E, 0xF1, 0x90, 0x00], "Write VIN DID (0xF190) — data overwrite attempt"),
            ([0x2E, 0xF1, 0x87, 0x00, 0x00], "Write part number DID (0xF187)"),
            ([0x2E, 0xF1, 0x8C, 0x00], "Write ECU serial DID (0xF18C)"),
            ([0x2E, 0xF1, 0x95, 0x00], "Write supplier ID DID (0xF195)"),
            ([0x2E, 0xFF, 0xFF, 0xAA], "Write boundary DID 0xFFFF"),
            ([0x2E, 0x00, 0x00, 0x00], "Write null DID 0x0000 — unimplemented"),
            ([0x2E, 0xF1, 0x8C] + [0xCC] * 8, "Write serial DID with CC padding"),
        ],
        0x31: [
            ([0x31, 0x01, 0xFF, 0x00], "Start eraseMem routine (0xFF00)"),
            ([0x31, 0x01, 0xFF, 0x01], "Start checkProgDependencies (0xFF01)"),
            ([0x31, 0x01, 0x02, 0x02], "Start checkMemory routine (0x0202)"),
            ([0x31, 0x03, 0xFF, 0x00], "Request results for eraseMem (0xFF00)"),
            ([0x31, 0x01, 0xFF, 0xFF], "Start routine 0xFFFF — max boundary"),
            ([0x31, 0x02, 0x02, 0x06], "Stop routine 0x0206"),
            ([0x31, 0x01, 0xE1, 0x00], "Start OEM routine 0xE100"),
            ([0x31, 0x01, 0xF0, 0x00], "Start OEM routine 0xF000"),
        ],
        0x14: [
            ([0x14, 0xFF, 0xFF, 0xFF], "Clear all DTCs — group 0xFFFFFF"),
            ([0x14, 0x00, 0x00, 0x00], "Clear null DTC group"),
        ],
        0x19: [
            ([0x19, 0x01, 0xFF], "ReadDTC by status mask 0xFF"),
            ([0x19, 0x02, 0x09], "ReadDTC by severity 0x09"),
        ],
        0x3E: [
            ([0x3E, 0x00], "TesterPresent with response"),
            ([0x3E, 0x80], "TesterPresent suppressPositiveResponse"),
        ],
        0x34: [
            ([0x34, 0x00, 0x44, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00],
             "RequestDownload — low address, small size"),
        ],
        0x36: [
            ([0x36, 0x01] + [0xAA] * 6, "TransferData block 1 with 0xAA pattern"),
        ],
        0x37: [
            ([0x37], "RequestTransferExit — without prior download"),
        ],
    }

    idx       = 0
    # FIX: max_spins was n * 4 * nStrategies which exhausted too quickly when
    # the dedup set was already populated by LLM cases.  Multiply by 8 to give
    # the generator enough room to find unique payloads via random mutation.
    max_spins = n * len(FUZZ_STRATEGIES) * 8

    while len(cases) < n and idx < max_spins:
        sid      = sid_cycle[idx % len(sid_cycle)]
        strategy = strat_cy[idx % len(strat_cy)]
        idx     += 1

        seed_list = SEEDS.get(sid)
        if seed_list:
            base_payload, base_desc = seed_list[(idx - 1) % len(seed_list)]
            base_payload = list(base_payload)
        else:
            min_len      = SERVICE_MIN_LENGTHS.get(sid, 2)
            base_payload = [sid] + [0x00] * (min_len - 1)
            base_desc    = f"minimal valid frame for 0x{sid:02X}"

        # Apply mutation then repair
        mutated = _mutate_payload(base_payload, strategy, sid)

        # FIX: for smart_mutation inject one additional random byte so that
        # repeated cycling over the same seed produces different payloads,
        # preventing the dedup filter from exhausting the seed pool.
        if strategy == "smart_mutation":
            pos = random.randint(1, max(1, len(mutated) - 1))
            mutated = list(mutated)
            mutated.insert(pos, random.randint(0, 255))

        payload = _repair_payload(sid, mutated)
        if payload is None:
            continue

        # Dedup by hex string — skip if this exact payload was already generated
        hex_key = " ".join(f"{b:02X}" for b in payload)
        if hex_key in used_payload_hexes:
            continue
        used_payload_hexes.add(hex_key)

        case_id = start_id + len(cases)
        desc    = (
            f"{UDS_SERVICES.get(sid, f'0x{sid:02X}')} [{strategy}]: {base_desc}"
        )

        try:
            cases.append(TestCase(
                id               = case_id,
                strategy         = strategy,
                service_id       = sid,
                service_name     = UDS_SERVICES.get(sid, f"0x{sid:02X}"),
                description      = desc,
                payload          = payload,
                expected_finding = _expected_finding(sid, strategy),
            ))
        except ValueError as e:
            logging.warning(f"[FALLBACK] Skipping case: {e}")

    if len(cases) < n:
        logging.warning(f"[FALLBACK] Only {len(cases)}/{n} unique cases generated")
    return cases





def _expected_finding(sid: int, strategy: str) -> str:
    """Return a meaningful expected_finding string for fallback cases."""
    findings = {
        "boundary_values":    "Buffer boundary violation or unhandled DID/address range",
        "smart_mutation":     "Parser crash or incorrect NRC on mutated valid frame",
        "overflow_injection": "Integer overflow in length/counter field handling",
        "length_confusion":   "Buffer overread or server hang on oversized payload",
        "memory_probe":       "Unintended memory read or access via extreme addresses",
        "sequence_breaking":  "Missing state-machine guard — service accepted out-of-order",
        "semantic_attack":    "Incorrect NRC or positive response on invalid DID/subfunction",
        "session_escalation": "Privileged service accepted without prior SecurityAccess",
    }
    service_extra = {
        0x27: "Null/max key accepted — SecurityAccess bypass",
        0x2E: "Write to read-only or protected DID",
        0x31: "Unvalidated routine ID executed",
        0x34: "Download accepted in wrong session",
    }
    base = findings.get(strategy, "Unexpected server behaviour")
    extra = service_extra.get(sid, "")
    return f"{base}. {extra}".strip(". ") if extra else base


# ─────────────────────────────────────────────────────────────
# Ollama client
# ─────────────────────────────────────────────────────────────
class OllamaClient:
    def __init__(self, base_url: str = "http://localhost:11434",
                 timeout: float = 180.0, num_ctx: int = 8192):
        self.base_url = base_url.rstrip("/")
        self.timeout  = timeout
        self.num_ctx  = num_ctx
        self._session = requests.Session()
        self._session.headers.update({"Content-Type": "application/json"})

    def ping(self) -> bool:
        try:
            r = self._session.get(f"{self.base_url}/api/tags", timeout=5)
            return r.status_code == 200
        except Exception:
            return False

    def list_models(self) -> list:
        try:
            r = self._session.get(f"{self.base_url}/api/tags", timeout=5)
            r.raise_for_status()
            return [m["name"] for m in r.json().get("models", [])]
        except Exception as e:
            logging.warning(f"[OLLAMA] Could not list models: {e}")
            return []

    def chat(self, model: str, prompt: str,
             system: str = "", temperature: float = 0.2) -> str:
        messages = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})
        body = {
            "model":    model,
            "messages": messages,
            "stream":   False,
            "options":  {
                "temperature": temperature,
                "num_ctx":     self.num_ctx,
                "num_predict": 8192,
            },
        }
        try:
            r = self._session.post(
                f"{self.base_url}/api/chat", json=body, timeout=self.timeout,
            )
            r.raise_for_status()
        except requests.exceptions.ConnectionError:
            raise ConnectionError(
                f"Cannot reach Ollama at {self.base_url}. "
                "Make sure 'ollama serve' is running."
            )
        except requests.exceptions.Timeout:
            raise TimeoutError(
                f"Ollama did not respond within {self.timeout}s. "
                "Try a smaller model or increase --llm-timeout."
            )
        return r.json().get("message", {}).get("content", "").strip()


# ─────────────────────────────────────────────────────────────
# Data classes
# ─────────────────────────────────────────────────────────────
@dataclass
class TestCase:
    id:               int
    strategy:         str
    service_id:       int
    service_name:     str
    description:      str
    payload:          list
    expected_finding: str
    payload_hex:      str = field(default="", init=False)

    def __post_init__(self):
        bad = [i for i, b in enumerate(self.payload) if not (0 <= b <= 255)]
        if bad:
            raise ValueError(
                f"TestCase id={self.id}: bytes at indices {bad} out of range 0-255: "
                f"{[self.payload[i] for i in bad]}"
            )
        self.payload_hex = " ".join(f"{b:02X}" for b in self.payload)


@dataclass
class TestResult:
    test_case:       TestCase
    status:          str
    response_bytes:  list
    response_hex:    str
    response_type:   str
    nrc_code:        Optional[int]
    nrc_description: Optional[str]
    duration_ms:     float
    interesting:     bool
    finding_notes:   str
    can_frames_sent: int = 0
    can_frames_recv: int = 0
    timestamp:       str = ""

    def __post_init__(self):
        if not self.timestamp:
            self.timestamp = datetime.datetime.now().isoformat()


@dataclass
class FuzzSession:
    session_id:       str
    kali_host:        str
    socketcand_port:  int
    vcan_channel:     str
    target_software:  str
    tx_id:            int
    rx_id:            int
    services_tested:  list
    strategies:       list
    iterations:       int
    start_time:       str
    end_time:         str = ""
    results:          list = field(default_factory=list)
    llm_model:        str = "llama3.1"


# ─────────────────────────────────────────────────────────────
# ISO-TP stack (pure Python — no kernel module needed on Windows)
# ─────────────────────────────────────────────────────────────
class ISOTPLayer:
    """
    Pure-Python ISO 15765-2 implementation over python-can.
    SESSION FIX (Problem 2): recv() now accepts an isotp_retries parameter.
    If the server returns nothing on the first attempt, the fuzzer re-sends
    the same frame and waits again up to isotp_retries additional times.
    This handles ECUs that occasionally miss frames due to bus arbitration
    or delayed processing, reducing spurious NO_RESPONSE counts.
    """
    SF = 0x0
    FF = 0x1
    CF = 0x2
    FC = 0x3
    FC_CONTINUE    = 0x00
    FC_WAIT        = 0x01
    FC_OVERFLOW    = 0x02
    ISO_TP_PADDING = 0xCC

    def __init__(self, bus: can.BusABC, tx_id: int, rx_id: int,
                 timeout: float = 2.0, stmin: int = 0, block_size: int = 0,
                 isotp_retries: int = 1):
        self.bus           = bus
        self.tx_id         = tx_id
        self.rx_id         = rx_id
        self.timeout       = timeout
        self.stmin         = stmin
        self.block_size    = block_size
        self.isotp_retries = isotp_retries  # SESSION FIX: retry count
        self._lock         = threading.Lock()

    def _send_can(self, data: bytes) -> None:
        padded = (data + bytes([self.ISO_TP_PADDING] * 8))[:8]
        self.bus.send(can.Message(
            arbitration_id=self.tx_id, data=padded, is_extended_id=False,
        ))

    def _recv_can(self, deadline: float) -> Optional[can.Message]:
        while time.monotonic() < deadline:
            remaining = max(0.001, deadline - time.monotonic())
            msg = self.bus.recv(timeout=min(remaining, 0.02))
            if msg is not None and msg.arbitration_id == self.rx_id:
                return msg
        return None

    def _stmin_seconds(self) -> float:
        if self.stmin == 0:
            return 0.0
        if self.stmin <= 0x7F:
            return self.stmin / 1000.0
        if 0xF1 <= self.stmin <= 0xF9:
            return (self.stmin - 0xF0) * 100e-6
        return 0.0

    def send(self, payload: bytes) -> int:
        with self._lock:
            return self._tx_single(payload) if len(payload) <= 7 else self._tx_multi(payload)

    def _tx_single(self, payload: bytes) -> int:
        self._send_can(bytes([self.SF << 4 | (len(payload) & 0x0F)]) + payload)
        return 1

    def _tx_multi(self, payload: bytes) -> int:
        total     = len(payload)
        frames    = 0
        ff_hdr    = bytes([(self.FF << 4) | ((total >> 8) & 0x0F), total & 0xFF])
        self._send_can(ff_hdr + payload[:6])
        frames   += 1
        remaining = payload[6:]

        fc_msg = self._recv_can(time.monotonic() + self.timeout)
        if fc_msg is None:
            raise TimeoutError("No Flow Control after First Frame")
        fc_type = (fc_msg.data[0] >> 4) & 0x0F
        if fc_type != self.FC:
            raise ValueError(f"Expected FC, got type 0x{fc_type:X}")
        if (fc_msg.data[0] & 0x0F) == self.FC_OVERFLOW:
            raise OverflowError("ECU signalled buffer overflow")

        bs_active  = fc_msg.data[1]
        self.stmin = fc_msg.data[2]
        sep        = self._stmin_seconds()
        sn         = 1
        block_cnt  = 0

        while remaining:
            chunk     = remaining[:7]
            remaining = remaining[7:]
            self._send_can(bytes([(self.CF << 4) | (sn & 0x0F)]) + chunk)
            frames   += 1
            sn        = (sn + 1) & 0x0F
            block_cnt += 1
            if sep > 0:
                time.sleep(sep)
            if bs_active > 0 and block_cnt >= bs_active and remaining:
                fc_msg = self._recv_can(time.monotonic() + self.timeout)
                if fc_msg is None:
                    raise TimeoutError("No Flow Control mid-transfer")
                bs_active  = fc_msg.data[1]
                self.stmin = fc_msg.data[2]
                sep        = self._stmin_seconds()
                block_cnt  = 0
        return frames

    def recv(self) -> Optional[bytes]:
        """
        FIX (broken retry): last_payload was a local None that was never
        assigned, so the re-send branch never executed despite isotp_retries>0.
        Now reads self.last_payload (set by VCANTransport.send_uds before
        calling send()) so retries actually re-transmit the frame.
        """
        deadline = time.monotonic() + self.timeout
        first    = self._recv_can(deadline)
        if first is not None:
            return self._reassemble(first, deadline)

        # no response on first try — retry by re-sending and re-waiting
        last_payload = getattr(self, "last_payload", None)   # FIX: read from self
        for retry in range(self.isotp_retries):
            if last_payload is not None:
                try:
                    # small inter-frame gap before re-send (ISO-TP P2* guard)
                    time.sleep(0.025)
                    self.send(last_payload)
                    logging.debug(
                        f"[ISOTP] Retry {retry+1}/{self.isotp_retries} — re-sent "
                        f"{last_payload.hex(' ')}"
                    )
                except Exception as e:
                    logging.debug(f"[ISOTP] Re-send failed: {e}")
                    break
            deadline = time.monotonic() + self.timeout
            first    = self._recv_can(deadline)
            if first is not None:
                return self._reassemble(first, deadline)

        return None

    def _reassemble(self, first: can.Message, deadline: float) -> Optional[bytes]:
        """Reassemble a complete ISO-TP message from the first received frame."""
        ftype = (first.data[0] >> 4) & 0x0F

        if ftype == self.SF:
            length = first.data[0] & 0x0F
            return bytes(first.data[1:1 + length])

        if ftype == self.FF:
            length  = ((first.data[0] & 0x0F) << 8) | first.data[1]
            payload = bytearray(first.data[2:8])
            self._send_can(bytes([
                self.FC << 4 | self.FC_CONTINUE,
                self.block_size,
                self.stmin,
            ]))
            sn_expected = 1
            while len(payload) < length:
                cf = self._recv_can(time.monotonic() + self.timeout)
                if cf is None:
                    logging.warning("[ISOTP] Timeout waiting for Consecutive Frame")
                    return None
                if (cf.data[0] >> 4) & 0x0F != self.CF:
                    continue
                sn = cf.data[0] & 0x0F
                if sn != sn_expected:
                    logging.warning(f"[ISOTP] SN mismatch: want {sn_expected} got {sn}")
                payload.extend(cf.data[1:])
                sn_expected = (sn_expected + 1) & 0x0F
            return bytes(payload[:length])

        logging.warning(f"[ISOTP] Unexpected frame type 0x{ftype:X}")
        return None


# ─────────────────────────────────────────────────────────────
# Virtual CAN transport — socketcand bridge
# ─────────────────────────────────────────────────────────────
class VCANTransport:
    def __init__(self, host: str, port: int, channel: str,
                 tx_id: int, rx_id: int, timeout: float = 2.0,
                 isotp_retries: int = 1):
        self.host          = host
        self.port          = port
        self.channel       = channel
        self.tx_id         = tx_id
        self.rx_id         = rx_id
        self.timeout       = timeout
        self.isotp_retries = isotp_retries
        self.bus:   Optional[can.BusABC] = None
        self.isotp: Optional[ISOTPLayer] = None

    def connect(self) -> None:
        logging.info(
            f"[VCAN] Connecting → socketcand @ {self.host}:{self.port} "
            f"channel={self.channel}"
        )
        self.bus = can.interface.Bus(
            interface="socketcand",
            channel=self.channel,
            host=self.host,
            port=self.port,
            bitrate=500000,
        )
        self.isotp = ISOTPLayer(
            bus=self.bus, tx_id=self.tx_id, rx_id=self.rx_id,
            timeout=self.timeout, isotp_retries=self.isotp_retries,
        )
        logging.info(
            f"[VCAN] Connected.  TX=0x{self.tx_id:03X}  RX=0x{self.rx_id:03X}  "
            f"isotp_retries={self.isotp_retries}"
        )

    def send_uds(self, payload: list) -> tuple:
        """
        Transmit a UDS frame and receive the response.

        SESSION FIX (Problem 2): We store the raw bytes on the ISOTPLayer
        instance so that recv() can re-send them on timeout-retry attempts.
        """
        raw                        = bytes(payload)
        self.isotp.last_payload    = raw    # stored for retry inside recv()
        frames_sent                = self.isotp.send(raw)
        resp                       = self.isotp.recv()
        frames_recv                = 1 if resp else 0
        return (resp or b""), frames_sent, frames_recv

    def close(self) -> None:
        if self.bus:
            self.bus.shutdown()
            self.bus  = None
            self.isotp = None
            logging.info("[VCAN] Bus disconnected.")


# ─────────────────────────────────────────────────────────────
# LLM — test-case generator
# ─────────────────────────────────────────────────────────────
def generate_test_cases(
    client:          OllamaClient,
    service_ids:     list,
    strategies:      list,
    iterations:      int,
    target_software: str,
    tx_id:           int,
    rx_id:           int,
    model:           str,
) -> list:
    """
    Generate fuzz cases via the LLM, with comprehensive fallback.

    SESSION FIX (Problem 1): The prompt now embeds one concrete JSON
    example element for every requested service so small models like
    deepseek-coder have an immediate copy-paste template.  This
    dramatically reduces the rate of service_id=None outputs.

    SESSION FIX (Problem 1): _coerce_service_id() is called on every
    parsed element so we recover service IDs even when the model places
    them in unexpected fields or formats.
    """
    svc_str        = ", ".join(
        f"0x{s:02X} ({UDS_SERVICES.get(s,'?')}, decimal={s})" for s in service_ids
    )
    # FIX: removed the 18-service valid_sids_str — it wasted ~80 prompt tokens
    # and caused the model to write exhaustive lists instead of valid JSON.
    # Now scope the prompt to only the services being fuzzed in this session.
    strat_str      = ", ".join(strategies)

    # One example per service — use exactly the services requested, not all 18.
    # FIX: reduced to 2 examples max (was 4).  Every extra example object
    # the model sees increases the chance it tries to reproduce the array
    # format and mis-places a comma.  Two examples with different services
    # are sufficient to establish the pattern.
    examples_json_lines = []
    for s in service_ids[:2]:
        min_len = SERVICE_MIN_LENGTHS.get(s, 2)
        example_payload = [s] + [0x01] * (min_len - 1)
        examples_json_lines.append(
            json.dumps({
                "id":               1,
                "strategy":         "boundary_values",
                "service_id":       s,
                "description":      f"Probe 0x{s:02X} with boundary values",
                "payload":          example_payload,
                "expected_finding": "Boundary violation or unhandled input",
            })
        )
    examples_block = "\n".join(examples_json_lines)

    system = (
        "You are an automotive cybersecurity expert specialising in UDS fuzzing. "
        "Output ONLY a valid JSON array. No markdown, no code fences, no extra text."
    )

    BATCH_SIZE  = 2
    MAX_RETRIES = 3
    cases: list  = []
    next_id: int = 1
    used_payload_hexes: set = set()

    n_batches = (iterations + BATCH_SIZE - 1) // BATCH_SIZE
    logging.info(
        f"[LLM] Requesting {iterations} cases in {n_batches} batches of {BATCH_SIZE} "
        f"model={model} ..."
    )

    # FIX: build_prompt is now a local function so we can vary n_cases per attempt.
    # The prompt no longer includes the 18-service valid_sids_str list (was ~80
    # wasted tokens that displaced model attention from the JSON structure).
    # Minimum-length rules use plain decimal (34, 46, 39, 49) because deepseek-coder
    # handles decimal more reliably than 0x22→3B notation.
    def _build_prompt(n_cases: int, id_from: int) -> str:
        sids_decimal = ", ".join(str(s) for s in service_ids)
        return (
            f"Output a JSON array with exactly {n_cases} element(s).\n"
            f"Each element tests a UDS service on {target_software}.\n\n"
            f"service_id must be one of: {sids_decimal}\n"
            f"strategy must be one of: {strat_str}\n\n"
            "Rules (violations will be auto-fixed or dropped):\n"
            "  payload[0] == service_id\n"
            "  service_id 34 → payload length >= 3\n"
            "  service_id 46 → payload length >= 4\n"
            "  service_id 39 → payload length >= 2\n"
            "  service_id 49 → payload length >= 4\n"
            "  all payload values 0-255\n"
            f"  id starts at {id_from}\n\n"
            "Keys required: id, strategy, service_id, description, payload, expected_finding\n\n"
            f"EXAMPLE:\n{examples_block}\n\n"
            f"Now output {n_cases} element(s):"
        )

    for batch_num in range(1, n_batches + 1):
        need     = min(BATCH_SIZE, iterations - len(cases))
        if need <= 0:
            break
        id_start = next_id
        id_end   = id_start + need - 1

        success = False
        for attempt in range(1, MAX_RETRIES + 1):
            # FIX: last attempt drops to 1 case to avoid "missing comma" errors
            # that consistently appear when the model writes a second array element.
            effective_need = 1 if (attempt == MAX_RETRIES and need > 1) else need
            prompt = _build_prompt(effective_need, id_start)

            logging.info(
                f"[LLM] Batch {batch_num}/{n_batches} ids={id_start}-{id_end} "
                f"attempt {attempt}/{MAX_RETRIES}"
                + (" [single-case mode]" if effective_need < need else "")
            )
            raw = ""
            try:
                raw       = client.chat(model=model, prompt=prompt,
                                        system=system, temperature=0.15)
                cleaned   = extract_json(raw)
                raw_cases = json.loads(cleaned)
                if not isinstance(raw_cases, list):
                    raw_cases = [raw_cases]
            except (json.JSONDecodeError, ValueError) as e:
                logging.warning(
                    f"[LLM] Batch {batch_num} parse error attempt {attempt}: {e}"
                )
                if raw:
                    logging.debug(f"[LLM] Raw first 300: {raw[:300]}")
                continue
            except Exception as e:
                logging.warning(f"[LLM] Batch {batch_num} error attempt {attempt}: {e}")
                continue

            batch_cases = []
            for tc in raw_cases:
                if not isinstance(tc, dict):
                    continue

                sid = _coerce_service_id(tc.get("service_id"), service_ids)
                if sid is None:
                    logging.warning(
                        f"[LLM] Cannot recover service_id from "
                        f"{tc.get('service_id')!r} — dropped"
                    )
                    continue

                if not _validate_service_id(sid):
                    logging.warning(
                        f"[LLM] service_id=0x{sid:02X} not in UDS_SERVICES — dropped"
                    )
                    continue

                raw_payload = tc.get("payload", [])
                if not isinstance(raw_payload, (list, tuple)):
                    raw_payload = []
                try:
                    payload = [int(b) for b in raw_payload]
                except (TypeError, ValueError):
                    payload = []

                payload = _repair_payload(sid, payload)
                if payload is None:
                    logging.warning(
                        f"[LLM] Unrecoverable payload sid=0x{sid:02X} — dropped"
                    )
                    continue

                # --- MODIFIED: apply mutation to LLM payloads for extra depth ---
                # LLM payloads are repaired to valid minimum — mutation adds fuzz
                strategy_str = str(tc.get("strategy", "smart_mutation"))
                mutated      = _mutate_payload(payload, strategy_str, sid)
                payload      = _repair_payload(sid, mutated)
                if payload is None:
                    continue

                # --- MODIFIED: dedup — skip exact duplicate payloads ---
                hex_key = " ".join(f"{b:02X}" for b in payload)
                if hex_key in used_payload_hexes:
                    logging.debug(f"[LLM] Duplicate payload skipped: {hex_key}")
                    continue
                used_payload_hexes.add(hex_key)

                global_id = next_id + len(batch_cases)
                try:
                    batch_cases.append(TestCase(
                        id               = global_id,
                        strategy         = strategy_str,
                        service_id       = sid,
                        service_name     = UDS_SERVICES[sid],
                        description      = str(tc.get("description", "")),
                        payload          = payload,
                        expected_finding = str(tc.get("expected_finding", "")),
                    ))
                except ValueError as e:
                    logging.warning(f"[LLM] TestCase error: {e}")

            if batch_cases:
                cases.extend(batch_cases)
                next_id += len(batch_cases)
                logging.info(
                    f"[LLM] Batch {batch_num} OK — {len(batch_cases)} valid "
                    f"(total: {len(cases)})"
                )
                success = True
                break
            else:
                logging.warning(
                    f"[LLM] Batch {batch_num} attempt {attempt}: 0 valid cases"
                )

        if not success:
            logging.warning(
                f"[LLM] Batch {batch_num} failed after {MAX_RETRIES} attempts"
            )

    logging.info(f"[LLM] Generated {len(cases)} LLM cases total.")

    # Guarantee exactly `iterations` cases — fill shortfall from fallback
    if len(cases) < iterations:
        needed = iterations - len(cases)
        logging.warning(
            f"[LLM] Only {len(cases)}/{iterations} from LLM — "
            f"generating {needed} fallback cases"
        )
        fallback = _fallback_generate(service_ids, strategies, needed,
                                      start_id=next_id)
        # carry dedup set forward so fallback never duplicates LLM payloads
        deduped_fallback = []
        for fc in fallback:
            if fc.payload_hex not in used_payload_hexes:
                used_payload_hexes.add(fc.payload_hex)
                deduped_fallback.append(fc)
        cases.extend(deduped_fallback)
        logging.info(f"[FALLBACK] Added {len(deduped_fallback)} unique programmatic cases")

    logging.info(f"[GEN] Final case count: {len(cases)}")
    return cases[:iterations]


# ─────────────────────────────────────────────────────────────
# LLM — result analyser
# ─────────────────────────────────────────────────────────────
def analyze_results(
    client:       OllamaClient,
    results:      list,
    session_meta: dict,
    model:        str,
) -> dict:
    """
    Ask the LLM for a structured security analysis.

    SESSION FIX (Problem 3): The previous prompt included up to 10
    interesting cases with full details, pushing total prompt length
    past the token budget of deepseek-coder (7B), which caused the
    model to begin generating in the middle of its JSON structure.
    The output started with a partial word — "Expecting ',' delimiter:
    line 1 column 4 (char 3)" confirmed that json.loads() consumed 3
    bytes of prose before hitting illegal syntax.

    Fixes applied:
      - Summary capped at 8 interesting cases, each truncated to 80 chars.
      - Each case uses a terse single-line format to stay under ~200 tokens.
      - JSON schema in the prompt is simplified to flat string/array fields
        (no nested objects) — small models produce valid flat JSON reliably.
      - Three attempts instead of two.
      - Each attempt uses the repaired extract_json() which includes
        _rescue_partial_json() to close truncated structures.
    """
    interesting = [r for r in results if r["interesting"]]
    crashes     = [r for r in results if r["status"] == "CRASH"]
    positive    = [r for r in results if r["response_type"] == "positive"]
    timeouts    = [r for r in results if r["status"] in ("TIMEOUT", "NO_RESPONSE")]

    # SESSION FIX: cap at 8 cases, each line ≤80 chars
    case_lines = []
    for r in interesting[:8]:
        line = (
            f"id={r['id']} {r['strategy']} {r.get('service_name','')} "
            f"payload={r['payload_hex']} status={r['status']} "
            f"resp={r['response_hex'] or 'none'}"
        )
        case_lines.append(line[:80])

    summary = "\n".join([
        f"Target: {session_meta['target_software']}",
        f"Total: {len(results)}  Crashes: {len(crashes)}  "
        f"Positive: {len(positive)}  Interesting: {len(interesting)}  "
        f"Silent: {len(timeouts)}",
    ] + (["Interesting cases:"] + case_lines if case_lines else []))

    # Flat prompt — no nested JSON schema, avoids generation budget issues
    prompt = (
        "Analyse these UDS fuzzing results and return a single JSON object.\n\n"
        f"{summary}\n\n"
        "Return this exact JSON structure (all values are strings or arrays of strings):\n"
        "{\n"
        '  "executive_summary": "2-3 sentence CISO summary",\n'
        '  "severity_rating": "CRITICAL|HIGH|MEDIUM|LOW|INFORMATIONAL",\n'
        '  "key_findings": ["finding 1", "finding 2"],\n'
        '  "attack_surface_analysis": "paragraph",\n'
        '  "can_bus_observations": "paragraph",\n'
        '  "most_dangerous_payloads": ["hex1", "hex2"],\n'
        '  "recommended_followup": ["action 1", "action 2"]\n'
        "}\n"
        "Output ONLY the JSON object above. No markdown. No extra text."
    )
    system = (
        "Output ONLY valid JSON. No markdown, no code fences, no preamble text. "
        "Start your response with { and end with }."
    )

    for attempt in range(1, 4):
        logging.info(f"[LLM] Analysing results (attempt {attempt}/3) ...")
        raw = ""
        try:
            # FIX: cap analysis LLM timeout at 60s — deepseek-coder timed out at
            # 180s twice in the last session.  If the model can't produce analysis
            # JSON in 60s it won't succeed in 180s either; go to fallback faster.
            # For models known to be slow (deepseek-coder 7B on CPU), skip LLM
            # analysis entirely on attempt 1 and jump straight to fallback.
            analysis_timeout = min(60.0, client.timeout)
            if "deepseek-coder:latest" in model and attempt == 1:
                logging.info(
                    "[LLM] deepseek-coder detected — skipping LLM analysis on "
                    "attempt 1 (known timeout issues); using scored fallback."
                )
                return _fallback_analysis(results, session_meta)

            import copy as _copy
            fast_client = _copy.copy(client)
            fast_client.timeout = analysis_timeout

            raw     = fast_client.chat(model=model, prompt=prompt,
                                       system=system, temperature=0.05)
            cleaned = extract_json(raw)
            result  = json.loads(cleaned)
            if not isinstance(result, dict):
                raise ValueError("Top-level result is not a JSON object")
            result.setdefault("executive_summary",       "Analysis completed.")
            result.setdefault("severity_rating",         "LOW")
            result.setdefault("key_findings",            [])
            result.setdefault("attack_surface_analysis", "")
            result.setdefault("can_bus_observations",    "")
            result.setdefault("most_dangerous_payloads", [])
            result.setdefault("recommended_followup",    [])
            for arr_key in ("key_findings", "most_dangerous_payloads",
                            "recommended_followup"):
                if not isinstance(result[arr_key], list):
                    result[arr_key] = [str(result[arr_key])]
            logging.info("[LLM] Analysis parsed successfully.")
            return result
        except (json.JSONDecodeError, ValueError) as e:
            logging.warning(f"[LLM] Analysis parse error attempt {attempt}: {e}")
            if raw:
                logging.debug(f"[LLM] Analysis raw (first 400): {raw[:400]}")
        except Exception as e:
            logging.warning(f"[LLM] Analysis error attempt {attempt}: {e}")

    logging.warning("[LLM] All analysis attempts failed — building fallback summary")
    return _fallback_analysis(results, session_meta)


def _fallback_analysis(results: list, session_meta: dict) -> dict:
    # --- MODIFIED: _fallback_analysis ---
    # Now uses _score_result() to:
    #   1. Rank most_dangerous_payloads by score (highest first).
    #   2. Derive severity_rating from the max score in the session, not just
    #      crashes/positives — this catches SecurityAccess NRC 0x35 cases
    #      (score=8, severity HIGH) even when no crash/positive occurred.
    interesting = [r for r in results if r["interesting"]]
    crashes     = [r for r in results if r["status"] == "CRASH"]
    positive    = [r for r in results if r["response_type"] == "positive"]

    # Score every result and sort descending for ranking
    scored = sorted(results, key=lambda r: _score_result(r), reverse=True)
    max_score = _score_result(scored[0]) if scored else 0

    # Severity derived from the highest score observed
    if max_score == 10:
        severity = "CRITICAL"
    elif max_score >= 8:
        severity = "HIGH"
    elif max_score >= 5:
        severity = "MEDIUM"
    elif max_score >= 2:
        severity = "LOW"
    else:
        severity = "INFORMATIONAL"

    # Most dangerous: top 5 by score, only those above threshold
    dangerous = [
        f"{r['payload_hex']} [score={_score_result(r)}, {r['status']}]"
        for r in scored[:5]
        if _score_result(r) >= 4
    ]

    findings = [
        (
            f"[score={_score_result(r)}] Case {r['id']} ({r['strategy']} on "
            f"{r.get('service_name','')}): payload={r['payload_hex']} "
            f"status={r['status']} — {r.get('finding_notes','')}"
        )
        for r in sorted(interesting, key=lambda x: _score_result(x), reverse=True)[:10]
    ] or ["No significant findings in this session."]

    no_resp_count = sum(1 for r in results if r["status"] in ("NO_RESPONSE", "TIMEOUT"))
    nrc31_count   = sum(1 for r in results if r.get("nrc_code") == "0x31")
    nrc35_count   = sum(1 for r in results
                        if r.get("nrc_code") in ("0x35", "0x36", "0x33"))

    return {
        "executive_summary": (
            f"Automated analysis (score-based): {len(results)} cases executed against "
            f"{session_meta.get('target_software','unknown')}. "
            f"{len(crashes)} crash(es), {len(positive)} positive response(s), "
            f"{len(interesting)} interesting case(s). Max severity score: {max_score}/10."
        ),
        "severity_rating": severity,
        "key_findings":    findings,
        "attack_surface_analysis": (
            f"Target {session_meta.get('target_software','unknown')} exposed "
            f"{len(set(r.get('service_name','') for r in results))} UDS service(s) "
            f"over vcan0 (TX=0x{session_meta.get('tx_id',0):03X}, "
            f"RX=0x{session_meta.get('rx_id',0):03X}). "
            f"{nrc31_count} request(s) returned NRC 0x31 (requestOutOfRange). "
            f"{nrc35_count} request(s) triggered security NRCs (0x33/0x35/0x36), "
            "indicating active SecurityAccess enforcement."
        ),
        "can_bus_observations": (
            f"CAN bus remained stable throughout the session. "
            f"{no_resp_count} frame(s) received no ISO-TP response within the "
            "configured timeout window — these may indicate unimplemented services, "
            "session-state guards, or intermittent ECU processing delays."
        ),
        "most_dangerous_payloads": dangerous,
        "recommended_followup": [
            "Re-run NO_RESPONSE/TIMEOUT cases with --isotp-retries 2 --timeout 4.0 "
            "to distinguish genuine server silence from dropped frames",
            "Follow up NRC 0x35 SecurityAccess cases: send step-1 (0x27 0x01) "
            "first, capture seed, compute correct key, send step-2",
            "Test WriteDataByIdentifier (0x2E) after opening programmingSession "
            "(0x10 0x02) — most write DIDs require extended session",
            "Enumerate RoutineControl IDs from 0xFF00 downward; OEM routines "
            "are commonly in the 0xE000-0xFF00 range",
            "Verify NRC 0x31 cases with known-implemented DIDs "
            "(VIN=0xF190, serial=0xF18C) to confirm service boundaries",
        ],
    }


# ─────────────────────────────────────────────────────────────
# UDS response parser
# ─────────────────────────────────────────────────────────────
def parse_response(resp: bytes, sent_sid: int) -> dict:
    if not resp:
        return {"type": "no_response", "nrc_code": None,
                "nrc_description": None, "notes": ""}

    if resp[0] == (sent_sid + 0x40) & 0xFF:
        return {"type": "positive", "nrc_code": None,
                "nrc_description": None,
                "notes": f"Positive response to SID 0x{sent_sid:02X}"}

    if resp[0] == 0x7F:
        if len(resp) >= 3:
            nrc  = resp[2]
            desc = NRC_CODES.get(nrc, f"Unknown_0x{nrc:02X}")
            return {"type": "negative", "nrc_code": nrc,
                    "nrc_description": desc,
                    "notes": f"NRC 0x{nrc:02X} ({desc})"}
        return {"type": "truncated", "nrc_code": None,
                "nrc_description": None,
                "notes": f"Truncated NRC frame: {resp.hex(' ')} ({len(resp)} byte(s))"}

    return {"type": "unknown_interesting", "nrc_code": None,
            "nrc_description": None,
            "notes": (
                f"Unexpected first byte 0x{resp[0]:02X} "
                f"(expected 0x{(sent_sid+0x40)&0xFF:02X} or 0x7F). "
                f"Full response: {resp.hex(' ')}"
            )}


def is_interesting(resp_info: dict, status: str) -> tuple:
    rtype = resp_info.get("type", "")
    notes = resp_info.get("notes", "")

    if status == "CRASH":
        return True, "Bus or server crashed unexpectedly."

    if status in ("TIMEOUT", "NO_RESPONSE"):
        return True, (
            "Server silent within ISO-TP window — possible resource exhaustion, "
            "state-machine hang, or silent discard of potentially dangerous frame."
        )

    if rtype == "positive":
        return True, notes or "Fuzz payload accepted (positive response)."

    nrc = resp_info.get("nrc_code")
    if nrc in (0x33, 0x35, 0x36):
        return True, (
            f"Security NRC 0x{nrc:02X} ({resp_info.get('nrc_description','')}) — "
            "security boundary reached."
        )

    if rtype in ("unknown_interesting", "truncated"):
        return True, notes or "Non-standard server response."

    return False, ""


def _is_expected_no_response(tc_service_id: int, payload: list) -> bool:
    """
    FIX: return True for payload combinations where NO_RESPONSE is the
    correct ECU behaviour per ISO 14229 — not a fuzzing finding.

    Known expected-silent cases:
      - TesterPresent (0x3E) with suppressPositiveResponse bit set
        (subfunction byte bit 7 = 1, i.e. 0x80 or anything with bit7 set)
      - DiagnosticSessionControl (0x10) with suppressPositiveResponse
        (subfunction byte bit 7 = 1)
    These inflate the NO_RESPONSE count without providing security value.
    """
    if tc_service_id == 0x3E and len(payload) >= 2 and (payload[1] & 0x80):
        return True  # TesterPresent with suppress bit — silence is correct
    if tc_service_id == 0x10 and len(payload) >= 2 and (payload[1] & 0x80):
        return True  # DiagnosticSessionControl with suppress bit
    return False


# ─────────────────────────────────────────────────────────────
# Fuzzer engine
# ─────────────────────────────────────────────────────────────
class UDSFuzzer:
    def __init__(self, args):
        self.args   = args
        self.client = OllamaClient(
            base_url=args.ollama_host,
            timeout =args.llm_timeout,
            num_ctx =args.llm_ctx,
        )
        target_info = KNOWN_TARGETS.get(args.target, KNOWN_TARGETS["custom"])
        tx_id = int(args.tx_id, 16) if args.tx_id else target_info["tx_id"]
        rx_id = int(args.rx_id, 16) if args.rx_id else target_info["rx_id"]

        self.session = FuzzSession(
            session_id      = datetime.datetime.now().strftime("%Y%m%d_%H%M%S"),
            kali_host       = args.host,
            socketcand_port = args.port,
            vcan_channel    = args.channel,
            target_software = args.target,
            tx_id           = tx_id,
            rx_id           = rx_id,
            services_tested = args.services,
            strategies      = args.strategies,
            iterations      = args.iterations,
            start_time      = datetime.datetime.now().isoformat(),
            llm_model       = args.model,
        )
        # SESSION FIX (Problem 2): pass isotp_retries to transport
        self.transport = VCANTransport(
            host=args.host, port=args.port, channel=args.channel,
            tx_id=tx_id, rx_id=rx_id, timeout=args.timeout,
            isotp_retries=getattr(args, "isotp_retries", 1),
        )
        self._stop = threading.Event()

    def run(self) -> FuzzSession:
        s = self.session
        logging.info("=" * 64)
        logging.info("  UDS LLM FUZZER  —  Virtual CAN Edition")
        logging.info("=" * 64)
        logging.info(f"  Kali host     : {s.kali_host}:{s.socketcand_port}")
        logging.info(f"  vCAN channel  : {s.vcan_channel}")
        logging.info(f"  CAN TX / RX   : 0x{s.tx_id:03X}  /  0x{s.rx_id:03X}")
        logging.info(f"  Target SW     : {s.target_software}")
        logging.info(f"  Services      : {s.services_tested}")
        logging.info(f"  Strategies    : {s.strategies}")
        logging.info(f"  Iterations    : {s.iterations}")
        logging.info(f"  LLM Model     : {s.llm_model}")
        logging.info(f"  ISO-TP retries: {getattr(self.args,'isotp_retries',1)}")
        logging.info(f"  State setup   : {'disabled' if getattr(self.args,'no_state_setup',False) else 'enabled (0x10 0x03 + 0x27 0x01)'}")
        logging.info("=" * 64)

        service_ids = []
        for sv in self.args.services:
            try:
                sid = int(sv, 16)
                if _validate_service_id(sid):
                    service_ids.append(sid)
                else:
                    logging.warning(
                        f"[WARN] 0x{sid:02X} is not a known UDS service — skipping"
                    )
            except ValueError:
                logging.warning(f"[WARN] Invalid service token: {sv!r} — skipping")

        if not service_ids:
            logging.error("[ERROR] No valid UDS service IDs. Aborting.")
            sys.exit(1)

        test_cases = generate_test_cases(
            self.client, service_ids, self.args.strategies,
            self.args.iterations, s.target_software,
            s.tx_id, s.rx_id, self.args.model,
        )

        if not test_cases:
            logging.error("[ERROR] Zero test cases — cannot proceed.")
            sys.exit(1)

        try:
            self.transport.connect()
        except Exception as e:
            logging.error(f"[VCAN] Connection failed: {e}")
            logging.error(
                "[VCAN] Ensure socketcand is running: "
                "sudo socketcand -i vcan0 -l 0.0.0.0 -p 29536"
            )
            sys.exit(1)

        # --- MODIFIED: stateful pre-fuzzing setup ---
        # Enter extendedDiagnosticSession then request a SecurityAccess seed
        # before running fuzz cases.  This ensures the ECU is in the correct
        # session state so that services like 0x2E (WriteDataByIdentifier) and
        # 0x31 (RoutineControl) don't silently drop requests due to session guards.
        # Skipped if --no-state-setup is passed.
        if not getattr(self.args, "no_state_setup", False):
            self._setup_session_state()

        total = len(test_cases)
        for idx, tc in enumerate(test_cases):
            if self._stop.is_set():
                logging.info("[ABORT] Stopped by user.")
                break

            pct = int((idx / total) * 100) if total else 0
            logging.info(
                f"[{idx+1:03d}/{total}] [{pct:3d}%] "
                f"{tc.strategy:<22} SID=0x{tc.service_id:02X}  {tc.payload_hex}"
            )

            t0          = time.monotonic()
            frames_sent = frames_recv = 0
            net_status  = "OK"

            try:
                resp_bytes, frames_sent, frames_recv = self.transport.send_uds(tc.payload)

            except ValueError as e:
                logging.warning(f"[CASE {tc.id}] Skipped — invalid payload: {e}")
                resp_bytes  = b""
                net_status  = "SKIPPED"

            except TimeoutError:
                resp_bytes          = b""
                frames_sent, frames_recv = 1, 0
                net_status          = "TIMEOUT"

            except (ConnectionResetError, BrokenPipeError, OSError) as e:
                logging.warning(f"[VCAN] Connection error: {e}. Reconnecting...")
                resp_bytes          = b""
                frames_sent, frames_recv = 1, 0
                net_status          = "CRASH"
                try:
                    self.transport.close()
                    self.transport.connect()
                except Exception:
                    pass

            except Exception as e:
                logging.error(f"[VCAN] Unexpected error: {e}")
                resp_bytes          = b""
                frames_sent, frames_recv = 1, 0
                net_status          = "ERROR"

            duration_ms = round((time.monotonic() - t0) * 1000, 2)
            resp_info   = parse_response(resp_bytes, tc.service_id)
            resp_hex    = " ".join(f"{b:02X}" for b in resp_bytes)

            if   net_status == "SKIPPED":          status = "SKIPPED"
            elif net_status == "CRASH":            status = "CRASH"
            elif net_status == "TIMEOUT":          status = "TIMEOUT"
            elif net_status == "ERROR":            status = "ERROR"
            elif not resp_bytes:                   status = "NO_RESPONSE"
            elif resp_info["type"] == "positive":  status = "PASS"
            else:                                  status = "FAIL"

            interesting, finding_notes = is_interesting(resp_info, status)

            # FIX: suppress known-expected-silent responses from being flagged
            # as interesting — they inflate the count with protocol-compliant
            # ECU behaviour (e.g. TesterPresent 0x3E 0x80 suppresses response).
            if interesting and status in ("NO_RESPONSE", "TIMEOUT"):
                if _is_expected_no_response(tc.service_id, tc.payload):
                    interesting  = False
                    finding_notes = "Expected NO_RESPONSE (suppressPositiveResponse bit set)"

            self.session.results.append(TestResult(
                test_case       = tc,
                status          = status,
                response_bytes  = list(resp_bytes),
                response_hex    = resp_hex,
                response_type   = resp_info["type"],
                nrc_code        = resp_info.get("nrc_code"),
                nrc_description = resp_info.get("nrc_description"),
                duration_ms     = duration_ms,
                interesting     = interesting,
                finding_notes   = finding_notes or resp_info.get("notes", ""),
                can_frames_sent = frames_sent,
                can_frames_recv = frames_recv,
            ))

            flag = " ★ INTERESTING" if interesting else "              "
            logging.info(
                f"        → {status:<12}{flag}  "
                f"resp=[{resp_hex or 'none'}]  "
                f"frames={frames_sent}↑{frames_recv}↓  "
                f"({duration_ms:.1f}ms)"
            )

            time.sleep(self.args.delay)

        self.session.end_time = datetime.datetime.now().isoformat()
        self.transport.close()

        n_interesting = sum(1 for r in self.session.results if r.interesting)
        n_crashes     = sum(1 for r in self.session.results if r.status == "CRASH")
        logging.info(
            f"\n[DONE] {len(self.session.results)} cases executed  |  "
            f"Interesting: {n_interesting}  |  Crashes: {n_crashes}"
        )
        return self.session

    # --- NEW METHOD: _setup_session_state ---
    # Sends two warm-up frames before fuzzing begins:
    #   1. DiagnosticSessionControl → extendedDiagnosticSession (0x10 0x03)
    #      This opens the session state required by most write/routine services.
    #   2. SecurityAccess step-1 seed request (0x27 0x01)
    #      Captures the seed so subsequent 0x27 0x02 fuzz payloads arrive after
    #      a valid step-1, giving the ECU's state machine what it expects.
    # Both frames are fire-and-observe; failures are logged but non-fatal.
    def _setup_session_state(self) -> None:
        # FIX: try extendedDiagnostic (0x03) first, fall back to programming (0x02).
        # Some ECU implementations require 0x02 before SecurityAccess is available.
        for session_sf in (0x03, 0x02):
            label = "extended" if session_sf == 0x03 else "programming"
            logging.info(f"[STATE] Entering {label}DiagnosticSession (0x10 0x{session_sf:02X}) ...")
            try:
                resp, _, _ = self.transport.send_uds([0x10, session_sf])
                if resp and resp[0] == 0x50:
                    logging.info(f"[STATE] {label}DiagnosticSession opened (0x50 positive).")
                    break
                elif resp and resp[0] == 0x7F:
                    nrc = resp[2] if len(resp) >= 3 else 0x00
                    logging.warning(
                        f"[STATE] 0x10 0x{session_sf:02X} rejected — "
                        f"NRC 0x{nrc:02X} ({NRC_CODES.get(nrc, 'unknown')}). "
                        f"{'Trying programming session...' if session_sf == 0x03 else 'Continuing in default session.'}"
                    )
                    if session_sf == 0x03:
                        time.sleep(0.05)
                        continue
                else:
                    logging.info(f"[STATE] No response to 0x10 0x{session_sf:02X} — proceeding.")
                    break
            except Exception as e:
                logging.warning(f"[STATE] Session setup failed: {e} — continuing.")
                break

        time.sleep(0.1)

        # FIX: try SA subfunction 0x01 (level 1) first.
        # NRC 0x35 on step-1 means the ECU rejected the seed request — try
        # subfunction 0x03 (level 3) as an alternative access level.
        # On udsim the correct subfunction for seed is 0x01; if the server
        # returns 0x35 it likely means a prior failed attempt locked the counter.
        for sa_sf in (0x01, 0x03):
            logging.info(f"[STATE] Requesting SecurityAccess seed (0x27 0x{sa_sf:02X}) ...")
            try:
                resp, _, _ = self.transport.send_uds([0x27, sa_sf])
                if resp and resp[0] == 0x67:
                    seed_hex = " ".join(f"{b:02X}" for b in resp[2:])
                    logging.info(f"[STATE] SecurityAccess seed received: {seed_hex}")
                    break
                elif resp and resp[0] == 0x7F:
                    nrc = resp[2] if len(resp) >= 3 else 0x00
                    logging.info(
                        f"[STATE] SecurityAccess 0x27 0x{sa_sf:02X} NRC 0x{nrc:02X} "
                        f"({NRC_CODES.get(nrc,'unknown')}). "
                        f"{'Trying subfunction 0x03...' if sa_sf == 0x01 else 'SA seed unavailable.'}"
                    )
                    if sa_sf == 0x01:
                        time.sleep(0.05)
                        continue
                else:
                    logging.info(f"[STATE] No SecurityAccess seed response to 0x27 0x{sa_sf:02X}.")
                    break
            except Exception as e:
                logging.warning(f"[STATE] SecurityAccess seed request failed: {e}")
                break

        time.sleep(0.05)


# ─────────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────────
def parse_args():
    p = argparse.ArgumentParser(
        description="UDS LLM Fuzzer — Virtual CAN edition",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    p.add_argument("--host",           required=True,
                   help="Kali Linux IP running socketcand")
    p.add_argument("--port",           type=int, default=29536,
                   help="socketcand TCP port")
    p.add_argument("--channel",        default="vcan0",
                   help="vCAN interface on Kali")
    p.add_argument("--target",         choices=list(KNOWN_TARGETS.keys()), default="custom",
                   help="Target UDS software (sets default CAN IDs)")
    p.add_argument("--tx-id",          default=None,
                   help="Override CAN TX ID hex (e.g. 0x7E0)")
    p.add_argument("--rx-id",          default=None,
                   help="Override CAN RX ID hex (e.g. 0x7E8)")
    p.add_argument("--services",       nargs="+", default=["0x22", "0x27", "0x2E", "0x31"],
                   help="UDS service IDs to fuzz (hex)")
    p.add_argument("--strategies",     nargs="+", default=FUZZ_STRATEGIES,
                   choices=FUZZ_STRATEGIES)
    p.add_argument("--iterations",     type=int, default=30)
    p.add_argument("--timeout",        type=float, default=2.0,
                   help="ISO-TP receive timeout per attempt (seconds)")
    p.add_argument("--isotp-retries",  type=int, default=1,
                   help="Re-send and re-wait N extra times before declaring NO_RESPONSE.")
    p.add_argument("--delay",          type=float, default=0.05,
                   help="Delay between test cases (seconds)")
    # --- MODIFIED: new --no-state-setup flag ---
    # By default the fuzzer opens extendedDiagnosticSession (0x10 0x03) and
    # requests a SecurityAccess seed (0x27 0x01) before running fuzz cases.
    # Pass this flag to skip that preamble (e.g. for stateless servers or
    # when you want to fuzz the session negotiation itself).
    p.add_argument("--no-state-setup", action="store_true",
                   help="Skip pre-fuzzing session/SecurityAccess setup frames")
    p.add_argument("--model",          default="llama3.1",
                   help="Ollama model name")
    p.add_argument("--ollama-host",    default="http://localhost:11434")
    p.add_argument("--llm-timeout",    type=float, default=180.0)
    p.add_argument("--llm-ctx",        type=int, default=8192)
    p.add_argument("--list-models",    action="store_true",
                   help="List Ollama models and exit")
    p.add_argument("--output-dir",     default="./fuzz_results")
    p.add_argument("--no-report",      action="store_true",
                   help="Skip Word report generation")
    p.add_argument("--dry-run",        action="store_true",
                   help="Generate cases only — no CAN connection")
    return p.parse_args()


def _results_to_dicts(results: list) -> list:
    return [{
        "id":               r.test_case.id,
        "strategy":         r.test_case.strategy,
        "service_id":       f"0x{r.test_case.service_id:02X}",
        "service_name":     r.test_case.service_name,
        "description":      r.test_case.description,
        "payload_hex":      r.test_case.payload_hex,
        "expected_finding": r.test_case.expected_finding,
        "status":           r.status,
        "response_hex":     r.response_hex,
        "response_type":    r.response_type,
        "nrc_code":         f"0x{r.nrc_code:02X}" if r.nrc_code else None,
        "nrc_description":  r.nrc_description,
        "duration_ms":      r.duration_ms,
        "interesting":      r.interesting,
        "finding_notes":    r.finding_notes,
        "can_frames_sent":  r.can_frames_sent,
        "can_frames_recv":  r.can_frames_recv,
        "timestamp":        r.timestamp,
    } for r in results]


def main():
    args    = parse_args()
    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")

    logging.basicConfig(
        level    = logging.INFO,
        format   = "%(asctime)s  %(message)s",
        datefmt  = "%H:%M:%S",
        handlers = [
            logging.StreamHandler(sys.stdout),
            logging.FileHandler(out_dir / f"fuzz_{ts}.log", encoding="utf-8"),
        ],
    )

    probe = OllamaClient(base_url=args.ollama_host, timeout=10.0)
    if not probe.ping():
        print(f"[ERROR] Cannot reach Ollama at {args.ollama_host}")
        print("  → Run: ollama serve")
        sys.exit(1)

    if args.list_models:
        available = probe.list_models()
        print(f"\nOllama models at {args.ollama_host}:")
        for m in (available or ["(none — run: ollama pull llama3.1)"]):
            print(f"  {m:<30} {OLLAMA_MODELS_HINT.get(m.split(':')[0], '')}")
        sys.exit(0)

    available = probe.list_models()
    if available and args.model not in available:
        matches = [m for m in available if m.startswith(args.model)]
        if matches:
            args.model = matches[0]
            logging.info(f"[OLLAMA] Resolved model: {args.model}")
        else:
            logging.warning(
                f"[WARN] Model '{args.model}' not in Ollama. "
                f"Available: {available}. Pull with: ollama pull {args.model}"
            )

    fuzzer = UDSFuzzer(args)

    if args.dry_run:
        logging.info("[DRY RUN] Generating cases only — no CAN connection.")
        sids = []
        for sv in args.services:
            try:
                sid = int(sv, 16)
                if _validate_service_id(sid):
                    sids.append(sid)
            except ValueError:
                pass
        cases = generate_test_cases(
            fuzzer.client, sids, args.strategies, args.iterations,
            args.target, fuzzer.session.tx_id, fuzzer.session.rx_id, args.model,
        )
        out = out_dir / f"dry_run_cases_{ts}.json"
        with open(out, "w", encoding="utf-8") as f:
            json.dump([{
                "id":               c.id,
                "strategy":         c.strategy,
                "service_id":       f"0x{c.service_id:02X}",
                "service_name":     c.service_name,
                "description":      c.description,
                "payload_hex":      c.payload_hex,
                "expected_finding": c.expected_finding,
            } for c in cases], f, indent=2)
        logging.info(f"[DRY RUN] {len(cases)} cases → {out}")
        return

    session      = fuzzer.run()
    result_dicts = _results_to_dicts(session.results)
    session_meta = {
        "session_id":      session.session_id,
        "kali_host":       session.kali_host,
        "socketcand_port": session.socketcand_port,
        "vcan_channel":    session.vcan_channel,
        "target_software": session.target_software,
        "tx_id":           session.tx_id,
        "rx_id":           session.rx_id,
        "services_tested": session.services_tested,
        "strategies":      session.strategies,
        "iterations":      session.iterations,
        "start_time":      session.start_time,
        "end_time":        session.end_time,
        "llm_model":       session.llm_model,
    }

    results_path = out_dir / f"results_{session.session_id}.json"
    with open(results_path, "w", encoding="utf-8") as f:
        json.dump({"session": session_meta, "results": result_dicts}, f, indent=2)
    logging.info(f"[OUT] Results → {results_path}")

    if not args.no_report:
        analysis      = analyze_results(fuzzer.client, result_dicts, session_meta, args.model)
        analysis_path = out_dir / f"analysis_{session.session_id}.json"
        with open(analysis_path, "w", encoding="utf-8") as f:
            json.dump(analysis, f, indent=2)
        logging.info(f"[OUT] Analysis → {analysis_path}")

        try:
            from uds_report import generate_report
            report_path = generate_report(session, analysis, out_dir)
            logging.info(f"[REPORT] → {report_path}")
        except ImportError:
            logging.warning("[REPORT] uds_report.py not found — run separately.")

    logging.info("[DONE] Session complete.")


if __name__ == "__main__":
    main()

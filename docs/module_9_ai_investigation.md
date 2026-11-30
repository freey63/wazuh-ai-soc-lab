# Module 9: AI-Assisted Investigation Guide (Human-in-the-Loop)

## 1. What We Are Building & Why (SOC Analyst View)

AI in a real SOC is an **analyst co-pilot**, never an autonomous firewall killer. Auto-blocking an IP or isolating a domain controller based on a false positive can take down production services. Our [`ai_assistant/investigator.py`](../ai_assistant/investigator.py) enforces strict enterprise guardrails:
1. **Authorized Read-Only Queries:** Reads alerts from Wazuh Indexer (`WAZUH_INDEXER_*` in `.env`) or synthetic demo logs.
2. **Plain-English Alert Explanations:** Translates cryptic JSON alerts, MISP IOCs, and MITRE ATT&CK tags into clear English for Tier-1 analysts.
3. **Incident Summarization & Next Steps:** Groups related alerts across endpoints and recommends read-only investigation checks.
4. **Mandatory Human Approval Gate:** `auto_remediation_executed` is always `False`, and `enforce_human_approval_gate()` blocks any response workflow unless an analyst records an explicit `APPROVED` decision with their name and justification.

---

## 2. Supported AI Modes (Configured via `.env`)

- `LLM_PROVIDER=mock` *(Default)*: Deterministic offline SOC triage engine—zero API key or cost required.
- `LLM_PROVIDER=openai`: Uses `OPENAI_API_KEY` and `OPENAI_MODEL` from `.env`.
- `LLM_PROVIDER=gemini`: Uses `GEMINI_API_KEY` and `GEMINI_MODEL` from `.env`.

*(If `OPENAI_API_KEY` or `GEMINI_API_KEY` is still a placeholder, the investigator safely falls back to `mock` mode.)*

---

## 3. Verification & Expected Results

### A. Offline Unit & Safety Guardrail Tests
```bash
.venv/bin/pytest tests/test_module9_ai_unit.py -v
```

### B. Synthetic Demo Triage
```bash
.venv/bin/python tests/verify_ai_investigator.py --demo
```

### C. Live Wazuh + MISP AI Triage
```bash
.venv/bin/python tests/verify_ai_investigator.py
```

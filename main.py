import os
import json
from typing import List
from collections import Counter

from dotenv import load_dotenv
from openai import OpenAI
from fastapi import FastAPI
from pydantic import BaseModel

# ------------------------------------------------------
# 1. Load environment variables and create OpenAI client
# ------------------------------------------------------
load_dotenv()

api_key = os.getenv("OPENAI_API_KEY")
if not api_key:
    raise RuntimeError("OPENAI_API_KEY is not set. Check your .env file.")

client = OpenAI(api_key=api_key)

# ------------------------------------------------------
# 2. FastAPI app setup
# ------------------------------------------------------
app = FastAPI(title="AI SecOps Co-Pilot API")


@app.get("/")
def home():
    """Health-check endpoint."""
    return {"message": "AI SecOps Co-Pilot API is running"}


# ------------------------------------------------------
# 3. Data models (Pydantic)
# ------------------------------------------------------
class LogEntry(BaseModel):
    """Single log line to be analyzed."""
    source: str          # e.g. "firewall", "windows-eventlog"
    message: str         # raw log message
    level: str = "info"  # e.g. "info", "warning", "error"


class AnalysisResult(BaseModel):
    """Structured result from the analyzer."""
    suspicious: bool
    reasons: List[str]


# Store results so we can build metrics later
ANALYZED_LOGS: List[AnalysisResult] = []


# ------------------------------------------------------
# 4. Rule-based analyzer (no AI)
# ------------------------------------------------------
def simple_log_analyzer(log: LogEntry) -> AnalysisResult:
    reasons: List[str] = []

    message = log.message.lower()
    level = log.level.lower()

    if "failed login" in message or "failed logon" in message:
        reasons.append("Failed login detected")
    if "unauthorized" in message or "access denied" in message:
        reasons.append("Unauthorized access attempt")
    if "port scan" in message:
        reasons.append("Possible port scan activity")
    if "brute force" in message:
        reasons.append("Possible brute-force activity")
    if "error" in message and level in ("error", "warning"):
        reasons.append("Error-level log containing 'error'")

    suspicious = len(reasons) > 0
    return AnalysisResult(suspicious=suspicious, reasons=reasons)


# ------------------------------------------------------
# 5. AI-powered analyzer (OpenAI)
# ------------------------------------------------------
def ai_log_analyser(log: LogEntry) -> AnalysisResult:
    """
    Use an AI model (gpt-4o-mini) to analyse the log.
    The model must return JSON with:
      suspicious: bool
      reasons: list[str]
    """

    prompt = f"""
You are a senior SOC analyst. You will receive a single log entry with:
- source: {log.source}
- level: {log.level}
- message: {log.message}

Your job:
1. Decide if this log is suspicious (true/false).
2. If suspicious, explain WHY in short bullet-style reasons.
3. Consider things like failed logins, brute force, port scans, unauthorized access,
   malware, data exfiltration, lateral movement, etc.

Respond ONLY in valid JSON like this:
{{
  "suspicious": true,
  "reasons": [
    "short reason 1",
    "short reason 2"
  ]
}}
"""

    completion = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[
            {
                "role": "system",
                "content": (
                    "You are a SOC (Security Operations Center) analyst. "
                    "Be concise and return only JSON, no extra text."
                ),
            },
            {"role": "user", "content": prompt},
        ],
        temperature=0.0,
    )

    content = completion.choices[0].message.content.strip()
    data = json.loads(content)

    return AnalysisResult(
        suspicious=bool(data.get("suspicious", False)),
        reasons=list(data.get("reasons", [])),
    )


# ------------------------------------------------------
# 6. API endpoints
# ------------------------------------------------------

# 6.1 Rule-based single-log endpoint
@app.post("/logs/analyze", response_model=AnalysisResult)
def analyze_log(log: LogEntry):
    result = simple_log_analyzer(log)
    ANALYZED_LOGS.append(result)
    return result


# 6.2 AI single-log endpoint
@app.post("/logs/analyze/ai", response_model=AnalysisResult)
def analyze_log_ai(log: LogEntry):
    result = ai_log_analyser(log)
    ANALYZED_LOGS.append(result)
    return result


# 6.3 AI batch-log endpoint
@app.post("/logs/analyze/ai/batch", response_model=List[AnalysisResult])
def analyze_logs_ai_batch(logs: List[LogEntry]):
    """
    AI-powered batch log analyser.
    Accepts a list of logs and returns a list of AnalysisResult.
    """
    results = [ai_log_analyser(log) for log in logs]
    ANALYZED_LOGS.extend(results)
    return results


# 6.4 Simple metrics endpoint
@app.get("/metrics/summary")
def metrics_summary():
    total = len(ANALYZED_LOGS)
    suspicious = sum(1 for r in ANALYZED_LOGS if r.suspicious)

    return {
        "total_logs_analyzed": total,
        "suspicious_logs": suspicious,
        "suspicious_rate": suspicious / total if total else 0.0,
    }

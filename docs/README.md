# AI SecOps Co-Pilot

Small FastAPI service that analyzes security logs.

Endpoints:
- `POST /logs/analyze` - rule-based analyzer
- `POST /logs/analyze/ai` - AI (OpenAI GPT-4o-mini) analyzer
- `POST /logs/analyze/ai/batch` - batch AI analysis
- `GET /metrics/summary` - simple metrics on analyzed logs

Tech:
- Python, FastAPI, Pydantic
- OpenAI API

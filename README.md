# SENTINEL-X: Agentic AI-Driven Cyber Defence with Adaptive Zero Trust Enforcement

## Architecture
`Synthetic Datasets` → `FastAPI + Keycloak (Member 2)` → `LangGraph AI Agents (Member 1)` → `OPA Policy Engine (Member 2)` → `Streamlit Dashboard (Member 3)`

## Project Structure
- `dashboard/` — Streamlit SOC dashboard (`app.py`), anomaly detector (`detector.py`), AI analysis helper (`ai_agent.py`)
- `datasets/` — Synthetic CSV datasets and generator (`generate_data.py`)
- `tests/` — Automated Streamlit integration tests (`test_app.py`)
- `evaluate.py` — Performance and latency evaluation script

## Quick Start
1. **Generate Synthetic Data**
   ```bash
   python datasets/generate_data.py

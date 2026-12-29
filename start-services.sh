#!/usr/bin/env bash
set -euo pipefail

# Start FastAPI (API + MCP) in the background
uvicorn app.main:app --host 0.0.0.0 --port 8000 &

# Start Streamlit UI in the background
streamlit run streamlit_app.py \
    --server.port 8501 \
    --server.headless true \
    --server.baseUrlPath "" &

# Wait for both background processes to finish (container stays up)
wait
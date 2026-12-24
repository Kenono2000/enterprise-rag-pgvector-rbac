"""
main.py
-------
Root server entry point. Runs the consolidated FastAPI app.
"""

import uvicorn

if __name__ == "__main__":
    from app.main import LOGGING_CONFIG

    uvicorn.run(
        "app.main:app",
        host="0.0.0.0",  # noqa: S104 - required for container/Render binding
        port=8000,
        reload=True,
        log_config=LOGGING_CONFIG,
    )

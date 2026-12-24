"""
sdlc_harness_main.py (Alias)
----------------------------
Backward-compatibility alias forwarding to app.main:app.
"""


if __name__ == "__main__":
    import uvicorn

    from app.main import LOGGING_CONFIG

    uvicorn.run(
        "app.main:app",
        host="0.0.0.0",  # noqa: S104 - required for container/Render binding
        port=8000,
        reload=True,
        log_config=LOGGING_CONFIG,
    )

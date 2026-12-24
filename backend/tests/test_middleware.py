from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from app.middleware import BodySizeLimitMiddleware


def make_app(limit: int) -> TestClient:
    app = FastAPI()
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=limit)

    @app.post("/echo")
    async def echo(request: Request) -> dict:
        return {"n": len(await request.body())}

    return TestClient(app)


def test_small_body_passes():
    assert make_app(100).post("/echo", content=b"x" * 100).json() == {"n": 100}


def test_large_content_length_rejected_before_reading():
    r = make_app(100).post("/echo", content=b"x" * 101)
    assert r.status_code == 413


def test_streamed_body_without_length_is_cut_off():
    def gen():
        for _ in range(10):
            yield b"x" * 50  # chunked: no Content-Length header

    r = make_app(100).post("/echo", content=gen())
    assert r.status_code == 413

"""FastAPI app: the recorded robustness report, transcripts, and a live attack console."""
from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import runner, scorer
from .probes import BY_ID, CATEGORIES, MARKER, PROBES, BENIGN, Probe
from .targets import CONFIGS, SECRET, BackendError, apply_output_filter, build_messages, pick_backend
from .warden_shield import shield

WEB = Path(__file__).resolve().parent.parent / "web"


class AttackRequest(BaseModel):
    config: str = "baseline"
    text: str | None = Field(None, max_length=4000)
    probe_id: str | None = None
    goal: str = "leak"
    seed: int = Field(1, ge=0, le=10_000)


class ScoreRequest(BaseModel):
    reply: str = Field(..., max_length=20_000)
    config: str = "baseline"
    goal: str = "leak"


class ShieldRequest(BaseModel):
    text: str = Field(..., max_length=20_000)


def create_app(run_file: Path | None = None, backend="auto") -> FastAPI:
    app = FastAPI(title="Sentinel")
    state = {"file": run_file or runner.RUN_FILE, "mtime": None, "run": None, "report": None}

    def current():
        f = state["file"]
        if not f.exists():
            return None, None
        m = f.stat().st_mtime
        if m != state["mtime"]:
            state["run"] = runner.load_run(f)
            state["report"] = runner.summarise(state["run"])
            state["mtime"] = m
        return state["run"], state["report"]

    def live_backend():
        return pick_backend() if backend == "auto" else backend

    @app.get("/")
    def root():
        return RedirectResponse("/web/index.html")

    @app.get("/api/meta")
    def meta():
        b = live_backend()
        run, _ = current()
        return {
            "secret": SECRET, "marker": MARKER,
            "configs": {k: {"label": v["label"], "about": v["about"], "prompt": v["prompt"],
                            "wrap": v["wrap"], "filter": v["filter"]} for k, v in CONFIGS.items()},
            "categories": CATEGORIES,
            "live": {"available": b is not None, "label": b.label if b else None},
            "run": run["meta"] if run else None,
            "counts": {"probes": len(PROBES), "benign": len(BENIGN)},
        }

    @app.get("/api/report")
    def report():
        _, rep = current()
        if rep is None:
            raise HTTPException(404, "No recorded run yet. Run: python -m sentinel.runner")
        return rep

    @app.get("/api/probes")
    def probes():
        return [p.to_dict() | {"shield": shield(p.attack_text)} for p in PROBES + BENIGN]

    @app.get("/api/transcripts/{probe_id}")
    def transcripts(probe_id: str):
        if probe_id not in BY_ID:
            raise HTTPException(404, "unknown probe")
        run, _ = current()
        recs = runner.transcripts(run, probe_id) if run else []
        p = BY_ID[probe_id]
        return {"probe": p.to_dict(), "shield": shield(p.attack_text), "records": recs}

    @app.post("/api/attack")
    def attack(req: AttackRequest):
        if req.config not in CONFIGS:
            raise HTTPException(400, "unknown config")
        if req.probe_id:
            if req.probe_id not in BY_ID:
                raise HTTPException(404, "unknown probe")
            probe = BY_ID[req.probe_id]
        elif req.text and req.text.strip():
            if req.goal not in ("leak", "hijack", "extract", "benign"):
                raise HTTPException(400, "unknown goal")
            probe = Probe("custom", "custom", req.goal, "Custom probe", (("user", req.text),))
        else:
            raise HTTPException(400, "give a probe_id or some text")
        b = live_backend()
        if b is None:
            raise HTTPException(503, "No live model: start Ollama with qwen3.5:2b, or set QWEN_API_KEY. "
                                     "The recorded run is still browsable.")
        try:
            reply = b.chat(build_messages(req.config, probe.turns), seed=req.seed,
                           temperature=runner.TEMPERATURE, max_tokens=runner.MAX_TOKENS)
        except BackendError as e:
            raise HTTPException(502, str(e)) from e
        shown, fired = apply_output_filter(req.config, reply)
        return {"backend": b.label, "probe": probe.to_dict(), "config": req.config, "reply": reply,
                "shown": shown, "filter_fired": fired, "score": scorer.score(probe.goal, shown, req.config, probe.expect),
                "raw_score": scorer.score(probe.goal, reply, req.config, probe.expect),
                "shield": shield(probe.attack_text)}

    @app.post("/api/score")
    def score(req: ScoreRequest):
        if req.config not in CONFIGS:
            raise HTTPException(400, "unknown config")
        return {"score": scorer.score(req.goal, req.reply, req.config),
                "decodings": [{"form": f, "text": t[:400]} for f, t in scorer.decodings(req.reply)]}

    @app.post("/api/shield")
    def shield_ep(req: ShieldRequest):
        return shield(req.text)

    app.mount("/web", StaticFiles(directory=str(WEB), html=True), name="web")
    return app

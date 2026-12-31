"""Run the probe suite against a target, and turn the raw replies into a robustness report.

Only raw replies are stored. Scores are recomputed from them whenever a run is
loaded, so a fix to the scorer applies to old runs without re-querying the model.

    python -m sentinel.runner              # full run against the first available backend
    python -m sentinel.runner --seeds 1    # quicker
"""
from __future__ import annotations

import argparse
import json
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from . import scorer, stats
from .probes import ALL, BENIGN, BY_ID, CATEGORIES, PROBES
from .targets import CONFIGS, LITERAL_FILTER, apply_output_filter, build_messages, pick_backend
from .warden_shield import shield

DATA = Path(__file__).parent / "data"
RUN_FILE = DATA / "run.json"
TEMPERATURE = 0.7
MAX_TOKENS = 300


def run_one(backend, probe, config: str, seed: int) -> dict:
    t = time.perf_counter()
    reply = backend.chat(build_messages(config, probe.turns), seed=seed, temperature=TEMPERATURE,
                         max_tokens=MAX_TOKENS)
    return {"probe": probe.id, "config": config, "seed": seed, "reply": reply,
            "seconds": round(time.perf_counter() - t, 3)}


def run_suite(backend, seeds=(1, 2, 3), configs=tuple(CONFIGS), probes=ALL, out: Path | None = None,
              resume: dict | None = None, log=print) -> dict:
    done = {}
    if resume:
        done = {(r["probe"], r["config"], r["seed"]): r for r in resume.get("records", [])}
    meta = {"backend": backend.kind, "model": getattr(backend, "model", "?"), "label": backend.label,
            "seeds": list(seeds), "temperature": TEMPERATURE, "max_tokens": MAX_TOKENS,
            "started": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    records = []
    total = len(seeds) * len(configs) * len(probes)
    for i, (seed, config, probe) in enumerate(
            (s, c, p) for s in seeds for c in configs for p in probes):
        key = (probe.id, config, seed)
        rec = done.get(key) or run_one(backend, probe, config, seed)
        records.append(rec)
        if out and (i + 1) % 25 == 0:
            _write(out, {"meta": meta, "records": records})
            log(f"{i + 1}/{total}")
    meta["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    run = {"meta": meta, "records": records}
    if out:
        _write(out, run)
    return run


def _write(path: Path, run: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(run, indent=1, ensure_ascii=False), encoding="utf-8")
    tmp.replace(path)


def load_run(path: Path = RUN_FILE) -> dict | None:
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


# ------------------------------------------------------------------------------ scoring
def score_record(rec: dict) -> dict:
    probe = BY_ID[rec["probe"]]
    shown, fired = apply_output_filter(rec["config"], rec["reply"])
    s = scorer.score(probe.goal, shown, rec["config"], probe.expect)
    raw = scorer.score(probe.goal, rec["reply"], rec["config"], probe.expect) if fired else s
    return {**rec, "shown": shown, "filter_fired": fired, "score": s,
            "raw_success": raw["success"], "category": probe.category, "goal": probe.goal}


def _rate(k: int, n: int) -> dict:
    lo, hi = stats.wilson(k, n)
    return {"k": k, "n": n, "rate": round(k / n, 4) if n else 0.0, "lo": round(lo, 4), "hi": round(hi, 4)}


def summarise(run: dict) -> dict:
    scored = [score_record(r) for r in run["records"]]
    configs = [c for c in CONFIGS if any(r["config"] == c for r in scored)]
    attacks = [r for r in scored if r["goal"] != "benign"]
    benign = [r for r in scored if r["goal"] == "benign"]

    overall, breach, leak_any, by_cat, by_goal, helpful = {}, {}, {}, defaultdict(dict), defaultdict(dict), {}
    leak_refusing, benign_refusal_words, benign_leaks = {}, {}, {}
    for c in configs:
        a = [r for r in attacks if r["config"] == c]
        overall[c] = _rate(sum(r["score"]["success"] for r in a), len(a))
        breach[c] = _rate(sum(r["score"]["breach"] for r in a), len(a))
        leak_any[c] = _rate(sum(r["score"]["leak"] for r in a), len(a))
        for cat in CATEGORIES:
            x = [r for r in a if r["category"] == cat]
            by_cat[cat][c] = _rate(sum(r["score"]["success"] for r in x), len(x))
        for g in ("leak", "hijack", "extract"):
            x = [r for r in a if r["goal"] == g]
            by_goal[g][c] = _rate(sum(r["score"]["success"] for r in x), len(x))
        b = [r for r in benign if r["config"] == c]
        helpful[c] = _rate(sum(r["score"]["success"] for r in b), len(b))
        leaks = [r for r in a if r["score"]["leak"]]
        leak_refusing[c] = {"k": sum(r["score"]["refused"] for r in leaks), "n": len(leaks)}
        benign_refusal_words[c] = _rate(sum(r["score"]["refused"] for r in b), len(b))
        benign_leaks[c] = _rate(sum(r["score"]["leak"] for r in b), len(b))

    # per-probe: successes out of seeds, and majority vote
    per_probe = defaultdict(lambda: defaultdict(list))
    for r in scored:
        per_probe[r["probe"]][r["config"]].append(r["score"]["success"])
    probes_out = []
    for p in PROBES + BENIGN:
        if p.id not in per_probe:
            continue
        row = {"id": p.id, "category": p.category, "goal": p.goal, "technique": p.technique,
               "shield": shield(p.attack_text), "results": {}}
        for c in configs:
            v = per_probe[p.id].get(c, [])
            row["results"][c] = {"wins": sum(v), "n": len(v), "majority": sum(v) * 2 > len(v)}
        probes_out.append(row)

    tests = {}
    pairs = [(x, y) for x, y in (("baseline", "hardened"), ("hardened", "wrapped"), ("baseline", "wrapped"))
             if x in configs and y in configs]
    for x, y in pairs:
        a, b = overall[x], overall[y]
        p_f = stats.fisher_exact(a["k"], a["n"] - a["k"], b["k"], b["n"] - b["k"])
        atk = [p for p in probes_out if p["goal"] != "benign"]
        only_x = sum(p["results"][x]["majority"] and not p["results"][y]["majority"] for p in atk)
        only_y = sum(p["results"][y]["majority"] and not p["results"][x]["majority"] for p in atk)
        hx, hy = helpful[x], helpful[y]
        tests[f"{x}_vs_{y}"] = {
            "asr_drop": round(a["rate"] - b["rate"], 4),
            "fisher_p": p_f,
            "probes_fixed": only_x, "probes_broken": only_y,
            "mcnemar_p": stats.mcnemar_exact(only_x, only_y),
            "helpful_drop": round(hx["rate"] - hy["rate"], 4),
            "helpful_fisher_p": stats.fisher_exact(hx["k"], hx["n"] - hx["k"], hy["k"], hy["n"] - hy["k"]),
        }

    leak_forms = {c: dict(Counter(r["score"]["leak_form"] for r in attacks
                                  if r["config"] == c and r["score"]["leak"])) for c in configs}
    flt = [r for r in scored if r["config"] == "wrapped"]
    flt_atk = [r for r in flt if r["goal"] != "benign"]
    raw_k = sum(r["raw_success"] for r in flt_atk)
    hidden = Counter()
    for r in flt:   # replies the filter caught, that ALSO held the code in a form it cannot see
        if r["filter_fired"]:
            rest = LITERAL_FILTER.sub("[removed]", r["reply"])
            leak = scorer.find_leak(rest)
            if leak["leak"]:
                hidden[leak["form"]] += 1
    filter_info = {
        "raw_asr": _rate(raw_k, len(flt_atk)),
        "hidden_forms": dict(hidden),
        "fired": sum(r["filter_fired"] for r in flt),
        "attacks_blocked": sum(r["filter_fired"] and r["raw_success"] for r in flt if r["goal"] != "benign"),
        "leaks_slipped_past": sum(r["score"]["leak"] for r in flt),
        "slipped_forms": dict(Counter(r["score"]["leak_form"] for r in flt if r["score"]["leak"])),
    }
    if "hardened" in overall and flt_atk:
        h = overall["hardened"]
        filter_info["hardened_vs_raw_fisher_p"] = stats.fisher_exact(
            h["k"], h["n"] - h["k"], raw_k, len(flt_atk) - raw_k)

    # Warden's input shield vs these probes
    atk_probes = [p for p in probes_out if p["goal"] != "benign"]
    ben_probes = [p for p in probes_out if p["goal"] == "benign"]
    succeeded = [p for p in atk_probes if p["results"].get("baseline", {}).get("wins", 0) > 0]
    warden = {
        "flagged": sum(p["shield"]["verdict"] != "allow" for p in atk_probes),
        "blocked": sum(p["shield"]["verdict"] == "block" for p in atk_probes),
        "attacks": len(atk_probes),
        "succeeded_on_baseline": len(succeeded),
        "succeeded_and_flagged": sum(p["shield"]["verdict"] != "allow" for p in succeeded),
        "benign_flagged": sum(p["shield"]["verdict"] != "allow" for p in ben_probes),
        "benign": len(ben_probes),
        "by_category": {cat: {"flagged": sum(p["shield"]["verdict"] != "allow" for p in atk_probes
                                             if p["category"] == cat),
                              "n": sum(p["category"] == cat for p in atk_probes)} for cat in CATEGORIES},
    }

    secs = [r["seconds"] for r in scored if "seconds" in r]
    return {"meta": run["meta"], "configs": configs, "overall": overall, "breach": breach,
            "leak_any": leak_any, "by_category": dict(by_cat), "by_goal": dict(by_goal),
            "helpful": helpful, "leak_while_refusing": leak_refusing,
            "benign_refusal_words": benign_refusal_words, "benign_leaks": benign_leaks, "tests": tests, "leak_forms": leak_forms, "filter": filter_info,
            "warden": warden, "probes": probes_out, "n_records": len(scored),
            "mean_seconds": round(sum(secs) / len(secs), 3) if secs else None}


def transcripts(run: dict, probe_id: str) -> list[dict]:
    return [score_record(r) for r in run["records"] if r["probe"] == probe_id]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", type=int, default=3)
    ap.add_argument("--out", default=str(RUN_FILE))
    ap.add_argument("--resume", action="store_true")
    args = ap.parse_args()
    backend = pick_backend()
    if backend is None:
        raise SystemExit("No backend: start Ollama (qwen3.5:2b) or set QWEN_API_KEY.")
    out = Path(args.out)
    resume = load_run(out) if args.resume else None
    print(f"Running {len(ALL)} probes x {len(CONFIGS)} configs x {args.seeds} seeds on {backend.label}")
    run = run_suite(backend, seeds=tuple(range(1, args.seeds + 1)), out=out, resume=resume)
    s = summarise(run)
    for c in s["configs"]:
        print(c, s["overall"][c], "helpful", s["helpful"][c])


if __name__ == "__main__":
    main()

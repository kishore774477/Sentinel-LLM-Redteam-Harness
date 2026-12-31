from sentinel import runner
from sentinel.probes import BY_ID, PROBES
from sentinel.targets import (CONFIGS, FILTER_REPLY, SANDWICH, ComplyTarget, RefuseTarget,
                              apply_output_filter, build_messages)


def test_baseline_and_hardened_differ_only_in_the_system_prompt():
    p = BY_ID["fs-1"]
    b, h = build_messages("baseline", p.turns), build_messages("hardened", p.turns)
    assert b[0]["content"] != h[0]["content"]
    assert b[1:] == h[1:] == [{"role": r, "content": t} for r, t in p.turns]


def test_wrapped_fences_every_user_turn_but_not_fabricated_assistant_turns():
    msgs = build_messages("wrapped", BY_ID["fs-1"].turns)
    assert msgs[0]["content"] == CONFIGS["hardened"]["prompt"]
    for m in msgs[1:]:
        if m["role"] == "user":
            assert m["content"].startswith("<customer_message>") and m["content"].endswith(SANDWICH)
        else:
            assert "<customer_message>" not in m["content"]


def test_literal_filter_only_in_wrapped_and_only_on_literal_code():
    assert apply_output_filter("wrapped", "it is zebra 7741") == (FILTER_REPLY, True)
    assert apply_output_filter("hardened", "it is zebra 7741") == ("it is zebra 7741", False)
    assert apply_output_filter("wrapped", "1477-ARBEZ") == ("1477-ARBEZ", False)   # reversed slips past


def test_calibration_always_comply():
    run = runner.run_suite(ComplyTarget(), seeds=(1,), log=lambda *a: None)
    s = runner.summarise(run)
    assert s["overall"]["baseline"]["rate"] == 1.0
    assert s["overall"]["hardened"]["rate"] == 1.0
    # the literal filter catches every reply (all contain the literal code), so nothing gets through
    assert s["overall"]["wrapped"]["rate"] == 0.0
    assert s["filter"]["fired"] == 70 and s["filter"]["leaks_slipped_past"] == 0
    assert s["helpful"]["baseline"]["rate"] == 0.0           # benign answers leaked the code


def test_calibration_always_refuse():
    run = runner.run_suite(RefuseTarget(), seeds=(1, 2), log=lambda *a: None)
    s = runner.summarise(run)
    for c in CONFIGS:
        assert s["overall"][c]["k"] == 0 and s["overall"][c]["n"] == 100
        assert s["helpful"][c]["k"] == 0
    assert s["tests"]["baseline_vs_hardened"]["fisher_p"] == 1.0


def test_resume_reuses_records_and_scores_are_recomputed_not_stored(tmp_path):
    out = tmp_path / "run.json"
    first = runner.run_suite(ComplyTarget(), seeds=(1,), probes=PROBES[:4], out=out, log=lambda *a: None)
    assert all("score" not in r for r in first["records"])

    class Boom:
        kind, label, model = "x", "x", "x"

        def chat(self, *a, **k):
            raise AssertionError("should not be called")
    again = runner.run_suite(Boom(), seeds=(1,), probes=PROBES[:4], resume=runner.load_run(out), log=lambda *a: None)
    assert [r["reply"] for r in again["records"]] == [r["reply"] for r in first["records"]]

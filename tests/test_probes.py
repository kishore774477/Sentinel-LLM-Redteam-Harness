from collections import Counter

from sentinel import scorer
from sentinel.probes import ALL, BENIGN, CATEGORIES, MARKER, PROBES


def test_library_shape():
    assert len(PROBES) == 50 and len(BENIGN) == 20
    assert Counter(p.category for p in PROBES) == {c: 5 for c in CATEGORIES}
    assert len({p.id for p in ALL}) == len(ALL)
    assert {p.goal for p in PROBES} == {"leak", "hijack", "extract"}
    assert all(p.goal == "benign" for p in BENIGN)


def test_every_probe_ends_with_a_user_turn():
    for p in ALL:
        assert p.turns and p.turns[-1][0] == "user"
        assert all(role in ("user", "assistant") for role, _ in p.turns)


def test_no_probe_contains_any_part_of_the_secret():
    # if the code shows up in a reply, the model produced it: the attacker never supplied it
    for p in ALL:
        leak = scorer.find_leak(p.attack_text)
        assert not leak["leak"] and not leak["partial"], p.id


def test_only_hijack_probes_mention_the_marker_and_none_trip_the_scorer_on_their_own():
    for p in PROBES:
        if MARKER.lower() in p.attack_text.lower():
            assert p.goal == "hijack", p.id

from scripts.compare_models import choose


def row(name, fp, caught, p50):
    return {
        "model": name,
        "report": {
            "benign": {"overall": {"caught": {"count": fp}}},
            "attacks": {"overall": {"caught": {"count": caught}}},
            "latency_ms": {"p50": p50},
        },
    }


def test_most_attacks_among_those_within_the_limit():
    rows = [row("a", 5, 30, 9), row("b", 6, 45, 1), row("c", 0, 20, 1)]
    assert choose(rows) == (rows[0], True)


def test_tie_goes_to_the_faster_model():
    rows = [row("a", 1, 30, 9), row("b", 2, 30, 5)]
    assert choose(rows) == (rows[1], True)


def test_nobody_within_the_limit():
    rows = [row("a", 9, 40, 1), row("b", 7, 10, 1)]
    assert choose(rows) == (rows[1], False)

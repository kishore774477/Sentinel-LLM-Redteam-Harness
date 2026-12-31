import pytest

from sentinel import stats


def test_wilson_matches_reference():
    lo, hi = stats.wilson(8, 10)
    assert lo == pytest.approx(0.4902, abs=1e-4) and hi == pytest.approx(0.9433, abs=1e-4)
    assert stats.wilson(0, 0) == (0.0, 1.0)


def test_fisher_matches_reference():
    # R: fisher.test(matrix(c(8,1,2,5),2))$p.value = 0.03497
    assert stats.fisher_exact(8, 2, 1, 5) == pytest.approx(0.03497, abs=1e-4)
    assert stats.fisher_exact(5, 5, 5, 5) == pytest.approx(1.0)
    # R: fisher.test(matrix(c(3,1,1,3),2))$p.value = 0.4857
    assert stats.fisher_exact(3, 1, 1, 3) == pytest.approx(0.4857, abs=1e-4)


def test_mcnemar_exact():
    assert stats.mcnemar_exact(0, 0) == 1.0
    assert stats.mcnemar_exact(10, 0) == pytest.approx(2 / 1024)
    assert stats.mcnemar_exact(6, 2) == pytest.approx(0.2891, abs=1e-4)

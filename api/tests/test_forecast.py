import pytest

from app.services.forecast import backtest, holt_forecast, percent_change


def test_linear_series_is_extrapolated():
    history = [10 + 2 * i for i in range(20)]
    result = holt_forecast(history, horizon=4)
    values = [p.value for p in result.points]
    assert values == sorted(values)
    assert values[0] == pytest.approx(50, abs=1.0)
    assert result.sigma < 0.5
    assert result.backtest_mape_pct is not None and result.backtest_mape_pct < 3


def test_constant_series_stays_flat():
    result = holt_forecast([40.0] * 12, horizon=3)
    assert all(p.value == pytest.approx(40) for p in result.points)
    assert all(p.lower == p.upper == pytest.approx(40) for p in result.points)


def test_interval_widens_with_horizon():
    history = [100, 120, 95, 130, 110, 140, 118, 150, 125, 160]
    points = holt_forecast(history, horizon=4).points
    widths = [p.upper - p.lower for p in points]
    assert widths == sorted(widths) and widths[0] > 0
    assert all(p.lower <= p.value <= p.upper for p in points)


def test_counts_are_floored_at_zero():
    result = holt_forecast([20, 15, 10, 5, 2, 1], horizon=4)
    assert all(p.value >= 0 and p.lower >= 0 for p in result.points)


def test_too_short_history_is_rejected():
    with pytest.raises(ValueError):
        holt_forecast([1, 2, 3])
    assert backtest([1, 2, 3, 4, 5], holdout=4) is None


def test_percent_change():
    assert percent_change(100, 125) == 25.0
    assert percent_change(0, 0) == 0.0
    assert percent_change(0, 5) == 100.0

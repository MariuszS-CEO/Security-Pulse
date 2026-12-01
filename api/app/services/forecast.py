"""Threat and vulnerability trend forecasting.

Method: Holt's linear exponential smoothing with a damped trend (Gardner and McKenzie, 1985).

* level  l_t = a * y_t + (1 - a) * (l_{t-1} + phi * b_{t-1})
* trend  b_t = beta * (l_t - l_{t-1}) + (1 - beta) * phi * b_{t-1}
* h-step forecast  y_{t+h} = l_t + (phi + phi^2 + ... + phi^h) * b_t

Smoothing parameters are chosen by grid search to minimize the one-step-ahead squared error on the
history. The 80% band is +/- 1.2816 * sigma * sqrt(h), where sigma is the standard deviation of the
one-step residuals; it is a pragmatic approximation, not an exact predictive interval. Forecasts of
counts are floored at zero. ``backtest`` holds out the last weeks to report an honest MAPE.

The method is deliberately small, deterministic and explainable: boards should see a trend line and
its uncertainty, not a black box. It needs at least four observations.
"""

import math
from dataclasses import dataclass, field

Z_80 = 1.2816
ALPHAS = tuple(round(0.1 * i, 1) for i in range(1, 10))
BETAS = (0.05, 0.1, 0.2, 0.3, 0.5)
PHIS = (0.8, 0.9, 0.98)
MIN_POINTS = 4


@dataclass(frozen=True)
class ForecastPoint:
    step: int
    value: float
    lower: float
    upper: float


@dataclass(frozen=True)
class ForecastResult:
    alpha: float
    beta: float
    phi: float
    sigma: float
    fitted: list[float]
    points: list[ForecastPoint]
    backtest_mape_pct: float | None = None
    method: str = field(default="holt_damped_trend")

    @property
    def last_actual_fit(self) -> float:
        return self.fitted[-1]


def _run(y: list[float], alpha: float, beta: float, phi: float) -> tuple[float, float, list[float], float]:
    level, trend = y[0], y[1] - y[0]
    fitted = [y[0]]
    sse = 0.0
    for value in y[1:]:
        predicted = level + phi * trend
        fitted.append(predicted)
        sse += (value - predicted) ** 2
        new_level = alpha * value + (1 - alpha) * predicted
        trend = beta * (new_level - level) + (1 - beta) * phi * trend
        level = new_level
    return level, trend, fitted, sse


def holt_forecast(
    history: list[float], horizon: int = 4, *, non_negative: bool = True, with_backtest: bool = True
) -> ForecastResult:
    if len(history) < MIN_POINTS:
        raise ValueError(f"Need at least {MIN_POINTS} observations to forecast, got {len(history)}")
    if horizon < 1:
        raise ValueError("horizon must be >= 1")
    y = [float(v) for v in history]
    best: tuple[float, float, float, float, float, list[float], float] | None = None
    for alpha in ALPHAS:
        for beta in BETAS:
            for phi in PHIS:
                level, trend, fitted, sse = _run(y, alpha, beta, phi)
                if best is None or sse < best[6] - 1e-12:
                    best = (alpha, beta, phi, level, trend, fitted, sse)
    assert best is not None
    alpha, beta, phi, level, trend, fitted, sse = best
    dof = max(1, len(y) - 2)
    sigma = math.sqrt(sse / dof)
    points: list[ForecastPoint] = []
    damp = 0.0
    for h in range(1, horizon + 1):
        damp += phi**h
        value = level + damp * trend
        half = Z_80 * sigma * math.sqrt(h)
        lower, upper = value - half, value + half
        if non_negative:
            value, lower, upper = max(0.0, value), max(0.0, lower), max(0.0, upper)
        points.append(
            ForecastPoint(step=h, value=round(value, 2), lower=round(lower, 2), upper=round(upper, 2))
        )
    mape = backtest(y, holdout=horizon) if with_backtest else None
    return ForecastResult(
        alpha=alpha,
        beta=beta,
        phi=phi,
        sigma=round(sigma, 3),
        fitted=[round(v, 2) for v in fitted],
        points=points,
        backtest_mape_pct=mape,
    )


def backtest(history: list[float], holdout: int = 4) -> float | None:
    """Mean absolute percentage error of a forecast fitted without the last ``holdout`` points."""
    if len(history) - holdout < MIN_POINTS:
        return None
    train, test = history[:-holdout], history[-holdout:]
    result = holt_forecast(train, horizon=holdout, with_backtest=False)
    errors = [abs(a - p.value) / abs(a) for a, p in zip(test, result.points, strict=True) if a]
    if not errors:
        return None
    return round(100 * sum(errors) / len(errors), 1)


def percent_change(previous: float, current: float) -> float:
    if previous == 0:
        return 0.0 if current == 0 else 100.0
    return round(100 * (current - previous) / previous, 1)

"""Hazard status: a reviewed status with a nonzero level is not a hazard (#10)."""

import pytest

from custom_components.whisker_ting.api import (
    DeviceState,
    FireHazardStatus,
    HazardStatus,
)
from custom_components.whisker_ting.binary_sensor import BINARY_SENSOR_DESCRIPTIONS
from custom_components.whisker_ting.sensor import _get_hazard_status

CLEAR = "No Hazards Detected"

# The electrical fire hazard status reported in #10, while the app showed no hazard.
REVIEWED_SUSPICIOUS = HazardStatus(status="ReviewedSuspicious", level=30, message=CLEAR)


@pytest.mark.parametrize(
    ("hazard", "expected"),
    [
        (HazardStatus(level=0, message=CLEAR), False),
        (HazardStatus(level=None, message=CLEAR), False),
        (REVIEWED_SUSPICIOUS, False),
        (HazardStatus(level=30, message=f"{CLEAR} "), False),
        (HazardStatus(level=30, message="Potential hazard detected"), True),
        (
            HazardStatus(
                status="ReviewedSuspicious", level=30, message="Arcing detected"
            ),
            True,
        ),
        (HazardStatus(level=30, message=None), True),
    ],
)
def test_is_hazard(hazard: HazardStatus, expected: bool) -> None:
    assert hazard.is_hazard is expected


def _state(efh: HazardStatus, ufh: HazardStatus | None = None) -> DeviceState:
    return DeviceState(
        serial_number="TG-0001",
        name="Kitchen",
        device_type="FireSensor",
        site_id=1,
        fire_hazard_status=FireHazardStatus(
            efh_status=efh, ufh_status=ufh or HazardStatus(level=0)
        ),
    )


def _binary(key: str, state: DeviceState) -> bool:
    description = next(d for d in BINARY_SENSOR_DESCRIPTIONS if d.key == key)
    return description.value_fn(state)


def test_reviewed_suspicious_reads_clear() -> None:
    state = _state(REVIEWED_SUSPICIOUS)
    assert _get_hazard_status(state) == "no_hazards"
    assert _binary("electrical_fire_hazard", state) is False


def test_real_efh_hazard_still_reported() -> None:
    state = _state(HazardStatus(level=30, message="Potential hazard detected"))
    assert _get_hazard_status(state) == "hazard_detected"
    assert _binary("electrical_fire_hazard", state) is True


def test_ufh_follows_the_same_rule() -> None:
    clear = _state(HazardStatus(level=0), HazardStatus(level=30, message=CLEAR))
    assert _get_hazard_status(clear) == "no_hazards"
    assert _binary("unverified_fire_hazard", clear) is False

    real = _state(
        HazardStatus(level=0), HazardStatus(level=30, message="Utility hazard")
    )
    assert _get_hazard_status(real) == "hazard_detected"
    assert _binary("unverified_fire_hazard", real) is True

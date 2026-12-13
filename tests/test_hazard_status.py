"""Hazard classification by numeric level band.

Ground truth from the Ting app: ``efhStatus.level`` / ``ufhStatus.level`` are on
a 0-100 scale banded as 80-89 potential (EFH only), 90-98 hazard, 99-100
resolution-pending. Anything below 80 is normal/learning signal and is not a
hazard, whatever the message text says. This replaces the earlier message-based
heuristic (fixed #10 by guessing from the message), which the app's own
thresholds contradict.
"""

from unittest.mock import MagicMock

import pytest

from custom_components.whisker_ting.api import (
    DeviceState,
    FireHazardStatus,
    HazardStatus,
    _parse_hazard_status,
)
from custom_components.whisker_ting.binary_sensor import BINARY_SENSOR_DESCRIPTIONS
from custom_components.whisker_ting.const import (
    HAZARD_CHANNEL_EFH,
    HAZARD_CHANNEL_UFH,
)
from custom_components.whisker_ting.sensor import (
    SENSOR_DESCRIPTIONS,
    WhiskerSensor,
    _get_hazard_status,
)

CLEAR = "No Hazards Detected"


@pytest.mark.parametrize(
    ("level", "expected"),
    [
        (None, False),
        (0, False),
        (1, False),
        (30, False),  # the #10 case: a nonzero sub-80 level is not a hazard
        (79, False),
        (80, False),  # potential tier, not a confirmed hazard
        (89, False),
        (90, True),
        (94, True),
        (98, True),
        (99, True),  # resolution-pending still counts as an open hazard
        (100, True),
    ],
)
def test_is_hazard_by_level(level: int | None, expected: bool) -> None:
    assert HazardStatus(level=level).is_hazard is expected


def test_message_text_does_not_make_a_hazard() -> None:
    """A scary message at a sub-80 level is still not a hazard (level decides)."""
    hazard = HazardStatus(
        status="ReviewedSuspicious", level=30, message="Arcing detected"
    )
    assert hazard.is_hazard is False
    assert hazard.is_potential is False


@pytest.mark.parametrize("level", [80, 85, 89])
def test_efh_potential_band(level: int) -> None:
    hazard = HazardStatus(level=level)  # defaults to EFH channel
    assert hazard.is_potential is True
    assert hazard.is_hazard is False


@pytest.mark.parametrize("level", [80, 85, 89])
def test_ufh_has_no_potential_band(level: int) -> None:
    """UFH suppresses the potential tier: an 80-89 level is normal."""
    hazard = HazardStatus(level=level, channel=HAZARD_CHANNEL_UFH)
    assert hazard.is_potential is False
    assert hazard.band is None


def test_has_data() -> None:
    assert HazardStatus().has_data is False
    assert HazardStatus(level=0).has_data is True
    assert HazardStatus(status="NoHazards").has_data is True


def _state(
    efh: HazardStatus,
    ufh: HazardStatus | None = None,
    *,
    is_fire: bool = False,
    learning: bool = False,
) -> DeviceState:
    return DeviceState(
        serial_number="TG-0001",
        name="Kitchen",
        device_type="FireSensor",
        site_id=1,
        is_fire=is_fire,
        fire_hazard_status=FireHazardStatus(
            learning_mode=learning,
            efh_status=efh,
            ufh_status=ufh or HazardStatus(level=0, channel=HAZARD_CHANNEL_UFH),
        ),
    )


def _binary(key: str, state: DeviceState) -> bool | None:
    description = next(d for d in BINARY_SENSOR_DESCRIPTIONS if d.key == key)
    return description.value_fn(state)


def test_reviewed_suspicious_reads_clear() -> None:
    """#10: ReviewedSuspicious at level 30, while the app showed no hazard."""
    state = _state(HazardStatus(status="ReviewedSuspicious", level=30, message=CLEAR))
    assert _get_hazard_status(state, is_live=True) == "no_hazards"
    assert _binary("electrical_fire_hazard", state) is False


def test_real_efh_hazard_reported() -> None:
    state = _state(HazardStatus(level=92, message="Fire hazard"))
    assert _get_hazard_status(state, is_live=True) == "hazard_detected"
    assert _binary("electrical_fire_hazard", state) is True


def test_efh_potential_surfaces_without_tripping_safety() -> None:
    state = _state(HazardStatus(level=85))
    assert _get_hazard_status(state, is_live=True) == "potential_hazard"
    assert _binary("electrical_fire_hazard", state) is False


def test_resolution_pending() -> None:
    state = _state(HazardStatus(level=99))
    assert _get_hazard_status(state, is_live=True) == "resolution_pending"
    assert _binary("electrical_fire_hazard", state) is True


def test_ufh_hazard() -> None:
    state = _state(
        HazardStatus(level=0),
        HazardStatus(level=92, message="Utility hazard", channel=HAZARD_CHANNEL_UFH),
    )
    assert _get_hazard_status(state, is_live=True) == "hazard_detected"
    assert _binary("unverified_fire_hazard", state) is True


def test_ufh_80s_is_not_a_hazard() -> None:
    state = _state(
        HazardStatus(level=0),
        HazardStatus(level=85, channel=HAZARD_CHANNEL_UFH),
    )
    assert _get_hazard_status(state, is_live=True) == "no_hazards"
    assert _binary("unverified_fire_hazard", state) is False


def test_reviewed_efh_does_not_mask_active_ufh() -> None:
    """A reviewed EFH status must not hide a real UFH hazard (old short-circuit)."""
    state = _state(
        HazardStatus(status="ReviewedNotFire", level=30),
        HazardStatus(level=94, message="Utility hazard", channel=HAZARD_CHANNEL_UFH),
    )
    assert _get_hazard_status(state, is_live=True) == "hazard_detected"
    assert _binary("unverified_fire_hazard", state) is True


def test_missing_data_with_dead_stream_reads_disconnected() -> None:
    """No hazard data and the stream is down -> disconnected / unknown, never safe."""
    state = _state(
        HazardStatus(channel=HAZARD_CHANNEL_EFH),
        HazardStatus(channel=HAZARD_CHANNEL_UFH),
    )
    assert _get_hazard_status(state, is_live=False) == "disconnected"
    assert _binary("electrical_fire_hazard", state) is None
    assert _binary("unverified_fire_hazard", state) is None


def test_missing_data_with_live_stream_reads_clear() -> None:
    """#12: some devices never populate the hazard fields while healthy.

    No hazard data but a live voltage stream means the device is online and
    simply reporting no hazard, so the status must be "no_hazards" rather than
    sticking on "disconnected" forever.
    """
    state = _state(
        HazardStatus(channel=HAZARD_CHANNEL_EFH),
        HazardStatus(channel=HAZARD_CHANNEL_UFH),
    )
    assert _get_hazard_status(state, is_live=True) == "no_hazards"


def test_no_hazards_status_with_sub80_level_reads_clear() -> None:
    """A NoHazards payload with a small nonzero level is still clear."""
    ufh = _parse_hazard_status(
        {"status": "NoHazards", "level": 2, "message": CLEAR}, HAZARD_CHANNEL_UFH
    )
    state = _state(HazardStatus(level=0), ufh)
    assert _get_hazard_status(state, is_live=True) == "no_hazards"
    assert _binary("unverified_fire_hazard", state) is False


def test_is_fire_flag_forces_hazard() -> None:
    state = _state(HazardStatus(level=0), is_fire=True)
    assert _get_hazard_status(state, is_live=True) == "hazard_detected"


def _hazard_status_value(device_state: DeviceState, *, is_live: bool) -> str:
    """native_value of the hazard_status sensor over a mock coordinator."""
    description = next(d for d in SENSOR_DESCRIPTIONS if d.key == "hazard_status")
    coordinator = MagicMock()
    coordinator.data = {"TG-0001": device_state}
    coordinator.voltage_is_live = MagicMock(return_value=is_live)
    sensor = WhiskerSensor(
        coordinator=coordinator, device_id="TG-0001", description=description
    )
    return sensor.native_value


def test_hazard_status_entity_gates_disconnected_on_stream() -> None:
    """#12: the entity feeds live-stream state into the classifier.

    Proves the needs_live wiring: with no hazard data the sensor reads
    "disconnected" only when the stream is down, and "no_hazards" when it is up.
    """
    no_data = _state(
        HazardStatus(channel=HAZARD_CHANNEL_EFH),
        HazardStatus(channel=HAZARD_CHANNEL_UFH),
    )
    assert _hazard_status_value(no_data, is_live=False) == "disconnected"
    assert _hazard_status_value(no_data, is_live=True) == "no_hazards"

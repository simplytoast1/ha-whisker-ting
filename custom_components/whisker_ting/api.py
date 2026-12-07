"""API client for Whisker Ting."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
import logging
from typing import TYPE_CHECKING, Any

import aiohttp

from homeassistant.util import dt as dt_util

from .auth import AuthenticationError, CognitoServiceError, WhiskerAuth
from .const import (
    API_BASE_URL,
    API_NOTIFICATIONS_ENDPOINT,
    API_USERS_ENDPOINT,
    HAZARD_BAND_HAZARD,
    HAZARD_BAND_POTENTIAL,
    HAZARD_BAND_RESOLUTION_PENDING,
    HAZARD_CHANNEL_EFH,
    HAZARD_CHANNEL_UFH,
    HAZARD_LEVEL_HAZARD_MAX,
    HAZARD_LEVEL_HAZARD_MIN,
    HAZARD_LEVEL_POTENTIAL_MAX,
    HAZARD_LEVEL_POTENTIAL_MIN,
    HAZARD_LEVEL_RESOLUTION_MAX,
    HAZARD_LEVEL_RESOLUTION_MIN,
    REQUEST_TIMEOUT,
)

if TYPE_CHECKING:
    from collections.abc import Callable

_LOGGER = logging.getLogger(__name__)

# Failures talking to Cognito that are worth retrying rather than treating
# as bad credentials: transport errors, timeouts, outages, and malformed
# success responses (missing keys, non-JSON bodies).
_TRANSIENT_AUTH_ERRORS = (
    CognitoServiceError,
    aiohttp.ClientError,
    TimeoutError,
    KeyError,
    TypeError,
    ValueError,
)


def _reverse_mac(mac: str | None) -> str | None:
    """Reverse the octet order of a MAC reported by the Ting API.

    The API serializes both the Wi-Fi and Bluetooth MACs in reversed
    (little-endian) byte order, so a device whose physical address is
    ``80:6a:10:19:2a:b7`` is reported as ``b7:2a:19:10:6a:80``. Normalize
    to physical order and return a lowercase,
    colon-delimited string. The input is returned unchanged when it is missing
    or not a parseable 6-octet MAC.
    """
    if not mac:
        return mac
    hex_only = mac.replace(":", "").replace("-", "").replace(".", "")
    if len(hex_only) != 12:
        return mac
    try:
        int(hex_only, 16)
    except ValueError:
        return mac
    octets = [hex_only[i : i + 2] for i in range(0, 12, 2)]
    return ":".join(reversed(octets)).lower()


def _parse_aware_datetime(value: str | None) -> datetime | None:
    """Parse an ISO datetime string, coercing a naive result to UTC.

    All observed Ting API timestamps include a UTC offset, but a naive
    result (missing offset) would blank a ``device_class=timestamp`` sensor
    and risk a ``TypeError`` when compared against aware datetimes elsewhere.
    """
    if not value:
        return None
    parsed = dt_util.parse_datetime(value)
    if parsed is not None and parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed


def _level_band(level: int | None) -> str | None:
    """Classify a numeric hazard level into the Ting app's band.

    Returns ``HAZARD_BAND_POTENTIAL`` (80-89), ``HAZARD_BAND_HAZARD`` (90-98) or
    ``HAZARD_BAND_RESOLUTION_PENDING`` (99-100), or ``None`` when the level is
    below 80 (normal/learning signal) or not a number. The thresholds are the
    app's own constants; the API reports ``level`` on this 0-100 scale.
    """
    if not isinstance(level, int) or isinstance(level, bool):
        return None
    if HAZARD_LEVEL_RESOLUTION_MIN <= level <= HAZARD_LEVEL_RESOLUTION_MAX:
        return HAZARD_BAND_RESOLUTION_PENDING
    if HAZARD_LEVEL_HAZARD_MIN <= level <= HAZARD_LEVEL_HAZARD_MAX:
        return HAZARD_BAND_HAZARD
    if HAZARD_LEVEL_POTENTIAL_MIN <= level <= HAZARD_LEVEL_POTENTIAL_MAX:
        return HAZARD_BAND_POTENTIAL
    return None


@dataclass
class HazardStatus:
    """Represents a hazard status (EFH or UFH)."""

    status: str | None = None
    timestamp_utc: str | None = None
    level: int | None = None
    message: str | None = None
    hex_color: str = "#00FF00"
    # Which channel this status belongs to. UFH suppresses the "potential" band.
    channel: str = HAZARD_CHANNEL_EFH

    @property
    def has_data(self) -> bool:
        """Return True when the device actually reported this channel.

        A missing level with no status means the device sent no hazard data for
        this channel (e.g. it is offline). That is "unknown", not "safe", so
        callers can report it as unavailable rather than all-clear.
        """
        return self.level is not None or bool(self.status)

    @property
    def band(self) -> str | None:
        """Return this channel's hazard band, or None for normal/learning.

        Classification is purely by numeric level, exactly as the app does it.
        UFH never resolves to "potential" (utility hazards have no suspicious
        tier), so an 80-89 level on UFH is treated as normal.
        """
        band = _level_band(self.level)
        if band == HAZARD_BAND_POTENTIAL and self.channel == HAZARD_CHANNEL_UFH:
            return None
        return band

    @property
    def is_potential(self) -> bool:
        """Return True for an EFH "potential" (suspicious) level, 80-89."""
        return self.band == HAZARD_BAND_POTENTIAL

    @property
    def is_hazard(self) -> bool:
        """Return True when Ting reports an active fire hazard on this channel.

        True for the "hazard" band (level 90-98) and "resolution pending"
        (99-100), both of which mean a hazard was found and the case is not yet
        cleared. The "potential" band (80-89) is surfaced separately via
        ``is_potential`` and the hazard-status enum; it is not a confirmed
        hazard and deliberately does not trip the safety sensor. Levels below 80
        are normal/learning signal and are never a hazard, whatever the
        accompanying message text says.
        """
        return self.band in (HAZARD_BAND_HAZARD, HAZARD_BAND_RESOLUTION_PENDING)


def _parse_hazard_status(
    data: dict[str, Any], channel: str = HAZARD_CHANNEL_EFH
) -> HazardStatus:
    """Parse an EFH or UFH status from the API response.

    Classification is by numeric ``level`` only (see ``HazardStatus.band``); the
    ``message`` is descriptive text, stored as-is for display and never used to
    decide whether a hazard is active.
    """
    return HazardStatus(
        status=data.get("status"),
        timestamp_utc=data.get("timestampUtc"),
        level=data.get("level"),
        message=data.get("message"),
        hex_color=data.get("hexColor", "#00FF00"),
        channel=channel,
    )


@dataclass
class FireHazardStatus:
    """Represents the fire hazard status of a device."""

    learning_mode: bool = False
    message: str = "No Hazards Detected"
    efh_status: HazardStatus = field(default_factory=HazardStatus)
    ufh_status: HazardStatus = field(default_factory=HazardStatus)
    hex_color_light: str = "#00FF00"
    hex_color_medium: str = "#358C15"
    hex_color_dark: str = "#233016"


@dataclass
class VoltageReading:
    """Real-time voltage reading."""

    voltage: float = 0.0
    voltage_hi: float = 0.0
    voltage_lo: float = 0.0
    average_peaks_max: float = 0.0


@dataclass
class DeviceState:
    """Represents the state of a Whisker Ting device."""

    serial_number: str
    name: str
    device_type: str
    site_id: int

    # Device info
    version: str | None = None
    wifi_mac_address: str | None = None
    bluetooth_mac_address: str | None = None
    soc_serial_number: str | None = None
    station_id: str | None = None  # For WebSocket connection
    subscription_start_date: str | None = None

    # Status flags
    is_fire: bool = False
    is_hvac_verified: bool = False
    has_frozen_pipe: bool = False
    is_owner: bool = False
    # Site-level flag, joined from the device's site by siteId.
    is_power_quality_hazard: bool = False

    # Hazard status
    fire_hazard_status: FireHazardStatus = field(default_factory=FireHazardStatus)

    # Real-time voltage (from WebSocket)
    voltage: VoltageReading = field(default_factory=VoltageReading)

    # Group info
    group_name: str | None = None
    group_id: int | None = None

    site_name: str | None = None
    notifications: list[TingNotification] = field(default_factory=list)


@dataclass
class Site:
    """Represents a site/location."""

    id: int
    user_id: int
    display_name: str
    address_line1: str | None = None
    city: str | None = None
    state_province: str | None = None
    postal_code: str | None = None
    country: str | None = None
    latitude: float | None = None
    longitude: float | None = None
    is_power_quality_hazard: bool = False


@dataclass
class TingNotification:
    """A Ting notification (alert)."""

    id: str
    event_type: str
    event_category: str | None = None
    title: str | None = None
    subtitle: str | None = None
    message: str | None = None
    timestamp: datetime | None = None  # from eventTimestampLocal (tz-aware)
    sent_utc: datetime | None = None
    serial_number: str | None = None
    site_id: int | None = None
    is_acknowledged: bool = False
    is_cleared: bool = False


@dataclass
class UserData:
    """Represents user data from the API."""

    user_id: int
    email: str
    first_name: str
    last_name: str
    phone_number: str | None = None
    devices: list[DeviceState] = field(default_factory=list)
    sites: list[Site] = field(default_factory=list)


class WhiskerApiError(Exception):
    """Base exception for Whisker API errors."""


class WhiskerAuthError(WhiskerApiError):
    """Authentication error."""


class WhiskerConnectionError(WhiskerApiError):
    """Connection error."""


class WhiskerApiClient:
    """Client for the Whisker Ting API."""

    def __init__(
        self,
        session: aiohttp.ClientSession,
        username: str,
        password: str | None = None,
        refresh_token: str | None = None,
        on_refresh_token_update: Callable[[str], None] | None = None,
    ) -> None:
        """Initialize the API client."""
        self._session = session
        self._username = username
        self._password = password
        self._auth = WhiskerAuth(session)

        # Token storage
        self._access_token: str | None = None
        self._refresh_token: str | None = refresh_token
        self._on_refresh_token_update = on_refresh_token_update
        self._id_token: str | None = None
        self._api_key: str | None = None
        self._user_id: int | None = None
        self._token_expiry: datetime | None = None
        self._lock = asyncio.Lock()

    @property
    def user_id(self) -> int | None:
        """Return the user ID."""
        return self._user_id

    @property
    def api_key(self) -> str | None:
        """Return the API key."""
        return self._api_key

    @property
    def refresh_token(self) -> str | None:
        """Return the refresh token that should be persisted by Home Assistant."""
        return self._refresh_token

    def _set_user_attributes(self, attributes: Any) -> None:
        """Populate account identifiers from Cognito user attributes."""
        if not isinstance(attributes, list):
            raise WhiskerAuthError(
                "Authentication response is missing required account attributes"
            )

        user_attrs = {
            attr["Name"]: attr["Value"]
            for attr in attributes
            if isinstance(attr, dict) and "Name" in attr and "Value" in attr
        }
        try:
            user_id = int(user_attrs["custom:user_id"])
            api_key = user_attrs["custom:api_key"]
        except (KeyError, TypeError, ValueError) as err:
            raise WhiskerAuthError(
                "Authentication response is missing required account attributes"
            ) from err

        if not user_id or not api_key:
            raise WhiskerAuthError(
                "Authentication response is missing required account attributes"
            )

        self._user_id = user_id
        self._api_key = api_key

    def _set_refreshed_token(self, refresh_token: str) -> None:
        """Store and publish a rotated refresh token without logging it."""
        if refresh_token == self._refresh_token:
            return
        self._refresh_token = refresh_token
        if self._on_refresh_token_update:
            self._on_refresh_token_update(refresh_token)

    async def async_fetch_user_attributes(self) -> None:
        """Fetch account identifiers after refresh-token authentication."""
        if not self._access_token:
            raise WhiskerAuthError("No access token available for account lookup")

        try:
            user_info = await self._auth.get_user(self._access_token)
        except AuthenticationError as err:
            raise WhiskerAuthError(str(err)) from err
        except _TRANSIENT_AUTH_ERRORS as err:
            raise WhiskerConnectionError(
                "Connection error while fetching account attributes"
            ) from err

        if not isinstance(user_info, dict):
            raise WhiskerAuthError("Authentication returned invalid account data")

        self._set_user_attributes(user_info.get("UserAttributes", []))

    async def _renew_token(self) -> str:
        """Refresh the access token, falling back to password auth when possible."""
        if self._refresh_token:
            try:
                await self._refresh_access_token()
                if not self._user_id or not self._api_key:
                    await self.async_fetch_user_attributes()
            except WhiskerAuthError:
                if not self._password:
                    raise
                _LOGGER.debug(
                    "Refresh-token authentication failed; retrying with password"
                )
            else:
                if self._access_token is None:
                    raise WhiskerAuthError("Token refresh returned no access token")
                return self._access_token

        if not self._password:
            raise WhiskerAuthError("No usable authentication credentials are available")

        await self._authenticate()
        if self._access_token is None:
            raise WhiskerAuthError("Authentication returned no access token")
        return self._access_token

    async def _ensure_token(self) -> str:
        """Ensure we have a valid access token."""
        async with self._lock:
            # Refresh if token expires in less than 5 minutes
            if (
                self._access_token
                and self._token_expiry
                and dt_util.utcnow() < self._token_expiry - timedelta(minutes=5)
            ):
                if not self._user_id or not self._api_key:
                    await self.async_fetch_user_attributes()
                return self._access_token

            return await self._renew_token()

    async def _authenticate(self) -> None:
        """Perform full authentication."""
        if not self._password:
            raise WhiskerAuthError("No password available for authentication")

        _LOGGER.debug("Performing full authentication")
        try:
            result = await self._auth.authenticate(self._username, self._password)

            self._access_token = result["access_token"]
            refresh_token = result.get("refresh_token")
            if not refresh_token:
                raise WhiskerAuthError(
                    "Authentication response did not include a refresh token"
                )
            self._refresh_token = refresh_token
            self._id_token = result["id_token"]

            # Use the lifetime Cognito reports rather than assuming one hour.
            expires_in = int(result.get("expires_in", 3600))
            self._token_expiry = dt_util.utcnow() + timedelta(seconds=expires_in)

            self._set_user_attributes(result.get("user_attributes", []))

            _LOGGER.debug("Authentication successful, user_id=%s", self._user_id)

        except AuthenticationError as err:
            raise WhiskerAuthError(str(err)) from err
        except _TRANSIENT_AUTH_ERRORS as err:
            raise WhiskerConnectionError(
                "Connection error during authentication"
            ) from err

    async def _refresh_access_token(self) -> None:
        """Refresh the access token."""
        if not self._refresh_token:
            raise WhiskerAuthError("No refresh token available")

        _LOGGER.debug("Refreshing access token")
        try:
            result = await self._auth.refresh_tokens(self._refresh_token)

            self._access_token = result["AccessToken"]
            self._id_token = result.get("IdToken", self._id_token)
            if rotated_refresh_token := result.get("RefreshToken"):
                self._set_refreshed_token(rotated_refresh_token)
            expires_in = int(result.get("ExpiresIn", 3600))
            self._token_expiry = dt_util.utcnow() + timedelta(seconds=expires_in)

            _LOGGER.debug("Access token refreshed")

        except AuthenticationError as err:
            raise WhiskerAuthError(str(err)) from err
        except _TRANSIENT_AUTH_ERRORS as err:
            raise WhiskerConnectionError(
                "Connection error while refreshing token"
            ) from err

    async def _request(
        self,
        method: str,
        endpoint: str,
        **kwargs: Any,
    ) -> dict[str, Any]:
        """Make an authenticated request to the API."""
        token = await self._ensure_token()

        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
            "x-wl-api-key": self._api_key or "",
        }

        url = f"{API_BASE_URL}{endpoint}"
        kwargs.setdefault("timeout", aiohttp.ClientTimeout(total=REQUEST_TIMEOUT))

        try:
            async with self._session.request(
                method, url, headers=headers, **kwargs
            ) as response:
                if response.status == 401:
                    # The service rejected a token that looked current. Force one
                    # refresh (or password fallback for a legacy runtime) and retry.
                    async with self._lock:
                        token = await self._renew_token()
                    headers["Authorization"] = f"Bearer {token}"
                    headers["x-wl-api-key"] = self._api_key or ""
                    async with self._session.request(
                        method, url, headers=headers, **kwargs
                    ) as retry_response:
                        if retry_response.status == 401:
                            raise WhiskerAuthError("Authentication failed")
                        retry_response.raise_for_status()
                        return await retry_response.json()

                if response.status != 200:
                    # The body is deliberately not included: it can be a
                    # large HTML error page or echo account details, and
                    # this message reaches the log and the entry state.
                    raise WhiskerApiError(
                        f"API request to {endpoint} failed with status "
                        f"{response.status}"
                    )

                return await response.json()

        except aiohttp.ClientError as err:
            raise WhiskerConnectionError(f"Connection error: {err}") from err
        except TimeoutError as err:
            raise WhiskerConnectionError(
                f"API request to {endpoint} timed out"
            ) from err
        except ValueError as err:
            # A 200 whose body is not valid JSON
            raise WhiskerApiError(
                f"API request to {endpoint} returned invalid JSON"
            ) from err

    async def get_user_data(self) -> UserData:
        """Get user data including devices."""
        if not self._user_id:
            await self._ensure_token()

        endpoint = API_USERS_ENDPOINT.format(user_id=self._user_id)
        data = await self._request("GET", endpoint)

        return self._parse_user_data(data)

    def _parse_user_data(self, data: dict[str, Any]) -> UserData:
        """Parse user data from API response."""
        # Parse sites first so device parsing can join site-level fields.
        sites = []
        site_map: dict[int, Site] = {}
        for site_data in data.get("sites") or []:
            if not isinstance(site_data, dict):
                continue
            site = Site(
                id=site_data.get("id", 0),
                user_id=site_data.get("userId", 0),
                display_name=site_data.get("displayName", ""),
                address_line1=site_data.get("addressLine1"),
                city=site_data.get("city"),
                state_province=site_data.get("stateProvince"),
                postal_code=site_data.get("postalCode"),
                country=site_data.get("country"),
                latitude=site_data.get("latitude"),
                longitude=site_data.get("longitude"),
                is_power_quality_hazard=site_data.get("isPowerQualityHazard", False),
            )
            sites.append(site)
            site_map[site.id] = site

        devices = []
        for device_data in data.get("devices") or []:
            if not isinstance(device_data, dict):
                continue
            device = self._parse_device(device_data, site_map)
            devices.append(device)

        return UserData(
            user_id=data.get("id", 0),
            email=data.get("email", ""),
            first_name=data.get("firstName", ""),
            last_name=data.get("lastName", ""),
            phone_number=data.get("phoneNumber"),
            devices=devices,
            sites=sites,
        )

    def _parse_device(
        self, data: dict[str, Any], site_map: dict[int, Site] | None = None
    ) -> DeviceState:
        """Parse device state from API response."""
        # Parse fire hazard status
        # `or {}` rather than a .get default: the API sends explicit nulls
        # for absent nested objects, and None.get() would fail the poll.
        fhs_data = data.get("fireHazardStatus") or {}
        efh_data = fhs_data.get("efhStatus") or {}
        ufh_data = fhs_data.get("ufhStatus") or {}
        hex_colors = fhs_data.get("hexColor") or {}

        efh_status = _parse_hazard_status(efh_data, HAZARD_CHANNEL_EFH)
        ufh_status = _parse_hazard_status(ufh_data, HAZARD_CHANNEL_UFH)

        fire_hazard_status = FireHazardStatus(
            learning_mode=fhs_data.get("learningMode", False),
            message=fhs_data.get("message", "No Hazards Detected"),
            efh_status=efh_status,
            ufh_status=ufh_status,
            hex_color_light=hex_colors.get("light", "#00FF00"),
            hex_color_medium=hex_colors.get("medium", "#358C15"),
            hex_color_dark=hex_colors.get("dark", "#233016"),
        )

        # Parse group info
        group_data = data.get("group") or {}

        # Get station_id for WebSocket - it's the serial number
        station_id = data.get("serialNumber", "")

        # Join site-level fields from the device's site.
        site_id = data.get("siteId", 0)
        site = (site_map or {}).get(site_id)

        return DeviceState(
            serial_number=data.get("serialNumber", ""),
            name=data.get("name", data.get("serialNumber", "")),
            device_type=data.get("type", "Unknown"),
            site_id=site_id,
            version=data.get("version"),
            wifi_mac_address=_reverse_mac(data.get("wifiMacAddress")),
            bluetooth_mac_address=_reverse_mac(data.get("bluetoothMacAddress")),
            soc_serial_number=data.get("socSerialNumber"),
            station_id=station_id,
            subscription_start_date=data.get("subscriptionStartDate"),
            is_fire=data.get("isFire", False),
            is_hvac_verified=data.get("isHvacVerified", False),
            has_frozen_pipe=data.get("hasFrozenPipe", False),
            is_owner=data.get("isOwner", False),
            is_power_quality_hazard=bool(site.is_power_quality_hazard)
            if site
            else False,
            site_name=site.display_name if site else None,
            fire_hazard_status=fire_hazard_status,
            group_name=group_data.get("name"),
            group_id=group_data.get("id"),
        )

    async def get_all_device_states(self) -> dict[str, DeviceState]:
        """Get the state of all devices."""
        user_data = await self.get_user_data()
        return {device.serial_number: device for device in user_data.devices}

    async def get_notifications(self) -> list[TingNotification]:
        """Get the account's recent notifications (alerts)."""
        if not self._user_id:
            await self._ensure_token()
        endpoint = API_NOTIFICATIONS_ENDPOINT.format(user_id=self._user_id)
        data = await self._request("GET", endpoint)
        if not isinstance(data, list):
            return []
        return [
            self._parse_notification(item) for item in data if isinstance(item, dict)
        ]

    @staticmethod
    def _parse_notification(data: dict[str, Any]) -> TingNotification:
        """Parse one notification from the API."""
        return TingNotification(
            id=data.get("id", ""),
            event_type=data.get("eventType", "unknown"),
            event_category=data.get("eventCategory"),
            title=data.get("title"),
            subtitle=data.get("subtitle"),
            message=data.get("message"),
            timestamp=_parse_aware_datetime(data.get("eventTimestampLocal")),
            sent_utc=_parse_aware_datetime(data.get("sentUtc")),
            serial_number=data.get("serialNumber"),
            site_id=data.get("siteId"),
            is_acknowledged=data.get("isAcknowledged", False),
            is_cleared=data.get("isCleared", False),
        )

"""Constants for the Whisker Ting integration."""

DOMAIN = "whisker_ting"

# AWS Cognito Configuration
COGNITO_REGION = "us-east-1"
COGNITO_USER_POOL_ID = "us-east-1_trW4gH661"
COGNITO_CLIENT_ID = "4akjeqt9gtl8rgg1cksunipk9u"

# API Configuration
API_BASE_URL = "https://api.wskr.io"
API_USERS_ENDPOINT = "/api/v1/Users/{user_id}"
# Per-request ceiling for the REST API and Cognito. Home Assistant's shared
# session otherwise allows 5 minutes, long enough to stall the hazard poll.
REQUEST_TIMEOUT = 30  # seconds

# SignalR WebSocket
SIGNALR_URL = "wss://signalr.api.wskr.io/dataHub"

# Update interval
DEFAULT_SCAN_INTERVAL = 60  # seconds
MIN_SCAN_INTERVAL = 30  # seconds
MAX_SCAN_INTERVAL = 3600  # seconds (1 hour)

# Real-time voltage publish throttle (state-write rate limit).
# The stream arrives at ~4 Hz; publishing every sample would write
# ~345,000 recorder rows per voltage entity per day.
DEFAULT_VOLTAGE_PUBLISH_INTERVAL = 5  # seconds
MIN_VOLTAGE_PUBLISH_INTERVAL = 1  # seconds
MAX_VOLTAGE_PUBLISH_INTERVAL = 60  # seconds

# Config keys
CONF_USERNAME = "username"
CONF_PASSWORD = "password"
CONF_USER_ID = "user_id"
CONF_API_KEY = "api_key"
CONF_ACCESS_TOKEN = "access_token"
CONF_REFRESH_TOKEN = "refresh_token"
CONF_ID_TOKEN = "id_token"
CONF_SCAN_INTERVAL = "scan_interval"
CONF_VOLTAGE_PUBLISH_INTERVAL = "voltage_publish_interval"
# Options key written by the retired 3.0.x station-id probe. Only read by the
# config-entry migration, which removes it.
CONF_STATION_IDS = "station_ids"

# Device types
DEVICE_TYPE_FIRE_SENSOR = "FireSensor"

# Hazard status values
HAZARD_STATUS_NO_HAZARD = "No Hazards Detected"

# Hazard level bands.
#
# The Ting app classifies the numeric ``efhStatus.level`` / ``ufhStatus.level``
# the API returns into these bands, using exactly these constants (verified from
# the official app: le=80, ue=89, ae=90, ne=98, he=99, de=100). The level is on a
# 0-100 scale: anything below 80 is normal/learning signal and is NOT a hazard.
# The earlier integration treated any ``level > 0`` as a hazard, which is why
# ordinary non-zero levels (1-79) raised false alarms.
HAZARD_LEVEL_POTENTIAL_MIN = 80
HAZARD_LEVEL_POTENTIAL_MAX = 89
HAZARD_LEVEL_HAZARD_MIN = 90
HAZARD_LEVEL_HAZARD_MAX = 98
HAZARD_LEVEL_RESOLUTION_MIN = 99
HAZARD_LEVEL_RESOLUTION_MAX = 100

# The band a channel resolves to. ``potential`` only ever applies to EFH; the
# app suppresses it for UFH (a utility hazard has no "suspicious" tier).
HAZARD_BAND_POTENTIAL = "potential"
HAZARD_BAND_HAZARD = "hazard"
HAZARD_BAND_RESOLUTION_PENDING = "resolution_pending"

# Channel identifiers.
HAZARD_CHANNEL_EFH = "efh"
HAZARD_CHANNEL_UFH = "ufh"

# Notifications
API_NOTIFICATIONS_ENDPOINT = "/api/v1/Notifications/history/{user_id}"

CONF_ALERT_NOTIFICATIONS = "alert_notifications"
DEFAULT_ALERT_NOTIFICATIONS = False

# Raw Ting notification eventType values the "Alerts" event entity can fire.
# Unknown types fire as "unknown" with the raw value in attributes. This is the
# full set the Ting app knows (verified from the app's event-type enum); the
# integration previously knew only a handful, so real alerts fired as "unknown".
NOTIFICATION_EVENT_TYPES = [
    "Fire",
    "Sag",
    "Swell",
    "PowerOutage",
    "PowerOrInternetOutage",
    "PowerOrInternetRestored",
    "InternetOrPowerRestored",
    "PowerOutageAndRestored",
    "PowerRestored",
    "InternetRestored",
    "Online",
    "Offline",
    "NoGrounding",
    "WeatherAlert",
    "GeneratorOn",
    "GeneratorOff",
    "Generator",
    "UtilityFire",
    "RecurringPowerQualityProblems",
    "Jump",
    "ApmJump",
    "FrequencyJump",
    "ElevatedSuspicious",
    "PersistentLowVoltage",
    "PersistentHighVoltage",
    "LowTemperature",
    "CommunityInternetOutage",
    "CommunityPowerBrownout",
    "CommunityPowerOutage",
    "CommunityPowerSurge",
    "HighTemperature",
    "HazardResolutionPending",
    "HazardResolved",
    "InterferenceDetected",
    "FailedInstall",
    "LowRssi",
    "LapsingSubscription",
    "FrozenPipeAlert",
    "FrozenPipeAlertResolved",
    "FprColdSensor",
    "FprPowerOutage",
    "FprCleared",
    "unknown",
]
# Event types that mean THIS device lost power. Community events are area-wide
# context and deliberately excluded: they do not mean the device itself is out.
POWER_OUTAGE_START_EVENT_TYPES = {
    "PowerOutage",
    "PowerOrInternetOutage",
    "FprPowerOutage",
}
# Event types that mean power came back (clear an outage).
POWER_RESTORED_EVENT_TYPES = {
    "PowerRestored",
    "InternetRestored",
    "PowerOrInternetRestored",
    "InternetOrPowerRestored",
    "PowerOutageAndRestored",
    "FprCleared",
}
# All device power-state events, used to find the latest transition. Recognising
# the restored types is what stops the power-outage sensor sticking "on" after a
# recovery the integration used not to understand.
POWER_OUTAGE_EVENT_TYPES = POWER_OUTAGE_START_EVENT_TYPES | POWER_RESTORED_EVENT_TYPES
BROWNOUT_EVENT_TYPES = {"Sag", "Swell"}
WEATHER_EVENT_TYPES = {"WeatherAlert"}
# Notification types NOT posted as HA notifications (too noisy / covered elsewhere).
INSIGNIFICANT_NOTIFICATION_TYPES = {"Sag", "Swell", "WeatherAlert"}

"""OpenCTI bridge settings, read from the same .env as the watcher (OPENCTI_*)."""
from __future__ import annotations

from pydantic import Field
from pydantic_settings import BaseSettings


class IntelSettings(BaseSettings):
    opencti_url: str = Field(default="", description="Base URL of the OpenCTI platform, e.g. http://192.168.1.20:8080")
    opencti_token: str = Field(default="", description="OpenCTI API token (Profile > API access).")
    opencti_stream_id: str = Field(default="", description="Live Stream id to consume indicators from (inbound).")
    opencti_push_collection_id: str = Field(default="", description="TAXII Push ingestion id to send sightings to (outbound).")
    # "intel": only push sightings of OpenCTI indicators seen on this machine (light, default).
    # "all":   also push every custom-rule alert as an incident with its observables.
    opencti_push_scope: str = Field(default="intel")
    opencti_min_score: int = Field(default=0, description="Ignore indicators whose OpenCTI score is below this.")
    opencti_verify_tls: bool = Field(default=True)
    opencti_max_indicators: int = Field(default=500_000, description="Memory bound for the local indicator index.")
    opencti_alert_cooldown_s: int = Field(default=600, description="Same indicator + same process alerts at most once per window.")

    model_config = {
        "env_file": ".env",
        "env_file_encoding": "utf-8",
        "case_sensitive": False,
        "extra": "allow",
    }

    @property
    def inbound_enabled(self) -> bool:
        return bool(self.opencti_url and self.opencti_token and self.opencti_stream_id)

    @property
    def outbound_enabled(self) -> bool:
        return bool(self.opencti_url and self.opencti_token and self.opencti_push_collection_id)

    @property
    def enabled(self) -> bool:
        return self.inbound_enabled or self.outbound_enabled

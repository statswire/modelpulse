"""Reviewed publisher evidence only. No inference from titles, sizes or base models."""

PUBLISHER_HOSTS = {
    "mistral": {"docs.mistral.ai"},
}

# Keep withdrawn rows with revoked_at, and bound reused identifiers with valid_from/valid_until.
PUBLIC_LINKS = (
    {
        "provider": "mistral",
        "variant": "mistral-5-flash",
        "proof": "https://docs.mistral.ai/models/mistral-5-flash",
        "observed_at": "2026-12-17T17:45:05Z",
        "weights_of": ["https://huggingface.co/mistralai/NemoChonk-Flash-422B-A24B-Preview"],
    },
    {
        "provider": "mistral",
        "variant": "mistral-5-nano",
        "proof": "https://docs.mistral.ai/models/mistral-5-nano",
        "observed_at": "2026-12-17T17:45:05Z",
        "weights_of": ["https://huggingface.co/mistralai/NemoChonk-Nano-95B-A7B-Preview"],
    },
)

# Explicit UTC or offset publication times only; review separately from identity links.
ANNOUNCEMENTS: tuple[dict[str, str], ...] = ()

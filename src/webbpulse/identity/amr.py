"""The `amr` (authentication methods reference) values a password, TOTP, recovery code or passkey puts on a token.

A leaf module with no imports of its own, so `webbpulse.identity.recent_auth` and the route
guards in `webbpulse.identity.scopes` can name the second factors without loading the MFA
and passkey services. `webbpulse.identity.mfa` and `webbpulse.identity.passkeys` re-export
these values under the same names.
"""

from typing import Final

__all__ = [
    "AMR_HARDWARE_KEY",
    "AMR_MFA",
    "AMR_OTP",
    "AMR_PASSKEY",
    "AMR_PASSWORD",
    "AMR_PIN",
    "AMR_RECOVERY",
]

AMR_PASSWORD: Final = "pwd"
AMR_OTP: Final = "otp"
AMR_MFA: Final = "mfa"

AMR_RECOVERY: Final = "recovery"

AMR_HARDWARE_KEY: Final = "hwk"

AMR_PASSKEY: Final = "swk"
AMR_PIN: Final = "pin"

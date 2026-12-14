"""Issue an email-bound beta invitation from an operator terminal."""
import os
import sys

from .accounts import Credentials, beta_invite


def main():
    secret = os.getenv("SHIELD_BETA_INVITE_SECRET", "")
    if len(secret) < 32:
        raise SystemExit("Configure a private beta invitation secret before issuing invitations.")
    address = sys.stdin.readline().strip()
    if len(address) > 254 or not address.isascii():
        raise SystemExit("Enter a valid email address in ASCII.")
    try:
        email = Credentials.email_address(address)
    except ValueError:
        raise SystemExit("Enter a valid email address.") from None
    print(beta_invite(email, secret))


if __name__ == "__main__":
    main()

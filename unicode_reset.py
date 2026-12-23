# -*- coding: utf-8 -*-
"""
MongoDB Ops Manager Password Reset Unicode Normalization Demo
Demonstrates how differing Unicode normalization forms (NFC vs NFD) can cause
authentication mismatches or security bypass issues during password reset flows.
"""

import unicodedata


def simulate_password_reset_lookup(stored_username, input_username):
    """Simulates database lookup for a password reset request.

    Shows how Turkish or international characters with diacritics
    might fail exact byte-matching if not properly normalized.
    """
    print(f"[*] Processing reset request for input: {input_username!r}")

    # Without normalization (Raw byte comparison)
    raw_match = stored_username == input_username

    # With Unicode NFC Normalization (Standardized form)
    normalized_stored = unicodedata.normalize("NFC", stored_username)
    normalized_input = unicodedata.normalize("NFC", input_username)
    normalized_match = normalized_stored == normalized_input

    return raw_match, normalized_match


if __name__ == "__main__":
    print("--- MongoDB Ops Manager Unicode Reset Simulation ---\n")

    # Scenario: Username containing Turkish characters (e.g., 'ş', 'ğ', 'ç')
    # 'ş' can be represented as a single code point (NFC) or base letter + cedilla (NFD)

    # Stored in DB as NFC (Standard)
    db_user = "görkem_admin"

    # User inputs string containing visually identical characters in NFD form
    # (Simulating malicious or differently-encoded input vector)
    crafted_input = unicodedata.normalize("NFD", "görkem_admin")

    print(f"Stored DB Username (NFC bytes): {db_user.encode('utf-8')}")
    print(f"Input Username   (NFD bytes): {crafted_input.encode('utf-8')}\n")

    raw, normalized = simulate_password_reset_lookup(db_user, crafted_input)

    print("\n--- Results ---")
    print(f"Raw Byte Match (Vulnerable/Strict): {raw}")
    print(f"Normalized NFC Match (Secure): {normalized}")

    if not raw and normalized:
        print(
            "\n[!] SECURITY WARNING: Raw match failed due to Unicode variance!"
        )
        print(
            "    Failing to normalize input can lock out legitimate users"
        )
        print(
            "    or cause application logic errors in password reset handlers."
        )

import hmac


def verify_callback(expected_issuer, callback_issuer, received_sig, expected_sig):
    if callback_issuer != expected_issuer:
        raise ValueError("Invalid iss parameter")
    if not hmac.compare_digest(received_sig, expected_sig):
        raise ValueError("Bad requestState signature")
    return {"MCP-Protocol-Version": "2026-07-28"}


def exchange_code(code, expected_issuer, iss):
    if iss != expected_issuer:
        raise ValueError("Issuer mismatch")
    return code

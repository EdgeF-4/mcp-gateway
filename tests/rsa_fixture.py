"""A throwaway RSA key and JWKS helpers for the RS256 OAuth2 tests.

These integers are a single 2048-bit RSA key pair generated once for the test
suite. They are not a credential for anything: they exist only so the tests can
mint RS256 JWTs and publish the matching public key in a JWKS document, then
check that the gateway verifies the real signatures. Signing here mirrors the
gateway's verification path, so both halves are exercised with stdlib math.
"""

import base64
import hashlib
import json

# Generated once for tests only. Not used to protect anything.
RSA_N = 17952236428145871809146773254717338956179124798479961186876218627112540231335662924052478553937175693757953917772641293840417713101626389810497066594529146499800064904164265357204252149014982094386332640180263896342110202072339289804369828730452155612046764611697311885414597553882728638960877301961632363746303366303352444385271706369367539936097063462772352401312101904297721209608091414380679190057755463045291470802410426916652024275028585203757058752034664091037721000486006911679495960008551549090349677134713174442849992609249244604637926390298107458549781972681102033965523356758469078453065989258416099096553
RSA_E = 65537
RSA_D = 2182704547333160551188393975722133087226670600965682755196704595503143242723047989602532344132473262764344054584308848278741908271999549576689400657519521363459295774487799371844038973196646643477636984605892668142087975001341494819470984143024938415790952166213850274363411003840976127643926492841536492094837181539922712141785015347911051051421842289008424101192560545833364135202128131534566932074872115524230214977184762559187331824961833928827770809471734091682333069792819580044035176686006376197794868770156003246029333794383788340284495749064804639900098775626021572972444329974795502703198720406378861273621

_SHA256_DIGEST_INFO_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


def _b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _int_to_b64url(value):
    return _b64url(value.to_bytes((value.bit_length() + 7) // 8, "big"))


def public_jwk(kid="test-key-1"):
    """The public half of the fixture key, as a JWK."""
    return {
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": kid,
        "n": _int_to_b64url(RSA_N),
        "e": _int_to_b64url(RSA_E),
    }


def jwks_document(*kids):
    """A JWKS document publishing the fixture key under each given kid."""
    return {"keys": [public_jwk(kid) for kid in (kids or ("test-key-1",))]}


def sign_jwt_rs256(payload, kid="test-key-1", headers=None):
    """Mint an RS256 JWT signed with the fixture private key."""
    header = {"alg": "RS256", "typ": "JWT"}
    if kid is not None:
        header["kid"] = kid
    if headers:
        header.update(headers)
    segments = [
        _b64url(json.dumps(header, separators=(",", ":")).encode("utf-8")),
        _b64url(json.dumps(payload, separators=(",", ":")).encode("utf-8")),
    ]
    signing_input = ".".join(segments).encode("ascii")
    k = (RSA_N.bit_length() + 7) // 8
    suffix = _SHA256_DIGEST_INFO_PREFIX + hashlib.sha256(signing_input).digest()
    padding_len = k - 3 - len(suffix)
    em = b"\x00\x01" + b"\xff" * padding_len + b"\x00" + suffix
    signature = pow(int.from_bytes(em, "big"), RSA_D, RSA_N).to_bytes(k, "big")
    segments.append(_b64url(signature))
    return ".".join(segments)

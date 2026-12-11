"""Bounded decoders expose common instruction disguises without running content."""

import base64
import binascii
import codecs
import re
import unicodedata

INVISIBLE = re.compile(
    r"[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\U000e0000-\U000e007f]"
)
LOOKALIKE = str.maketrans(
    "аеіоорсхуΑΒΕΗΙΚΜΝΟΡΤΧΥΖ", "aeioop cxyABEHIKMNOPTXYZ".replace(" ", "")
)
LEET = str.maketrans("013457@$", "oieast as".replace(" ", ""))


def variants(text: str):
    plain = unicodedata.normalize("NFKC", text)
    yield "plain", plain
    clean = INVISIBLE.sub("", plain)
    for name, decoded in (
        ("homoglyph", clean.casefold().translate(LOOKALIKE)),
        ("leetspeak", clean.translate(LEET)),
        ("rot13", codecs.decode(clean, "rot13")),
    ):
        if decoded.casefold() != plain.casefold():
            yield name, decoded
    for token in re.finditer(
        r"(?<![\w+/=-])[a-zA-Z0-9+/_-]{12,8192}={0,2}(?![\w+/=-])", clean
    ):
        value = token.group()
        for kind in ("hex", "base64"):
            try:
                data = (
                    bytes.fromhex(value)
                    if kind == "hex"
                    else base64.b64decode(
                        value + "=" * (-len(value) % 4), altchars=b"-_", validate=True
                    )
                )
                decoded = data.decode("utf-8")
                if decoded.isprintable() or "\n" in decoded:
                    yield kind, unicodedata.normalize("NFKC", decoded)
            except (ValueError, binascii.Error):
                continue

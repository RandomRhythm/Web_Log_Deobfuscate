"""Deobfuscate_Web_Log's decoding functions. Run from the repository folder: python -m unittest discover -s tests -v"""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import Deobfuscate_Web_Log as D  # noqa: E402


def deobfuscate(line):
    """The decoding steps of process_logs.py, in its order."""
    s = D.replaceChar(D.urldecode(line))
    s = D.urldecode(s)  # second pass for things like %2520
    s = D.replaceUnicodeChar(s)
    s = D.HexDecode(s, "0x")
    return D.HexDecode(s, "0X")


class UrlDecode(unittest.TestCase):
    def test_upper_and_lower_case_hex(self):
        # only upper-case hex was decoded before, so %2f and %3c stayed encoded
        self.assertEqual(D.urldecode("/a%2fb%2Fc"), "/a/b/c")
        self.assertEqual(D.urldecode("%3c%3E%3d"), "<>=")

    def test_nul_bytes_are_dropped(self):
        self.assertEqual(D.urldecode("a%00b"), "ab")
        self.assertEqual(deobfuscate("a%2500b"), "ab")

    def test_plus_is_a_space_when_the_text_has_none(self):
        self.assertEqual(D.urldecode("Shared+Sub+New"), "Shared Sub New")
        self.assertEqual(D.urldecode("a b+c"), "a b+c")

    def test_text_that_is_not_an_escape_is_kept(self):
        for s in ("100%", "%zz", "a%2", "%u201d", "no escapes"):
            self.assertEqual(D.urldecode(s), s)

    def test_utf8_runs_decode_as_one_character(self):
        # a run of escapes is UTF-8: U+201D, U+2028 and an emoji each come out as one character
        self.assertEqual(D.urldecode("%E2%80%9D"), "\u201d")
        self.assertEqual(D.urldecode("%e2%80%9d"), "\u201d")
        self.assertEqual(D.urldecode("/(X(A))/:%E2%80%9D,1)"), "/(X(A))/:\u201d,1)")
        self.assertEqual(D.urldecode("%E2%80%A8"), "\u2028")
        self.assertEqual(D.urldecode("%F0%9F%98%80"), "\U0001F600")

    def test_invalid_utf8_keeps_one_character_per_byte(self):
        # overlong, stray and cut-off bytes keep the Latin-1 form, so encoding tricks stay visible
        self.assertEqual(D.urldecode("%C0%AE%C0%AE/"), "\xc0\xae\xc0\xae/")
        self.assertEqual(D.urldecode("%C0%AF"), "\xc0\xaf")
        self.assertEqual(D.urldecode("%FF%2e"), "\xff.")
        self.assertEqual(D.urldecode("%e2%80"), "\xe2\x80")
        self.assertEqual(D.urldecode("%ED%A0%80"), "\xed\xa0\x80")  # UTF-16 surrogate in UTF-8

    def test_nul_inside_a_sequence_breaks_it(self):
        # a %00 slipped into a character must not glue its bytes back together
        self.assertEqual(D.urldecode("%E2%00%80%9D"), "\xe2\x80\x9d")

    def test_double_encoding_takes_both_passes(self):
        self.assertEqual(deobfuscate("%252e%252E"), "..")
        self.assertEqual(deobfuscate("/x%2523Const%2520P%253d1"), "/x#Const P=1")


class ReplaceUnicodeChar(unittest.TestCase):
    def test_text_after_an_escape_is_kept(self):
        # only the last 4 characters after each %uXXXX were kept before: "/x”efgh tail"
        self.assertEqual(D.replaceUnicodeChar("/x%u201Dabcdefgh%u2028tail"), "/x”abcdefgh tail")
        self.assertEqual(D.replaceUnicodeChar("%u0053hared%u0020Sub"), "Shared Sub")

    def test_short_remainders(self):
        # 1-3 characters after the escape were mixed with its hex digits before
        self.assertEqual(D.replaceUnicodeChar("%u0041b"), "Ab")
        self.assertEqual(D.replaceUnicodeChar("%u0041bcd"), "Abcd")

    def test_text_before_the_first_escape_is_not_hex(self):
        # "cafe" was read as the escape U+CAFE before
        self.assertEqual(D.replaceUnicodeChar("cafe%u2028"), "cafe ")

    def test_case_of_u_and_hex(self):
        self.assertEqual(D.replaceUnicodeChar("%U0041%u0042%u00e9"), "ABé")

    def test_incomplete_escapes_stay(self):
        # these raised UnicodeDecodeError ("truncated \uXXXX escape") before
        for s in ("%u12", "x%u", "%u", "%uzzzz", "%u12g4"):
            self.assertEqual(D.replaceUnicodeChar(s), s)
        self.assertEqual(D.replaceUnicodeChar("%u%u0041"), "%uA")

    def test_surrogate_pair_is_one_character(self):
        self.assertEqual(D.replaceUnicodeChar("%uD83D%uDE00!"), "\U0001f600!")

    def test_lone_surrogate_stays_encoded(self):
        # a lone surrogate cannot be written to the UTF-8 output
        self.assertEqual(D.replaceUnicodeChar("%uD83Dx"), "%uD83Dx")
        self.assertEqual(D.replaceUnicodeChar("%uDE00"), "%uDE00")
        "".join(D.replaceUnicodeChar(s) for s in ("%uD83Dx", "%uDE00")).encode("utf-8")

    def test_no_escape_is_unchanged(self):
        self.assertEqual(D.replaceUnicodeChar("plain /path?q=1"), "plain /path?q=1")


class HexDecode(unittest.TestCase):
    def test_hex_literal_becomes_text(self):
        self.assertEqual(D.HexDecode("declare @s varchar(9) set @s=0x73656c656374", "0x"),
                         "declare @s varchar(9) set @s=select")

    def test_each_byte_is_one_character(self):
        # 0x5C78 is the bytes \x; they were decoded as a Python escape before, which raised UnicodeDecodeError
        self.assertEqual(D.HexDecode("declare @s varchar(9) set @s=0x5C78", "0x"), "declare @s varchar(9) set @s=\\x")
        self.assertEqual(D.HexDecode("declare @s varchar(9) set @s=0xE9", "0x"), "declare @s varchar(9) set @s=\xe9")

    def test_needs_a_declare_set_statement(self):
        self.assertEqual(D.HexDecode("/img?id=0x41", "0x"), "/img?id=0x41")


class ReplaceChar(unittest.TestCase):
    def test_chr_and_char_in_one_text(self):
        # only CHR( was decoded before when the text had both
        self.assertEqual(D.replaceChar("a=CHR(65)+CHAR(66)b"), "a=A+Bb")
        self.assertEqual(D.replaceChar("CHR(113)||CHR(106)"), "q||j")

    def test_any_case(self):
        self.assertEqual(D.replaceChar("x=char(65)y"), "x=Ay")
        self.assertEqual(D.replaceChar("ChR(113)||chr(106)"), "q||j")

    def test_nchar(self):
        # "N" was kept in front of the character before: "=NA"
        self.assertEqual(D.replaceChar("=NCHAR(65)"), "=A")

    def test_at_the_end_of_the_text(self):
        # "CHAR(" was dropped before: "x=65)"
        self.assertEqual(D.replaceChar("x=CHAR(65)"), "x=A")

    def test_text_that_is_not_a_call_is_kept(self):
        # "CHAR(" was dropped before: "select ascii) from t", "65,66)"
        for s in ("select CHAR(ascii) from t", "CHAR(65,66)", "CHAR( 65 )", "CHAR(", "CHAR()x", "char(65"):
            self.assertEqual(D.replaceChar(s), s)

    def test_type_names_are_not_calls(self):
        # VARCHAR(9) became "VAR" and a tab before
        for s in ("declare @s VARCHAR(9) set", "nvarchar(65)", "xNCHAR(65)y", "my_char(65)"):
            self.assertEqual(D.replaceChar(s), s)

    def test_numbers_that_are_not_characters_are_kept(self):
        # CHAR(0) became "0)" before; a NUL is not written (urldecode drops %00 too)
        self.assertEqual(D.replaceChar("CHAR(300)z"), "CHAR(300)z")
        self.assertEqual(D.replaceChar("x=CHAR(0)y"), "x=CHAR(0)y")
        self.assertEqual(D.replaceChar("CHAR(256)"), "Ā")

    def test_no_call_is_unchanged(self):
        self.assertEqual(D.replaceChar("plain /path?q=1"), "plain /path?q=1")


class Pipeline(unittest.TestCase):
    def test_nemesiis_payload(self):
        # the NemesIIS (CVE-2026-142748) request path, %u-encoded
        self.assertEqual(deobfuscate("/x%u201D%u0053hared+Sub+New()%u2028"), "/x”Shared Sub New() ")

    def test_char_function(self):
        self.assertEqual(deobfuscate("a=CHAR(65)+CHAR(66)b"), "a=A Bb")


if __name__ == "__main__":
    unittest.main()


class MakeVisible(unittest.TestCase):
    def test_hidden_characters_become_escapes(self):
        self.assertEqual(D.makeVisible("a\u202eb"), "a\\u202Eb")          # right-to-left override
        self.assertEqual(D.makeVisible("x\u200by\ufeff"), "x\\u200By\\uFEFF")  # zero-width space, BOM
        self.assertEqual(D.makeVisible("1)\u2028Sub"), "1)\\u2028Sub")    # line separator
        self.assertEqual(D.makeVisible("\x85\x1b\x7f"), "\\u0085\\u001B\\u007F")
        self.assertEqual(D.makeVisible("tag\U000E0041"), "tag\\U000E0041")

    def test_visible_text_is_left_alone(self):
        for s in ("plain /a/b?c=d", "tab\tcr\rlf\n", "\u201cquote\u201d", "\xc0\xae", "caf\xe9 \u65e5\u672c", "\U0001F600"):
            self.assertEqual(D.makeVisible(s), s)

    def test_decoded_payload_shows_its_separator(self):
        self.assertEqual(D.makeVisible(D.urldecode("/(X(A))/:%E2%80%9D,1)%E2%80%A8Sub")), "/(X(A))/:\u201d,1)\\u2028Sub")

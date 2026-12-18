"""process_logs.py run on generated logs: every line is written, decoded, and no input stops the run."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "process_logs.py")
EXAMPLES = os.path.join(ROOT, "Example_Logs")


def clf(second, path):
    return '10.0.0.1 - - [13/Dec/2026:10:00:%02d +0000] "GET %s HTTP/1.1" 200 1' % (second, path)


class ProcessLogs(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)

    def run_script(self, text, *options):
        inp = os.path.join(self.tmp, "access.log")
        out = os.path.join(self.tmp, "access.log.processed")
        with open(inp, "w", encoding="utf-8", newline="") as f:
            f.write(text)
        # a Windows code page for the default encoding, as on a Windows PC without UTF-8 mode
        env = dict(os.environ, PYTHONUTF8="0", PYTHONIOENCODING="")
        proc = subprocess.run([sys.executable, SCRIPT, "-i", inp, "-o", out] + list(options), cwd=self.tmp, env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
                              encoding="utf-8", errors="replace")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with open(out, encoding="utf-8") as f:
            text = f.read()
        # split on "\n" only: str.splitlines() also splits on U+2028, which stays in the output
        lines = text[:-1].split("\n") if text.endswith("\n") else text.split("\n")
        return out, lines

    def test_every_line_is_written(self):
        # each of these lines raised UnicodeDecodeError before, which stopped the run and lost the rest of the file
        lines = [clf(1, "/first"),
                 clf(2, "/a%u%u0041"),
                 clf(3, "/q?x=declare+@s+varchar(9)+set+@s=0x5C78"),
                 clf(4, "/next"),
                 '10.0.0.1 - - [13/Dec/2026:10:00:05 +0000] "GET /x?q=%u12']  # the file ends without a newline
        out, written = self.run_script("\n".join(lines), "-l")
        self.assertEqual(len(written), len(lines))
        self.assertIn("/a%uA ", written[1])
        self.assertIn("set+@s=\\x ", written[2])  # "+" stays: the line has spaces
        self.assertIn("/next", written[3])
        self.assertTrue(written[4].endswith("/x?q=%u12"))

    def test_lower_case_hex_and_unicode_escapes_are_decoded(self):
        _, written = self.run_script("\n".join([clf(1, "/a%2fb%3cscript%3e"),
                                                clf(2, "/x%u201Dabcdefgh%u2028tail")]) + "\n")
        self.assertIn("/a/b<script> HTTP/1.1", written[0])
        # only the last 4 characters after each escape were kept before: '/x”efgh 0 1'
        # the decoded U+2028 is written as the text \\u2028, so it cannot break or hide the line
        self.assertIn("/x”abcdefgh\\u2028tail HTTP/1.1\" 200 1", written[1])

    def test_interesting_file_takes_any_character(self):
        # IIS logs the request path decoded, so characters such as U+2028 are in the log itself. The .interesting
        # file was opened in the default encoding (cp1252 on Windows) and writing such a line raised
        # UnicodeEncodeError
        iis = ["2026-12-13 10:00:00 W3SVC1 10.0.0.2 GET /x” a%2Fb - 443 - 1.2.3.4 - - 200 0 0 1",
               "2026-12-13 10:00:01 W3SVC1 10.0.0.2 GET /plain - 443 - 1.2.3.4 - - 200 0 0 1"]
        out, written = self.run_script("\n".join(iis) + "\n", "-l")
        self.assertEqual(len(written), 2)
        self.assertIn("/x”\\u2028a/b ", written[0])  # the .interesting copy below keeps the raw character
        with open(out + ".interesting", encoding="utf-8") as f:
            self.assertEqual(f.read(), iis[0] + "\n")

    def test_example_log_matches_its_processed_files(self):
        # Example_Logs holds the output of the current code: regenerate it when the decoding changes
        out = os.path.join(self.tmp, "access.log.processed")
        subprocess.run([sys.executable, SCRIPT, "-i", os.path.join(EXAMPLES, "access.log"), "-o", out, "-l"],
                       cwd=self.tmp, check=True)
        for name in ("access.log.processed", "access.log.processed.interesting"):
            with open(os.path.join(self.tmp, name), "rb") as f:
                generated = f.read().replace(b"\r\n", b"\n")
            with open(os.path.join(EXAMPLES, name), "rb") as f:
                committed = f.read().replace(b"\r\n", b"\n")
            self.assertTrue(generated == committed, name + " differs from the output of process_logs.py")


if __name__ == "__main__":
    unittest.main()

"""
╔══════════════════════════════════════════════════════════════════════════════╗
║  Quantum Cypher — Forensic Engine Test Suite                               ║
║  Validates all six analysis modules and the unified ForensicReport.        ║
╚══════════════════════════════════════════════════════════════════════════════╝
"""

import io
import os
import struct
import sys
import unittest

import numpy as np
from PIL import Image

# Ensure the project root is importable.
sys.path.insert(0, os.path.dirname(__file__))

from image_forensic_engine import (
    ForensicEngine,
    ForensicReport,
    _detect_image_format,
    _scan_eof,
    _scan_magic_bytes,
    _analyze_lsb,
    _analyze_entropy,
    _analyze_chi_square,
    _analyze_lsb_runs,
    _shannon_entropy,
)


# ═══════════════════════════════════════════════════════════════════════════════
# Helper — Synthetic Image Generators
# ═══════════════════════════════════════════════════════════════════════════════

def _make_clean_image(width: int = 200, height: int = 200) -> bytes:
    """
    Create a simple gradient PNG in memory and return its raw bytes.
    Gradient images have biased LSBs and natural correlation patterns,
    so they should be classified as Safe.
    """
    arr = np.zeros((height, width, 3), dtype=np.uint8)
    # Horizontal red gradient + vertical green gradient.
    for y in range(height):
        for x in range(width):
            arr[y, x, 0] = int(x / width * 255)
            arr[y, x, 1] = int(y / height * 255)
            arr[y, x, 2] = 128
    img = Image.fromarray(arr)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _make_image_with_appended_zip(width: int = 100, height: int = 100) -> bytes:
    """
    Create a valid PNG and append a fake ZIP header after the IEND chunk.
    The EOF scanner and Magic Bytes scanner should both fire.
    """
    raw = _make_clean_image(width, height)
    # Append a ZIP signature + some garbage bytes.
    injected = b"PK\x03\x04" + b"\x00" * 256
    return raw + injected


def _make_lsb_stego_image(width: int = 200, height: int = 200) -> bytes:
    """
    Create an image whose LSB plane is artificially balanced to ~50/50,
    simulating LSB steganography.
    """
    rng = np.random.RandomState(42)
    arr = np.zeros((height, width, 3), dtype=np.uint8)
    # Base gradient.
    for y in range(height):
        for x in range(width):
            arr[y, x, 0] = int(x / width * 255)
            arr[y, x, 1] = int(y / height * 255)
            arr[y, x, 2] = 128
    # Overwrite LSBs with random bits → perfect 50/50 balance.
    random_bits = rng.randint(0, 2, size=(height, width, 3), dtype=np.uint8)
    arr = (arr & 0xFE) | random_bits
    img = Image.fromarray(arr)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _make_jpeg_image(width: int = 100, height: int = 100) -> bytes:
    """Create a simple JPEG in memory."""
    arr = np.full((height, width, 3), 180, dtype=np.uint8)
    img = Image.fromarray(arr)
    buf = io.BytesIO()
    img.save(buf, format="JPEG")
    return buf.getvalue()


def _make_bmp_image(width: int = 100, height: int = 100) -> bytes:
    """Create a simple BMP in memory."""
    arr = np.full((height, width, 3), 100, dtype=np.uint8)
    img = Image.fromarray(arr)
    buf = io.BytesIO()
    img.save(buf, format="BMP")
    return buf.getvalue()


# ═══════════════════════════════════════════════════════════════════════════════
# Test Cases
# ═══════════════════════════════════════════════════════════════════════════════

class TestFormatDetection(unittest.TestCase):
    """Verify _detect_image_format correctly identifies PNG, JPEG, BMP."""

    def test_png(self):
        raw = _make_clean_image()
        self.assertEqual(_detect_image_format(raw), "PNG")

    def test_jpeg(self):
        raw = _make_jpeg_image()
        self.assertEqual(_detect_image_format(raw), "JPEG")

    def test_bmp(self):
        raw = _make_bmp_image()
        self.assertEqual(_detect_image_format(raw), "BMP")

    def test_unknown(self):
        self.assertEqual(_detect_image_format(b"\x00\x00\x00"), "UNKNOWN")


class TestEOFScanner(unittest.TestCase):
    """Module 1 — EOF Scanner."""

    def test_clean_png_no_eof_anomaly(self):
        raw = _make_clean_image()
        anomalies = _scan_eof(raw, "PNG")
        self.assertEqual(len(anomalies), 0, "Clean PNG should have no EOF anomalies")

    def test_png_with_trailing_data(self):
        raw = _make_clean_image() + b"\x00" * 100
        anomalies = _scan_eof(raw, "PNG")
        self.assertGreater(len(anomalies), 0, "Trailing data after IEND must be flagged")
        self.assertEqual(anomalies[0].module, "EOF Scanner")
        self.assertEqual(anomalies[0].severity, "CRITICAL")

    def test_jpeg_with_trailing_data(self):
        raw = _make_jpeg_image() + b"\xDE\xAD\xBE\xEF"
        anomalies = _scan_eof(raw, "JPEG")
        self.assertGreater(len(anomalies), 0)

    def test_bmp_with_trailing_data(self):
        raw = _make_bmp_image() + b"\x00" * 50
        anomalies = _scan_eof(raw, "BMP")
        self.assertGreater(len(anomalies), 0)


class TestMagicBytesScanner(unittest.TestCase):
    """Module 2 — Magic Bytes Scanner."""

    def test_clean_image_no_magic(self):
        raw = _make_clean_image()
        anomalies = _scan_magic_bytes(raw, "PNG")
        self.assertEqual(len(anomalies), 0, "Clean image should contain no magic sigs")

    def test_injected_zip_detected(self):
        raw = _make_image_with_appended_zip()
        anomalies = _scan_magic_bytes(raw, "PNG")
        types_found = [a.message for a in anomalies]
        self.assertTrue(
            any("ZIP" in m for m in types_found),
            "Injected ZIP signature must be detected",
        )

    def test_injected_pdf_detected(self):
        raw = _make_clean_image() + b"%PDF-1.4 fake document"
        anomalies = _scan_magic_bytes(raw, "PNG")
        self.assertTrue(any("PDF" in a.message for a in anomalies))

    def test_injected_exe_detected(self):
        raw = _make_clean_image() + b"MZ" + b"\x00" * 100
        anomalies = _scan_magic_bytes(raw, "PNG")
        self.assertTrue(any("EXE" in a.message for a in anomalies))

    def test_injected_rar_detected(self):
        raw = _make_clean_image() + b"Rar!\x1a\x07\x00" + b"\x00" * 50
        anomalies = _scan_magic_bytes(raw, "PNG")
        self.assertTrue(any("RAR" in a.message for a in anomalies))


class TestLSBAnalysis(unittest.TestCase):
    """Module 3 — LSB Bit-Plane Analysis."""

    def test_gradient_image_is_not_anomalous(self):
        """A gradient image should have biased LSBs → few or no anomalies."""
        raw = _make_clean_image(200, 200)
        img = Image.open(io.BytesIO(raw)).convert("RGB")
        pixels = np.array(img, dtype=np.uint8)
        anomalies, metrics = _analyze_lsb(pixels)
        total_score = sum(a.score for a in anomalies)
        self.assertLess(total_score, 10, "Gradient image LSBs should not be anomalous")

    def test_stego_image_is_anomalous(self):
        """Randomised LSBs should trigger high anomaly scores."""
        raw = _make_lsb_stego_image(200, 200)
        img = Image.open(io.BytesIO(raw)).convert("RGB")
        pixels = np.array(img, dtype=np.uint8)
        anomalies, metrics = _analyze_lsb(pixels)
        total_score = sum(a.score for a in anomalies)
        self.assertGreater(total_score, 5, "Randomised LSBs must score high")


class TestShannonEntropy(unittest.TestCase):
    """Module 4 — Shannon Entropy."""

    def test_entropy_of_uniform_bytes(self):
        """Perfectly uniform data → entropy ≈ 8.0."""
        data = np.arange(256, dtype=np.uint8)
        data = np.tile(data, 100)  # repeat to get large sample
        ent = _shannon_entropy(data)
        self.assertAlmostEqual(ent, 8.0, places=1)

    def test_entropy_of_constant_bytes(self):
        """All-same bytes → entropy = 0."""
        data = np.full(1000, 42, dtype=np.uint8)
        ent = _shannon_entropy(data)
        self.assertAlmostEqual(ent, 0.0, places=5)

    def test_gradient_image_reasonable_entropy(self):
        raw = _make_clean_image()
        img = Image.open(io.BytesIO(raw)).convert("RGB")
        pixels = np.array(img, dtype=np.uint8)
        anomalies, metrics = _analyze_entropy(pixels, raw)
        # Gradient PNG should not trigger extreme entropy warnings.
        total_score = sum(a.score for a in anomalies)
        self.assertLess(total_score, 15)


class TestChiSquare(unittest.TestCase):
    """Module 5 — Chi-Square Test."""

    def test_stego_image_has_chi_anomalies(self):
        """Randomised LSBs should equalise PoVs → high p-value."""
        raw = _make_lsb_stego_image(200, 200)
        img = Image.open(io.BytesIO(raw)).convert("RGB")
        pixels = np.array(img, dtype=np.uint8)
        anomalies, metrics = _analyze_chi_square(pixels)
        # At least one channel should trigger.
        self.assertGreater(len(anomalies), 0, "Stego image should trigger χ² anomaly")


class TestLSBRuns(unittest.TestCase):
    """Module 6 — LSB Runs Test."""

    def test_stego_image_has_runs_anomalies(self):
        raw = _make_lsb_stego_image(200, 200)
        img = Image.open(io.BytesIO(raw)).convert("RGB")
        pixels = np.array(img, dtype=np.uint8)
        anomalies, metrics = _analyze_lsb_runs(pixels)
        self.assertGreater(len(anomalies), 0, "Stego image should trigger runs anomaly")


class TestForensicEngineIntegration(unittest.TestCase):
    """End-to-end integration tests on ForensicEngine."""

    def setUp(self):
        self.engine = ForensicEngine()

    def _analyze_raw(self, raw: bytes) -> ForensicReport:
        """Helper to analyse raw image bytes via the PIL pathway."""
        img = Image.open(io.BytesIO(raw))
        return self.engine.analyze_pil(img, raw)

    def test_clean_image_is_safe(self):
        report = self._analyze_raw(_make_clean_image())
        self.assertEqual(report.risk_level, "Safe")
        self.assertLess(report.score, 30)

    def test_injected_zip_is_critical(self):
        report = self._analyze_raw(_make_image_with_appended_zip())
        self.assertIn(report.risk_level, ("Critical", "Suspicious"))
        self.assertGreaterEqual(report.score, 30)
        # Verify anomalies mention ZIP.
        msgs = " ".join(a.message for a in report.anomalies)
        self.assertIn("ZIP", msgs)

    def test_stego_image_is_suspicious_or_critical(self):
        report = self._analyze_raw(_make_lsb_stego_image())
        self.assertIn(report.risk_level, ("Suspicious", "Critical"))
        self.assertGreaterEqual(report.score, 30)

    def test_report_structure(self):
        """Verify the ForensicReport has all required attributes."""
        report = self._analyze_raw(_make_clean_image())
        self.assertIn(report.risk_level, ("Safe", "Suspicious", "Critical"))
        self.assertIsInstance(report.score, int)
        self.assertIsInstance(report.anomalies, list)
        self.assertIsInstance(report.metrics, dict)
        self.assertIsInstance(report.summary, str)

    def test_to_dict(self):
        """Verify to_dict() returns a well-formed dictionary."""
        report = self._analyze_raw(_make_clean_image())
        d = report.to_dict()
        self.assertIn("risk_level", d)
        self.assertIn("score", d)
        self.assertIn("anomalies", d)
        self.assertIn("metrics", d)
        self.assertIn("summary", d)

    def test_jpeg_format(self):
        """JPEG images should be analysable without errors."""
        report = self._analyze_raw(_make_jpeg_image())
        self.assertIn(report.risk_level, ("Safe", "Suspicious", "Critical"))

    def test_bmp_format(self):
        """BMP images should be analysable without errors."""
        report = self._analyze_raw(_make_bmp_image())
        self.assertIn(report.risk_level, ("Safe", "Suspicious", "Critical"))


class TestSteganoDetection(unittest.TestCase):
    """Integration tests for detecting stegano-encoded (hidden text/file) images."""

    def setUp(self):
        self.engine = ForensicEngine()

    def _hide_and_analyze(self, message: str, width=200, height=200):
        """Hide a message using stegano LSB and run forensic analysis."""
        from stegano import lsb as steg_lsb

        arr = np.zeros((height, width, 3), dtype=np.uint8)
        for y in range(height):
            for x in range(width):
                arr[y, x, 0] = int(x / width * 255)
                arr[y, x, 1] = int(y / height * 255)
                arr[y, x, 2] = 128
        clean_img = Image.fromarray(arr)
        stego = steg_lsb.hide(clean_img, message)
        buf = io.BytesIO()
        stego.save(buf, format="PNG")
        raw = buf.getvalue()
        return self.engine.analyze_pil(Image.open(io.BytesIO(raw)), raw)

    def test_stegano_hidden_short_text(self):
        """Short hidden text must be detected as Suspicious or Critical."""
        report = self._hide_and_analyze("Hello World")
        self.assertIn(report.risk_level, ("Suspicious", "Critical"),
                      f"Hidden text scored {report.score}/100 but was '{report.risk_level}'")

    def test_stegano_hidden_long_text(self):
        """Longer hidden text must be detected."""
        report = self._hide_and_analyze("Secret " * 50)
        self.assertIn(report.risk_level, ("Suspicious", "Critical"))
        self.assertGreaterEqual(report.score, 10)

    def test_stegano_encrypted_payload(self):
        """Encrypted + base64 data (simulating app.py encode flow) must be detected."""
        import base64, hashlib
        from cryptography.fernet import Fernet

        key = base64.urlsafe_b64encode(hashlib.sha256(b"password").digest())
        secret = b"text:This is hidden data"
        encrypted = Fernet(key).encrypt(secret)
        payload = base64.b64encode(encrypted).decode()
        report = self._hide_and_analyze(payload)
        self.assertIn(report.risk_level, ("Suspicious", "Critical"),
                      f"Encrypted payload scored {report.score}/100 but was '{report.risk_level}'")

    def test_clean_image_remains_safe(self):
        """Clean gradient image must still be classified as Safe after threshold changes."""
        raw = _make_clean_image(200, 200)
        report = self.engine.analyze_pil(Image.open(io.BytesIO(raw)), raw)
        self.assertEqual(report.risk_level, "Safe",
                         f"Clean image should be Safe but scored {report.score}/100")


if __name__ == "__main__":
    unittest.main(verbosity=2)

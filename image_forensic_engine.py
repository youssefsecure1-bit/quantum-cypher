"""
╔══════════════════════════════════════════════════════════════════════════════╗
║  Quantum Cypher — Image Forensic Analysis Engine                           ║
║  Version : 2.0.0                                                           ║
║  Author  : Quantum Cypher Research Division                                ║
║  Version : 2.1.0                                                          ║
║  Purpose : Detect steganography (hidden text) and file injection (hidden   ║
║            files) within PNG, JPEG, and BMP images using structural and    ║
║            statistical analysis techniques.                                ║
╚══════════════════════════════════════════════════════════════════════════════╝

Modules
-------
1. EOF (End-Of-File) Structural Scanner
     → Detects trailing data after the image's legitimate termination marker.
2. Magic Bytes / File-Signature Scanner
     → Identifies ZIP, PDF, EXE, RAR, 7z and GIF headers embedded in raw bytes.
3. LSB Bit-Plane Analysis
     → Measures the 0/1 balance in the least-significant bit of each colour
       channel; perfectly balanced LSBs are a hallmark of LSB steganography.
4. Shannon Entropy Analyser
     → Computes per-block entropy and flags regions whose entropy exceeds 7.5
       (near-random), which typically indicates encrypted / compressed payloads.
5. Chi-Square (χ²) Statistical Test
     → Compares pixel-value pair frequencies against the expected natural
       distribution using ``scipy.stats.chisquare``.
6. LSB Runs Test
     → Measures sequential LSB transition rate to detect pseudo-random data
       written by steganographic encoders.
7. Sequential Region LSB Scanner
     → Splits the image into leading and trailing regions and compares
       LSB balance and transition rate between them to detect sequential
       LSB embedding (e.g. stegano-style encoders that write data from
       the first pixel onward).
8. Stegano Payload Detector
     → Extracts LSBs from the first N pixels and checks for valid
       encoded character patterns and null-byte stop markers that are
       characteristic of steganographic encoders like ``stegano``.


Public API
----------
    engine = ForensicEngine()
    report = engine.analyze("suspect.png")   # returns ForensicReport dict
    report = engine.analyze_pil(pil_image)   # PIL Image object variant
"""

from __future__ import annotations

import io
import math
import os
import struct
import logging
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple, Union

import numpy as np
from PIL import Image

# Scipy is optional — graceful degradation if absent.
try:
    from scipy.stats import chi2 as scipy_chi2_dist
    HAS_SCIPY = True
except ImportError:
    HAS_SCIPY = False

# ─────────────────────────────────────────────────────────────────────────────
# Logging Configuration
# ─────────────────────────────────────────────────────────────────────────────
logger = logging.getLogger("ForensicEngine")
logger.setLevel(logging.DEBUG)
if not logger.handlers:
    _handler = logging.StreamHandler()
    _handler.setFormatter(logging.Formatter(
        "[%(levelname)s] %(name)s — %(message)s"
    ))
    logger.addHandler(_handler)


# ═══════════════════════════════════════════════════════════════════════════════
# Constants & Configuration
# ═══════════════════════════════════════════════════════════════════════════════

# Maximum pixel area before the engine downsamples for statistical tests.
MAX_PIXELS_FOR_STATS: int = 1024 * 1024  # 1 Mega-pixel

# Block size (in pixels) used by the Shannon entropy scanner.
ENTROPY_BLOCK_SIZE: int = 64

# Entropy threshold — blocks exceeding this are flagged as high-randomness.
ENTROPY_THRESHOLD: float = 7.5

# ── Magic byte signatures to search for inside the raw image data ───────────
MAGIC_SIGNATURES: Dict[str, List[bytes]] = {
    "ZIP":  [b"PK\x03\x04", b"PK\x05\x06"],
    "PDF":  [b"%PDF"],
    "EXE":  [b"MZ"],
    "RAR":  [b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01\x00"],
    "7Z":   [b"\x37\x7a\xbc\xaf\x27\x1c"],
    "GIF":  [b"GIF87a", b"GIF89a"],
}

# ── Known image EOF markers ─────────────────────────────────────────────────
PNG_IEND = b"IEND"           # 4-byte chunk type inside the 12-byte IEND chunk
JPEG_EOI = b"\xff\xd9"       # JPEG End-Of-Image marker
BMP_HEADER_SIZE_OFFSET = 2   # Offset to the 4-byte file-size field in BMP


# ═══════════════════════════════════════════════════════════════════════════════
# Data Structures
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class Anomaly:
    """Single anomaly detected by one of the analysis modules."""
    module: str          # e.g. "EOF Scanner", "Magic Bytes", …
    severity: str        # "INFO", "WARNING", "CRITICAL"
    message: str         # Human-readable description
    score: float = 0.0   # Contribution to the total risk score


@dataclass
class ForensicReport:
    """
    Unified analysis report returned by ``ForensicEngine.analyze()``.

    Attributes
    ----------
    risk_level : str
        One of ``"Safe"``, ``"Suspicious"``, ``"Critical"``.
    score : int
        Aggregate risk score in [0, 100].
    anomalies : list[Anomaly]
        Every anomaly detected across all modules.
    metrics : dict
        Per-module raw metric values (useful for downstream tooling).
    summary : str
        Human-readable narrative of the findings.
    """
    risk_level: str = "Safe"
    score: int = 0
    anomalies: List[Anomaly] = field(default_factory=list)
    metrics: Dict[str, object] = field(default_factory=dict)
    summary: str = ""

    # ── Serialisation helper ────────────────────────────────────────────
    def to_dict(self) -> dict:
        """Return a JSON-safe dictionary representation."""
        return {
            "risk_level": self.risk_level,
            "score": self.score,
            "anomalies": [
                {
                    "module": a.module,
                    "severity": a.severity,
                    "message": a.message,
                    "score": a.score,
                }
                for a in self.anomalies
            ],
            "metrics": self.metrics,
            "summary": self.summary,
        }


# ═══════════════════════════════════════════════════════════════════════════════
# Analysis Modules  (each returns a list of Anomaly objects)
# ═══════════════════════════════════════════════════════════════════════════════

def _detect_image_format(raw: bytes) -> str:
    """
    Identify the image format from the first few bytes (magic header).

    Returns
    -------
    str
        ``"PNG"``, ``"JPEG"``, ``"BMP"``, or ``"UNKNOWN"``.
    """
    if raw[:8] == b"\x89PNG\r\n\x1a\n":
        return "PNG"
    if raw[:2] == b"\xff\xd8":
        return "JPEG"
    if raw[:2] == b"BM":
        return "BMP"
    return "UNKNOWN"


# ─────────────────────────────────────────────────────────────────────────────
# Module 1 — EOF (End-Of-File) Structural Scanner                  [max 25 pts]
# ─────────────────────────────────────────────────────────────────────────────

def _scan_eof(raw: bytes, fmt: str) -> List[Anomaly]:
    """
    Detect data appended *after* the image's legitimate termination marker.

    PNG  → scans for the IEND chunk; any bytes after the trailing CRC count.
    JPEG → scans for the last ``0xFF 0xD9`` (EOI) marker.
    BMP  → reads the declared file-size from the header and compares.

    Parameters
    ----------
    raw : bytes
        The complete file content.
    fmt : str
        Image format string (``"PNG"``, ``"JPEG"``, ``"BMP"``).

    Returns
    -------
    list[Anomaly]
        Anomalies found (may be empty).
    """
    anomalies: List[Anomaly] = []

    try:
        if fmt == "PNG":
            # The IEND chunk is 12 bytes: 4-byte length (0x00000000) +
            # 4-byte type ("IEND") + 4-byte CRC.
            iend_pos = raw.rfind(b"IEND")
            if iend_pos != -1:
                # 4 bytes after "IEND" = CRC → legitimate end
                eof_pos = iend_pos + 4 + 4  # type + CRC
                trailing = len(raw) - eof_pos
                if trailing > 0:
                    anomalies.append(Anomaly(
                        module="EOF Scanner",
                        severity="CRITICAL",
                        message=(
                            f"PNG: {trailing:,} bytes detected after IEND chunk. "
                            f"Data has been appended beyond the image terminator."
                        ),
                        score=min(25, 15 + trailing // 1024),  # cap at 25
                    ))

        elif fmt == "JPEG":
            # The *last* occurrence of FFD9 marks the real end of image.
            eoi_pos = raw.rfind(JPEG_EOI)
            if eoi_pos != -1:
                trailing = len(raw) - (eoi_pos + 2)
                if trailing > 0:
                    anomalies.append(Anomaly(
                        module="EOF Scanner",
                        severity="CRITICAL",
                        message=(
                            f"JPEG: {trailing:,} bytes detected after EOI (0xFFD9). "
                            f"Potential injected payload."
                        ),
                        score=min(25, 15 + trailing // 1024),
                    ))

        elif fmt == "BMP":
            if len(raw) >= 6:
                declared_size = struct.unpack_from("<I", raw, BMP_HEADER_SIZE_OFFSET)[0]
                if len(raw) > declared_size:
                    trailing = len(raw) - declared_size
                    anomalies.append(Anomaly(
                        module="EOF Scanner",
                        severity="CRITICAL",
                        message=(
                            f"BMP: Actual file size ({len(raw):,} B) exceeds "
                            f"declared header size ({declared_size:,} B) by "
                            f"{trailing:,} bytes."
                        ),
                        score=min(25, 15 + trailing // 1024),
                    ))

    except Exception as exc:
        logger.warning("EOF scanner encountered an error: %s", exc)

    return anomalies


# ─────────────────────────────────────────────────────────────────────────────
# Module 2 — Magic Bytes / File-Signature Scanner                  [max 25 pts]
# ─────────────────────────────────────────────────────────────────────────────

def _scan_magic_bytes(raw: bytes, fmt: str) -> List[Anomaly]:
    """
    Search the raw image bytes for known file signatures that should *not*
    exist inside legitimate image data (ZIP, PDF, EXE, RAR, 7z, GIF-in-PNG).

    To reduce false positives the scanner skips matches in the first 16 bytes
    (which are part of the image's own header) and, for JPEG files, ignores
    matches before the EOI marker.

    Parameters
    ----------
    raw : bytes
        The complete file content.
    fmt : str
        Image format string.

    Returns
    -------
    list[Anomaly]
        One anomaly per *distinct* signature type found.
    """
    anomalies: List[Anomaly] = []

    # Determine the safe-skip boundary (avoid the image's own header area).
    skip = 16
    if fmt == "JPEG":
        # For JPEGs, we only care about signatures after the EOI.
        eoi_pos = raw.rfind(JPEG_EOI)
        if eoi_pos != -1:
            skip = max(skip, eoi_pos + 2)

    for sig_name, patterns in MAGIC_SIGNATURES.items():
        # Skip GIF signatures when the image itself is not relevant
        # (we only flag GIF inside PNG/BMP/JPEG — not GIF files themselves).
        for pattern in patterns:
            pos = raw.find(pattern, skip)
            if pos != -1:
                anomalies.append(Anomaly(
                    module="Magic Bytes Scanner",
                    severity="CRITICAL",
                    message=(
                        f"Hidden File Signature Found: {sig_name} "
                        f"(at offset 0x{pos:08X}, pattern {pattern!r})"
                    ),
                    score=25,  # any hidden file = max structural score
                ))
                break  # one hit per signature type is enough

    return anomalies


# ─────────────────────────────────────────────────────────────────────────────
# Module 3 — LSB Bit-Plane Analysis                                [max 15 pts]
# ─────────────────────────────────────────────────────────────────────────────

def _analyze_lsb(pixels: np.ndarray) -> Tuple[List[Anomaly], Dict]:
    """
    Inspect the Least Significant Bit distribution of each colour channel.

    Natural images exhibit biased LSB distributions that correlate with
    content edges and gradients.  LSB steganography overwrites these bits
    with message data, producing a near-perfect 50/50 balance.

    Parameters
    ----------
    pixels : np.ndarray
        Shape ``(H, W, 3)`` uint8 pixel array (RGB).

    Returns
    -------
    anomalies : list[Anomaly]
    metrics   : dict   – per-channel balance values.
    """
    anomalies: List[Anomaly] = []
    channel_names = ("Red", "Green", "Blue")
    balances: Dict[str, float] = {}
    channel_scores: List[float] = []

    for ch_idx, ch_name in enumerate(channel_names):
        lsb_plane = (pixels[:, :, ch_idx] & 1).flatten()
        ones_ratio = float(np.mean(lsb_plane))
        balance = abs(0.5 - ones_ratio)
        balances[ch_name] = round(balance, 6)

        # Scoring — the closer to 0 the balance, the more suspicious.
        if balance < 0.005:
            # Almost mathematically perfect 50/50 → very strong indicator
            ch_score = 5.0
            anomalies.append(Anomaly(
                module="LSB Bit-Plane",
                severity="CRITICAL",
                message=(
                    f"Non-natural LSB Balance in {ch_name} channel: "
                    f"balance={balance:.6f} (near-perfect 50/50 split)"
                ),
                score=ch_score,
            ))
        elif balance < 0.02:
            ch_score = 4.0
            anomalies.append(Anomaly(
                module="LSB Bit-Plane",
                severity="WARNING",
                message=(
                    f"Suspicious LSB balance in {ch_name} channel: "
                    f"balance={balance:.6f}"
                ),
                score=ch_score,
            ))
        elif balance < 0.05:
            ch_score = 2.0
            anomalies.append(Anomaly(
                module="LSB Bit-Plane",
                severity="INFO",
                message=(
                    f"Slightly unusual LSB balance in {ch_name} channel: "
                    f"balance={balance:.6f}"
                ),
                score=ch_score,
            ))
        else:
            ch_score = 0.0

        channel_scores.append(ch_score)

    metrics = {
        "lsb_balance_per_channel": balances,
        "lsb_balance_avg": round(float(np.mean(list(balances.values()))), 6),
    }

    return anomalies, metrics


# ─────────────────────────────────────────────────────────────────────────────
# Module 4 — Shannon Entropy Analyser                              [max 15 pts]
# ─────────────────────────────────────────────────────────────────────────────

def _shannon_entropy(data: np.ndarray) -> float:
    """
    Compute Shannon entropy (bits) for a 1-D array of byte values.

    H = -Σ p(x) · log₂(p(x))

    Maximum entropy for byte data is 8.0 (perfectly uniform distribution).
    """
    if data.size == 0:
        return 0.0
    # Count occurrences of each byte value (0–255).
    _, counts = np.unique(data, return_counts=True)
    probs = counts / data.size
    # Avoid log2(0) by filtering zero-probability entries.
    probs = probs[probs > 0]
    return float(-np.sum(probs * np.log2(probs)))


def _analyze_entropy(pixels: np.ndarray, raw: bytes) -> Tuple[List[Anomaly], Dict]:
    """
    Calculate Shannon Entropy across the image in fixed-size blocks and
    also over the raw file bytes.

    High-entropy blocks (> ``ENTROPY_THRESHOLD``) indicate encrypted or
    compressed data that is atypical for natural photographic content.

    Parameters
    ----------
    pixels : np.ndarray
        Shape ``(H, W, 3)`` uint8 pixel array.
    raw : bytes
        Complete raw file content (used for file-level entropy).

    Returns
    -------
    anomalies : list[Anomaly]
    metrics   : dict
    """
    anomalies: List[Anomaly] = []

    # ── File-level entropy ──────────────────────────────────────────────
    raw_arr = np.frombuffer(raw, dtype=np.uint8)
    file_entropy = _shannon_entropy(raw_arr)

    # ── Block-level entropy on the pixel data ───────────────────────────
    flat = pixels.flatten()
    block_size = ENTROPY_BLOCK_SIZE * ENTROPY_BLOCK_SIZE * 3  # pixels per block
    num_blocks = max(1, len(flat) // block_size)

    # Sample up to 256 blocks to keep computation bounded.
    sample_indices = np.linspace(0, num_blocks - 1, min(num_blocks, 256), dtype=int)
    high_entropy_blocks = 0
    block_entropies: List[float] = []

    for idx in sample_indices:
        start = idx * block_size
        end = min(start + block_size, len(flat))
        block = flat[start:end]
        ent = _shannon_entropy(block)
        block_entropies.append(ent)
        if ent > ENTROPY_THRESHOLD:
            high_entropy_blocks += 1

    high_ratio = high_entropy_blocks / len(sample_indices) if sample_indices.size else 0
    avg_block_entropy = float(np.mean(block_entropies)) if block_entropies else 0.0

    # ── Scoring ─────────────────────────────────────────────────────────
    score = 0.0
    if file_entropy > 7.9:
        score += 8.0
        anomalies.append(Anomaly(
            module="Shannon Entropy",
            severity="CRITICAL",
            message=(
                f"File-level entropy is extremely high ({file_entropy:.4f}/8.0), "
                f"suggesting encrypted or compressed payload."
            ),
            score=8.0,
        ))
    elif file_entropy > 7.5:
        score += 5.0
        anomalies.append(Anomaly(
            module="Shannon Entropy",
            severity="WARNING",
            message=f"Elevated file entropy ({file_entropy:.4f}/8.0).",
            score=5.0,
        ))

    if high_ratio > 0.5:
        pts = min(7.0, high_ratio * 10)
        score += pts
        anomalies.append(Anomaly(
            module="Shannon Entropy",
            severity="WARNING",
            message=(
                f"{high_entropy_blocks}/{len(sample_indices)} sampled blocks "
                f"({high_ratio:.0%}) exceed entropy threshold {ENTROPY_THRESHOLD}."
            ),
            score=pts,
        ))

    metrics = {
        "file_entropy": round(file_entropy, 4),
        "avg_block_entropy": round(avg_block_entropy, 4),
        "high_entropy_block_ratio": round(high_ratio, 4),
        "blocks_sampled": len(sample_indices),
    }

    return anomalies, metrics


# ─────────────────────────────────────────────────────────────────────────────
# Module 5 — Chi-Square (χ²) Statistical Test                      [max 10 pts]
# ─────────────────────────────────────────────────────────────────────────────

def _analyze_chi_square(pixels: np.ndarray) -> Tuple[List[Anomaly], Dict]:
    """
    Apply a Chi-Square goodness-of-fit test on *Pairs of Values* (PoVs).

    For each colour channel the 256 possible byte values are paired
    (0,1), (2,3), …, (254,255).  In a natural image the counts within
    each pair are typically unequal.  LSB steganography tends to equalise
    them, yielding a chi-square statistic that is abnormally *low*
    (p-value → 1.0).

    If scipy is unavailable a simplified manual calculation is used.

    Parameters
    ----------
    pixels : np.ndarray
        Shape ``(H, W, 3)`` uint8 pixel array.

    Returns
    -------
    anomalies : list[Anomaly]
    metrics   : dict
    """
    anomalies: List[Anomaly] = []
    channel_names = ("Red", "Green", "Blue")
    chi2_results: Dict[str, Dict] = {}

    for ch_idx, ch_name in enumerate(channel_names):
        data = pixels[:, :, ch_idx].flatten().astype(np.int32)

        # Build a histogram of 256 bins.
        hist = np.bincount(data, minlength=256).astype(np.float64)

        # ── Pairs of Values analysis ────────────────────────────────────
        # Compare observed counts in each pair (2k, 2k+1) against the
        # expected count (average of the two).
        n_pairs = 128
        observed = np.zeros(n_pairs)
        expected = np.zeros(n_pairs)

        for k in range(n_pairs):
            o_even = hist[2 * k]
            o_odd  = hist[2 * k + 1]
            exp = (o_even + o_odd) / 2.0
            observed[k] = o_even
            expected[k] = exp

        # Remove pairs where expected is zero to avoid division errors.
        mask = expected > 0
        obs = observed[mask]
        exp = expected[mask]

        if len(obs) == 0:
            chi2_results[ch_name] = {"chi2": 0.0, "p_value": 0.0}
            continue

        # Manual χ² computation (avoids scipy sum-mismatch constraint).
        chi2_stat = float(np.sum((obs - exp) ** 2 / exp))
        dof = max(1, len(obs) - 1)  # degrees of freedom

        if HAS_SCIPY:
            # Survival function: P(X > chi2_stat) for the chi-square dist.
            p_value = float(scipy_chi2_dist.sf(chi2_stat, dof))
        else:
            p_value = -1.0  # sentinel: unavailable

        chi2_results[ch_name] = {
            "chi2": round(float(chi2_stat), 4),
            "p_value": round(float(p_value), 6) if p_value >= 0 else "N/A",
        }

        # ── Scoring ─────────────────────────────────────────────────────
        # A *very low* chi-square (p-value close to 1) signals that PoVs
        # have been equalised — a strong steganography indicator.
        if p_value >= 0:
            if p_value > 0.95:
                anomalies.append(Anomaly(
                    module="Chi-Square Test",
                    severity="CRITICAL",
                    message=(
                        f"{ch_name} channel: PoV distribution is abnormally "
                        f"uniform (χ²={chi2_stat:.2f}, p={p_value:.4f}). "
                        f"Strong LSB embedding indicator."
                    ),
                    score=3.5,
                ))
            elif p_value > 0.80:
                anomalies.append(Anomaly(
                    module="Chi-Square Test",
                    severity="WARNING",
                    message=(
                        f"{ch_name} channel: PoV distribution is suspiciously "
                        f"uniform (χ²={chi2_stat:.2f}, p={p_value:.4f})."
                    ),
                    score=2.0,
                ))
        else:
            # Fallback without scipy: use raw chi2 magnitude.
            if chi2_stat < 50:
                anomalies.append(Anomaly(
                    module="Chi-Square Test",
                    severity="WARNING",
                    message=(
                        f"{ch_name} channel: Very low χ² ({chi2_stat:.2f}) "
                        f"indicates uniform PoV distribution."
                    ),
                    score=2.5,
                ))

    metrics = {"chi_square_per_channel": chi2_results}
    return anomalies, metrics


# ─────────────────────────────────────────────────────────────────────────────
# Module 6 — LSB Runs Test                                         [max 10 pts]
# ─────────────────────────────────────────────────────────────────────────────

def _analyze_lsb_runs(pixels: np.ndarray) -> Tuple[List[Anomaly], Dict]:
    """
    Measure the *transition rate* in the LSB plane of each channel.

    The transition rate is the proportion of adjacent pixel-pairs whose
    LSBs differ.  For truly random data this converges to 0.5.  Natural
    images tend to have spatially correlated LSBs (rate ≠ 0.5).

    Parameters
    ----------
    pixels : np.ndarray
        Shape ``(H, W, 3)`` uint8 pixel array.

    Returns
    -------
    anomalies : list[Anomaly]
    metrics   : dict
    """
    anomalies: List[Anomaly] = []
    channel_names = ("Red", "Green", "Blue")
    runs_results: Dict[str, float] = {}

    for ch_idx, ch_name in enumerate(channel_names):
        lsb_plane = (pixels[:, :, ch_idx] & 1).flatten()
        if lsb_plane.size < 2:
            continue
        transitions = float(np.sum(lsb_plane[:-1] != lsb_plane[1:])) / (lsb_plane.size - 1)
        runs_results[ch_name] = round(transitions, 6)

        # ── Scoring ─────────────────────────────────────────────────────
        deviation = abs(transitions - 0.5)
        if deviation < 0.005:
            anomalies.append(Anomaly(
                module="LSB Runs Test",
                severity="CRITICAL",
                message=(
                    f"{ch_name} channel: LSB transition rate {transitions:.6f} "
                    f"is near-perfect random (deviation {deviation:.6f} from 0.5)."
                ),
                score=3.5,
            ))
        elif deviation < 0.02:
            anomalies.append(Anomaly(
                module="LSB Runs Test",
                severity="WARNING",
                message=(
                    f"{ch_name} channel: Elevated LSB randomness "
                    f"(rate={transitions:.4f}, deviation={deviation:.4f})."
                ),
                score=3.0,
            ))

    metrics = {"lsb_transition_rate_per_channel": runs_results}
    return anomalies, metrics


# ─────────────────────────────────────────────────────────────────────────────
# Module 7 — Sequential Region LSB Scanner                         [max 30 pts]
# ─────────────────────────────────────────────────────────────────────────────

def _analyze_lsb_regions(pixels: np.ndarray) -> Tuple[List[Anomaly], Dict]:
    """
    Detect sequential LSB steganography by comparing LSB statistics of
    the leading portion of the image (where encoders like stegano write
    first) against the trailing portion.

    Steganographic encoders typically iterate left-to-right, top-to-bottom,
    modifying the first N pixels.  The modified region will show:
      - Near-perfect 50/50 LSB balance
      - Near-perfect 0.5 LSB transition rate (randomness)
    While the unmodified trailing region retains natural image statistics.

    This contrast between regions is a strong sequential-embedding indicator
    even when the hidden payload is small relative to the image size.

    Parameters
    ----------
    pixels : np.ndarray
        Shape ``(H, W, 3)`` uint8 pixel array.

    Returns
    -------
    anomalies : list[Anomaly]
    metrics   : dict
    """
    anomalies: List[Anomaly] = []
    channel_names = ("Red", "Green", "Blue")

    total_pixels = pixels.shape[0] * pixels.shape[1]
    if total_pixels < 100:
        return anomalies, {"sequential_scan": "image_too_small"}

    # Flatten pixels in raster order (left-to-right, top-to-bottom)
    flat = pixels.reshape(-1, 3)  # shape (N, 3)

    # Test multiple split points to catch various payload sizes
    split_ratios = [0.01, 0.02, 0.05, 0.10, 0.25]
    region_results: Dict[str, object] = {}
    max_region_score = 0.0

    for ratio in split_ratios:
        split_idx = max(50, int(total_pixels * ratio))
        if split_idx >= total_pixels - 50:
            continue  # not enough pixels for a meaningful split

        head = flat[:split_idx]   # first portion (where stego writes)
        tail = flat[split_idx:]   # rest of image (should be natural)

        ratio_label = f"{int(ratio * 100)}%"
        ratio_score = 0.0

        for ch_idx, ch_name in enumerate(channel_names):
            # ── LSB Balance comparison ──
            head_lsb = (head[:, ch_idx] & 1).flatten()
            tail_lsb = (tail[:, ch_idx] & 1).flatten()

            head_balance = abs(0.5 - float(np.mean(head_lsb)))
            tail_balance = abs(0.5 - float(np.mean(tail_lsb)))

            # ── LSB Transition rate comparison ──
            head_transitions = 0.0
            tail_transitions = 0.0
            if head_lsb.size > 1:
                head_transitions = float(np.sum(head_lsb[:-1] != head_lsb[1:])) / (head_lsb.size - 1)
            if tail_lsb.size > 1:
                tail_transitions = float(np.sum(tail_lsb[:-1] != tail_lsb[1:])) / (tail_lsb.size - 1)

            head_trans_dev = abs(head_transitions - 0.5)
            tail_trans_dev = abs(tail_transitions - 0.5)

            # ── Detect the contrast ──
            # The HEAD region is suspiciously uniform/random while TAIL is natural
            balance_contrast = tail_balance - head_balance
            trans_contrast = tail_trans_dev - head_trans_dev

            # Head has near-perfect balance (< 0.02) AND tail is clearly different
            if head_balance < 0.02 and balance_contrast > 0.02:
                ch_score = 5.0 if head_balance < 0.005 else 3.5
                ratio_score += ch_score
                anomalies.append(Anomaly(
                    module="Sequential Region Scanner",
                    severity="CRITICAL",
                    message=(
                        f"First {ratio_label} of {ch_name} channel shows "
                        f"near-perfect LSB balance ({head_balance:.6f}) vs. "
                        f"natural trailing region ({tail_balance:.6f}). "
                        f"Sequential LSB embedding detected."
                    ),
                    score=ch_score,
                ))
            elif head_balance < 0.04 and balance_contrast > 0.03:
                ratio_score += 2.5
                anomalies.append(Anomaly(
                    module="Sequential Region Scanner",
                    severity="WARNING",
                    message=(
                        f"First {ratio_label} of {ch_name} channel shows "
                        f"unusually uniform LSB balance ({head_balance:.6f}) vs. "
                        f"trailing region ({tail_balance:.6f})."
                    ),
                    score=2.5,
                ))

            # Head has near-random transitions AND tail is clearly different
            if head_trans_dev < 0.02 and trans_contrast > 0.02:
                ch_score = 3.5 if head_trans_dev < 0.005 else 2.0
                ratio_score += ch_score
                anomalies.append(Anomaly(
                    module="Sequential Region Scanner",
                    severity="CRITICAL" if head_trans_dev < 0.005 else "WARNING",
                    message=(
                        f"First {ratio_label} of {ch_name} channel has "
                        f"pseudo-random LSB transitions (rate={head_transitions:.4f}) "
                        f"vs. natural trailing rate ({tail_transitions:.4f})."
                    ),
                    score=ch_score,
                ))

        region_results[ratio_label] = {
            "split_pixels": split_idx,
            "score": round(ratio_score, 1),
        }
        max_region_score = max(max_region_score, ratio_score)

    metrics = {"sequential_region_analysis": region_results}
    return anomalies, metrics


# ─────────────────────────────────────────────────────────────────────────────
# Module 8 — Stegano Payload Detector                               [max 25 pts]
# ─────────────────────────────────────────────────────────────────────────────

def _detect_stegano_payload(pixels: np.ndarray) -> Tuple[List[Anomaly], Dict]:
    """
    Detect steganographic payloads by extracting LSBs from the first N pixels
    and checking for patterns characteristic of sequential LSB encoders:

    1. **Null-byte stop marker**: Most LSB encoders (including ``stegano``)
       terminate the hidden message with one or more null bytes (0x00).
       Finding a null byte after a sequence of printable/valid bytes is a
       strong indicator.

    2. **High printable-character ratio**: If the extracted LSB bitstream
       decodes to bytes with an unusually high proportion of printable
       ASCII or valid UTF-8 characters, it suggests intentional data
       rather than natural image noise.

    3. **Bit-pattern regularity**: Natural image LSBs have spatial
       correlation; encoded message bits do not.  This module checks
       the extracted byte stream for structure.

    Parameters
    ----------
    pixels : np.ndarray
        Shape ``(H, W, 3)`` uint8 pixel array.

    Returns
    -------
    anomalies : list[Anomaly]
    metrics   : dict
    """
    anomalies: List[Anomaly] = []

    total_pixels = pixels.shape[0] * pixels.shape[1]
    if total_pixels < 64:
        return anomalies, {"stegano_detector": "image_too_small"}

    flat = pixels.reshape(-1, 3)  # shape (N, 3)

    # Extract LSBs from the Red channel of the first N pixels
    # (most encoders use a single channel or iterate R,G,B per pixel).
    # We test multiple extraction strategies.

    best_score = 0.0
    best_details: Dict[str, object] = {}

    for strategy_name, extractor in [
        ("red_channel", lambda f: (f[:, 0] & 1)),
        ("rgb_interleaved", lambda f: (f[:, :3] & 1).flatten()),
    ]:
        lsb_bits = extractor(flat)

        # Convert bitstream to bytes (8 bits per byte)
        # Test with multiple sample sizes
        for sample_pixels in [1024, 4096, min(len(lsb_bits), 16384)]:
            if sample_pixels > len(lsb_bits):
                continue

            bits = lsb_bits[:sample_pixels]
            n_bytes = len(bits) // 8
            if n_bytes < 8:
                continue

            # Pack bits into bytes
            byte_arr = np.packbits(bits[:n_bytes * 8])
            extracted = bytes(byte_arr)

            # ── Check 1: Null-byte stop marker ───────────────────────
            null_pos = extracted.find(b'\x00')
            has_stop_marker = False
            payload_before_null = b""

            if 2 <= null_pos <= len(extracted) - 1:
                payload_before_null = extracted[:null_pos]
                has_stop_marker = True

            # ── Check 2: Printable character ratio ───────────────────
            check_data = payload_before_null if has_stop_marker else extracted[:min(64, len(extracted))]
            if len(check_data) >= 4:
                printable_count = sum(
                    1 for b in check_data
                    if 32 <= b <= 126 or b in (9, 10, 13)  # printable ASCII + whitespace
                )
                printable_ratio = printable_count / len(check_data)
            else:
                printable_ratio = 0.0

            # ── Check 3: Valid base64 content ────────────────────────
            # The app encodes hidden data as base64, check for that pattern
            base64_chars = set(b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=')
            if len(check_data) >= 8:
                b64_count = sum(1 for b in check_data if b in base64_chars)
                b64_ratio = b64_count / len(check_data)
            else:
                b64_ratio = 0.0

            # ── Scoring ──────────────────────────────────────────────
            detection_score = 0.0

            if has_stop_marker and len(payload_before_null) >= 4:
                if printable_ratio > 0.85:
                    detection_score = 20.0
                elif printable_ratio > 0.6:
                    detection_score = 15.0
                elif b64_ratio > 0.85:
                    detection_score = 18.0
            elif has_stop_marker and len(payload_before_null) >= 2:
                if printable_ratio > 0.7:
                    detection_score = 12.0
            elif printable_ratio > 0.9 and len(check_data) >= 16:
                # No stop marker found but very high printable ratio
                detection_score = 8.0
            elif b64_ratio > 0.9 and len(check_data) >= 16:
                detection_score = 10.0

            if detection_score > best_score:
                best_score = detection_score
                best_details = {
                    "strategy": strategy_name,
                    "sample_bits": sample_pixels,
                    "has_stop_marker": has_stop_marker,
                    "payload_length": len(payload_before_null) if has_stop_marker else 0,
                    "printable_ratio": round(printable_ratio, 4),
                    "base64_ratio": round(b64_ratio, 4),
                }

    if best_score >= 15:
        anomalies.append(Anomaly(
            module="Stegano Payload Detector",
            severity="CRITICAL",
            message=(
                f"LSB extraction reveals structured data with "
                f"{'null-byte stop marker and ' if best_details.get('has_stop_marker') else ''}"
                f"{best_details.get('printable_ratio', 0):.0%} printable characters. "
                f"Strong steganographic payload indicator."
            ),
            score=min(25, best_score),
        ))
    elif best_score >= 8:
        anomalies.append(Anomaly(
            module="Stegano Payload Detector",
            severity="WARNING",
            message=(
                f"LSB extraction shows elevated structure "
                f"(printable ratio: {best_details.get('printable_ratio', 0):.0%}, "
                f"base64 ratio: {best_details.get('base64_ratio', 0):.0%})."
            ),
            score=best_score,
        ))

    metrics = {"stegano_detection": best_details if best_details else "no_detection"}
    return anomalies, metrics


# ═══════════════════════════════════════════════════════════════════════════════
# ForensicEngine — Main Analysis Orchestrator
# ═══════════════════════════════════════════════════════════════════════════════

class ForensicEngine:
    """
    Production-ready image forensic analysis engine.

    Usage
    -----
    >>> engine = ForensicEngine()
    >>> report = engine.analyze("suspect.png")
    >>> print(report.risk_level, report.score)

    The engine is stateless — each ``analyze`` call is independent.
    """

    # ── Score → Risk-Level thresholds ───────────────────────────────────
    THRESHOLD_SUSPICIOUS = 10
    THRESHOLD_CRITICAL   = 35

    def __init__(self) -> None:
        logger.info("ForensicEngine initialised (scipy=%s)", HAS_SCIPY)

    # ── Public API ──────────────────────────────────────────────────────

    def analyze(self, image_path: str) -> ForensicReport:
        """
        Run the full forensic analysis pipeline on an image file.

        Parameters
        ----------
        image_path : str
            Absolute or relative path to a PNG, JPEG, or BMP file.

        Returns
        -------
        ForensicReport
            Structured report with risk level, score, anomalies, and metrics.

        Raises
        ------
        FileNotFoundError
            If ``image_path`` does not exist.
        ValueError
            If the file is not a supported image format.
        """
        if not os.path.isfile(image_path):
            raise FileNotFoundError(f"Image not found: {image_path}")

        # Read raw bytes for structural analysis.
        with open(image_path, "rb") as fh:
            raw = fh.read()

        # Open with Pillow for pixel-level analysis.
        try:
            pil_image = Image.open(io.BytesIO(raw))
        except Exception as exc:
            raise ValueError(f"Cannot open image: {exc}") from exc

        return self._run_pipeline(pil_image, raw)

    def analyze_pil(
        self,
        pil_image: Image.Image,
        raw: Optional[bytes] = None,
    ) -> ForensicReport:
        """
        Run the full forensic analysis pipeline on a PIL Image object.

        Parameters
        ----------
        pil_image : PIL.Image.Image
            An already-opened image.
        raw : bytes, optional
            Raw file bytes.  If ``None`` the image is re-encoded to PNG in
            memory so that structural scans can still operate (though with
            reduced accuracy for EOF detection).

        Returns
        -------
        ForensicReport
        """
        if raw is None:
            buf = io.BytesIO()
            pil_image.save(buf, format="PNG")
            raw = buf.getvalue()

        return self._run_pipeline(pil_image, raw)

    # ── Internal Pipeline ───────────────────────────────────────────────

    def _run_pipeline(
        self,
        pil_image: Image.Image,
        raw: bytes,
    ) -> ForensicReport:
        """Orchestrate all eight analysis modules and compile the report."""

        fmt = _detect_image_format(raw)
        logger.info(
            "Analysing %s image (%d×%d, %s bytes)",
            fmt, pil_image.width, pil_image.height, f"{len(raw):,}",
        )

        all_anomalies: List[Anomaly] = []
        all_metrics: Dict[str, object] = {"format": fmt, "file_size": len(raw)}

        # ── Convert to RGB numpy array (downsample if needed) ───────────
        work_image = pil_image.convert("RGB")
        if work_image.width * work_image.height > MAX_PIXELS_FOR_STATS:
            work_image.thumbnail(
                (1024, 1024), Image.Resampling.LANCZOS
            )
            all_metrics["downsampled"] = True
        else:
            all_metrics["downsampled"] = False
        pixels = np.array(work_image, dtype=np.uint8)

        # ── Module 1: EOF Scanner ───────────────────────────────────────
        eof_anomalies = _scan_eof(raw, fmt)
        all_anomalies.extend(eof_anomalies)

        # ── Module 2: Magic Bytes Scanner ───────────────────────────────
        magic_anomalies = _scan_magic_bytes(raw, fmt)
        all_anomalies.extend(magic_anomalies)

        # ── Module 3: LSB Bit-Plane Analysis ────────────────────────────
        lsb_anomalies, lsb_metrics = _analyze_lsb(pixels)
        all_anomalies.extend(lsb_anomalies)
        all_metrics["lsb"] = lsb_metrics

        # ── Module 4: Shannon Entropy ───────────────────────────────────
        ent_anomalies, ent_metrics = _analyze_entropy(pixels, raw)
        all_anomalies.extend(ent_anomalies)
        all_metrics["entropy"] = ent_metrics

        # ── Module 5: Chi-Square Test ───────────────────────────────────
        chi_anomalies, chi_metrics = _analyze_chi_square(pixels)
        all_anomalies.extend(chi_anomalies)
        all_metrics["chi_square"] = chi_metrics

        # ── Module 6: LSB Runs Test ─────────────────────────────────────
        runs_anomalies, runs_metrics = _analyze_lsb_runs(pixels)
        all_anomalies.extend(runs_anomalies)
        all_metrics["lsb_runs"] = runs_metrics

        # ── Module 7: Sequential Region LSB Scanner ─────────────────────
        region_anomalies, region_metrics = _analyze_lsb_regions(pixels)
        all_anomalies.extend(region_anomalies)
        all_metrics["sequential_regions"] = region_metrics

        # ── Module 8: Stegano Payload Detector ──────────────────────────
        steg_anomalies, steg_metrics = _detect_stegano_payload(pixels)
        all_anomalies.extend(steg_anomalies)
        all_metrics["stegano_payload"] = steg_metrics

        # ── Aggregate Score ─────────────────────────────────────────────
        raw_score = sum(a.score for a in all_anomalies)

        # ── Cross-module correlation bonus ──────────────────────────────
        # When multiple independent modules flag issues, the combined
        # evidence is stronger than the sum of parts.
        flagging_modules = set(a.module for a in all_anomalies)
        correlation_bonus = 0.0

        structural_modules = {"EOF Scanner", "Magic Bytes Scanner", "Stegano Payload Detector"}
        statistical_modules = {"LSB Bit-Plane", "Chi-Square Test", "LSB Runs Test", "Sequential Region Scanner"}

        has_structural = bool(flagging_modules & structural_modules)
        has_statistical = bool(flagging_modules & statistical_modules)

        # Bonus if both structural AND statistical evidence found
        if has_structural and has_statistical:
            correlation_bonus += 10.0
        # Bonus if 3+ distinct modules flag anomalies
        elif len(flagging_modules) >= 3:
            correlation_bonus += 5.0

        total_score = int(min(100, raw_score + correlation_bonus))
        all_metrics["correlation_bonus"] = correlation_bonus

        # ── Determine Risk Level ────────────────────────────────────────
        if total_score >= self.THRESHOLD_CRITICAL:
            risk_level = "Critical"
        elif total_score >= self.THRESHOLD_SUSPICIOUS:
            risk_level = "Suspicious"
        else:
            risk_level = "Safe"

        # ── Build Human-Readable Summary ────────────────────────────────
        summary = self._build_summary(risk_level, total_score, all_anomalies)

        report = ForensicReport(
            risk_level=risk_level,
            score=total_score,
            anomalies=all_anomalies,
            metrics=all_metrics,
            summary=summary,
        )

        logger.info("Analysis complete → %s (score %d/100)", risk_level, total_score)
        return report

    # ── Summary Builder ─────────────────────────────────────────────────

    @staticmethod
    def _build_summary(
        risk_level: str,
        score: int,
        anomalies: List[Anomaly],
    ) -> str:
        """Compose a human-readable narrative from the anomaly list."""

        risk_emoji = {"Safe": "🟢", "Suspicious": "🟡", "Critical": "🔴"}.get(
            risk_level, "⚪"
        )

        lines = [
            f"{risk_emoji} Risk Level: {risk_level}  (Score: {score}/100)",
            "",
        ]

        if not anomalies:
            lines.append("No anomalies detected. The image appears clean.")
            return "\n".join(lines)

        # Group anomalies by module.
        modules_seen: Dict[str, List[Anomaly]] = {}
        for a in anomalies:
            modules_seen.setdefault(a.module, []).append(a)

        for module, items in modules_seen.items():
            lines.append(f"── {module} ──")
            for item in items:
                severity_icon = {
                    "CRITICAL": "🔴",
                    "WARNING": "🟡",
                    "INFO": "🔵",
                }.get(item.severity, "⚪")
                lines.append(f"  {severity_icon} [{item.severity}] {item.message}")
            lines.append("")

        return "\n".join(lines)


# ═══════════════════════════════════════════════════════════════════════════════
# Convenience Function — drop-in replacement for existing analyze_image_ai()
# ═══════════════════════════════════════════════════════════════════════════════

# Singleton engine instance for quick access.
_engine = ForensicEngine()


def analyze_image_forensic(image: Image.Image, raw: Optional[bytes] = None) -> dict:
    """
    Drop-in compatible function that mirrors the return format of the
    existing ``analyze_image_ai()`` in ``app.py``.

    Parameters
    ----------
    image : PIL.Image.Image
    raw   : bytes, optional

    Returns
    -------
    dict
        Keys: ``result``, ``risk_level``, ``probability_score``,
        ``details``, ``confidence``, ``filename``, ``metrics``.
    """
    report = _engine.analyze_pil(image, raw)

    # Map risk_level to legacy result codes.
    result_map = {"Safe": "SAFE", "Suspicious": "SUSPICIOUS", "Critical": "CRITICAL"}

    return {
        "result": result_map.get(report.risk_level, "UNKNOWN"),
        "risk_level": report.risk_level,
        "probability_score": report.score,
        "details": report.summary,
        "confidence": f"{report.score}%",
        "filename": "",
        "metrics": report.metrics,
        "anomalies": [
            {"module": a.module, "severity": a.severity, "message": a.message}
            for a in report.anomalies
        ],
    }


# ═══════════════════════════════════════════════════════════════════════════════
# CLI Entry Point
# ═══════════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Usage: python image_forensic_engine.py <image_path> [image2 ...]")
        sys.exit(1)

    engine = ForensicEngine()

    for path in sys.argv[1:]:
        print(f"\n{'═' * 72}")
        print(f"  Analysing: {path}")
        print(f"{'═' * 72}")
        try:
            report = engine.analyze(path)
            print(report.summary)
            print(f"\n  Anomalies : {len(report.anomalies)}")
            print(f"  Score     : {report.score}/100")
            print(f"  Verdict   : {report.risk_level}")
        except Exception as e:
            print(f"  ERROR: {e}")

    print(f"\n{'═' * 72}")

# Quantum Cypher

Quantum Cypher is a local web app that hides an encrypted message or a whole file inside an ordinary photo, gets it back with a password, and then turns around and tells you when somebody has done the same thing to an image you hand it. It is the two sides of steganography in one tool: the one that plants the payload, and the one that goes looking for it.

## Highlights

- Embed encrypted text or any file inside an image, and get back a PNG that looks unchanged.
- Extract it again with the password, as text or as the original file.
- An eight-module offline steganalysis engine that scores any image Safe, Suspicious or Critical.
- Formatted PDF forensic reports, for a single image or a whole batch.

I built it solo as my final-year graduation project for the Cybersecurity degree at Arab Open University (course TM471). It was graded with distinction and nominated among the university's best cybersecurity projects.

## Features

- **Embed**: choose a carrier image, type a secret message or attach any file, set a password. The app encrypts the payload, writes it into the image's least significant bits, and returns a PNG that looks like the original.
- **Extract**: upload an image plus the password. The app reads the bits back out, decrypts them, and returns either the message as text or the original file as a download.
- **Forensics**: upload one or more images and the app runs an eight-module steganalysis engine on each. It reports a risk level (Safe / Suspicious / Critical), a score from 0 to 100, every finding grouped by module, RGB histograms, and the image's LSB capacity.
- **PDF reports**: a single image gets an on-screen report with a *Download PDF* button (verdict banner, risk gauge, anomaly table, key metrics). Analysing several images at once returns one combined PDF automatically.
- **Capacity**: an endpoint that reports how many bytes a given image can carry.
- **Covert channel (backend only)**: an option that keeps generated images in a local folder instead of returning them, plus an endpoint that scans the most recent ones and returns the decrypted messages.
- **CLI scripts**: `hide.py` and `revel.py` do the same embed and extract from a terminal, with no web UI involved.

## Screenshots

**The three tabs**

![Embed tab](docs/1-embed.png)
*Embed: carrier image, secret message or file, password, then one encrypted PNG out.*

![Extract tab](docs/2-extract.png)
*Extract: the hidden payload comes back decrypted, as text or as the original file.*

![Forensics tab](docs/3-forensics.png)
*Forensics: upload an image and the engine scores it Safe, Suspicious or Critical.*

**A full run**

![Embedding a secret file](docs/4-embed-encrypt.png)
*Embed: a carrier image and a secret file selected, one click away from an encrypted PNG.*

![Successful extraction](docs/5-extract-success.png)
*Extract: the same image, the right password, and the hidden file comes back out.*

![Critical threat detected](docs/6-forensics-threat.png)
*Forensics on a stego image: Critical threat detected, risk 96 out of 100.*

![Forensic findings](docs/7-forensics-details.png)
*The analysis behind the verdict: LSB capacity, RGB distribution and the anomalies it flagged.*

## How it works

Embedding is two steps.

1. **Encrypt.** The password is hashed with SHA-256, and the 32-byte digest is used directly as a Fernet key, so the payload gets authenticated encryption (AES-128-CBC plus HMAC-SHA256) from the `cryptography` library. The plaintext is tagged first so the app knows what to rebuild later: `text:<message>` or `file:<filename>:<raw bytes>`. The Fernet token is then Base64-encoded to plain ASCII.
2. **Hide.** That Base64 string is written into the least significant bit of every R, G and B channel value, pixel by pixel from the top-left, using `stegano.lsb`. Flipping the last bit changes a channel value by at most 1, so the picture looks unchanged. The output is always saved as PNG, because a lossy format like JPEG would destroy the bits.

Extraction runs the same pipeline backwards: read the LSBs out of the image, Base64-decode, decrypt with the password-derived key, then split on the `text:` / `file:` tag. A wrong password fails the Fernet authentication check, so the app reports a wrong password instead of returning garbage.

Capacity is one bit per channel per pixel, so `(width × height × 3) / 8` bytes. `hide.py` refuses to embed anything larger than 90% of that, and the forensics report shows the capacity of every image it analyses.

## The forensic engine

`image_forensic_engine.py` is a separate, fully offline module, with no network calls and no ML model. It looks for two different things: **file injection** (another file appended to or embedded in the image) and **LSB steganography** (a message written into the pixels).

| # | Module | What it looks for | Max points |
|---|--------|-------------------|-----------|
| 1 | EOF scanner | Bytes after the PNG `IEND` chunk, after the JPEG `FFD9` marker, or past the file size declared in a BMP header | 25 |
| 2 | Magic bytes | ZIP, PDF, EXE, RAR, 7z and GIF signatures inside the raw bytes, skipping the image's own header | 25 |
| 3 | LSB bit-plane | A near-perfect 50/50 balance in each channel's LSBs, which natural images rarely have | 15 |
| 4 | Shannon entropy | 64×64 pixel blocks whose entropy passes 7.5 bits, the signature of encrypted or compressed data | 15 |
| 5 | Chi-square | Pairs-of-values test: LSB embedding flattens the value pairs and pushes the statistic abnormally low | 10 |
| 6 | LSB runs test | An LSB transition rate close to 0.5 between neighbouring pixels | 10 |
| 7 | Sequential region scanner | Compares the leading region of the image (where sequential encoders write first) with the trailing region | 30 |
| 8 | Stegano payload detector | Reads the LSBs of the first pixels and checks for a null-byte stop marker and a high printable-character ratio | 25 |

The module scores are summed and capped at 100, with a correlation bonus of +10 when both structural and statistical modules fire, or +5 when three or more modules agree. **35 and above is Critical, 10 and above is Suspicious**, anything lower is Safe. Images above one megapixel are downsampled to 1024×1024 for the statistical tests; the structural scans always run on the raw bytes. `scipy` is optional; without it the chi-square module falls back to a manual calculation.

## Tech stack

| Layer | What |
|---|---|
| Backend | Python 3.11.9, Flask 3.1.2, Werkzeug 3.1.3, Jinja2 3.1.6 |
| Steganography | stegano 2.1.0 (LSB) |
| Cryptography | cryptography 41.0.7 (Fernet) |
| Imaging and maths | Pillow 12.1.1, NumPy 2.4.2, SciPy 1.17.0 |
| Reports | ReportLab 4.4.4 |
| Frontend | One Jinja template, vanilla JavaScript, particles.js 2.0.0 and Font Awesome from CDN |

## Project structure

```
quantum-cypher/
├── app.py                    # Flask app: routes, encryption helpers, PDF report builders
├── image_forensic_engine.py  # 8-module steganalysis engine
├── test_forensic_engine.py   # unittest suite for the engine
├── hide.py                   # CLI: encrypt and embed
├── revel.py                  # CLI: extract and decrypt
├── templates/
│   └── index.html            # single-page UI (Embed / Extract / Forensics)
├── static/
│   └── logo.png
├── reports/                  # generated PDF reports (gitignored)
├── covert_channel/           # images held by the covert-channel mode (gitignored)
├── uploads/                  # scratch folder for test images (gitignored)
├── requirements.txt
└── README.md
```

### Routes

| Route | Method | Purpose |
|---|---|---|
| `/` | GET | The single-page UI |
| `/encode` | POST | Encrypt and embed; returns a PNG, or a message ID in covert-channel mode |
| `/decode` | POST | Extract and decrypt; returns text or a file download |
| `/analyze` | POST | Forensic analysis of one image (JSON) or several (combined PDF) |
| `/capacity` | POST | LSB capacity of one image |
| `/report/pdf` | POST | Styled PDF built from a single analysis result |
| `/covert/scan` | POST | Decrypt the ten most recent covert-channel images |

## Running it locally

Python 3.11 or newer.

```bash
python -m venv .venv

# Windows
.venv\Scripts\activate
# macOS / Linux
source .venv/bin/activate

pip install -r requirements.txt
python app.py
```

Then open <http://127.0.0.1:5000>.

### Command line

```bash
python hide.py original.png secret.png
python revel.py secret.png
```

Both scripts are interactive. You can pass the image paths as arguments (and the message as the third argument to `hide.py`), but they still ask for the data type and the password.

### Tests

```bash
python -m unittest test_forensic_engine.py -v
```

The suite builds synthetic images in memory (clean gradients, PNGs with a ZIP/PDF/EXE/RAR payload appended after `IEND`, and images with randomised LSBs) and checks that each module fires when it should and stays quiet on clean input.

## Design notes and next steps

- **Password derivation is a single SHA-256 pass.** The digest goes straight in as a Fernet key, so the payload is authenticated (AES-128-CBC plus HMAC-SHA256) and a wrong password or a tampered image fails cleanly. The derivation is deliberately simple for a course project; a slow KDF such as PBKDF2, scrypt or Argon2 is the next step before this would protect anything real.
- **Payloads live in the least significant bits, so they survive only lossless images.** Re-saving an output as JPEG, or passing it through a service that recompresses, destroys the hidden data. Warning on a non-PNG carrier, or adding redundancy, is the natural follow-up.
- **Capacity is checked in `hide.py` but not on the web route.** The CLI refuses anything above 90% of the available capacity with a clear message; `/encode` should do the same pre-check before handing the payload to `stegano` rather than failing on the way out.
- **The forensic verdict is evidence, not proof.** The engine measures statistical and structural traces of embedding and injection, so a Safe score does not guarantee a clean image, and very textured photographs can raise false positives. It is built to point an analyst at the right place; calibrating the thresholds against a larger corpus is how it gets sharper.

## Author

Yousef Mohamed Abdelaziz Elewa, cybersecurity graduate (Arab Open University, 2026).

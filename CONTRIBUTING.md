# Contributing

1. Ensure Python 3.10+ is available.
2. Run the test suite:
   ```bash
   PYTHONPATH=src python3 -m unittest discover -s tests -v
   ```
3. When adding indicator detectors in `src/strings_filter/indicators.py`, validate extracted candidates strictly (avoiding unchecked regex false positives) and cover boundary cases in `tests/`.

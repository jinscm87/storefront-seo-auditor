# Tests

Run the standard-library test suite from the repository root:

```sh
python -m unittest discover -s tests -v
```

Tests use synthetic fixtures and a short-lived local HTTP server; they do not contact external websites.

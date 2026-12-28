# Contributing

1. Open an issue first for larger changes.
2. Create a branch and keep each change small.
3. Add a test for new behavior.
4. Run the checks:

```
pip install . ruff
ruff check .
python -m unittest discover tests
```

Never include real credentials, personal data, malware or captures of networks you do not own.
Changes that help attack systems without permission are not accepted.

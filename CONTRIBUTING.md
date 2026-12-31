# Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/my-change`)
3. Commit your changes
4. Push and open a Pull Request

## Before you push

Run what CI runs (`.github/workflows/ci.yml`):

```bash
pip install --require-hashes -r requirements-dev.lock
ruff check .
ruff format --check .
pytest --cov=classes --cov=imports --cov-fail-under=95
```

Branch, commit and release conventions are in [`AGENTS.md`](AGENTS.md).

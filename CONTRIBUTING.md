# Contributing

Please open a [GitHub issue](https://github.com/sumitmasters2007/vdbcheck/issues)
with the version or SHA, OS, Python version, installation method, event ID,
expected and actual IDs, exit code and a minimal synthetic reproduction.
Remove usernames, paths, credentials and proprietary data. Use a private
maintainer channel for sensitive reports.

For a change, create a branch or fork and add a test that identifies the
first affected event. Explain the expected result independently. Keep fixtures
synthetic. Confirm you can contribute the change under MIT.

From a fresh checkout with Python 3.10+ and an active clean virtual environment,
run the following. Building and installing the source distribution may download
build dependencies. Use new dist and evidence directories for every run.

```sh
python -m pip install build twine
python -m build --outdir dist .
python -m twine check --strict "dist/*"
python tools/verify_dist.py dist verification-local
```

This checks both archives, installs each separately, runs ten cases and invokes
the installed console command three times for each install. The driver itself
must exit zero. See each `checks.csv` for the expected eight negative results
between two passes. Attach a redacted test summary to your pull request.
Do not commit generated outputs, virtual environments, local backups or secrets.

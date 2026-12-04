"""Shared pytest options, markers and fixtures for the SciTokens tests."""

import os
from pathlib import Path

import pytest

#: When set (to anything but "" or "0"), tests marked ``mldsa`` FAIL instead of
#: skipping if ML-DSA is unavailable, so CI cannot silently skip them.
REQUIRE_MLDSA_ENV = "SCITOKENS_REQUIRE_MLDSA"


def pytest_addoption(parser):
    parser.addoption(
        "--no-network", action="store_true", default=False, help="Skip network tests"
    )
    parser.addoption(
        "--no-intensive", action="store_true", default=False, help="Skip intensive tests"
    )


def pytest_configure(config):
    config.addinivalue_line("markers", "network: mark test as needing network")
    config.addinivalue_line("markers", "intensive: mark test as intensive")
    config.addinivalue_line("markers", "mldsa: test needs working ML-DSA support in cryptography "
                            "(skipped when unavailable unless {0} is set)".format(REQUIRE_MLDSA_ENV))


def _mldsa_required():
    return os.environ.get(REQUIRE_MLDSA_ENV, "") not in ("", "0")


def pytest_runtest_setup(item):
    """Skip (or fail, if required) ``mldsa`` tests where ML-DSA is unavailable."""
    if "mldsa" not in item.keywords:
        return
    from scitokens.utils import algorithms
    if algorithms.mldsa_supported():
        return
    if _mldsa_required():
        pytest.fail("ML-DSA is not supported by the installed cryptography, but {0} is set".format(
            REQUIRE_MLDSA_ENV), pytrace=False)
    pytest.skip("ML-DSA is not supported by the installed cryptography")


def pytest_collection_modifyitems(config, items):
    if config.getoption("--no-network"):
        skip_network = pytest.mark.skip(reason="Need network access to run and --no-network specified")
        for item in items:
            if "network" in item.keywords:
                item.add_marker(skip_network)
        
    if config.getoption("--no-intensive"):
        skip_intensive = pytest.mark.skip(reason="Intensive tests skipped with --no-intensive")
        for item in items:
            if "intensive" in item.keywords:
                item.add_marker(skip_intensive)


@pytest.fixture
def tmp_path(tmpdir):
    """Provide ``tmp_path`` on pytest before 3.9 (e.g. EL8's 3.4), which has only ``tmpdir``."""
    return Path(str(tmpdir))

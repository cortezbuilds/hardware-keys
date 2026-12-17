# SPDX-License-Identifier: GPL-3.0-only
"""Keep stale files from other builds out of the preview wheel."""

from tempfile import TemporaryDirectory

from setuptools import setup

with TemporaryDirectory() as work:
    setup(options={"build": {"build_base": work}})

import re

import aws_finops_agent


def test_version_is_semver():
    assert re.fullmatch(r"\d+\.\d+\.\d+", aws_finops_agent.__version__)

#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Reference broker ExecStart wrapper."""
import sys

sys.path.insert(0, "/opt/bubble-broker")
sys.path.insert(0, "/opt/bubble-production/src")
sys.path.insert(0, "/opt/bubble-v100/src")

from broker_launcher import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())

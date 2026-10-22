"""Run the operator API with ``python -m apps.operator_api``."""

import logging
import sys

import uvicorn

from apps.operator_api.app import create_app
from apps.operator_api.settings import OperatorApiSettings
from packages.config import ConfigurationError, load_settings
from packages.observability import configure_logging


def main() -> int:
    """Load operator settings and serve the dashboard API."""
    try:
        settings = load_settings(OperatorApiSettings)
    except ConfigurationError as error:
        logging.basicConfig(level=logging.ERROR)
        logging.getLogger("adis.operator_api").error("%s", error)
        return 2
    configure_logging(settings)
    uvicorn.run(
        create_app(settings),
        host=settings.operator_api_host,
        port=settings.operator_api_port,
        log_config=None,
        access_log=False,
        server_header=False,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

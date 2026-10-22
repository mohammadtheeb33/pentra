"""Run the gateway with the configured host and port: ``python -m adis.gateway``."""

import uvicorn

from adis.common.config import get_settings


def main() -> None:
    settings = get_settings()
    uvicorn.run(
        "adis.gateway.main:app",
        host=settings.host,
        port=settings.port,
        reload=settings.reload,
        log_level=settings.log_level,
    )


if __name__ == "__main__":
    main()

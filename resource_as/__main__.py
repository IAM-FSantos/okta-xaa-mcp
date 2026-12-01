"""Run the resource authorization server:  python -m resource_as"""

import uvicorn

from common.config import get_settings
from resource_as.app import create_app

if __name__ == "__main__":
    settings = get_settings()
    uvicorn.run(create_app(settings), host="localhost", port=settings.resource_as_port)

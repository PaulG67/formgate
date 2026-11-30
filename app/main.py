import os
from pathlib import Path

from app.factory import create_app

app = create_app(Path(os.environ.get("CONFIG_DIR", "/config")))

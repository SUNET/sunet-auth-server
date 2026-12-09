__author__ = "lundberg"

from pathlib import Path

from jinja2 import Environment, FileSystemLoader
from starlette.templating import Jinja2Templates

# starlette only autoescapes .html, .htm and .xml templates by default, our templates are .jinja2 and render client
# controlled values, so always autoescape
templates = Jinja2Templates(
    env=Environment(
        loader=FileSystemLoader(Path(__file__).parent / "routers" / "templates"),
        autoescape=True,
    )
)

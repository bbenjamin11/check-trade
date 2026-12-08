#!/usr/bin/env python3
"""Pages web : l'interface (fichier statique) et robots.txt."""

from pathlib import Path

from flask import Blueprint, Response, send_from_directory

web_bp = Blueprint("web", __name__)

VIEWS_DIR = Path(__file__).resolve().parent.parent / "views" / "static"


@web_bp.route("/")
def index():
    return send_from_directory(str(VIEWS_DIR), "index.html")


@web_bp.route("/ancien")
def legacy():
    """Ancienne interface, gardée le temps de valider la nouvelle."""
    return send_from_directory(str(VIEWS_DIR), "legacy.html")


@web_bp.route("/robots.txt")
def robots():
    return Response("User-agent: *\nDisallow: /\n", mimetype="text/plain")

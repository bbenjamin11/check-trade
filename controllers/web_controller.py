#!/usr/bin/env python3
"""Pages web : l'interface (fichier statique) et robots.txt."""

from pathlib import Path

from flask import Blueprint, Response, send_from_directory

web_bp = Blueprint("web", __name__)

VIEWS_DIR = Path(__file__).resolve().parent.parent / "views" / "static"


@web_bp.route("/")
def index():
    return send_from_directory(str(VIEWS_DIR), "index.html")


@web_bp.route("/installer")
def installer():
    """Page publique : comment installer l'appli sur le téléphone."""
    return send_from_directory(str(VIEWS_DIR), "installer.html")


@web_bp.route("/offline")
def offline():
    return send_from_directory(str(VIEWS_DIR), "offline.html")


@web_bp.route("/manifest.webmanifest")
def manifest():
    return send_from_directory(str(VIEWS_DIR), "manifest.webmanifest",
                               mimetype="application/manifest+json", max_age=3600)


@web_bp.route("/sw.js")
def service_worker():
    """Servi à la racine pour couvrir tout le site ; jamais mis en cache (mises à jour immédiates)."""
    resp = send_from_directory(str(VIEWS_DIR), "sw.js", mimetype="text/javascript", max_age=0)
    resp.headers["Cache-Control"] = "no-cache"
    return resp


@web_bp.route("/ancien")
def legacy():
    """Ancienne interface, gardée le temps de valider la nouvelle."""
    return send_from_directory(str(VIEWS_DIR), "legacy.html")


@web_bp.route("/robots.txt")
def robots():
    return Response("User-agent: *\nDisallow: /\n", mimetype="text/plain")

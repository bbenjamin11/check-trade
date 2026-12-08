"""Tâche de fond des notifications : annonce du démarrage, puis règles toutes les 15 minutes.

Lancée une fois par gunicorn.conf.py (post_worker_init) : un seul worker, donc un seul fil.
Pas lancée par les tests ni par `python app.py`.
"""
from __future__ import annotations

import logging
import threading
import time

logger = logging.getLogger(__name__)

INTERVAL = 15 * 60
_started = False


def _loop() -> None:
    from db.connection import connect

    from . import checks

    time.sleep(20)  # laisser l'appli démarrer (contrôle /api/health du déploiement)
    first = True
    while True:
        try:
            conn = connect()
            try:
                if first:
                    checks.announce_startup(conn)
                    first = False
                checks.run_all(conn)
            finally:
                conn.close()
        except Exception:  # noqa: BLE001 - la boucle ne doit jamais mourir
            logger.exception("notifications : tour en erreur")
        time.sleep(INTERVAL)


def start() -> None:
    global _started
    if _started:
        return
    _started = True
    threading.Thread(target=_loop, name="notify", daemon=True).start()
    logger.info("notifications : tâche de fond lancée")

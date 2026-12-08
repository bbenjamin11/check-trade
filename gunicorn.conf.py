"""Réglages lus automatiquement par gunicorn (./gunicorn.conf.py) en plus de la ligne de commande
du Dockerfile."""


def post_worker_init(worker):
    # Notifications push (notify/scheduler.py) : dans le worker (un seul), pas dans le maître.
    from notify import scheduler

    scheduler.start()

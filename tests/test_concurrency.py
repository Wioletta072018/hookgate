from __future__ import annotations

import threading
import time

from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from hookgate.config import Settings
from hookgate.delivery import Worker
from hookgate.ingest import Ingestor
from hookgate.models import Delivery
from hookgate.secretbox import SecretBox

from .conftest import add_destination, add_source


def test_workers_never_take_the_same_delivery(
    factory: sessionmaker[Session], settings: Settings, box: SecretBox
) -> None:
    _, token = add_source(factory, box, "crm", "token")
    for n in range(5):
        add_destination(factory, box, settings, f"d{n}", f"https://d{n}.example.com/hook")
    ingestor = Ingestor(factory, settings, box, cache_ttl_s=0)
    for n in range(60):
        ingestor.handle("crm", {}, b'{"id": "%d", "type": "x"}' % n, path_token=token)
    with factory() as session:
        assert session.scalar(select(func.count()).select_from(Delivery)) == 300

    workers = [
        Worker(factory, settings, box, worker_id=f"w{n}", destination_concurrency=100)
        for n in range(6)
    ]
    claimed: list[list[int]] = [[] for _ in workers]
    barrier = threading.Barrier(len(workers))

    def run(n: int) -> None:
        barrier.wait()
        while jobs := workers[n].claim(7):
            claimed[n].extend(job.delivery_id for job in jobs)
            time.sleep(0.002)  # as if sending: the others get their turn

    threads = [threading.Thread(target=run, args=(n,)) for n in range(len(workers))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    everything = [delivery_id for ids in claimed for delivery_id in ids]
    assert len(everything) == len(set(everything)) == 300
    assert sum(1 for ids in claimed if ids) >= 2  # the work was shared
    with factory() as session:
        owners = dict(
            session.execute(
                select(Delivery.locked_by, func.count()).group_by(Delivery.locked_by)
            ).all()
        )
    assert owners == {f"w{n}": len(ids) for n, ids in enumerate(claimed) if ids}
